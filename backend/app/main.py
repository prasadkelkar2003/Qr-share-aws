import os
import time
import uuid
import bcrypt
import jwt
import boto3
from botocore.config import Config
from fastapi import FastAPI, HTTPException, Header, Depends
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

app = FastAPI(title="QR-Share API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

JWT_SECRET = os.getenv("JWT_SECRET", "dev-secret-change-in-prod")
S3_INTERNAL_ENDPOINT = os.getenv("S3_INTERNAL_ENDPOINT", "http://minio:9000")
S3_PUBLIC_ENDPOINT = os.getenv("S3_PUBLIC_ENDPOINT", "http://localhost:30900")
S3_ACCESS_KEY = os.getenv("S3_ACCESS_KEY", "minioadmin")
S3_SECRET_KEY = os.getenv("S3_SECRET_KEY", "minioadmin")
S3_BUCKET = os.getenv("S3_BUCKET", "qrshare-photos")

s3_internal = boto3.client(
    "s3",
    endpoint_url=S3_INTERNAL_ENDPOINT,
    aws_access_key_id=S3_ACCESS_KEY,
    aws_secret_access_key=S3_SECRET_KEY,
    config=Config(signature_version="s3v4"),
    region_name="us-east-1",
)

s3_public = boto3.client(
    "s3",
    endpoint_url=S3_PUBLIC_ENDPOINT,
    aws_access_key_id=S3_ACCESS_KEY,
    aws_secret_access_key=S3_SECRET_KEY,
    config=Config(signature_version="s3v4"),
    region_name="us-east-1",
)

EVENTS: dict[str, dict] = {}
PHOTOS: dict[str, list[dict]] = {}


@app.on_event("startup")
def ensure_bucket():
    for _ in range(10):
        try:
            s3_internal.head_bucket(Bucket=S3_BUCKET)
            return
        except Exception:
            try:
                s3_internal.create_bucket(Bucket=S3_BUCKET)
                return
            except Exception:
                time.sleep(2)


class CreateEventReq(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    admin_password: str = Field(min_length=3, max_length=100)
    guest_password: str = Field(min_length=3, max_length=100)
    expected_guests: int = Field(default=10, ge=2, le=5000)


class LoginReq(BaseModel):
    password: str


class UploadFileSpec(BaseModel):
    filename: str
    content_type: str
    size_bytes: int = Field(le=20 * 1024 * 1024)


class UploadBatchReq(BaseModel):
    files: list[UploadFileSpec] = Field(max_length=30)


class ReportReq(BaseModel):
    reason: str
    comment: str = ""
    device_id: str


def verify_token(event_id: str, authorization: str = Header(...)) -> dict:
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer token")
    token = authorization.split(" ", 1)[1]
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    if payload.get("event_id") != event_id:
        raise HTTPException(status_code=403, detail="Token does not match event")
    return payload


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/events")
def create_event(req: CreateEventReq):
    if req.admin_password == req.guest_password:
        raise HTTPException(status_code=400, detail="Admin and Guest passwords must be different")

    event_id = uuid.uuid4().hex[:8]
    now = int(time.time())
    EVENTS[event_id] = {
        "event_id": event_id,
        "name": req.name.strip(),
        "admin_hash": bcrypt.hashpw(req.admin_password.encode(), bcrypt.gensalt()).decode(),
        "guest_hash": bcrypt.hashpw(req.guest_password.encode(), bcrypt.gensalt()).decode(),
        "expected_guests": req.expected_guests,
        "created_at": now,
        "expires_at": now + 21 * 86400,
    }
    PHOTOS[event_id] = []
    return {
        "event_id": event_id,
        "name": req.name.strip(),
        "expires_at": EVENTS[event_id]["expires_at"],
    }


@app.post("/events/{event_id}/login")
def login(event_id: str, req: LoginReq):
    event = EVENTS.get(event_id)
    if not event:
        raise HTTPException(status_code=404, detail="Event not found")

    pw = req.password.encode()
    if bcrypt.checkpw(pw, event["admin_hash"].encode()):
        role = "admin"
    elif bcrypt.checkpw(pw, event["guest_hash"].encode()):
        role = "guest"
    else:
        raise HTTPException(status_code=401, detail="Invalid password")

    token = jwt.encode(
        {"event_id": event_id, "role": role, "exp": int(time.time()) + 86400},
        JWT_SECRET,
        algorithm="HS256",
    )
    return {
        "token": token,
        "role": role,
        "event_name": event["name"],
        "expected_guests": event["expected_guests"],
    }


@app.post("/events/{event_id}/uploads")
def get_upload_urls(
    event_id: str,
    req: UploadBatchReq,
    user: dict = Depends(verify_token),
):
    if event_id not in EVENTS:
        raise HTTPException(status_code=404, detail="Event not found")

    allowed = {"image/jpeg", "image/png", "image/webp", "image/heic"}
    uploads = []
    for f in req.files:
        if f.content_type not in allowed:
            raise HTTPException(status_code=400, detail=f"Unsupported type: {f.content_type}")
        photo_id = uuid.uuid4().hex[:12]
        safe_name = f.filename.replace("/", "_")
        key = f"events/{event_id}/original/{photo_id}_{safe_name}"
        put_url = s3_public.generate_presigned_url(
            "put_object",
            Params={"Bucket": S3_BUCKET, "Key": key, "ContentType": f.content_type},
            ExpiresIn=600,
        )
        photo_record = {
            "photo_id": photo_id,
            "filename": safe_name,
            "key": key,
            "status": "visible",
            "reports": [],
        }
        PHOTOS[event_id].insert(0, photo_record)
        uploads.append({"photo_id": photo_id, "upload_url": put_url, "key": key})
    return {"uploads": uploads}


@app.get("/events/{event_id}/photos")
def list_photos(event_id: str, user: dict = Depends(verify_token)):
    event = EVENTS.get(event_id)
    if not event:
        raise HTTPException(status_code=404, detail="Event not found")

    expected_guests = max(event["expected_guests"], 2)
    items = []
    for p in PHOTOS.get(event_id, []):
        if p["status"] == "deleted":
            continue
        if p["status"] == "hidden" and user["role"] != "admin":
            continue
        view_url = s3_public.generate_presigned_url(
            "get_object",
            Params={"Bucket": S3_BUCKET, "Key": p["key"]},
            ExpiresIn=3600,
        )
        report_count = len(p["reports"])
        report_pct = round((report_count / expected_guests) * 100, 1)
        items.append({
            "photo_id": p["photo_id"],
            "filename": p["filename"],
            "status": p["status"],
            "url": view_url,
            "report_count": report_count if user["role"] == "admin" else None,
            "report_pct": report_pct if user["role"] == "admin" else None,
        })
    return {"role": user["role"], "expected_guests": expected_guests, "photos": items}


@app.post("/events/{event_id}/photos/{photo_id}/report")
def report_photo(
    event_id: str,
    photo_id: str,
    req: ReportReq,
    user: dict = Depends(verify_token),
):
    event = EVENTS.get(event_id)
    if not event:
        raise HTTPException(status_code=404, detail="Event not found")

    expected_guests = max(event["expected_guests"], 2)
    for p in PHOTOS.get(event_id, []):
        if p["photo_id"] == photo_id:
            if any(r["device_id"] == req.device_id for r in p["reports"]):
                raise HTTPException(status_code=409, detail="Already reported by this device")
            p["reports"].append({"device_id": req.device_id, "reason": req.reason, "comment": req.comment})
            count = len(p["reports"])
            ratio = count / expected_guests
            if ratio >= 0.50 or count >= max(3, int(expected_guests * 0.5)):
                p["status"] = "hidden"
            elif ratio >= 0.30 or count >= 2:
                p["status"] = "flagged"
            return {"status": p["status"], "report_count": count}
    raise HTTPException(status_code=404, detail="Photo not found")


@app.post("/events/{event_id}/photos/{photo_id}/restore")
def restore_photo(
    event_id: str,
    photo_id: str,
    user: dict = Depends(verify_token),
):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Only admins can restore photos")
    for p in PHOTOS.get(event_id, []):
        if p["photo_id"] == photo_id:
            p["status"] = "visible"
            p["reports"] = []
            return {"restored": photo_id}
    raise HTTPException(status_code=404, detail="Photo not found")


@app.delete("/events/{event_id}/photos/{photo_id}")
def delete_photo(
    event_id: str,
    photo_id: str,
    user: dict = Depends(verify_token),
):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Only admins can delete photos")
    for p in PHOTOS.get(event_id, []):
        if p["photo_id"] == photo_id:
            p["status"] = "deleted"
            s3_internal.delete_object(Bucket=S3_BUCKET, Key=p["key"])
            return {"deleted": photo_id}
    raise HTTPException(status_code=404, detail="Photo not found")
