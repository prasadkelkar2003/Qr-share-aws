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

app = FastAPI(title="QR-Share API (Phase 1)")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Environment variables (injected via Kubernetes ConfigMap/Secret)
JWT_SECRET = os.getenv("JWT_SECRET", "dev-secret-change-in-prod")
S3_INTERNAL_ENDPOINT = os.getenv("S3_INTERNAL_ENDPOINT", "http://minio:9000")
S3_PUBLIC_ENDPOINT = os.getenv("S3_PUBLIC_ENDPOINT", "http://localhost:30900")
S3_ACCESS_KEY = os.getenv("S3_ACCESS_KEY", "minioadmin")
S3_SECRET_KEY = os.getenv("S3_SECRET_KEY", "minioadmin")
S3_BUCKET = os.getenv("S3_BUCKET", "qrshare-photos")

# Internal S3 client (for bucket checks/listing inside K8s)
s3_internal = boto3.client(
    "s3",
    endpoint_url=S3_INTERNAL_ENDPOINT,
    aws_access_key_id=S3_ACCESS_KEY,
    aws_secret_access_key=S3_SECRET_KEY,
    config=Config(signature_version="s3v4"),
    region_name="us-east-1",
)

# Public S3 client (signs presigned URLs with the public Killercoda/Cloud URL)
s3_public = boto3.client(
    "s3",
    endpoint_url=S3_PUBLIC_ENDPOINT,
    aws_access_key_id=S3_ACCESS_KEY,
    aws_secret_access_key=S3_SECRET_KEY,
    config=Config(signature_version="s3v4"),
    region_name="us-east-1",
)

# In-memory store for Phase 1 demo (swaps to DynamoDB in Phase 2)
EVENTS: dict[str, dict] = {}
PHOTOS: dict[str, list[dict]] = {}
REPORTS: list[dict] = []


@app.on_event("startup")
def ensure_bucket():
    try:
        s3_internal.head_bucket(Bucket=S3_BUCKET)
    except Exception:
        s3_internal.create_bucket(Bucket=S3_BUCKET)


class CreateEventReq(BaseModel):
    name: str
    admin_password: str
    guest_password: str


class LoginReq(BaseModel):
    password: str


class UploadFileSpec(BaseModel):
    filename: str
    content_type: str
    size_bytes: int = Field(le=15 * 1024 * 1024)  # Max 15 MB per photo


class UploadBatchReq(BaseModel):
    files: list[UploadFileSpec] = Field(max_length=50)  # Max 50 per batch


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
    event_id = uuid.uuid4().hex[:8]
    now = int(time.time())
    EVENTS[event_id] = {
        "event_id": event_id,
        "name": req.name,
        "admin_hash": bcrypt.hashpw(req.admin_password.encode(), bcrypt.gensalt()).decode(),
        "guest_hash": bcrypt.hashpw(req.guest_password.encode(), bcrypt.gensalt()).decode(),
        "created_at": now,
        "expires_at": now + 8 * 86400,
    }
    PHOTOS[event_id] = []
    return {
        "event_id": event_id,
        "name": req.name,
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
    return {"token": token, "role": role, "event_name": event["name"]}


@app.post("/events/{event_id}/uploads")
def get_upload_urls(
    event_id: str,
    req: UploadBatchReq,
    user: dict = Depends(verify_token),
):
    allowed = {"image/jpeg", "image/png", "image/webp", "image/heic"}
    uploads = []
    for f in req.files:
        if f.content_type not in allowed:
            raise HTTPException(status_code=400, detail=f"Unsupported type: {f.content_type}")
        photo_id = uuid.uuid4().hex[:12]
        key = f"events/{event_id}/original/{photo_id}_{f.filename}"
        put_url = s3_public.generate_presigned_url(
            "put_object",
            Params={"Bucket": S3_BUCKET, "Key": key, "ContentType": f.content_type},
            ExpiresIn=600,
        )
        photo_record = {
            "photo_id": photo_id,
            "filename": f.filename,
            "key": key,
            "status": "visible",
            "reports": [],
        }
        PHOTOS[event_id].append(photo_record)
        uploads.append({"photo_id": photo_id, "upload_url": put_url, "key": key})
    return {"uploads": uploads}


@app.get("/events/{event_id}/photos")
def list_photos(event_id: str, user: dict = Depends(verify_token)):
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
        items.append({**p, "url": view_url})
    return {"role": user["role"], "photos": items}


@app.post("/events/{event_id}/photos/{photo_id}/report")
def report_photo(
    event_id: str,
    photo_id: str,
    req: ReportReq,
    user: dict = Depends(verify_token),
):
    for p in PHOTOS.get(event_id, []):
        if p["photo_id"] == photo_id:
            if any(r["device_id"] == req.device_id for r in p["reports"]):
                raise HTTPException(status_code=409, detail="Already reported by this device")
            p["reports"].append({"device_id": req.device_id, "reason": req.reason, "comment": req.comment})
            if len(p["reports"]) >= 2:
                p["status"] = "hidden"
            return {"status": p["status"], "report_count": len(p["reports"])}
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
