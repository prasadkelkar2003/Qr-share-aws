#!/usr/bin/env bash
set -e

if [ -z "$1" ]; then
  echo "Usage: bash scripts/killercoda-setup.sh <KILLERCODA_PORT_30900_URL>"
  echo "Example: bash scripts/killercoda-setup.sh https://xyz-30900.environments.killercoda.com"
  exit 1
fi

PUBLIC_MINIO_URL="${1%/}"

echo "[1/4] Building Docker images..."
docker build -t qrshare-backend:v1 ./backend
docker build -t qrshare-frontend:v1 ./frontend

echo "[2/4] Importing images into Kubernetes containerd..."
docker save qrshare-backend:v1 | ctr -n k8s.io images import --all-platforms - 2>/dev/null || docker save qrshare-backend:v1 | ctr -n k8s.io images import -
docker save qrshare-frontend:v1 | ctr -n k8s.io images import --all-platforms - 2>/dev/null || docker save qrshare-frontend:v1 | ctr -n k8s.io images import -

echo "[3/4] Injecting MinIO public URL (${PUBLIC_MINIO_URL}) and deploying to K8s..."
sed "s|__PUBLIC_MINIO_URL__|${PUBLIC_MINIO_URL}|g" k8s/killercoda/deploy.yaml | kubectl apply -f -

echo "[4/4] Waiting for pods to become ready..."
kubectl rollout status deployment/minio --timeout=90s
kubectl rollout status deployment/qrshare-backend --timeout=90s
kubectl rollout status deployment/qrshare-frontend --timeout=90s

echo "Deployment complete! Open Killercoda Traffic Port 30080 to view QR-Share."
