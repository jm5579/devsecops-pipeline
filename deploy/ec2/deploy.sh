#!/usr/bin/env bash
# deploy/ec2/deploy.sh
#
# Runs ON the EC2 instance, as root, delivered by SSM Run Command from the
# pipeline's `deploy` job. The ec2-rollout-test CI job runs this same file
# on a systemd runner against a local registry, with the two AWS calls
# stubbed.
#
# Required environment:
#   IMAGE       <registry>/secure-python-app@sha256:<digest>  (digest only)
#   AWS_REGION  e.g. ca-central-1
# Optional:
#   SECRET_PARAMETER  SSM SecureString name (default below)
#   HEALTH_URL        default http://127.0.0.1:8080/healthz
#
# Steps: log in to the registry with the instance role, pull by digest,
# refresh the secret from SSM, point the systemd unit at the new image,
# restart, health-check, and roll back to the previous image if the new
# one never becomes healthy. Exits non-zero on any failure, so the
# pipeline's deploy job fails instead of reporting a deploy that didn't
# happen.
set -euo pipefail

: "${IMAGE:?IMAGE must be set}"
: "${AWS_REGION:?AWS_REGION must be set}"
SECRET_PARAMETER="${SECRET_PARAMETER:-/secure-python-app/flask-secret-key}"
HEALTH_URL="${HEALTH_URL:-http://127.0.0.1:8080/healthz}"
APP_DIR=/etc/secure-python-app
SERVICE=secure-python-app.service
APP_UID=10001

case "$IMAGE" in
  *@sha256:*) ;;
  *) echo "IMAGE must be referenced by digest (...@sha256:...), got: $IMAGE" >&2; exit 2 ;;
esac
REGISTRY="${IMAGE%%/*}"

healthy() {
  for _ in $(seq 1 30); do
    if curl -fsS --max-time 2 "$HEALTH_URL" > /dev/null 2>&1; then
      return 0
    fi
    sleep 2
  done
  return 1
}

install -d -m 0755 "$APP_DIR"

echo "== 1. Log in to $REGISTRY with the instance role"
# The token is piped through stdin, so it never appears in argv or logs.
aws ecr get-login-password --region "$AWS_REGION" \
  | docker login --username AWS --password-stdin "$REGISTRY"

echo "== 2. Pull $IMAGE"
docker pull "$IMAGE"

echo "== 3. Refresh the Flask secret from SSM Parameter Store"
# Written with a restrictive umask, then handed to the container's UID with
# mode 0400. The value is decrypted by SSM with the instance role.
umask 077
aws ssm get-parameter --region "$AWS_REGION" --name "$SECRET_PARAMETER" \
  --with-decryption --query Parameter.Value --output text > "$APP_DIR/flask-secret-key.new"
if [ ! -s "$APP_DIR/flask-secret-key.new" ]; then
  echo "SSM returned an empty secret" >&2
  rm -f "$APP_DIR/flask-secret-key.new"
  exit 1
fi
chown "$APP_UID:$APP_UID" "$APP_DIR/flask-secret-key.new"
chmod 0400 "$APP_DIR/flask-secret-key.new"
mv -f "$APP_DIR/flask-secret-key.new" "$APP_DIR/flask-secret-key"
umask 022

echo "== 4. Point $SERVICE at the new image and restart it"
PREVIOUS=""
if [ -f "$APP_DIR/image.env" ]; then
  PREVIOUS=$(sed -n 's/^IMAGE=//p' "$APP_DIR/image.env")
fi
echo "IMAGE=$IMAGE" > "$APP_DIR/image.env"
systemctl restart "$SERVICE"

echo "== 5. Health check $HEALTH_URL"
if healthy; then
  echo "Deployed $IMAGE"
  exit 0
fi

echo "Health check failed for $IMAGE" >&2
journalctl -u "$SERVICE" -n 30 --no-pager >&2 || true
if [ -n "$PREVIOUS" ] && [ "$PREVIOUS" != "$IMAGE" ]; then
  echo "== Rolling back to $PREVIOUS" >&2
  echo "IMAGE=$PREVIOUS" > "$APP_DIR/image.env"
  systemctl restart "$SERVICE"
  if healthy; then
    echo "Rollback to $PREVIOUS is healthy" >&2
  else
    echo "Rollback to $PREVIOUS is ALSO unhealthy" >&2
  fi
else
  echo "No previous image to roll back to" >&2
fi
exit 1
