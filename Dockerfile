# Dockerfile
#
# SECURITY DECISION SUMMARY (each numbered decision is referenced inline
# below and explained in README.md > "Supply chain security" and
# "Kubernetes deployment"):
#   1. Multi-stage build - the final image contains no compilers, build
#      tools, pip cache or pip itself, shrinking the attack surface Trivy
#      has to scan.
#   2. Minimal base image (python:3.12-slim) pinned by digest, plus the
#      Debian security updates published since that digest was built.
#   3. Dependencies installed only from requirements.txt with
#      --require-hashes: every package is pinned to an exact version and
#      to the SHA-256 hashes of its files, so a substituted file or an
#      unlisted package fails the build.
#   4. A dedicated, unprivileged, non-root user runs the application -
#      Trivy and CIS Docker Benchmark both flag containers that run as
#      root (CWE-250: Execution with Unnecessary Privileges).
#   5. No secrets are ever baked into a layer. FLASK_SECRET_KEY and any
#      other credentials are injected at *runtime* via environment
#      variables / an env-file, never via ENV in this Dockerfile, ARG,
#      or COPY of a .env file - `.dockerignore` also excludes .env, .git,
#      and Terraform state so they can never end up in the build context.
#   6. HEALTHCHECK lets Docker detect an unhealthy container. Kubernetes
#      ignores it and uses the probes in k8s/base/deployment.yaml instead.
#   7. Read-only root filesystem: the only thing written at runtime is
#      Gunicorn's worker heartbeat file in /tmp, so in Kubernetes the root
#      filesystem is read-only with a small in-memory /tmp mounted.

# ---- Stage 1: build ---------------------------------------------------
FROM python:3.12-slim@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b AS build
# NOTE: pin the base image by digest, not just tag, so a tag can never be
# silently repointed to a different (and potentially compromised) image -
# this is the container-equivalent of pinning requirements.txt by version.
# The digest above is the multi-arch index for python:3.12-slim
# (Python 3.12.16, published 2026-11-24). To move to a newer build:
#   docker buildx imagetools inspect python:3.12-slim --format '{{.Manifest.Digest}}'

WORKDIR /build

COPY requirements.txt .
RUN pip install --no-cache-dir --user --require-hashes -r requirements.txt

# ---- Stage 2: runtime ---------------------------------------------------
FROM python:3.12-slim@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b AS runtime

# SECURITY DECISION 4: create an unprivileged, non-root user and group
# with a fixed UID/GID (rather than a dynamically-assigned one) so file
# ownership is deterministic across builds and the container never runs
# as UID 0.
# SECURITY DECISION 1 (continued): pip is only needed to install packages,
# which happens in the build stage. Uninstalling it from the runtime image
# means its CVEs (pip has had several) are no longer shipped or scanned.
# SECURITY DECISION 2 (continued): apply Debian security updates published
# since the pinned base image was built. Without this, a fix released a day
# after the base image (e.g. libzstd1 CVE-2026-124851) keeps failing the
# Trivy gate until upstream rebuilds. Trade-off: two builds of the same
# commit can pick up different package patch versions.
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 appgroup \
    && useradd --uid 10001 --gid appgroup --shell /usr/sbin/nologin --no-create-home appuser \
    && python -m pip uninstall --yes pip

WORKDIR /app

# Bring in only the installed packages from the build stage - no compiler
# toolchain, no pip cache, no apt lists end up in the final image.
COPY --from=build /root/.local /home/appuser/.local
COPY app/ /app/

# SECURITY DECISION: ensure the app files and the copied dependency tree
# are owned by the non-root user, not root, before dropping privileges.
RUN chown -R appuser:appgroup /app /home/appuser/.local

ENV PATH="/home/appuser/.local/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
# SECURITY DECISION: no FLASK_SECRET_KEY or other credential is ever set
# here. It is supplied at container run time: from a Kubernetes Secret in
# the kind cluster, from a GitHub Actions secret for the ZAP scan
# container, and from SSM Parameter Store through a systemd
# EnvironmentFile on the EC2 host (see docs/SECRETS.md).

# SECURITY DECISION 4 (continued): drop root privileges for every
# subsequent instruction and for the running container. The numeric
# UID:GID (rather than the name "appuser") lets Kubernetes verify
# runAsNonRoot from the image metadata alone - with a user NAME it cannot
# tell whether that name maps to UID 0, and refuses to start the pod.
USER 10001:10001

EXPOSE 8080

# SECURITY DECISION 6: container-native health check, independent of any
# orchestrator-level probe, so `docker ps` and Trivy/CI smoke tests can
# both observe container health the same way.
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2)" || exit 1

# SECURITY DECISION: gunicorn (not Flask's built-in dev server) serves
# the app, bound to all interfaces *inside* the container network
# namespace only - the Terraform security group, not the app, controls
# what can reach port 8080 from outside.
CMD ["gunicorn", "--bind", "0.0.0.0:8080", "--workers", "2", "--timeout", "30", "app:app"]
