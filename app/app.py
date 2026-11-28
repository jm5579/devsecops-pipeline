"""
app.py
------
Target Flask web application for the DevSecOps pipeline demo.

An earlier version of this file contained an intentionally vulnerable
`/diagnostics` endpoint (OS command injection, CWE-78). The CodeQL gate
blocked it, and it was removed - see README.md > "Security findings
examples" for the blocked pipeline run and the fix.
"""

import os
import socket

from flask import Flask, jsonify, render_template, request

app = Flask(__name__)

# SECURITY DECISION: Flask's SECRET_KEY must never be hardcoded in source.
# We read it from an environment variable injected at run time (a
# Kubernetes Secret in the kind cluster, SSM Parameter Store via a systemd
# EnvironmentFile on EC2). If the variable is absent (e.g. local dev), we fail
# closed with a loud error rather than silently using a weak default,
# which is itself a common CWE-798 (hardcoded credentials) finding.
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY")
if not app.config["SECRET_KEY"]:
    raise RuntimeError(
        "FLASK_SECRET_KEY is not set. Refusing to start with a missing "
        "or default secret key (see README > Supply Chain & Secrets)."
    )

@app.after_request
def add_security_headers(response):
    """Add browser security headers to every response."""
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'none'"
    )
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    # Responses are small and dynamic, so nothing should be stored by a
    # browser or a shared proxy cache (ZAP alert 10049).
    response.headers["Cache-Control"] = "no-store"
    return response

@app.route("/")
def index():
    """Landing page. Renders a static template only - no user input reflected."""
    return render_template("index.html")


@app.route("/healthz")
def healthz():
    """
    Liveness/readiness probe used by the container HEALTHCHECK and by
    load balancer target group health checks in the Terraform EC2 module.
    Intentionally returns no sensitive information (no stack traces,
    versions, or internal hostnames) to avoid information disclosure.
    """
    return jsonify(status="ok"), 200


@app.route("/lookup")
def lookup():
    """
    Resolve a hostname to an IP address using Python's own resolver.

    SECURITY DECISION: This is the SAFE version of a "network diagnostics"
    feature. It uses socket.gethostbyname() - a library call, not a shell
    command - so user input can never reach an OS shell. It replaced the
    removed /diagnostics endpoint, which passed the same input to
    `ping` through a shell.
    """
    host = request.args.get("host", "")
    if not host or len(host) > 253:
        return jsonify(error="A valid 'host' query parameter is required"), 400
    try:
        ip_address = socket.gethostbyname(host)
    except socket.gaierror:
        return jsonify(error="Could not resolve host"), 422
    return jsonify(host=host, ip_address=ip_address)


if __name__ == "__main__":
    # SECURITY DECISION: debug mode and host binding are controlled by
    # environment variables so that production (systemd/container) always
    # runs with debug=False. Flask's debugger exposes a Werkzeug console
    # that allows arbitrary code execution if left on in production
    # (CWE-489: Active Debug Code) - a classic SAST finding.
    debug_mode = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    app.run(host="127.0.0.1", port=5000, debug=debug_mode)
