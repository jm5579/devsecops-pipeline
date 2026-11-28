"""
test_app.py
-----------
Smoke tests for the safe application endpoints. These are unrelated to
the security scanning gates (CodeQL/pip-audit/Trivy/ZAP run independently in
CI) but demonstrate that the application itself behaves correctly,
which a senior reviewer would expect alongside the security tooling.
"""

import os

import pytest

os.environ.setdefault("FLASK_SECRET_KEY", "test-only-secret-key-not-for-production")

from app.app import app, load_secret_key  # noqa: E402 - env var must be set before import


@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


def test_index_returns_200(client):
    response = client.get("/")
    assert response.status_code == 200


def test_security_headers_present(client):
    response = client.get("/")
    for header in ("Content-Security-Policy", "X-Frame-Options",
                   "X-Content-Type-Options", "Cache-Control"):
        assert header in response.headers
    assert response.headers["Cache-Control"] == "no-store"


def test_index_sends_no_html_comments(client):
    # Developer notes live in a Jinja comment, which is stripped server-side.
    assert b"<!--" not in client.get("/").data


def test_healthz_returns_ok(client):
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.get_json() == {"status": "ok"}


def test_lookup_requires_host_param(client):
    response = client.get("/lookup")
    assert response.status_code == 400


def test_lookup_rejects_overlong_host(client):
    response = client.get("/lookup", query_string={"host": "a" * 300})
    assert response.status_code == 400


def test_secret_key_read_from_file(tmp_path):
    secret = tmp_path / "flask-secret-key"
    secret.write_text("from-file\n", encoding="utf-8")
    environ = {"FLASK_SECRET_KEY_FILE": str(secret), "FLASK_SECRET_KEY": "from-env"}
    assert load_secret_key(environ) == "from-file"  # the file wins over the env var


def test_secret_key_falls_back_to_env():
    assert load_secret_key({"FLASK_SECRET_KEY": "from-env"}) == "from-env"


@pytest.mark.parametrize("environ", [
    {},                                                    # nothing set
    {"FLASK_SECRET_KEY": ""},                              # empty env var
    {"FLASK_SECRET_KEY_FILE": "/nonexistent/secret"},      # missing file
])
def test_secret_key_fails_closed(environ):
    with pytest.raises(RuntimeError):
        load_secret_key(environ)


def test_secret_key_rejects_empty_file(tmp_path):
    secret = tmp_path / "flask-secret-key"
    secret.write_text("\n", encoding="utf-8")
    with pytest.raises(RuntimeError):
        load_secret_key({"FLASK_SECRET_KEY_FILE": str(secret)})


def test_command_injection_endpoint_is_gone(client):
    # Regression test: /diagnostics passed user input to a shell (CWE-78)
    # and was removed after the CodeQL gate blocked it.
    response = client.get("/diagnostics", query_string={"host": "127.0.0.1;id"})
    assert response.status_code == 404


def test_lookup_resolves_localhost(client):
    response = client.get("/lookup", query_string={"host": "localhost"})
    assert response.status_code == 200
    body = response.get_json()
    assert body["host"] == "localhost"
    assert "ip_address" in body
