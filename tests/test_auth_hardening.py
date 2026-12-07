"""Tests for auth hardening: hashed API keys, key rotation, JWT revocation, RBAC, email verification, CORS, and SMTP mailer."""

import os
import sys
import uuid
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

os.environ.setdefault("DATABASE_URL", "sqlite:///:memory:")
os.environ.setdefault("JWT_SECRET", "test-secret-for-auth-hardening-32b!")
os.environ.setdefault("ENV", "dev")


def _new_username(prefix: str = "hardened") -> str:
    return f"{prefix}_{uuid.uuid4().hex[:8]}"


def test_api_key_is_hashed_and_rotatable():
    from src.api.app import app
    from src.api.auth import verify_api_key
    from src.core.database import SessionLocal, User

    uname = _new_username("apikey")
    with TestClient(app) as client:
        reg = client.post(
            "/auth/register", json={"username": uname, "password": "Strong@123!"}
        )
        assert reg.status_code == 200
        raw_key = reg.json()["api_key"]
        assert raw_key.startswith("pse_")

        # Raw key must NOT be stored plaintext in DB
        session = SessionLocal()
        try:
            db_user = session.query(User).filter_by(username=uname).first()
            assert db_user is not None
            assert db_user.api_key != raw_key
            assert db_user.api_key_hash is not None
            assert db_user.api_key_prefix == raw_key[:12]
        finally:
            session.close()

        assert verify_api_key(raw_key) == uname

        # Rotate key using X-API-Key auth
        rot = client.post("/auth/api-key/rotate", headers={"X-API-Key": raw_key})
        assert rot.status_code == 200
        new_key = rot.json()["api_key"]
        assert new_key != raw_key
        assert verify_api_key(raw_key) is None
        assert verify_api_key(new_key) == uname


def test_jwt_logout_revocation():
    from src.api.app import app

    uname = _new_username("logout")
    with TestClient(app) as client:
        client.post(
            "/auth/register", json={"username": uname, "password": "Strong@123!"}
        )
        login = client.post(
            "/auth/login", json={"username": uname, "password": "Strong@123!"}
        )
        token = login.json()["token"]
        headers = {"Authorization": f"Bearer {token}"}

        assert client.get("/auth/me", headers=headers).status_code == 200

        out = client.post("/auth/logout", headers=headers)
        assert out.status_code == 200
        assert out.json()["revoked"] is True

        # Revoked token must now be rejected
        assert client.get("/auth/me", headers=headers).status_code == 401


def test_rbac_admin_endpoint():
    from src.api.app import app
    from src.api.auth import register_user, authenticate_user

    regular = _new_username("reguser")
    admin = _new_username("adminuser")
    with TestClient(app) as client:
        register_user(regular, "Strong@123!", role="user")
        register_user(admin, "Strong@123!", role="admin")

        reg_tok = authenticate_user(regular, "Strong@123!")["token"]
        adm_tok = authenticate_user(admin, "Strong@123!")["token"]

        res_user = client.post(
            "/auth/admin/retention", headers={"Authorization": f"Bearer {reg_tok}"}
        )
        assert res_user.status_code == 403

        res_admin = client.post(
            "/auth/admin/retention", headers={"Authorization": f"Bearer {adm_tok}"}
        )
        assert res_admin.status_code == 200
        assert res_admin.json()["status"] == "completed"


def test_email_verification_flow():
    from src.api.app import app

    uname = _new_username("verify")
    with TestClient(app) as client:
        client.post(
            "/auth/register",
            json={
                "username": uname,
                "password": "Strong@123!",
                "email": f"{uname}@example.com",
            },
        )
        req = client.post("/auth/verify-email-request", json={"username": uname})
        assert req.status_code == 200
        token = req.json().get("_dev_token")
        assert token is not None

        confirm = client.post(
            "/auth/verify-email", json={"username": uname, "token": token}
        )
        assert confirm.status_code == 200

        login = client.post(
            "/auth/login", json={"username": uname, "password": "Strong@123!"}
        )
        me = client.get(
            "/auth/me", headers={"Authorization": f"Bearer {login.json()['token']}"}
        )
        assert me.json()["is_email_verified"] is True


def test_cors_headers_on_allowed_origin():
    from src.api.app import app

    with TestClient(app) as client:
        res = client.options(
            "/health",
            headers={
                "Origin": "http://localhost:8000",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert res.headers.get("access-control-allow-origin") == "http://localhost:8000"


def test_mailer_smtp_delivery_and_fallback(monkeypatch):
    from src.utils import mailer

    # Unconfigured SMTP returns False gracefully
    monkeypatch.setattr(mailer.vault, "keys", {})
    assert mailer.send_password_reset_email("u@example.com", "alice", "tok") is False

    # Configured SMTP calls smtplib.SMTP
    monkeypatch.setattr(
        mailer.vault,
        "keys",
        {
            "SMTP_HOST": "smtp.example.com",
            "SMTP_PORT": "587",
            "SMTP_USER": "bot@example.com",
        },
    )
    mock_server = MagicMock()
    with patch("src.utils.mailer.smtplib.SMTP") as mock_smtp:
        mock_smtp.return_value.__enter__.return_value = mock_server
        ok = mailer.send_verification_email("u@example.com", "alice", "vtok")
        assert ok is True
        mock_server.send_message.assert_called_once()
