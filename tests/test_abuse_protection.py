"""
Abuse Protection & Bot Detection Unit Tests

Tests anti-bot middleware logic, honeypot schema validation, and batch size caps
WITHOUT importing the full FastAPI app stack (no ML model / joblib dependency needed).
"""

import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

os.environ.setdefault("DATABASE_URL", "sqlite:///:memory:")
os.environ.setdefault("JWT_SECRET", "test-secret-for-abuse-tests-32bytes!")
os.environ.setdefault("ENV", "dev")


# ---------------------------------------------------------------------------
# Honeypot Field Validation (schema-level)
# ---------------------------------------------------------------------------


class TestHoneypotValidation:
    """PredictRequest and RegisterRequest bot_trap field must reject non-empty values."""

    def test_predict_request_empty_bot_trap_passes(self):
        from src.api.schemas import PredictRequest

        req = PredictRequest(text="Hello test email", bot_trap="")
        assert req.bot_trap == ""

    def test_predict_request_none_bot_trap_passes(self):
        from src.api.schemas import PredictRequest

        req = PredictRequest(text="Hello test email")
        assert req.bot_trap == ""

    def test_predict_request_populated_bot_trap_raises(self):
        from pydantic import ValidationError
        from src.api.schemas import PredictRequest

        with pytest.raises(ValidationError) as exc_info:
            PredictRequest(
                text="Hello test email", bot_trap="I am a bot filling all fields"
            )
        errors = exc_info.value.errors()
        assert any("Bot activity" in str(e) for e in errors)

    def test_register_request_populated_bot_trap_raises(self):
        from pydantic import ValidationError
        from src.api.schemas import RegisterRequest

        with pytest.raises(ValidationError) as exc_info:
            RegisterRequest(
                username="botuser",
                password="Secure@123",
                bot_trap="auto-filled by script",
            )
        errors = exc_info.value.errors()
        assert any("Bot" in str(e) for e in errors)

    def test_register_request_empty_bot_trap_passes(self):
        from src.api.schemas import RegisterRequest

        req = RegisterRequest(username="realuser", password="Secure@123", bot_trap="")
        assert req.bot_trap == ""


# ---------------------------------------------------------------------------
# Batch Size Cap (schema-level)
# ---------------------------------------------------------------------------


class TestBatchSizeCap:
    """BatchPredictRequest must reject lists exceeding 50 emails."""

    def test_batch_of_50_emails_passes(self):
        from src.api.schemas import BatchPredictRequest

        req = BatchPredictRequest(emails=["email body"] * 50)
        assert len(req.emails) == 50

    def test_batch_of_51_emails_raises(self):
        from pydantic import ValidationError
        from src.api.schemas import BatchPredictRequest

        with pytest.raises(ValidationError):
            BatchPredictRequest(emails=["email body"] * 51)

    def test_batch_of_1_email_passes(self):
        from src.api.schemas import BatchPredictRequest

        req = BatchPredictRequest(emails=["single email"])
        assert len(req.emails) == 1

    def test_empty_batch_raises(self):
        from pydantic import ValidationError
        from src.api.schemas import BatchPredictRequest

        with pytest.raises(ValidationError):
            BatchPredictRequest(emails=[])


# ---------------------------------------------------------------------------
# Bot User-Agent Blacklist & Middleware Integration Tests (real FastAPI app)
# ---------------------------------------------------------------------------


@pytest.fixture
def client():
    from fastapi.testclient import TestClient
    from src.api.app import app

    with TestClient(app) as c:
        yield c


class TestBotUserAgentBlacklist:
    """Verify the real anti-bot middleware blocks malicious scanners and allows legitimate traffic."""

    def test_sqlmap_blocked(self, client):
        res = client.post(
            "/analyze-security",
            json={"text": "hello"},
            headers={"User-Agent": "sqlmap/1.5.2#stable (http://sqlmap.org)"},
        )
        assert res.status_code == 403

    def test_nikto_blocked(self, client):
        res = client.post(
            "/analyze-security",
            json={"text": "hello"},
            headers={"User-Agent": "Mozilla/5.0 Nikto/2.1.6"},
        )
        assert res.status_code == 403

    def test_nmap_blocked(self, client):
        res = client.post(
            "/analyze-security",
            json={"text": "hello"},
            headers={"User-Agent": "Nmap Scripting Engine"},
        )
        assert res.status_code == 403

    def test_bytespider_blocked(self, client):
        res = client.post(
            "/analyze-security",
            json={"text": "hello"},
            headers={"User-Agent": "Bytespider; spider-feedback@bytedance.com"},
        )
        assert res.status_code == 403

    def test_python_urllib_blocked(self, client):
        res = client.post(
            "/analyze-security",
            json={"text": "hello"},
            headers={"User-Agent": "python-urllib/3.9"},
        )
        assert res.status_code == 403

    def test_empty_ua_blocked_on_api_routes(self, client):
        res = client.post(
            "/analyze-security",
            json={"text": "hello"},
            headers={"User-Agent": ""},
        )
        assert res.status_code == 403
        assert "User-Agent" in res.json()["detail"]

    def test_legitimate_chrome_allowed(self, client):
        res = client.post(
            "/analyze-security",
            json={"text": "Meeting tomorrow at 10am."},
            headers={
                "User-Agent": (
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
                )
            },
        )
        assert res.status_code == 200


class TestApiPathMatching:
    """Anti-bot middleware applies honeypot header & empty-UA traps appropriately."""

    def test_honeypot_header_trap_blocked(self, client):
        res = client.post(
            "/analyze-security",
            json={"text": "hello"},
            headers={"User-Agent": "Chrome/131.0", "X-Honeypot-Trap": "1"},
        )
        assert res.status_code == 403

    def test_health_allowed_without_user_agent(self, client):
        res = client.get("/health", headers={"User-Agent": ""})
        assert res.status_code == 200

    def test_home_allowed_without_user_agent(self, client):
        res = client.get("/", headers={"User-Agent": ""})
        assert res.status_code == 200
