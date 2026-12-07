"""
Auth — Secure SQLAlchemy-based user management and JWT authentication.

Security properties enforced here:
  • bcrypt password hashing (auto work-factor via gensalt)
  • JWT secrets sourced exclusively from SecretsVault (env-first, no code-level defaults)
  • Short-lived JWTs (configurable, default 1 hour) with jti + iat claims
  • Generic error messages for login failures (prevents user enumeration)
  • Account lockout after N consecutive failed attempts
  • Constant-time API key comparison (hmac.compare_digest)
  • Password reset via single-use, time-limited, server-side-hashed tokens
"""

import os
import hmac
import hashlib
import secrets
from datetime import datetime, timedelta, timezone

import jwt
import bcrypt  # type: ignore
from sqlalchemy import update
from sqlalchemy.exc import IntegrityError

from src.utils.logger import logger, log_security_event
from src.utils.secrets import vault
from src.core.database import SessionLocal, User, UsageLog, RevokedToken

# ---------------------------------------------------------------------------
# Configuration — tune via environment variables
# ---------------------------------------------------------------------------

JWT_SECRET: str = vault.get("JWT_SECRET")  # Must be set; vault raises in prod if absent
JWT_ALGORITHM: str = "HS256"
JWT_EXPIRY_HOURS: int = int(os.environ.get("JWT_EXPIRY_HOURS", "1"))  # Default: 1 hour
LOGIN_MAX_ATTEMPTS: int = int(os.environ.get("LOGIN_MAX_ATTEMPTS", "5"))
LOGIN_LOCKOUT_MINUTES: int = int(os.environ.get("LOGIN_LOCKOUT_MINUTES", "15"))
RESET_TOKEN_EXPIRY_HOURS: int = int(os.environ.get("RESET_TOKEN_EXPIRY_HOURS", "1"))
VERIFICATION_TOKEN_EXPIRY_HOURS: int = int(
    os.environ.get("VERIFICATION_TOKEN_EXPIRY_HOURS", "24")
)
REQUIRE_EMAIL_VERIFICATION: bool = os.environ.get(
    "REQUIRE_EMAIL_VERIFICATION", "false"
).lower() in ("true", "1")

# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _hash_token(raw_token: str) -> str:
    """Return a SHA-256 hex digest of a raw token for safe DB storage."""
    return hashlib.sha256(raw_token.encode()).hexdigest()


def _is_locked(session, user: User) -> bool:
    """Return True if the account is currently locked; clear expired lockouts."""
    if user.locked_until is None:
        return False
    if datetime.now(timezone.utc) < user.locked_until.replace(tzinfo=timezone.utc):
        return True
    # Lockout expired — clear stale failure counter so 1 bad login doesn't re-lock
    user.failed_login_attempts = 0
    user.locked_until = None
    session.commit()
    return False


def _record_failed_login(session, user: User, client_ip: str = "N/A") -> None:
    """Atomically increment failure counter and lock the account when threshold is exceeded."""
    session.execute(
        update(User)
        .where(User.id == user.id)
        .values(failed_login_attempts=(User.failed_login_attempts + 1))
    )
    session.commit()
    session.refresh(user)
    if (user.failed_login_attempts or 0) >= LOGIN_MAX_ATTEMPTS:
        user.locked_until = datetime.now(timezone.utc) + timedelta(
            minutes=LOGIN_LOCKOUT_MINUTES
        )
        logger.warning(
            "Account '%s' locked for %d minutes after %d failed attempts.",
            user.username,
            LOGIN_LOCKOUT_MINUTES,
            user.failed_login_attempts,
        )
        log_security_event(
            "ACCOUNT_LOCKED",
            client_ip=client_ip,
            username=user.username,
            detail=f"Locked for {LOGIN_LOCKOUT_MINUTES} min after {user.failed_login_attempts} failed attempts",
        )
        session.commit()


def _reset_login_counter(session, user: User) -> None:
    """Clear failure counter and lockout on successful authentication."""
    user.failed_login_attempts = 0
    user.locked_until = None
    session.commit()


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def init_db():
    """No-op. Database schema is initialized via src.core.database.init_db."""
    pass


def register_user(
    username: str, password: str, email: str | None = None, role: str = "user"
) -> dict:
    """
    Register a new user.

    Password policy (enforced here in addition to schema-level validation):
      • Minimum 8 characters
      • At least one digit
      • At least one special character

    Returns user info with the API key — this is the ONLY time the raw key is revealed.
    Only the SHA-256 hash and masked prefix are persisted in the database.
    """
    # --- Password policy ---
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    if not any(c.isdigit() for c in password):
        raise ValueError("Password must contain at least one digit.")
    if not any(c in "!@#$%^&*()_+-=[]{}|;':\",./<>?" for c in password):
        raise ValueError("Password must contain at least one special character.")

    session = SessionLocal()
    try:
        if session.query(User).filter_by(username=username).first():
            raise ValueError(f"Username '{username}' already exists.")
        if email and session.query(User).filter_by(email=email).first():
            raise ValueError("An account with this email already exists.")

        password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
        api_key = f"pse_{secrets.token_hex(24)}"  # prefix pse_ = PhishShield Engine
        api_key_prefix = api_key[:12]

        user = User(
            username=username,
            password_hash=password_hash,
            api_key=f"{api_key_prefix}...",
            api_key_hash=_hash_token(api_key),
            api_key_prefix=api_key_prefix,
            role=role if role in ("user", "admin") else "user",
            email=email,
            is_email_verified=False,
            failed_login_attempts=0,
        )
        session.add(user)
        session.commit()
        logger.info("Registered user: %s", username)
        return {"username": username, "api_key": api_key, "role": user.role}
    except IntegrityError:
        session.rollback()
        raise ValueError(f"Username '{username}' or email already exists.")
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def authenticate_user(
    username: str, password: str, client_ip: str = "N/A"
) -> dict | None:
    """
    Validate credentials and return a short-lived JWT token.

    Returns None for any authentication failure (no user found, wrong password,
    or locked account) — callers receive the same error to prevent user enumeration.
    """
    session = SessionLocal()
    try:
        user = session.query(User).filter_by(username=username).first()

        # If no user found, perform a dummy bcrypt check so timing is uniform
        # and does not reveal whether the username exists.
        if user is None:
            bcrypt.checkpw(password.encode(), bcrypt.hashpw(b"dummy", bcrypt.gensalt()))
            return None

        # Account lockout check
        if _is_locked(session, user):
            logger.warning("Login attempt on locked account: %s", username)
            log_security_event(
                "AUTH_FAILURE",
                client_ip=client_ip,
                username=username,
                detail="Locked account login attempt",
            )
            return None

        # Verify password
        if not bcrypt.checkpw(password.encode(), user.password_hash.encode()):
            _record_failed_login(session, user, client_ip)
            return None

        env_verif = os.environ.get("REQUIRE_EMAIL_VERIFICATION")
        require_verif = (
            env_verif.lower() in ("true", "1")
            if env_verif is not None
            else REQUIRE_EMAIL_VERIFICATION
        )
        if require_verif and not user.is_email_verified:
            logger.warning("Login blocked for unverified email user: %s", username)
            return None

        # Successful login
        _reset_login_counter(session, user)

        jti = secrets.token_hex(16)
        now = datetime.now(timezone.utc)
        token = jwt.encode(
            {
                "sub": username,
                "role": getattr(user, "role", "user") or "user",
                "iat": now,
                "exp": now + timedelta(hours=JWT_EXPIRY_HOURS),
                "jti": jti,
            },
            JWT_SECRET,
            algorithm=JWT_ALGORITHM,
        )
        return {
            "token": token,
            "username": username,
            "expires_in": JWT_EXPIRY_HOURS * 3600,
        }
    finally:
        session.close()


def _is_token_revoked(jti: str | None) -> bool:
    """Return True if a token JTI has been explicitly revoked."""
    if not jti:
        return False
    session = SessionLocal()
    try:
        return session.query(RevokedToken).filter_by(jti=jti).first() is not None
    finally:
        session.close()


def revoke_token(token: str) -> bool:
    """Revoke a valid JWT by recording its `jti` in `revoked_tokens`."""
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.PyJWTError:
        return False
    jti = payload.get("jti")
    if not jti:
        return False
    exp_ts = payload.get("exp")
    expires_at = datetime.fromtimestamp(exp_ts, tz=timezone.utc) if exp_ts else None
    session = SessionLocal()
    try:
        if not session.query(RevokedToken).filter_by(jti=jti).first():
            session.add(RevokedToken(jti=jti, expires_at=expires_at))
            session.commit()
        return True
    except IntegrityError:
        session.rollback()
        return True
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def verify_token(token: str) -> str | None:
    """Decode a JWT, verify it is not revoked, and return the username (`sub` claim)."""
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        if _is_token_revoked(payload.get("jti")):
            return None
        return payload.get("sub")
    except jwt.PyJWTError:
        return None


def verify_api_key(key: str) -> str | None:
    """
    Check an API key against stored SHA-256 hashes (falling back to legacy plaintext rows)
    using constant-time comparison via hmac.compare_digest.
    """
    if not key:
        return None
    session = SessionLocal()
    try:
        key_hash = _hash_token(key)
        prefix = key[:12]
        candidates = session.query(User).filter_by(api_key_prefix=prefix).all()
        for user in candidates:
            if user.api_key_hash and hmac.compare_digest(
                user.api_key_hash.encode(), key_hash.encode()
            ):
                return user.username

        # Backward compatibility ONLY for legacy unmigrated rows without api_key_hash
        if not key.endswith("..."):
            legacy_user = (
                session.query(User)
                .filter(User.api_key == key, User.api_key_hash.is_(None))
                .first()
            )
            if (
                legacy_user
                and legacy_user.api_key
                and hmac.compare_digest(legacy_user.api_key.encode(), key.encode())
            ):
                return legacy_user.username
        return None
    finally:
        session.close()


def rotate_api_key(user_id: int) -> str | None:
    """Generate a new API key for `user_id`, store its SHA-256 hash, and return raw key."""
    session = SessionLocal()
    try:
        user = session.query(User).filter_by(id=user_id).first()
        if user is None:
            return None
        new_key = f"pse_{secrets.token_hex(24)}"
        prefix = new_key[:12]
        user.api_key = f"{prefix}..."
        user.api_key_prefix = prefix
        user.api_key_hash = _hash_token(new_key)
        session.commit()
        logger.info("Rotated API key for user '%s'.", user.username)
        return new_key
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def issue_email_verification(username: str) -> str | None:
    """Issue a one-time email verification token for `username`."""
    session = SessionLocal()
    try:
        user = session.query(User).filter_by(username=username).first()
        if user is None or not user.email:
            return None
        raw_token = secrets.token_urlsafe(32)
        user.email_verification_token_hash = _hash_token(raw_token)
        user.email_verification_expires = datetime.now(timezone.utc) + timedelta(
            hours=VERIFICATION_TOKEN_EXPIRY_HOURS
        )
        session.commit()
        return raw_token
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def verify_email_token(username: str, raw_token: str) -> bool:
    """Consume an email verification token and mark `is_email_verified = True`."""
    session = SessionLocal()
    try:
        user = session.query(User).filter_by(username=username).first()
        if (
            user is None
            or not user.email_verification_token_hash
            or not user.email_verification_expires
        ):
            return False
        if datetime.now(timezone.utc) > user.email_verification_expires.replace(
            tzinfo=timezone.utc
        ):
            return False
        if not hmac.compare_digest(
            _hash_token(raw_token), user.email_verification_token_hash
        ):
            return False
        user.is_email_verified = True
        user.email_verification_token_hash = None
        user.email_verification_expires = None
        session.commit()
        return True
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def request_password_reset(username: str) -> str | None:
    """
    Generate a one-time password reset token for `username`.

    The raw token is returned to the caller (to be delivered out-of-band, e.g. via email).
    Only the SHA-256 hash is stored in the database.
    Always returns the same generic success message regardless of whether the user exists
    (callers should not expose whether a username is registered).

    Returns the raw token string, or None if the user was not found.
    """
    session = SessionLocal()
    try:
        user = session.query(User).filter_by(username=username).first()
        if user is None:
            # Return None but callers should surface a generic "email sent" response.
            return None

        raw_token = secrets.token_urlsafe(32)
        user.password_reset_token_hash = _hash_token(raw_token)
        user.password_reset_expires = datetime.now(timezone.utc) + timedelta(
            hours=RESET_TOKEN_EXPIRY_HOURS
        )
        session.commit()

        logger.info("Password reset token issued for user: %s", username)
        return raw_token
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def reset_password(username: str, raw_token: str, new_password: str) -> bool:
    """
    Verify a password reset token and update the user's password.

    Returns True on success, False if the token is invalid or expired.
    """
    if len(new_password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    if not any(c.isdigit() for c in new_password):
        raise ValueError("Password must contain at least one digit.")
    if not any(c in "!@#$%^&*()_+-=[]{}|;':\",./<>?" for c in new_password):
        raise ValueError("Password must contain at least one special character.")

    session = SessionLocal()
    try:
        user = session.query(User).filter_by(username=username).first()
        if user is None:
            return False

        stored_hash = user.password_reset_token_hash
        expires = user.password_reset_expires

        if not stored_hash or not expires:
            return False

        # Check expiry
        if datetime.now(timezone.utc) > expires.replace(tzinfo=timezone.utc):
            logger.warning("Expired password reset token used for: %s", username)
            return False

        # Constant-time hash comparison
        if not hmac.compare_digest(_hash_token(raw_token), stored_hash):
            return False

        # Update password and clear reset fields
        user.password_hash = bcrypt.hashpw(
            new_password.encode(), bcrypt.gensalt()
        ).decode()
        user.password_reset_token_hash = None
        user.password_reset_expires = None
        user.failed_login_attempts = 0
        user.locked_until = None
        session.commit()

        logger.info("Password successfully reset for user: %s", username)
        return True
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def log_usage(
    user_id: int | None, endpoint: str, request_body: str, response_body: str
):
    """Log an API usage record."""
    session = SessionLocal()
    try:
        log = UsageLog(
            user_id=user_id,
            endpoint=endpoint,
            request_body=request_body,
            response_body=response_body,
        )
        session.add(log)
        session.commit()
    except Exception as e:
        session.rollback()
        logger.error("Failed to log usage: %s", e)
    finally:
        session.close()


def get_user_by_username(username: str) -> User | None:
    """Fetch User instance by username."""
    session = SessionLocal()
    try:
        return session.query(User).filter_by(username=username).first()
    finally:
        session.close()


# ---------------------------------------------------------------------------
# Ownership-checked resource access (IDOR Prevention)
# ---------------------------------------------------------------------------


def get_user_logs(user_id: int) -> list[dict]:
    """Retrieve usage logs strictly filtered by user_id."""
    session = SessionLocal()
    try:
        logs = (
            session.query(UsageLog)
            .filter_by(user_id=user_id)
            .order_by(UsageLog.id.desc())
            .all()
        )
        return [
            {
                "id": l.id,
                "endpoint": l.endpoint,
                "request_body": l.request_body,
                "response_body": l.response_body,
                "timestamp": l.timestamp.isoformat() if l.timestamp else None,
            }
            for l in logs
        ]
    finally:
        session.close()


def get_user_log_by_id(log_id: int, user_id: int) -> dict | None:
    """
    Retrieve a specific usage log by log_id.
    Strictly verifies ownership: log.user_id == user_id. Returns None if not owned.
    """
    session = SessionLocal()
    try:
        log = session.query(UsageLog).filter_by(id=log_id, user_id=user_id).first()
        if log is None:
            return None
        return {
            "id": log.id,
            "user_id": log.user_id,
            "endpoint": log.endpoint,
            "request_body": log.request_body,
            "response_body": log.response_body,
            "timestamp": log.timestamp.isoformat() if log.timestamp else None,
        }
    finally:
        session.close()


def get_user_feedback_by_id(feedback_id: int, user_id: int) -> dict | None:
    """
    Retrieve a feedback record by feedback_id.
    Strictly verifies ownership: feedback.user_id == user_id. Returns None if not owned.
    """
    from src.core.database import Feedback as DBFeedback

    session = SessionLocal()
    try:
        fb = (
            session.query(DBFeedback).filter_by(id=feedback_id, user_id=user_id).first()
        )
        if fb is None:
            return None
        return {
            "id": fb.id,
            "user_id": fb.user_id,
            "email_text": fb.email_text,
            "predicted_label": fb.predicted_label,
            "correct_label": fb.correct_label,
            "model_used": fb.model_used,
            "timestamp": fb.timestamp.isoformat() if fb.timestamp else None,
        }
    finally:
        session.close()


def delete_user_feedback(feedback_id: int, user_id: int) -> bool:
    """
    Delete a feedback record by feedback_id.
    Strictly verifies ownership: feedback.user_id == user_id. Returns False if not owned.
    """
    from src.core.database import Feedback as DBFeedback

    session = SessionLocal()
    try:
        fb = (
            session.query(DBFeedback).filter_by(id=feedback_id, user_id=user_id).first()
        )
        if fb is None:
            return False
        session.delete(fb)
        session.commit()
        logger.info("Deleted feedback id=%s owned by user_id=%s", feedback_id, user_id)
        return True
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
