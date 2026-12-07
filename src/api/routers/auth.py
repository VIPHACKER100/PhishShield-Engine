"""
Auth Router — registration, login, and password-reset endpoints.

Rate limits (per IP address, enforced by SlowAPI):
  POST /auth/register              → 3 requests / minute
  POST /auth/login                 → 5 requests / minute
  POST /auth/password-reset-request → 3 requests / minute
  POST /auth/password-reset        → 5 requests / minute
"""

import os
from fastapi import APIRouter, BackgroundTasks, HTTPException, Request, Depends
from slowapi.util import get_remote_address

from src.api.limiter import limiter as _limiter
from src.api.schemas import (
    RegisterRequest,
    LoginRequest,
    PasswordResetRequestSchema,
    PasswordResetSchema,
    EmailVerificationSchema,
)
from src.api.auth import (
    register_user,
    authenticate_user,
    revoke_token,
    rotate_api_key,
    request_password_reset,
    reset_password,
    issue_email_verification,
    verify_email_token,
    get_user_by_username,
    get_user_logs,
    get_user_log_by_id,
    get_user_feedback_by_id,
    delete_user_feedback,
)
from src.api.dependencies import get_current_user, require_admin
from src.core.database import User
from src.utils.compliance import enforce_data_retention
from src.utils.logger import log_security_event
from src.utils.mailer import send_password_reset_email, send_verification_email

router = APIRouter(prefix="/auth", tags=["auth"])


def _is_prod_env() -> bool:
    return os.environ.get("ENV", "dev").lower() in ("prod", "production", "staging")


@router.post("/register")
@_limiter.limit("3/minute")
async def register(request: Request, body: RegisterRequest):
    """
    Create a new user account.

    The api_key in the response is a one-time secret — store it securely.
    It will not be shown again.
    """
    client_ip = get_remote_address(request)
    try:
        result = register_user(body.username, body.password, body.email)
        log_security_event(
            "USER_REGISTERED", client_ip=client_ip, username=body.username
        )
        return result
    except ValueError as e:
        log_security_event(
            "REGISTER_FAILED",
            client_ip=client_ip,
            username=body.username,
            detail=str(e),
        )
        raise HTTPException(status_code=409, detail=str(e))


@router.post("/login")
@_limiter.limit("10/minute")
async def login(request: Request, body: LoginRequest):
    """
    Authenticate and receive a short-lived JWT bearer token.

    Returns 401 for any failure (wrong credentials, locked account) without
    revealing which condition triggered it.
    """
    client_ip = get_remote_address(request)
    result = authenticate_user(body.username, body.password, client_ip=client_ip)
    if result is None:
        log_security_event(
            "AUTH_FAILURE",
            client_ip=client_ip,
            username=body.username,
            detail="Invalid credentials or locked account",
        )
        raise HTTPException(status_code=401, detail="Invalid credentials")
    log_security_event("AUTH_SUCCESS", client_ip=client_ip, username=body.username)
    return result


@router.post("/password-reset-request")
@_limiter.limit("3/minute")
async def password_reset_request(
    request: Request,
    body: PasswordResetRequestSchema,
    background_tasks: BackgroundTasks,
):
    """
    Request a password reset token.

    Always returns HTTP 200 with a generic message regardless of whether the
    username exists — prevents user enumeration via this endpoint.

    In a production deployment the raw token should be emailed to the registered
    address. Here it is returned in the response body for development/testing.
    """
    client_ip = get_remote_address(request)
    raw_token = request_password_reset(body.username)
    if raw_token:
        user = get_user_by_username(body.username)
        if user and user.email:
            background_tasks.add_task(
                send_password_reset_email, user.email, body.username, raw_token
            )
    log_security_event(
        "PASSWORD_RESET_REQUESTED", client_ip=client_ip, username=body.username
    )
    # Return a uniform response body to prevent user enumeration.
    # Only expose the raw reset token in non-production environments.
    response: dict = {
        "detail": "If that username exists, a password-reset token has been issued."
    }
    if not _is_prod_env():
        response["_dev_token"] = raw_token
    return response


@router.post("/password-reset")
@_limiter.limit("5/minute")
async def password_reset(request: Request, body: PasswordResetSchema):
    """
    Consume a one-time password reset token and set a new password.

    The token is valid for a limited time (default 1 hour) and is invalidated
    after first use.
    """
    client_ip = get_remote_address(request)
    try:
        ok = reset_password(body.username, body.token, body.new_password)
    except ValueError as e:
        log_security_event(
            "PASSWORD_RESET_FAILED",
            client_ip=client_ip,
            username=body.username,
            detail=str(e),
        )
        raise HTTPException(status_code=422, detail=str(e))

    if not ok:
        log_security_event(
            "PASSWORD_RESET_FAILED",
            client_ip=client_ip,
            username=body.username,
            detail="Invalid or expired token",
        )
        raise HTTPException(status_code=400, detail="Invalid or expired reset token.")

    log_security_event(
        "PASSWORD_RESET_SUCCESS", client_ip=client_ip, username=body.username
    )
    return {"detail": "Password updated successfully."}


# ---------------------------------------------------------------------------
# User Profile & Owned Resource Access (IDOR Protected)
# ---------------------------------------------------------------------------


@router.get("/me")
async def get_my_profile(current_user: User = Depends(get_current_user)):
    """Return the authenticated user's profile information."""
    return {
        "id": current_user.id,
        "username": current_user.username,
        "email": current_user.email,
        "role": getattr(current_user, "role", "user"),
        "is_email_verified": current_user.is_email_verified,
        "created_at": (
            current_user.created_at.isoformat() if current_user.created_at else None
        ),
    }


@router.post("/logout")
async def logout(request: Request, current_user: User = Depends(get_current_user)):
    """Revoke the caller's Bearer JWT token."""
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        raise HTTPException(
            status_code=400, detail="Bearer JWT token required for logout."
        )
    revoked = revoke_token(auth_header[7:])
    log_security_event(
        "USER_LOGOUT",
        client_ip=get_remote_address(request),
        username=current_user.username,
    )
    return {"detail": "Logged out successfully.", "revoked": revoked}


@router.post("/api-key/rotate")
async def rotate_my_api_key(
    request: Request, current_user: User = Depends(get_current_user)
):
    """Rotate the authenticated user's API key and return the new one-time key."""
    new_key = rotate_api_key(current_user.id)
    if not new_key:
        raise HTTPException(status_code=404, detail="User not found")
    log_security_event(
        "API_KEY_ROTATED",
        client_ip=get_remote_address(request),
        username=current_user.username,
    )
    return {"username": current_user.username, "api_key": new_key}


@router.post("/verify-email-request")
@_limiter.limit("3/minute")
async def verify_email_request(
    request: Request,
    body: PasswordResetRequestSchema,
    background_tasks: BackgroundTasks,
):
    """Issue a one-time email verification token (non-enumerating)."""
    raw_token = issue_email_verification(body.username)
    if raw_token:
        user = get_user_by_username(body.username)
        if user and user.email:
            background_tasks.add_task(
                send_verification_email, user.email, body.username, raw_token
            )
    resp: dict = {
        "detail": "If that username has an email on file, a verification token has been issued."
    }
    if not _is_prod_env():
        resp["_dev_token"] = raw_token
    return resp


@router.post("/verify-email")
@_limiter.limit("5/minute")
async def verify_email(request: Request, body: EmailVerificationSchema):
    """Verify a user's email address with a one-time token."""
    ok = verify_email_token(body.username, body.token)
    if not ok:
        raise HTTPException(
            status_code=400, detail="Invalid or expired verification token."
        )
    return {"detail": "Email verified successfully."}


@router.post("/admin/retention")
async def run_retention_policy(admin_user: User = Depends(require_admin)):
    """Trigger compliance data retention cleanup (admin-only)."""
    deleted = enforce_data_retention()
    return {"status": "completed", "deleted": deleted, "actor": admin_user.username}


@router.get("/logs")
async def get_my_logs(current_user: User = Depends(get_current_user)):
    """Retrieve usage logs owned strictly by the authenticated user."""
    return get_user_logs(current_user.id)


@router.get("/logs/{log_id}")
async def get_my_log_by_id(log_id: int, current_user: User = Depends(get_current_user)):
    """
    Retrieve a specific usage log by log_id.
    Prevents IDOR by verifying ownership: log.user_id == current_user.id.
    """
    log = get_user_log_by_id(log_id, current_user.id)
    if not log:
        raise HTTPException(
            status_code=404, detail="Log entry not found or access denied"
        )
    return log


@router.get("/feedback/{feedback_id}")
async def get_my_feedback_by_id(
    feedback_id: int, current_user: User = Depends(get_current_user)
):
    """
    Retrieve a specific feedback entry by feedback_id.
    Prevents IDOR by verifying ownership: feedback.user_id == current_user.id.
    """
    fb = get_user_feedback_by_id(feedback_id, current_user.id)
    if not fb:
        raise HTTPException(
            status_code=404, detail="Feedback entry not found or access denied"
        )
    return fb


@router.delete("/feedback/{feedback_id}")
async def delete_my_feedback(
    feedback_id: int, current_user: User = Depends(get_current_user)
):
    """
    Delete a specific feedback entry by feedback_id.
    Prevents IDOR by verifying ownership: feedback.user_id == current_user.id.
    """
    deleted = delete_user_feedback(feedback_id, current_user.id)
    if not deleted:
        raise HTTPException(
            status_code=404, detail="Feedback entry not found or access denied"
        )
    return {"detail": "Feedback entry deleted successfully."}
