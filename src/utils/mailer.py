"""
Mailer Utility — Optional SMTP delivery for password resets and email verification.

Reads SMTP settings from SecretsVault / environment variables:
  SMTP_HOST, SMTP_PORT (default 587), SMTP_USER, SMTP_PASSWORD, SMTP_FROM
"""

import smtplib
from email.message import EmailMessage

from src.utils.logger import logger
from src.utils.secrets import vault


def is_smtp_configured() -> bool:
    """Return True if an SMTP host is configured."""
    return bool(vault.get("SMTP_HOST"))


def send_email(to_email: str, subject: str, body: str) -> bool:
    """
    Send an email via SMTP when configured.

    Returns True if delivered, False if skipped (unconfigured) or failed.
    """
    host = vault.get("SMTP_HOST")
    if not host:
        logger.debug("SMTP_HOST not set; skipping email delivery to %s.", to_email)
        return False

    try:
        port = int(vault.get("SMTP_PORT", "587"))
        user = vault.get("SMTP_USER")
        password = vault.get("SMTP_PASSWORD")
        sender = vault.get("SMTP_FROM") or user or "noreply@phishshield.local"

        msg = EmailMessage()
        msg["From"] = sender
        msg["To"] = to_email
        msg["Subject"] = subject
        msg.set_content(body)

        if port == 465:
            with smtplib.SMTP_SSL(host, port, timeout=10) as server:
                if user and password:
                    server.login(user, password)
                server.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=10) as server:
                server.ehlo()
                if port in (587, 25):
                    server.starttls()
                    server.ehlo()
                if user and password:
                    server.login(user, password)
                server.send_message(msg)
        logger.info("Sent email '%s' to %s.", subject, to_email)
        return True
    except Exception as exc:
        logger.error("Failed to send email to %s: %s", to_email, exc)
        return False


def send_password_reset_email(to_email: str, username: str, raw_token: str) -> bool:
    """Dispatch a one-time password reset token email."""
    subject = "PhishShield Engine — Password Reset Request"
    body = (
        f"Hello {username},\n\n"
        f"Use the following one-time token to reset your password:\n\n"
        f"  {raw_token}\n\n"
        "If you did not request this reset, you can safely ignore this message."
    )
    return send_email(to_email, subject, body)


def send_verification_email(to_email: str, username: str, raw_token: str) -> bool:
    """Dispatch an email-verification token email."""
    subject = "PhishShield Engine — Verify Your Email"
    body = (
        f"Hello {username},\n\n"
        f"Use the following token to verify your email address:\n\n"
        f"  {raw_token}\n"
    )
    return send_email(to_email, subject, body)
