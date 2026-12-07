"""
Gmail Integration — Automated inbox scanning and threat response (Phase 83).
Uses Google API to fetch and analyze emails directly.
"""

import os.path
import base64
from src.models.predict import predict_email
from src.security.alerts import trigger_security_alert
from src.utils.logger import logger

try:
    from google.auth.transport.requests import Request
    from google.oauth2.credentials import Credentials
    from google_auth_oauthlib.flow import InstalledAppFlow
    from googleapiclient.discovery import build

    _GOOGLE_AVAILABLE = True
except ImportError:
    Request = None
    Credentials = None
    InstalledAppFlow = None
    build = None
    _GOOGLE_AVAILABLE = False

# Required scopes for reading and modifying labels
SCOPES = ["https://www.googleapis.com/auth/gmail.modify"]


class GmailScanner:
    def __init__(self, credentials_path: str = "config/credentials.json"):
        self.creds = None
        self.service = None
        self.creds_path = credentials_path
        self._authenticate()

    def _authenticate(self):
        """Standard Google OAuth2 flow."""
        if not _GOOGLE_AVAILABLE:
            logger.warning(
                "Google API client libraries not installed. Running in MOCK MODE."
            )
            return
        if os.path.exists("token.json"):
            self.creds = Credentials.from_authorized_user_file("token.json", SCOPES)

        if not self.creds or not self.creds.valid:
            if self.creds and self.creds.expired and self.creds.refresh_token:
                self.creds.refresh(Request())
            else:
                if not os.path.exists(self.creds_path):
                    logger.warning(
                        "Gmail credentials.json missing. Running in MOCK MODE."
                    )
                    return
                flow = InstalledAppFlow.from_client_secrets_file(
                    self.creds_path, SCOPES
                )
                self.creds = flow.run_local_server(port=0)

            with open("token.json", "w") as token:
                token.write(self.creds.to_json())

        self.service = build("gmail", "v1", credentials=self.creds)

    def _decode_b64url(self, data: str) -> str:
        padded = data + "=" * (-len(data) % 4)
        return base64.urlsafe_b64decode(padded).decode("utf-8", errors="replace")

    def _extract_body(self, payload: dict) -> str:
        """Recursively extract text/plain body (falling back to text/html only if no plain text)."""
        if payload.get("filename"):
            return ""
        mime_type = payload.get("mimeType", "")
        body_data = payload.get("body", {}).get("data")
        if body_data and mime_type == "text/plain":
            return self._decode_b64url(body_data)

        parts = payload.get("parts", [])
        if parts:
            plain_chunks = []
            html_chunks = []
            for part in parts:
                if part.get("filename"):
                    continue
                part_mime = part.get("mimeType", "")
                if part_mime == "text/html":
                    d = part.get("body", {}).get("data")
                    if d:
                        html_chunks.append(self._decode_b64url(d))
                else:
                    extracted = self._extract_body(part)
                    if extracted:
                        plain_chunks.append(extracted)
            if plain_chunks:
                return "\n".join(plain_chunks)
            if html_chunks:
                return "\n".join(html_chunks)

        if body_data:
            return self._decode_b64url(body_data)
        return ""

    def _extract_raw_headers(self, payload: dict) -> str:
        headers = payload.get("headers", [])
        return "\n".join(
            f"{h.get('name', '')}: {h.get('value', '')}"
            for h in headers
            if h.get("name")
        )

    def scan_inbox(self, max_results: int = 10):
        """Fetch latest emails, classify them, and label threats."""
        if not self.service:
            print("[MOCK] Scanning simulated inbox... No threats found.")
            return

        try:
            results = (
                self.service.users()
                .messages()
                .list(userId="me", labelIds=["INBOX"], maxResults=max_results)
                .execute()
            )
            messages = results.get("messages", [])

            for msg_meta in messages:
                try:
                    msg = (
                        self.service.users()
                        .messages()
                        .get(userId="me", id=msg_meta["id"], format="full")
                        .execute()
                    )
                    payload = msg.get("payload", {})
                    body = self._extract_body(payload)
                    if not body.strip():
                        continue
                    raw_headers = self._extract_raw_headers(payload)

                    res = predict_email(body, raw_headers=raw_headers)

                    if (
                        res["prediction"] == "spam"
                        or res.get("security_risk_score", 0) >= 75
                    ):
                        logger.warning(
                            "Threat Found in Gmail: %s (Risk: %d)",
                            msg_meta["id"],
                            res["security_risk_score"],
                        )
                        trigger_security_alert("Gmail Threat Detection", res)
                        self._mark_as_threat(msg_meta["id"])
                except Exception as msg_err:
                    logger.error(
                        "Failed to process Gmail message %s: %s",
                        msg_meta.get("id"),
                        msg_err,
                    )

        except Exception as e:
            logger.error("Gmail Scan Error: %s", e)

    def _mark_as_threat(self, msg_id: str):
        """Move email to Spam / remove INBOX label."""
        logger.info("Flagging Gmail message %s as SPAM.", msg_id)
        if self.service:
            self.service.users().messages().batchModify(
                userId="me",
                body={
                    "ids": [msg_id],
                    "addLabelIds": ["SPAM"],
                    "removeLabelIds": ["INBOX"],
                },
            ).execute()


if __name__ == "__main__":
    scanner = GmailScanner()
    scanner.scan_inbox()
