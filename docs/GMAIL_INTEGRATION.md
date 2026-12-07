# Gmail Integration Guide

PhishShield-Engine includes native integration for scanning a Gmail inbox using the official Google Gmail API, classifying message text and raw email headers, triggering security alerts, and relabeling detected threats.

## Setup Instructions

### 1. Create a Google Cloud Project

1. Open the [Google Cloud Console](https://console.cloud.google.com/).
2. Click **Select a project** > **New Project** and create a project (e.g., `PhishShield-Gmail-Scanner`).
3. Navigate to **APIs & Services** > **Library**, search for **Gmail API**, and click **Enable**.

### 2. Configure the OAuth Consent Screen

1. Go to **APIs & Services** > **OAuth consent screen**.
2. Choose **External** (unless running under a Google Workspace org) and click **Create**.
3. Fill in application name, support email, and developer contact.
4. Add the Gmail scope `https://www.googleapis.com/auth/gmail.modify`.
5. Add your inbox email under **Test users**, then save.

### 3. Generate Desktop OAuth Credentials

1. Go to **APIs & Services** > **Credentials** > **Create Credentials** > **OAuth client ID**.
2. Select **Desktop app**, create the client, and download the JSON file.

### 4. Place Credentials in `config/`

Rename the downloaded file to `credentials.json` and move it to `config/credentials.json`:

```text
PhishShield-Engine/
├── config/
│   ├── config.yaml
│   └── credentials.json
```

Optional dependencies (`google-api-python-client`, `google-auth-oauthlib`, `google-auth-httplib2`) are required when running against the live Gmail API; if omitted, importing `src/integrations/gmail_client.py` safely falls back to a local mock/no-op mode.

### 5. Authenticate Your Inbox (First Run)

```bash
python -m src.integrations.gmail_client
```

Complete the OAuth flow in your browser; `token.json` will be stored locally in the working directory for subsequent refreshable runs.

### 6. Automated Threat Handling

`GmailScanner.scan_inbox(max_results=10)` inspects recent `INBOX` messages by:
- Extracting non-attachment `text/plain` bodies (falling back to `text/html` cleanly) and decoding base64url payloads safely.
- Extracting raw SMTP headers (`From`, `Return-Path`, `Received`, `Authentication-Results`, etc.) and passing both body and headers to `predict_email(body, raw_headers=raw_headers)`.
- Flagging any message where `res["prediction"] == "spam"` or `res.get("security_risk_score", 0) >= 75`, firing `trigger_security_alert("Gmail Threat Detection", res)`, and calling `_mark_as_threat(msg_id)` (adds `SPAM`, removes `INBOX`).

---

**Maintainer**: VIPHACKER100 (Aryan Ahirwar)  
**Last Updated**: 2026-12-08
