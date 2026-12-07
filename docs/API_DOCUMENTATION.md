# PhishShield-Engine: API Documentation

> **API Version**: `3.1.0` · See [Versioning & Release Reference](VERSIONING.md) for schema and release details.

Welcome to the **PhishShield-Engine** API reference. This platform provides a suite of RESTful endpoints for email security, phishing intelligence, and model management.

---

## Authentication & Identity

Users must register and login to receive a **JSON Web Token (JWT)**, which must be provided in the `Authorization` header for all protected endpoints.

### Security Controls

| Control | Detail |
|---------|--------|
| Password hashing | bcrypt with auto work-factor (`gensalt()`) |
| Bcrypt DoS protection | Password length capped at **128 characters** |
| Username regex | Strict pattern `^[a-zA-Z0-9_-]{3,50}$` (alphanumeric, hyphens, underscores only) |
| Text sanitization | Null bytes (`\0`) stripped; HTML tags escaped (`html.escape`) to eliminate XSS |
| JWT lifetime | **1 hour** (configurable via `JWT_EXPIRY_HOURS`) |
| JWT claims | `sub`, `role`, `iat`, `exp`, `jti` (unique revocable ID per token) |
| Account lockout | After **5** consecutive failures, locked for **15 minutes** |
| Rate limit — login | **10 requests / minute** per IP |
| Rate limit — register | **3 requests / minute** per IP |
| Rate limit — reset | **3 requests / minute** per IP |
| User enumeration | All auth failure responses are identical — no distinction between "wrong password" and "no such user" |
| API key storage & comparison | SHA-256 hashed (`api_key_hash` + `api_key_prefix`) compared in constant time via `hmac.compare_digest()` |
| Bot detection | Empty `User-Agent` blocked on all API routes; malicious scanners blacklisted |
| Honeypot traps | Hidden `bot_trap` field in request payloads; populated values → HTTP 422 |

---

### 1. User Registration

- **URL**: `POST /auth/register`
- **Rate limit**: 3 / minute per IP
- **Payload**:

```json
{
  "username": "alice",
  "password": "Secure@Pass1!",
  "email": "alice@example.com"
}
```

**Password policy** (enforced server-side):
- Minimum **8 characters**
- At least **one digit**
- At least **one special character** (`!@#$%^&*` etc.)

**Response** (`200 OK`):

```json
{
  "username": "alice",
  "api_key": "pse_<48-char hex>"
}
```

> ⚠️ The `api_key` is returned **once only** at registration. Store it securely — it cannot be retrieved again.

---

### 2. User Login

- **URL**: `POST /auth/login`
- **Rate limit**: 10 / minute per IP
- **Payload**:

```json
{ "username": "alice", "password": "Secure@Pass1!" }
```

- **Response** (`200 OK`):

```json
{
  "token": "<JWT>",
  "username": "alice",
  "expires_in": 3600
}
```

- **Failure** (`401 Unauthorized`): Returns `"Invalid credentials"` for wrong password, unknown user, **or** locked account — no distinction is made.

---

### 3. Password Reset — Request Token

- **URL**: `POST /auth/password-reset-request`
- **Rate limit**: 3 / minute per IP
- **Payload**: `{ "username": "alice" }`
- **Response** (`200 OK`, always — even if username does not exist):

```json
{
  "detail": "If that username exists, a password-reset token has been issued.",
  "_dev_token": "<raw token>"
}
```

> `_dev_token` is automatically omitted when `ENV` is `prod`, `production`, or `staging`, and tokens are dispatched asynchronously via SMTP (`BackgroundTasks`) when `SMTP_HOST` is configured.

Token properties:
- Generated with `secrets.token_urlsafe(32)` (256-bit entropy)
- Valid for **1 hour** (configurable via `RESET_TOKEN_EXPIRY_HOURS`)
- SHA-256 hash stored in DB — raw token is never persisted
- **Single-use**: invalidated immediately after first successful `password-reset`

---

### 4. Password Reset — Consume Token

- **URL**: `POST /auth/password-reset`
- **Rate limit**: 5 / minute per IP
- **Payload**:

```json
{
  "username": "alice",
  "token": "<raw token from email>",
  "new_password": "NewSecure@Pass2!"
}
```

- **Response** (`200 OK`): `{ "detail": "Password updated successfully." }`
- **Failure** (`400`): `{ "detail": "Invalid or expired reset token." }`

---

### 5. User Profile & Owned Resource Access (IDOR Protected)

The following endpoints allow authenticated users to view and manage their own resources. Every query strictly verifies that `resource.user_id == current_user.id`. Access attempts on another user's resources return `404 Not Found` (preventing IDOR attacks).

#### Profile Info
- **URL**: `GET /auth/me`
- **Auth**: Required (`Bearer <JWT>` or `X-API-Key`)
- **Response** (`200 OK`):
  ```json
  {
    "id": 1,
    "username": "alice",
    "email": "alice@example.com",
    "is_email_verified": false,
    "created_at": "2026-09-02T18:00:00+00:00"
  }
  ```

#### Usage Logs (Owned)
- **URL**: `GET /auth/logs`
- **Auth**: Required (`Bearer <JWT>` or `X-API-Key`)
- **Response** (`200 OK`): List of usage log entries belonging to the authenticated user.

#### Specific Usage Log (IDOR Protected)
- **URL**: `GET /auth/logs/{log_id}`
- **Auth**: Required (`Bearer <JWT>` or `X-API-Key`)
- **Response**: `200 OK` if owned by user; `404 Not Found` if not owned or missing.

#### Specific Feedback Entry (IDOR Protected)
- **URL**: `GET /auth/feedback/{feedback_id}`
- **Auth**: Required (`Bearer <JWT>` or `X-API-Key`)
- **Response**: `200 OK` if owned by user; `404 Not Found` if not owned or missing.

#### Delete Feedback Entry (IDOR Protected)
- **URL**: `DELETE /auth/feedback/{feedback_id}`
- **Auth**: Required (`Bearer <JWT>` or `X-API-Key`)
- **Response**: `200 OK` if owned by user; `404 Not Found` if not owned or missing.

#### Logout (JWT Revocation)
- **URL**: `POST /auth/logout`
- **Auth**: Required (`Bearer <JWT>`)
- **Response**: `{ "detail": "Logged out successfully.", "revoked": true }` (records `jti` in `revoked_tokens`).

#### Rotate API Key
- **URL**: `POST /auth/api-key/rotate`
- **Auth**: Required (`Bearer <JWT>` or `X-API-Key`)
- **Response**: `{ "username": "alice", "api_key": "pse_<new 48-char hex>" }`.

#### Email Verification
- `POST /auth/verify-email-request` (`3 / minute`, `{ "username": "alice" }`) — issues verification token (emailed when `SMTP_HOST` is configured).
- `POST /auth/verify-email` (`5 / minute`, `{ "username": "alice", "token": "..." }`) — marks `is_email_verified = true`.

#### Compliance Retention (Admin Only)
- **URL**: `POST /auth/admin/retention`
- **Auth**: Required (`role == "admin"`, returns `403` otherwise)
- **Response**: `{ "status": "completed", "deleted": { "feedback_deleted": 0, "usage_logs_deleted": 0 }, "actor": "<admin>" }`.

---

### Authentication Headers

For protected endpoints, provide credentials using **one** of:

```
Authorization: Bearer <JWT token>
X-API-Key: pse_<api key>
```

---

## Abuse Protection & Anti-Bot Controls

All API endpoints are protected by multi-layer abuse controls applied at the middleware level (`src/api/app.py`).

### Per-IP Rate Limits

| Endpoint | Limit |
|---|---|
| `POST /predict` | 15 / minute |
| `POST /analyze-security` | 15 / minute |
| `POST /predict/batch` | 5 / minute |
| `POST /export-report` | 10 / minute |
| `POST /feedback` | 10 / minute |
| `POST /auth/login` | 10 / minute |
| `POST /auth/register` | 3 / minute |
| `POST /auth/password-reset-request` | 3 / minute |
| `POST /auth/password-reset` | 5 / minute |
| `POST /auth/verify-email-request` | 3 / minute |
| `POST /auth/verify-email` | 5 / minute |
| **Global default** | 60 / minute |

Exceeded limits return **HTTP 429** with `{ "detail": "Rate limit exceeded. Please slow down your requests." }` and are logged to `logs/security_audit.log`.

### Anti-Bot Middleware

Every request to API paths (`/predict`, `/auth/*`, `/analyze-security`, `/export-report`, `/feedback`) passes through `anti_bot_middleware`:

1. **Honeypot Header Check** — Requests containing `X-Honeypot-Trap` or `X-Bot-Check` headers are immediately rejected (HTTP 403). Bots that blindly populate all available headers trigger this trap.
2. **User-Agent Enforcement** — Requests with an empty or missing `User-Agent` header are rejected (HTTP 403).
3. **Scanner Blacklist** — Requests from 14 known exploit and scraper tools are blocked (HTTP 403): `sqlmap`, `nikto`, `nmap`, `masscan`, `gocurl`, `bytespider`, `zgrab`, `libwww-perl`, `python-urllib`, `dirbuster`, `w3af`, `acunetix`, `nessus`, `openvas`.

All blocked requests log a `BOT_ATTACK_BLOCKED`, `SCRAPER_BLOCKED`, or `BOT_HONEYPOT_TRIGGERED` event to `logs/security_audit.log`.

### Honeypot Payload Fields

`PredictRequest` and `RegisterRequest` include a hidden `bot_trap` field that **must always be empty or absent**. Automated scripts that populate all fields will fail schema validation:

```json
// ✅ Legitimate request — bot_trap absent or empty
{ "text": "Email content here" }

// ❌ Bot request — bot_trap populated → HTTP 422
{ "text": "Email content here", "bot_trap": "auto-filled" }
```

---

## Core Security Endpoints

### 5. Unified Prediction

Calculates both ML probability and heuristic security risk.

- **URL**: `POST /predict`
- **Payload**:

```json
{
  "text": "Your account has been compromised. Log in here: http://192.168.1.1",
  "headers": "From: amazon-security@attacker.com\nReturn-Path: evil@hacker.io",
  "model": "ensemble"
}
```

### 6. Detailed Security Analysis

Deep forensic analysis without ML overhead.

- **URL**: `POST /analyze-security`
- **Payload**: `{ "text": "...", "headers": "..." }`
- **Response**: Detailed JSON including `risk_score`, `risk_level`, and specific `security_flags` (10 flags).

### 7. Batch Analysis

Process up to **50 emails** in a single request (capped to prevent bulk data scraping).

- **URL**: `POST /predict/batch`
- **Rate limit**: **5 / minute** per IP
- **Auth required**: Bearer token or X-API-Key
- **Payload**: `{ "emails": ["text1", "text2"...], "model_name": "svm" }`

---

## Intelligence & Reporting

### 8. Analytics

Retrieve current performance metrics for all registered models.

- **URL**: `GET /analytics`

### 9. Feedback Loop

Submit ground-truth corrections to trigger automated retraining.

- **URL**: `POST /feedback`
- **Payload**:

```json
{
  "email_text": "...",
  "predicted_label": "ham",
  "correct_label": "spam",
  "model_used": "naive_bayes"
}
```

### 10. Export Security Report

Full forensic breakdown of an email's threat indicators.

- **URL**: `POST /export-report`
- **Payload**: `{ "text": "...", "headers": "..." }`
- **Response**: Full JSON forensic mapping with timestamps, extracted URLs, and risk breakdown.

### 11. A/B Testing Analytics

- **URL**: `GET /ab/summary`
- **Notes**: Active traffic splitting is gated behind `ENABLE_AB_TEST=true` (when disabled, unpinned predictions default to `best_model`).
- **Response**:

```json
{
  "total_predictions": 22,
  "per_variant": {
    "naive_bayes": { "total": 10, "spam": 5, "ham": 5, "avg_confidence": 0.91 },
    "svm": { "total": 12, "spam": 6, "ham": 6, "avg_confidence": 0.94 }
  }
}
```

---

## Utility Endpoints

### 12. Health Checks & Observability

- `GET /health` — Core system status.
- `GET /health/ready` — Checks model readiness and DB connections.
- `GET /metrics` — **Prometheus** metrics endpoint (request counts, latency histograms).

### 13. Interactive Documentation

- `GET /docs` — Swagger UI for interactive testing.
- `GET /redoc` — ReDoc clean documentation view.

---

## Error Reference

| HTTP Code | Meaning |
|-----------|---------|
| `400` | Invalid/expired reset or verification token, unsupported model alias, or `/auth/logout` without Bearer JWT |
| `401` | Invalid credentials, locked account, or revoked/invalid token |
| `403` | Bot detected (empty User-Agent, blacklisted scanner, honeypot header) or missing admin role on `/auth/admin/retention` |
| `409` | Username or email already exists |
| `422` | Validation error (password policy, empty after sanitization, field length, `bot_trap` populated, etc.) |
| `429` | Rate limit exceeded — slow down requests |
| `503` | Models not yet trained / service not ready |

---

**Last Updated**: 2026-12-08
