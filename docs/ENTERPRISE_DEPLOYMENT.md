# PhishShield-Engine: Enterprise Operations Guide

This guide covers secrets management, zero-trust auth controls, HTTP security headers, audit logging, network isolation, MLOps background execution, and disaster recovery for **PhishShield-Engine**.

---

## 1. Secrets Management & Zero-Trust Auth

PhishShield isolates signing keys, SMTP credentials, and DB URLs in `src/utils/secrets.py` (`SecretsVault`).

### Secrets Vault Priority

1. **Environment Variables (Highest Priority)**: Read from process env (`JWT_SECRET`, `APP_SECRET_KEY`, `DATABASE_URL`, `SMTP_HOST`, `ALERT_WEBHOOK_URL`, etc.). Empty `JWT_SECRET` falls through cleanly to `APP_SECRET_KEY` when set.
2. **Local Fallback (`config/secrets.json`)**: Optional dev-only file (`.gitignored`, loaded with UTF-8 encoding before env overrides).

> **Production Startup Guard**: When `ENV` is `prod`, `production`, or `staging`, the application refuses to start (`RuntimeError`) if `JWT_SECRET` is missing or equals the dev placeholder (`email-classifier-dev-secret-change-in-prod`).

### Authentication Security Controls

- **Password Hashing**: `bcrypt.gensalt()` with minimum length 8, 128-char maximum, 1+ digit, and 1+ special character.
- **Short-Lived JWT Tokens & Revocation**: Signed with `HS256` (1-hour default lifetime via `JWT_EXPIRY_HOURS`), carrying `sub`, `role`, `iat`, `exp`, and `jti`. `POST /auth/logout` (requires Bearer JWT) inserts `jti` into `revoked_tokens`.
- **Brute-Force & Lockout Protection**: Atomic SQL counter updates lock accounts for 15 minutes (`LOGIN_LOCKOUT_MINUTES=15`) after 5 consecutive failures (`LOGIN_MAX_ATTEMPTS=5`) and auto-reset upon expiry.
- **User Enumeration Defense**: Constant-time dummy `bcrypt` verification on unknown users; all login failures return generic `401 Invalid credentials`.
- **API Key Hardening**: `pse_` keys are stored only as SHA-256 hashes (`api_key_hash`) plus masked display prefixes (`api_key_prefix`), verified via `hmac.compare_digest()`, and rotatable via `POST /auth/api-key/rotate`. Legacy plaintext fallback is strictly scoped to pre-migration rows (`api_key_hash IS NULL`).
- **Async Email Dispatch & Verification**: Password reset and email verification emails send via `BackgroundTasks` + `src/utils/mailer.py` (STARTTLS on port 587 or `SMTP_SSL` on port 465; no unencrypted cleartext downgrade).
- **Per-Endpoint Rate Limiting**: Shared `SlowAPI` limiter (`src/api/limiter.py`):
  - `POST /auth/login`: 10/min
  - `POST /auth/register`: 3/min
  - `POST /auth/password-reset-request` & `POST /auth/verify-email-request`: 3/min
  - `POST /auth/password-reset` & `POST /auth/verify-email`: 5/min
  - `POST /predict/batch`: 5/min (authenticated)

---

## 2. HTTPS & Security Headers Middleware

Enforced via FastAPI middleware in `src/api/app.py` (with outermost `CORSMiddleware` configured via `CORS_ORIGINS`):

- **Strict-Transport-Security (HSTS)**: `max-age=31536000; includeSubDomains; preload`
- **X-Content-Type-Options**: `nosniff`
- **X-Frame-Options**: `DENY`
- **X-XSS-Protection**: `1; mode=block`
- **Referrer-Policy**: `strict-origin-when-cross-origin`
- **Content-Security-Policy**: `default-src 'self'; script-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdn.jsdelivr.net; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:;`
- **HTTPS & Reverse Proxies**: Set `ENFORCE_HTTPS=true` or `ENABLE_HTTPS_REDIRECT=true` when `_IS_PROD` is enabled. Behind a TLS-terminating reverse proxy (Nginx/Traefik), run Uvicorn with `--proxy-headers` and adjust `--workers` as needed so `request.url.scheme` and client IPs resolve accurately. `CORSMiddleware` is registered outermost so early `403`/`429` responses retain configured CORS headers.

---

## 3. Dedicated Security Audit Logging (`logs/security_audit.log`)

Structured security audit logs are written to `logs/security_audit.log` via `security_logger` (`src/utils/logger.py`, `propagate = False`, CR/LF sanitized):

```text
[TIMESTAMP] [LEVEL] [SECURITY] EVENT=<type> IP=<ip> USER=<user> DETAIL=<detail>
```

Events include `SYSTEM_STARTUP`, `USER_REGISTERED`, `AUTH_SUCCESS`, `AUTH_FAILURE`, `ACCOUNT_LOCKED`, `PASSWORD_RESET_REQUESTED`, `PASSWORD_RESET_SUCCESS`, `RATE_LIMIT_EXCEEDED`, `BOT_ATTACK_BLOCKED`, `BOT_BLOCKED_EMPTY_UA`, `BOT_HONEYPOT_TRIGGERED`, `CLIENT_ERROR`, and `SERVER_ERROR`.

---

## 4. Database & Infrastructure Network Isolation

In `docker-compose.yml`, backing services bind to loopback only (`127.0.0.1`):
- **PostgreSQL**: `127.0.0.1:5432:5432` (with `pg_isready` healthcheck)
- **Redis**: `127.0.0.1:6379:6379`
- **Prometheus**: `127.0.0.1:9090:9090`
- **Grafana**: `127.0.0.1:3000:3000` (persisted via `grafana_data`)

Both `api` and `worker` mount `./models:/app/models` and `./logs:/app/logs`.

---

## 5. Automated Model Lifecycle (MLOps) & Background Processing

- **Background Queueing (ARQ & Redis)**: Offloads `check_drift` (20-item buffered drift detection against preprocessed baseline) and `send_security_alert` (`ALERT_WEBHOOK_URL`) to `src/core/worker.py`, with 30s ARQ cooldown and synchronous thread fallback when Redis is unavailable.
- **A/B Testing**: `src/models/ab_testing.py` supports dynamic routing when `ENABLE_AB_TEST=true`; otherwise unpinned `/predict` requests default to `best_model`.
- **Adaptive Retraining Daemon**: `scripts/retrain_scheduler.py` monitors the `Feedback` SQLAlchemy table (`DATABASE_URL` / `data/phishshield.db`) via `AdaptiveLearner`, using processed-ID watermarks (`models/adaptive_state.json`) and deduplication to prevent duplicate retraining cycles.
- **Deep Learning & Vector Search**: Optional `ealvaradob/bert-finetuned-phishing` (`DeepLearningModel`) and ChromaDB `VectorSearchDB` fallback cleanly to traditional ML + heuristic rules if heavy libraries are not installed.

---

## 6. Analytics, Explainability (XAI), & Observability

- `POST /export-report`: Compiles forensic breakdown across all 10 security rules alongside ML verdict and raw-text snapshot.
- `GET /metrics`: Prometheus endpoint via `prometheus-fastapi-instrumentator`.
- **SHAP Integration (`src/models/explainability.py`)**: Unwraps `CalibratedClassifierCV`, aggregates `VotingClassifier`/`StackingClassifier` estimators, and supports `LinearExplainer`, `TreeExplainer`, and `MultinomialNB` log-probability feature attribution.
- **Unified DB Migrations**: Managed via **Alembic** (`alembic upgrade head`).

---

## 7. Load Testing & Disaster Recovery

- `scripts/benchmark.py`: Async stress client targeting `/predict/batch` (configured via `PHISHSHIELD_API_KEY`).
- `scripts/backup.py` & `scripts/restore_backup.py`: Snapshot and restore `models/`, `data/threat_intel.db`, `config/`, and `experiments/` backups cleanly across directories.

---

**Maintainer**: VIPHACKER100 (Aryan Ahirwar)  
**Last Updated**: 2026-12-08
