# PhishShield-Engine: Comprehensive Developer Guide

## Overview

This document details local setup, command-line workflows, authentication and anti-bot subsystems, forensic scanning, Docker orchestration, and testing for **PhishShield-Engine**.

---

## Installation & Build

### 1. Local Environment Setup

```bash
# Initialize Virtual Environment
python -m venv venv
venv\Scripts\activate        # Windows
# source venv/bin/activate   # macOS/Linux

# Install Dependencies
pip install -r requirements.txt

# Run Database Migrations
alembic upgrade head
```

### 2. Environment Configuration

Copy `.env.example` to `.env` and set your configuration variables:

```bash
# Generate a cryptographically strong secret for JWT signing
python -c "import secrets; print(secrets.token_hex(32))"
```

In `.env`:
```env
JWT_SECRET=<generated_secret>
JWT_EXPIRY_HOURS=1
LOGIN_MAX_ATTEMPTS=5
LOGIN_LOCKOUT_MINUTES=15
RESET_TOKEN_EXPIRY_HOURS=1
ENV=prod
```

### 3. Model Initialization

Train baseline models before first run (see [ML Training Guide](ML_TRAINING_GUIDE.md)):

```bash
# Quick-start on synthetic dataset with voting ensemble
python scripts/train_pipeline.py --generate --ensemble
```

---

## Command Reference

### I. The Management CLI (`cli/manage.py`)

| Command | Arguments | Description |
| :--- | :--- | :--- |
| `serve` | `--host <str> --port <int> --reload` | Launches the FastAPI web UI (`/`, `/dashboard`) and API server. |
| `block` | `<domain> [--reason <str>]` | Validates and adds a domain to the local threat intelligence SQLite DB. |
| `metrics` | *(None)* | Displays model metrics, threat DB counts, and feedback volume. |
| `retention` | *(None)* | Enforces data retention across `Feedback`, `UsageLog`, `RevokedToken`, and feedback CSV. |
| `retrain` | `[--threshold <int>]` | Checks watermarked feedback count via `AdaptiveLearner` and retrains if met. |
| `stream` | `[--max-messages <int>]` | Runs the Kafka `EmailStreamConsumer` loop. |

**Example Usage:**

```bash
python cli/manage.py block evil-hacker.com --reason "Active credential harvesting detected"
```

### II. The Training Pipeline (`scripts/train_pipeline.py`)

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--dataset_path` | `data/raw/emails.csv` | Path to the training dataset. |
| `--vectorizer` | `tfidf` | Algorithm: `tfidf`, `bow`, or `tfidf_char`. |
| `--sample_size` | `None` (`0` disables limit) | Sub-sample N rows (`0` keeps all rows even with `--fast`). |
| `--fast` | `False` | Sets default `sample_size=50000` (unless overridden) and skips ensemble. |
| `--tune` | `False` | Triggers `RandomizedSearchCV` hyperparameter tuning. |
| `--ensemble` | `False` | Trains `voting` or `stacking` ensemble (`ensemble_model.pkl`). |
| `--ensemble_kind` | `voting` | Choose `voting` (fast) or `stacking` (meta-learner). |
| `--generate` | `False` | Generates synthetic phishing/ham samples into `data/raw/emails.csv`. |
| `--cache_features` | `False` | Persists `Tfidf` features via `FeatureStore`. |
| `--index_vectors` | `False` | Indexes sample vectors into `VectorSearchDB` (ChromaDB). |

### III. Operational Scripts

* **`python scripts/retrain_scheduler.py`**: Background daemon monitoring the `Feedback` SQLAlchemy table (`DATABASE_URL` / `data/phishshield.db`) via `AdaptiveLearner` and triggering incremental retraining without server downtime.
* **`python scripts/chaos_monkey.py`**: Runs adversarial Unicode, obfuscation, and resilience checks against `predict_email()` and `/predict`.
* **`python scripts/backup.py`** & **`python scripts/restore_backup.py`**: Snapshots and restores `models/`, `data/threat_intel.db`, `config/`, and `experiments/`.
* **`python scripts/benchmark.py`**: Async load generator hitting `POST /predict/batch` (reads `PHISHSHIELD_API_KEY` from env).

---

## Authentication & Security Subsystems

### 1. Authentication Architecture (`src/api/auth.py` & `src/api/routers/auth.py`)

- **Password Hashing**: Uses `bcrypt.gensalt()`. Requires 8+ characters, 1+ numeric digit, and 1+ special character (128-char max).
- **Session & JWT Revocation**: Short-lived `HS256` JWTs (default 1 hour) carrying `sub`, `role`, `iat`, `exp`, and `jti`. Explicit logout (`POST /auth/logout`, Bearer JWT required) persists `jti` into `revoked_tokens`.
- **Hashed API Keys**: Registered and rotated `pse_` keys are stored as SHA-256 hashes (`api_key_hash`) plus masked display prefix (`api_key_prefix`) and verified with `hmac.compare_digest()`.
- **Brute-Force Lockout**: Atomic SQL increments on `failed_login_attempts`; 5 failures lock the account for 15 minutes (`locked_until`). Expired lockouts reset failure counts automatically.
- **Password Reset & Email Verification**: `secrets.token_urlsafe(32)` tokens stored hashed (`SHA-256`), delivered asynchronously via `BackgroundTasks` + `src/utils/mailer.py` when `SMTP_HOST` is configured. Set `REQUIRE_EMAIL_VERIFICATION=true` to gate login on verified emails.
- **IDOR & RBAC Enforcement**: Resource routes filter by `resource.user_id == current_user.id` returning `404` on unowned IDs; `POST /auth/admin/retention` requires `role == "admin"` (`403` otherwise).

### 2. Rate Limiting (`SlowAPI`)

**Auth Endpoints (per IP):**
- `POST /auth/login`: 10 requests/min
- `POST /auth/register`: 3 requests/min
- `POST /auth/password-reset-request`: 3 requests/min
- `POST /auth/password-reset`: 5 requests/min
- `POST /auth/verify-email-request`: 3 requests/min
- `POST /auth/verify-email`: 5 requests/min

**Prediction & AI Endpoints (per IP):**
- `POST /predict`: 15 requests/min
- `POST /analyze-security`: 15 requests/min
- `POST /predict/batch`: 5 requests/min *(requires authentication via Bearer JWT or `X-API-Key`)*
- `POST /export-report`: 10 requests/min
- `POST /feedback`: 10 requests/min

**Global default**: 60 requests/min per IP (shared `limiter` in `src/api/limiter.py`, optional Redis backend via `USE_REDIS_RATELIMIT=true`).

### 3. Database Schema & Migrations (`src/core/database.py`, `alembic/`)

Key tables: `users`, `usage_logs`, `feedback`, and `revoked_tokens`. Managed through Alembic revisions:
- `8eb220da558a8768_add_auth_security_fields.py`
- `106b6d4a8622aaa7_add_user_id_to_feedback.py`
- `c3f9a1b2d4e5_auth_hardening_and_revocations.py`

### 4. Abuse Protection & Anti-Bot Middleware (`src/api/app.py`)

Applied before request handlers:
- **Honeypot Header Trap**: Blocks requests with `X-Honeypot-Trap` or `X-Bot-Check` headers (`403`).
- **User-Agent Enforcement**: Blocks API requests with an empty `User-Agent` (`403`).
- **Scanner Blacklist**: Blocks 14 scanner/bot signatures (`sqlmap`, `nikto`, `nmap`, `masscan`, `gocurl`, `bytespider`, `zgrab`, `libwww-perl`, `python-urllib`, `dirbuster`, `w3af`, `acunetix`, `nessus`, `openvas`).
- **Outermost CORS**: `CORSMiddleware` wraps all inner middlewares so `403`/`429`/`OPTIONS` responses retain CORS headers (`CORS_ORIGINS`).

### 5. Forensic Intelligence & Governance (`src/security/`, `config/config.yaml`)

`calculate_security_risk` combines 10 heuristic modules (`homograph`, `mixed_script`, `brand_spoof`, `behavioral_threat`, `ip_url`, `suspicious_url`, `domain_risk`, `header_spoof`, `cyrillic_url`, and `obfuscation`) weighted via `config/config.yaml` (`high_risk: 75`, `suspicious: 30`, `retention_days: 30`).

---

## Docker Orchestration

`docker-compose.yml` provisions `api`, `worker` (ARQ), `redis`, `postgres`, `prometheus`, and `grafana` with loopback (`127.0.0.1`) port bindings and persistent `./models`, `./data`, and `./logs` mounts:

```bash
docker-compose up --build -d
```

Set `TRAIN_MODELS=false` at build time if mounting pre-trained artifacts in `models/`.

---

## Testing & Quality Assurance

```bash
# Formatting & syntax
python -m black --check src/ tests/ setup.py cli/manage.py

# Full automated test suite (174 tests)
python -m pytest -v --tb=short
```

Key test files: `test_api.py`, `test_auth_unit.py`, `test_auth_hardening.py`, `test_idor_security.py`, `test_input_validation.py`, `test_abuse_protection.py`, `test_secrets_audit.py`, `test_security_features.py`, `test_preprocessing.py`, `test_vectorizer.py`, `test_model.py`, `test_new_modules.py`, `test_remaining_modules.py`, `test_bugfixes_regression.py`, and `test_audit_fixes.py`.

---

## Maintainer

**VIPHACKER100 (Aryan Ahirwar)**  
*Cybersecurity Researcher | AI Security Lead*  
*Last Updated: 2026-12-08*
