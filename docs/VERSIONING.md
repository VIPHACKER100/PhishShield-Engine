# PhishShield-Engine: Versioning & Release Reference

This document tracks the application/API version, database schema revisions, runtime compatibility targets, dataset/model versioning conventions, and tagged release milestones.

---

## Current Release Overview

| Component | Version / Target | Source of Truth |
|---|---|---|
| **Package & API Version** | `3.1.0` | `setup.py` (`version="3.1.0"`), `src/api/app.py` (`FastAPI(version="3.1.0")`) |
| **Web UI Label** | `v3.1` | `src/api/templates/index.html`, `src/api/templates/dashboard.html` |
| **Python Runtime** | `>=3.11` (`3.11`, `3.12` in CI) | `setup.py`, `Dockerfile` (`python:3.11-slim`), `.github/workflows/ci.yml` |
| **Alembic Schema Head** | `c3f9a1b2d4e5` | `alembic/versions/c3f9a1b2d4e5_auth_hardening_and_revocations.py` |
| **Artifact & Schema Governance** | Registry + Dataset IDs | `models/registry/registry.json`, `data/versions/metadata.json` |

---

## Versioning Policies

### 1. Application & API Semantic Versioning (`MAJOR.MINOR.PATCH`)

- **`MAJOR`**: Breaking API schema changes, incompatible database migrations without automatic upgrade paths, or major architectural shifts.
- **`MINOR`**: Backward-compatible endpoints, new forensic detectors, security hardening additions, UI upgrades, or ML model family additions.
- **`PATCH`**: Bug fixes, regression patches, dependency alignment, test hardening, and documentation synchronization.

Whenever bumping the release version, keep these three locations synchronized:
1. `setup.py` (`version="..."`)
2. `src/api/app.py` (`FastAPI(..., version="...")`)
3. Footer strings in `src/api/templates/index.html` and `src/api/templates/dashboard.html`

---

### 2. Database Schema Migrations (`alembic/`)

Database schema evolution is tracked linearly through Alembic revisions:

| Revision ID | Down Revision | Summary |
|---|---|---|
| `8eb220da558a8768` | *(Base)* | Added user authentication & lockout columns (`email`, `is_email_verified`, `failed_login_attempts`, `locked_until`, `password_reset_token_hash`, `password_reset_expires`). |
| `106b6d4a8622aaa7` | `8eb220da558a8768` | Added `feedback.user_id` ownership column and foreign key via `op.batch_alter_table()` for SQLite compatibility. |
| `c3f9a1b2d4e5` | `106b6d4a8622aaa7` | Added `users.role`, hashed API key columns (`api_key_hash`, `api_key_prefix`), `email_verification_*` fields, and `revoked_tokens` table. |

Apply pending revisions with:

```bash
alembic upgrade head
```

---

### 3. Model Registry & Dataset Versioning

- **Model Registry (`src/models/registry.py`)**: Every model registration increments an integer version (`v1`, `v2`, ...) per model name in `models/registry/registry.json`, marking the newly saved build `active` and archiving previous active versions.
- **Dataset Versioning (`src/utils/data_versioning.py`)**: Training runs tag input datasets under `data/versions/` with `run_YYYYMMDD_HHMMSS` identifiers and SHA-256 checksums recorded in `data/versions/metadata.json`.
- **Adaptive Retraining State (`src/models/adaptive_learning.py`)**: Tracks `last_feedback_id` in `models/adaptive_state.json` to prevent reprocessing previously ingested `Feedback` rows.

---

## Core Dependency Baseline

Minimum supported versions defined across `requirements.txt` and `setup.py`:

| Category | Packages |
|---|---|
| **API & Server** | `fastapi>=0.110`, `uvicorn>=0.27`, `jinja2>=3.1`, `python-multipart>=0.0.9`, `prometheus-fastapi-instrumentator>=7.0` |
| **Security & Auth** | `PyJWT>=2.8`, `bcrypt>=4.1`, `email-validator>=2.1`, `slowapi>=0.1.9` |
| **Database & Queue** | `sqlalchemy>=2.0`, `alembic>=1.13`, `psycopg2-binary>=2.9`, `redis>=5.0`, `arq>=0.26` |
| **Core ML** | `pandas>=2.1`, `numpy>=1.26`, `scikit-learn>=1.5`, `scipy>=1.11`, `joblib>=1.3`, `lightgbm>=4.0`, `nltk>=3.8` |
| **Optional Deep ML & Integrations** | `transformers>=4.40`, `sentence-transformers>=3.0`, `chromadb>=0.5`, `shap>=0.45`, `google-api-python-client>=2.120`, `google-auth-oauthlib>=1.2`, `google-auth-httplib2>=0.2` |

---

## Release Milestones

| Version / Tag | Date | Highlights |
|---|---|---|
| **`3.1.0`** *(Current `main`)* | `2026-12-08` | Hashed `pse_` API keys + rotation, JWT `jti` revocation (`/auth/logout`), RBAC admin retention, async SMTP verification/reset mailer, hardened forensic detectors & header parser, `MultinomialNB` + ensemble SHAP attribution, watermarked adaptive learning, redesigned soot-lime Classifier (`/`) & Dashboard (`/dashboard`) templates, and 174-test verification suite. |
| **`v1.5`** | `2026-09-02` | Hardened authentication, zero-trust secrets vault, SlowAPI rate limits, anti-bot middleware, input sanitization, security audit logging, CLI/enterprise documentation, and ReDoS URL extraction hardening. |
| **`v1`** | `2026-06-22` | Initial tagged release with ensemble ML pipeline, 10 forensic security rules, FastAPI prediction/dashboard endpoints, threat intelligence DB, and Gmail integration. |

---

**Maintainer**: VIPHACKER100 (Aryan Ahirwar)  
**Last Updated**: 2026-12-08
