# PhishShield-Engine

> **Version**: `3.1.0` | **Python**: `>=3.11` | **Alembic Head**: `c3f9a1b2d4e5` ([Version & Release Info](docs/VERSIONING.md))

**PhishShield-Engine** is an AI-powered email security platform designed to detect spam, phishing attacks, malicious URLs, homograph spoofing, and identity impersonation using machine learning, zero-trust authentication, multi-layer forensic heuristics, and strict input sanitization.

---

## Key Technical Features

### Core Security Intelligence

- **Phishing & Behavioral Detection**: Identifies credential theft, urgency triggers, reward bait, and BEC fraud patterns ([src/security/text_behavior.py](src/security/text_behavior.py)).
- **Obfuscation Defense**: Detects zero-width Unicode markers and character-repetition evasion tricks ([src/security/obfuscation_detector.py](src/security/obfuscation_detector.py)).
- **Homograph & Mixed-Script Protection**: Identifies IDN lookalike domains, punycode (`xn--`) spoofing, Cyrillic hostnames, and intra-token mixed scripts ([src/security/homograph_detector.py](src/security/homograph_detector.py), [src/security/script_detector.py](src/security/script_detector.py)).
- **Brand Spoof Protection**: Protects major brands (`paypal`, `google`, `microsoft`, `amazon`, `apple`, `netflix`, `binance`, `metamask`) via Levenshtein similarity, subdomain abuse checks, and suspicious TLD scoring ([src/security/brand_spoof_detector.py](src/security/brand_spoof_detector.py)).
- **Header & Threat Graph Forensics**: Validates SPF/DKIM/DMARC `Authentication-Results`, sender vs `Return-Path`/`Reply-To` mismatches, private-IP mail relays, and infrastructure clusters ([src/security/header_analyzer.py](src/security/header_analyzer.py), [src/security/domain_graph.py](src/security/domain_graph.py)).

### Hardened Authentication, Zero-Trust & Input Sanitization

- **Input Validation & Sanitization (`src/utils/sanitizer.py`)**: Null-byte stripping, ASCII control-character removal, HTML tag escaping (`html.escape`), and regex constraints on usernames (`^[a-zA-Z0-9_-]{3,50}$`), domains (with punycode support), tokens, and model allowlists.
- **Bcrypt DoS Defense**: 128-character cap on all password fields to prevent CPU denial-of-service.
- **Secure Password Hashing**: `bcrypt` work-factor salting enforcing 8+ characters with digit and special-character requirements.
- **Short-Lived JWTs & Token Revocation**: Signed via `PyJWT` (`HS256`, 1-hour expiration, `sub`, `role`, `iat`, `exp`, `jti`), with explicit server-side revocation via `POST /auth/logout` (`revoked_tokens` table).
- **Hashed API Keys & Rotation**: `pse_` API keys stored as SHA-256 digests (`api_key_hash` + `api_key_prefix`), compared in constant time via `hmac.compare_digest()`, and rotatable via `POST /auth/api-key/rotate`.
- **RBAC, Verification & Mailer**: Role-based access control (`require_admin` on `POST /auth/admin/retention`), optional email verification (`REQUIRE_EMAIL_VERIFICATION`), and async SMTP dispatch (`src/utils/mailer.py`).
- **Brute-Force & Abuse Protection**: Atomic lockout counter (`LOGIN_MAX_ATTEMPTS=5`, `LOGIN_LOCKOUT_MINUTES=15`), dummy `bcrypt` checks preventing user enumeration, SlowAPI per-endpoint rate limiting, empty `User-Agent` enforcement, 14-tool scanner blacklist, and honeypot traps (`X-Honeypot-Trap`, `bot_trap`).
- **Production Secrets Vault**: Env-first secret resolution (`src/utils/secrets.py`) with startup guards rejecting weak/missing `JWT_SECRET` when `ENV` is `prod`, `production`, or `staging`.

### Machine Learning, Explainability & Web UI

- **Ensemble Intelligence**: Supports Naive Bayes, Logistic Regression, calibrated SVM, Random Forest, HistGradientBoosting, LightGBM, and Voting/Stacking ensembles (`ensemble_model.pkl`) with mtime-aware hot reload caching.
- **Deep Learning & Vector Search**: Optional HuggingFace Transformer (`ealvaradob/bert-finetuned-phishing`) and ChromaDB (`SentenceTransformer`) semantic similarity lookup with graceful fallback to ML + rules when optional packages are absent.
- **Explainable AI (XAI)**: Token-level importance via SHAP (`LinearExplainer`, `TreeExplainer`) and `MultinomialNB` log-probability feature attribution ([src/models/explainability.py](src/models/explainability.py)).
- **Adaptive Learning & Drift Monitoring**: Watermarked incremental retraining (`AdaptiveLearner`), buffered drift checks (`DriftMonitor`), and `0–100` heuristic risk scoring ([config/config.yaml](config/config.yaml)).
- **Web Interface**: Analyst classifier console at `/` (10-flag forensic telemetry grid, header drawer, explainability, and live feedback) and model performance dashboard at `/dashboard` (`Chart.js`).

### Operations & Scalability

- **Docker Orchestration**: Multi-service `docker-compose.yml` running `api`, `worker` (ARQ), `redis`, `postgres`, `prometheus`, and `grafana` with loopback port bindings (`127.0.0.1`).
- **Database Migrations**: SQLAlchemy ORM models versioned via Alembic (`alembic/versions/`).
- **Observability & Streaming**: `/metrics` Prometheus instrumentation, `logs/security_audit.log`, `logs/compliance.log`, Kafka stream consumer ([src/stream/consumer.py](src/stream/consumer.py)), and optional Gmail OAuth2 inbox scanner ([docs/GMAIL_INTEGRATION.md](docs/GMAIL_INTEGRATION.md)).

---

## Documentation Index

- [API Documentation](docs/API_DOCUMENTATION.md) — Endpoints, authentication headers, schemas, rate limits, and error codes.
- [System Architecture](docs/ARCHITECTURE.md) — Pipeline diagram, auth controls, forensic layers, and MLOps components.
- [Input Validation & Sanitization](docs/INPUT_VALIDATION_AND_SANITIZATION.md) — Sanitizer rules, Pydantic field validators, and SQL parameterization.
- [Security Audit & Compliance](docs/SECURITY_AUDIT_AND_COMPLIANCE.md) — Security controls matrix, audit log format, and retention policies.
- [Enterprise Deployment Guide](docs/ENTERPRISE_DEPLOYMENT.md) — HTTPS, secrets management, Docker loopback isolation, and disaster recovery.
- [Developer Guide](docs/developer_guide.md) — Local environment setup, CLI/pipeline commands, and test suites.
- [ML Training Guide](docs/ML_TRAINING_GUIDE.md) — Dataset loading, vectorizers, hyperparameter tuning, and ensemble training.
- [Security Flags Reference](docs/SECURITY_FLAGS.md) — Detailed breakdown of the 10 forensic security flags.
- [CLI Reference](docs/CLI_REFERENCE.md) — Commands for `cli/manage.py` and `scripts/`.
- [Gmail Integration Guide](docs/GMAIL_INTEGRATION.md) — Setup and OAuth2 configuration for Gmail inbox scanning.
- [Versioning & Release Reference](docs/VERSIONING.md) — App/API version (`3.1.0`), Alembic revision history, dependency baseline, and release milestones.
- [Contributing Guidelines](docs/CONTRIBUTING.md) — Coding standards, formatting (`black`), testing, and PR workflow.

---

## Quick Start

### 1. Installation

```bash
git clone https://github.com/VIPHACKER100/PhishShield-Engine.git
cd PhishShield-Engine

python -m venv venv
venv\Scripts\activate      # Windows
# source venv/bin/activate # Linux/macOS

pip install -r requirements.txt
alembic upgrade head
```

### 2. Train Baseline Models (First Run)

```bash
python scripts/train_pipeline.py --generate --ensemble
```

### 3. Run the Server

```bash
python cli/manage.py serve --port 8000
```

- **Classifier UI**: [http://127.0.0.1:8000/](http://127.0.0.1:8000/)
- **Analytics Dashboard**: [http://127.0.0.1:8000/dashboard](http://127.0.0.1:8000/dashboard)
- **OpenAPI Docs**: [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)

### 4. Run Tests & Formatting Checks

```bash
python -m black --check src/ tests/ setup.py cli/manage.py
python -m pytest -v --tb=short
```

> Verified full suite status: **174 passed** via `python -m pytest -v --tb=short`.

---

## Maintainer

**VIPHACKER100 (Aryan Ahirwar)**  
*Cybersecurity Researcher | AI Security Lead*  
*Last Updated: 2026-12-08*
