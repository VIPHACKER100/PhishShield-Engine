# PhishShield-Engine: Security Audit & Compliance Architecture

## Executive Summary

**PhishShield-Engine** implements layered application, transport, authentication, and data-governance controls backed by structured audit logging (`logs/security_audit.log`) and automated retention enforcement (`logs/compliance.log`).

---

## 1. Security Architecture & Controls Matrix

| Security Layer | Implementation Details | Target Vulnerability / Threat |
|---|---|---|
| **Password Hashing** | `bcrypt.gensalt()` requiring 8+ chars (1+ digit, 1+ special char) | Weak passwords, rainbow-table exposure |
| **Bcrypt DoS Protection** | 128-character limit enforced on all password inputs | CPU exhaustion via oversized passwords |
| **Session & Revocation** | Short-lived HS256 JWTs (`sub`, `role`, `iat`, `exp`, `jti`, 1h default) + DB revocation via `POST /auth/logout` | Stolen token replay, post-logout session reuse |
| **Account Lockout** | Atomic SQL failure increments locking accounts for 15 min after 5 bad logins; expired lockouts auto-reset | Brute-force credential stuffing |
| **Enumeration Protection** | Constant-time dummy `bcrypt` verification on unknown usernames; generic `401 Invalid credentials` | Account enumeration timing attacks |
| **Hashed API Keys** | `pse_` API keys stored as SHA-256 hashes (`api_key_hash`) + masked prefix, verified via `hmac.compare_digest()` | DB leak credential exposure, timing oracles |
| **IDOR & RBAC Defense** | Resource queries enforce `user_id == current_user.id` (`404` on mismatch); `require_admin` gates `POST /auth/admin/retention` | Horizontal & vertical privilege escalation |
| **Rate Limiting** | Shared SlowAPI limiter (`10/min` login, `3/min` register/reset-req, `15/min` predict, `5/min` batch, `60/min` default) | API abuse, credential spraying, scraping |
| **Anti-Bot & CORS Order** | Empty `User-Agent` block, 14-tool scanner blacklist, honeypot header/payload traps, outermost `CORSMiddleware` | Automated scanners, missing CORS headers on `403`/`429` |
| **Deployment Security** | HSTS, CSP, `X-Frame-Options: DENY`, `nosniff`, `127.0.0.1` loopback PostgreSQL/Redis bindings | Clickjacking, XSS, exposed internal services |
| **Input Sanitization** | Null-byte/control stripping, `html.escape`, empty-after-sanitization rejection, strict domain/username regex & model allowlists | Stored/Reflected XSS, SQLi, path traversal |
| **Zero-Trust Secrets** | Env-first `SecretsVault` rejecting missing/default `JWT_SECRET` when `ENV` is `prod`, `production`, or `staging` | Hardcoded secret leaks |

---

## 2. Structured Security Audit Log Standard (`logs/security_audit.log`)

Audit events write to `logs/security_audit.log` via `security_logger` (`src/utils/logger.py`, `propagate = False`, CR/LF sanitized, rotating 10MB files):

```text
[TIMESTAMP] [LEVEL] [SECURITY] EVENT=<type> IP=<ip> USER=<user> DETAIL=<detail>
```

### Tracked Event Types

| Event Name | Trigger Condition | Severity |
|---|---|---|
| `SYSTEM_STARTUP` | Application startup initialization | INFO |
| `USER_REGISTERED` | Successful account creation | INFO |
| `AUTH_SUCCESS` | Successful login authentication | INFO |
| `AUTH_FAILURE` | Wrong credentials or locked account attempt | WARNING |
| `ACCOUNT_LOCKED` | Account locked after max failed attempts | WARNING |
| `PASSWORD_RESET_REQUESTED` / `PASSWORD_RESET_SUCCESS` | Reset token issued / consumed | INFO |
| `RATE_LIMIT_EXCEEDED` | Endpoint rate limit exceeded | WARNING |
| `BOT_ATTACK_BLOCKED` / `BOT_BLOCKED_EMPTY_UA` / `BOT_HONEYPOT_TRIGGERED` | Anti-bot middleware block | WARNING |
| `CLIENT_ERROR` / `SERVER_ERROR` | 4xx / 5xx HTTP anomalies | INFO / WARNING / ERROR |

---

## 3. Compliance, Anonymization & Data Retention (`logs/compliance.log`)

- **Retention Enforcement (`src/utils/compliance.py`)**: Purges `Feedback`, `UsageLog`, expired `RevokedToken` entries, and aged rows in `data/feedback/feedback_data.csv` beyond `compliance.retention_days` (default `30` in `config/config.yaml`), callable via `python cli/manage.py retention` or admin endpoint `POST /auth/admin/retention`.
- **PII Anonymization (`src/utils/anonymizer.py`)**: Replaces emails, URLs, phones, SSNs, credit cards, and IP addresses with typed placeholders before logging feedback, while preserving common security/phishing vocabulary.

---

## 4. Verification Test Suite

The full verification suite runs **174 tests** covering API auth hardening, IDOR ownership, validation, anti-bot controls, secrets guards, security heuristics, preprocessing, vectorization, explainability, and MLOps pipelines:

```bash
python -m pytest -v --tb=short
```

---

**Maintainer**: VIPHACKER100 (Aryan Ahirwar)  
**Last Updated**: 2026-12-08
