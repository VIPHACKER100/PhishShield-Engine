# Contributing to PhishShield-Engine

We welcome contributions to PhishShield-Engine, an open-source AI email security and forensic threat analysis platform.

This guide covers local setup, coding standards, testing requirements, and submitting a Pull Request.

---

## 1. Setup Your Development Environment

### Prerequisites

- Python `3.11` or higher
- Git
- Docker & Docker Compose (optional, for containerized integration stacks)

### Fork & Clone

1. Fork the `PhishShield-Engine` repository on GitHub.
2. Clone your fork locally:

   ```bash
   git clone https://github.com/viphacker100/PhishShield-Engine.git
   cd PhishShield-Engine
   ```

3. Set up the virtual environment and install dependencies:

   ```bash
   python -m venv venv
   venv\Scripts\activate      # Windows
   # source venv/bin/activate # macOS/Linux

   pip install -r requirements.txt
   # Or install package + `phishshield` CLI entrypoint in editable mode:
   pip install -e .
   ```

4. Run database migrations:

   ```bash
   alembic upgrade head
   ```

5. Generate a development `JWT_SECRET` for `.env`:

   ```bash
   python -c "import secrets; print(secrets.token_hex(32))"
   ```

---

## 2. Project Architecture & Standards

Before writing code, review the [Architecture Guide](ARCHITECTURE.md), [API Documentation](API_DOCUMENTATION.md), and [Developer Guide](developer_guide.md).

### Coding & Security Standards

- **Typing**: Use modern Python type hints (`str | None`, `dict`, etc.). Annotate new functions and methods.
- **Formatting**: Format Python code cleanly with **Black** (`python -m black src/ tests/ setup.py cli/manage.py`).
- **Input Sanitization & Injection Defense**: All user input entering API routes, Pydantic schemas, or SQL queries must pass through `src/utils/sanitizer.py` (`sanitize_text()`, `validate_username()`, `validate_domain()`, `validate_token()`, `validate_model_name()`) and parameterized SQL queries. Keep the 128-character password limit to protect against `bcrypt` CPU DoS.
- **IDOR & RBAC Protection**: Filter user-owned resources by `resource.user_id == current_user.id` via `get_current_user`, and gate administrative endpoints with `require_admin`.
- **Secrets & Credentials**: Never hardcode secrets or compare API keys non-constant-time. Read configuration keys via `src/utils/secrets.py`, store API keys via SHA-256 hashes (`api_key_hash`), and compare digests with `hmac.compare_digest()`.
- **Logging**: Use the structured logger instead of `print()`:

  ```python
  from src.utils.logger import logger

  logger.info("Connecting to Threat DB...")
  logger.error("Failed to parse email", exc_info=True)
  ```

---

## 3. Running Tests & Checks

Before opening a pull request, verify formatting, syntax compilation, and the full `pytest` suite (`174` tests):

1. **Code Formatting**:

   ```bash
   python -m black --check src/ tests/ setup.py cli/manage.py
   ```

2. **Full Test Suite**:

   ```bash
   python -m pytest -v --tb=short
   ```

3. **Targeted Suites**:

   ```bash
   python -m pytest tests/test_input_validation.py tests/test_secrets_audit.py tests/test_auth_unit.py tests/test_auth_hardening.py tests/test_idor_security.py tests/test_abuse_protection.py -v
   python -m pytest tests/test_model.py tests/test_preprocessing.py tests/test_security_features.py tests/test_audit_fixes.py -v
   ```

---

## 4. Contributing Threat Intelligence & Data

- **Protected Brands**: Add new high-value target brands and spoof variants to `PROTECTED_BRANDS` in `src/security/brand_spoof_detector.py` (alongside tuning rule weights/TLDs in `config/config.yaml`).
- **Obfuscation & Evasion Rules**: Add new zero-width or encoding checks to `src/security/obfuscation_detector.py`, `src/security/homograph_detector.py`, or `src/security/script_detector.py` with unit tests in `tests/`.
- **Datasets**: Add clean, labeled `ham`/`spam` CSV datasets to `data/raw/` (or test loaders in `src/utils/data_loader.py`).

---

## 5. Submitting a Pull Request

1. Create a feature or fix branch:

   ```bash
   git checkout -b feat/brand-detector-update
   ```

2. Commit changes using Conventional Commits:

   ```bash
   git commit -m "feat(security): expand brand spoof variant patterns"
   ```

3. Push your branch and open a Pull Request detailing:
   - What the PR changes and why.
   - Verification commands run (`pytest`, `black --check`).
   - Any new dependencies added to `requirements.txt` and `setup.py`.

---

**Maintainer**: VIPHACKER100 (Aryan Ahirwar)  
**Last Updated**: 2026-12-08
