"""
Secrets Management — manages and isolates internal environment tokens.

Priority (highest to lowest):
  1. OS environment variables  ← always wins (all keys in the JSON file are overlaid)
  2. config/secrets.json       ← local dev convenience only (.gitignored)

In production (ENV=prod) the app will refuse to start if JWT_SECRET is missing
or is the well-known development placeholder.

Usage:
    from src.utils.secrets import vault
    jwt_secret = vault.get("JWT_SECRET")
"""

import os
import json
from src.utils.logger import logger

_DEV_PLACEHOLDER = "email-classifier-dev-secret-change-in-prod"
_ENV = os.environ.get("ENV", "dev").lower()


_REPO_ROOT = os.path.abspath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
)


class SecretsVault:
    def __init__(self, secrets_file: str = "config/secrets.json"):
        if not os.path.isabs(secrets_file) and not os.path.exists(secrets_file):
            repo_candidate = os.path.join(_REPO_ROOT, secrets_file)
            if os.path.exists(repo_candidate):
                secrets_file = repo_candidate
        self.file_path = secrets_file
        self.keys: dict = {}
        self._load()

    def _load(self):
        # 1. Load JSON file first (lowest priority)
        if os.path.exists(self.file_path):
            try:
                with open(self.file_path, "r", encoding="utf-8") as f:
                    self.keys.update(json.load(f))
                logger.debug("Loaded secrets from '%s'.", self.file_path)
            except Exception as exc:
                logger.warning(
                    "Could not read secrets file '%s': %s", self.file_path, exc
                )

        # 2. Environment variables always win — overlay ALL keys that appear in the JSON,
        #    plus the core required keys.
        keys_to_check = set(self.keys.keys()) | {
            "JWT_SECRET",
            "DATABASE_URL",
            "REDIS_HOST",
            "APP_SECRET_KEY",
            "KAFKA_BROKER_URL",
            "KAFKA_TOPIC",
            "SMTP_HOST",
            "SMTP_PORT",
            "SMTP_USER",
            "SMTP_PASSWORD",
            "SMTP_FROM",
            "ALERT_WEBHOOK_URL",
            "SENTRY_DSN",
        }
        for key in keys_to_check:
            env_val = os.environ.get(key)
            if env_val:
                self.keys[key] = env_val

        # Alias: APP_SECRET_KEY may be used as an alternative name for JWT_SECRET
        if (
            "APP_SECRET_KEY" in self.keys
            and not self.keys.get("JWT_SECRET", "").strip()
        ):
            self.keys["JWT_SECRET"] = self.keys["APP_SECRET_KEY"]

        self._validate()

    def _validate(self):
        """Refuse to start in production with a missing or placeholder JWT secret."""
        secret = (self.keys.get("JWT_SECRET") or "").strip()
        prod_envs = {"prod", "production", "staging"}
        env_raw = os.environ.get("ENV", "").lower()
        is_prod = _ENV in prod_envs or env_raw in prod_envs
        if is_prod:
            if not secret or secret == _DEV_PLACEHOLDER:
                raise RuntimeError(
                    "FATAL: JWT_SECRET is not set or is using the development placeholder. "
                    "Generate a strong secret with: "
                    'python -c "import secrets; print(secrets.token_hex(32))"'
                )
        elif not secret:
            # Dev mode: warn loudly and fall back to the placeholder
            logger.warning(
                "JWT_SECRET not set — using insecure dev placeholder. "
                "NEVER use this in production."
            )
            self.keys["JWT_SECRET"] = _DEV_PLACEHOLDER

    def get(self, key: str, default: str = None) -> str:
        """Return the secret for `key`, or `default` if absent."""
        val = self.keys.get(key)
        if not val:
            # Log at DEBUG level only — do not expose key names in operational WARNING logs
            logger.debug("Secret '%s' missing from vault.", key)
            return default
        return val


# Module-level singleton — import and use `vault.get("JWT_SECRET")` everywhere.
vault = SecretsVault()
