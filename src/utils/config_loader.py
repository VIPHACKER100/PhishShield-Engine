"""
Config Loader — Centralised configuration management.
"""

import os
import yaml
from typing import Any

CONFIG_PATH = os.path.join(
    os.path.dirname(__file__), "..", "..", "config", "config.yaml"
)


class Config:
    _instance = None
    _values = {}

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super(Config, cls).__new__(cls)
            cls._instance._load()
        return cls._instance

    def _load(self):
        defaults = {
            "security": {"thresholds": {"high_risk": 75, "suspicious": 30}},
            "api": {"port": 8000},
        }
        if os.path.exists(CONFIG_PATH):
            try:
                with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                    loaded = yaml.safe_load(f)
                self._values = loaded if isinstance(loaded, dict) else defaults
            except yaml.YAMLError:
                self._values = defaults
        else:
            self._values = defaults

    def get(self, key_path: str, default: Any = None) -> Any:
        try:
            val = self._values
            for part in key_path.split("."):
                val = val[part]
            return val
        except (KeyError, TypeError):
            return default


# Global settings instance
settings = Config()
