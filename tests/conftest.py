"""Pytest configuration and fixtures."""

import sys
import warnings
import pytest

# Suppress httpx deprecation warning for TestClient
warnings.filterwarnings("ignore", category=DeprecationWarning, module="httpx")

# Suppress sklearn feature names warning for LGBM
warnings.filterwarnings("ignore", message="X does not have valid feature names")


@pytest.fixture(autouse=True)
def _reset_rate_limiters():
    """Reset in-memory SlowAPI counters between tests so tests don't exhaust shared IPs."""
    yield
    for mod_name, attr in (
        ("src.api.limiter", "limiter"),
        ("src.api.app", "limiter"),
        ("src.api.routers.auth", "_limiter"),
        ("src.api.routers.predict", "_limiter"),
    ):
        mod = sys.modules.get(mod_name)
        limiter = getattr(mod, attr, None) if mod else None
        storage = getattr(limiter, "_storage", None) if limiter else None
        if storage and hasattr(storage, "reset"):
            storage.reset()
