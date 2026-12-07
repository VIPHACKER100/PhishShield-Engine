"""Shared SlowAPI rate limiter instance."""

import os
from slowapi import Limiter
from slowapi.util import get_remote_address

_USE_REDIS_RATELIMIT = os.getenv("USE_REDIS_RATELIMIT", "false").lower() in (
    "true",
    "1",
)
_REDIS_HOST = os.getenv("REDIS_HOST", "localhost")
_REDIS_PORT = os.getenv("REDIS_PORT", "6379")
_STORAGE_URI = (
    f"redis://{_REDIS_HOST}:{_REDIS_PORT}" if _USE_REDIS_RATELIMIT else "memory://"
)

limiter = Limiter(
    key_func=get_remote_address,
    default_limits=["60/minute"],
    storage_uri=_STORAGE_URI,
)
