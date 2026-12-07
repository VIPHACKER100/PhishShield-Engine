import os
from arq.connections import RedisSettings
from src.models.drift_monitor import BASELINE_PATH, DriftMonitor
from src.security.alerts import trigger_security_alert

drift_monitor = DriftMonitor.from_baseline()
_baseline_mtime: float = (
    os.path.getmtime(BASELINE_PATH) if os.path.exists(BASELINE_PATH) else 0.0
)
_worker_drift_buffer: list[tuple[str, str]] = []
_WORKER_DRIFT_BATCH = 20


def _refresh_drift_monitor() -> None:
    global drift_monitor, _baseline_mtime
    if os.path.exists(BASELINE_PATH):
        mtime = os.path.getmtime(BASELINE_PATH)
        if mtime != _baseline_mtime:
            drift_monitor = DriftMonitor.from_baseline()
            _baseline_mtime = mtime


async def check_drift(ctx, text: str, prediction: str):
    """Background task to check for model drift over buffered batches."""
    _refresh_drift_monitor()
    _worker_drift_buffer.append((prediction, text))
    if len(_worker_drift_buffer) >= _WORKER_DRIFT_BATCH:
        batch = _worker_drift_buffer.copy()
        _worker_drift_buffer.clear()
        drift_monitor.check([p for p, _ in batch], [t for _, t in batch])


async def send_security_alert(ctx, alert_type: str, result: dict):
    """Background task to send a security alert."""
    trigger_security_alert(alert_type, result)


class WorkerSettings:
    """ARQ Worker configuration"""

    functions = [check_drift, send_security_alert]
    redis_settings = RedisSettings(
        host=os.getenv("REDIS_HOST", "localhost"),
        port=int(os.getenv("REDIS_PORT", "6379")),
        password=os.getenv("REDIS_PASSWORD") or None,
    )
