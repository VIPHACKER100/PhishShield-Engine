"""
Alerting System — Trigger notifications for high-risk security events.
"""

import json
import os
import threading
import urllib.request
from datetime import datetime, timezone
from src.utils.config_loader import settings
from src.utils.logger import logger

_ALERT_LOCK = threading.Lock()


def trigger_security_alert(event_type: str, details: dict):
    """
    Trigger a security alert for high-risk detections.
    """
    risk_score = details.get("security_risk_score", 0)
    high_risk = settings.get("security.thresholds.high_risk", 75)

    if risk_score >= 90:
        alert_level = "CRITICAL"
    elif risk_score >= high_risk:
        alert_level = "WARNING"
    else:
        return  # No alert for low risk

    alert_payload = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "level": alert_level,
        "type": event_type,
        "risk_score": risk_score,
        "reasons": details.get("threat_reasons", []),
        "text_length": len(details.get("email_text", "")),
    }

    logger.warning("!!! SECURITY ALERT [%s] !!! %s", alert_level, alert_payload)

    # Store in a local alert log for forensic dashboard
    _log_alert_to_file(alert_payload)

    # Optional HTTP webhook dispatch
    webhook_url = os.environ.get("ALERT_WEBHOOK_URL", "").strip()
    if webhook_url.startswith(("http://", "https://")):
        _send_webhook_alert(webhook_url, alert_payload)


def _send_webhook_alert(webhook_url: str, payload: dict):
    """Best-effort webhook POST notification for high-risk alerts."""
    try:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            webhook_url,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=3):
            pass
    except Exception as exc:
        logger.warning("Alert webhook delivery failed: %s", exc)


def _log_alert_to_file(payload: dict):
    alert_file = "data/security_alerts.log"
    os.makedirs(os.path.dirname(alert_file), exist_ok=True)
    with _ALERT_LOCK:
        with open(alert_file, "a", encoding="utf-8") as f:
            f.write(
                f"{payload['timestamp']} | {payload['level']} | score={payload['risk_score']} | {payload['reasons']}\n"
            )
