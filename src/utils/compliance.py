"""
Compliance & Data Governance — Automated retention and audit logging (Phase 72).
"""

import csv
import os
from datetime import datetime, timedelta, timezone
from src.utils.logger import logger
from src.utils.config_loader import settings
from src.core.database import SessionLocal, Feedback, UsageLog, RevokedToken, init_db

COMPLIANCE_LOG = settings.get("compliance.log_path", "logs/compliance.log")
RETENTION_DAYS = settings.get("compliance.retention_days", 30)


def log_compliance_event(event_type: str, details: str):
    """Secure audit log for regulatory compliance (GDPR/ISO)."""
    log_dir = os.path.dirname(COMPLIANCE_LOG)
    if log_dir:
        os.makedirs(log_dir, exist_ok=True)
    timestamp = datetime.now(timezone.utc).isoformat()
    with open(COMPLIANCE_LOG, "a", encoding="utf-8") as f:
        f.write(f"{timestamp} | {event_type} | {details}\n")


def _prune_feedback_csv(cutoff: datetime) -> int:
    """Remove expired entries from data/feedback/feedback_data.csv."""
    from src.models.feedback import FEEDBACK_PATH, FIELDS, _CSV_LOCK

    if not os.path.exists(FEEDBACK_PATH):
        return 0
    removed = 0
    kept_rows = []
    with _CSV_LOCK:
        with open(FEEDBACK_PATH, "r", newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                ts_raw = row.get("timestamp", "")
                try:
                    ts = datetime.fromisoformat(ts_raw)
                    if ts.tzinfo is None:
                        ts = ts.replace(tzinfo=timezone.utc)
                    if ts < cutoff:
                        removed += 1
                        continue
                except ValueError:
                    pass
                kept_rows.append(row)
        if removed > 0:
            with open(FEEDBACK_PATH, "w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=FIELDS)
                writer.writeheader()
                writer.writerows(kept_rows)
    return removed


def enforce_data_retention() -> dict:
    """Delete expired Feedback, UsageLog, RevokedToken, and feedback CSV entries."""
    init_db()
    session = SessionLocal()
    deleted_counts = {
        "feedback_deleted": 0,
        "usage_logs_deleted": 0,
        "revoked_tokens_deleted": 0,
        "feedback_csv_deleted": 0,
        "errors": [],
    }
    try:
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(days=RETENTION_DAYS)

        fb_q = session.query(Feedback).filter(Feedback.timestamp < cutoff)
        fb_count = fb_q.count()
        if fb_count > 0:
            fb_q.delete(synchronize_session=False)
            deleted_counts["feedback_deleted"] = fb_count

        log_q = session.query(UsageLog).filter(UsageLog.timestamp < cutoff)
        log_count = log_q.count()
        if log_count > 0:
            log_q.delete(synchronize_session=False)
            deleted_counts["usage_logs_deleted"] = log_count

        tok_q = session.query(RevokedToken).filter(
            RevokedToken.expires_at.isnot(None), RevokedToken.expires_at < now
        )
        tok_count = tok_q.count()
        if tok_count > 0:
            tok_q.delete(synchronize_session=False)
            deleted_counts["revoked_tokens_deleted"] = tok_count

        if fb_count + log_count + tok_count > 0:
            session.commit()

        csv_removed = _prune_feedback_csv(cutoff)
        deleted_counts["feedback_csv_deleted"] = csv_removed

        if fb_count + log_count + tok_count + csv_removed > 0:
            log_compliance_event(
                "DATA_RETENTION",
                f"Deleted {fb_count} feedback, {log_count} usage_log, {tok_count} expired tokens, {csv_removed} CSV rows",
            )
            logger.info("Compliance retention cleanup: %s", deleted_counts)
    except Exception as e:
        session.rollback()
        deleted_counts["errors"].append(str(e))
        logger.error("Data Retention Error: %s", e)
    finally:
        session.close()
    return deleted_counts


if __name__ == "__main__":
    enforce_data_retention()
