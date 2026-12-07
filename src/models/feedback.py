"""
Feedback — Collect user corrections and manage feedback data for retraining.
"""

import csv
import os
import threading
from datetime import datetime, timezone
from src.utils.logger import logger
from src.core.database import SessionLocal, Feedback as DBFeedback

FEEDBACK_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "data", "feedback")
FEEDBACK_PATH = os.path.join(FEEDBACK_DIR, "feedback_data.csv")
FIELDS = ["timestamp", "email_text", "predicted_label", "correct_label", "model_used"]
_CSV_LOCK = threading.Lock()


def _ensure_file():
    os.makedirs(FEEDBACK_DIR, exist_ok=True)
    if not os.path.exists(FEEDBACK_PATH):
        with open(FEEDBACK_PATH, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=FIELDS)
            writer.writeheader()


def save_feedback(
    email_text: str,
    predicted_label: str,
    correct_label: str,
    model_used: str = "unknown",
    user_id: int | None = None,
) -> dict:
    """
    Record a user feedback correction.

    Parameters
    ----------
    email_text : str
        The original email text.
    predicted_label : str
        What the model predicted.
    correct_label : str
        What the user says is correct.
    model_used : str
        Which model made the prediction.
    user_id : int or None
        User ID of the owner.

    Returns
    -------
    dict of the recorded entry.
    """
    _ensure_file()
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "email_text": email_text,
        "predicted_label": predicted_label,
        "correct_label": correct_label,
        "model_used": model_used,
        "user_id": user_id,
    }
    # Write to CSV (for web UI / direct access)
    with _CSV_LOCK:
        with open(FEEDBACK_PATH, "a", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=FIELDS)
            writer.writerow({k: v for k, v in entry.items() if k in FIELDS})

    # Write to SQLAlchemy database
    session = SessionLocal()
    try:
        db_feedback = DBFeedback(
            email_text=email_text,
            predicted_label=predicted_label,
            correct_label=correct_label,
            model_used=model_used,
            user_id=user_id,
        )
        session.add(db_feedback)
        session.commit()
        entry["id"] = db_feedback.id
        logger.info(
            "Feedback recorded: id=%s, predicted=%s, correct=%s",
            db_feedback.id,
            predicted_label,
            correct_label,
        )
    except Exception as e:
        session.rollback()
        logger.error("Failed to save feedback to database: %s", e)
    finally:
        session.close()
    return entry


def load_feedback():
    """Load all feedback entries as a list of dicts."""
    _ensure_file()
    import pandas as pd

    df = pd.read_csv(FEEDBACK_PATH)
    logger.info("Loaded %d feedback entries", len(df))
    return df


def feedback_count() -> int:
    """Return the number of feedback entries."""
    _ensure_file()
    with _CSV_LOCK:
        with open(FEEDBACK_PATH, encoding="utf-8") as f:
            return max(0, sum(1 for _ in f) - 1)  # minus header


def merge_feedback_into_dataset(original_csv: str, output_csv: str) -> str:
    """
    Merge feedback corrections into a training dataset.
    Uses feedback's correct_label as the ground truth.
    """
    import pandas as pd

    _ensure_file()

    original = pd.read_csv(original_csv)
    feedback = pd.read_csv(FEEDBACK_PATH)
    if feedback.empty:
        logger.info("No feedback to merge")
        return original_csv

    new_rows = feedback[["email_text", "correct_label"]].rename(
        columns={"email_text": "text", "correct_label": "label"}
    )
    merged = pd.concat([original, new_rows], ignore_index=True)
    merged.to_csv(output_csv, index=False)
    logger.info(
        "Merged %d feedback rows into dataset → %s (%d total)",
        len(new_rows),
        output_csv,
        len(merged),
    )
    return output_csv
