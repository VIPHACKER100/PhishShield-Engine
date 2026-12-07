"""
Adaptive Learning Engine — Incremental retraining based on live feedback and drift logs.
"""

import json
import os
import pandas as pd
from src.utils.logger import logger
from src.core.database import SessionLocal, Feedback, init_db

_STATE_PATH = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "models", "adaptive_state.json")
)


class AdaptiveLearner:
    """
    Monitors feedback and triggers incremental retraining using a processed-ID watermark.
    """

    def __init__(self, threshold: int = 50, state_path: str = _STATE_PATH):
        self.threshold = threshold
        self.state_path = state_path

    def _get_last_processed_id(self) -> int:
        if os.path.exists(self.state_path):
            try:
                with open(self.state_path, encoding="utf-8") as f:
                    return int(json.load(f).get("last_feedback_id", 0))
            except Exception:
                return 0
        return 0

    def _save_last_processed_id(self, last_id: int) -> None:
        out_dir = os.path.dirname(self.state_path)
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
        with open(self.state_path, "w", encoding="utf-8") as f:
            json.dump({"last_feedback_id": int(last_id)}, f, indent=2)

    def check_and_retrain(self):
        """Check if enough *new* feedback entries exist since last run to trigger retraining."""
        init_db()
        last_id = self._get_last_processed_id()
        session = SessionLocal()
        try:
            feedbacks = (
                session.query(Feedback)
                .filter(Feedback.id > last_id)
                .order_by(Feedback.id.asc())
                .all()
            )
            if len(feedbacks) >= self.threshold:
                data = [
                    {
                        "id": f.id,
                        "timestamp": f.timestamp.isoformat() if f.timestamp else None,
                        "email_text": f.email_text,
                        "predicted_label": f.predicted_label,
                        "correct_label": f.correct_label,
                        "model_used": f.model_used,
                    }
                    for f in feedbacks
                ]
                df = pd.DataFrame(data)
                logger.info(
                    "Adaptive Learning: Threshold reached (%d new entries > id %d). Starting incremental retrain...",
                    len(df),
                    last_id,
                )
                self._run_retraining_job(df)
                self._save_last_processed_id(int(df["id"].max()))
            else:
                logger.info(
                    "Adaptive Learning: Not enough new data yet (%d/%d)",
                    len(feedbacks),
                    self.threshold,
                )
        except Exception as e:
            logger.error("Adaptive Learning Error: %s", e)
        finally:
            session.close()

    def _run_retraining_job(self, new_data: pd.DataFrame):
        """
        Merge deduplicated feedback samples with the baseline dataset and trigger
        the standard training pipeline so models, metrics, and registry stay updated.
        """
        from scripts.train_pipeline import run_pipeline
        from src.utils.data_loader import generate_sample_dataset

        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        retrain_csv = os.path.join(
            repo_root, "data", "processed", "adaptive_retrain.csv"
        )
        os.makedirs(os.path.dirname(retrain_csv), exist_ok=True)

        raw_base = os.path.join(repo_root, "data", "raw", "emails.csv")
        if os.path.exists(retrain_csv):
            base_df = pd.read_csv(retrain_csv)
        elif os.path.exists(raw_base):
            base_df = pd.read_csv(raw_base)
        else:
            base_df = generate_sample_dataset(raw_base, n=1000)

        fb_rows = new_data[["email_text", "correct_label"]].rename(
            columns={"email_text": "text", "correct_label": "label"}
        )
        merged = (
            pd.concat([base_df[["text", "label"]], fb_rows], ignore_index=True)
            .drop_duplicates(subset=["text"], keep="last")
            .reset_index(drop=True)
        )
        merged.to_csv(retrain_csv, index=False)

        logger.info(
            "Adaptive Learning: Retraining pipeline on %d samples (%d new feedback)...",
            len(merged),
            len(fb_rows),
        )
        run_pipeline(
            dataset_path=retrain_csv,
            model_dir=os.path.join(repo_root, "models"),
        )
        logger.info("Adaptive Learning: Retraining COMPLETE.")


if __name__ == "__main__":
    learner = AdaptiveLearner(threshold=5)
    learner.check_and_retrain()
