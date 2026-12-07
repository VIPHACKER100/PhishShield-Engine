"""
A/B Testing — Route traffic between models and track outcomes.
"""

import json
import os
import random
import threading
from datetime import datetime, timezone
from src.utils.logger import logger

AB_LOG_PATH = os.path.join(
    os.path.dirname(__file__), "..", "..", "logs", "ab_test_results.json"
)
_AB_LOCK = threading.Lock()


class ABTest:
    """
    Simple A/B test router with configurable traffic split.

    Usage
    -----
    ab = ABTest("naive_bayes", "ensemble_model", split=0.8)
    model_name = ab.select()        # 80% → model A, 20% → model B
    ab.record(model_name, result)   # log outcome
    """

    def __init__(
        self,
        model_a: str,
        model_b: str,
        split: float = 0.8,
        log_path: str = AB_LOG_PATH,
    ):
        self.model_a = model_a
        self.model_b = model_b
        self.split = split  # fraction of traffic going to model_a
        self.log_path = log_path
        self._results: list[dict] = []

    def select(self) -> str:
        """Randomly select a model based on the traffic split."""
        return self.model_a if random.random() < self.split else self.model_b

    def record(
        self, model_used: str, prediction: str, correct_label: str | None = None
    ):
        """Record an A/B test outcome."""
        entry = {
            "model": model_used,
            "prediction": prediction,
            "correct_label": correct_label,
            "is_correct": prediction == correct_label if correct_label else None,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        with _AB_LOCK:
            self._results.append(entry)
        return entry

    def save(self, path: str | None = None):
        """Persist results to JSON."""
        target = path or self.log_path
        out_dir = os.path.dirname(target)
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
        with _AB_LOCK:
            existing = []
            if os.path.exists(target):
                try:
                    with open(target, encoding="utf-8") as f:
                        loaded = json.load(f)
                        if isinstance(loaded, list):
                            existing = loaded
                except Exception as exc:
                    logger.warning("Failed to parse A/B test log '%s': %s", target, exc)
            count = len(self._results)
            existing.extend(self._results)
            with open(target, "w", encoding="utf-8") as f:
                json.dump(existing, f, indent=2)
            self._results.clear()
        logger.info("Saved %d A/B test results → %s", count, target)

    def summary(self) -> dict:
        """Return win-rate summary for each model."""
        path = self.log_path
        data: list[dict] = []
        with _AB_LOCK:
            if os.path.exists(path):
                try:
                    with open(path, encoding="utf-8") as f:
                        loaded = json.load(f)
                        if isinstance(loaded, list):
                            data.extend(loaded)
                except Exception as exc:
                    logger.warning("Failed to parse A/B test log '%s': %s", path, exc)
            data.extend(self._results)
        if not data:
            return {"error": "No A/B test data available"}
        summary = {}
        for entry in data:
            m = entry["model"]
            if m not in summary:
                summary[m] = {"total": 0, "labeled": 0, "correct": 0}
            summary[m]["total"] += 1
            if entry.get("is_correct") is not None:
                summary[m]["labeled"] += 1
                if entry["is_correct"]:
                    summary[m]["correct"] += 1
        for m, s in summary.items():
            s["accuracy"] = round(s["correct"] / s["labeled"], 4) if s["labeled"] else 0
        return summary
