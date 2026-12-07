"""
Automated Retraining Scheduler (Phase 76).
Monitors feedback volume and triggers retraining when thresholds are exceeded.
"""

import os
import sys
import time

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.utils.logger import logger
from src.utils.config_loader import settings
from src.models.adaptive_learning import AdaptiveLearner

RETRAIN_THRESHOLD = settings.get("models.retrain_threshold", 100)
CHECK_INTERVAL = 3600  # Hourly


def check_and_retrain():
    """Trigger model retraining if enough new feedback exists."""
    try:
        learner = AdaptiveLearner(threshold=RETRAIN_THRESHOLD)
        learner.check_and_retrain()
    except Exception as e:
        logger.error("Retraining Scheduler Error: %s", e)


if __name__ == "__main__":
    while True:
        check_and_retrain()
        time.sleep(CHECK_INTERVAL)
