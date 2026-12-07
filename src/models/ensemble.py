"""
Ensemble — Upgraded stacking / voting ensemble for spam classification.

Combines the best-performing models into a:
1. Soft-VotingClassifier (fast, good default)
2. StackingClassifier with LogisticRegression meta-learner (best accuracy)

Both are trained and saved; the pipeline picks the one flagged in --ensemble.
"""

from __future__ import annotations

import os
import joblib

import scipy.sparse as sp
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import VotingClassifier, StackingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import MultinomialNB, ComplementNB
from sklearn.svm import LinearSVC
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.pipeline import Pipeline

from src.models.train_models import DenseTransformer
from src.utils.logger import logger

# ---------------------------------------------------------------------------
# Optional LightGBM
# ---------------------------------------------------------------------------
try:
    from lightgbm import LGBMClassifier

    _LGBM_AVAILABLE = True
except ImportError:
    _LGBM_AVAILABLE = False


def _base_estimators() -> list[tuple[str, object]]:
    """Return diverse text-optimized base estimators with complementary strengths."""
    estimators: list[tuple[str, object]] = [
        ("nb", MultinomialNB(alpha=0.1)),
        ("cnb", ComplementNB(alpha=0.1)),
        (
            "lr",
            LogisticRegression(
                C=2.0,
                solver="lbfgs",
                class_weight="balanced",
                max_iter=1000,
                random_state=42,
            ),
        ),
        (
            "svm",
            CalibratedClassifierCV(
                LinearSVC(
                    C=1.0,
                    class_weight="balanced",
                    max_iter=10_000,
                    random_state=42,
                ),
                cv=3,
                method="sigmoid",
            ),
        ),
        (
            "hgb",
            Pipeline(
                [
                    (
                        "dense",
                        DenseTransformer(max_dense_features=1000, svd_components=128),
                    ),
                    (
                        "clf",
                        HistGradientBoostingClassifier(
                            max_iter=200,
                            learning_rate=0.08,
                            max_leaf_nodes=31,
                            l2_regularization=0.1,
                            early_stopping="auto",
                            random_state=42,
                        ),
                    ),
                ]
            ),
        ),
    ]
    if _LGBM_AVAILABLE:
        estimators.append(
            (
                "lgbm",
                LGBMClassifier(
                    n_estimators=300,
                    learning_rate=0.05,
                    num_leaves=63,
                    subsample=0.8,
                    colsample_bytree=0.8,
                    reg_alpha=0.1,
                    reg_lambda=1.0,
                    class_weight="balanced",
                    n_jobs=-1,
                    random_state=42,
                    verbosity=-1,
                ),
            )
        )
    return estimators


def build_voting_ensemble() -> VotingClassifier:
    """Weighted soft-voting ensemble prioritizing calibrated linear/boosting classifiers."""
    estimators = _base_estimators()
    weight_map = {"nb": 1, "cnb": 1.5, "lr": 2, "svm": 2, "hgb": 1, "lgbm": 2}
    weights = [weight_map.get(name, 1) for name, _ in estimators]
    return VotingClassifier(
        estimators=estimators,
        voting="soft",
        weights=weights,
        n_jobs=-1,
    )


def build_stacking_ensemble() -> StackingClassifier:
    """
    Stacking ensemble with balanced LogisticRegression meta-learner.
    """
    return StackingClassifier(
        estimators=_base_estimators(),
        final_estimator=LogisticRegression(
            C=1.0,
            class_weight="balanced",
            solver="lbfgs",
            max_iter=500,
            random_state=42,
        ),
        cv=5,
        stack_method="predict_proba",
        n_jobs=-1,
        passthrough=False,
    )


def train_ensemble(
    X_train,
    y_train,
    model_dir: str = "models",
    kind: str = "voting",  # "voting" | "stacking"
) -> object:
    """
    Train and save an ensemble model.

    Parameters
    ----------
    kind : str
        ``"voting"`` (default, fast) or ``"stacking"`` (slower, more accurate).
    """
    if kind == "stacking":
        ensemble = build_stacking_ensemble()
        filename = "ensemble_stacking.pkl"
    else:
        ensemble = build_voting_ensemble()
        filename = "ensemble_model.pkl"

    logger.info("Training %s ensemble...", kind)
    ensemble.fit(X_train, y_train)
    os.makedirs(model_dir, exist_ok=True)
    path = os.path.join(model_dir, filename)
    joblib.dump(ensemble, path)
    logger.info("Saved %s ensemble → %s", kind, path)
    return ensemble
