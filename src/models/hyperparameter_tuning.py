"""
Hyperparameter Tuning — Upgraded with RandomizedSearchCV + broader grids.

Changes vs. v1
--------------
* Uses ``RandomizedSearchCV`` (not GridSearchCV) — much faster on large
  feature spaces while still finding near-optimal parameters.
* Broader parameter distributions using ``scipy.stats`` distributions.
* Added grids for ``logistic_regression`` and ``gradient_boosting``.
* ``n_iter`` is configurable so callers can trade speed vs. thoroughness.
"""

from __future__ import annotations

import json
import os
import joblib

import numpy as np
from scipy.stats import loguniform, randint, uniform
from sklearn.model_selection import RandomizedSearchCV
from sklearn.naive_bayes import MultinomialNB
from sklearn.svm import LinearSVC
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier, HistGradientBoostingClassifier

from src.utils.logger import logger

# ---------------------------------------------------------------------------
# Search spaces
# ---------------------------------------------------------------------------

PARAM_DISTRIBUTIONS: dict[str, dict] = {
    "naive_bayes": {
        "model": MultinomialNB,
        "params": {"alpha": loguniform(1e-3, 10)},
    },
    "logistic_regression": {
        "model": LogisticRegression,
        "params": {
            "C": loguniform(0.01, 100),
            "solver": ["saga", "lbfgs"],
            "max_iter": [500, 1000],
        },
    },
    "svm": {
        "model": LinearSVC,
        "params": {
            "C": loguniform(0.01, 100),
            "max_iter": [10_000],
        },
    },
    "random_forest": {
        "model": RandomForestClassifier,
        "params": {
            "n_estimators": randint(100, 500),
            "max_depth": [10, 20, 30, None],
            "min_samples_leaf": randint(1, 10),
            "max_features": ["sqrt", "log2"],
        },
    },
    "gradient_boosting": {
        "model": HistGradientBoostingClassifier,
        "params": {
            "max_iter": randint(100, 400),
            "learning_rate": loguniform(0.01, 0.3),
            "max_leaf_nodes": randint(31, 127),
            "l2_regularization": loguniform(1e-4, 1.0),
        },
    },
}

# Gradient-boosting requires dense arrays; RandomForest handles sparse inputs natively
_NEEDS_DENSE: set[str] = {"gradient_boosting"}


def _to_dense_if_needed(X, model_name: str):
    if model_name in _NEEDS_DENSE:
        import scipy.sparse as sp

        if sp.issparse(X):
            return X.toarray()
    return X


def tune_model(
    X_train,
    y_train,
    model_name: str,
    cv: int = 5,
    n_iter: int = 20,
    random_state: int = 42,
) -> dict:
    """
    Run RandomizedSearchCV for a single model.

    Returns
    -------
    {"best_params": dict, "best_score": float, "best_model": estimator}
    """
    if model_name not in PARAM_DISTRIBUTIONS:
        raise ValueError(f"Unknown model '{model_name}'")

    cfg = PARAM_DISTRIBUTIONS[model_name]
    X = _to_dense_if_needed(X_train, model_name)

    from collections import Counter

    counts = Counter(y_train)
    eff_cv = max(2, min(cv, min(counts.values()))) if counts else cv

    rs = RandomizedSearchCV(
        estimator=cfg["model"](),
        param_distributions=cfg["params"],
        n_iter=n_iter,
        cv=eff_cv,
        scoring="f1_macro",
        n_jobs=-1,
        random_state=random_state,
        verbose=1,
        refit=True,
    )
    rs.fit(X, y_train)
    logger.info(
        "Tuned %s → best_score=%.4f  params=%s",
        model_name,
        rs.best_score_,
        rs.best_params_,
    )
    return {
        "best_params": rs.best_params_,
        "best_score": round(rs.best_score_, 4),
        "best_model": rs.best_estimator_,
    }


def tune_all(
    X_train,
    y_train,
    model_dir: str = "models",
    n_iter: int = 20,
) -> dict:
    """
    Tune all registered models, save optimized versions and ``best_params.json``.
    """
    os.makedirs(model_dir, exist_ok=True)
    all_params: dict = {}
    for name in PARAM_DISTRIBUTIONS:
        try:
            result = tune_model(X_train, y_train, name, n_iter=n_iter)
        except Exception as exc:  # pragma: no cover
            logger.warning("Skipping tuning for %s: %s", name, exc)
            continue

        all_params[name] = {
            "best_params": result["best_params"],
            "best_score": result["best_score"],
        }
        best_est = result["best_model"]
        if name == "svm" and not hasattr(best_est, "predict_proba"):
            from sklearn.calibration import CalibratedClassifierCV
            from collections import Counter

            min_cls = min(Counter(y_train).values()) if len(y_train) else 3
            best_est = CalibratedClassifierCV(best_est, cv=max(2, min(3, min_cls))).fit(
                X_train, y_train
            )
        path = os.path.join(model_dir, f"optimized_{name}.pkl")
        joblib.dump(best_est, path)
        logger.info("Saved optimized %s → %s", name, path)

    params_path = os.path.join(model_dir, "best_params.json")
    with open(params_path, "w") as f:
        json.dump(all_params, f, indent=2)
    logger.info("Best parameters saved → %s", params_path)
    return all_params
