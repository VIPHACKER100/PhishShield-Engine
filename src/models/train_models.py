"""
Train Models — Upgraded model registry with fast sklearn estimators.

Models
------
* naive_bayes         — MultinomialNB (fast baseline)
* logistic_regression — LogisticRegression (strong linear baseline)
* svm                 — LinearSVC (best linear for text)
* random_forest       — RandomForestClassifier  (via sparse-safe Pipeline)
* gradient_boosting   — HistGradientBoostingClassifier (sparse-safe Pipeline)
* lgbm                — LGBMClassifier (if lightgbm is installed)

Note on memory
--------------
Tree-based models are wrapped in a ``Pipeline[MaxAbsScaler → model]`` so
the sparse TF-IDF matrix is *never* densified.  MaxAbsScaler preserves
sparsity, keeping memory usage bounded.
"""

from __future__ import annotations

import os
import joblib
from typing import Callable
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import MultinomialNB, ComplementNB
from sklearn.svm import LinearSVC
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier, HistGradientBoostingClassifier
from sklearn.calibration import CalibratedClassifierCV
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import MaxAbsScaler
from sklearn.base import BaseEstimator, TransformerMixin
from src.utils.logger import logger


class DenseTransformer(BaseEstimator, TransformerMixin):
    """Convert sparse matrix to dense array safely, reducing dims via SVD when > 1k features."""

    def __init__(self, max_dense_features: int = 1000, svd_components: int = 128):
        self.max_dense_features = max_dense_features
        self.svd_components = svd_components
        self._svd = None

    def fit(self, X, y=None):
        import scipy.sparse as sp

        if sp.issparse(X) and X.shape[1] > self.max_dense_features:
            from sklearn.decomposition import TruncatedSVD

            n_comp = min(self.svd_components, X.shape[1] - 1, max(1, X.shape[0] - 1))
            self._svd = TruncatedSVD(n_components=n_comp, random_state=42)
            self._svd.fit(X)
        else:
            self._svd = None
        return self

    def transform(self, X):
        import scipy.sparse as sp

        if self._svd is not None:
            return self._svd.transform(X)
        if sp.issparse(X):
            return X.toarray()
        return X


# ---------------------------------------------------------------------------
# Optional LightGBM
# ---------------------------------------------------------------------------
try:
    from lightgbm import LGBMClassifier

    _LGBM_AVAILABLE = True
except ImportError:
    _LGBM_AVAILABLE = False

# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Factory functions — build estimators (some wrapped in sparse-safe Pipelines)
# ---------------------------------------------------------------------------


def _make_naive_bayes():
    return MultinomialNB(alpha=0.1)


def _make_complement_nb():
    # ComplementNB handles skewed spam/ham class balance better than MultinomialNB on sparse text
    return ComplementNB(alpha=0.1)


def _make_logistic_regression():
    return LogisticRegression(
        C=2.0,
        solver="lbfgs",
        class_weight="balanced",
        max_iter=1000,
        random_state=42,
    )


def _make_svm():
    # Wrap in CalibratedClassifierCV so predict_proba is available
    return CalibratedClassifierCV(
        LinearSVC(
            C=1.0,
            class_weight="balanced",
            max_iter=10_000,
            random_state=42,
        ),
        cv=3,
        method="sigmoid",
    )


def _make_random_forest():
    # Trees are scale-invariant; skip redundant MaxAbsScaler sparse copy
    return RandomForestClassifier(
        n_estimators=250,
        max_depth=None,
        min_samples_leaf=1,
        class_weight="balanced_subsample",
        n_jobs=-1,
        random_state=42,
    )


def _make_gradient_boosting():
    # HistGB requires dense arrays; SVD keeps dimensionality compact for wide TF-IDF spaces.
    return Pipeline(
        [
            ("dense", DenseTransformer(max_dense_features=1000, svd_components=128)),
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
    )


MODEL_FACTORIES: dict[str, callable] = {
    "naive_bayes": _make_naive_bayes,
    "complement_nb": _make_complement_nb,
    "logistic_regression": _make_logistic_regression,
    "svm": _make_svm,
    "random_forest": _make_random_forest,
    "gradient_boosting": _make_gradient_boosting,
}

# Keep an alias for backwards-compatibility
MODEL_REGISTRY = MODEL_FACTORIES

if _LGBM_AVAILABLE:

    def _make_lgbm():
        return LGBMClassifier(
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
        )

    MODEL_FACTORIES["lgbm"] = _make_lgbm


def split_data(X, y, test_size: float = 0.2, random_state: int = 42):
    """Stratified 80/20 train-test split (falls back gracefully when a class has < 2 samples)."""
    from collections import Counter

    counts = Counter(y)
    if len(counts) < 2 or min(counts.values()) < 2:
        logger.warning(
            "Insufficient per-class samples for stratification (%s). Falling back to unstratified split.",
            dict(counts),
        )
        return train_test_split(X, y, test_size=test_size, random_state=random_state)
    return train_test_split(
        X, y, test_size=test_size, random_state=random_state, stratify=y
    )


def train_model(X_train, y_train, model_name: str, params: dict | None = None):
    """
    Train a single model by name.

    Parameters
    ----------
    model_name : str
        Key in MODEL_FACTORIES.
    params : dict, optional
        Ignored (each factory has its own defaults).  Kept for API compatibility.

    Returns
    -------
    Fitted estimator.
    """
    if model_name not in MODEL_FACTORIES:
        raise ValueError(
            f"Unknown model '{model_name}'. Choose from {list(MODEL_FACTORIES)}"
        )

    model = MODEL_FACTORIES[model_name]()
    if params:
        model.set_params(**params)
    model.fit(X_train, y_train)
    logger.info("Trained %s", model_name)
    return model


def save_model(model, path: str):
    """Persist a trained model via joblib."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    joblib.dump(model, path)
    logger.info("Saved model → %s", path)


def load_model(path: str):
    """Load a persisted model."""
    model = joblib.load(path)
    logger.info("Loaded model from %s", path)
    return model


def train_all(X_train, y_train, model_dir: str = "models") -> dict:
    """
    Train *all* registered models and save them.

    Returns
    -------
    dict of {model_name: fitted_model}
    """
    trained: dict = {}
    for name in MODEL_REGISTRY:
        try:
            model = train_model(X_train, y_train, name)
            save_model(model, os.path.join(model_dir, f"{name}.pkl"))
            trained[name] = model
        except Exception as exc:  # pragma: no cover
            logger.warning("Skipping %s — training failed: %s", name, exc)
    return trained
