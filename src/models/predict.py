"""
Predict — Inference pipeline for email classification.

Combines traditional ML (TF-IDF + sklearn), deep learning (Transformers),
vector similarity search (ChromaDB), and deterministic security heuristics.
"""

import os
import json
import joblib
from src.preprocessing.text_cleaner import preprocess_text
from src.utils.logger import logger
from src.models.deep_learning import DeepLearningModel
from src.models.vector_search import VectorSearchDB

import functools

# ---------------------------------------------------------------------------
# Lazy-loaded singletons for heavy ML resources
# ---------------------------------------------------------------------------

_dl_model: DeepLearningModel | None = None
_vector_db: VectorSearchDB | None = None
_dl_unavailable: bool = False
_vector_db_unavailable: bool = False


def _get_dl_model() -> DeepLearningModel | None:
    """Lazy-load the transformer model once, caching unavailability to avoid per-request retries."""
    global _dl_model, _dl_unavailable
    if _dl_unavailable:
        return None
    if _dl_model is None:
        try:
            candidate = DeepLearningModel()
            candidate.load()
            _dl_model = candidate
        except Exception as exc:
            _dl_unavailable = True
            logger.warning(
                "Deep learning model unavailable, falling back to ML-only: %s", exc
            )
            return None
    return _dl_model


def _get_vector_db() -> VectorSearchDB | None:
    """Lazy-load ChromaDB once, caching unavailability to avoid per-request retries."""
    global _vector_db, _vector_db_unavailable
    if _vector_db_unavailable:
        return None
    if _vector_db is None:
        try:
            candidate = VectorSearchDB()
            candidate.initialize()
            _vector_db = candidate
        except Exception as exc:
            _vector_db_unavailable = True
            logger.warning("Vector search unavailable: %s", exc)
            return None
    return _vector_db


@functools.lru_cache(maxsize=2)
def _load_vectorizer_cached(path: str, mtime: float):
    return joblib.load(path)


@functools.lru_cache(maxsize=8)
def _load_model_cached(path: str, mtime: float):
    return joblib.load(path)


def _load_vectorizer(path: str):
    return _load_vectorizer_cached(path, os.path.getmtime(path))


def _load_model(path: str):
    return _load_model_cached(path, os.path.getmtime(path))


def clear_model_caches() -> None:
    """Clear cached vectorizer, model artifacts, and optional availability flags."""
    global _dl_model, _vector_db, _dl_unavailable, _vector_db_unavailable
    _load_vectorizer_cached.cache_clear()
    _load_model_cached.cache_clear()
    _dl_model = None
    _vector_db = None
    _dl_unavailable = False
    _vector_db_unavailable = False


_BASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "models")


_MODEL_ALIASES: dict[str, str] = {
    "ensemble": "ensemble_model",
    "ensemble_voting": "ensemble_model",
    "ensemble_stacking": "ensemble_model",
}


def _allowed_model_names() -> set[str]:
    """Return the set of allowed model names derived from local model files."""
    allowed = set()
    if os.path.isdir(_BASE):
        for filename in os.listdir(_BASE):
            if filename.endswith(".pkl") and filename != "vectorizer.pkl":
                allowed.add(filename[:-4])
    return allowed


def _sanitize_model_name(model_name: str | None) -> str:
    """
    Ensure model_name is restricted to known local model artifacts.
    Return a canonical trusted value sourced from the local allowlist.
    """
    candidate = _default_model_name() if model_name is None else model_name
    allowed = _allowed_model_names()
    if candidate not in allowed:
        candidate = _MODEL_ALIASES.get(candidate, candidate)
    if candidate not in allowed:
        raise ValueError(
            f"Unsupported model '{candidate}'. Allowed models: {sorted(allowed)}"
        )
    return next(name for name in allowed if name == candidate)


def _safe_model_path(model_name: str) -> str:
    """
    Build a model path and ensure it remains under the models base directory.
    """
    base_abs = os.path.abspath(_BASE)
    model_path = os.path.abspath(os.path.join(_BASE, f"{model_name}.pkl"))
    if os.path.commonpath([base_abs, model_path]) != base_abs:
        raise ValueError("Invalid model path")
    return model_path


def _default_model_name() -> str:
    """Return the best model name from metrics.json, or fallback to naive_bayes."""
    metrics_path = os.path.join(_BASE, "metrics.json")
    if os.path.exists(metrics_path):
        with open(metrics_path) as f:
            return json.load(f).get("best_model", "naive_bayes")
    return "naive_bayes"


def _load_artifacts(model_name: str | None = None):
    """Resolve and load vectorizer, model, and canonical model name."""
    vectorizer_path = os.path.join(_BASE, "vectorizer.pkl")
    if not os.path.exists(vectorizer_path):
        raise FileNotFoundError("Vectorizer not found. Run training first.")

    resolved_name = _sanitize_model_name(model_name)
    model_path = _safe_model_path(resolved_name)
    if not os.path.exists(model_path):
        raise FileNotFoundError(f"Model '{resolved_name}' not found at {model_path}")

    return resolved_name, _load_vectorizer(vectorizer_path), _load_model(model_path)


def _assemble_prediction_result(
    text: str,
    raw_headers: str,
    model_name: str,
    model,
    vectorizer,
    ml_prediction: str,
    ml_confidence: float | None,
) -> dict:
    """Run security rules, optional DL/vector signals, and SHAP explanation."""
    from src.security.risk_scoring import calculate_security_risk
    from src.security.rules_engine import run_security_rules
    from src.models.explainability import get_prediction_explanation

    security_analysis = calculate_security_risk(text, raw_headers)

    dl_result = {"prediction": None, "confidence": None, "model_used": None}
    try:
        dl_model = _get_dl_model()
        if dl_model is not None:
            dl_result = dl_model.predict(text)
    except Exception as e:
        logger.debug("DL prediction skipped: %s", e)

    similar_threats = []
    try:
        vector_db = _get_vector_db()
        if vector_db is not None:
            similar_threats = vector_db.search_similar(text, n_results=3)
    except Exception as e:
        logger.debug("Vector search skipped: %s", e)

    final_prediction = ml_prediction
    if dl_result["prediction"] is not None:
        dl_conf = dl_result.get("confidence", 0) or 0
        ml_conf = ml_confidence or 0
        if dl_result["prediction"] == "spam" and dl_conf > 0.7:
            final_prediction = "spam"
        elif dl_result["prediction"] != ml_prediction and dl_conf > ml_conf:
            final_prediction = dl_result["prediction"]

    if similar_threats:
        spam_matches = sum(
            1
            for m in similar_threats
            if m.get("metadata", {}).get("label") == "spam"
            and m.get("distance", 999) < 0.5
        )
        if spam_matches >= 2:
            final_prediction = "spam"
            logger.info(
                "Vector similarity override: %d close phishing matches found",
                spam_matches,
            )

    rule_eval = run_security_rules(
        security_analysis["security_flags"], security_analysis["risk_score"]
    )
    if rule_eval["rule_spam_flag"]:
        final_prediction = "spam"
        for reason in rule_eval["reason"]:
            if reason not in security_analysis["threat_reasons"]:
                security_analysis["threat_reasons"].append(reason)
        logger.info(
            "Security Rule Override: Flagging as SPAM (score=%d, reasons=%s)",
            security_analysis["risk_score"],
            rule_eval["reason"],
        )

    explanation = get_prediction_explanation(
        text, final_prediction, security_analysis, model=model, vectorizer=vectorizer
    )

    result = {
        "email_text": text,
        "prediction": final_prediction,
        "ml_prediction": ml_prediction,
        "ml_confidence": (
            round(float(ml_confidence), 3) if ml_confidence is not None else None
        ),
        "dl_prediction": dl_result.get("prediction"),
        "dl_confidence": dl_result.get("confidence"),
        "dl_model": dl_result.get("model_used"),
        "similar_threats": [
            {"distance": m["distance"], "label": m["metadata"].get("label")}
            for m in similar_threats
        ],
        "model_used": model_name,
        "security_risk_score": security_analysis["risk_score"],
        "security_risk_level": security_analysis["risk_level"],
        "security_flags": security_analysis["security_flags"],
        "threat_reasons": security_analysis["threat_reasons"],
        "threat_explanation": explanation["summary"],
        "shap_analysis": explanation.get("shap_analysis", []),
        "security_details": security_analysis["details"],
    }

    logger.info(
        "Prediction: %s (risk=%d, ml=%s, dl=%s, model=%s)",
        final_prediction,
        security_analysis["risk_score"],
        ml_prediction,
        dl_result.get("prediction"),
        model_name,
    )
    return result


def _extract_confidences(model, features) -> list[float | None]:
    """Compute calibrated probability / sigmoid confidences for a sparse batch matrix."""
    n_rows = features.shape[0]
    if hasattr(model, "predict_proba"):
        probas = model.predict_proba(features)
        return [float(max(row)) for row in probas]
    if hasattr(model, "decision_function"):
        import numpy as np

        dfs = np.atleast_1d(model.decision_function(features))
        return [float(1.0 / (1.0 + np.exp(-abs(float(val))))) for val in dfs]
    return [None] * n_rows


def predict_email(
    text: str, model_name: str | None = None, raw_headers: str = ""
) -> dict:
    """
    Classify a single email text with security scanning.
    """
    resolved_name, vectorizer, model = _load_artifacts(model_name)
    cleaned = preprocess_text(text)
    features = vectorizer.transform([cleaned])
    ml_prediction = model.predict(features)[0]
    ml_confidence = _extract_confidences(model, features)[0]

    return _assemble_prediction_result(
        text=text,
        raw_headers=raw_headers,
        model_name=resolved_name,
        model=model,
        vectorizer=vectorizer,
        ml_prediction=ml_prediction,
        ml_confidence=ml_confidence,
    )


def predict_batch(texts: list[str], model_name: str | None = None) -> list[dict]:
    """Classify multiple emails using batched preprocessing and ML vectorization."""
    if not texts:
        return []
    import pandas as pd
    from src.preprocessing.text_cleaner import vectorized_clean, remove_stopwords_series

    resolved_name, vectorizer, model = _load_artifacts(model_name)
    cleaned = remove_stopwords_series(vectorized_clean(pd.Series(texts))).tolist()
    features = vectorizer.transform(cleaned)
    ml_preds = model.predict(features)
    ml_confs = _extract_confidences(model, features)

    return [
        _assemble_prediction_result(
            text=raw_text,
            raw_headers="",
            model_name=resolved_name,
            model=model,
            vectorizer=vectorizer,
            ml_prediction=pred,
            ml_confidence=conf,
        )
        for raw_text, pred, conf in zip(texts, ml_preds, ml_confs)
    ]
