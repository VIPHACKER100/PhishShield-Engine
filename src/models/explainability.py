"""
Explainability Layer — Provide reasoning and feature importance for predictions using SHAP.
"""

from types import SimpleNamespace
import numpy as np
from src.preprocessing.text_cleaner import preprocess_text
from src.utils.logger import logger

try:
    import shap
except ImportError:
    shap = SimpleNamespace(LinearExplainer=None, TreeExplainer=None)


def _compute_single_model_shap(target_model, vec_text, bg_text):
    """Compute SHAP values for a single sklearn/Pipeline/Calibrated estimator."""
    steps = getattr(target_model, "steps", None)
    is_pipeline = isinstance(steps, list) and len(steps) > 0
    estimator = steps[-1][1] if is_pipeline else target_model
    X_input = (
        target_model[:-1].transform(vec_text)
        if is_pipeline and len(steps) > 1
        else vec_text
    )
    bg_input = (
        target_model[:-1].transform(bg_text)
        if is_pipeline and len(steps) > 1
        else bg_text
    )

    if type(estimator).__name__ == "CalibratedClassifierCV":
        cal_list = getattr(estimator, "calibrated_classifiers_", None)
        if isinstance(cal_list, list) and cal_list:
            estimator = cal_list[0].estimator

    if type(estimator).__name__ in ("MultinomialNB", "ComplementNB") and hasattr(
        estimator, "feature_log_prob_"
    ):
        log_prob = estimator.feature_log_prob_
        if log_prob.shape[0] >= 2:
            arr = (
                X_input.toarray()[0]
                if hasattr(X_input, "toarray")
                else np.asarray(X_input)[0]
            )
            diff = (
                log_prob[0] - log_prob[1]
                if type(estimator).__name__ == "ComplementNB"
                else log_prob[1] - log_prob[0]
            )
            return np.asarray(diff * arr, dtype=float)

    tree_types = (
        "RandomForestClassifier",
        "HistGradientBoostingClassifier",
        "LGBMClassifier",
        "DecisionTreeClassifier",
    )
    if type(estimator).__name__ in tree_types and getattr(shap, "TreeExplainer", None):
        explainer = shap.TreeExplainer(estimator)
        dense_in = X_input.toarray() if hasattr(X_input, "toarray") else X_input
        shap_values = explainer.shap_values(dense_in)
    elif getattr(shap, "LinearExplainer", None):
        explainer = shap.LinearExplainer(estimator, bg_input)
        shap_values = explainer.shap_values(X_input)
    else:
        return None

    if isinstance(shap_values, list):
        vals = shap_values[1][0] if len(shap_values) > 1 else shap_values[0][0]
    else:
        vals = shap_values[0]
    return np.asarray(vals, dtype=float)


def get_prediction_explanation(
    text: str, prediction: str, security_results: dict, model=None, vectorizer=None
) -> dict:
    """
    Generate a human-readable explanation and SHAP feature importances.
    """
    clean_text = preprocess_text(text)

    # 1. Extract security logic (Deterministic rules)
    sec_reasons = security_results.get("threat_reasons", [])
    risk_level = security_results.get("risk_level", "LOW")

    shap_keywords = []

    # 2. Extract ML Feature Importance (SHAP)
    if model and vectorizer and shap is not None:
        try:
            vec_text = vectorizer.transform([clean_text])
            bg_text = vectorizer.transform([""])
            feature_names = np.array(vectorizer.get_feature_names_out())

            vals = None
            estimators = getattr(model, "estimators_", None)
            if isinstance(estimators, list) and estimators:
                per_est = []
                for est in estimators:
                    try:
                        est_vals = _compute_single_model_shap(est, vec_text, bg_text)
                        if est_vals is not None and est_vals.shape[0] == len(
                            feature_names
                        ):
                            per_est.append(est_vals)
                    except Exception:
                        continue
                if per_est:
                    vals = np.mean(per_est, axis=0)
            else:
                vals = _compute_single_model_shap(model, vec_text, bg_text)

            if vals is not None:
                top_indices = np.argsort(-np.abs(vals))[:5]
                for idx in top_indices:
                    if vals[idx] != 0:
                        raw_feat = str(feature_names[idx])
                        if raw_feat.startswith(("word__", "char__")):
                            raw_feat = raw_feat.split("__", 1)[1]
                        shap_keywords.append(
                            {
                                "word": raw_feat,
                                "impact": round(float(vals[idx]), 4),
                            }
                        )
        except Exception as e:
            logger.debug("SHAP explanation skipped: %s", e)

    # 3. Construct summary
    if prediction == "spam":
        summary = "Classified as SPAM. "
        factors = []
        if sec_reasons:
            factors.append(f"Detected {len(sec_reasons)} security threats.")
        if shap_keywords:
            top_words = [kw["word"] for kw in shap_keywords if kw["impact"] > 0][:3]
            if top_words:
                factors.append(
                    f"Suspicious semantic patterns identified around: {', '.join(top_words)}."
                )

        if not factors:
            summary += "Based on deep model confidence patterns."
        else:
            summary += " ".join(factors)
    else:
        summary = "Classified as HAM (Safe). No significant threats detected."

    return {
        "summary": summary,
        "risk_level": risk_level,
        "shap_analysis": shap_keywords,
        "security_threats": sec_reasons,
    }
