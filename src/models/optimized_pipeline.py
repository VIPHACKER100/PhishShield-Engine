"""
Optimized Pipeline — Single serialized prediction pipeline for low-latency inference.
"""

import os
import joblib
import numpy as np
from src.preprocessing.text_cleaner import preprocess_text
from src.utils.logger import logger


class OptimizedPipeline:
    """
    Single object that wraps vectorizer + model for fast, single-call predictions.
    Avoids re-loading from disk on every request.
    """

    def __init__(self, vectorizer_path: str, model_path: str):
        self.vectorizer = joblib.load(vectorizer_path)
        self.model = joblib.load(model_path)
        self._has_proba = hasattr(self.model, "predict_proba")
        self._has_decision = hasattr(self.model, "decision_function")
        logger.info(
            "OptimizedPipeline loaded: vectorizer=%s model=%s",
            vectorizer_path,
            model_path,
        )

    def _preprocess(self, text: str) -> str:
        """Use the unified preprocessing pipeline so inference matches training."""
        return preprocess_text(text)

    def _compute_confidence(self, features, idx: int = 0) -> float | None:
        if self._has_proba:
            proba = self.model.predict_proba(features)[idx]
            return round(float(max(proba)), 4)
        if self._has_decision:
            df_val = float(self.model.decision_function(features)[idx])
            return round(float(1.0 / (1.0 + np.exp(-abs(df_val)))), 4)
        return None

    def predict(self, text: str) -> dict:
        cleaned = self._preprocess(text)
        features = self.vectorizer.transform([cleaned])
        prediction = self.model.predict(features)[0]
        return {
            "prediction": prediction,
            "confidence": self._compute_confidence(features, 0),
        }

    def predict_batch(self, texts: list[str]) -> list[dict]:
        """Batch prediction — vectorize all at once for efficiency."""
        cleaned = [self._preprocess(t) for t in texts]
        features = self.vectorizer.transform(cleaned)
        predictions = self.model.predict(features)
        results = []
        if self._has_proba:
            probas = self.model.predict_proba(features)
            for pred, proba in zip(predictions, probas):
                results.append(
                    {"prediction": pred, "confidence": round(float(max(proba)), 4)}
                )
        elif self._has_decision:
            dfs = self.model.decision_function(features)
            for pred, df_val in zip(predictions, dfs):
                conf = round(float(1.0 / (1.0 + np.exp(-abs(float(df_val))))), 4)
                results.append({"prediction": pred, "confidence": conf})
        else:
            for pred in predictions:
                results.append({"prediction": pred, "confidence": None})
        return results

    def save(self, path: str):
        """Serialize the entire pipeline as one file."""
        out_dir = os.path.dirname(path)
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
        joblib.dump({"vectorizer": self.vectorizer, "model": self.model}, path)
        logger.info("Saved optimized pipeline → %s", path)

    @classmethod
    def load(cls, path: str) -> "OptimizedPipeline":
        """Load a previously saved optimized pipeline."""
        data = joblib.load(path)
        instance = cls.__new__(cls)
        instance.vectorizer = data["vectorizer"]
        instance.model = data["model"]
        instance._has_proba = hasattr(instance.model, "predict_proba")
        instance._has_decision = hasattr(instance.model, "decision_function")
        logger.info("Loaded optimized pipeline from %s", path)
        return instance
