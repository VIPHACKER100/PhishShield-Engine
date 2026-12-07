import asyncio
import html
import json
import os
import time
from datetime import datetime, timezone
from typing import Optional
from fastapi import APIRouter, HTTPException, Depends, Request
from fastapi.responses import JSONResponse
from arq import create_pool
from arq.connections import RedisSettings

from src.api.auth import log_usage
from src.api.limiter import limiter as _limiter
from src.api.schemas import PredictRequest, BatchPredictRequest, FeedbackRequest
from src.api.dependencies import ab_test, get_current_user, optional_auth
from src.core.database import User
from src.models.predict import (
    _allowed_model_names,
    predict_email,
    predict_batch,
)
from src.models.feedback import save_feedback, feedback_count
from src.security.alerts import trigger_security_alert
from src.utils.logger import logger
from src.utils.anonymizer import anonymize_text

router = APIRouter(tags=["predict"])

# ---------------------------------------------------------------------------
# ARQ pool (lazy-initialized with failure cooldown)
# ---------------------------------------------------------------------------

_arq_pool = None
_arq_lock = asyncio.Lock()
_arq_last_failed_at: float = 0.0
_ARQ_RETRY_COOLDOWN_SEC = 30.0
_sync_drift_buffer: list[tuple[str, str]] = []
_DRIFT_BATCH_SIZE = 20


async def _get_arq_pool():
    """Lazily create and cache the ARQ Redis connection pool with failure cooldown."""
    global _arq_pool, _arq_last_failed_at
    if _arq_pool is not None:
        return _arq_pool
    if time.monotonic() - _arq_last_failed_at < _ARQ_RETRY_COOLDOWN_SEC:
        return None
    async with _arq_lock:
        if (
            _arq_pool is None
            and time.monotonic() - _arq_last_failed_at >= _ARQ_RETRY_COOLDOWN_SEC
        ):
            redis_host = os.getenv("REDIS_HOST", "localhost")
            redis_port = int(os.getenv("REDIS_PORT", "6379"))
            redis_password = os.getenv("REDIS_PASSWORD") or None
            try:
                _arq_pool = await create_pool(
                    RedisSettings(
                        host=redis_host, port=redis_port, password=redis_password
                    )
                )
            except Exception as e:
                _arq_last_failed_at = time.monotonic()
                logger.warning(
                    "ARQ pool unavailable (Redis not running?): %s. Falling back to sync.",
                    e,
                )
    return _arq_pool


def _run_sync_drift_check(prediction: str, text: str) -> None:
    """Buffer predictions and run drift check on batch intervals."""
    _sync_drift_buffer.append((prediction, text))
    if len(_sync_drift_buffer) < _DRIFT_BATCH_SIZE:
        return
    batch = _sync_drift_buffer.copy()
    _sync_drift_buffer.clear()

    from src.models.drift_monitor import DriftMonitor

    monitor = DriftMonitor.from_baseline()
    if monitor.training_stats:
        preds = [p for p, _ in batch]
        texts = [t for _, t in batch]
        monitor.check(preds, texts)


# ---------------------------------------------------------------------------
# Endpoints (with per-IP Rate Limiting & Anti-Abuse Controls)
# ---------------------------------------------------------------------------


@router.post("/predict")
@_limiter.limit("15/minute")
async def predict(
    request: Request,
    body: PredictRequest,
    user: Optional[User] = Depends(optional_auth),
):
    try:
        raw_text = html.unescape(body.text)
        raw_headers = html.unescape(body.headers or "")

        model_name = body.model
        if model_name is None and os.getenv("ENABLE_AB_TEST", "false").lower() in (
            "true",
            "1",
        ):
            available = _allowed_model_names()
            if ab_test.model_a in available and ab_test.model_b in available:
                model_name = ab_test.select()

        result = await asyncio.to_thread(
            predict_email, raw_text, model_name, raw_headers
        )
        logger.info("Email prediction: %s", result["prediction"])

        if user is not None:
            log_usage(
                user.id,
                "/predict",
                json.dumps(
                    {"model": result.get("model_used"), "length": len(raw_text)}
                ),
                json.dumps(
                    {
                        "prediction": result.get("prediction"),
                        "security_risk_score": result.get("security_risk_score"),
                    }
                ),
            )

        # Enqueue background tasks via ARQ (falls back to sync if Redis unavailable)
        pool = await _get_arq_pool()
        enqueued = False
        if pool:
            try:
                await pool.enqueue_job("check_drift", raw_text, result["prediction"])
                if result.get("security_risk_score", 0) >= 75:
                    await pool.enqueue_job(
                        "send_security_alert", "Phishing Detection", result
                    )
                enqueued = True
            except Exception as e:
                logger.warning("ARQ enqueue failed, falling back to sync: %s", e)

        if not enqueued:
            await asyncio.to_thread(
                _run_sync_drift_check, result["prediction"], raw_text
            )
            if result.get("security_risk_score", 0) >= 75:
                await asyncio.to_thread(
                    trigger_security_alert, "Phishing Detection", result
                )

        return result
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except FileNotFoundError as e:
        raise HTTPException(status_code=503, detail=str(e))
    except Exception as e:
        logger.error("Prediction error: %s", str(e), exc_info=True)
        raise HTTPException(status_code=500, detail="Internal prediction error")


@router.post("/analyze-security")
@_limiter.limit("15/minute")
async def analyze_security_endpoint(request: Request, body: PredictRequest):
    from src.security.risk_scoring import calculate_security_risk

    try:
        raw_text = html.unescape(body.text)
        raw_headers = html.unescape(body.headers or "")
        analysis = await asyncio.to_thread(
            calculate_security_risk, raw_text, raw_headers
        )
        return analysis
    except Exception as e:
        logger.error("Security analysis error: %s", e)
        raise HTTPException(status_code=500, detail="Security scanning failed")


@router.post("/predict/batch")
@_limiter.limit("5/minute")
async def predict_batch_endpoint(
    request: Request,
    body: BatchPredictRequest,
    user: User = Depends(get_current_user),
):
    try:
        raw_emails = [html.unescape(e) for e in body.emails]
        results = await asyncio.to_thread(predict_batch, raw_emails, body.model_name)
        log_usage(
            user.id,
            "/predict/batch",
            json.dumps({"count": len(raw_emails), "model": body.model_name}),
            json.dumps({"count": len(results)}),
        )
        return {"results": results, "count": len(results)}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except FileNotFoundError as e:
        raise HTTPException(status_code=503, detail=str(e))
    except Exception as e:
        logger.error("Batch prediction error: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="Internal prediction error")


@router.post("/export-report")
@_limiter.limit("10/minute")
async def export_report_endpoint(request: Request, body: PredictRequest):
    from src.security.risk_scoring import calculate_security_risk
    from src.security.url_extractor import extract_urls

    try:
        raw_text = html.unescape(body.text)
        raw_headers = html.unescape(body.headers or "")
        analysis = await asyncio.to_thread(
            calculate_security_risk, raw_text, raw_headers
        )
        report = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "original_email": raw_text,
            "extracted_urls": extract_urls(raw_text),
            "forensic_analysis": analysis,
        }
        return JSONResponse(content=report)
    except Exception as e:
        logger.error("Export report error: %s", e)
        raise HTTPException(status_code=500, detail="Failed to generate report")


@router.post("/feedback")
@_limiter.limit("10/minute")
async def submit_feedback(
    request: Request,
    body: FeedbackRequest,
    user: Optional[User] = Depends(optional_auth),
):
    clean_text = anonymize_text(html.unescape(body.email_text))
    user_id = user.id if user else None
    entry = save_feedback(
        email_text=clean_text,
        predicted_label=body.predicted_label,
        correct_label=body.correct_label,
        model_used=body.model_used,
        user_id=user_id,
    )
    ab_test.record(body.model_used, body.predicted_label, body.correct_label)
    ab_test.save()
    return {"status": "recorded", "feedback_total": feedback_count(), "entry": entry}
