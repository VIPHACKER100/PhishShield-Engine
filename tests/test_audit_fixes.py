"""
Regression tests for all verified security, API, heuristic, and ML pipeline fixes.
"""

import json
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import numpy as np
import pandas as pd
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

os.environ.setdefault("DATABASE_URL", "sqlite:///:memory:")
os.environ.setdefault("JWT_SECRET", "test-secret-for-regression-suite-32b")
os.environ.setdefault("ENV", "dev")

from src.core.database import SessionLocal, User, Feedback, init_db
from src.api import auth as auth_mod
from src.api.app import app


@pytest.fixture
def client():
    init_db()
    with TestClient(app) as c:
        yield c


# ---------------------------------------------------------------------------
# 1. Auth, Lockout, Revocation, Production Guards, CORS, Validation
# ---------------------------------------------------------------------------


def test_masked_api_key_fallback_rejected(client):
    """Truncated display prefix stored in `User.api_key` must never authenticate."""
    username = f"maskuser_{uuid.uuid4().hex[:8]}"
    reg = client.post(
        "/auth/register",
        json={"username": username, "password": "StrongPass@123"},
    )
    assert reg.status_code == 200
    full_key = reg.json()["api_key"]
    assert auth_mod.verify_api_key(full_key) == username

    session = SessionLocal()
    try:
        user = session.query(User).filter_by(username=username).first()
        assert user is not None
        assert user.api_key is not None and user.api_key.endswith("...")
        masked_value = user.api_key
    finally:
        session.close()

    assert auth_mod.verify_api_key(masked_value) is None


def test_expired_lockout_resets_counter(client):
    """After lockout expires, 1 wrong password attempt must not immediately re-lock."""
    username = f"lockuser_{uuid.uuid4().hex[:8]}"
    pwd = "StrongPass@123"
    assert (
        client.post(
            "/auth/register", json={"username": username, "password": pwd}
        ).status_code
        == 200
    )

    session = SessionLocal()
    try:
        user = session.query(User).filter_by(username=username).first()
        user.failed_login_attempts = auth_mod.LOGIN_MAX_ATTEMPTS
        user.locked_until = datetime.now(timezone.utc) - timedelta(minutes=1)
        session.commit()
    finally:
        session.close()

    # 1 bad attempt clears expired lockout -> count becomes 1 (< LOGIN_MAX_ATTEMPTS)
    assert auth_mod.authenticate_user(username, "WrongPass@123") is None
    # Valid password right after should succeed (account was NOT re-locked on 1 bad attempt)
    login_res = auth_mod.authenticate_user(username, pwd)
    assert login_res is not None
    assert login_res["username"] == username


def test_duplicate_registration_integrity_error_returns_409(client, monkeypatch):
    """Concurrent race causing IntegrityError during register returns ValueError / 409."""
    from sqlalchemy.exc import IntegrityError

    orig_add = SessionLocal

    class _FakeSession:
        def __init__(self, real):
            self._real = real

        def query(self, *args, **kwargs):
            return self._real.query(*args, **kwargs)

        def add(self, obj):
            return self._real.add(obj)

        def commit(self):
            raise IntegrityError("INSERT", {}, Exception("UNIQUE constraint failed"))

        def rollback(self):
            return self._real.rollback()

        def close(self):
            return self._real.close()

    monkeypatch.setattr(auth_mod, "SessionLocal", lambda: _FakeSession(orig_add()))
    res = client.post(
        "/auth/register",
        json={"username": f"race_{uuid.uuid4().hex[:8]}", "password": "StrongPass@123"},
    )
    assert res.status_code == 409


def test_logout_requires_bearer_jwt_and_is_idempotent(client):
    """Logout rejects X-API-Key (400) and cleanly succeeds twice for a Bearer JWT."""
    username = f"logout_{uuid.uuid4().hex[:8]}"
    pwd = "StrongPass@123"
    reg = client.post("/auth/register", json={"username": username, "password": pwd})
    api_key = reg.json()["api_key"]
    token = client.post(
        "/auth/login", json={"username": username, "password": pwd}
    ).json()["token"]

    api_key_logout = client.post("/auth/logout", headers={"X-API-Key": api_key})
    assert api_key_logout.status_code == 400

    first = client.post("/auth/logout", headers={"Authorization": f"Bearer {token}"})
    assert first.status_code == 200
    assert auth_mod.revoke_token(token) is True
    assert auth_mod.verify_token(token) is None


def test_staging_env_hides_dev_token_and_enforces_jwt_secret(
    client, monkeypatch, tmp_path
):
    """ENV=staging must suppress _dev_token and reject missing JWT_SECRET in SecretsVault."""
    from src.utils.secrets import SecretsVault

    username = f"stage_{uuid.uuid4().hex[:8]}"
    client.post(
        "/auth/register", json={"username": username, "password": "StrongPass@123"}
    )

    monkeypatch.setenv("ENV", "staging")
    res = client.post("/auth/password-reset-request", json={"username": username})
    assert res.status_code == 200
    assert "_dev_token" not in res.json()

    monkeypatch.delenv("JWT_SECRET", raising=False)
    monkeypatch.delenv("APP_SECRET_KEY", raising=False)
    monkeypatch.setattr("src.utils.secrets._ENV", "staging")
    with pytest.raises(RuntimeError):
        SecretsVault(secrets_file=str(tmp_path / "missing_secrets.json"))


def test_cors_headers_present_on_early_403_response(client):
    """Outermost CORSMiddleware must attach ACAO header even when inner middleware returns 403."""
    res = client.post(
        "/analyze-security",
        json={"text": "test"},
        headers={
            "Origin": "http://localhost:8000",
            "User-Agent": "sqlmap/1.6",
        },
    )
    assert res.status_code == 403
    assert res.headers.get("access-control-allow-origin") == "http://localhost:8000"


def test_empty_after_sanitization_rejected(client):
    """Whitespace/control-only inputs must fail validation with 422."""
    from src.api.schemas import PredictRequest, BatchPredictRequest, FeedbackRequest

    with pytest.raises(ValidationError):
        PredictRequest(text="   \x00\x01   ")
    with pytest.raises(ValidationError):
        BatchPredictRequest(emails=["\x00  \t "])
    with pytest.raises(ValidationError):
        FeedbackRequest(
            email_text=" \x00 ",
            predicted_label="spam",
            correct_label="ham",
        )

    res = client.post("/predict", json={"text": "   \x00   "})
    assert res.status_code == 422


# ---------------------------------------------------------------------------
# 2. Security Heuristics & Forensics Regression Tests
# ---------------------------------------------------------------------------


def test_homograph_detector_allows_digits_and_legit_idn_catches_spoofs():
    from src.security.homograph_detector import detect_homograph

    # Digits in legitimate domains must NOT trigger homograph
    assert (
        detect_homograph("https://office365.com/login")["homograph_detected"] is False
    )
    assert (
        detect_homograph("https://s3.amazonaws.com/bucket")["homograph_detected"]
        is False
    )
    assert detect_homograph("https://münchen.de/info")["homograph_detected"] is False

    # Mixed Cyrillic 'а' + Latin 'pple.com' MUST trigger
    spoof = detect_homograph("https://\u0430pple.com/verify")
    assert spoof["homograph_detected"] is True

    # Punycode domain MUST trigger
    puny = detect_homograph("https://login.xn--pple-43d.com")
    assert puny["homograph_detected"] is True
    assert any("punycode" in d for d in puny["spoofed_domains"])


def test_url_extractor_and_normalizer_and_threat_intel_ports(tmp_path, monkeypatch):
    from src.security.url_extractor import extract_urls
    from src.security.url_normalizer import normalize_url
    from src.security import threat_intel

    prefix = "A " * 4500  # > 8192 chars
    urls = extract_urls(f"{prefix}Visit HTTPS://EARN-MONEY.XYZ/claim.")
    assert any("EARN-MONEY.XYZ/claim" in u for u in urls)
    assert all(not u.endswith(".") for u in urls)

    norm = normalize_url("HTTPS://PAYPAL.COM/Login")
    assert norm["scheme"] == "https"
    assert norm["normalized_host"] == "paypal.com"

    monkeypatch.setattr(threat_intel, "DB_PATH", str(tmp_path / "ti.db"))
    threat_intel.init_threat_db()
    assert (
        threat_intel.check_domain_reputation("earn-money.xyz:8080")["known_threat"]
        is True
    )
    assert (
        threat_intel.check_domain_reputation("login.earn-money.xyz")["known_threat"]
        is True
    )


def test_brand_spoof_url_features_script_obfuscation_and_behavior():
    from src.security.brand_spoof_detector import detect_brand_impersonation
    from src.security.url_features import get_url_security_features
    from src.security.script_detector import detect_script_types
    from src.security.obfuscation_detector import detect_obfuscation
    from src.security.text_behavior import analyze_text_behavior

    assert (
        detect_brand_impersonation("", ["https://www.paypal.co.uk/signin"])[
            "brand_impersonation_detected"
        ]
        is False
    )
    assert (
        detect_brand_impersonation("", ["https://paypal.xyz/verify"])[
            "brand_impersonation_detected"
        ]
        is True
    )
    assert (
        detect_brand_impersonation("", ["https://paypal-verify.com/login"])[
            "brand_impersonation_detected"
        ]
        is True
    )

    # Path digits must not be classified as host IPv4
    feats = get_url_security_features(
        "Download https://github.com/org/repo/releases/1.2.3.4"
    )
    assert feats["has_ip_url"] is False

    # Isolated Greek symbol in normal prose should not trigger mixed-script attack
    assert (
        detect_script_types("Significance threshold α = 0.05 in report")["mixed_script"]
        is False
    )

    # Email footer dividers must not trigger obfuscation
    obf = detect_obfuscation(
        "Please see attached report.\n----------------------------------------"
    )
    assert obf["is_obfuscated"] is False

    # Substrings inside benign words ("wonderful", "freedom") must not trigger cues
    beh = analyze_text_behavior("Have a wonderful day full of freedom!")
    assert beh["is_urgent"] is False
    assert beh["is_reward_bait"] is False


def test_header_analyzer_stops_at_body_and_handles_display_spoof_and_rfc1918():
    from src.security.header_analyzer import analyze_headers, parse_headers

    raw = (
        'From: "support@paypal.com" <attacker@evil.tk>\n'
        "Return-Path: <bounce@evil.tk>\n"
        "Authentication-Results: mx1.example.com; spf=pass\n"
        "Authentication-Results: mx2.example.com; dkim=fail\n"
        "Received: from [172.16.4.10] by mx1.example.com\n"
        "\n"
        "From: president@whitehouse.gov\n"
        "Subject: Body line should be ignored\n"
    )
    parsed = parse_headers(raw)
    assert parsed["from"] == '"support@paypal.com" <attacker@evil.tk>'
    assert len(parsed["authentication_results_list"]) == 2

    res = analyze_headers(parsed)
    assert res["is_spoofed"] is True
    assert res["suspicious_relay"] is True
    assert any("DKIM authentication failed" in t for t in res["threats"])
    assert any("private-IP" in t for t in res["threats"])


# ---------------------------------------------------------------------------
# 3. ML, Explainability, Adaptive Learning, Vector Search & Drift Monitor
# ---------------------------------------------------------------------------


def test_explainability_supports_multinomial_nb():
    from src.models.explainability import get_prediction_explanation

    texts = [
        "free money click win prize",
        "free cash urgent claim now",
        "quarterly meeting schedule agenda",
        "project update notes team",
    ]
    labels = ["spam", "spam", "ham", "ham"]
    vec = TfidfVectorizer()
    X = vec.fit_transform(texts)
    clf = MultinomialNB().fit(X, labels)

    exp = get_prediction_explanation(
        text="Claim free money prize now",
        prediction="spam",
        security_results={"threat_reasons": [], "risk_level": "LOW"},
        model=clf,
        vectorizer=vec,
    )
    assert len(exp["shap_analysis"]) > 0


def test_predict_ensemble_aliases_and_missing_models_raises(tmp_path, monkeypatch):
    from src.models import predict as predict_mod

    monkeypatch.setattr(predict_mod, "_BASE", str(tmp_path))
    with pytest.raises(FileNotFoundError):
        predict_mod.predict_email("Hello", model_name="nonexistent")

    (tmp_path / "ensemble_model.pkl").write_bytes(b"stub")
    assert predict_mod._sanitize_model_name("ensemble_voting") == "ensemble_model"
    assert predict_mod._sanitize_model_name("ensemble_stacking") == "ensemble_model"


def test_adaptive_learner_watermark_prevents_duplicate_retrain(tmp_path, monkeypatch):
    from src.models.adaptive_learning import AdaptiveLearner

    init_db()
    session = SessionLocal()
    try:
        fb = Feedback(
            email_text=f"Unique adaptive sample {uuid.uuid4().hex}",
            predicted_label="ham",
            correct_label="spam",
            model_used="naive_bayes",
        )
        session.add(fb)
        session.commit()
        fb_id = fb.id
    finally:
        session.close()

    state_file = tmp_path / "adaptive_state.json"
    learner = AdaptiveLearner(threshold=1, state_path=str(state_file))
    retrain_calls = []
    monkeypatch.setattr(
        learner, "_run_retraining_job", lambda df: retrain_calls.append(len(df))
    )

    learner.check_and_retrain()
    assert len(retrain_calls) == 1
    assert (
        json.loads(state_file.read_text(encoding="utf-8"))["last_feedback_id"] >= fb_id
    )

    # Second run with no new Feedback rows should NOT trigger retrain
    learner.check_and_retrain()
    assert len(retrain_calls) == 1


def test_vector_search_clamps_n_results():
    from src.models.vector_search import VectorSearchDB

    db = VectorSearchDB()
    db.collection = MagicMock()
    db.collection.count.return_value = 1
    db.collection.query.return_value = {
        "ids": [["id1"]],
        "documents": [["doc1"]],
        "metadatas": [[{"label": "spam"}]],
        "distances": [[0.1]],
    }
    db.encoder = MagicMock()
    db.encoder.encode.return_value = np.array([0.1, 0.2])

    matches = db.search_similar("test email", n_results=5)
    assert len(matches) == 1
    assert db.collection.query.call_args.kwargs["n_results"] == 1


def test_drift_monitor_preprocesses_live_text_and_caps_log(tmp_path, monkeypatch):
    from src.models import drift_monitor as dm_mod

    log_path = tmp_path / "drift_log.json"
    log_path.write_text(json.dumps([{"i": i} for i in range(1005)]), encoding="utf-8")
    monkeypatch.setattr(dm_mod, "DRIFT_LOG", str(log_path))

    mon = dm_mod.DriftMonitor()
    mon.compute_training_stats(
        ["spam", "ham"],
        ["free cash claim prize", "team meeting schedule tomorrow"],
    )
    res = mon.check(
        ["spam", "ham"],
        ["FREE!! Cash 123 claim prize!", "Team meeting schedule tomorrow!"],
    )
    assert "has_drift" in res
    saved = json.loads(log_path.read_text(encoding="utf-8"))
    assert len(saved) == 1000


def test_combined_vectorizer_and_cleaning_preserves_spoofs_and_tlds(tmp_path):
    from sklearn.pipeline import FeatureUnion
    from src.features.vectorizer import fit_and_save, get_vectorizer
    from src.preprocessing.text_cleaner import preprocess_text

    cleaned = preprocess_text(
        "Urgent paypa1 alert! Claim $500 at https://paypa1.xyz/login 1234"
    )
    assert "paypa1" in cleaned
    assert "currencytoken" in cleaned
    assert "host paypa1" in cleaned
    assert "tld xyz" in cleaned
    assert "1234" not in cleaned
    assert "500" not in cleaned

    vec = get_vectorizer("tfidf_combined", min_df=1)
    assert isinstance(vec, FeatureUnion)
    vec_path = tmp_path / "_test_vec.pkl"
    _, X = fit_and_save(
        ["paypa1 verify account", "team meeting tomorrow", "click free cash"],
        method="tfidf_combined",
        path=str(vec_path),
    )
    assert X.shape[0] == 3
    assert vec_path.exists()


def test_complement_nb_shap_and_tune_all_works(tmp_path):
    from sklearn.naive_bayes import ComplementNB
    from src.features.vectorizer import get_vectorizer
    from src.models.explainability import get_prediction_explanation
    from src.models.hyperparameter_tuning import tune_all

    texts = [
        "free money click win prize",
        "free cash urgent claim now",
        "paypa1 account verify billing",
        "quarterly meeting schedule agenda",
        "project update notes team",
        "github pull request merged",
    ] * 2
    labels = ["spam", "spam", "spam", "ham", "ham", "ham"] * 2
    vec = get_vectorizer("tfidf_combined", min_df=1)
    X = vec.fit_transform(texts)
    clf = ComplementNB(alpha=0.1).fit(X, labels)

    exp = get_prediction_explanation(
        text="Claim free money prize now",
        prediction="spam",
        security_results={"threat_reasons": [], "risk_level": "LOW"},
        model=clf,
        vectorizer=vec,
    )
    assert len(exp["shap_analysis"]) > 0
    assert all(
        not item["word"].startswith(("word__", "char__"))
        for item in exp["shap_analysis"]
    )

    tuned = tune_all(X, labels, model_dir=str(tmp_path / "tuned"), n_iter=1)
    assert "naive_bayes" in tuned
    assert (tmp_path / "tuned" / "optimized_naive_bayes.pkl").exists()
    assert (tmp_path / "tuned" / "optimized_svm.pkl").exists()


def test_threat_intel_cache_invalidates_on_mutation(tmp_path, monkeypatch):
    from src.security import threat_intel

    monkeypatch.setattr(threat_intel, "DB_PATH", str(tmp_path / "ti_cache.db"))
    threat_intel._invalidate_cache()
    threat_intel.init_threat_db()

    assert (
        threat_intel.check_domain_reputation("fresh-evil.xyz")["known_threat"] is False
    )
    threat_intel.report_malicious_domain("fresh-evil.xyz", "Added dynamically")
    assert (
        threat_intel.check_domain_reputation("sub.fresh-evil.xyz")["known_threat"]
        is True
    )

    assert threat_intel.check_text_patterns("custom-token-phish-42")["matched"] is False
    threat_intel.add_bad_pattern(r"custom-token-phish-\d+", "custom_phish")
    assert (
        threat_intel.check_text_patterns("see custom-token-phish-42")["matched"] is True
    )
    threat_intel._invalidate_cache()


def test_predict_batch_vectorized_matches_single_predictions(tmp_path, monkeypatch):
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.naive_bayes import MultinomialNB
    import joblib
    from src.models import predict as pred_mod

    vec = TfidfVectorizer()
    X = vec.fit_transform(
        ["free prize win", "claim money now", "team meeting", "project update"]
    )
    clf = MultinomialNB().fit(X, ["spam", "spam", "ham", "ham"])
    joblib.dump(vec, tmp_path / "vectorizer.pkl")
    joblib.dump(clf, tmp_path / "naive_bayes.pkl")

    monkeypatch.setattr(pred_mod, "_BASE", str(tmp_path))
    pred_mod.clear_model_caches()
    with patch(
        "src.models.predict.DeepLearningModel.load", side_effect=RuntimeError("no dl")
    ), patch(
        "src.models.predict.VectorSearchDB.initialize",
        side_effect=RuntimeError("no vec"),
    ):
        batch = pred_mod.predict_batch(
            ["free prize win", "team meeting"], model_name="naive_bayes"
        )
    assert len(batch) == 2
    assert batch[0]["prediction"] == "spam"
    assert batch[1]["prediction"] == "ham"
    pred_mod.clear_model_caches()
