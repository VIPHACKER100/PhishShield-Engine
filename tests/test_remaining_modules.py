"""Tests for completed security, ML, streaming, integration, and CLI modules."""

import base64
import os
import sys
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import joblib
import numpy as np
import pytest
from sklearn.feature_extraction.text import TfidfVectorizer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

os.environ.setdefault("DATABASE_URL", "sqlite:///:memory:")
os.environ.setdefault("JWT_SECRET", "test-secret-for-remaining-tests-32b!")
os.environ.setdefault("ENV", "dev")


def test_rules_engine_overrides_ml_in_predict_email(tmp_path, monkeypatch):
    from sklearn.naive_bayes import MultinomialNB
    from src.models import predict as predict_mod

    vec = TfidfVectorizer()
    X = vec.fit_transform(["hello meeting", "team lunch", "win cash prize"])
    clf = MultinomialNB().fit(X, ["ham", "ham", "spam"])

    joblib.dump(vec, tmp_path / "vectorizer.pkl")
    joblib.dump(clf, tmp_path / "naive_bayes.pkl")
    monkeypatch.setattr(predict_mod, "_BASE", str(tmp_path))
    predict_mod.clear_model_caches()

    res = predict_mod.predict_email(
        "Hello team meeting at http://192.168.1.55/login", model_name="naive_bayes"
    )
    assert res["prediction"] == "spam"
    assert res["security_flags"]["ip_url"] is True
    assert any("IP address" in r for r in res["threat_reasons"])


def test_mtime_model_cache_reloads_when_file_updates(tmp_path, monkeypatch):
    from sklearn.dummy import DummyClassifier
    from src.models import predict as predict_mod

    vec = TfidfVectorizer()
    X = vec.fit_transform(["hello", "spam"])
    m1 = DummyClassifier(strategy="constant", constant="ham").fit(X, ["ham", "spam"])
    m2 = DummyClassifier(strategy="constant", constant="spam").fit(X, ["ham", "spam"])

    joblib.dump(vec, tmp_path / "vectorizer.pkl")
    model_path = tmp_path / "naive_bayes.pkl"
    joblib.dump(m1, model_path)
    monkeypatch.setattr(predict_mod, "_BASE", str(tmp_path))
    predict_mod.clear_model_caches()

    res1 = predict_mod.predict_email("hello", model_name="naive_bayes")
    assert res1["ml_prediction"] == "ham"

    joblib.dump(m2, model_path)
    new_mtime = os.path.getmtime(model_path) + 5
    os.utime(model_path, (new_mtime, new_mtime))

    res2 = predict_mod.predict_email("hello", model_name="naive_bayes")
    assert res2["ml_prediction"] == "spam"


def test_threat_intel_bad_patterns_and_risk_scoring(tmp_path, monkeypatch):
    from src.security import threat_intel, risk_scoring

    monkeypatch.setattr(threat_intel, "DB_PATH", str(tmp_path / "intel.db"))
    threat_intel.init_threat_db()
    threat_intel.add_bad_pattern(r"confirm\s+seed\s+phrase", "wallet_drain")

    match = threat_intel.check_text_patterns("Please confirm seed phrase now")
    assert match["matched"] is True

    risk = risk_scoring.calculate_security_risk("Please confirm seed phrase now")
    assert any("wallet_drain" in r for r in risk["threat_reasons"])


def test_domain_graph_clustering_and_intelligence():
    from src.security.domain_graph import DomainGraphAnalyzer, domain_graph
    from src.security.domain_intelligence import analyze_domain_intelligence

    g = DomainGraphAnalyzer()
    g.add_domain_node("bad1.example", "10.0.0.99", "RegX", is_malicious=True)
    g.add_domain_node("peer.example", "10.0.0.99", "RegX", is_malicious=False)
    info = g.cluster_analysis("peer.example")
    assert info["network_threat"] is True
    assert "bad1.example" in info["related_malicious_domains"]

    domain_graph.add_domain_node(
        "evil-hub.com", "203.0.113.5", "RegZ", is_malicious=True
    )
    domain_graph.add_domain_node(
        "lure-site.com", "203.0.113.5", "RegZ", is_malicious=False
    )
    intel = analyze_domain_intelligence(["https://lure-site.com/login"])
    assert any("threat cluster" in f for f in intel["threat_flags"])


def test_header_analyzer_detects_suspicious_relay():
    from src.security.header_analyzer import parse_headers, analyze_headers

    raw = (
        "Received: from unknown (HELO spoof.local) ([192.168.1.10])\n"
        "From: alerts@bank.com\n"
    )
    parsed = parse_headers(raw)
    res = analyze_headers(parsed)
    assert res["suspicious_relay"] is True


def test_alerts_webhook_dispatch(monkeypatch, tmp_path):
    from src.security import alerts

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ALERT_WEBHOOK_URL", "https://hooks.example.test/alert")
    with patch("src.security.alerts.urllib.request.urlopen") as mock_open:
        alerts.trigger_security_alert(
            "Phishing",
            {
                "security_risk_score": 92,
                "threat_reasons": ["ip_url"],
                "email_text": "secret",
            },
        )
        mock_open.assert_called_once()
    assert os.path.exists(tmp_path / "data" / "security_alerts.log")


def test_anonymizer_preserves_security_phrases():
    from src.utils.anonymizer import anonymize_text

    out = anonymize_text(
        "Action Required: Contact John Doe at john@example.com for Gift Card"
    )
    assert "Action Required" in out
    assert "Gift Card" in out
    assert "[EMAIL]" in out
    assert "[NAME]" in out


def test_compliance_retention_prunes_feedback_and_usage_logs(tmp_path, monkeypatch):
    from src.core.database import SessionLocal, Feedback, UsageLog, init_db
    from src.utils import compliance

    init_db()
    monkeypatch.setattr(compliance, "COMPLIANCE_LOG", str(tmp_path / "compliance.log"))
    monkeypatch.setattr(compliance, "RETENTION_DAYS", 30)

    old_ts = datetime.now(timezone.utc) - timedelta(days=60)
    session = SessionLocal()
    try:
        fb = Feedback(
            email_text="old",
            predicted_label="ham",
            correct_label="spam",
            model_used="naive_bayes",
            timestamp=old_ts,
        )
        ul = UsageLog(
            user_id=None,
            endpoint="/predict",
            request_body="{}",
            response_body="{}",
            timestamp=old_ts,
        )
        session.add_all([fb, ul])
        session.commit()
    finally:
        session.close()

    res = compliance.enforce_data_retention()
    assert res["feedback_deleted"] >= 1
    assert res["usage_logs_deleted"] >= 1


def test_explainability_unwraps_calibrated_and_voting_models():
    from sklearn.calibration import CalibratedClassifierCV
    from sklearn.ensemble import VotingClassifier
    from sklearn.naive_bayes import MultinomialNB
    from sklearn.svm import LinearSVC
    from src.models.explainability import get_prediction_explanation

    vec = TfidfVectorizer()
    X = vec.fit_transform(
        ["win free cash", "free prize now", "team meeting", "project doc"]
    )
    y = ["spam", "spam", "ham", "ham"]

    cal = CalibratedClassifierCV(LinearSVC(), cv=2).fit(X, y)
    voting = VotingClassifier(
        estimators=[
            ("nb", MultinomialNB()),
            ("svm", CalibratedClassifierCV(LinearSVC(), cv=2)),
        ],
        voting="soft",
    ).fit(X, y)

    n_feats = len(vec.get_feature_names_out())
    fake_shap_row = np.array([[0.4] + [0.0] * (n_feats - 1)])
    fake_shap = SimpleNamespace(
        LinearExplainer=MagicMock(
            return_value=MagicMock(shap_values=MagicMock(return_value=fake_shap_row))
        ),
        TreeExplainer=None,
    )
    with patch("src.models.explainability.shap", fake_shap):
        exp_cal = get_prediction_explanation(
            "win free cash", "spam", {}, model=cal, vectorizer=vec
        )
        exp_vot = get_prediction_explanation(
            "win free cash", "spam", {}, model=voting, vectorizer=vec
        )
        assert len(exp_cal["shap_analysis"]) > 0
        assert len(exp_vot["shap_analysis"]) > 0


def test_feature_store_security_matrix_ensemble_tuning_registry_ab_and_pipeline(
    tmp_path, monkeypatch
):
    from src.features import store as feat_store
    from src.features.vectorizer import extract_security_matrix, get_vectorizer
    from src.models import registry as reg_mod
    from src.models.ab_testing import ABTest
    from src.models.ensemble import train_ensemble
    from src.models.hyperparameter_tuning import tune_model
    from src.models.optimized_pipeline import OptimizedPipeline

    monkeypatch.setattr(feat_store, "FEATURE_DIR", str(tmp_path / "features"))
    monkeypatch.setattr(
        feat_store, "FEATURE_META", str(tmp_path / "features" / "meta.json")
    )
    vec = get_vectorizer("tfidf_char", min_df=1)
    texts = [
        "win free cash click http://192.168.1.1",
        "urgent prize verify account",
        "team meeting schedule tomorrow",
        "quarterly engineering report",
        "claim your free gift card",
        "code review comments ready",
    ]
    labels = ["spam", "spam", "ham", "ham", "spam", "ham"]
    X = vec.fit_transform(texts)
    feat_store.save_features(X, "test_set", dataset_version="v1", method="tfidf_char")
    assert feat_store.feature_exists("test_set")
    assert feat_store.load_features("test_set").shape == X.shape
    assert "test_set" in feat_store.list_features()

    sec_mat = extract_security_matrix(texts[:2])
    assert sec_mat.shape == (2, 9)

    ens = train_ensemble(X, labels, model_dir=str(tmp_path), kind="voting")
    assert ens.predict(X[:1])[0] in ("spam", "ham")

    tuned = tune_model(X, labels, "naive_bayes", cv=2, n_iter=2)
    assert "best_model" in tuned

    monkeypatch.setattr(reg_mod, "REGISTRY_DIR", str(tmp_path / "reg"))
    monkeypatch.setattr(
        reg_mod, "REGISTRY_PATH", str(tmp_path / "reg" / "registry.json")
    )
    reg_mod.register_model("nb", "MultinomialNB", "nb.pkl", {"f1_score": 0.9})
    reg_mod.register_model("nb", "MultinomialNB", "nb2.pkl", {"f1_score": 0.95})
    assert reg_mod.get_active_model("nb")["version"] == 2
    assert reg_mod.get_best_model()["metrics"]["f1_score"] == 0.95

    ab = ABTest("naive_bayes", "svm", split=0.5, log_path=str(tmp_path / "ab.json"))
    assert ab.select() in ("naive_bayes", "svm")
    ab.record("naive_bayes", "spam", "spam")
    ab.save()
    assert ab.summary()["naive_bayes"]["accuracy"] == 1.0

    # OptimizedPipeline save/load/predict
    from sklearn.naive_bayes import MultinomialNB

    nb = MultinomialNB().fit(X, labels)
    joblib.dump(vec, tmp_path / "v.pkl")
    joblib.dump(nb, tmp_path / "m.pkl")
    pipe = OptimizedPipeline(str(tmp_path / "v.pkl"), str(tmp_path / "m.pkl"))
    pipe.save(str(tmp_path / "pipe.pkl"))
    loaded_pipe = OptimizedPipeline.load(str(tmp_path / "pipe.pkl"))
    assert loaded_pipe.predict("win free cash")["prediction"] in ("spam", "ham")
    assert len(loaded_pipe.predict_batch(["win free cash", "team meeting"])) == 2


def test_stream_consumer_gmail_and_cli(tmp_path, monkeypatch):
    from src.integrations.gmail_client import GmailScanner
    from src.stream import consumer as consumer_mod

    # Mock KafkaConsumer
    fake_msgs = [
        SimpleNamespace(value=b"Win free money now!"),
        SimpleNamespace(value="bad_trigger"),
    ]
    fake_kafka_inst = MagicMock()
    fake_kafka_inst.__iter__.return_value = iter(fake_msgs)

    def _fake_process(text):
        if text == "bad_trigger":
            raise RuntimeError("boom")
        return {
            "prediction": "spam",
            "security_risk_score": 80,
            "threat_reasons": ["t"],
        }

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        consumer_mod, "KafkaConsumer", MagicMock(return_value=fake_kafka_inst)
    )
    c = consumer_mod.EmailStreamConsumer(
        broker_url="localhost:9092", topic="test_topic"
    )
    monkeypatch.setattr(c, "process", _fake_process)
    c.listen(max_messages=2)
    assert (tmp_path / "logs" / "stream_dlq.log").exists()

    # GmailScanner mocked
    payload_bytes = base64.urlsafe_b64encode(b"Urgent phishing verify account").decode()
    fake_service = MagicMock()
    fake_service.users().messages().list().execute.return_value = {
        "messages": [{"id": "m1"}]
    }
    fake_service.users().messages().get().execute.return_value = {
        "payload": {"mimeType": "text/plain", "body": {"data": payload_bytes}}
    }
    scanner = GmailScanner.__new__(GmailScanner)
    scanner.service = fake_service
    with patch(
        "src.integrations.gmail_client.predict_email",
        return_value={"prediction": "spam", "security_risk_score": 85},
    ):
        scanner.scan_inbox(max_results=1)
        fake_service.users().messages().batchModify.assert_called_once()
