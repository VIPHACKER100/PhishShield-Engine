"""Regression tests verifying security, ML, and utility bug fixes."""

import os
import sys

import pandas as pd
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

os.environ.setdefault("DATABASE_URL", "sqlite:///:memory:")
os.environ.setdefault("JWT_SECRET", "test-secret-for-regression-tests-32b!")
os.environ.setdefault("ENV", "dev")


def test_url_shortener_exact_domain_match():
    from src.security.url_features import get_url_security_features

    # "microsoft.com" and "reddit.com" contain "t.co" as a substring — must NOT trigger
    legit = get_url_security_features(
        "Visit https://microsoft.com and https://reddit.com/r/python"
    )
    assert legit["has_shortener"] is False

    # Actual shorteners must trigger
    short = get_url_security_features(
        "Click https://t.co/abc123 or https://sub.bit.ly/xyz"
    )
    assert short["has_shortener"] is True


def test_brand_spoof_subdomain_and_typosquatting():
    from src.security.brand_spoof_detector import detect_brand_impersonation

    legit = detect_brand_impersonation("Login", ["https://login.paypal.com/signin"])
    assert legit["brand_impersonation_detected"] is False

    sub_spoof = detect_brand_impersonation(
        "Verify", ["https://paypal.attacker.com/login"]
    )
    assert sub_spoof["brand_impersonation_detected"] is True
    assert "paypal" in sub_spoof["impersonated_brands"]

    typo_sub = detect_brand_impersonation("Verify", ["https://login.paypa1.com"])
    assert typo_sub["brand_impersonation_detected"] is True
    assert "paypal" in typo_sub["impersonated_brands"]


def test_homograph_subdomain_punycode():
    from src.security.homograph_detector import detect_homograph

    res = detect_homograph("Visit https://login.xn--pple-43d.com/auth")
    assert res["homograph_detected"] is True


def test_header_analyzer_case_insensitive_and_dmarc():
    from src.security.header_analyzer import parse_headers, analyze_headers

    raw = (
        "From: Security <alert@Example.COM>\n"
        "Return-Path: <bounce@example.com>\n"
        "Authentication-Results: mx.google.com;\n"
        " spf=pass; dkim=pass; dmarc=fail\n"
    )
    parsed = parse_headers(raw)
    res = analyze_headers(parsed)
    assert res["mismatched_domains"] is False
    assert res["is_spoofed"] is True
    assert any("DMARC" in t for t in res["threats"])


def test_drift_monitor_baseline_and_argument_order(tmp_path):
    from src.models.drift_monitor import DriftMonitor

    baseline_path = tmp_path / "drift_baseline.json"
    monitor = DriftMonitor()
    stats = monitor.compute_training_stats(
        ["spam", "ham", "spam", "ham"],
        [
            "free prize claim now",
            "meeting tomorrow morning",
            "urgent prize win",
            "project notes",
        ],
    )
    assert stats["spam_ratio"] == 0.5
    monitor.save_baseline(str(baseline_path))

    loaded = DriftMonitor.from_baseline(str(baseline_path))
    check_res = loaded.check(["spam"], ["free prize claim now"])
    assert "error" not in check_res
    assert check_res["live_stats"]["num_predictions"] == 1


def test_data_loader_mixed_case_and_numeric_labels(tmp_path):
    from src.utils.data_loader import load_dataset, clean_dataset

    csv_path = tmp_path / "mixed.csv"
    pd.DataFrame(
        {"Message": ["Win free cash!", "Team meeting at 10"], "Label": [1, 0]}
    ).to_csv(csv_path, index=False)

    df = load_dataset(str(csv_path))
    assert "text" in df.columns and "label" in df.columns
    cleaned = clean_dataset(df)
    assert list(cleaned["label"]) == ["spam", "ham"]


def test_threat_intel_report_creates_fresh_db(tmp_path, monkeypatch):
    from src.security import threat_intel

    fresh_db = tmp_path / "fresh_intel.db"
    monkeypatch.setattr(threat_intel, "DB_PATH", str(fresh_db))
    threat_intel.report_malicious_domain("evil-phish.example", "Credential theft")
    rep = threat_intel.check_domain_reputation("evil-phish.example")
    assert rep["known_threat"] is True


def test_validate_model_name_supports_all_trained_models():
    from src.utils.sanitizer import validate_model_name

    for name in (
        "naive_bayes",
        "logistic_regression",
        "svm",
        "random_forest",
        "gradient_boosting",
        "lgbm",
        "ensemble_voting",
        "ensemble_stacking",
    ):
        assert validate_model_name(name) == name


def test_password_reset_hides_dev_token_in_prod(monkeypatch):
    from src.api.app import app

    monkeypatch.setenv("ENV", "prod")
    with TestClient(app) as client:
        res = client.post(
            "/auth/password-reset-request",
            json={"username": "nonexistent_prod_user"},
        )
        assert res.status_code == 200
        assert "_dev_token" not in res.json()


def test_api_unescapes_html_for_forensics_and_headers():
    from src.api.app import app

    with TestClient(app) as client:
        res = client.post(
            "/analyze-security",
            json={
                "text": "Check <https://192.168.1.10/login?a=1&b=2>",
                "headers": 'From: "Admin" <admin@bank.com>\nReturn-Path: <spoof@evil.com>',
            },
        )
        assert res.status_code == 200
        data = res.json()
        assert data["security_flags"]["ip_url"] is True
        assert data["security_flags"]["header_spoof"] is True
