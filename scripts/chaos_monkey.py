"""
Chaos Monkey — Failure Simulation & Resilience Testing (Phase 70).
Randomly injects faults to verify the system's graceful degradation.
"""

import os
import requests

BASE_URL = "http://localhost:8000"


def simulate_load_spike(count: int = 15):
    print("🚀 [CHAOS] Simulating concurrent request spike...")
    statuses = []
    for _ in range(count):
        r = requests.post(f"{BASE_URL}/predict", json={"text": "Test"}, timeout=10)
        statuses.append(r.status_code)
    print(f"✅ Completed spike test (200={statuses.count(200)}, 429={statuses.count(429)}).")


def simulate_ml_outage():
    print("🔥 [CHAOS] Simulating ML model file corruption/missing...")
    model_path = os.path.join("models", "svm.pkl")
    backup_path = os.path.join("models", "svm.pkl.bak")
    if not os.path.exists(model_path):
        print(f"⚠️ {model_path} not found; skipping file-rename outage simulation.")
        return
    os.rename(model_path, backup_path)
    try:
        res = requests.post(
            f"{BASE_URL}/predict", json={"text": "Hello", "model": "svm"}, timeout=10
        )
        print(f"Response during outage: {res.status_code} - {res.json()}")
    finally:
        if os.path.exists(backup_path):
            os.rename(backup_path, model_path)
        print("✅ Restored ML model.")


if __name__ == "__main__":
    print("--- EMAIL SECURITY CHAOS TESTER ---")
    simulate_ml_outage()
    simulate_load_spike()
