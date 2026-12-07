"""
CLI Management Tool — Orchestrate the email security system (Phase 79).
"""

import sys
import os

# Add project root to sys.path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import argparse
import uvicorn
import sqlite3
from src.utils.logger import logger
from src.utils.config_loader import settings


def main():
    parser = argparse.ArgumentParser(description="Email Phishing Intelligence CLI")
    subparsers = parser.add_subparsers(dest="command", help="Commands")

    # 1. Run Server
    server_parser = subparsers.add_parser("serve", help="Start the FastAPI server")
    server_parser.add_argument("--host", default="127.0.0.1")
    server_parser.add_argument(
        "--port", type=int, default=settings.get("api.port", 8000)
    )
    server_parser.add_argument(
        "--reload", action="store_true", help="Enable auto-reload"
    )

    # 2. Add Bad Domain
    domain_parser = subparsers.add_parser(
        "block", help="Add domain to threat intelligence blocklist"
    )
    domain_parser.add_argument("domain", help="Domain to block")
    domain_parser.add_argument(
        "--reason", default="Manual block", help="Reason for blocking"
    )

    # 3. View Metrics
    subparsers.add_parser("metrics", help="Display system metrics and threat logs")

    # 4. Data Retention
    subparsers.add_parser("retention", help="Run compliance data retention cleanup")

    # 5. Adaptive Retraining
    retrain_parser = subparsers.add_parser(
        "retrain", help="Check feedback volume and trigger retraining"
    )
    retrain_parser.add_argument(
        "--threshold", type=int, default=settings.get("models.retrain_threshold", 100)
    )

    # 6. Stream Consumer
    stream_parser = subparsers.add_parser("stream", help="Start Kafka stream consumer")
    stream_parser.add_argument("--max-messages", type=int, default=None)

    args = parser.parse_args()

    if args.command == "serve":
        logger.info(
            "Starting API server on %s:%d (reload=%s)...",
            args.host,
            args.port,
            args.reload,
        )
        uvicorn.run(
            "src.api.app:app", host=args.host, port=args.port, reload=args.reload
        )

    elif args.command == "block":
        from src.security.threat_intel import report_malicious_domain

        try:
            report_malicious_domain(args.domain, args.reason)
            print(f"Domain '{args.domain}' added to local blocklist.")
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            sys.exit(2)

    elif args.command == "metrics":
        from src.security.threat_intel import DB_PATH

        print("--- System Intelligence Metrics ---")
        if os.path.exists(DB_PATH):
            conn = sqlite3.connect(DB_PATH)
            try:
                c = conn.cursor()
                c.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='bad_domains'"
                )
                if c.fetchone():
                    c.execute("SELECT COUNT(*) FROM bad_domains")
                    count = c.fetchone()[0]
                    print(f"Blocked Domains: {count}")
                else:
                    print("Threat Intelligence DB schema not initialised.")
            finally:
                conn.close()
        else:
            print("Threat Intelligence DB not initialised.")

    elif args.command == "retention":
        from src.utils.compliance import enforce_data_retention

        summary = enforce_data_retention()
        print(f"Retention cleanup complete: {summary}")

    elif args.command == "retrain":
        from src.models.adaptive_learning import AdaptiveLearner

        AdaptiveLearner(threshold=args.threshold).check_and_retrain()

    elif args.command == "stream":
        from src.stream.consumer import EmailStreamConsumer

        EmailStreamConsumer().listen(max_messages=args.max_messages)

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
