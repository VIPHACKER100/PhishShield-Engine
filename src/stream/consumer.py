"""
Kafka / RabbitMQ Stream Consumer (Phase 38)
Provides architectural framework to listen for and process massive live email streams.

Configuration (via environment variables):
    KAFKA_BROKER_URL  — Kafka bootstrap server address (default: localhost:9092 for dev only)
    KAFKA_TOPIC       — Topic to consume from (default: email_ingest)
"""

import os
from datetime import datetime, timezone
from src.utils.logger import logger
from src.utils.secrets import vault
from src.models.predict import predict_email
from src.security.alerts import trigger_security_alert

try:
    from kafka import KafkaConsumer
except ImportError:
    KafkaConsumer = None

# Read broker configuration from environment — never hardcode in source
_DEFAULT_BROKER = (
    "localhost:9092"  # Dev fallback only; override via KAFKA_BROKER_URL in prod
)
_DEFAULT_TOPIC = "email_ingest"


class EmailStreamConsumer:
    def __init__(
        self,
        broker_url: str = None,
        topic: str = None,
        group_id: str = "phishshield-consumers",
    ):
        env_broker = (os.environ.get("KAFKA_BROKER_URL") or "").strip()
        vault_broker = (vault.get("KAFKA_BROKER_URL") or "").strip()
        self.broker_url = (
            (broker_url or "").strip() or env_broker or vault_broker or _DEFAULT_BROKER
        )
        self.topic = (
            (topic or "").strip() or os.environ.get("KAFKA_TOPIC") or _DEFAULT_TOPIC
        )
        self.group_id = group_id

        if self.broker_url == _DEFAULT_BROKER:
            logger.warning(
                "KAFKA_BROKER_URL is not set — using insecure dev default '%s'. "
                "Set KAFKA_BROKER_URL in your environment for production.",
                _DEFAULT_BROKER,
            )

        logger.info(
            "Initialized stream consumer for topic %s at %s",
            self.topic,
            self.broker_url,
        )

        self._running = False

    def stop(self):
        """Signal the stream consumer loop to stop."""
        self._running = False

    def _write_dlq(self, payload_len: int, error: str):
        try:
            dlq_path = os.path.join("logs", "stream_dlq.log")
            os.makedirs(os.path.dirname(dlq_path), exist_ok=True)
            ts = datetime.now(timezone.utc).isoformat()
            clean_err = str(error).replace("\r", " ").replace("\n", " ")
            with open(dlq_path, "a", encoding="utf-8") as f:
                f.write(f"{ts} | ERROR={clean_err} | PAYLOAD_LEN={payload_len}\n")
        except Exception as dlq_exc:
            logger.error("Failed writing DLQ entry: %s", dlq_exc)

    def listen(self, max_messages: int | None = None):
        """Consume messages from Kafka topic and classify each email."""
        if KafkaConsumer is None:
            raise ImportError(
                "kafka-python is required for EmailStreamConsumer.listen(); install it to consume live Kafka topics."
            )
        if max_messages is not None and max_messages <= 0:
            return
        brokers = [b.strip() for b in self.broker_url.split(",") if b.strip()]
        logger.info("Listening for streaming messages on %s...", self.topic)
        consumer = KafkaConsumer(
            self.topic,
            bootstrap_servers=brokers,
            group_id=self.group_id,
            consumer_timeout_ms=1000,
            auto_offset_reset="latest",
            enable_auto_commit=True,
        )
        self._running = True
        processed = 0
        try:
            while self._running:
                got_any = False
                for msg in consumer:
                    got_any = True
                    if not self._running:
                        break
                    raw_val = msg.value
                    if raw_val is None:
                        continue
                    text = (
                        raw_val.decode("utf-8", errors="replace")
                        if isinstance(raw_val, (bytes, bytearray))
                        else str(raw_val)
                    )
                    try:
                        self.process(text)
                    except Exception as exc:
                        logger.error("Stream processing failed: %s", exc)
                        self._write_dlq(len(text), str(exc))
                    processed += 1
                    if max_messages is not None and processed >= max_messages:
                        self._running = False
                        break
                if not got_any and max_messages is not None:
                    break
        finally:
            self._running = False
            consumer.close()

    def process(self, email_text: str) -> dict:
        """Invoke classification inference on stream ingestion."""
        res = predict_email(email_text)
        risk_score = res.get("security_risk_score", 0)
        if res["prediction"] == "spam":
            logger.warning("[STREAM] Intercepted SPAM email! Risk: %d", risk_score)
        if risk_score >= 75:
            trigger_security_alert("Stream Phishing Detection", res)
        return res


if __name__ == "__main__":
    consumer = EmailStreamConsumer()
    consumer.listen()
