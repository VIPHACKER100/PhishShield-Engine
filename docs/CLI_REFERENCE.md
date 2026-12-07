# PhishShield-Engine: CLI Reference

The **PhishShield-Engine** includes a powerful command-line interface (`cli/manage.py`) alongside database migration tools to help administrators orchestrate the system without writing code or hitting API endpoints directly.

---

## 1. Database Migrations (`alembic`)

PhishShield-Engine manages database schema changes (including user tables, security fields, lockout counters, and password reset tokens) via **Alembic**.

```bash
# Apply all pending migrations to the database
alembic upgrade head

# Rollback the last applied migration
alembic downgrade -1

# Show current migration revision
alembic current
```

---

## 2. Starting the Server

Quickly spin up the Uvicorn-backed FastAPI application.

```bash
python cli/manage.py serve
```

**Options:**

- `--host <addr>`: Bind host (default `127.0.0.1`).
- `--port <number>`: Override the default port (8000).
- `--reload`: Enable Uvicorn auto-reload (development only).

*Example:* `python cli/manage.py serve --host 0.0.0.0 --port 8080`

---

## 3. Threat Intelligence Management

Manually inject malicious domains directly into the Threat Intelligence SQLite database. Future API calls processing emails with this domain will be immediately flagged as `SPAM`.

```bash
python cli/manage.py block <domain>
```

**Options:**

- `--reason "<Text>"`: Attach a manual string specifying why this domain is blocked.

> 🔒 **Input Validation**: `manage.py block` enforces strict domain syntax validation (`validate_domain()`). Invalid FQDN strings (containing spaces, quotes, or malformed characters) are rejected before database insertion. Reason strings are sanitized against control character injection.

*Example:* `python cli/manage.py block attacker-crypto.com --reason "Bitcoin scam campaign"`

---

## 4. System Metrics

Retrieve a real-time summary of the system's threat blocklist and current intelligence states.

```bash
python cli/manage.py metrics
```

**Output Example:**

```text
--- System Intelligence Metrics ---
Blocked Domains: 154
```

---

## 5. Compliance Retention, Retraining & Streaming

```bash
# Purge expired Feedback and UsageLog records per compliance.retention_days
python cli/manage.py retention

# Check feedback threshold and trigger AdaptiveLearner retraining if met
python cli/manage.py retrain --threshold 50

# Start the Kafka email stream consumer
python cli/manage.py stream --max-messages 100
```

---

## Advanced Automation (Scripts)

While `manage.py` handles primary runtime tasks, the `scripts/` directory operates the DevOps lifecycle:

- `python scripts/train_pipeline.py`: Triggers an immediate vectorization, dataset parsing, and ML training routine. Use `--ensemble` to combine models (`voting` or `stacking`). Use `--fast` for quick iteration (50k samples, no ensemble) and `--sample_size 0` to keep all rows.
- `python scripts/benchmark.py`: Fires an `asyncio` stress test delivering bulk payloads to evaluate API latency (uses `PHISHSHIELD_API_KEY` env var).
- `python scripts/retrain_scheduler.py`: A daemon process monitoring the `Feedback` table via `SessionLocal` (`DATABASE_URL` / `data/phishshield.db`) and triggering incremental `AdaptiveLearner` retraining.
- `python scripts/restore_backup.py <backup_id>`: Restores system registries, metrics, and models from a previously snapshotted environment.
- `python scripts/chaos_monkey.py`: Stress-test the multi-layered rules engine by injecting adversarial Unicode and obfuscation payloads into the prediction pipeline.
- `python scripts/backup.py`: Creates a timestamped snapshot of models, threat DBs, and configs.

---
**Last Updated**: 2026-09-02
