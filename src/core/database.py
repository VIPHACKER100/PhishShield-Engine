import os
from sqlalchemy import (
    create_engine,
    inspect,
    text,
    Column,
    Integer,
    String,
    Text,
    Boolean,
    ForeignKey,
    DateTime,
)
from sqlalchemy.orm import declarative_base, sessionmaker, relationship
from sqlalchemy.pool import StaticPool
from datetime import datetime, timezone

# For local dev, use SQLite. In production, set DATABASE_URL to a PostgreSQL URI.
# Example: postgresql://user:pass@host:5432/dbname (requires psycopg2-binary)
DB_URL = os.environ.get("DATABASE_URL", "sqlite:///./data/app.db")

# SQLite requires check_same_thread=False for FastAPI's threaded usage.
# In-memory SQLite requires StaticPool so tables persist across sessions/threads.
_connect_args = {"check_same_thread": False} if DB_URL.startswith("sqlite") else {}
_engine_kwargs: dict = {"connect_args": _connect_args, "pool_pre_ping": True}
if DB_URL == "sqlite:///:memory:":
    _engine_kwargs["poolclass"] = StaticPool
elif DB_URL.startswith("sqlite:///"):
    _db_dir = os.path.dirname(DB_URL.replace("sqlite:///", "", 1))
    if _db_dir:
        os.makedirs(_db_dir, exist_ok=True)

engine = create_engine(DB_URL, **_engine_kwargs)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=False)
    password_hash = Column(String, nullable=False)
    # Legacy/masked column; newly created keys store SHA-256 hash in api_key_hash
    api_key = Column(String, unique=False, index=True, nullable=True)
    api_key_hash = Column(String, unique=True, index=True, nullable=True)
    api_key_prefix = Column(String, index=True, nullable=True)
    role = Column(String, default="user", nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    # --- Security fields ---
    # Optional email address (for password reset / email verification)
    email = Column(String, unique=True, index=True, nullable=True)
    # Whether the user's email has been verified
    is_email_verified = Column(Boolean, default=False, nullable=False)
    email_verification_token_hash = Column(String, nullable=True)
    email_verification_expires = Column(DateTime, nullable=True)
    # Consecutive failed login counter; reset to 0 on successful authentication
    failed_login_attempts = Column(Integer, default=0, nullable=False)
    # When set, the account is locked until this UTC timestamp
    locked_until = Column(DateTime, nullable=True)
    # SHA-256 hash of a one-time password-reset token (never store the raw token)
    password_reset_token_hash = Column(String, nullable=True)
    # When the password-reset token expires (UTC)
    password_reset_expires = Column(DateTime, nullable=True)

    logs = relationship("UsageLog", back_populates="user")


class RevokedToken(Base):
    __tablename__ = "revoked_tokens"

    id = Column(Integer, primary_key=True, index=True)
    jti = Column(String, unique=True, index=True, nullable=False)
    revoked_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    expires_at = Column(DateTime, nullable=True)


class UsageLog(Base):
    __tablename__ = "usage_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    endpoint = Column(String)
    request_body = Column(Text)
    response_body = Column(Text)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    user = relationship("User", back_populates="logs")


class Feedback(Base):
    __tablename__ = "feedback"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    email_text = Column(Text, nullable=False)
    predicted_label = Column(String, nullable=False)
    correct_label = Column(String, nullable=False)
    model_used = Column(String, nullable=False)

    user = relationship("User")


def _ensure_user_columns():
    """Add new auth-hardening columns if upgrading an existing SQLite dev database."""
    insp = inspect(engine)
    if "users" not in insp.get_table_names():
        return
    existing = {col["name"] for col in insp.get_columns("users")}
    additions = {
        "api_key_hash": "VARCHAR",
        "api_key_prefix": "VARCHAR",
        "role": "VARCHAR NOT NULL DEFAULT 'user'",
        "email_verification_token_hash": "VARCHAR",
        "email_verification_expires": "DATETIME",
    }
    with engine.begin() as conn:
        for col, col_type in additions.items():
            if col not in existing:
                conn.execute(text(f"ALTER TABLE users ADD COLUMN {col} {col_type}"))
        conn.execute(
            text(
                "CREATE UNIQUE INDEX IF NOT EXISTS ix_users_api_key_hash ON users (api_key_hash)"
            )
        )
        conn.execute(
            text(
                "CREATE INDEX IF NOT EXISTS ix_users_api_key_prefix ON users (api_key_prefix)"
            )
        )


def init_db():
    Base.metadata.create_all(bind=engine)
    _ensure_user_columns()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
