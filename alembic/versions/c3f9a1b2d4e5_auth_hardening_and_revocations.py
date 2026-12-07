"""Auth hardening: hashed API keys, roles, email verification tokens, and revoked JWTs

Revision ID: c3f9a1b2d4e5
Revises: 106b6d4a8622aaa7
Create Date: 2026-12-07

"""

import hashlib
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "c3f9a1b2d4e5"
down_revision: Union[str, Sequence[str], None] = "106b6d4a8622aaa7"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Add role, hashed API key, verification token columns, and revoked_tokens table."""
    with op.batch_alter_table("users") as batch_op:
        batch_op.drop_index("ix_users_api_key")
        batch_op.add_column(
            sa.Column("role", sa.String(), nullable=False, server_default="user")
        )
        batch_op.add_column(sa.Column("api_key_hash", sa.String(), nullable=True))
        batch_op.add_column(sa.Column("api_key_prefix", sa.String(), nullable=True))
        batch_op.add_column(
            sa.Column("email_verification_token_hash", sa.String(), nullable=True)
        )
        batch_op.add_column(
            sa.Column("email_verification_expires", sa.DateTime(), nullable=True)
        )
        batch_op.alter_column("api_key", existing_type=sa.String(), nullable=True)
        batch_op.create_index("ix_users_api_key", ["api_key"], unique=False)
        batch_op.create_index("ix_users_api_key_hash", ["api_key_hash"], unique=True)
        batch_op.create_index(
            "ix_users_api_key_prefix", ["api_key_prefix"], unique=False
        )

    # Backfill api_key_hash for existing rows without losing legacy keys
    conn = op.get_bind()
    rows = conn.execute(
        sa.text("SELECT id, api_key FROM users WHERE api_key IS NOT NULL")
    ).fetchall()
    for user_id, raw_key in rows:
        if raw_key and not raw_key.endswith("..."):
            key_hash = hashlib.sha256(raw_key.encode()).hexdigest()
            prefix = raw_key[:12]
            conn.execute(
                sa.text(
                    "UPDATE users SET api_key_hash = :h, api_key_prefix = :p, api_key = :m WHERE id = :id"
                ),
                {"h": key_hash, "p": prefix, "m": f"{prefix}...", "id": user_id},
            )

    op.create_table(
        "revoked_tokens",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("jti", sa.String(), nullable=False),
        sa.Column("revoked_at", sa.DateTime(), nullable=True),
        sa.Column("expires_at", sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_revoked_tokens_id", "revoked_tokens", ["id"], unique=False)
    op.create_index("ix_revoked_tokens_jti", "revoked_tokens", ["jti"], unique=True)


def downgrade() -> None:
    """Drop revoked_tokens table and auth hardening columns."""
    op.drop_index("ix_revoked_tokens_jti", table_name="revoked_tokens")
    op.drop_index("ix_revoked_tokens_id", table_name="revoked_tokens")
    op.drop_table("revoked_tokens")

    with op.batch_alter_table("users") as batch_op:
        batch_op.drop_index("ix_users_api_key_prefix")
        batch_op.drop_index("ix_users_api_key_hash")
        batch_op.drop_index("ix_users_api_key")
        batch_op.create_index("ix_users_api_key", ["api_key"], unique=True)
        batch_op.drop_column("email_verification_expires")
        batch_op.drop_column("email_verification_token_hash")
        batch_op.drop_column("api_key_prefix")
        batch_op.drop_column("api_key_hash")
        batch_op.drop_column("role")
