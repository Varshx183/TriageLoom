from alembic import op
import sqlalchemy as sa
from pgvector.sqlalchemy import Vector

revision = "001"
down_revision = None


def upgrade():
    pg = op.get_bind().dialect.name == "postgresql"
    if pg:
        op.execute("CREATE EXTENSION IF NOT EXISTS vector")
    op.create_table(
        "items",
        sa.Column("id", sa.String, primary_key=True),
        sa.Column("kind", sa.String, index=True, nullable=False),
        sa.Column("title", sa.String, nullable=False),
        sa.Column("at", sa.String, index=True, nullable=False),
        sa.Column("data", sa.JSON, nullable=False),
        sa.Column("vector", Vector(256) if pg else sa.JSON),
    )
    if pg:
        op.execute("GRANT SELECT, INSERT, UPDATE ON items TO triageloom")


def downgrade():
    op.drop_table("items")
