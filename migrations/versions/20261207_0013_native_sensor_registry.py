"""Add first-party FIRSTLIGHT sensor enrollment and replay protection."""
import sqlalchemy as sa
from alembic import op

revision = "20261207_0013"
down_revision = "20261207_0012"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if "firstlight_native_sensors" not in inspector.get_table_names():
        op.create_table(
            "firstlight_native_sensors",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("satark_tenants.id", ondelete="CASCADE"), nullable=False),
            sa.Column("case_id", sa.String(length=36), sa.ForeignKey("satark_cases.id", ondelete="CASCADE"), nullable=False),
            sa.Column("actor_id", sa.String(length=36), sa.ForeignKey("satark_users.id", ondelete="RESTRICT"), nullable=False),
            sa.Column("name", sa.String(length=120), nullable=False),
            sa.Column("key_encrypted", sa.String(length=1024), nullable=False),
            sa.Column("key_fingerprint", sa.String(length=64), nullable=False),
            sa.Column("status", sa.String(length=16), nullable=False, server_default="active"),
            sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("created_by", sa.String(length=36), sa.ForeignKey("satark_users.id", ondelete="RESTRICT"), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("tenant_id", "id", name="uq_firstlight_sensor_tenant_id"),
        )
        op.create_index("ix_firstlight_native_sensors_tenant_id", "firstlight_native_sensors", ["tenant_id"])
        op.create_index("ix_firstlight_native_sensors_case_id", "firstlight_native_sensors", ["case_id"])
    if "firstlight_native_sensor_nonces" not in inspector.get_table_names():
        op.create_table(
            "firstlight_native_sensor_nonces",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("satark_tenants.id", ondelete="CASCADE"), nullable=False),
            sa.Column("sensor_id", sa.String(length=36), sa.ForeignKey("firstlight_native_sensors.id", ondelete="CASCADE"), nullable=False),
            sa.Column("nonce", sa.String(length=64), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("sensor_id", "nonce", name="uq_firstlight_sensor_nonce"),
        )
        op.create_index("ix_firstlight_native_sensor_nonces_tenant_id", "firstlight_native_sensor_nonces", ["tenant_id"])
        op.create_index("ix_firstlight_native_sensor_nonces_sensor_id", "firstlight_native_sensor_nonces", ["sensor_id"])
        op.create_index("ix_firstlight_native_sensor_nonces_created_at", "firstlight_native_sensor_nonces", ["created_at"])

    if bind.dialect.name == "postgresql":
        for table in ("firstlight_native_sensors", "firstlight_native_sensor_nonces"):
            op.execute(f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY")
            op.execute(f"ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY")
            op.execute(f"""
                CREATE POLICY {table}_tenant_isolation ON public.{table}
                USING (public.satark_has_tenant_access(tenant_id))
                WITH CHECK (public.satark_has_tenant_access(tenant_id))
            """)


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        for table in ("firstlight_native_sensor_nonces", "firstlight_native_sensors"):
            op.execute(f"DROP POLICY IF EXISTS {table}_tenant_isolation ON public.{table}")
            op.execute(f"ALTER TABLE public.{table} NO FORCE ROW LEVEL SECURITY")
            op.execute(f"ALTER TABLE public.{table} DISABLE ROW LEVEL SECURITY")
    op.drop_table("firstlight_native_sensor_nonces")
    op.drop_table("firstlight_native_sensors")
