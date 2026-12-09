"""Native sensor event registry with database-enforced idempotency."""
from alembic import op
import sqlalchemy as sa

revision = "20261208_0014"
down_revision = "20261207_0013"
branch_labels = None
depends_on = None

TABLE = "firstlight_native_events"


def upgrade() -> None:
    if TABLE in sa.inspect(op.get_bind()).get_table_names():
        _secure()
        return
    op.create_table(
        TABLE,
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("satark_tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("sensor_id", sa.String(36), sa.ForeignKey("firstlight_native_sensors.id", ondelete="CASCADE"), nullable=False),
        sa.Column("event_id", sa.String(64), nullable=False),
        sa.Column("content_sha256", sa.String(64), nullable=False),
        sa.Column("evidence_id", sa.String(36), sa.ForeignKey("satark_evidence.id", ondelete="CASCADE"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("sensor_id", "event_id", name="uq_firstlight_native_event_sensor_event"),
    )
    op.create_index("ix_firstlight_native_events_tenant_id", TABLE, ["tenant_id"])
    op.create_index("ix_firstlight_native_events_evidence_id", TABLE, ["evidence_id"])
    _secure()


def _secure() -> None:
    if op.get_bind().dialect.name == "postgresql":
        op.execute(f"ALTER TABLE public.{TABLE} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE public.{TABLE} FORCE ROW LEVEL SECURITY")
        op.execute(f"DROP POLICY IF EXISTS {TABLE}_tenant_isolation ON public.{TABLE}")
        op.execute(f"""
            CREATE POLICY {TABLE}_tenant_isolation ON public.{TABLE}
            USING (public.satark_has_tenant_access(tenant_id))
            WITH CHECK (public.satark_has_tenant_access(tenant_id))
        """)
        op.execute(f"""
            DO $do$
            BEGIN
                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'satark_runtime') THEN
                    GRANT SELECT, INSERT, UPDATE, DELETE ON public.{TABLE} TO satark_runtime;
                END IF;
            END
            $do$
        """)


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        op.execute(f"DROP POLICY IF EXISTS {TABLE}_tenant_isolation ON public.{TABLE}")
    op.drop_table(TABLE)
