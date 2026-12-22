"""Evidence bytes stored in PostgreSQL (SATARK_EVIDENCE_BACKEND=database), tenant-isolated with RLS.

For hosts without a durable filesystem or S3 (serverless functions). The bytes are written in the same transaction
as their evidence row and are deleted with it.
"""
from alembic import op
import sqlalchemy as sa

revision = "20261221_0015"
down_revision = "20261208_0014"
branch_labels = None
depends_on = None

TABLE = "satark_evidence_content"


def upgrade() -> None:
    if TABLE not in sa.inspect(op.get_bind()).get_table_names():
        op.create_table(
            TABLE,
            sa.Column("object_key", sa.String(80), primary_key=True),
            sa.Column("evidence_id", sa.String(36), sa.ForeignKey("satark_evidence.id", ondelete="CASCADE"), nullable=False, unique=True),
            sa.Column("tenant_id", sa.String(36), sa.ForeignKey("satark_tenants.id", ondelete="CASCADE"), nullable=False),
            sa.Column("content", sa.LargeBinary(), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_satark_evidence_content_tenant_id", TABLE, ["tenant_id"])
    _secure()


def _secure() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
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
                GRANT SELECT, INSERT, DELETE ON public.{TABLE} TO satark_runtime;
            END IF;
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'satark_worker') THEN
                GRANT SELECT ON public.{TABLE} TO satark_worker;
            END IF;
        END
        $do$
    """)


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        op.execute(f"DROP POLICY IF EXISTS {TABLE}_tenant_isolation ON public.{TABLE}")
    op.drop_table(TABLE)
