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
        # Production creates this role in deploy/postgres-init; create the same
        # non-login, non-bypass role only when it is absent (fresh test databases).
        op.execute("""
            DO $do$
            BEGIN
                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'satark_rls_definer') THEN
                    CREATE ROLE satark_rls_definer NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB
                        NOCREATEROLE NOREPLICATION NOBYPASSRLS;
                END IF;
            END
            $do$
        """)
        # The API must authenticate a sensor before it knows the actor whose
        # tenant context it can safely set. This narrowly scoped definer function
        # exposes one sensor row by unguessable ID; the non-login definer role
        # receives SELECT only on this table and no general RLS bypass.
        op.execute("""
            CREATE POLICY firstlight_native_sensors_auth_lookup
            ON public.firstlight_native_sensors
            USING (current_user = 'satark_rls_definer')
        """)
        op.execute("GRANT USAGE ON SCHEMA public TO satark_rls_definer")
        op.execute("GRANT SELECT ON public.firstlight_native_sensors TO satark_rls_definer")
        op.execute("""
            CREATE OR REPLACE FUNCTION public.firstlight_native_sensor_auth(p_sensor_id varchar)
            RETURNS TABLE (
                sensor_id varchar(36), tenant_id varchar(36), case_id varchar(36),
                actor_id varchar(36), key_encrypted varchar(1024),
                status varchar(16), revoked_at timestamptz
            )
            LANGUAGE sql
            STABLE
            SECURITY DEFINER
            SET search_path = pg_catalog, public, pg_temp
            AS $$
                SELECT s.id, s.tenant_id, s.case_id, s.actor_id,
                       s.key_encrypted, s.status, s.revoked_at
                FROM public.firstlight_native_sensors AS s
                WHERE s.id = p_sensor_id
            $$
        """)
        # A new owner needs CREATE on the schema unless a superuser runs the migration (managed hosts such as Neon
        # have none). Grant it only for the transfer, as scripts/harden_postgres_roles.py does.
        op.execute("GRANT CREATE ON SCHEMA public TO satark_rls_definer")
        op.execute("ALTER FUNCTION public.firstlight_native_sensor_auth(varchar) OWNER TO satark_rls_definer")
        op.execute("REVOKE CREATE ON SCHEMA public FROM satark_rls_definer")
        op.execute("REVOKE ALL ON FUNCTION public.firstlight_native_sensor_auth(varchar) FROM PUBLIC")
        # The runtime role exists in production and hardened deployments; plain
        # development/test databases connect as their owner and need no grant.
        op.execute("""
            DO $do$
            BEGIN
                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'satark_runtime') THEN
                    GRANT EXECUTE ON FUNCTION public.firstlight_native_sensor_auth(varchar) TO satark_runtime;
                END IF;
            END
            $do$
        """)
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
        op.execute("DROP FUNCTION IF EXISTS public.firstlight_native_sensor_auth(varchar)")
        op.execute("DROP POLICY IF EXISTS firstlight_native_sensors_auth_lookup ON public.firstlight_native_sensors")
        for table in ("firstlight_native_sensor_nonces", "firstlight_native_sensors"):
            op.execute(f"DROP POLICY IF EXISTS {table}_tenant_isolation ON public.{table}")
            op.execute(f"ALTER TABLE public.{table} NO FORCE ROW LEVEL SECURITY")
            op.execute(f"ALTER TABLE public.{table} DISABLE ROW LEVEL SECURITY")
    op.drop_table("firstlight_native_sensor_nonces")
    op.drop_table("firstlight_native_sensors")
