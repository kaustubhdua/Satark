"""Replace the user-settable worker GUC bypass with a dedicated PostgreSQL role."""
from alembic import op

revision = "20261207_0012"
down_revision = "20261109_0011"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return

    # Membership rows remain self-scoped. The worker sets the requested actor
    # identity before reading membership, so no global membership bypass is needed.
    op.execute("DROP POLICY IF EXISTS satark_memberships_tenant_isolation ON public.satark_memberships")
    op.execute("""
        CREATE POLICY satark_memberships_tenant_isolation ON public.satark_memberships
        USING (
            user_id = NULLIF(current_setting('satark.user_id', true), '')
            OR tenant_id = NULLIF(current_setting('satark.membership_admin_tenant', true), '')
        )
        WITH CHECK (
            user_id = NULLIF(current_setting('satark.user_id', true), '')
            OR tenant_id = NULLIF(current_setting('satark.membership_admin_tenant', true), '')
        )
    """)

    # Only the dedicated non-bypass worker login may claim across tenants.
    # satark.worker is a user-settable custom GUC and must never grant this access.
    op.execute("DROP POLICY IF EXISTS satark_investigation_jobs_tenant_isolation ON public.satark_investigation_jobs")
    op.execute(
        "ALTER FUNCTION public.satark_has_tenant_access(character varying) "
        "SET search_path = pg_catalog, public, pg_temp"
    )
    op.execute("""
        CREATE POLICY satark_investigation_jobs_tenant_isolation ON public.satark_investigation_jobs
        USING (
            public.satark_has_tenant_access(tenant_id)
            OR current_user = 'satark_worker'
        )
        WITH CHECK (
            public.satark_has_tenant_access(tenant_id)
            OR current_user = 'satark_worker'
        )
    """)


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    # Never restore the user-settable satark.worker GUC as an authorization
    # bypass, even during rollback. Older workers may stop claiming jobs until
    # the dedicated role migration is reapplied; tenant isolation stays closed.
    op.execute("DROP POLICY IF EXISTS satark_investigation_jobs_tenant_isolation ON public.satark_investigation_jobs")
    op.execute("""
        CREATE POLICY satark_investigation_jobs_tenant_isolation ON public.satark_investigation_jobs
        USING (public.satark_has_tenant_access(tenant_id))
        WITH CHECK (public.satark_has_tenant_access(tenant_id))
    """)
    op.execute("DROP POLICY IF EXISTS satark_memberships_tenant_isolation ON public.satark_memberships")
    op.execute("""
        CREATE POLICY satark_memberships_tenant_isolation ON public.satark_memberships
        USING (
            user_id = NULLIF(current_setting('satark.user_id', true), '')
            OR tenant_id = NULLIF(current_setting('satark.membership_admin_tenant', true), '')
        )
        WITH CHECK (
            user_id = NULLIF(current_setting('satark.user_id', true), '')
            OR tenant_id = NULLIF(current_setting('satark.membership_admin_tenant', true), '')
        )
    """)
