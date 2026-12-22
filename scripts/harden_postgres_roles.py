"""Harden PostgreSQL application privileges before applying SATARK migrations.

Run this with the dedicated migration/admin URL. The API itself receives only
the separate satark_runtime URL after this startup step completes.
"""
from __future__ import annotations

import os
from typing import Any

from sqlalchemy import create_engine, text


def _alter_role(statement: str, managed: str) -> str:
    """Neon refuses any mention of SUPERUSER in ALTER ROLE from a non-superuser, even NOSUPERUSER. Those roles cannot
    become superusers there anyway, and the final pg_roles check still rejects one that is."""
    return statement.replace(" NOSUPERUSER", "") if managed == "neon" else statement


def harden_postgres_roles(database_url: str) -> dict[str, Any]:
    engine = create_engine(database_url, pool_pre_ping=True)
    try:
        if engine.dialect.name != "postgresql":
            return {"status": "skipped", "reason": "non_postgresql"}
        with engine.begin() as connection:
            current_user = connection.execute(text("SELECT current_user")).scalar_one()
            roles = {
                row[0]: {
                    "login": bool(row[1]), "superuser": bool(row[2]), "bypassrls": bool(row[3]),
                    "inherit": bool(row[4]), "createdb": bool(row[5]),
                    "createrole": bool(row[6]), "replication": bool(row[7]),
                }
                for row in connection.execute(text("""
                    SELECT rolname, rolcanlogin, rolsuper, rolbypassrls,
                           rolinherit, rolcreatedb, rolcreaterole, rolreplication
                    FROM pg_roles
                    WHERE rolname IN ('satark_runtime', 'satark_backup', 'satark_worker', 'satark_ingest', 'satark_rls_definer', current_user)
                """)).all()
            }
            runtime = roles.get("satark_runtime")
            backup = roles.get("satark_backup")
            worker = roles.get("satark_worker")
            rls_definer = roles.get("satark_rls_definer")
            migration = roles.get(current_user)
            if rls_definer is None:
                connection.execute(text(
                    "CREATE ROLE satark_rls_definer NOLOGIN NOINHERIT NOSUPERUSER "
                    "NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"
                ))
                rls_definer = {
                    "login": False, "superuser": False, "bypassrls": False,
                    "inherit": False, "createdb": False, "createrole": False, "replication": False,
                }
            managed = os.getenv("SATARK_MANAGED_POSTGRES", "").strip().lower()
            if managed not in {"", "neon"}:
                raise RuntimeError("SATARK_MANAGED_POSTGRES must be empty or 'neon'.")
            if managed and runtime is None:
                # Managed hosts have no init script; create the API login here, with the same attributes.
                runtime_password = os.getenv("SATARK_RUNTIME_DB_PASSWORD", "")
                if len(runtime_password) < 32:
                    raise RuntimeError("SATARK_RUNTIME_DB_PASSWORD must contain at least 32 characters.")
                runtime_literal = connection.execute(text("SELECT quote_literal(:password)"), {"password": runtime_password}).scalar_one()
                connection.execute(text(
                    "CREATE ROLE satark_runtime LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS "
                    f"PASSWORD {runtime_literal}"
                ))
                runtime = {"login": True, "superuser": False, "bypassrls": False,
                           "inherit": False, "createdb": False, "createrole": False, "replication": False}
            if managed and backup is None:
                # Neon's point-in-time restore replaces the restic backup login; this NOLOGIN placeholder keeps every
                # grant and revoke below valid while nobody can sign in with it.
                connection.execute(text(
                    "CREATE ROLE satark_backup NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"
                ))
                backup = {"login": False, "superuser": False, "bypassrls": False,
                          "inherit": False, "createdb": False, "createrole": False, "replication": False}
            worker_password = os.getenv("SATARK_WORKER_DB_PASSWORD", "")
            if len(worker_password) < 32:
                raise RuntimeError("SATARK_WORKER_DB_PASSWORD must contain at least 32 characters.")
            worker_password_literal = connection.execute(
                text("SELECT quote_literal(:password)"), {"password": worker_password}
            ).scalar_one()
            if worker is None:
                connection.execute(text(
                    "CREATE ROLE satark_worker LOGIN NOINHERIT NOSUPERUSER NOCREATEDB "
                    "NOCREATEROLE NOREPLICATION NOBYPASSRLS "
                    f"PASSWORD {worker_password_literal}"
                ))
            else:
                connection.execute(text(_alter_role("ALTER ROLE satark_worker LOGIN NOINHERIT NOSUPERUSER NOCREATEDB "
                    "NOCREATEROLE NOREPLICATION NOBYPASSRLS "
                    f"PASSWORD {worker_password_literal}", managed)))
            worker = {
                "login": True, "superuser": False, "bypassrls": False,
                "inherit": False, "createdb": False, "createrole": False, "replication": False,
            }
            if runtime is None or (backup is None and not managed) or worker is None or migration is None:
                raise RuntimeError("Required PostgreSQL migration, runtime, worker, or backup role is missing.")
            if not runtime["login"] or runtime["superuser"] or runtime["bypassrls"]:
                raise RuntimeError("satark_runtime must not be a superuser or have BYPASSRLS.")
            if managed:
                if backup["login"] or backup["superuser"] or backup["bypassrls"]:
                    raise RuntimeError("On managed PostgreSQL satark_backup must be a NOLOGIN placeholder without BYPASSRLS.")
            elif not backup["login"] or not backup["bypassrls"] or backup["superuser"]:
                raise RuntimeError("satark_backup must have BYPASSRLS but must not be a superuser.")
            if not worker["login"] or worker["superuser"] or worker["bypassrls"]:
                raise RuntimeError("satark_worker must be a non-superuser LOGIN role without BYPASSRLS.")
            if rls_definer["login"] or rls_definer["superuser"] or rls_definer["bypassrls"]:
                raise RuntimeError("satark_rls_definer must not be a superuser or have BYPASSRLS.")
            if managed == "neon":
                # Neon grants no true superuser; its project owner belongs to neon_superuser (CREATEROLE).
                neon_admin = connection.execute(text(
                    "SELECT pg_has_role(current_user, 'neon_superuser', 'MEMBER') AND rolcreaterole "
                    "FROM pg_roles WHERE rolname = current_user"
                )).scalar_one_or_none()
                if not migration["login"] or not (migration["superuser"] or neon_admin):
                    raise RuntimeError("SATARK_MIGRATION_DATABASE_URL must use the Neon project owner role.")
            elif not migration["login"] or not migration["superuser"]:
                raise RuntimeError("SATARK_MIGRATION_DATABASE_URL must use the dedicated PostgreSQL admin role.")

            # Reassert every privilege attribute, including less obvious CREATEDB,
            # CREATEROLE and REPLICATION flags, on all application identities.
            connection.execute(text(_alter_role("ALTER ROLE satark_runtime LOGIN NOINHERIT NOSUPERUSER NOCREATEDB "
                "NOCREATEROLE NOREPLICATION NOBYPASSRLS", managed)))
            if not managed:
                connection.execute(text(_alter_role("ALTER ROLE satark_backup LOGIN NOINHERIT NOSUPERUSER NOCREATEDB "
                    "NOCREATEROLE NOREPLICATION BYPASSRLS", managed)))
            connection.execute(text(_alter_role("ALTER ROLE satark_rls_definer NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB "
                "NOCREATEROLE NOREPLICATION NOBYPASSRLS", managed)))

            # Neon: a role created by the (non-superuser) project owner makes that owner an ADMIN member of it,
            # granted by Neon's cloud_admin and not revocable by the owner. Such edges point from the migration owner
            # to an application role without inheritance, so they give the application role nothing; they are the only
            # memberships ignored.
            owner_bootstrap_exempt = ("AND NOT (membership.member = (SELECT oid FROM pg_roles WHERE rolname = current_user) "
                                      "AND NOT membership.inherit_option)"
                                      if managed == "neon" else "")
            if managed == "neon":
                # Migrations hand SECURITY DEFINER functions to satark_rls_definer (ALTER ... OWNER TO), which needs
                # SET on that role. INHERIT stays off: the owner gains nothing from it, the definer nothing from the owner.
                connection.execute(text(
                    f"GRANT satark_rls_definer TO {engine.dialect.identifier_preparer.quote(current_user)} WITH INHERIT FALSE, SET TRUE"
                ))
            quote = engine.dialect.identifier_preparer.quote
            migration_role = quote(current_user)
            database_name = connection.execute(text("SELECT current_database()")).scalar_one()
            database_identifier = quote(database_name)
            # Retire the old dedicated ingestion login. Native sensors now write
            # through the tenant-scoped API runtime role; no separate ingest worker
            # is deployed. Reassign any legacy-owned objects and remove all grants.
            if "satark_ingest" in roles:
                connection.execute(text(f"REASSIGN OWNED BY satark_ingest TO {migration_role}"))

            # Existing releases created tables as satark_runtime. Transfer them
            # to the migration owner before removing runtime schema privileges.
            for legacy_owner in ("satark_runtime", "satark_worker"):
                if managed == "neon":
                    # Neon's owner cannot act with these roles' privileges, so REASSIGN fails. A fresh managed
                    # database has nothing to move; if either role does own something, stop rather than skip it.
                    owns = connection.execute(text("""
                        SELECT EXISTS (
                            SELECT 1 FROM pg_shdepend
                            WHERE deptype = 'o'
                              AND refobjid = (SELECT oid FROM pg_roles WHERE rolname = :role_name)
                              AND dbid = (SELECT oid FROM pg_database WHERE datname = current_database())
                        )
                    """), {"role_name": legacy_owner}).scalar_one()
                    if owns:
                        raise RuntimeError(f"{legacy_owner} owns database objects; move them to the owner before hardening.")
                    continue
                connection.execute(text(f"REASSIGN OWNED BY {legacy_owner} TO {migration_role}"))
            connection.execute(text("REVOKE CREATE ON SCHEMA public FROM PUBLIC"))
            connection.execute(text(f"REVOKE TEMPORARY ON DATABASE {database_identifier} FROM PUBLIC, satark_runtime, satark_worker"))
            connection.execute(text("REVOKE CREATE ON SCHEMA public FROM satark_runtime"))
            connection.execute(text(f"REVOKE CREATE ON DATABASE {database_identifier} FROM PUBLIC"))
            connection.execute(text("GRANT USAGE ON SCHEMA public TO satark_runtime"))
            connection.execute(text(
                "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO satark_runtime"
            ))
            connection.execute(text(
                "GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO satark_runtime"
            ))
            connection.execute(text("GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO satark_runtime"))

            # The investigation worker receives access only to the job queue
            # and the tenant-scoped records it must read/write. It has no access
            # to authentication, session, MFA, invitation, or password-reset data.
            connection.execute(text("REVOKE CREATE ON SCHEMA public FROM satark_worker"))
            connection.execute(text(f"REVOKE CREATE ON DATABASE {database_identifier} FROM satark_worker"))
            connection.execute(text("REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM satark_worker"))
            connection.execute(text("REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM satark_worker"))
            connection.execute(text("REVOKE ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA public FROM satark_worker"))
            connection.execute(text("REVOKE satark_runtime FROM satark_worker"))
            connection.execute(text("REVOKE satark_backup FROM satark_worker"))
            connection.execute(text("REVOKE satark_rls_definer FROM satark_worker"))
            connection.execute(text("REVOKE satark_worker FROM satark_runtime"))
            connection.execute(text("REVOKE satark_worker FROM satark_backup"))
            connection.execute(text("REVOKE satark_runtime FROM satark_backup"))
            connection.execute(text("REVOKE satark_rls_definer FROM satark_backup"))
            connection.execute(text("REVOKE satark_backup FROM satark_runtime"))
            connection.execute(text("REVOKE satark_rls_definer FROM satark_runtime"))
            membership_edges = connection.execute(text(f"""
                SELECT granted.rolname, member.rolname
                FROM pg_auth_members AS membership
                JOIN pg_roles AS granted ON granted.oid = membership.roleid
                JOIN pg_roles AS member ON member.oid = membership.member
                WHERE (granted.rolname IN ('satark_runtime', 'satark_backup', 'satark_worker', 'satark_ingest', 'satark_rls_definer')
                   OR member.rolname IN ('satark_runtime', 'satark_backup', 'satark_worker', 'satark_ingest', 'satark_rls_definer'))
                  {owner_bootstrap_exempt}
            """)).all()
            for granted_role, member_role in membership_edges:
                application_roles = {"satark_runtime", "satark_backup", "satark_worker", "satark_ingest", "satark_rls_definer"}
                if member_role in application_roles:
                    connection.execute(text(f"REVOKE {quote(granted_role)} FROM {quote(member_role)}"))
                else:
                    for application_role in application_roles:
                        connection.execute(text(f"REVOKE {quote(application_role)} FROM {quote(member_role)}"))
            if "satark_ingest" in roles:
                connection.execute(text("DROP OWNED BY satark_ingest"))
                connection.execute(text("DROP ROLE satark_ingest"))
            connection.execute(text(f"GRANT CONNECT ON DATABASE {database_identifier} TO satark_worker"))
            connection.execute(text("GRANT USAGE ON SCHEMA public TO satark_worker"))
            worker_table_privileges = {
                "satark_investigation_jobs": "SELECT, UPDATE",
                "satark_cases": "SELECT",
                "satark_evidence": "SELECT",
                "satark_findings": "SELECT, INSERT",
                "satark_reports": "SELECT, INSERT",
                "satark_audit_events": "SELECT, INSERT",
                "satark_evidence_content": "SELECT",
            }
            for table_name, privileges in worker_table_privileges.items():
                if connection.execute(
                    text("SELECT to_regclass(:table_name)"), {"table_name": f"public.{table_name}"}
                ).scalar_one_or_none() is not None:
                    connection.execute(text(
                        f"GRANT {privileges} ON TABLE public.{quote(table_name)} TO satark_worker"
                    ))
            tenant_access_function = connection.execute(text(
                "SELECT to_regprocedure('public.satark_has_tenant_access(character varying)')"
            )).scalar_one_or_none()
            if tenant_access_function is not None:
                connection.execute(text(
                    "GRANT EXECUTE ON FUNCTION public.satark_has_tenant_access(character varying) TO satark_worker"
                ))

            # SECURITY DEFINER must never run as the superuser migration owner.
            # This NOLOGIN role can read only membership rows visible under the
            # caller's transaction-local satark.user_id RLS context.
            membership_table = connection.execute(text(
                "SELECT to_regclass('public.satark_memberships')"
            )).scalar_one_or_none()
            tenant_access_function = connection.execute(text(
                "SELECT to_regprocedure('public.satark_has_tenant_access(character varying)')"
            )).scalar_one_or_none()
            if tenant_access_function is not None:
                if membership_table is None:
                    raise RuntimeError("satark_has_tenant_access exists without satark_memberships.")
                connection.execute(text("GRANT USAGE, CREATE ON SCHEMA public TO satark_rls_definer"))
                connection.execute(text(
                    "GRANT SELECT ON TABLE public.satark_memberships TO satark_rls_definer"
                ))
                current = connection.execute(text("""
                    SELECT pg_get_userbyid(proowner), coalesce(array_to_string(proconfig, ','), '')
                    FROM pg_proc WHERE oid = to_regprocedure('public.satark_has_tenant_access(character varying)')
                """)).one()
                if current[0] != "satark_rls_definer" or "search_path=pg_catalog, public, pg_temp" not in current[1]:
                    # Set the search path while the migration owner still owns the function; after the transfer only
                    # the new owner (or a superuser, which managed hosts do not provide) may change it.
                    if current[0] != "satark_rls_definer":
                        connection.execute(text(
                            "ALTER FUNCTION public.satark_has_tenant_access(character varying) "
                            "SET search_path = pg_catalog, public, pg_temp"
                        ))
                        connection.execute(text(
                            "ALTER FUNCTION public.satark_has_tenant_access(character varying) OWNER TO satark_rls_definer"
                        ))
                    else:
                        connection.execute(text(
                            "ALTER FUNCTION public.satark_has_tenant_access(character varying) "
                            "SET search_path = pg_catalog, public, pg_temp"
                        ))
                connection.execute(text("REVOKE CREATE ON SCHEMA public FROM satark_rls_definer"))
                function_owner = connection.execute(text("""
                    SELECT pg_get_userbyid(proowner)
                    FROM pg_proc
                    WHERE oid = to_regprocedure('public.satark_has_tenant_access(character varying)')
                """)).scalar_one()
                if function_owner != "satark_rls_definer":
                    raise RuntimeError("Tenant access SECURITY DEFINER function has an unsafe owner.")

            # pg_dump and the backup inventory need visibility across RLS tenants.
            connection.execute(text("GRANT USAGE, CREATE ON SCHEMA public TO satark_backup"))
            connection.execute(text("GRANT SELECT ON ALL TABLES IN SCHEMA public TO satark_backup"))
            connection.execute(text(
                "GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO satark_backup"
            ))
            connection.execute(text(
                f"REVOKE CREATE ON DATABASE {database_identifier} FROM satark_runtime"
            ))
            connection.execute(text(
                f"GRANT CONNECT ON DATABASE {database_identifier} TO satark_runtime"
            ))
            connection.execute(text(
                f"GRANT CONNECT, CREATE, TEMPORARY ON DATABASE {database_identifier} TO satark_backup"
            ))

            # Migrations run as the migration owner. Ensure every future object
            # receives runtime DML and backup read privileges automatically.
            connection.execute(text(
                f"ALTER DEFAULT PRIVILEGES FOR ROLE {migration_role} IN SCHEMA public "
                "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO satark_runtime"
            ))
            connection.execute(text(
                f"ALTER DEFAULT PRIVILEGES FOR ROLE {migration_role} IN SCHEMA public "
                "GRANT USAGE, SELECT ON SEQUENCES TO satark_runtime"
            ))
            connection.execute(text(
                f"ALTER DEFAULT PRIVILEGES FOR ROLE {migration_role} IN SCHEMA public "
                "GRANT EXECUTE ON FUNCTIONS TO satark_runtime"
            ))
            connection.execute(text(
                f"ALTER DEFAULT PRIVILEGES FOR ROLE {migration_role} IN SCHEMA public "
                "GRANT SELECT ON TABLES TO satark_backup"
            ))
            connection.execute(text(
                f"ALTER DEFAULT PRIVILEGES FOR ROLE {migration_role} IN SCHEMA public "
                "GRANT USAGE, SELECT ON SEQUENCES TO satark_backup"
            ))

            unsafe = connection.execute(text(f"""
                SELECT
                    has_schema_privilege('satark_runtime', 'public', 'CREATE'),
                    (has_database_privilege('satark_runtime', current_database(), 'CREATE') OR has_database_privilege('satark_runtime', current_database(), 'TEMP')),
                    has_schema_privilege('satark_worker', 'public', 'CREATE'),
                    (has_database_privilege('satark_worker', current_database(), 'CREATE') OR has_database_privilege('satark_worker', current_database(), 'TEMP')),
                    has_schema_privilege('satark_rls_definer', 'public', 'CREATE'),
                    (SELECT rolcanlogin FROM pg_roles WHERE rolname = 'satark_rls_definer'),
                    (SELECT rolsuper OR rolbypassrls OR rolinherit OR rolcreatedb OR rolcreaterole OR rolreplication
                     FROM pg_roles WHERE rolname = 'satark_worker'),
                    EXISTS (
                        SELECT 1 FROM pg_class AS relation
                        JOIN pg_namespace AS namespace ON namespace.oid = relation.relnamespace
                        WHERE namespace.nspname = 'public' AND relation.relrowsecurity
                          AND relation.relowner = (SELECT oid FROM pg_roles WHERE rolname = 'satark_worker')
                    ),
                    CASE WHEN to_regclass('public.satark_users') IS NOT NULL THEN has_table_privilege('satark_worker', 'public.satark_users', 'SELECT') ELSE false END,
                    CASE WHEN to_regclass('public.satark_sessions') IS NOT NULL THEN has_table_privilege('satark_worker', 'public.satark_sessions', 'SELECT') ELSE false END,
                    CASE WHEN to_regclass('public.satark_mfa_factors') IS NOT NULL THEN has_table_privilege('satark_worker', 'public.satark_mfa_factors', 'SELECT') ELSE false END,
                    CASE WHEN to_regclass('public.satark_password_reset_tokens') IS NOT NULL THEN has_table_privilege('satark_worker', 'public.satark_password_reset_tokens', 'SELECT') ELSE false END,
                    CASE WHEN to_regclass('public.satark_email_verification_tokens') IS NOT NULL THEN has_table_privilege('satark_worker', 'public.satark_email_verification_tokens', 'SELECT') ELSE false END,
                    CASE WHEN to_regclass('public.satark_workspace_invitations') IS NOT NULL THEN has_table_privilege('satark_worker', 'public.satark_workspace_invitations', 'SELECT') ELSE false END,
                    CASE WHEN to_regclass('public.satark_auth_throttles') IS NOT NULL THEN has_table_privilege('satark_worker', 'public.satark_auth_throttles', 'SELECT') ELSE false END,
                    CASE WHEN to_regclass('public.satark_ingestion_checkpoints') IS NOT NULL THEN has_table_privilege('satark_worker', 'public.satark_ingestion_checkpoints', 'SELECT') ELSE false END,
                    CASE WHEN to_regclass('public.satark_memberships') IS NOT NULL THEN has_table_privilege('satark_worker', 'public.satark_memberships', 'SELECT') ELSE false END,
                    pg_has_role('satark_worker', 'satark_runtime', 'MEMBER'),
                    pg_has_role('satark_worker', 'satark_backup', 'MEMBER'),
                    pg_has_role('satark_worker', 'satark_rls_definer', 'MEMBER'),
                    EXISTS (
                        SELECT 1 FROM pg_auth_members AS membership
                        WHERE (membership.member = (SELECT oid FROM pg_roles WHERE rolname = 'satark_worker')
                           OR membership.roleid = (SELECT oid FROM pg_roles WHERE rolname = 'satark_worker'))
                          {owner_bootstrap_exempt}
                    ),
                    CASE WHEN to_regclass('public.satark_investigation_jobs') IS NOT NULL THEN has_table_privilege('satark_worker', 'public.satark_investigation_jobs', 'SELECT') ELSE true END,
                    CASE WHEN to_regclass('public.satark_investigation_jobs') IS NOT NULL THEN has_table_privilege('satark_worker', 'public.satark_investigation_jobs', 'UPDATE') ELSE true END,
                    CASE WHEN to_regclass('public.satark_cases') IS NOT NULL THEN has_table_privilege('satark_worker', 'public.satark_cases', 'SELECT') ELSE true END,
                    CASE WHEN to_regclass('public.satark_evidence') IS NOT NULL THEN has_table_privilege('satark_worker', 'public.satark_evidence', 'SELECT') ELSE true END,
                    CASE WHEN to_regclass('public.satark_findings') IS NOT NULL THEN (has_table_privilege('satark_worker', 'public.satark_findings', 'SELECT') AND has_table_privilege('satark_worker', 'public.satark_findings', 'INSERT')) ELSE true END,
                    CASE WHEN to_regclass('public.satark_reports') IS NOT NULL THEN (has_table_privilege('satark_worker', 'public.satark_reports', 'SELECT') AND has_table_privilege('satark_worker', 'public.satark_reports', 'INSERT')) ELSE true END,
                    CASE WHEN to_regclass('public.satark_audit_events') IS NOT NULL THEN (has_table_privilege('satark_worker', 'public.satark_audit_events', 'SELECT') AND has_table_privilege('satark_worker', 'public.satark_audit_events', 'INSERT')) ELSE true END
            """)).one()
            if bool(unsafe[0]) or bool(unsafe[1]):
                raise RuntimeError("satark_runtime still has PostgreSQL CREATE privileges.")
            if (any(bool(unsafe[index]) for index in (2, 3, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20))
                    or any(not bool(unsafe[index]) for index in range(21, 28))):
                raise RuntimeError(
                    "satark_worker has unsafe role attributes, DDL, RLS ownership, "
                    "role memberships, authentication privileges, or missing task grants."
                )
            if bool(unsafe[4]) or bool(unsafe[5]):
                raise RuntimeError("satark_rls_definer must be NOLOGIN and must not have CREATE privileges.")
            for application_role in ("satark_runtime", "satark_backup", "satark_rls_definer"):
                has_membership = connection.execute(text(f"""
                    SELECT EXISTS (
                        SELECT 1 FROM pg_auth_members AS membership
                        WHERE (membership.member = (SELECT oid FROM pg_roles WHERE rolname = :role_name)
                           OR membership.roleid = (SELECT oid FROM pg_roles WHERE rolname = :role_name))
                          {owner_bootstrap_exempt}
                    )
                """), {"role_name": application_role}).scalar_one()
                if has_membership:
                    raise RuntimeError(application_role + " must not have or grant PostgreSQL role memberships.")
        return {"status": "hardened", "migration_role": current_user}
    finally:
        engine.dispose()


def main() -> int:
    database_url = os.getenv("SATARK_DATABASE_URL", "").strip()
    if not database_url:
        raise SystemExit("SATARK_DATABASE_URL must contain the migration/admin URL for role hardening.")
    result = harden_postgres_roles(database_url)
    print(f"SATARK PostgreSQL role hardening: {result['status']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
