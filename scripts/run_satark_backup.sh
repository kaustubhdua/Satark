#!/bin/sh
set -eu
umask 077

: "${SATARK_BACKUP_DATABASE_URL:?Set the dedicated PostgreSQL backup URL}"
: "${SATARK_EVIDENCE_DIR:=/data/evidence}"
: "${RESTIC_REPOSITORY:?Set an independent off-host Restic repository}"
: "${RESTIC_PASSWORD_FILE:=/run/secrets/restic-password}"
: "${RESTIC_CACHE_DIR:=/tmp/restic-cache}"
: "${SATARK_BACKUP_HOST:=satark-production}"
: "${RESTIC_CHECK_SUBSET:=5%}"

# Reject local-path repositories: a same-host Restic directory is not an
# independent backup failure domain. Require an explicit remote backend.
case "$RESTIC_REPOSITORY" in
  s3:*|sftp:*|rest:*|rclone:*|azure:*|gs:*|b2:*|swift:*) ;;
  *)
    echo "RESTIC_REPOSITORY must use an off-host Restic backend (s3, sftp, rest, rclone, azure, gs, b2, or swift)." >&2
    exit 2
    ;;
esac

if [ ! -r "$RESTIC_PASSWORD_FILE" ]; then
  echo "Restic password file is missing or unreadable: $RESTIC_PASSWORD_FILE" >&2
  exit 2
fi
if ! command -v restic >/dev/null 2>&1 || ! command -v pg_dump >/dev/null 2>&1; then
  echo "The backup image must include restic and PostgreSQL client tools." >&2
  exit 2
fi

BACKUP_DIR="${SATARK_BACKUP_DIR:-/backups}"
mkdir -p "$BACKUP_DIR" "$RESTIC_CACHE_DIR"
chmod 700 "$BACKUP_DIR"
ARCHIVE="$BACKUP_DIR/satark-$(date -u +%Y%m%dT%H%M%SZ).tar.gz"
UPLOAD_VERIFIED=0
cleanup() {
  if [ "$UPLOAD_VERIFIED" -eq 1 ]; then
    rm -f "$ARCHIVE"
  elif [ -f "$ARCHIVE" ]; then
    echo "Restic upload was not verified; private plaintext backup retained at $ARCHIVE" >&2
  fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

# The temporary local archive is private (umask 077). It is deleted only
# after the off-host Restic snapshot and repository check both succeed.
python /app/scripts/satark_backup.py create --output "$ARCHIVE"
python /app/scripts/satark_backup.py verify "$ARCHIVE"

# Restic encrypts and uploads the archive to the independently configured
# repository. A local archive is never reported as a successful offsite backup.
RESTIC_BACKUP_OUTPUT=$(restic backup --json --tag satark --host "$SATARK_BACKUP_HOST" "$ARCHIVE")
SNAPSHOT_ID=$(printf '%s\n' "$RESTIC_BACKUP_OUTPUT" | python -c 'import json,sys; rows=[json.loads(line) for line in sys.stdin if line.strip()]; summary=next((row for row in reversed(rows) if row.get("message_type") == "summary"), None); assert summary and summary.get("snapshot_id"), "Restic did not return a snapshot ID"; print(summary["snapshot_id"])')
restic forget --tag satark \
  --keep-daily "${RESTIC_KEEP_DAILY:-7}" \
  --keep-weekly "${RESTIC_KEEP_WEEKLY:-4}" \
  --keep-monthly "${RESTIC_KEEP_MONTHLY:-12}" \
  --prune
# Verify after pruning so the integrity check covers the final repository state.
restic check --read-data-subset="$RESTIC_CHECK_SUBSET"
SNAPSHOTS_OUTPUT=$(restic snapshots --json --tag satark)
printf '%s\n' "$SNAPSHOTS_OUTPUT" | python -c 'import json,sys; rows=json.load(sys.stdin); expected=sys.argv[1]; assert any(row.get("id") == expected or row.get("short_id") == expected[:8] for row in rows), "The newly created SATARK snapshot is not visible after retention pruning"' "$SNAPSHOT_ID"
UPLOAD_VERIFIED=1

echo "SATARK encrypted offsite backup and repository verification succeeded."
