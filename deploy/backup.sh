#!/bin/bash
# Nightly backup of the IAM database, keeping the last 14. The dump holds password hashes and the encrypted signing keys: keep the
# files as private as the database, and keep IAM_KEK (needed to open the keys) in a DIFFERENT place from the backups.
#   0 2 * * *  /opt/iam/backup.sh
set -euo pipefail
DEST="${DEST:-/var/backups/iam}"; DB="${DB:-iam}"
mkdir -p "$DEST" && chmod 700 "$DEST"
umask 077
mysqldump --single-transaction --routines --default-character-set=utf8mb4 "$DB" | gzip > "$DEST/$DB-$(date +%F).sql.gz"
ls -1t "$DEST"/"$DB"-*.sql.gz | tail -n +15 | xargs -r rm --
