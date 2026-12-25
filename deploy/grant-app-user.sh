#!/bin/bash
# Gives the service's account exactly the rights it needs, one table at a time. Run it as a MySQL administrator after EVERY
# `iam-server migrate` (a new table has no grant until you do):
#
#     DB=iam APP_USER=iam_app APP_HOST=127.0.0.1 ./deploy/grant-app-user.sh        # add  MYSQL="mysql -u root -p"  if needed
#
#   * the audit trail (iam_audit_logs, iam_authentication_events): SELECT, INSERT only. Nobody who steals the service's account can
#     alter or erase what was recorded.
#   * the migration bookkeeping table: SELECT only (the service checks that it is up to date).
#   * everything else: SELECT, INSERT, UPDATE, DELETE. No DDL, no DROP, no GRANT anywhere.
set -euo pipefail
DB="${DB:-iam}"; APP_USER="${APP_USER:-iam_app}"; APP_HOST="${APP_HOST:-127.0.0.1}"; MYSQL="${MYSQL:-mysql}"
tables="$($MYSQL -N -e "SELECT table_name FROM information_schema.tables WHERE table_schema = '$DB'")"
[ -n "$tables" ] || { echo "No tables in $DB. Run 'iam-server migrate' first." >&2; exit 1; }
for t in $tables; do
  case "$t" in
    iam_audit_logs|iam_authentication_events) privileges="SELECT, INSERT" ;;
    _sqlx_migrations) privileges="SELECT" ;;
    *) privileges="SELECT, INSERT, UPDATE, DELETE" ;;
  esac
  $MYSQL -e "GRANT $privileges ON \`$DB\`.\`$t\` TO '$APP_USER'@'$APP_HOST'"
done
echo "Granted on $(echo "$tables" | wc -w | tr -d ' ') tables in $DB to $APP_USER@$APP_HOST."
