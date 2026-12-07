#!/bin/sh
# Restore a VAP database dump made by the backup service.
#   ./ops/restore.sh backups/vapt-20261207-010000.dump
# Stops the API while restoring, then starts it again. The current database is replaced.
set -eu
dump="${1:?usage: ops/restore.sh <dump file>}"
[ -f "$dump" ] || { echo "no such file: $dump" >&2; exit 1; }
printf 'This REPLACES the current VAP database with %s. Type RESTORE to continue: ' "$dump"
read -r answer
[ "$answer" = "RESTORE" ] || { echo "aborted"; exit 1; }
docker compose stop api
docker compose exec -T db sh -c 'pg_restore --clean --if-exists --no-owner -U "$POSTGRES_USER" -d "$POSTGRES_DB"' < "$dump"
docker compose start api
echo "Restore finished."
