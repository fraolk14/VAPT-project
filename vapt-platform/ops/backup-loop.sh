#!/bin/sh
# Nightly PostgreSQL backups for VAP, run by the "backup" compose service.
#   - one custom-format dump (pg_dump -Fc) a day at BACKUP_HOUR_UTC, plus one at start-up when the
#     newest dump is older than a day
#   - dumps older than BACKUP_KEEP_DAYS are deleted
#   - a warning is logged when the backup disk is more than 85% full
# Manual backup:   docker compose exec backup sh /ops/backup-loop.sh --once
# Restore:         see docs/operations.md
set -eu

DIR=/backups
KEEP_DAYS="${BACKUP_KEEP_DAYS:-14}"
HOUR="${BACKUP_HOUR_UTC:-1}"
umask 077
mkdir -p "$DIR"

log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) backup: $*"; }

backup_once() {
  stamp=$(date -u +%Y%m%d-%H%M%S)
  file="$DIR/vapt-$stamp.dump"
  if pg_dump -Fc --no-owner -f "$file.partial"; then
    mv "$file.partial" "$file"
    log "wrote $file ($(du -h "$file" | cut -f1))"
  else
    rm -f "$file.partial"
    log "ERROR: pg_dump failed"
    return 1
  fi
  find "$DIR" -name 'vapt-*.dump' -type f -mtime +"$KEEP_DAYS" -print -delete | sed 's/^/removed old backup: /' || true
  used=$(df -P "$DIR" | awk 'NR==2 {gsub("%", "", $5); print $5}')
  if [ "${used:-0}" -ge 85 ]; then
    log "WARNING: backup disk is ${used}% full"
  fi
}

if [ "${1:-}" = "--once" ]; then
  backup_once
  exit $?
fi

until pg_isready -q; do sleep 5; done
if [ -z "$(find "$DIR" -name 'vapt-*.dump' -type f -mmin -1440 2>/dev/null | head -n1)" ]; then
  backup_once || true
fi

while true; do
  now=$(date -u +%s)
  today=$(date -u +%Y-%m-%d)
  next=$(date -u -d "$today $HOUR:00:00" +%s)
  if [ "$next" -le "$now" ]; then
    next=$((next + 86400))
  fi
  sleep $((next - now))
  backup_once || true
done
