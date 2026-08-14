#!/bin/sh
set -eu
if [ "$#" -lt 2 ] || [ "$1" != "--confirm" ]; then echo "Usage: $0 --confirm /absolute/path/xeno-TIMESTAMP.tar" >&2; exit 2; fi
ARCHIVE=$2
case "$ARCHIVE" in /*) ;; *) echo "Backup path must be absolute" >&2; exit 2;; esac
[ -f "$ARCHIVE" ] || { echo "Backup not found: $ARCHIVE" >&2; exit 2; }
PROJECT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
STAGE=$(mktemp -d /tmp/xeno-restore-XXXXXX)
cleanup(){ rm -rf -- "$STAGE"; }
trap cleanup EXIT INT TERM
tar -xf "$ARCHIVE" -C "$STAGE"
(cd "$STAGE" && sha256sum -c SHA256SUMS)
cd "$PROJECT_DIR"
docker compose stop backend scheduler scanner-worker detector frontend nginx
docker compose exec -T postgres pg_restore -U xeno -d xeno --clean --if-exists --no-owner --no-privileges < "$STAGE/database.dump"
docker compose run --rm --no-deps -T -v "$STAGE:/restore:ro" backend sh -c 'find /var/lib/xeno/artifacts -mindepth 1 -delete && tar -C /var/lib/xeno/artifacts -xzf /restore/artifacts.tar.gz'
docker compose up -d
docker compose exec -T backend alembic upgrade head
echo "Restore complete. Configuration archive was validated but not applied: $STAGE/config.tar.gz"
