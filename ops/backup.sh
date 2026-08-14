#!/bin/sh
set -eu
PROJECT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
DEST_DIR=${XENO_BACKUP_DIR:-$PROJECT_DIR/backups/manual}
RETENTION_DAYS=${XENO_BACKUP_RETENTION_DAYS:-14}
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
umask 077
mkdir -p "$DEST_DIR"
STAGE=$(mktemp -d "$DEST_DIR/.stage-$STAMP-XXXXXX")
cleanup(){ rm -rf -- "$STAGE"; }
trap cleanup EXIT INT TERM
cd "$PROJECT_DIR"
docker compose exec -T postgres pg_dump -U xeno -d xeno -Fc > "$STAGE/database.dump"
docker compose run --rm --no-deps -T -v "$STAGE:/backup" backend sh -c 'tar -C /var/lib/xeno/artifacts -czf /backup/artifacts.tar.gz .'
tar -czf "$STAGE/config.tar.gz" .env docker-compose.yml nginx.conf certs 2>/dev/null || tar -czf "$STAGE/config.tar.gz" .env docker-compose.yml nginx.conf
docker compose config --images > "$STAGE/images.txt"
(cd "$STAGE" && sha256sum database.dump artifacts.tar.gz config.tar.gz images.txt > SHA256SUMS)
ARCHIVE="$DEST_DIR/xeno-$STAMP.tar"
tar -C "$STAGE" -cf "$ARCHIVE" database.dump artifacts.tar.gz config.tar.gz images.txt SHA256SUMS
chmod 600 "$ARCHIVE"
find "$DEST_DIR" -maxdepth 1 -type f -name 'xeno-*.tar' -mtime "+$RETENTION_DAYS" -delete
echo "backup=$ARCHIVE bytes=$(wc -c < "$ARCHIVE")"
