#!/usr/bin/env bash
# Build binary Linux lalu kirim ke host dan pasang/perbarui service.
#
#   scripts/deploy.sh <folder-konfig> <user@host>            # build + kirim + pasang
#   scripts/deploy.sh <folder-konfig> <user@host> --dry-run  # tampilkan rencana saja
#
# <folder-konfig> berisi sentinel.toml, sentinel.env, known_keys.txt. Simpan di LUAR repo
# (contoh awal: deploy/example/). Nama folder di deploy/ juga diterima.
# Memakai rsync bila ada, selain itu scp (Git Bash di Windows tidak punya rsync).
set -euo pipefail

HOST_DIR="${1:?folder konfigurasi host, mis. ~/sentinel-hosts/web-01}"
TARGET="${2:?tujuan ssh, mis. root@web-01.example.com}"
DRY="${3:-}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [ -d "$HOST_DIR" ]; then CFG="$(cd "$HOST_DIR" && pwd)"; else CFG="$ROOT/deploy/$HOST_DIR"; fi
OUT="$ROOT/dist"
ARCH="${GOARCH:-amd64}"

for f in sentinel.toml sentinel.env known_keys.txt; do
  [ -f "$CFG/$f" ] || { echo "kurang $CFG/$f (salin dari .example bila ada)"; exit 1; }
done
if grep -qE '^(SMTP_PASSWORD|TELEGRAM_BOT_TOKEN)=$' "$CFG/sentinel.env" && ! grep -qE '^SMTP_HOST=$' "$CFG/sentinel.env"; then
  echo "peringatan: sentinel.env tampak belum lengkap"
fi

echo "== build linux/$ARCH"
mkdir -p "$OUT"
(cd "$ROOT" && GOOS=linux GOARCH="$ARCH" CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "$OUT/sentinel" ./cmd/sentinel)
(cd "$OUT" && sha256sum sentinel > sentinel.sha256 && cat sentinel.sha256)

STAGE="/tmp/sentinel-guard-deploy"
FILES=("$OUT/sentinel" "$OUT/sentinel.sha256" "$CFG/sentinel.toml" "$CFG/sentinel.env" "$CFG/known_keys.txt"
       "$ROOT/packaging/systemd/sentinel-guard.service" "$ROOT/scripts/install.sh" "$ROOT/README.md")

if [ "$DRY" = "--dry-run" ]; then
  echo "== dry-run: akan mengirim ke $TARGET:$STAGE"; printf '  %s\n' "${FILES[@]}"; exit 0
fi

echo "== kirim ke $TARGET"
ssh "$TARGET" "rm -rf $STAGE && mkdir -m 700 $STAGE"
if command -v rsync >/dev/null 2>&1; then
  rsync -a --chmod=F600 "${FILES[@]}" "$TARGET:$STAGE/"
else
  scp -q "${FILES[@]}" "$TARGET:$STAGE/"
fi

echo "== pasang"
ssh "$TARGET" "bash $STAGE/install.sh $STAGE && rm -rf $STAGE"
