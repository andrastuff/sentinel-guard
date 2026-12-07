#!/usr/bin/env bash
# Build binary Linux, kirim ke host, lalu pasang/perbarui service.
#
#   scripts/deploy.sh <user@host>                      # host baru: sentinel init membuat konfigurasi di host
#   scripts/deploy.sh <user@host> <folder-konfig>      # opsional: kirim sentinel.conf + known_keys.txt dari folder ini
#   scripts/deploy.sh <user@host> [folder] --dry-run   # tampilkan rencana saja
#   scripts/deploy.sh <user@host> -audit-rules         # opsi lain diteruskan ke "sentinel install"
#
# Di host, semuanya dikerjakan "sentinel install": program, service, konfigurasi
# (dibuat otomatis bila belum ada), dan panduan /etc/sentinel-guard/PANDUAN.md.
#
# Folder konfigurasi (bila dipakai) disimpan DI LUAR repo karena berisi rahasia.
set -euo pipefail

TARGET="${1:?tujuan ssh, mis. root@web-01.example.com}"
CFG=""; DRY=""; OPTS=()
for a in "${@:2}"; do
  case "$a" in
    --dry-run) DRY=1 ;;
    -*) OPTS+=("$a") ;;
    *) CFG="$(cd "$a" && pwd)" ;;
  esac
done
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/dist"
ARCH="${GOARCH:-amd64}"

FILES=()
if [ -n "$CFG" ]; then
  [ -f "$CFG/sentinel.conf" ] || { echo "kurang $CFG/sentinel.conf"; exit 1; }
  FILES+=("$CFG/sentinel.conf")
  [ -f "$CFG/known_keys.txt" ] && FILES+=("$CFG/known_keys.txt")
fi

echo "== build linux/$ARCH"
mkdir -p "$OUT"
(cd "$ROOT" && GOOS=linux GOARCH="$ARCH" CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "$OUT/sentinel" ./cmd/sentinel)
(cd "$OUT" && sha256sum sentinel > sentinel.sha256 && cat sentinel.sha256)

STAGE="/root/.sentinel-guard-deploy"
FILES+=("$OUT/sentinel" "$OUT/sentinel.sha256" "$ROOT/scripts/install.sh")

if [ -n "$DRY" ]; then
  echo "== dry-run: akan mengirim ke $TARGET:$STAGE"; printf '  %s\n' "${FILES[@]}"; exit 0
fi

echo "== kirim ke $TARGET"
ssh "$TARGET" "rm -rf $STAGE && mkdir -m 700 $STAGE"
if command -v rsync >/dev/null 2>&1; then
  rsync -a --chmod=F600 "${FILES[@]}" "$TARGET:$STAGE/"
else
  scp -q "${FILES[@]}" "$TARGET:$STAGE/"
fi

echo "== pasang (mode senyap sementara selama deploy, lalu otomatis mati lagi)"
ssh "$TARGET" "SILENCED_BY_DEPLOY=0; if command -v sentinel >/dev/null 2>&1 && ! sentinel silence status 2>/dev/null | grep -q AKTIF; then sentinel silence 5m deploy >/dev/null 2>&1 && SILENCED_BY_DEPLOY=1 || true; fi; bash $STAGE/install.sh $STAGE ${OPTS[*]:-}; rc=\$?; rm -rf $STAGE; if [ \"\$SILENCED_BY_DEPLOY\" = 1 ] && command -v sentinel >/dev/null 2>&1; then sentinel silence off >/dev/null 2>&1 || true; fi; exit \$rc"
