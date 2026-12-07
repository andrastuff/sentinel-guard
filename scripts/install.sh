#!/usr/bin/env bash
# Dijalankan di host sebagai root oleh deploy.sh. Idempoten: aman diulang untuk upgrade.
#   bash install.sh <folder-staging> [opsi sentinel install, mis. -audit-rules]
# Folder staging berisi binary "sentinel" + sentinel.sha256, dan opsional
# sentinel.conf / known_keys.txt (dipakai bila ingin menimpa konfigurasi host).
# Semua langkah pemasangan dikerjakan oleh "sentinel install".
set -euo pipefail
SRC="${1:?folder staging}"; shift
[ "$(id -u)" = 0 ] || { echo "harus root"; exit 1; }
ETC=/etc/sentinel-guard

(cd "$SRC" && sha256sum -c --quiet sentinel.sha256)
chmod 0755 "$SRC/sentinel"
install -d -m 0700 "$ETC"
for f in sentinel.conf rules.conf known_keys.txt; do
  if [ -f "$SRC/$f" ]; then
    [ -f "$ETC/$f" ] && cp -p "$ETC/$f" "$ETC/$f.bak"
    install -m 0600 "$SRC/$f" "$ETC/$f"
    echo "Dikirim     : $ETC/$f (salinan lama: $f.bak)"
  fi
done
exec "$SRC/sentinel" install "$@"
