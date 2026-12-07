#!/usr/bin/env bash
# Dijalankan di host sebagai root (oleh deploy.sh). Idempoten: aman diulang untuk upgrade.
#   bash install.sh <folder-staging>
# Folder staging berisi binary "sentinel" + sentinel.sha256 + unit systemd, dan
# opsional sentinel.env / known_keys.txt. Bila sentinel.env belum ada di host
# dan tidak dikirim, "sentinel init" membuatnya dari hasil deteksi host.
set -euo pipefail
SRC="${1:?folder staging}"
[ "$(id -u)" = 0 ] || { echo "harus root"; exit 1; }
ETC=/etc/sentinel-guard
BIN=/opt/sentinel-guard/sentinel

(cd "$SRC" && sha256sum -c sentinel.sha256)
install -d -m 0755 /opt/sentinel-guard
install -d -m 0700 "$ETC" /var/lib/sentinel-guard
install -m 0755 "$SRC/sentinel" "$BIN.new"
install -m 0644 "$SRC/sentinel-guard.service" /etc/systemd/system/sentinel-guard.service
[ -f "$SRC/README.md" ] && install -m 0644 "$SRC/README.md" /opt/sentinel-guard/README.md
ln -sf "$BIN" /usr/local/bin/sentinel

for f in sentinel.env known_keys.txt; do
  if [ -f "$SRC/$f" ]; then
    [ -f "$ETC/$f" ] && cp -p "$ETC/$f" "$ETC/$f.bak"
    install -m 0600 "$SRC/$f" "$ETC/$f"
  fi
done
if [ ! -f "$ETC/sentinel.env" ]; then
  "$BIN.new" init -config "$ETC/sentinel.env"
  echo
  echo "sentinel.env baru dibuat. Isi saluran (TELEGRAM_* / SMTP_*), setujui key SSH (sentinel keys),"
  echo "lalu: sentinel doctor && sentinel test-notify && systemctl enable --now sentinel-guard"
  mv -f "$BIN.new" "$BIN"
  systemctl daemon-reload
  exit 0
fi

# Validasi dengan binary baru sebelum menggantikan yang lama.
"$BIN.new" doctor -config "$ETC/sentinel.env"
mv -f "$BIN.new" "$BIN"
systemctl daemon-reload
systemctl enable sentinel-guard >/dev/null
systemctl restart sentinel-guard
sleep 2
systemctl --no-pager --lines=5 status sentinel-guard || true
echo
echo "Uji notifikasi : sentinel test-notify"
echo "Log agen       : journalctl -u sentinel-guard -f"
