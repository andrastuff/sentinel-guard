#!/usr/bin/env bash
# Dijalankan di host (root) oleh deploy.sh. Idempoten: aman diulang untuk upgrade.
#   bash install.sh <folder-staging>
set -euo pipefail
SRC="${1:?folder staging}"
[ "$(id -u)" = 0 ] || { echo "harus root"; exit 1; }

(cd "$SRC" && sha256sum -c sentinel.sha256)

install -d -m 0755 /opt/sentinel-guard
install -d -m 0700 /etc/sentinel-guard /var/lib/sentinel-guard
install -m 0755 "$SRC/sentinel" /opt/sentinel-guard/sentinel.new
install -m 0644 "$SRC/README.md" /opt/sentinel-guard/README.md
install -m 0600 "$SRC/sentinel.toml" /etc/sentinel-guard/sentinel.toml
install -m 0600 "$SRC/sentinel.env" /etc/sentinel-guard/sentinel.env
install -m 0600 "$SRC/known_keys.txt" /etc/sentinel-guard/known_keys.txt
install -m 0644 "$SRC/sentinel-guard.service" /etc/systemd/system/sentinel-guard.service

# Validasi dengan binary baru sebelum menggantikan yang lama.
/opt/sentinel-guard/sentinel.new check-config -config /etc/sentinel-guard/sentinel.toml
mv -f /opt/sentinel-guard/sentinel.new /opt/sentinel-guard/sentinel

systemctl daemon-reload
systemctl enable sentinel-guard >/dev/null
systemctl restart sentinel-guard
sleep 2
systemctl --no-pager --lines=5 status sentinel-guard || true
echo
echo "Uji notifikasi : /opt/sentinel-guard/sentinel test-notify -config /etc/sentinel-guard/sentinel.toml"
echo "Log agen       : journalctl -u sentinel-guard -f"
