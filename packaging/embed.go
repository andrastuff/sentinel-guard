// Package packaging menyimpan berkas pemasangan yang ikut di dalam binary,
// sehingga "sentinel install" cukup dengan satu file.
package packaging

import _ "embed"

// SystemdUnit adalah isi /etc/systemd/system/sentinel-guard.service.
//
//go:embed systemd/sentinel-guard.service
var SystemdUnit []byte
