// Package sentinelguard menyimpan README.md di dalam binary. README adalah satu-satunya
// sumber panduan pengguna: "sentinel install" menulisnya ke host sebagai PANDUAN.md.
package sentinelguard

import _ "embed"

// Readme adalah isi README.md saat binary di-build.
//
//go:embed README.md
var Readme string

// AgentGuide adalah isi AGENT.md saat binary di-build.
//
//go:embed AGENT.md
var AgentGuide string
