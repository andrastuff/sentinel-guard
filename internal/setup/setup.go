// Package setup membantu pemasangan: membuat sentinel.conf dari hasil deteksi,
// mendaftar key SSH yang ada di host, dan membuat aturan auditd generik.
// Semua fungsi di sini dipanggil dari perintah sentinel init/keys, bukan dari agen.
package setup

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/collector"
	"github.com/andrastuff/sentinel-guard/internal/config"
)

// RenderEnv membuat isi sentinel.conf: semua variabel dengan penjelasan terbaru dan
// nilai dari values (bila ada) atau nilai bawaan. Dipakai saat instalasi baru dan
// saat upgrade (nilai lama dipertahankan, termasuk NAMA_FILE dan variabel yang
// tidak dikenal versi ini).
func RenderEnv(cfg config.Config, values map[string]string) string {
	var b strings.Builder
	b.WriteString("# Konfigurasi Sentinel Guard. File ini berisi rahasia (izin 600).\n")
	b.WriteString("# Ubah dengan: sentinel set NAMA=nilai   atau edit file ini lalu: sentinel doctor && systemctl restart sentinel-guard\n")
	b.WriteString("# Penjelasan lengkap: /etc/sentinel-guard/PANDUAN.md\n#\n")
	fmt.Fprintf(&b, "# Terdeteksi di server ini:\n#   stack   : %s\n#   sumber  : %s\n#   user web: %s\n",
		strings.Join(cfg.Profiles, ","), strings.Join(cfg.Sources, ","), orDash(cfg.Collectors.Process.WatchUsers))
	written := map[string]bool{}
	group := ""
	for _, k := range config.Keys {
		if k.Group != group {
			group = k.Group
			fmt.Fprintf(&b, "\n# ===== %s\n", group)
		}
		if k.Help != "" {
			for _, line := range wrap(k.Help, 96) {
				fmt.Fprintf(&b, "# %s\n", line)
			}
		}
		v, ok := values[k.Name]
		if !ok {
			v = k.Default
		}
		fmt.Fprintf(&b, "%s=%s\n", k.Name, envValue(v))
		written[k.Name] = true
		if f, ok := values[k.Name+"_FILE"]; ok {
			fmt.Fprintf(&b, "%s_FILE=%s\n", k.Name, envValue(f))
			written[k.Name+"_FILE"] = true
		}
	}
	var extra []string
	for name := range values {
		if !written[name] {
			extra = append(extra, name)
		}
	}
	if len(extra) > 0 {
		sort.Strings(extra)
		b.WriteString("\n# ===== Tidak dikenal versi ini (dipertahankan; periksa dengan sentinel doctor)\n")
		for _, name := range extra {
			fmt.Fprintf(&b, "%s=%s\n", name, envValue(values[name]))
		}
	}
	return b.String()
}

func envValue(v string) string {
	if q, err := QuoteEnv(v); err == nil {
		return q
	}
	return quote(v)
}

// WriteFileAtomic menulis file dengan izin tertentu lewat file sementara.
// Bila file sudah ada dan backup true, salinan lama disimpan sebagai .bak.
func WriteFileAtomic(path string, data []byte, perm os.FileMode, backup bool) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	if backup {
		if old, err := os.ReadFile(path); err == nil {
			if err := os.WriteFile(path+".bak", old, perm); err != nil {
				return err
			}
		}
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Chmod(tmp, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// HostKey adalah satu key di authorized_keys host.
type HostKey struct {
	Fingerprint, Comment, File string
	Known                      bool
	Label                      string // label di known_keys bila sudah dikenal
}

// StaleKey adalah fingerprint di known_keys.txt yang tidak lagi ditemukan di authorized_keys aktif.
type StaleKey struct {
	Fingerprint string
	Label       string
}

// AuthorizedKeyFiles mengembalikan authorized_keys milik root dan semua user
// (mengabaikan file cadangan seperti .bak/.old/.disabled).
func AuthorizedKeyFiles() []string {
	return authorizedKeyFilesIn("")
}

func authorizedKeyFilesIn(root string) []string {
	base := func(p string) string {
		if root == "" || root == "/" {
			return p
		}
		return filepath.Join(root, filepath.FromSlash(p))
	}
	var out []string
	for _, g := range []string{base("/root/.ssh/authorized_keys*"), base("/home/*/.ssh/authorized_keys*"), base("/var/www/.ssh/authorized_keys*")} {
		m, _ := filepath.Glob(g)
		for _, f := range m {
			if !isBackupKeyFile(f) {
				out = append(out, f)
			}
		}
	}
	sort.Strings(out)
	return out
}

func isBackupKeyFile(path string) bool {
	name := strings.ToLower(filepath.Base(path))
	if strings.HasSuffix(name, "~") {
		return true
	}
	for _, suf := range []string{".bak", ".old", ".orig", ".disabled", ".tmp", ".swp"} {
		if strings.HasSuffix(name, suf) || strings.Contains(name, suf+".") {
			return true
		}
	}
	return false
}

// SSHAuthorizedKeyPaths mengembalikan path standar AuthorizedKeysFile sshd
// (.ssh/authorized_keys dan .ssh/authorized_keys2) untuk root dan /home/*.
func SSHAuthorizedKeyPaths(root string) []string {
	base := func(p string) string {
		if root == "" || root == "/" {
			return p
		}
		return filepath.Join(root, filepath.FromSlash(p))
	}
	patterns := []string{
		base("/root/.ssh/authorized_keys"),
		base("/root/.ssh/authorized_keys2"),
		base("/home/*/.ssh/authorized_keys"),
		base("/home/*/.ssh/authorized_keys2"),
	}
	seen := map[string]bool{}
	var out []string
	for _, pat := range patterns {
		matches, _ := filepath.Glob(pat)
		for _, m := range matches {
			if !seen[m] {
				seen[m] = true
				out = append(out, m)
			}
		}
	}
	sort.Strings(out)
	return out
}

// StaleKnownKeys mencari fingerprint di known_keys.txt yang tidak lagi ada di
// file authorized_keys / authorized_keys2 mana pun.
func StaleKnownKeys(files []string, known collector.KnownKeys) []StaleKey {
	if len(known) == 0 {
		return nil
	}
	present := map[string]bool{}
	for _, k := range ListHostKeys(files, known) {
		present[k.Fingerprint] = true
	}
	var out []StaleKey
	for fp, label := range known {
		if !present[fp] {
			out = append(out, StaleKey{Fingerprint: fp, Label: label})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Fingerprint < out[j].Fingerprint })
	return out
}

// ListHostKeys membaca semua key di files dan menandai yang sudah dikenal.
func ListHostKeys(files []string, known collector.KnownKeys) []HostKey {
	var out []HostKey
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			continue
		}
		s := bufio.NewScanner(fh)
		s.Buffer(make([]byte, 0, 16*1024), 64*1024)
		for s.Scan() {
			line := strings.TrimSpace(s.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fp, comment, ok := collector.FingerprintAuthorizedKey(line)
			if !ok {
				continue
			}
			label, isKnown := known[fp]
			out = append(out, HostKey{Fingerprint: fp, Comment: comment, File: f, Known: isKnown, Label: label})
		}
		fh.Close()
	}
	return out
}

// KeyOwner menebak nama akun dari path authorized_keys.
func KeyOwner(file string) string {
	parts := strings.Split(filepath.ToSlash(file), "/")
	for i, p := range parts {
		if p == ".ssh" && i > 0 {
			return parts[i-1]
		}
	}
	return "?"
}

// RenderKnownKeys membuat known_keys.txt baru: semua key yang ada di host saat
// instalasi langsung dipercaya. Pengguna tinggal menghapus yang tidak dikenal
// (sentinel keys remove) atau menambah key baru (sentinel keys add).
func RenderKnownKeys(keys []HostKey, now time.Time) string {
	var b strings.Builder
	b.WriteString("# Key SSH tim yang sah: \"SHA256:<fingerprint> <label>\", satu per baris.\n")
	b.WriteString("# Login atau key baru di authorized_keys di luar daftar ini = alert critical.\n")
	fmt.Fprintf(&b, "# Key di bawah ditemukan di server saat instalasi (%s) dan langsung dipercaya.\n", now.Format("2006-01-02 15:04"))
	b.WriteString("# Hapus yang tidak dikenal: sentinel keys remove <fingerprint>   Tambah: sentinel keys add <fingerprint>\n\n")
	for _, k := range keys {
		fmt.Fprintf(&b, "%s %s (akun %s)\n", k.Fingerprint, labelFor(k), KeyOwner(k.File))
	}
	return b.String()
}

// RemoveKnownKey menghapus baris fingerprint dari known_keys.txt.
func RemoveKnownKey(path, fingerprint string) (bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	var out []string
	removed := false
	for _, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		if f := strings.Fields(line); len(f) > 0 && f[0] == fingerprint {
			removed = true
			continue
		}
		out = append(out, line)
	}
	if !removed {
		return false, nil
	}
	return true, WriteFileAtomic(path, []byte(strings.Join(out, "\n")+"\n"), 0600, true)
}

// AppendKnownKey menambahkan satu key ke known_keys.txt.
func AppendKnownKey(path string, k HostKey) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = fmt.Fprintf(f, "%s %s (akun %s)\n", k.Fingerprint, labelFor(k), KeyOwner(k.File))
	return err
}

func labelFor(k HostKey) string {
	label := strings.ReplaceAll(strings.TrimSpace(k.Comment), " ", "_")
	if label == "" {
		label = "tanpa-komentar"
	}
	return label
}

func quote(v string) string {
	if strings.ContainsAny(v, " #\"'") {
		return "\"" + strings.ReplaceAll(v, "\"", "") + "\""
	}
	return v
}

func orDash(list []string) string {
	if len(list) == 0 {
		return "-"
	}
	return strings.Join(list, ",")
}

func wrap(s string, width int) []string {
	var lines []string
	var cur strings.Builder
	for _, w := range strings.Fields(s) {
		if cur.Len() > 0 && cur.Len()+1+len(w) > width {
			lines = append(lines, cur.String())
			cur.Reset()
		}
		if cur.Len() > 0 {
			cur.WriteByte(' ')
		}
		cur.WriteString(w)
	}
	if cur.Len() > 0 {
		lines = append(lines, cur.String())
	}
	return lines
}
