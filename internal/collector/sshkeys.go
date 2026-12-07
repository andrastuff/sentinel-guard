package collector

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"os"
	"strings"
)

// KnownKeys memetakan fingerprint SHA256 ke label pemiliknya.
type KnownKeys map[string]string

// LoadKnownKeys membaca file berisi baris "SHA256:xxxx label bebas" atau baris
// authorized_keys ("ssh-ed25519 AAAA... komentar"). Baris # diabaikan.
// File tidak ada = daftar kosong (deteksi key asing nonaktif).
func LoadKnownKeys(path string) (KnownKeys, error) {
	keys := KnownKeys{}
	if path == "" {
		return keys, nil
	}
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return keys, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 16*1024), 64*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "SHA256:") {
			fp, label, _ := strings.Cut(line, " ")
			keys[fp] = Clean(strings.TrimSpace(label), 80)
			continue
		}
		if fp, comment, ok := FingerprintAuthorizedKey(line); ok {
			keys[fp] = comment
		}
	}
	return keys, scanner.Err()
}

// FingerprintAuthorizedKey menghitung fingerprint SHA256 (format OpenSSH) dari
// satu baris authorized_keys. Opsi di depan tipe key didukung.
func FingerprintAuthorizedKey(line string) (fp, comment string, ok bool) {
	fields := strings.Fields(line)
	for i := 0; i+1 < len(fields); i++ {
		if !isKeyType(fields[i]) {
			continue
		}
		blob, err := base64.StdEncoding.DecodeString(fields[i+1])
		if err != nil || len(blob) < 8 {
			return "", "", false
		}
		sum := sha256.Sum256(blob)
		fp = "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
		if i+2 < len(fields) {
			comment = Clean(strings.Join(fields[i+2:], " "), 80)
		}
		return fp, comment, true
	}
	return "", "", false
}

func isKeyType(s string) bool {
	return strings.HasPrefix(s, "ssh-") || strings.HasPrefix(s, "ecdsa-sha2-") ||
		strings.HasPrefix(s, "sk-ssh-") || strings.HasPrefix(s, "sk-ecdsa-")
}
