package collector

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/event"
)

// Listen mendeteksi port TCP listen baru dibanding baseline.
//
// Port yang pernah terlihat (listenMemory) tidak dilaporkan lagi saat muncul
// kembali oleh program yang sama, mis. docker-proxy setelah container dibuat
// ulang. Port yang sama tetapi dibuka program lain tetap dilaporkan.
type Listen struct {
	ProcRoot string
	Interval time.Duration
}

const listenMemory = 30 * 24 * time.Hour

type listenSeen struct {
	At   int64  `json:"at"`             // unix detik terakhir terlihat
	Proc string `json:"proc,omitempty"` // nama program (tanpa pid); kosong = belum diketahui
}

type listenState struct {
	Init  bool                  `json:"init"`
	Ports []string              `json:"ports"`
	Seen  map[string]listenSeen `json:"seen,omitempty"`
}

func (c *Listen) Name() string         { return "listen" }
func (c *Listen) Every() time.Duration { return c.Interval }

func (c *Listen) Collect(_ context.Context, raw string, now time.Time) ([]Observation, string, error) {
	var prev listenState
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &prev)
	}
	cur := map[string]string{} // addr:port -> inode
	var firstErr error
	for _, name := range []string{"tcp", "tcp6"} {
		if err := parseListen(filepath.Join(c.ProcRoot, "net", name), name == "tcp6", cur); err != nil && firstErr == nil && name == "tcp" {
			firstErr = err
		}
	}
	if firstErr != nil {
		return nil, raw, firstErr
	}
	open := map[string]bool{}
	for _, p := range prev.Ports {
		open[p] = true
	}
	seen := prev.Seen
	if seen == nil {
		seen = map[string]listenSeen{}
	}
	for _, p := range prev.Ports { // state lama tanpa "seen"
		if _, ok := seen[p]; !ok {
			seen[p] = listenSeen{At: now.Unix()}
		}
	}
	var obs []Observation
	var owners map[string]string
	owner := func(inode string) string {
		if owners == nil {
			owners = socketOwners(c.ProcRoot)
		}
		return owners[inode]
	}
	for addr, inode := range cur {
		s, remembered := seen[addr]
		switch {
		case open[addr]:
			// masih terbuka sejak putaran sebelumnya
		case !prev.Init:
			s.Proc = procName(owner(inode)) // baseline awal
		case remembered && now.Sub(time.Unix(s.At, 0)) <= listenMemory:
			proc := owner(inode)
			name := procName(proc)
			if s.Proc != "" && name != "" && name != s.Proc {
				obs = append(obs, listenObservation(addr, proc, s.Proc))
			}
			if name != "" {
				s.Proc = name
			}
		default:
			proc := owner(inode)
			s.Proc = procName(proc)
			obs = append(obs, listenObservation(addr, proc, ""))
		}
		s.At = now.Unix()
		seen[addr] = s
	}
	for addr, s := range seen {
		if now.Sub(time.Unix(s.At, 0)) > listenMemory {
			delete(seen, addr)
		}
	}
	ports := make([]string, 0, len(cur))
	for addr := range cur {
		ports = append(ports, addr)
	}
	sort.Strings(ports)
	out, _ := json.Marshal(listenState{Init: true, Ports: ports, Seen: seen})
	return obs, string(out), nil
}

func listenObservation(addr, proc, before string) Observation {
	title := "Port listen baru " + addr + " oleh " + orUnknown(proc)
	attrs := map[string]any{"listen": addr, "process": Clean(proc, 120)}
	if before != "" {
		title = "Port " + addr + " kini dibuka " + orUnknown(proc) + " (sebelumnya " + Clean(before, 40) + ")"
		attrs["process_before"] = Clean(before, 40)
	}
	return Observation{
		Type: "network", RuleID: "network.listen_new", Severity: event.Warn,
		Key: "network.listen_new|" + addr, Title: title, Attributes: attrs,
	}
}

// procName membuang "[pid]" dari "comm[pid]".
func procName(owner string) string {
	if i := strings.LastIndex(owner, "["); i > 0 {
		return owner[:i]
	}
	return owner
}

func orUnknown(s string) string {
	if s == "" {
		return "proses tidak diketahui"
	}
	return Clean(s, 80)
}

func parseListen(path string, v6 bool, out map[string]string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	first := true
	for scanner.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(scanner.Text())
		if len(fields) < 10 || fields[3] != "0A" {
			continue
		}
		addr, ok := decodeAddr(fields[1], v6)
		if ok {
			out[addr] = fields[9]
		}
	}
	return scanner.Err()
}

// decodeAddr mengubah "0100007F:1F90" (little-endian per 32 bit) menjadi "127.0.0.1:8080".
func decodeAddr(s string, v6 bool) (string, bool) {
	hexIP, hexPort, ok := strings.Cut(s, ":")
	if !ok {
		return "", false
	}
	raw, err := hex.DecodeString(hexIP)
	if err != nil || (len(raw) != 4 && len(raw) != 16) || (v6 != (len(raw) == 16)) {
		return "", false
	}
	for i := 0; i+4 <= len(raw); i += 4 {
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	port, err := strconv.ParseUint(hexPort, 16, 16)
	if err != nil {
		return "", false
	}
	return net.JoinHostPort(net.IP(raw).String(), strconv.FormatUint(port, 10)), true
}

// socketOwners memetakan inode socket ke "comm[pid]". Hanya dipanggil saat
// ada port baru karena memindai seluruh /proc/*/fd.
func socketOwners(procRoot string) map[string]string {
	owners := map[string]string{}
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return owners
	}
	for _, e := range entries {
		pid := e.Name()
		if _, err := strconv.Atoi(pid); err != nil {
			continue
		}
		fds, err := os.ReadDir(filepath.Join(procRoot, pid, "fd"))
		if err != nil {
			continue
		}
		comm := ""
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join(procRoot, pid, "fd", fd.Name()))
			if err != nil || !strings.HasPrefix(link, "socket:[") {
				continue
			}
			if comm == "" {
				b, _ := os.ReadFile(filepath.Join(procRoot, pid, "comm"))
				comm = strings.TrimSpace(string(b)) + "[" + pid + "]"
			}
			owners[strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")] = comm
		}
	}
	return owners
}
