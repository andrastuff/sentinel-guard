package collector

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
)

const (
	maxTailFiles   = 256
	maxTailPerTick = 16 * 1024 * 1024
	maxLineBytes   = 8 * 1024
)

type tailState struct {
	// Init false berarti putaran pertama: file yang sudah ada dibaca dari akhir
	// agar riwayat lama tidak memicu alert. File yang muncul kemudian dibaca dari awal.
	Init  bool                 `json:"init"`
	Files map[string]fileState `json:"files,omitempty"`
}

type fileState struct {
	Ino uint64 `json:"ino"`
	Off int64  `json:"off"`
}

const fromStartTailState = `{"init":true}`

func expandGlobs(globs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, g := range globs {
		matches, _ := filepath.Glob(g)
		for _, m := range matches {
			if !seen[m] {
				seen[m] = true
				out = append(out, m)
			}
		}
	}
	sort.Strings(out)
	if len(out) > maxTailFiles {
		out = out[:maxTailFiles]
	}
	return out
}

// tail membaca baris lengkap baru dari file-file yang cocok dengan globs.
// Rotasi terdeteksi dari inode berubah atau ukuran mengecil; file baru dibaca
// dari awal. Baris yang belum diakhiri newline ditunda ke putaran berikut.
func tail(globs []string, raw string, fn func(path string, line []byte)) (string, error) {
	var st tailState
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &st); err != nil {
			st = tailState{}
		}
	}
	prev := st.Files
	next := map[string]fileState{}
	var firstErr error
	for _, path := range expandGlobs(globs) {
		fs, err := tailFile(path, prev, st.Init, fn)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			if old, ok := prev[path]; ok {
				next[path] = old
			}
			continue
		}
		next[path] = fs
	}
	out, _ := json.Marshal(tailState{Init: true, Files: next})
	return string(out), firstErr
}

func tailFile(path string, prev map[string]fileState, initialized bool, fn func(string, []byte)) (fileState, error) {
	f, err := os.Open(path)
	if err != nil {
		return fileState{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return fileState{}, err
	}
	if !info.Mode().IsRegular() {
		return fileState{}, nil
	}
	ino := inodeOf(info)
	size := info.Size()
	old, known := prev[path]
	off := old.Off
	switch {
	case !known && !initialized:
		return fileState{Ino: ino, Off: size}, nil
	case !known:
		off = 0
	case (ino != 0 && old.Ino != 0 && ino != old.Ino) || size < old.Off:
		off = 0
	}
	if size <= off {
		return fileState{Ino: ino, Off: off}, nil
	}
	n := min(size-off, maxTailPerTick)
	buf := make([]byte, n)
	if _, err := f.ReadAt(buf, off); err != nil && err != io.EOF {
		return fileState{Ino: ino, Off: off}, err
	}
	end := bytes.LastIndexByte(buf, '\n')
	if end < 0 {
		if n < maxTailPerTick {
			return fileState{Ino: ino, Off: off}, nil
		}
		end = len(buf) - 1 // baris raksasa tanpa newline: lewati agar tidak macet
	}
	chunk := buf[:end+1]
	for len(chunk) > 0 {
		i := bytes.IndexByte(chunk, '\n')
		if i < 0 {
			i = len(chunk)
		}
		line := bytes.TrimRight(chunk[:i], "\r")
		if len(line) > maxLineBytes {
			line = line[:maxLineBytes]
		}
		if len(line) > 0 {
			fn(path, line)
		}
		if i == len(chunk) {
			break
		}
		chunk = chunk[i+1:]
	}
	return fileState{Ino: ino, Off: off + int64(end) + 1}, nil
}
