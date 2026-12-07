//go:build !linux

package collector

import "os"

// Di luar Linux (pengembangan/uji di Windows) inode dan owner tidak tersedia;
// rotasi tetap terdeteksi dari ukuran file yang mengecil.
func inodeOf(os.FileInfo) uint64 { return 0 }

func ownerOf(os.FileInfo) int64 { return -1 }
