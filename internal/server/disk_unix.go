//go:build unix

package server

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func freeDiskBytes(dir string) (uint64, error) {
	p := dir
	if p == "" {
		p = "."
	}
	var st syscall.Statfs_t
	for {
		err := syscall.Statfs(p, &st)
		if err == nil {
			if st.Bsize <= 0 {
				return 0, fmt.Errorf("invalid filesystem block size %d", st.Bsize)
			}
			return uint64(st.Bavail) * uint64(st.Bsize), nil
		}
		if !os.IsNotExist(err) {
			return 0, err
		}
		parent := filepath.Dir(p)
		if parent == p {
			return 0, err
		}
		p = parent
	}
}
