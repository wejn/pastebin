//go:build !unix

package server

import "errors"

func freeDiskBytes(dir string) (uint64, error) {
	return 0, errors.New("unsupported")
}
