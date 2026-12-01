//go:build unix

package main

import (
	"errors"
	"net"
	"os"
	"path/filepath"
)

func listenControl(path string) (net.Listener, error) {
	parent, err := os.Lstat(filepath.Dir(path))
	if err != nil || !parent.IsDir() || parent.Mode().Perm() != 0700 {
		return nil, errors.New("unsafe publisher socket directory")
	}
	// The systemd RuntimeDirectory is private. Do not unlink a socket that may belong to a running publisher.
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err = os.Chmod(path, 0600); err != nil {
		_ = l.Close()
		return nil, err
	}
	return l, nil
}
