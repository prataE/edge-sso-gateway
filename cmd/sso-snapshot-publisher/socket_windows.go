//go:build windows

package main

import (
	"errors"
	"net"
)

func listenControl(path string) (net.Listener, error) {
	return nil, errors.New("publisher control socket is unsupported on Windows")
}
