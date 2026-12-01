//go:build windows

package control

import (
	"errors"
	"os"
)

func privateDirectory(info os.FileInfo) bool { return false }
func lockControl(f *os.File) error           { return errors.New("control socket is unsupported on Windows") }
