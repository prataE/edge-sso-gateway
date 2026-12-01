//go:build unix

package control

import (
	"os"
	"syscall"
)

func privateDirectory(info os.FileInfo) bool { return info.Mode().Perm() == 0700 }
func lockControl(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}
