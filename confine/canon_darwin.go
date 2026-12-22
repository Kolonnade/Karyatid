//go:build darwin

package confine

import (
	"os"
	"syscall"
	"unsafe"
)

// canonicalPath is the path macOS reports for a file's vnode (F_GETPATH),
// which is what Seatbelt matches against. It differs from the name when
// the file is a hard link or a symlink, as with dotfiles kept in a repo.
func canonicalPath(p string) string {
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	buf := make([]byte, 1024) // MAXPATHLEN
	const fGetPath = 50
	if _, _, e := syscall.Syscall(syscall.SYS_FCNTL, f.Fd(), fGetPath, uintptr(unsafe.Pointer(&buf[0]))); e != 0 {
		return ""
	}
	for i, c := range buf {
		if c == 0 {
			return string(buf[:i])
		}
	}
	return ""
}
