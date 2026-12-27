//go:build unix

package tail

import (
	"fmt"
	"io/fs"
	"syscall"
)

// inode identifies a file whatever its name is.
func inode(st fs.FileInfo) string {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return fmt.Sprintf("%d:%d", s.Dev, s.Ino)
	}
	return ""
}
