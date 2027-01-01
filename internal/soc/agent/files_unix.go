//go:build !windows

package agent

import (
	"io/fs"
	"os"
	"strconv"
	"syscall"
)

func owner(st fs.FileInfo) (string, int64) {
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return "", 0
	}
	return strconv.Itoa(int(s.Uid)) + ":" + strconv.Itoa(int(s.Gid)), changed(s)
}

// openPlain does not follow links and does not wait for a pipe that somebody
// has put in the place of the file.
func openPlain(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}

// openNoWait follows links, as those below /proc need it, and does not wait for a
// pipe that somebody has put in the place of a program.
func openNoWait(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
