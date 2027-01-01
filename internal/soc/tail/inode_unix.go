//go:build unix

package tail

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// inode identifies a file whatever its name is.
func inode(st fs.FileInfo) string {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return fmt.Sprintf("%d:%d", s.Dev, s.Ino)
	}
	return ""
}

// openLog opens a file to be followed. A pipe in its place must not stop the
// follower. And the reader may be root: a link counts only if root or the owner
// of the file it leads to has made it, so that whoever may write where a log
// lies cannot have another file of the machine sent away.
func openLog(path string) (*os.File, error) {
	flags := os.O_RDONLY | syscall.O_NONBLOCK
	if l, err := os.Lstat(path); err == nil && l.Mode()&fs.ModeSymlink == 0 {
		flags |= syscall.O_NOFOLLOW // and none that appears this moment
	}
	var makers []uint32 // of the links on the way, other than root
	for p := path; p != filepath.Dir(p); p = filepath.Dir(p) {
		if l, err := os.Lstat(p); err == nil && l.Mode()&fs.ModeSymlink != 0 {
			if s, ok := l.Sys().(*syscall.Stat_t); ok && s.Uid != 0 {
				makers = append(makers, s.Uid)
			}
		}
	}
	f, err := os.OpenFile(path, flags, 0)
	if err != nil || len(makers) == 0 {
		return f, err
	}
	st, err := f.Stat()
	if err == nil {
		s, ok := st.Sys().(*syscall.Stat_t)
		for _, u := range makers {
			if !ok || u != s.Uid {
				err = errors.New("a link on the way belongs to another user than the file it leads to")
			}
		}
	}
	if err != nil {
		f.Close()
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	return f, nil
}

// unlinked says that no name leads to the file any more.
func unlinked(st fs.FileInfo) bool {
	s, ok := st.Sys().(*syscall.Stat_t)
	return ok && s.Nlink == 0
}
