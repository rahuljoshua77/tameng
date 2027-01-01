package tail

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// inode is not known here.
func inode(fs.FileInfo) string { return "" }

// openLog opens a file to be followed. os.Open would not let the program that
// writes the log rename or delete it as long as the file is open.
func openLog(path string) (*os.File, error) {
	long := path
	if len(long) >= 248 && long[1] == ':' {
		long = `\\?\` + filepath.Clean(long)
	}
	p, err := syscall.UTF16PtrFromString(long)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL|syscall.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

// unlinked cannot be told here; that the name is gone has to do.
func unlinked(fs.FileInfo) bool { return true }
