//go:build !unix && !windows

package tail

import (
	"io/fs"
	"os"
)

// inode is not known here. A file with the same name counts as the same.
func inode(fs.FileInfo) string { return "" }

func openLog(path string) (*os.File, error) { return os.Open(path) }

func unlinked(fs.FileInfo) bool { return false }
