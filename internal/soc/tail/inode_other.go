//go:build !unix

package tail

import "io/fs"

// inode is not known here. A file with the same name that is not shorter than
// before counts as the same.
func inode(fs.FileInfo) string { return "" }
