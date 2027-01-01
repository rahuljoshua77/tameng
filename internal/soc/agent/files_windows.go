package agent

import (
	"io/fs"
	"os"
)

func owner(fs.FileInfo) (string, int64) { return "", 0 }

func openPlain(path string) (*os.File, error) { return os.Open(path) }

func openNoWait(path string) (*os.File, error) { return os.Open(path) }
