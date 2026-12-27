package agent

import (
	"compress/gzip"
	"io"
	"strings"
)

func unzip(r io.Reader) ([]string, error) {
	z, err := gzip.NewReader(r)
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(z)
	return strings.Split(strings.TrimSpace(string(b)), "\n"), err
}
