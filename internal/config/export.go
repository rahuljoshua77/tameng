package config

import (
	"fmt"
	"path/filepath"
)

// An Export is a file with the addresses that are blocked right now. Tameng
// keeps no address in readable form unless such a file is wanted.
type Export struct {
	File   string `json:"file"`
	Format string `json:"format"` // see ExportFormats
}

// ExportFormats lists what Format may be.
var ExportFormats = []string{"plain", "nginx", "nftables", "json", "apache", "haproxy", "ipset"}

func (e Export) validate() error {
	if !filepath.IsAbs(e.File) {
		return fmt.Errorf("blocklists: %q must be an absolute path", e.File)
	}
	for _, f := range ExportFormats {
		if e.Format == f {
			return nil
		}
	}
	return fmt.Errorf("blocklists %s: format must be one of %v, not %q", e.File, ExportFormats, e.Format)
}
