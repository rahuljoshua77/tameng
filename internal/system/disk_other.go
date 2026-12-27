//go:build !(darwin || linux || freebsd)

package system

// Disk is not available on this system.
func Disk(string) (free, total uint64, ok bool) { return 0, 0, false }

// CPU is not available on this system.
func CPU() float64 { return 0 }
