//go:build !(darwin || linux || freebsd || netbsd || openbsd)

package system

// Lock is not available on this system.
func Lock(string) (func(), error) { return func() {}, nil }
