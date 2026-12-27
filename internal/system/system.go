// Package system asks the operating system for the few things that differ
// between systems.
package system

import "runtime/metrics"

// Memory returns the bytes that the process has taken from the system.
func Memory() (bytes uint64) {
	s := []metrics.Sample{{Name: "/memory/classes/total:bytes"}, {Name: "/memory/classes/heap/released:bytes"}}
	metrics.Read(s)
	if s[0].Value.Kind() != metrics.KindUint64 || s[1].Value.Kind() != metrics.KindUint64 {
		return 0
	}
	return s[0].Value.Uint64() - s[1].Value.Uint64()
}
