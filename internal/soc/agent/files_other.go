//go:build !windows && !linux && !darwin && !freebsd && !netbsd

package agent

import "syscall"

func changed(*syscall.Stat_t) int64 { return 0 }
