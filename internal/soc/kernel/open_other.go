//go:build !linux || !(amd64 || arm64)

package kernel

import (
	"context"
	"errors"
)

// Sensor receives what the kernel reports. Only Linux does.
type Sensor struct{}

func Open() (*Sensor, []string, error) {
	return nil, nil, errors.New("only Linux on amd64 and arm64 reports to the agent what happens")
}

func Inode(string) uint64 { return 0 }

func (*Sensor) Run(context.Context, func(Event)) error { return nil }
func (*Sensor) Lost() uint64                           { return 0 }
func (*Sensor) Close()                                 {}
