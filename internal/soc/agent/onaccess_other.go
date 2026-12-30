//go:build !linux || !(amd64 || arm64)

package agent

import (
	"context"
	"errors"
	"io"
	"sync"
)

func (a *Agent) onAccess(context.Context, *sync.WaitGroup, *hunter) error {
	return errors.New("only Linux reports files while they are written")
}

func (a *Agent) prevent(context.Context, *sync.WaitGroup, *hunter) error {
	return errors.New("only Linux asks before a program starts")
}

// Gatekeeper is only needed where the kernel asks.
func Gatekeeper(io.Reader, io.Writer) error {
	return errors.New("only Linux asks before a program starts")
}
