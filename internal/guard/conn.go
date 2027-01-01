package guard

import (
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

// defaultIdle is how long a visitor may stop sending or receiving in the middle of a
// request. There is no limit on the total time, so large files and slow but
// steady connections keep working, while a stalled one cannot hold a slot.
const defaultIdle = 30 * time.Second

// inbound watches the request body: it applies the idle limit and remembers
// that a failure came from the visitor, so it is never blamed on the upstream.
type inbound struct {
	io.ReadCloser
	rc     *http.ResponseController
	idle   time.Duration
	failed error

	look func(piece []byte, last bool) error // inspects what comes after the inspected prefix
	read []byte                              // inspected and not yet handed on
	buf  []byte                              // holds read, used again for each piece
	end  error
}

func (b *inbound) Read(p []byte) (int, error) {
	if b.look == nil {
		return b.receive(p)
	}
	if len(b.read) == 0 && b.end == nil {
		// Collect a good piece first. Inspecting every few bytes on their own would
		// let a visitor who sends slowly keep a processor busy.
		if b.buf == nil {
			b.buf = make([]byte, 32<<10) // inspection copies what it keeps
		}
		buf, n := b.buf, 0
		for n < len(buf)/2 && b.end == nil {
			var m int
			m, b.end = b.receive(buf[n:])
			n += m
		}
		if err := b.look(buf[:n], b.end != nil); err != nil {
			b.end = err
			return 0, err
		}
		b.read = buf[:n]
	}
	n := copy(p, b.read)
	b.read = b.read[n:]
	if len(b.read) == 0 {
		return n, b.end
	}
	return n, nil
}

func (b *inbound) receive(p []byte) (int, error) {
	_ = b.rc.SetReadDeadline(time.Now().Add(b.idle))
	n, err := b.ReadCloser.Read(p)
	switch {
	case err == io.EOF:
		// The server keeps reading in the background to notice a disconnect. An
		// old deadline would end a request that is merely slow to answer.
		_ = b.rc.SetReadDeadline(time.Time{})
	case err != nil:
		b.failed = err // the deadline stays, or the server would wait for the rest
	}
	return n, err
}

// outbound applies the idle limit to the response.
type outbound struct {
	http.ResponseWriter
	rc   *http.ResponseController
	idle time.Duration
}

func (w *outbound) Write(p []byte) (int, error) {
	_ = w.rc.SetWriteDeadline(time.Now().Add(w.idle))
	return w.ResponseWriter.Write(p)
}

// Unwrap lets the proxy flush streams and take over WebSocket connections.
func (w *outbound) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// unreachable is true when no connection to the application could be made. Any
// other error happens after the application accepted the connection, and a
// visitor may have provoked it, so it must not close the site for everyone.
func unreachable(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "dial"
}

func timedOut(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// buffers lends the memory through which answers are copied, instead of
// allocating 32 KB for every request.
type buffers struct{ pool sync.Pool }

func (b *buffers) Get() []byte {
	if x, ok := b.pool.Get().(*[]byte); ok {
		return *x
	}
	return make([]byte, 32<<10)
}

func (b *buffers) Put(x []byte) { b.pool.Put(&x) }
