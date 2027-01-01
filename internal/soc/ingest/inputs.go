package ingest

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/queue"
)

// Intake puts records into the queue. Small deliveries that arrive at the same
// time share one write to the disk.
type Intake struct {
	q     *queue.Queue
	stats *Stats
}

// NewIntake opens the way into a pipeline.
func NewIntake(p *Pipeline) *Intake { return &Intake{p.q, &p.Stats} }

// ErrTooLong is returned for a record that is longer than MaxRecord.
var ErrTooLong = fmt.Errorf("a record may have %d bytes at most", MaxRecord)

// Add stores records. It returns when they are safe on the disk, and
// queue.ErrFull when the sender has to come back later.
func (in *Intake) Add(recs ...Record) error {
	raw := make([][]byte, 0, len(recs))
	for i := range recs {
		if len(recs[i].Data) > MaxRecord {
			return ErrTooLong
		}
		raw = append(raw, recs[i].encode())
	}
	if err := in.q.Append(raw...); err != nil {
		in.stats.Refused.Add(uint64(len(recs)))
		return err
	}
	in.stats.Received.Add(uint64(len(recs)))
	return nil
}

// Syslog receives messages over UDP and TCP.
type Syslog struct {
	in      *Intake
	allowed []netip.Prefix
	ch      chan Record
	open    atomic.Int64
	waiting atomic.Int64 // bytes of the messages in ch
	wg      sync.WaitGroup
}

// Packets may have 64 KB, so their number alone does not limit the memory.
const maxWaiting = 64 << 20

// NewSyslog accepts messages from some networks only. The sender of a UDP
// packet can be forged, and whoever can write into the log can accuse others.
func NewSyslog(in *Intake, allowed []netip.Prefix) *Syslog {
	return &Syslog{in: in, allowed: allowed, ch: make(chan Record, 50_000)}
}

func (s *Syslog) permits(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	for _, p := range s.allowed {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// UDP reads packets until the context ends.
func (s *Syslog) UDP(ctx context.Context, address string) (net.Addr, error) {
	a, err := net.ResolveUDPAddr("udp", address)
	if err != nil {
		return nil, err
	}
	c, err := net.ListenUDP("udp", a)
	if err != nil {
		return nil, err
	}
	_ = c.SetReadBuffer(8 << 20) // the system may allow less, which only means less room for peaks
	context.AfterFunc(ctx, func() { c.Close() })
	s.wg.Add(2)
	go s.collect(ctx)
	go func() {
		defer s.wg.Done()
		buf := make([]byte, 64<<10)
		for {
			n, from, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
					slog.Error("syslog over UDP failed", "error", err)
					time.Sleep(time.Second)
					continue
				}
				return
			}
			if !s.permits(from.Addr()) {
				s.in.stats.Refused.Add(1)
				continue
			}
			data := strings.TrimRight(string(buf[:n]), "\r\n\x00")
			if data == "" {
				continue
			}
			if s.waiting.Load() >= maxWaiting {
				s.in.stats.Dropped.Add(1)
				continue
			}
			select {
			case s.ch <- record(from.Addr(), data):
				s.waiting.Add(int64(len(data)))
			default:
				s.in.stats.Dropped.Add(1) // UDP has no way to ask for a pause
			}
		}
	}()
	return c.LocalAddr(), nil
}

func record(from netip.Addr, data string) Record {
	ip := from.Unmap().WithZone("").String()
	return Record{Source: "syslog:" + ip, Received: time.Now().UTC(), Zone: Live, Data: data}
}

// collect writes packets in groups.
func (s *Syslog) collect(ctx context.Context) {
	defer s.wg.Done()
	t := time.NewTicker(50 * time.Millisecond)
	defer t.Stop()
	var group []Record
	flush := func() {
		if len(group) == 0 {
			return
		}
		if err := s.in.Add(group...); err != nil {
			s.in.stats.Dropped.Add(uint64(len(group)))
			if !errors.Is(err, queue.ErrFull) {
				slog.Error("syslog messages were lost", "count", len(group), "error", err)
			}
		}
		group = group[:0]
	}
	for {
		select {
		case r := <-s.ch:
			s.waiting.Add(-int64(len(r.Data)))
			if group = append(group, r); len(group) >= 1000 {
				flush()
			}
		case <-t.C:
			flush()
		case <-ctx.Done():
			for {
				select {
				case r := <-s.ch:
					group = append(group, r)
				default:
					flush()
					return
				}
			}
		}
	}
}

// TCP accepts connections until the context ends. With conf it speaks TLS.
func (s *Syslog) TCP(ctx context.Context, address string, conf *tls.Config) (net.Addr, error) {
	l, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	if conf != nil {
		l = tls.NewListener(l, conf)
	}
	context.AfterFunc(ctx, func() { l.Close() })
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			c, err := l.Accept()
			if err != nil {
				if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
					slog.Error("syslog over TCP failed", "error", err)
					time.Sleep(time.Second)
					continue
				}
				return
			}
			from, err := netip.ParseAddrPort(c.RemoteAddr().String())
			if err != nil || !s.permits(from.Addr()) || s.open.Load() >= 1000 {
				s.in.stats.Refused.Add(1)
				c.Close()
				continue
			}
			s.open.Add(1)
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				defer s.open.Add(-1)
				defer c.Close()
				stop := context.AfterFunc(ctx, func() { c.Close() })
				defer stop()
				if err := s.stream(ctx, c, from.Addr()); err != nil && ctx.Err() == nil {
					slog.Warn("a syslog connection was ended", "error", err)
				}
			}()
		}
	}()
	return l.Addr(), nil
}

// stream reads both ways of RFC 6587: a length in front of each message, or one
// message on each line. When the queue is full it stops reading, and TCP makes
// the sender wait.
func (s *Syslog) stream(ctx context.Context, c net.Conn, from netip.Addr) error {
	br := bufio.NewReaderSize(c, 64<<10)
	var group []Record
	size := 0 // bytes of the group: a message may have 256 KB
	put := func() error {
		for len(group) > 0 {
			err := s.in.Add(group...)
			if err == nil {
				group = group[:0]
				return nil
			}
			if !errors.Is(err, queue.ErrFull) {
				return err
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Second):
			}
		}
		return nil
	}
	for {
		_ = c.SetReadDeadline(time.Now().Add(15 * time.Minute))
		data, err := message(br)
		if data != "" {
			group = append(group, record(from, data))
			size += len(data)
		}
		if err != nil || br.Buffered() == 0 || len(group) >= 500 || size >= 1<<20 {
			if e := put(); e != nil {
				return e
			}
			size = 0
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// length finds the length in front of a message. A line can begin with a digit
// as well, such as a date, so only a priority behind it proves that it is one.
func length(br *bufio.Reader) (digits, size int) {
	for i := 0; i < 9; i++ {
		b, err := br.Peek(i + 1)
		if err != nil {
			return 0, 0
		}
		switch c := b[i]; {
		case c >= '0' && c <= '9' && (i > 0 || c != '0'):
			size = size*10 + int(c-'0')
		case c == ' ' && i > 0:
			if b, err = br.Peek(i + 2); err == nil && b[i+1] == '<' {
				return i, size
			}
			return 0, 0
		default:
			return 0, 0
		}
	}
	return 0, 0
}

func message(br *bufio.Reader) (string, error) {
	if _, err := br.Peek(1); err != nil {
		return "", err
	}
	if digits, n := length(br); digits > 0 {
		_, _ = br.Discard(digits + 1)
		var b strings.Builder // grows with what really arrives
		_, err := io.CopyN(&b, br, int64(min(n, MaxRecord)))
		if err == nil && n > MaxRecord {
			_, err = br.Discard(n - MaxRecord) // cut off, as with lines
		}
		return strings.TrimRight(b.String(), "\r\n\x00"), err
	}
	var line []byte
	for {
		part, err := br.ReadSlice('\n')
		if len(line)+len(part) <= MaxRecord {
			line = append(line, part...)
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue // what goes beyond the limit is cut off
		}
		return strings.TrimRight(string(line), "\r\n\x00"), err
	}
}

// Wait returns when all connections are closed and everything is stored.
func (s *Syslog) Wait() { s.wg.Wait() }
