// Package queue is a durable first-in, first-out queue in ordinary files.
//
// It stands between receiving and processing. A sender gets its confirmation
// when the record is on the disk, so a crash loses nothing that was confirmed,
// and a slow database makes the queue longer instead of losing events. When the
// queue reaches its limit it refuses new records, and the sender has to wait.
//
// A record is written as its length, a CRC-32C and the data. Its position is
// the number of bytes ever written before it. Files are removed once everything
// in them was released by the reader.
package queue

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	header     = 8
	maxRecord  = 4 << 20
	maxSegment = 64 << 20
)

// ErrFull tells the sender to come back later.
var ErrFull = errors.New("the queue is full")

// ErrClosed is returned after Close.
var ErrClosed = errors.New("the queue is closed")

var table = crc32.MakeTable(crc32.Castagnoli)

// Record is one entry together with the position behind it.
type Record struct {
	Data []byte
	Next int64
}

// Queue is safe for many writers and one reader.
type Queue struct {
	dir   string
	limit int64

	mu       sync.Mutex
	segments []int64 // position of the first byte of each file
	file     *os.File
	tail     int64 // behind the last written record
	read     int64 // where the reader is
	closed   bool
	more     chan struct{}

	sync      sync.Mutex // held during fsync, so that waiting writers share one
	synced    int64
	corrupted int64

	rf  *os.File
	rat int64 // first position of the file behind rf
}

// Open continues a queue in a directory or starts a new one. The reader begins
// at the position from, which it has stored itself.
func Open(dir string, limit, from int64) (*Queue, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	q := &Queue{dir: dir, limit: limit, more: make(chan struct{}, 1)}
	names, err := filepath.Glob(filepath.Join(dir, "*.q"))
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		at, err := strconv.ParseInt(strings.TrimSuffix(filepath.Base(n), ".q"), 16, 64)
		if err != nil {
			return nil, fmt.Errorf("%s does not belong to the queue", n)
		}
		q.segments = append(q.segments, at)
	}
	sort.Slice(q.segments, func(i, j int) bool { return q.segments[i] < q.segments[j] })
	if len(q.segments) == 0 {
		q.tail = max(from, 0)
		if err := q.next(); err != nil {
			return nil, err
		}
	} else {
		last := q.segments[len(q.segments)-1]
		f, err := os.OpenFile(q.path(last), os.O_RDWR, 0o600)
		if err != nil {
			return nil, err
		}
		size, damaged, err := valid(f)
		if err == nil && !damaged {
			// What a crash has left half-written was never confirmed.
			if err = f.Truncate(size); err == nil {
				_, err = f.Seek(size, io.SeekStart)
			}
		}
		if err != nil {
			f.Close()
			return nil, err
		}
		q.file, q.tail = f, last+size
		if damaged {
			// Behind the damage are records that somebody relies on. The file stays
			// as it is, and the reader counts what it cannot give back.
			i, err := f.Stat()
			if err != nil {
				f.Close()
				return nil, err
			}
			q.tail = last + i.Size()
			if err := q.next(); err != nil {
				f.Close()
				return nil, err
			}
		}
	}
	q.synced = q.tail
	q.read = min(max(from, q.segments[0]), q.tail)
	return q, nil
}

func (q *Queue) path(at int64) string { return filepath.Join(q.dir, fmt.Sprintf("%016x.q", at)) }

// valid returns the length of the readable part of a file. The file is damaged
// if more follows than the one record that a crash can leave half-written.
func valid(f *os.File) (at int64, damaged bool, err error) {
	i, err := f.Stat()
	if err != nil {
		return 0, false, err
	}
	size := i.Size()
	r := bufio.NewReaderSize(f, 256<<10)
	head := make([]byte, header)
	buf := make([]byte, 64<<10)
	for size-at >= header {
		if _, err := io.ReadFull(r, head); err != nil {
			return at, false, err
		}
		n := int64(binary.LittleEndian.Uint32(head))
		if n == 0 { // some file systems leave zeros after a power failure
			rest, err := io.ReadAll(r)
			return at, len(bytes.Trim(rest, "\x00")) > 0, err
		}
		if n > maxRecord {
			return at, true, nil
		}
		if at+header+n > size {
			return at, false, nil
		}
		if int64(len(buf)) < n {
			buf = make([]byte, n)
		}
		if _, err := io.ReadFull(r, buf[:n]); err != nil {
			return at, false, err
		}
		if crc32.Checksum(buf[:n], table) != binary.LittleEndian.Uint32(head[4:]) {
			return at, at+header+n < size, nil
		}
		at += header + n
	}
	return at, false, nil
}

// next starts a new file. The lock is held, or nobody else knows q yet.
func (q *Queue) next() error {
	f, err := os.OpenFile(q.path(q.tail), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if q.file != nil {
		if err := q.file.Sync(); err != nil {
			f.Close()
			_ = os.Remove(f.Name()) // it is empty, and the next attempt needs the name
			return err
		}
		q.file.Close()
	}
	q.file = f
	q.segments = append(q.segments, q.tail)
	if d, err := os.Open(q.dir); err == nil { // the name of the file must survive as well
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// Append stores records and returns when they are on the disk. Either all of
// them are accepted or none.
func (q *Queue) Append(records ...[]byte) error {
	if len(records) == 0 {
		return nil
	}
	size := 0
	for _, r := range records {
		if len(r) == 0 || len(r) > maxRecord {
			return fmt.Errorf("a record of %d bytes cannot be stored", len(r))
		}
		size += header + len(r)
	}
	buf := make([]byte, 0, size)
	for _, r := range records {
		buf = binary.LittleEndian.AppendUint32(buf, uint32(len(r)))
		buf = binary.LittleEndian.AppendUint32(buf, crc32.Checksum(r, table))
		buf = append(buf, r...)
	}
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return ErrClosed
	}
	if q.tail-q.read+int64(size) > q.limit {
		q.mu.Unlock()
		return ErrFull
	}
	if at := q.segments[len(q.segments)-1]; q.tail-at > maxSegment {
		if err := q.next(); err != nil {
			q.mu.Unlock()
			return err
		}
	}
	if _, err := q.file.Write(buf); err != nil {
		// Take back a half-written record, for example on a full disk.
		at := q.tail - q.segments[len(q.segments)-1]
		_ = q.file.Truncate(at)
		_, _ = q.file.Seek(at, io.SeekStart)
		q.mu.Unlock()
		return err
	}
	q.tail += int64(size)
	mine := q.tail
	q.mu.Unlock()
	if err := q.flush(mine); err != nil {
		return err
	}
	select {
	case q.more <- struct{}{}:
	default:
	}
	return nil
}

func (q *Queue) flush(upTo int64) error {
	q.sync.Lock()
	defer q.sync.Unlock()
	if q.synced >= upTo {
		return nil // somebody else's fsync has included it
	}
	q.mu.Lock()
	f, tail := q.file, q.tail
	q.mu.Unlock()
	if err := f.Sync(); err != nil && !errors.Is(err, os.ErrClosed) { // next has synced a file that it closed
		return err
	}
	q.synced = tail
	return nil
}

// Read returns up to n records, or none when the queue is empty and nothing
// arrives within the time.
func (q *Queue) Read(n int, wait time.Duration) ([]Record, error) {
	q.mu.Lock()
	empty := q.read >= q.tail
	q.mu.Unlock()
	if empty {
		t := time.NewTimer(wait)
		defer t.Stop()
		select {
		case <-q.more:
		case <-t.C:
		}
	}
	var out []Record
	total := 0
	for len(out) < n && total < 16<<20 {
		q.mu.Lock()
		at, tail, closed := q.read, q.tail, q.closed
		i := sort.Search(len(q.segments), func(i int) bool { return q.segments[i] > at }) - 1
		start := q.segments[max(i, 0)]
		end := tail
		if i+1 < len(q.segments) {
			end = q.segments[i+1]
		}
		q.mu.Unlock()
		if closed {
			return out, ErrClosed
		}
		if at >= tail {
			break
		}
		if q.rf == nil || q.rat != start {
			if q.rf != nil {
				q.rf.Close()
			}
			f, err := os.Open(q.path(start))
			if err != nil {
				return out, err
			}
			q.rf, q.rat = f, start
		}
		data, err := record(q.rf, at-start, end-at)
		if err != nil {
			// A damaged file: what follows in it cannot be trusted. Go on with the
			// next one and say so.
			q.mu.Lock()
			q.corrupted += end - at
			q.read = end
			q.mu.Unlock()
			continue
		}
		next := at + header + int64(len(data))
		q.mu.Lock()
		q.read = next
		q.mu.Unlock()
		out = append(out, Record{data, next})
		total += len(data)
	}
	return out, nil
}

func record(f *os.File, at, most int64) ([]byte, error) {
	var head [header]byte
	if _, err := f.ReadAt(head[:], at); err != nil {
		return nil, err
	}
	n := int64(binary.LittleEndian.Uint32(head[:]))
	if n == 0 || n > maxRecord || header+n > most {
		return nil, errors.New("impossible length")
	}
	data := make([]byte, n)
	if _, err := f.ReadAt(data, at+header); err != nil {
		return nil, err
	}
	if crc32.Checksum(data, table) != binary.LittleEndian.Uint32(head[4:]) {
		return nil, errors.New("wrong checksum")
	}
	return data, nil
}

// Releases tells whether Release would remove a file.
func (q *Queue) Releases(upTo int64) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.segments) > 1 && q.segments[1] <= min(upTo, q.read)
}

// Release removes the files that lie completely before a position.
func (q *Queue) Release(upTo int64) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	upTo = min(upTo, q.read)
	for len(q.segments) > 1 && q.segments[1] <= upTo {
		if err := os.Remove(q.path(q.segments[0])); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		q.segments = q.segments[1:]
	}
	return nil
}

// State describes the queue for the health page.
type State struct {
	Waiting   int64 `json:"waiting_bytes"`
	Limit     int64 `json:"limit_bytes"`
	Files     int   `json:"files"`
	Tail      int64 `json:"tail"`
	Corrupted int64 `json:"corrupted_bytes"`
}

// State returns how full the queue is.
func (q *Queue) State() State {
	q.mu.Lock()
	defer q.mu.Unlock()
	return State{q.tail - q.read, q.limit, len(q.segments), q.tail, q.corrupted}
}

// Close stops the queue. Records that wait stay on the disk.
func (q *Queue) Close() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return nil
	}
	q.closed = true
	err := q.file.Sync()
	if e := q.file.Close(); err == nil {
		err = e
	}
	return err
}
