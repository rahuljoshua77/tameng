// Package ingest takes records from outside, keeps them safe on the disk and
// turns them into events, alerts and incidents.
//
//	input -> queue on disk -> decode, enrich, match (parallel) -> correlate (in order) -> store
//
// A record is confirmed when it is in the queue. From there on nothing is lost:
// the position in the queue and the memory of the rules are stored together,
// and after a crash everything since the last stored position is processed
// again with the same result.
package ingest

import (
	"encoding/binary"
	"errors"
	"time"
)

// MaxRecord is the longest record that is accepted.
const MaxRecord = 256 << 10

// Record is what an input has received.
type Record struct {
	Source   string // who delivered it, for example syslog:192.0.2.1 or agent:web-1
	Agent    string // identifier of the agent
	Host     string // the machine that it is about, when the record does not say
	Format   string // name of a decoder, or empty
	File     string
	Key      string // the same for the same record when it is delivered again, or empty
	Received time.Time
	Retried  int
	Zone     string        // of times that do not say it, or Live
	Shift    time.Duration // how far the clock of the machine is behind
	Data     string
}

// Live instead of a zone means that a record was sent the moment it was
// written. The zone of the sender then follows from the time of arrival.
const Live = "live"

const version = 3 // the first one had no zone, the second no shift

func (r *Record) encode() []byte {
	n := 16 + len(r.Data)
	for _, s := range [...]string{r.Source, r.Agent, r.Host, r.Format, r.File, r.Key, r.Zone} {
		n += 5 + len(s)
	}
	b := make([]byte, 0, n)
	b = append(b, version)
	b = binary.AppendUvarint(b, uint64(r.Received.UnixMilli()))
	b = binary.AppendUvarint(b, uint64(r.Retried))
	b = binary.AppendVarint(b, r.Shift.Milliseconds())
	for _, s := range [...]string{r.Source, r.Agent, r.Host, r.Format, r.File, r.Key, r.Zone, r.Data} {
		b = binary.AppendUvarint(b, uint64(len(s)))
		b = append(b, s...)
	}
	return b
}

func decode(b []byte) (r Record, err error) {
	bad := errors.New("the record in the queue is damaged")
	if len(b) == 0 || b[0] < 1 || b[0] > version {
		return r, bad
	}
	from := b[0]
	b = b[1:]
	num := func() uint64 {
		v, n := binary.Uvarint(b)
		if n <= 0 {
			err = bad
			b = nil
			return 0
		}
		b = b[n:]
		return v
	}
	r.Received = time.UnixMilli(int64(num())).UTC()
	r.Retried = int(num())
	if from >= 3 {
		v, n := binary.Varint(b)
		if n <= 0 {
			return r, bad
		}
		r.Shift, b = time.Duration(v)*time.Millisecond, b[n:]
	}
	for _, s := range [...]*string{&r.Source, &r.Agent, &r.Host, &r.Format, &r.File, &r.Key, &r.Zone, &r.Data} {
		if from == 1 && s == &r.Zone {
			continue
		}
		n := num()
		if err != nil || n > uint64(len(b)) {
			return r, bad
		}
		*s = string(b[:n])
		b = b[n:]
	}
	return r, err
}
