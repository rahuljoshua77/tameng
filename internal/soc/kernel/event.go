// Package kernel lets the kernel of Linux tell what happens: which programs
// start, whom they connect to, who looks into the memory of another process,
// and what is loaded into the kernel itself. Nothing is missed because it was
// too short, and nothing has to be installed for it.
//
// It writes its small programs (eBPF) itself, without a library and without a
// compiler on the machine.
package kernel

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strings"
)

// Kind says what has happened.
type Kind uint32

const (
	Exec    Kind = 1 + iota // a program starts
	Connect                 // a process opens a connection
	Attach                  // a process takes hold of another one
	Load                    // a process loads a program into the kernel
	Module                  // a module of the kernel is loaded
)

// Event is something that the kernel has reported.
type Event struct {
	Kind               Kind
	Time               uint64 // since the start of the machine, in nanoseconds
	PID, Parent        int
	Start, ParentStart uint64 // like Time
	UID, EUID          uint32
	Caps               uint64 // capabilities that the process may use
	Nested             uint32 // user namespaces around it; 0 is the machine itself
	Comm               string

	File  string // Exec: as it was called
	Name  string // Exec: the last part of the real name
	Args  string
	Mode  uint16
	Links uint32 // 0: the file has no name in any directory
	Owner uint32
	Inode uint64

	Remote netip.AddrPort // Connect: whom. Exec: the other side of the standard input

	Target      int // Attach
	TargetStart uint64
	TargetUID   uint32
	TargetComm  string

	Type    uint32 // Load
	Program string
	Module  string
	Taints  uint64 // Module
}

func text(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return strings.ToValidUTF8(string(b), "?")
}

func address(b []byte) netip.AddrPort {
	port := binary.BigEndian.Uint16(b[2:])
	switch binary.LittleEndian.Uint16(b) {
	case 2:
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[4:8])), port)
	case 10:
		return netip.AddrPortFrom(netip.AddrFrom16([16]byte(b[4:20])).Unmap(), port)
	}
	return netip.AddrPort{}
}

func decode(b []byte) (e Event, ok bool) {
	le := binary.LittleEndian
	if len(b) < atMore {
		return e, false
	}
	e = Event{Kind: Kind(le.Uint32(b)), Time: le.Uint64(b[atTime:]), PID: int(le.Uint32(b[atPID:])), Parent: int(le.Uint32(b[atParent:])), Start: le.Uint64(b[atStart:]), ParentStart: le.Uint64(b[atParentStart:]),
		UID: le.Uint32(b[atUID:]), EUID: le.Uint32(b[atEUID:]), Caps: le.Uint64(b[atCaps:]), Nested: le.Uint32(b[atNested:]), Comm: text(b[atComm : atComm+16])}
	if size := map[Kind]int{Exec: execSize, Connect: connectSize, Attach: ptraceSize, Load: bpfSize, Module: moduleSize}[e.Kind]; size == 0 || len(b) < size {
		return e, false
	}
	switch e.Kind {
	case Exec:
		e.Mode, e.Links, e.Owner = le.Uint16(b[atMode:]), le.Uint32(b[atLinks:]), le.Uint32(b[atOwner:])
		e.Inode, e.Remote = le.Uint64(b[atInode:]), address(b[atSock:])
		e.File, e.Name = text(b[atFile:atName]), text(b[atName:atArgs])
		n := min(int(le.Uint32(b[atArgsLen:])), maxArgs)
		e.Args = strings.ToValidUTF8(string(bytes.TrimSpace(bytes.ReplaceAll(b[atArgs:atArgs+n], []byte{0}, []byte{' '}))), "?")
	case Connect:
		e.Remote = address(b[atMore+4:])
	case Attach:
		e.Target, e.TargetUID, e.TargetStart, e.TargetComm = int(le.Uint32(b[atTarget:])), le.Uint32(b[atTargetUID:]), le.Uint64(b[atTargetStart:]), text(b[atTargetComm:atTargetComm+16])
	case Load:
		e.Type, e.Program = le.Uint32(b[atType:]), text(b[atProgram:atProgram+16])
	case Module:
		e.Taints, e.Module = le.Uint64(b[atTaints:]), text(b[atModule:moduleSize])
	}
	return e, true
}
