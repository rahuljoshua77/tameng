package kernel

import (
	"encoding/binary"
	"strings"
	"testing"
)

// describe builds the description of a kernel with one structure in which the
// field stands in a union without a name, as in a real one.
func describe() []byte {
	le := binary.LittleEndian
	text := "\x00outer\x00first\x00hidden\x00inner\x00deep\x00bits\x00"
	at := func(s string) uint32 { return uint32(strings.Index(text, "\x00"+s+"\x00") + 1) }
	var types []byte
	add := func(name string, kind, members uint32, flag bool, ref uint32, rest ...uint32) {
		n := uint32(0)
		if name != "" {
			n = at(name)
		}
		info := kind<<24 | members
		if flag {
			info |= 1 << 31
		}
		for _, v := range append([]uint32{n, info, ref}, rest...) {
			types = le.AppendUint32(types, v)
		}
	}
	add("", 1, 0, false, 4, 32)                                             // 1: a number
	add("inner", btfStruct, 1, false, 8, at("deep"), 1, 32)                 // 2: deep at 4
	add("", btfUnion, 2, false, 8, at("first"), 1, 0, at("hidden"), 4, 0)   // 3
	add("inner", btfTypedef, 0, false, 2)                                   // 4
	add("outer", btfStruct, 2, true, 24, 0, 3, 64, at("bits"), 1, 3<<24|40) // 5: the union at 8
	b := le.AppendUint16(nil, 0xeb9f)
	b = append(b, 1, 0)
	for _, v := range []uint32{24, 0, uint32(len(types)), uint32(len(types)), uint32(len(text))} {
		b = le.AppendUint32(b, v)
	}
	return append(append(b, types...), text...)
}

func TestBTF(t *testing.T) {
	raw := describe()
	d, err := parseBTF(raw)
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]int{"outer.first": 8, "outer.hidden.deep": 12, "inner.deep": 4, "outer.bits": -1, "outer.nothing": -1, "nobody.x": -1} {
		got, err := d.offset(path)
		if err != nil {
			got = -1
		}
		if got != want {
			t.Errorf("%s: %d, want %d", path, got, want)
		}
	}
	for n := range raw { // cut off anywhere: an error, never a crash
		if _, err := parseBTF(raw[:n]); err == nil {
			t.Fatalf("%d bytes were accepted", n)
		}
	}
}

func TestPrograms(t *testing.T) {
	at := map[string]int{}
	for i, f := range fields {
		at[f] = 8 * i
	}
	for _, p := range programs {
		b := &builder{at: at, args: [3]int{0, 8, 16}, ring: 3, seen: 4, lost: 5}
		p.write(b)
		code, err := b.bytes()
		if err != nil {
			t.Errorf("%s: %v", p.name, err)
		}
		t.Log(p.name, len(code)/8, "instructions")
	}
	var a asm
	a.jump(jEq, r1, 7, "end")
	a.lookupFD(r2, 9)
	a.label("end")
	a.exit()
	got, err := a.bytes()
	want := "\x15\x01\x02\x00\x07\x00\x00\x00" + "\x18\x12\x00\x00\x09\x00\x00\x00" + "\x00\x00\x00\x00\x00\x00\x00\x00" + "\x95\x00\x00\x00\x00\x00\x00\x00"
	if err != nil || string(got) != want {
		t.Errorf("%x, %v", got, err)
	}
}

func TestDecode(t *testing.T) {
	b := make([]byte, execSize)
	le := binary.LittleEndian
	le.PutUint32(b, uint32(Exec))
	le.PutUint32(b[atPID:], 42)
	copy(b[atComm:], "sh")
	copy(b[atSock:], "\x02\x00\x11\x5c\xcb\x00\x71\x09")
	copy(b[atFile:], "/bin/sh")
	copy(b[atArgs:], "sh\x00-i\x00")
	le.PutUint32(b[atArgsLen:], 6)
	e, ok := decode(b)
	if !ok || e.PID != 42 || e.Args != "sh -i" || e.File != "/bin/sh" || e.Remote.String() != "203.0.113.9:4444" {
		t.Errorf("%+v", e)
	}
	le.PutUint32(b[atArgsLen:], 1<<31)
	for n := range len(b) + 1 {
		decode(b[:n])
	}
	le.PutUint32(b, 99)
	if _, ok := decode(b); ok {
		t.Error("an unknown record was accepted")
	}
}
