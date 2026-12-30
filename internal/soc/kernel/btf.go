package kernel

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// The kernel describes its own data in /sys/kernel/btf/vmlinux. From there come
// the places of the fields, which differ from one version to the next.

type btf struct {
	text    []byte
	types   []btfType // number - 1
	structs map[string]uint32
}

type btfType struct {
	name, info, ref uint32
	members         []byte // 12 bytes each
}

func (t btfType) kind() uint32 { return t.info >> 24 & 0x1f }

const (
	btfArray, btfStruct, btfUnion       = 3, 4, 5
	btfTypedef, btfVolatile, btfConst   = 8, 9, 10
	btfRestrict, btfTypeTag, btfLastOne = 11, 18, 19
)

// How many bytes follow a type, and how many each of its members has.
var btfExtra = [btfLastOne + 1][2]int{1: {4, 0}, 3: {12, 0}, 4: {0, 12}, 5: {0, 12}, 6: {0, 8}, 13: {0, 8}, 14: {4, 0}, 15: {0, 12}, 17: {4, 0}, 19: {0, 12}}

func parseBTF(b []byte) (*btf, error) {
	le := binary.LittleEndian
	if len(b) < 24 || le.Uint16(b) != 0xeb9f {
		return nil, errors.New("the description of the kernel is not readable")
	}
	head := uint64(le.Uint32(b[4:]))
	part := func(at int) ([]byte, bool) {
		from := head + uint64(le.Uint32(b[at:]))
		to := from + uint64(le.Uint32(b[at+4:]))
		if to > uint64(len(b)) {
			return nil, false
		}
		return b[from:to], true
	}
	types, ok1 := part(8)
	text, ok2 := part(16)
	if !ok1 || !ok2 {
		return nil, errors.New("the description of the kernel is cut off")
	}
	d := &btf{text: text, structs: map[string]uint32{}}
	for len(types) > 0 {
		if len(types) < 12 {
			return nil, errors.New("the description of the kernel is cut off")
		}
		t := btfType{name: le.Uint32(types), info: le.Uint32(types[4:]), ref: le.Uint32(types[8:])}
		k := t.kind()
		if k == 0 || k > btfLastOne {
			return nil, fmt.Errorf("the description of the kernel has a type of the unknown kind %d", k)
		}
		n := 12 + btfExtra[k][0] + int(t.info&0xffff)*btfExtra[k][1]
		if len(types) < n {
			return nil, errors.New("the description of the kernel is cut off")
		}
		if k == btfStruct || k == btfUnion {
			t.members = types[12:n]
		}
		d.types = append(d.types, t)
		if k == btfStruct {
			if name := d.name(t.name); name != "" && d.structs[name] == 0 {
				d.structs[name] = uint32(len(d.types))
			}
		}
		types = types[n:]
	}
	return d, nil
}

func (d *btf) name(at uint32) string {
	if uint64(at) >= uint64(len(d.text)) {
		return ""
	}
	s := d.text[at:]
	for i, c := range s {
		if c == 0 {
			return string(s[:i])
		}
	}
	return ""
}

func (d *btf) plain(id uint32) (btfType, bool) {
	for range 20 {
		if id == 0 || int(id) > len(d.types) {
			return btfType{}, false
		}
		t := d.types[id-1]
		switch t.kind() {
		case btfTypedef, btfVolatile, btfConst, btfRestrict, btfTypeTag:
			id = t.ref
		default:
			return t, true
		}
	}
	return btfType{}, false
}

// field looks for a member, also in the ones without a name.
func (d *btf) field(t btfType, name string, depth int) (bits uint32, of uint32, ok bool) {
	le := binary.LittleEndian
	for m := t.members; len(m) >= 12 && depth < 10; m = m[12:] {
		at, id := le.Uint32(m[8:]), le.Uint32(m[4:])
		if t.info>>31 == 1 {
			if at>>24 != 0 && d.name(le.Uint32(m)) == name {
				return 0, 0, false // smaller than a byte
			}
			at &= 0xffffff
		}
		switch n := d.name(le.Uint32(m)); n {
		case name:
			return at, id, true
		case "":
			if in, ok := d.plain(id); ok {
				if more, id, ok := d.field(in, name, depth+1); ok {
					return at + more, id, true
				}
			}
		}
	}
	return 0, 0, false
}

// offset finds the place of a field, such as "sock.__sk_common.skc_dport".
func (d *btf) offset(path string) (int, error) {
	parts := strings.Split(path, ".")
	id := d.structs[parts[0]]
	sum := uint32(0)
	for _, p := range parts[1:] {
		t, ok := d.plain(id)
		if !ok {
			return 0, fmt.Errorf("this kernel has no %s", path)
		}
		bits, of, ok := d.field(t, p, 0)
		if !ok || bits%8 != 0 {
			return 0, fmt.Errorf("this kernel has no %s", path)
		}
		sum += bits / 8
		id = of
	}
	return int(sum), nil
}
