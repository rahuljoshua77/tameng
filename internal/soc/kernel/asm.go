package kernel

import (
	"encoding/binary"
	"fmt"
	"math"
)

// A small assembler for the virtual processor of the kernel (eBPF). Registers:
// r0 is a result, r1 to r5 are arguments and lost after each call, r6 to r9
// stay, r10 is the end of the stack.

type reg uint8

const (
	r0 reg = iota
	r1
	r2
	r3
	r4
	r5
	r6
	r7
	r8
	r9
	fp
)

// Functions of the kernel that a program may call.
const (
	fnMapLookup      = 1
	fnMapUpdate      = 2
	fnPIDTGID        = 14
	fnCurrentTask    = 35
	fnReadUser       = 112
	fnReadKernel     = 113
	fnReadKernelText = 115
	fnBootTime       = 125
	fnRingReserve    = 131
	fnRingSubmit     = 132
)

const (
	opAdd  = 0x00
	opAnd  = 0x50
	opRsh  = 0x70
	opMov  = 0xb0
	opSub  = 0x10
	jEq    = 0x10
	jGt    = 0x20
	jSet   = 0x40
	jNe    = 0x50
	jLt    = 0xa0
	jLe    = 0xb0
	always = 0x00
)

type ins struct {
	code     uint8
	dst, src reg
	off      int16
	imm      int32
}

type asm struct {
	code   []ins
	labels map[string]int
	jumps  map[int]string
	err    error
}

func (a *asm) add(i ins) { a.code = append(a.code, i) }

func (a *asm) fail(f string, v ...any) {
	if a.err == nil {
		a.err = fmt.Errorf(f, v...)
	}
}

func (a *asm) off(n int) int16 {
	if n < math.MinInt16 || n > math.MaxInt16 {
		a.fail("offset %d does not fit", n)
	}
	return int16(n)
}

func width(bytes int) uint8 {
	return map[int]uint8{1: 0x10, 2: 0x08, 4: 0x00, 8: 0x18}[bytes]
}

func (a *asm) mov(dst, src reg)            { a.add(ins{0xbf, dst, src, 0, 0}) }
func (a *asm) set(dst reg, v int32)        { a.add(ins{0xb7, dst, 0, 0, v}) }
func (a *asm) op(op uint8, dst, src reg)   { a.add(ins{op | 0x0f, dst, src, 0, 0}) }
func (a *asm) opi(op uint8, d reg, v int)  { a.add(ins{op | 0x07, d, 0, 0, int32(v)}) }
func (a *asm) load(n int, d, s reg, o int) { a.add(ins{0x61 | width(n), d, s, a.off(o), 0}) }
func (a *asm) store(n int, d reg, o int, s reg) {
	a.add(ins{0x63 | width(n), d, s, a.off(o), 0})
}
func (a *asm) storei(n int, d reg, o int, v int32) {
	a.add(ins{0x62 | width(n), d, 0, a.off(o), v})
}
func (a *asm) call(fn int32) { a.add(ins{0x85, 0, 0, 0, fn}) }
func (a *asm) exit()         { a.add(ins{0x95, 0, 0, 0, 0}) }

// lookupFD loads the address of a map.
func (a *asm) lookupFD(dst reg, fd int) {
	a.add(ins{0x18, dst, 1, 0, int32(fd)})
	a.add(ins{})
}

// xadd adds src to the 8 bytes at dst, also when several processors do so.
func (a *asm) xadd(dst reg, o int, src reg) { a.add(ins{0xdb, dst, src, a.off(o), 0}) }

func (a *asm) label(name string) {
	if a.labels == nil {
		a.labels = map[string]int{}
	}
	if _, ok := a.labels[name]; ok {
		a.fail("label %s twice", name)
	}
	a.labels[name] = len(a.code)
}

func (a *asm) jump(op uint8, dst reg, v int32, to string) {
	if a.jumps == nil {
		a.jumps = map[int]string{}
	}
	a.jumps[len(a.code)] = to
	a.add(ins{op | 0x05, dst, 0, 0, v})
}

func (a *asm) jumpReg(op uint8, dst, src reg, to string) {
	a.jump(op, dst, 0, to)
	i := &a.code[len(a.code)-1]
	i.code, i.src = i.code|0x08, src
}

func (a *asm) bytes() ([]byte, error) {
	for at, name := range a.jumps {
		to, ok := a.labels[name]
		if !ok {
			a.fail("no label %s", name)
		}
		a.code[at].off = a.off(to - at - 1)
	}
	b := make([]byte, 0, 8*len(a.code))
	for _, i := range a.code {
		b = append(b, i.code, uint8(i.dst)|uint8(i.src)<<4)
		b = binary.LittleEndian.AppendUint16(b, uint16(i.off))
		b = binary.LittleEndian.AppendUint32(b, uint32(i.imm))
	}
	return b, a.err
}
