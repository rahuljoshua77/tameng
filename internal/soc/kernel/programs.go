// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
//
// The kernel lends the functions that read its memory only to programs under a
// licence that fits its own. So this file, which contains these programs, can
// be used under either of the two. All the other files are under Apache-2.0.

package kernel

import "fmt"

// Each program runs when something happens, writes a record about it into a
// ring and ends. It changes nothing and lets everything pass.

type program struct {
	name   string
	probe  string // function of the kernel, or
	trace  string // its trace point
	needed bool   // the sensor is of no use without it
	write  func(*builder)
}

var programs = []program{
	{name: "tameng_exec", trace: "sched_process_exec", needed: true, write: writeExec},
	{name: "tameng_connect", probe: "security_socket_connect", write: writeConnect},
	{name: "tameng_ptrace", probe: "security_ptrace_access_check", write: writePtrace},
	{name: "tameng_bpf", probe: "security_bpf", write: writeBPF},
	{name: "tameng_module", trace: "module_load", write: writeModule},
}

// Places in a record. The first ones are the same in all of them.
const (
	atKind, atPID, atStart, atParent, atUID, atParentStart, atEUID, atNested, atCaps, atComm, atTime = 0, 4, 8, 16, 20, 24, 32, 36, 40, 48, 64
	atMore                                                                                           = 72

	atMode, atLinks, atOwner, atArgsLen, atSock, atFile, atName, atArgs, atInode, execSize = 72, 76, 80, 84, 88, 112, 368, 432, 944, 952
	maxArgs                                                                                = atInode - atArgs - 1
	connectSize                                                                            = atMore + 24
	atTarget, atTargetUID, atTargetStart, atTargetComm, ptraceSize                         = 72, 76, 80, 88, 104
	atType, atProgram, bpfSize                                                             = 72, 80, 96
	atTaints, atModule, moduleSize                                                         = 72, 80, 136
)

type builder struct {
	asm
	at               map[string]int // places of fields
	ring, seen, lost int            // maps
	args             [3]int         // where a probed function has its arguments
	self             int            // number of this process
	n                int
}

// Everything that the programs read, so that a kernel in which something is
// missing is noticed before anything is loaded.
var fields = []string{"task_struct.tgid", "task_struct.group_leader", "task_struct.start_boottime", "task_struct.real_parent", "task_struct.real_cred", "task_struct.comm", "task_struct.mm", "task_struct.files",
	"cred.uid", "cred.euid", "cred.cap_permitted", "cred.user_ns", "user_namespace.level", "mm_struct.arg_start", "mm_struct.arg_end",
	"linux_binprm.file", "linux_binprm.filename", "file.f_inode", "file.f_path.dentry", "file.private_data", "dentry.d_name.name", "inode.i_mode", "inode.i_nlink", "inode.i_uid", "inode.i_ino",
	"files_struct.fdt", "fdtable.fd", "socket.sk", "socket.type", "sock.__sk_common.skc_family", "sock.__sk_common.skc_dport", "sock.__sk_common.skc_daddr", "sock.__sk_common.skc_v6_daddr",
	"module.name", "module.taints"}

func (b *builder) field(name string) int {
	o, ok := b.at[name]
	if !ok {
		b.fail("the place of %s was not looked up", name)
	}
	return o
}

func (b *builder) fresh() string {
	b.n++
	return fmt.Sprint("l", b.n)
}

// read copies n bytes from the memory of the kernel. What cannot be read is
// zero afterwards, so nobody has to check it.
func (b *builder) read(to reg, o, n int, from reg, at int) {
	b.mov(r3, from)
	b.opi(opAdd, r3, at)
	b.mov(r1, to)
	b.opi(opAdd, r1, o)
	b.set(r2, int32(n))
	b.call(fnReadKernel)
}

func (b *builder) text(to reg, o, n int, from reg) {
	b.mov(r3, from)
	b.mov(r1, to)
	b.opi(opAdd, r1, o)
	b.set(r2, int32(n))
	b.call(fnReadKernelText)
}

// follow goes from one pointer to the next.
func (b *builder) follow(to, from reg, at ...int) {
	for _, o := range at {
		b.read(fp, -8, 8, from, o)
		b.load(8, to, fp, -8)
		from = to
	}
}

// begin reserves a record in r7 and fills in who it is about: the process of
// the task in r9.
func (b *builder) begin(kind Kind, size int) {
	b.lookupFD(r1, b.ring)
	b.set(r2, int32(size))
	b.set(r3, 0)
	b.call(fnRingReserve)
	b.jump(jEq, r0, 0, "lost")
	b.mov(r7, r0)
	b.storei(4, r7, atKind, int32(kind))
	b.call(fnBootTime)
	b.store(8, r7, atTime, r0)
	b.read(r7, atPID, 4, r9, b.field("task_struct.tgid"))
	b.read(r7, atComm, 16, r9, b.field("task_struct.comm"))
	b.follow(r8, r9, b.field("task_struct.group_leader"))
	b.read(r7, atStart, 8, r8, b.field("task_struct.start_boottime"))
	b.follow(r8, r9, b.field("task_struct.real_parent"), b.field("task_struct.group_leader"))
	b.read(r7, atParent, 4, r8, b.field("task_struct.tgid"))
	b.read(r7, atParentStart, 8, r8, b.field("task_struct.start_boottime"))
	b.follow(r8, r9, b.field("task_struct.real_cred"))
	b.read(r7, atUID, 4, r8, b.field("cred.uid"))
	b.read(r7, atEUID, 4, r8, b.field("cred.euid"))
	b.read(r7, atCaps, 8, r8, b.field("cred.cap_permitted"))
	b.follow(r8, r8, b.field("cred.user_ns"))
	b.read(r7, atNested, 4, r8, b.field("user_namespace.level"))
}

func (b *builder) end() {
	b.mov(r1, r7)
	b.set(r2, 0)
	b.call(fnRingSubmit)
	b.label("out")
	b.set(r0, 0)
	b.exit()
	b.label("lost") // the ring is full: count it
	b.storei(4, fp, -4, 0)
	b.lookupFD(r1, b.lost)
	b.mov(r2, fp)
	b.opi(opAdd, r2, -4)
	b.call(fnMapLookup)
	b.jump(jEq, r0, 0, "out2")
	b.set(r1, 1)
	b.xadd(r0, 0, r1)
	b.label("out2")
	b.set(r0, 0)
	b.exit()
}

// once ends the program if the same key was there in the last ten minutes. The
// key is in the 24 bytes at keyAt, and its first four are the process.
const keyAt = -48

func (b *builder) once() {
	b.call(fnPIDTGID)
	b.opi(opRsh, r0, 32)
	b.jump(jEq, r0, int32(b.self), "out")
	b.store(4, fp, keyAt, r0)
	b.call(fnBootTime)
	b.store(8, fp, keyAt-8, r0)
	b.lookupFD(r1, b.seen)
	b.mov(r2, fp)
	b.opi(opAdd, r2, keyAt)
	b.call(fnMapLookup)
	b.jump(jEq, r0, 0, "new")
	b.load(8, r1, r0, 0)
	b.load(8, r2, fp, keyAt-8)
	b.op(opSub, r2, r1)
	b.opi(opRsh, r2, 30) // about a second
	b.jump(jLt, r2, 560, "out")
	b.label("new")
	b.lookupFD(r1, b.seen)
	b.mov(r2, fp)
	b.opi(opAdd, r2, keyAt)
	b.mov(r3, fp)
	b.opi(opAdd, r3, keyAt-8)
	b.set(r4, 0)
	b.call(fnMapUpdate)
	b.call(fnCurrentTask)
	b.mov(r9, r0)
}

func (b *builder) emptyKey(what int32) {
	for o := 0; o < 24; o += 8 {
		b.storei(8, fp, keyAt+o, 0)
	}
	if what != 0 {
		b.storei(4, fp, keyAt+4, what)
	}
}

func writeExec(b *builder) {
	b.load(8, r9, r1, 0)  // the task
	b.load(8, r6, r1, 16) // what it starts
	b.begin(Exec, execSize)
	for o := atMode; o < atFile; o += 8 {
		b.storei(8, r7, o, 0)
	}
	b.follow(r8, r6, b.field("linux_binprm.file"), b.field("file.f_inode"))
	b.read(r7, atMode, 2, r8, b.field("inode.i_mode"))
	b.read(r7, atLinks, 4, r8, b.field("inode.i_nlink"))
	b.read(r7, atOwner, 4, r8, b.field("inode.i_uid"))
	b.read(r7, atInode, 8, r8, b.field("inode.i_ino"))
	b.follow(r8, r6, b.field("linux_binprm.file"), b.field("file.f_path.dentry"), b.field("dentry.d_name.name"))
	b.text(r7, atName, atArgs-atName, r8)
	b.follow(r8, r6, b.field("linux_binprm.filename"))
	b.text(r7, atFile, atName-atFile, r8)

	b.follow(r8, r9, b.field("task_struct.mm"))
	b.read(fp, -16, 8, r8, b.field("mm_struct.arg_start"))
	b.read(fp, -24, 8, r8, b.field("mm_struct.arg_end"))
	b.load(8, r3, fp, -16)
	b.load(8, r2, fp, -24)
	b.op(opSub, r2, r3)
	b.jump(jLe, r2, maxArgs, "short")
	b.set(r2, maxArgs)
	b.label("short")
	b.store(4, r7, atArgsLen, r2)
	b.mov(r1, r7)
	b.opi(opAdd, r1, atArgs)
	b.call(fnReadUser)
	b.jump(jEq, r0, 0, "args")
	b.storei(4, r7, atArgsLen, 0)
	b.label("args")

	// Where its input comes from.
	b.follow(r6, r9, b.field("task_struct.files"), b.field("files_struct.fdt"), b.field("fdtable.fd"), 0)
	b.follow(r8, r6, b.field("file.f_inode"))
	b.storei(8, fp, -16, 0)
	b.read(fp, -16, 2, r8, b.field("inode.i_mode"))
	b.load(8, r1, fp, -16)
	b.opi(opAnd, r1, 0xf000)
	b.jump(jNe, r1, 0xc000, "send")
	b.follow(r8, r6, b.field("file.private_data"))
	b.read(fp, -16, 2, r8, b.field("socket.type"))
	b.load(8, r1, fp, -16)
	b.jump(jNe, r1, 1, "send")
	b.follow(r8, r8, b.field("socket.sk"))
	b.address(atSock, r8)
	b.label("send")
	b.end()
}

// address writes family, port and address of the other side of a socket.
func (b *builder) address(to int, sock reg) {
	v6, done := b.fresh(), b.fresh()
	b.read(r7, to, 2, sock, b.field("sock.__sk_common.skc_family"))
	b.read(r7, to+2, 2, sock, b.field("sock.__sk_common.skc_dport"))
	b.load(2, r1, r7, to)
	b.jump(jEq, r1, 10, v6)
	b.read(r7, to+4, 4, sock, b.field("sock.__sk_common.skc_daddr"))
	b.jump(always, r0, 0, done)
	b.label(v6)
	b.read(r7, to+4, 16, sock, b.field("sock.__sk_common.skc_v6_daddr"))
	b.label(done)
}

func writeConnect(b *builder) {
	b.load(8, r6, r1, b.args[1]) // the address
	b.load(8, r8, r1, b.args[0]) // the socket
	b.storei(8, fp, -16, 0)
	b.read(fp, -16, 2, r8, b.field("socket.type"))
	b.load(8, r1, fp, -16)
	b.jump(jNe, r1, 1, "out")
	b.emptyKey(0)
	b.read(fp, keyAt+4, 4, r6, 0) // family and port
	b.load(2, r1, fp, keyAt+4)
	b.jump(jEq, r1, 10, "v6")
	b.jump(jNe, r1, 2, "out")
	b.read(fp, keyAt+8, 4, r6, 4)
	b.load(1, r1, fp, keyAt+8)
	b.jump(jEq, r1, 127, "out")
	b.jump(always, r0, 0, "go")
	b.label("v6")
	b.read(fp, keyAt+8, 16, r6, 8)
	b.label("go")
	b.once()
	b.begin(Connect, connectSize)
	for o := 0; o < 24; o += 8 {
		b.load(8, r1, fp, keyAt+o)
		b.store(8, r7, atMore+o, r1)
	}
	b.end()
}

func writePtrace(b *builder) {
	b.load(8, r6, r1, b.args[0]) // the other process
	b.load(8, r1, r1, b.args[1])
	b.jump(jSet, r1, 2, "attach") // only looking is not reported
	b.jump(always, r0, 0, "out")
	b.label("attach")
	b.emptyKey(-1)
	b.read(fp, keyAt+8, 4, r6, b.field("task_struct.tgid"))
	b.call(fnPIDTGID)
	b.opi(opRsh, r0, 32)
	b.load(4, r1, fp, keyAt+8)
	b.jumpReg(jEq, r0, r1, "out") // itself
	b.once()
	// A debugger may look into what it has started itself.
	b.follow(r8, r6, b.field("task_struct.real_parent"))
	b.storei(8, fp, -16, 0)
	b.read(fp, -16, 4, r8, b.field("task_struct.tgid"))
	b.load(8, r1, fp, -16)
	b.load(4, r2, fp, keyAt)
	b.jumpReg(jEq, r1, r2, "out")
	b.begin(Attach, ptraceSize)
	b.read(r7, atTarget, 4, r6, b.field("task_struct.tgid"))
	b.read(r7, atTargetComm, 16, r6, b.field("task_struct.comm"))
	b.follow(r8, r6, b.field("task_struct.group_leader"))
	b.read(r7, atTargetStart, 8, r8, b.field("task_struct.start_boottime"))
	b.follow(r8, r6, b.field("task_struct.real_cred"))
	b.read(r7, atTargetUID, 4, r8, b.field("cred.euid"))
	b.end()
}

func writeBPF(b *builder) {
	b.load(8, r6, r1, b.args[1]) // what the caller wants to load
	b.load(4, r1, r1, b.args[0])
	b.jump(jNe, r1, 5, "out")
	b.emptyKey(-2)
	b.once()
	b.begin(Load, bpfSize)
	b.storei(8, r7, atType, 0)
	b.read(r7, atType, 4, r6, 0)
	b.read(r7, atProgram, 16, r6, 48)
	b.end()
}

func writeModule(b *builder) {
	b.load(8, r6, r1, 0)
	b.call(fnCurrentTask)
	b.mov(r9, r0)
	b.begin(Module, moduleSize)
	b.read(r7, atTaints, 8, r6, b.field("module.taints"))
	b.read(r7, atModule, moduleSize-atModule, r6, b.field("module.name"))
	b.end()
}
