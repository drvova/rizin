#+build linux amd64
// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The structures and constants of Linux for x86-64 which the native debugger
// uses, and the access to them. test_debug_native.c checks the C side.
package rz_debug

import "core:c"
import "core:sys/posix"
import io "rz:io/odin"

// Mirrors enum __ptrace_request in sys/ptrace.h.
PTRACE_PEEKUSER :: 3
PTRACE_POKEUSER :: 6
PTRACE_CONT :: 7
PTRACE_SINGLESTEP :: 9
PTRACE_GETREGS :: 12
PTRACE_SETREGS :: 13
PTRACE_GETFPREGS :: 14
PTRACE_SETFPREGS :: 15
PTRACE_ATTACH :: 16
PTRACE_DETACH :: 17
PTRACE_SYSCALL :: 24
PTRACE_SETOPTIONS :: 0x4200
PTRACE_GETEVENTMSG :: 0x4201
PTRACE_GETSIGINFO :: 0x4202
PTRACE_GETREGSET :: 0x4204

// Mirrors PTRACE_O_*.
PTRACE_OPTION_SYSGOOD :: 1 << 0
PTRACE_OPTION_FORK :: 1 << 1
PTRACE_OPTION_VFORK :: 1 << 2
PTRACE_OPTION_CLONE :: 1 << 3
PTRACE_OPTION_EXEC :: 1 << 4
PTRACE_OPTION_VFORK_DONE :: 1 << 5
PTRACE_OPTION_EXIT :: 1 << 6

// Mirrors PTRACE_EVENT_*.
PTRACE_EVENT_FORK :: 1
PTRACE_EVENT_VFORK :: 2
PTRACE_EVENT_CLONE :: 3
PTRACE_EVENT_EXIT :: 6

// Mirrors SI_USER, SI_QUEUE, SI_TKILL and TRAP_TRACE, values of Signal_Info.code.
SI_USER :: 0
SI_QUEUE :: -1
SI_TKILL :: -6
TRAP_TRACE :: 2

// Mirrors __WALL, the option of waitpid() for all kinds of tasks.
NATIVE_WAIT_ALL :: transmute(posix.Wait_Flags)c.int(0x40000000)

// Mirrors NT_*, the types of the notes in core dumps and of register sets.
NT_PRSTATUS :: 1
NT_FPREGSET :: 2
NT_PRPSINFO :: 3
NT_AUXV :: 6
NT_X86_XSTATE :: 0x202
NT_FILE :: 0x46494c45
NT_SIGINFO :: 0x53494749

// Mirrors struct user_regs_struct in sys/user.h.
User_Registers :: struct {
	r15, r14, r13, r12, rbp, rbx, r11, r10:               u64,
	r9, r8, rax, rcx, rdx, rsi, rdi, orig_rax:            u64,
	rip, cs, eflags, rsp, ss, fs_base, gs_base, ds, es, fs, gs: u64,
}

// Mirrors struct user_fpregs_struct in sys/user.h.
User_Float_Registers :: struct {
	cwd:       u16,
	swd:       u16,
	ftw:       u16,
	fop:       u16,
	rip:       u64,
	rdp:       u64,
	mxcsr:     u32,
	mxcr_mask: u32,
	// The x87 registers have 10 bytes, the others are padding.
	st:        [8][16]u8,
	xmm:       [16][4]u32,
	_:         [24]u32,
}

// The offset of u_debugreg in struct user of sys/user.h.
USER_DEBUG_REGISTERS :: 848

// Mirrors struct _xstate in bits/sigcontext.h.
Extended_State :: struct #align (16) {
	_:         [160]u8,
	// The lower and the upper halves of the ymm registers
	xmm:       [16][4]u32,
	_:         [160]u8,
	ymm_upper: [16][4]u32,
}

// Mirrors siginfo_t. addr and pid share their place.
Signal_Info :: struct {
	signo:  c.int,
	errno:  c.int,
	code:   c.int,
	fields: struct #raw_union {
		pid:  c.int,
		addr: u64,
		_:    [14]u64,
	},
}

// Mirrors struct iovec.
Io_Vector :: struct {
	base:   rawptr,
	length: c.size_t,
}

// Mirrors prpsinfo_t in sys/procfs.h.
Core_Process_Info :: struct {
	state: u8,
	sname: u8,
	zomb:  u8,
	nice:  i8,
	flag:  u64,
	uid:   u32,
	gid:   u32,
	pid:   c.int,
	ppid:  c.int,
	pgrp:  c.int,
	sid:   c.int,
	// Both are always terminated.
	fname: [16]u8,
	args:  [80]u8,
}

// Mirrors prstatus_t in sys/procfs.h.
Core_Thread_Status :: struct {
	signo:     c.int,
	code:      c.int,
	errno:     c.int,
	cursig:    i16,
	sigpend:   u64,
	sighold:   u64,
	pid:       c.int,
	ppid:      c.int,
	pgrp:      c.int,
	sid:       c.int,
	utime:     posix.timeval,
	stime:     posix.timeval,
	cutime:    posix.timeval,
	cstime:    posix.timeval,
	registers: User_Registers,
	fpvalid:   c.int,
}

// Mirrors Elf64_Ehdr.
Elf_Header :: struct {
	ident:     [16]u8,
	type:      u16,
	machine:   u16,
	version:   u32,
	entry:     u64,
	phoff:     u64,
	shoff:     u64,
	flags:     u32,
	ehsize:    u16,
	phentsize: u16,
	phnum:     u16,
	shentsize: u16,
	shnum:     u16,
	shstrndx:  u16,
}

// Mirrors Elf64_Phdr.
Elf_Program_Header :: struct {
	type:   u32,
	flags:  u32,
	offset: u64,
	vaddr:  u64,
	paddr:  u64,
	filesz: u64,
	memsz:  u64,
	align:  u64,
}

// Mirrors Elf64_Shdr.
Elf_Section_Header :: struct {
	name:      u32,
	type:      u32,
	flags:     u64,
	addr:      u64,
	offset:    u64,
	size:      u64,
	link:      u32,
	info:      u32,
	addralign: u64,
	entsize:   u64,
}

// Mirrors Elf64_Nhdr.
Elf_Note_Header :: struct {
	namesz: u32,
	descsz: u32,
	type:   u32,
}

// Mirrors Elf64_auxv_t.
Elf_Auxiliary_Value :: struct {
	type:  u64,
	value: u64,
}

#assert(size_of(User_Registers) == 216)
#assert(offset_of(User_Registers, rip) == 128)
#assert(offset_of(User_Registers, fs_base) == 168)
#assert(offset_of(User_Registers, gs_base) == 176)
#assert(size_of(User_Float_Registers) == 512)
#assert(offset_of(User_Float_Registers, ftw) == 4)
#assert(offset_of(User_Float_Registers, rdp) == 16)
#assert(offset_of(User_Float_Registers, mxcsr) == 24)
#assert(offset_of(User_Float_Registers, st) == 32)
#assert(offset_of(User_Float_Registers, xmm) == 160)
#assert(size_of(Extended_State) == 832)
#assert(offset_of(Extended_State, xmm) == 160)
#assert(offset_of(Extended_State, ymm_upper) == 576)
#assert(size_of(Signal_Info) == 128)
#assert(offset_of(Signal_Info, errno) == 4)
#assert(offset_of(Signal_Info, code) == 8)
#assert(offset_of(Signal_Info, fields) == 16)
#assert(size_of(Io_Vector) == 16)
#assert(size_of(Core_Process_Info) == 136)
#assert(offset_of(Core_Process_Info, sname) == 1)
#assert(offset_of(Core_Process_Info, flag) == 8)
#assert(offset_of(Core_Process_Info, uid) == 16)
#assert(offset_of(Core_Process_Info, pid) == 24)
#assert(offset_of(Core_Process_Info, sid) == 36)
#assert(offset_of(Core_Process_Info, fname) == 40)
#assert(offset_of(Core_Process_Info, args) == 56)
#assert(size_of(Core_Thread_Status) == 336)
#assert(offset_of(Core_Thread_Status, cursig) == 12)
#assert(offset_of(Core_Thread_Status, sigpend) == 16)
#assert(offset_of(Core_Thread_Status, sighold) == 24)
#assert(offset_of(Core_Thread_Status, pid) == 32)
#assert(offset_of(Core_Thread_Status, utime) == 48)
#assert(offset_of(Core_Thread_Status, cstime) == 96)
#assert(offset_of(Core_Thread_Status, registers) == 112)
#assert(offset_of(Core_Thread_Status, fpvalid) == 328)
#assert(size_of(Elf_Header) == 64)
#assert(offset_of(Elf_Header, phoff) == 32)
#assert(offset_of(Elf_Header, phnum) == 56)
#assert(size_of(Elf_Program_Header) == 56)
#assert(offset_of(Elf_Program_Header, offset) == 8)
#assert(offset_of(Elf_Program_Header, align) == 48)
#assert(size_of(Elf_Section_Header) == 64)
#assert(offset_of(Elf_Section_Header, info) == 44)
#assert(size_of(Elf_Note_Header) == 12)
#assert(size_of(Elf_Auxiliary_Value) == 16)
#assert(size_of(posix.dirent) == 280)
#assert(offset_of(posix.dirent, d_name) == 19)

// Every ptrace() call has to go through Io_Bind, because only the thread which
// has attached to a process may access it. Fails in a build without the debugger.
native_ptrace :: #force_inline proc "contextless" (
	debug: ^Debug,
	request, tid: c.int,
	addr: uintptr = 0,
	data: rawptr = nil,
) -> c.long {
	when io.HAVE_PTRACE {
		return debug.iob.ptrace(debug.iob.io, request, tid, rawptr(addr), data)
	} else {
		posix.set_errno(.ENOSYS)
		return -1
	}
}

// Fails if the thread runs or if the debugger is not attached to it.
native_signal_info :: proc "contextless" (debug: ^Debug, tid: c.int) -> (info: Signal_Info, ok: bool) {
	ok = native_ptrace(debug, PTRACE_GETSIGINFO, tid, data = &info) != -1
	return
}
