// SPDX-FileCopyrightText: 2009-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Odin implementation of rz_debug, exported through the C ABI declared in
// librz/include/rz_debug.h and rz_bp.h. See doc/odin.md for the porting rules.
//
// This file has the types which the files of the package share: those of the two
// headers, and the parts of rz_arch, rz_bin and rz_core that rz_debug uses.
// test_debug_layout.c checks the C side of all layouts.
package rz_debug

import "core:c"
import cons "rz:cons/odin"
import egg "rz:egg/odin"
import hash "rz:hash/odin"
import io "rz:io/odin"
import reg "rz:reg/odin"
import syscall "rz:syscall/odin"
import types "rz:type/odin"
import util "rz:util/odin"

when ODIN_OS != .Linux {
	#panic("rz_debug was only ported for Linux")
}

// Mirrors DEBUGGER in rz_userconf.h: whether the native debugger is built.
DEBUGGER :: #config(DEBUGGER, true)

// Mirrors RZ_SYS_BITS_* in rz_types.h.
BITS_8 :: 1
BITS_16 :: 2
BITS_32 :: 4
BITS_64 :: 8

// Mirrors RZ_SYS_ARCH, RZ_SYS_BITS and RZ_SYS_ENDIAN in rz_types.h.
when ODIN_ARCH == .amd64 {
	SYSTEM_ARCH :: "x86"
	SYSTEM_BITS :: BITS_32 | BITS_64
} else when ODIN_ARCH == .i386 {
	SYSTEM_ARCH :: "x86"
	SYSTEM_BITS :: BITS_32
} else when ODIN_ARCH == .arm64 {
	SYSTEM_ARCH :: "arm"
	SYSTEM_BITS :: BITS_32 | BITS_64
} else when ODIN_ARCH == .arm32 {
	SYSTEM_ARCH :: "arm"
	SYSTEM_BITS :: BITS_32
} else when ODIN_ARCH == .riscv64 {
	SYSTEM_ARCH :: "riscv"
	SYSTEM_BITS :: BITS_32 | BITS_64
} else {
	#panic("RZ_SYS_ARCH is not known for this architecture")
}
SYSTEM_ENDIAN :: 1

// Mirrors the members of RzRegisterId which are used here.
ROLE_PC :: 0
ROLE_SP :: 1
ROLE_BP :: 3
ROLE_LR :: 4
ROLE_A0 :: 5
ROLE_SN :: 23

// Mirrors RzDebugPidState, the values of Debug_Process.status.
PROCESS_STOP :: 's'
PROCESS_RUN :: 'r'
PROCESS_SLEEP :: 'S'
PROCESS_ZOMBIE :: 'z'
PROCESS_DEAD :: 'd'
PROCESS_RAISED :: 'R'

// Mirrors RzDebugSignalMode: how the user wants a signal to be handled.
SIGNAL_CONT :: 1
SIGNAL_SKIP :: 2

// Mirrors RzDebugRecoilMode: how the user resumes from a breakpoint.
Recoil_Mode :: enum c.uint {
	None,
	Step,
	Continue,
}

// Mirrors RzDebugReasonType.
Reason_Type :: enum c.int {
	Dead       = -1,
	None       = 0,
	Signal,
	Segfault,
	Breakpoint,
	Tracepoint,
	Cond,
	Read_Error,
	Step,
	Abort,
	Write_Error,
	Div_By_Zero,
	Illegal,
	Unknown,
	Error,
	New_Pid,
	New_Tid,
	New_Lib,
	Exit_Pid,
	Exit_Tid,
	Exit_Lib,
	Trap,
	Swi,
	Int,
	Fpu,
	User_Suspended,
}

// Mirrors RzDebugSignalSource.
Signal_Source :: enum c.uint {
	Unknown,
	External,
	Internal,
}

// Mirrors DRX_API_*, the operation of Debug_Plugin.drx.
DRX_LIST :: 0
DRX_GET_BP :: 1
DRX_SET_BP :: 2
DRX_REMOVE_BP :: 3

// Mirrors RZ_EVENT_DEBUG_PROCESS_FINISHED, whose data is ^Event_Process_Finished.
EVENT_DEBUG_PROCESS_FINISHED :: 10

// Mirrors RzEventDebugProcessFinished.
Event_Process_Finished :: struct {
	pid: c.int,
}

// Mirrors SNAP_PAGE_SIZE and CHECK_POINT_LIMIT.
SNAP_PAGE_SIZE :: 4096
CHECK_POINT_LIMIT :: 0x100000

// Mirrors RzDebugFrame.
Debug_Frame :: struct {
	addr: u64,
	size: c.int,
	sp:   u64,
	bp:   u64,
}

// Mirrors RzDebugReason.
Debug_Reason :: struct {
	type:       Reason_Type,
	tid:        c.int,
	signum:     c.int,
	bp_addr:    u64,
	timestamp:  u64,
	addr:       u64,
	ptr:        u64,
	sig_source: Signal_Source,
}

// Mirrors RzDebugMap. It owns both strings.
Debug_Map :: struct {
	name:     cstring,
	addr:     u64,
	addr_end: u64,
	size:     u64,
	offset:   u64,
	// Can be nil.
	file:     cstring,
	perm:     c.int,
	user:     c.int,
	shared:   c.bool,
}

// Mirrors RzDebugSignal.
Debug_Signal :: struct {
	type:    c.int,
	num:     c.int,
	handler: u64,
}

// Mirrors RzDebugDesc.
Debug_Descriptor :: struct {
	fd:     c.int,
	path:   cstring,
	perm:   c.int,
	type:   c.int,
	offset: u64,
}

// Mirrors RzDebugSnap. It owns name and data.
Debug_Snap :: struct {
	name:     cstring,
	addr:     u64,
	addr_end: u64,
	size:     u32,
	data:     [^]u8,
	perm:     c.int,
	user:     c.int,
	shared:   c.bool,
}

// Mirrors RzDebugChangeReg.
Register_Change :: struct {
	cnum: c.int,
	data: u64,
}

// Mirrors RzDebugChangeMem.
Memory_Change :: struct {
	cnum: c.int,
	data: u8,
}

// Mirrors RzDebugCheckpoint.
Debug_Checkpoint :: struct {
	cnum:  c.int,
	arena: [reg.TYPE_COUNT]^reg.Arena,
	// Elements are ^Debug_Snap.
	snaps: ^util.List,
}

// Mirrors RzDebugSession, the record of the changes for reverse debugging.
Debug_Session :: struct {
	// The current position, which is at most maxcnum.
	cnum:        u32,
	maxcnum:     u32,
	cur_chkpt:   ^Debug_Checkpoint,
	// Elements are Debug_Checkpoint.
	checkpoints: ^util.Vector,
	// Address to ^Vector of Memory_Change
	memory:      ^util.HtUP,
	// Offset | arena << 16 to ^Vector of Register_Change
	registers:   ^util.HtUP,
	reasontype:  Reason_Type,
	bp:          ^Breakpoint_Item,
}

// Mirrors RSessionHeader.
Session_Header :: struct {
	addr:         u64,
	id:           u32,
	difflist_len: u32,
}

// Mirrors RzDiffEntry.
Diff_Entry :: struct {
	base_idx:  u32,
	pages_len: u32,
}

// Mirrors RSnapEntry.
Snap_Entry :: struct {
	addr:      u64,
	size:      u32,
	timestamp: u64,
	perm:      c.int,
}

// Mirrors RzDebugTrace.
Debug_Trace :: struct {
	// Elements are ^Debug_Tracepoint.
	traces:  ^util.List,
	count:   c.int,
	enabled: c.int,
	tag:     c.int,
	dup:     c.int,
	ht:      ^util.HtSP,
}

// Mirrors RzDebugTracepoint.
Debug_Tracepoint :: struct {
	addr:  u64,
	tags:  u64,
	tag:   c.int,
	size:  c.int,
	count: c.int,
	times: c.int,
	stamp: u64,
}

// Mirrors RzDebug, which C code accesses directly.
Debug :: struct {
	arch:                    cstring,
	// A combination of BITS_*, or 27.
	bits:                    c.int,
	hitinfo:                 c.int,
	main_pid:                c.int,
	pid:                     c.int,
	tid:                     c.int,
	forked_pid:              c.int,
	n_threads:               c.int,
	// The elements depend on the plugin.
	threads:                 ^util.List,
	malloc:                  cstring,
	btalgo:                  cstring,
	btdepth:                 c.int,
	regcols:                 c.int,
	// Steps with software breakpoints instead of the step of the plugin.
	swstep:                  c.bool,
	stop_all_threads:        c.int,
	trace_forks:             c.int,
	trace_execs:             c.int,
	trace_aftersyscall:      c.int,
	trace_clone:             c.int,
	follow_child:            c.int,
	create_new_console:      c.bool,
	glob_libs:               cstring,
	glob_unlibs:             cstring,
	consbreak:               c.bool,
	continue_all_threads:    c.bool,
	steps:                   c.int,
	reason:                  Debug_Reason,
	recoil_mode:             Recoil_Mode,
	stopaddr:                u64,
	trace:                   ^Debug_Trace,
	tracenodes:              ^util.HtUP,
	tree:                    ^util.Tree,
	// Elements are ^Debug_Frame.
	call_frames:             ^util.List,
	reg:                     ^reg.Reg,
	bp:                      ^Breakpoint,
	snap_path:               cstring,
	cb_printf:               util.Printf_Callback,
	cb_printf_user:          rawptr,
	iob:                     io.Io_Bind,
	// Can be nil. The plugins are borrowed.
	cur:                     ^Debug_Plugin,
	plugin_data:             rawptr,
	// Name to ^Debug_Plugin
	plugins:                 ^util.HtSP,
	// Whether the pc is at a breakpoint after it was hit, and whether that is known.
	pc_at_bp:                c.bool,
	pc_at_bp_set:            c.bool,
	ev:                      ^util.Event,
	hash:                    ^hash.Hash,
	analysis:                ^Analysis,
	// Elements are ^Debug_Map.
	maps:                    ^util.List,
	maps_user:               ^util.List,
	trace_continue:          c.bool,
	cur_op:                  ^Analysis_Op,
	// nil unless the execution is recorded.
	session:                 ^Debug_Session,
	sgnls:                   ^util.Sdb,
	corebind:                Core_Bind,
	mode:                    c.int,
	num:                     ^util.Num,
	egg:                     ^egg.Egg,
	verbose:                 c.bool,
	main_arena_resolved:     c.bool,
	glibc_version:           c.int,
	is_glibc_resolved:       c.bool,
	nt_x86_xstate_supported: c.bool,
	RtlpHpHeapGlobalsOffset: c.size_t,
	RtlpLFHKeyOffset:        c.size_t,
	intr:                    ^util.Interrupt,
	cons:                    ^cons.Cons,
}

// Mirrors RzDebugDescPlugin.
Debug_Descriptor_Plugin :: struct {
	open:  proc "c" (path: cstring) -> c.int,
	close: proc "c" (fd: c.int) -> c.int,
	read:  proc "c" (fd: c.int, addr: u64, length: c.int) -> c.int,
	write: proc "c" (fd: c.int, addr: u64, length: c.int) -> c.int,
	seek:  proc "c" (fd: c.int, addr: u64) -> c.int,
	dup:   proc "c" (fd, new_fd: c.int) -> c.int,
	// Returns an owned list of ^Debug_Descriptor.
	list:  proc "c" (pid: c.int) -> ^util.List,
}

// Mirrors RzDebugInfo. It owns the strings.
Debug_Info :: struct {
	pid:          c.int,
	tid:          c.int,
	uid:          c.int,
	gid:          c.int,
	usr:          cstring,
	exe:          cstring,
	cmdline:      cstring,
	libname:      cstring,
	cwd:          cstring,
	status:       c.int,
	signum:       c.int,
	lib:          rawptr,
	thread:       rawptr,
	kernel_stack: cstring,
}

// Mirrors RzDebugPlugin. All procedures are optional. The lists they return are
// owned by the caller.
Debug_Plugin :: struct {
	name:            cstring,
	license:         cstring,
	author:          cstring,
	version:         cstring,
	bits:            u32,
	arch:            cstring,
	canstep:         c.int,
	init:            proc "c" (debug: ^Debug, user: ^rawptr) -> c.bool,
	fini:            proc "c" (debug: ^Debug, user: rawptr),
	info:            proc "c" (debug: ^Debug, argument: cstring) -> ^Debug_Info,
	attach:          proc "c" (debug: ^Debug, pid: c.int) -> c.int,
	detach:          proc "c" (debug: ^Debug, pid: c.int) -> c.int,
	select:          proc "c" (debug: ^Debug, pid, tid: c.int) -> c.int,
	// Both return lists of ^Debug_Process.
	threads:         proc "c" (debug: ^Debug, pid: c.int) -> ^util.List,
	pids:            proc "c" (debug: ^Debug, pid: c.int) -> ^util.List,
	stop:            proc "c" (debug: ^Debug) -> c.int,
	step:            proc "c" (debug: ^Debug) -> c.bool,
	step_over:       proc "c" (debug: ^Debug) -> c.bool,
	cont:            proc "c" (debug: ^Debug, pid, tid, signal: c.int) -> c.int,
	wait:            proc "c" (debug: ^Debug, pid: c.int) -> Reason_Type,
	gcore:           proc "c" (debug: ^Debug, path: cstring, destination: ^util.Buffer) -> c.bool,
	kill:            proc "c" (debug: ^Debug, pid, tid, signal: c.int) -> c.bool,
	kill_list:       proc "c" (debug: ^Debug) -> ^util.List,
	contsc:          proc "c" (debug: ^Debug, pid, syscall: c.int) -> c.int,
	// Returns a list of ^Debug_Frame.
	frames:          proc "c" (debug: ^Debug, at: u64) -> ^util.List,
	// Called with Breakpoint.user being the ^Debug.
	breakpoint:      Breakpoint_Callback,
	reg_read:        proc "c" (debug: ^Debug, type: c.int, data: [^]u8, size: c.int) -> c.int,
	reg_write:       proc "c" (debug: ^Debug, type: c.int, data: [^]u8, size: c.int) -> c.int,
	sync_registers:  proc "c" (debug: ^Debug, registers: ^reg.Reg, to_debugger: c.bool) -> c.bool,
	// Returns an owned string, or nil if the profile is not known yet.
	reg_profile:     proc "c" (debug: ^Debug) -> cstring,
	set_reg_profile: proc "c" (debug: ^Debug, profile: cstring) -> c.int,
	// Both return lists of ^Debug_Map.
	map_get:         proc "c" (debug: ^Debug) -> ^util.List,
	modules_get:     proc "c" (debug: ^Debug) -> ^util.List,
	map_alloc:       proc "c" (debug: ^Debug, addr: u64, size: c.int, huge_pages: c.bool) -> ^Debug_Map,
	map_dealloc:     proc "c" (debug: ^Debug, addr: u64, size: c.int) -> c.int,
	map_protect:     proc "c" (debug: ^Debug, addr: u64, size, perms: c.int) -> c.int,
	// operation is DRX_*.
	drx:             proc "c" (debug: ^Debug, index: c.int, addr: u64, size, rwx, global, operation: c.int) -> c.int,
	desc:            Debug_Descriptor_Plugin,
}

// Mirrors RzDebugPid.
Debug_Process :: struct {
	pid:       c.int,
	ppid:      c.int,
	// PROCESS_*
	status:    i8,
	runnable:  c.int,
	signalled: c.bool,
	// Owned, can be nil.
	path:      cstring,
	uid:       c.int,
	gid:       c.int,
	pc:        u64,
	// Address of the thread-local storage.
	tls:       u64,
}

// Mirrors RzBacktrace.
Backtrace :: struct {
	frame:     ^Debug_Frame,
	fcn:       ^Analysis_Function,
	desc:      cstring,
	pcstr:     cstring,
	spstr:     cstring,
	flagdesc:  cstring,
	flagdesc2: cstring,
}

// Mirrors RzDebugEsilWatchpoint.
Esil_Watchpoint :: struct {
	rwx:  c.int,
	dev:  c.int,
	expr: cstring,
}

// Mirrors RzDbgListInfo. It owns both strings.
Debug_List_Info :: struct {
	name:  cstring,
	pitv:  util.Address_Interval,
	vitv:  util.Address_Interval,
	perm:  c.int,
	extra: cstring,
}

// Mirrors RZ_BP_MAXPIDS and RZ_BP_TYPE_*.
BREAKPOINT_MAX_PIDS :: 10
BREAKPOINT_SW :: 0
BREAKPOINT_HW :: 1
BREAKPOINT_COND :: 2
BREAKPOINT_FAULT :: 3
BREAKPOINT_DELETE :: 4

// Mirrors RzBreakpointItem. It owns the strings and the bytes.
Breakpoint_Item :: struct {
	name:         cstring,
	module_name:  cstring,
	module_delta: i64,
	addr:         u64,
	delta:        u64,
	size:         c.int,
	// Whether it only exists for a step.
	swstep:       c.bool,
	perm:         c.int,
	hw:           c.int,
	trace:        c.int,
	internal:     c.int,
	enabled:      c.int,
	togglehits:   c.int,
	hits:         c.int,
	// The original bytes and those of the breakpoint.
	obytes:       [^]u8,
	bbytes:       [^]u8,
	pids:         [BREAKPOINT_MAX_PIDS]c.int,
	data:         cstring,
	cond:         cstring,
	// The address of a named breakpoint, see rz_debug_bp_update().
	expr:         cstring,
}

Breakpoint_Callback :: proc "c" (bp: ^Breakpoint, item: ^Breakpoint_Item, set: c.bool) -> c.int

// Mirrors RzBreakpointContext. The procedures can be nil.
Breakpoint_Context :: struct {
	user:                      rawptr,
	is_mapped:                 proc "c" (addr: u64, perm: c.int, user: rawptr) -> c.bool,
	maps_sync:                 proc "c" (user: rawptr),
	// Returns an owned buffer.
	get_sw_breakpoint_at:      proc "c" (addr: u64, user: rawptr) -> ^util.String_Buffer,
	get_sw_breakpoint_size_at: proc "c" (addr: u64, user: rawptr) -> c.size_t,
}

// Mirrors RzBreakpoint.
Breakpoint :: struct {
	user:          rawptr,
	ctx:           Breakpoint_Context,
	stepcont:      c.int,
	endian:        c.int,
	// Whether breakpoints are only set inside of a map.
	bpinmaps:      c.bool,
	iob:           io.Io_Bind,
	opcode:        ^util.String_Buffer,
	// Elements are ^Breakpoint_Trace.
	traces:        ^util.List,
	cb_printf:     util.Printf_Callback,
	breakpoint:    Breakpoint_Callback,
	nbps:          c.int,
	nhwbps:        c.int,
	// Elements are ^Breakpoint_Item.
	bps:           ^util.List,
	bps_idx:       [^]^Breakpoint_Item,
	bps_idx_count: c.int,
	baddr:         u64,
}

// Mirrors RzBreakpointTrace.
Breakpoint_Trace :: struct {
	addr:     u64,
	addr_end: u64,
	traps:    [^]u8,
	buffer:   [^]u8,
	bits:     [^]u8,
	length:   c.int,
	bitlen:   c.int,
}

// Mirrors RzCoreBind. util.Core_Bind has the same layout, but only names the
// first members.
Core_Bind :: struct {
	core:               rawptr,
	cmd:                proc "c" (core: rawptr, command: cstring) -> c.int,
	cmdf:               util.Printf_Callback,
	cmdstr:             proc "c" (core: rawptr, command: cstring) -> cstring,
	cmdstrf:            proc "c" (core: rawptr, format: cstring, #c_vararg args: ..any) -> cstring,
	puts:               proc "c" (text: cstring),
	bphit:              proc "c" (core, item: rawptr) -> c.int,
	syshit:             proc "c" (core: rawptr),
	setab:              proc "c" (core: rawptr, arch: cstring, bits: c.int),
	getName:            proc "c" (core: rawptr, addr: u64) -> cstring,
	getNameDelta:       proc "c" (core: rawptr, addr: u64) -> cstring,
	archbits:           proc "c" (core: rawptr, addr: u64),
	cfggeti:            proc "c" (core: rawptr, key: cstring) -> u64,
	cfgGet:             proc "c" (core: rawptr, key: cstring) -> cstring,
	cfgSet:             proc "c" (core: rawptr, key, value: cstring) -> c.bool,
	cfgSetI:            proc "c" (core: rawptr, key: cstring, value: u64) -> c.bool,
	config_get_integer: proc "c" (core: rawptr, key: cstring) -> u64,
	config_get_bool:    proc "c" (core: rawptr, key: cstring) -> c.bool,
	config_get_string:  proc "c" (core: rawptr, key: cstring) -> cstring,
	config_set_string:  proc "c" (core: rawptr, key, value: cstring) -> c.bool,
	config_set_bool:    proc "c" (core: rawptr, key: cstring, value: c.bool) -> c.bool,
	config_set_integer: proc "c" (core: rawptr, key: cstring, value: u64) -> c.bool,
	numGet:             proc "c" (core: rawptr, expression: cstring) -> u64,
	flagsGet:           proc "c" (core: rawptr, addr: u64) -> ^util.List,
	applyBinInfo:       proc "c" (core, file: rawptr, mask: u32) -> c.bool,
	consPush:           proc "c" (core: rawptr),
	consPop:            proc "c" (core: rawptr),
}

// Mirrors the values of RZ_CORE_BIN_ACC_* for Core_Bind.applyBinInfo.
CORE_BIN_SYMBOLS :: 0x40
CORE_BIN_MAPS :: 0x80000000

// The part of RzCore up to dbg. Always use it through a pointer.
Core :: struct {
	_:        [2]rawptr,
	analysis: ^Analysis,
	_:        rawptr,
	bin:      ^Bin,
	_:        rawptr,
	io:       ^io.Io,
	_:        [2]rawptr,
	// RzConfig
	config:   rawptr,
	_:        rawptr,
	offset:   u64,
	_:        [6]u64,
	cons:     ^cons.Cons,
	_:        [2]rawptr,
	num:      ^util.Num,
	_:        [139]rawptr,
	dbg:      ^Debug,
}

// Mirrors RzCmdStateOutput. mode is RzOutputMode.
Command_Output :: struct {
	mode: c.uint,
	d:    struct #raw_union {
		pj: ^util.Pj,
		t:  ^util.Table,
		sb: ^util.String_Buffer,
	},
}

// Opaque in C.
Analysis :: struct {}

// The start of RzAnalysisFunction. Always use it through a pointer.
Analysis_Function :: struct {
	name:         cstring,
	bits:         c.int,
	type:         c.int,
	cc:           cstring,
	addr:         u64,
	labels:       rawptr,
	label_addrs:  rawptr,
	vars:         util.Pointer_Vector,
	ret_type:     rawptr,
	inst_vars:    rawptr,
	bp_off:       i64,
	stack:        i64,
	maxstack:     c.int,
	ninstr:       c.int,
}

// Mirrors RzAnalysisOpType, only the values which are used here.
OP_TYPE_MASK :: 0x8000ffff
OP_TYPE_NULL :: 0
OP_TYPE_JMP :: 1
OP_TYPE_UJMP :: 2
OP_TYPE_RJMP :: 0x10000002
OP_TYPE_IRJMP :: 0x18000002
OP_TYPE_CJMP :: 0x80000001
OP_TYPE_MJMP :: 0x20000001
OP_TYPE_CALL :: 3
OP_TYPE_UCALL :: 4
OP_TYPE_RCALL :: 0x10000004
OP_TYPE_IRCALL :: 0x18000004
OP_TYPE_CCALL :: 0x80000003
OP_TYPE_RET :: 5
OP_TYPE_ILL :: 6
OP_TYPE_SWI :: 11

// Mirrors RzAnalysisOpPrefix, the bits which are used here.
OP_PREFIX_REP :: 1 << 1
OP_PREFIX_REPNE :: 1 << 2
OP_PREFIX_LOCK :: 1 << 3

// Mirrors RZ_ANALYSIS_STACK_INC.
OP_STACK_INC :: 2

// Mirrors RZ_ANALYSIS_ARCHINFO_TEXT_ALIGN.
ARCHINFO_TEXT_ALIGN :: 2

// Mirrors RzAnalysisOpMask.
Analysis_Op_Flag :: enum {
	Esil,
	Val,
	Hint,
	Opex,
	Disasm,
	Il,
	Insn_Pkt,
	Input_Size,
}
Analysis_Op_Mask :: distinct bit_set[Analysis_Op_Flag;c.uint]

// Mirrors RzAnalysisValueType and RzAnalysisValueAccess.
Analysis_Value_Type :: enum c.uint {
	Unknown,
	Register,
	Memory,
	Immediate,
}
Analysis_Value_Access_Flag :: enum {
	Read,
	Write,
}
Analysis_Value_Access :: distinct bit_set[Analysis_Value_Access_Flag;c.uint]

// Mirrors RzAnalysisValue.
Analysis_Value :: struct {
	type:            Analysis_Value_Type,
	access:          Analysis_Value_Access,
	absolute:        c.int,
	// Size of the memory access.
	memref:          c.int,
	base:            u64,
	delta:           i64,
	immediate:       i64,
	multiplier:      u64,
	segment:         ^reg.Item,
	register:        ^reg.Item,
	index_register:  ^reg.Item,
	plugin_specific: u64,
}

// Mirrors RzAnalysisHint.
Analysis_Hint :: struct {
	addr:        u64,
	ptr:         u64,
	val:         u64,
	jump:        u64,
	fail:        u64,
	ret:         u64,
	arch:        cstring,
	opcode:      cstring,
	syntax:      cstring,
	esil:        cstring,
	offset:      cstring,
	type:        u32,
	size:        u64,
	bits:        c.int,
	new_bits:    c.int,
	immbase:     c.int,
	high:        c.bool,
	nword:       c.int,
	stack_frame: u64,
	enum_name:   cstring,
}

// Mirrors RzAnalysisOp. Initialize it with rz_analysis_op_init() and release it
// with rz_analysis_op_fini().
Analysis_Op :: struct {
	mnemonic:      cstring,
	addr:          u64,
	// OP_TYPE_*
	type:          u32,
	// OP_PREFIX_*
	prefix:        c.uint,
	type2:         u32,
	stackop:       c.uint,
	cond:          c.uint,
	size:          c.int,
	nopcode:       c.int,
	cycles:        c.int,
	failcycles:    c.int,
	family:        c.int,
	id:            c.int,
	eob:           c.bool,
	sign:          c.bool,
	delay:         c.int,
	jump:          u64,
	fail:          u64,
	direction:     c.uint,
	ptr:           i64,
	val:           u64,
	analysis_vals: [6]Analysis_Value,
	ptrsize:       c.int,
	stackptr:      i64,
	refptr:        c.int,
	mmios_count:   u8,
	mmios:         [4]u64,
	src:           [8]^Analysis_Value,
	dst:           ^Analysis_Value,
	// Elements are ^Analysis_Value. Can be nil.
	access:        ^util.List,
	esil:          util.String_Buffer,
	opex:          rawptr,
	il_op:         rawptr,
	reg:           cstring,
	ireg:          cstring,
	scale:         u64,
	disp:          u64,
	switch_op:     rawptr,
	hint:          Analysis_Hint,
	datatype:      c.uint,
}

// Mirrors RzAnalysisEsilCallbacks. The procedures return whether they handled
// the access.
Esil_Callbacks :: struct {
	user:           rawptr,
	hook_flag_read: proc "c" (esil: ^Esil, flag: cstring, value: ^u64) -> c.int,
	hook_command:   proc "c" (esil: ^Esil, op: cstring) -> c.int,
	hook_mem_read:  proc "c" (esil: ^Esil, addr: u64, data: [^]u8, length: c.int) -> c.int,
	mem_read:       proc "c" (esil: ^Esil, addr: u64, data: [^]u8, length: c.int) -> c.int,
	hook_mem_write: proc "c" (esil: ^Esil, addr: u64, data: [^]u8, length: c.int) -> c.int,
	mem_write:      proc "c" (esil: ^Esil, addr: u64, data: [^]u8, length: c.int) -> c.int,
	hook_reg_read:  proc "c" (esil: ^Esil, name: cstring, value: ^u64, size: ^c.int) -> c.int,
	reg_read:       proc "c" (esil: ^Esil, name: cstring, value: ^u64, size: ^c.int) -> c.int,
	hook_reg_write: proc "c" (esil: ^Esil, name: cstring, value: ^u64) -> c.int,
	reg_write:      proc "c" (esil: ^Esil, name: cstring, value: u64) -> c.int,
}

// The start of RzEsilConfig. Always use it through a pointer.
Esil_Config :: struct {
	prestep:   c.bool,
	fillstack: i8,
	verbose:   u64,
}

// Mirrors RzAnalysisEsil.
Esil :: struct {
	pcore:                        rawptr,
	panalysis:                    rawptr,
	stack_size:                   c.size_t,
	stack:                        [^]cstring,
	address:                      u64,
	addrmask:                     u64,
	stackptr:                     c.int,
	skip:                         u32,
	nowrite:                      c.int,
	repeat:                       c.int,
	parse_stop:                   c.int,
	parse_goto:                   c.int,
	parse_goto_recursion_counter: c.size_t,
	flags:                        u64,
	delay:                        c.int,
	jump_target:                  u64,
	jump_target_set:              c.int,
	trap:                         c.int,
	trap_code:                    u32,
	old:                          u64,
	cur:                          u64,
	lastsz:                       u8,
	ops:                          ^util.HtSP,
	current_opstr:                util.String_Buffer,
	sources:                      ^util.ID_Storage,
	interrupts:                   ^util.HtUP,
	stats:                        ^util.Sdb,
	trace:                        rawptr,
	cb:                           Esil_Callbacks,
	cmd:                          proc "c" (esil: ^Esil, name: cstring, a0, a1: u64) -> c.bool,
	user:                         rawptr,
	stack_fd:                     c.int,
	in_cmd_step:                  c.bool,
	esilinterstate:               rawptr,
	// Borrowed.
	config:                       ^Esil_Config,
}

// Mirrors RzBinObjectLoadOptions.
Bin_Object_Load_Options :: struct {
	force_elf_to_use_baddr: c.bool,
	baseaddr:               u64,
	loadaddr:               u64,
	patch_relocs:           c.bool,
	big_endian:             c.bool,
	elf_load_sections:      c.bool,
	elf_checks_sections:    c.bool,
	elf_checks_segments:    c.bool,
}

// Mirrors RzBinOptions.
Bin_Options :: struct {
	pluginname: cstring,
	obj_opts:   Bin_Object_Load_Options,
	sz:         u64,
	xtr_idx:    c.int,
	fd:         c.int,
	filename:   cstring,
}

// The start of RzBinInfo. Always use it through a pointer.
Bin_Info :: struct {
	file:            cstring,
	type:            cstring,
	bclass:          cstring,
	rclass:          cstring,
	arch:            cstring,
	cpu:             cstring,
	machine:         cstring,
	head_flag:       cstring,
	features:        cstring,
	os:              cstring,
	subsystem:       cstring,
	rpath:           cstring,
	guid:            cstring,
	debug_file_name: cstring,
	lang:            cstring,
	default_cc:      cstring,
	file_hashes:     ^util.Pointer_Vector,
	bits:            c.int,
}

// Mirrors RzBinObject.
Bin_Object :: struct {
	opts:            Bin_Object_Load_Options,
	baddr_shift:     i64,
	boffset:         u64,
	size:            u64,
	obj_size:        u64,
	vfiles:          ^util.Pointer_Vector,
	maps:            ^util.Pointer_Vector,
	// Elements are ^Bin_Section.
	sections:        ^util.Pointer_Vector,
	_:               [17]rawptr,
	// The registers as hexadecimal digits, can be nil.
	regstate:        cstring,
	info:            ^Bin_Info,
	structured_data: rawptr,
	binsym:          [4]rawptr,
	plugin:          rawptr,
	lang:            c.uint,
	kv:              ^util.Sdb,
	// Belongs to the plugin.
	bin_obj:         rawptr,
}

// The start of RzBinSection. Always use it through a pointer.
Bin_Section :: struct {
	name:  cstring,
	size:  u64,
	vsize: u64,
	vaddr: u64,
	paddr: u64,
	perm:  u32,
}

// The start of RzBinFile. Always use it through a pointer.
Bin_File :: struct {
	file:   cstring,
	fd:     c.int,
	size:   c.int,
	id:     u32,
	buf:    ^util.Buffer,
	offset: u64,
	// Can be nil.
	o:      ^Bin_Object,
}

// Mirrors RzBin up to filter_rules. Always use it through a pointer.
Bin :: struct {
	file:           cstring,
	cur:            ^Bin_File,
	narch:          c.int,
	user:           rawptr,
	event:          ^util.Event,
	maxstrbuf:      u64,
	rawstr:         c.int,
	sdb:            ^util.Sdb,
	ids:            ^util.ID_Storage,
	plugins:        ^util.HtSP,
	binxtrs:        ^util.HtSP,
	binfiles:       ^util.List,
	cb_printf_user: rawptr,
	cb_printf:      util.Printf_Callback,
	loadany:        c.int,
	iob:            io.Io_Bind,
	consb:          util.Cons_Bind,
	force:          cstring,
	is_debugger:    c.int,
	want_dbginfo:   c.bool,
	filter:         c.int,
	strfilter:      i8,
	strpurge:       cstring,
	srcdir:         cstring,
	prefix:         cstring,
	// BIN_REQ_*
	filter_rules:   u64,
}

// Mirrors RZ_BIN_REQ_INFO.
BIN_REQ_INFO :: 0x10

// The configured plugins in debug_plugins.c, declared as the first element.
@(default_calling_convention = "c")
foreign {
	rz_debug_static_plugins: ^Debug_Plugin
	rz_debug_static_plugins_count: c.size_t
}

@(default_calling_convention = "c")
foreign {
	rz_analysis_archinfo :: proc(analysis: ^Analysis, query: c.int) -> c.int ---
	rz_analysis_get_arch :: proc(analysis: ^Analysis) -> cstring ---
	rz_analysis_get_bits :: proc(analysis: ^Analysis) -> c.int ---
	rz_analysis_is_big_endian_set :: proc(analysis: ^Analysis) -> c.bool ---
	rz_analysis_get_reg :: proc(analysis: ^Analysis) -> ^reg.Reg ---
	// The caller frees the result.
	rz_analysis_get_reg_profile :: proc(analysis: ^Analysis) -> cstring ---
	rz_analysis_get_syscall :: proc(analysis: ^Analysis) -> ^syscall.Syscall ---
	rz_analysis_get_type_db :: proc(analysis: ^Analysis) -> ^types.Type_DB ---
	// Returns nil if there is none, then create it with the configuration.
	rz_analysis_get_esil :: proc(analysis: ^Analysis) -> ^Esil ---
	rz_analysis_get_esil_config :: proc(analysis: ^Analysis) -> ^Esil_Config ---
	rz_analysis_get_function_at :: proc(analysis: ^Analysis, addr: u64) -> ^Analysis_Function ---
	rz_analysis_get_fcn_in :: proc(analysis: ^Analysis, addr: u64, type: c.int) -> ^Analysis_Function ---
	rz_analysis_trace_bb :: proc(analysis: ^Analysis, addr: u64) ---

	// Returns the size of the instruction, less than 1 on failure.
	rz_analysis_op :: proc(analysis: ^Analysis, op: ^Analysis_Op, addr: u64, data: [^]u8, length: u64, mask: Analysis_Op_Mask) -> c.int ---
	rz_analysis_op_new :: proc() -> ^Analysis_Op ---
	rz_analysis_op_free :: proc(op: rawptr) ---
	rz_analysis_op_init :: proc(op: ^Analysis_Op) ---
	rz_analysis_op_fini :: proc(op: ^Analysis_Op) -> c.bool ---

	rz_analysis_esil_new :: proc(config: ^Esil_Config) -> ^Esil ---
	rz_analysis_esil_free :: proc(esil: ^Esil) ---
	rz_analysis_esil_setup :: proc(esil: ^Esil, analysis: ^Analysis, core: rawptr) -> c.bool ---
	rz_analysis_esil_set_pc :: proc(esil: ^Esil, addr: u64) -> c.bool ---
	rz_analysis_esil_parse :: proc(esil: ^Esil, expression: cstring) -> c.bool ---
	rz_analysis_esil_stack_free :: proc(esil: ^Esil) ---
	rz_analysis_esil_trace_op :: proc(esil: ^Esil, pc: u64, expression: cstring) ---

	rz_bin_new :: proc() -> ^Bin ---
	rz_bin_free :: proc(bin: ^Bin) ---
	rz_bin_cur :: proc(bin: ^Bin) -> ^Bin_File ---
	rz_bin_open :: proc(bin: ^Bin, path: cstring, options: ^Bin_Options) -> ^Bin_File ---
}

// test_debug_layout.c checks the C side.
when size_of(rawptr) == 8 {
	// Io_Bind has two members less in a build without ptrace().
	WITHOUT_PTRACE :: 0 when io.HAVE_PTRACE else 16

	#assert(size_of(Event_Process_Finished) == 4)
	#assert(offset_of(Debug_Frame, bp) == 24)
	#assert(size_of(Debug_Frame) == 32)
	#assert(offset_of(Debug_Reason, addr) == 32)
	#assert(offset_of(Debug_Reason, sig_source) == 48)
	#assert(size_of(Debug_Reason) == 56)
	#assert(offset_of(Debug_Map, file) == 40)
	#assert(offset_of(Debug_Map, shared) == 56)
	#assert(size_of(Debug_Map) == 64)
	#assert(offset_of(Debug_Signal, handler) == 8)
	#assert(size_of(Debug_Signal) == 16)
	#assert(offset_of(Debug_Descriptor, offset) == 24)
	#assert(size_of(Debug_Descriptor) == 32)
	#assert(offset_of(Debug_Snap, perm) == 40)
	#assert(offset_of(Debug_Snap, shared) == 48)
	#assert(size_of(Debug_Snap) == 56)
	#assert(offset_of(Register_Change, data) == 8)
	#assert(size_of(Register_Change) == 16)
	#assert(offset_of(Memory_Change, data) == 4)
	#assert(size_of(Memory_Change) == 8)
	#assert(offset_of(Debug_Checkpoint, snaps) == 112)
	#assert(size_of(Debug_Checkpoint) == 120)
	#assert(offset_of(Debug_Session, registers) == 32)
	#assert(offset_of(Debug_Session, bp) == 48)
	#assert(size_of(Debug_Session) == 56)
	#assert(offset_of(Session_Header, difflist_len) == 12)
	#assert(size_of(Session_Header) == 16)
	#assert(offset_of(Diff_Entry, pages_len) == 4)
	#assert(size_of(Diff_Entry) == 8)
	#assert(offset_of(Snap_Entry, perm) == 24)
	#assert(size_of(Snap_Entry) == 32)
	#assert(offset_of(Debug_Trace, ht) == 24)
	#assert(size_of(Debug_Trace) == 32)
	#assert(offset_of(Debug_Tracepoint, times) == 28)
	#assert(offset_of(Debug_Tracepoint, stamp) == 32)
	#assert(size_of(Debug_Tracepoint) == 40)
	#assert(offset_of(Debug, tid) == 24)
	#assert(offset_of(Debug, btdepth) == 64)
	#assert(offset_of(Debug, trace_aftersyscall) == 88)
	#assert(offset_of(Debug, consbreak) == 120)
	#assert(offset_of(Debug, trace) == 200)
	#assert(offset_of(Debug, snap_path) == 248)
	#assert(offset_of(Debug, plugins) == 576 - WITHOUT_PTRACE)
	#assert(offset_of(Debug, maps) == 616 - WITHOUT_PTRACE)
	#assert(offset_of(Debug, corebind) == 664 - WITHOUT_PTRACE)
	#assert(offset_of(Debug, glibc_version) == 908 - WITHOUT_PTRACE)
	#assert(offset_of(Debug, cons) == 944 - WITHOUT_PTRACE)
	#assert(size_of(Debug) == 952 - WITHOUT_PTRACE)
	#assert(offset_of(Debug_Descriptor_Plugin, dup) == 40)
	#assert(offset_of(Debug_Descriptor_Plugin, list) == 48)
	#assert(size_of(Debug_Descriptor_Plugin) == 56)
	#assert(offset_of(Debug_Info, exe) == 24)
	#assert(offset_of(Debug_Info, lib) == 64)
	#assert(offset_of(Debug_Info, kernel_stack) == 80)
	#assert(size_of(Debug_Info) == 88)
	#assert(offset_of(Debug_Plugin, arch) == 40)
	#assert(offset_of(Debug_Plugin, detach) == 88)
	#assert(offset_of(Debug_Plugin, step_over) == 136)
	#assert(offset_of(Debug_Plugin, contsc) == 184)
	#assert(offset_of(Debug_Plugin, reg_profile) == 232)
	#assert(offset_of(Debug_Plugin, map_protect) == 280)
	#assert(offset_of(Debug_Plugin, desc) == 296)
	#assert(size_of(Debug_Plugin) == 352)
	#assert(offset_of(Debug_Process, path) == 24)
	#assert(offset_of(Debug_Process, tls) == 48)
	#assert(size_of(Debug_Process) == 56)
	#assert(offset_of(Backtrace, flagdesc) == 40)
	#assert(offset_of(Backtrace, flagdesc2) == 48)
	#assert(size_of(Backtrace) == 56)
	#assert(offset_of(Esil_Watchpoint, expr) == 8)
	#assert(size_of(Esil_Watchpoint) == 16)
	#assert(offset_of(Debug_List_Info, extra) == 48)
	#assert(size_of(Debug_List_Info) == 56)
	#assert(offset_of(Breakpoint_Item, size) == 40)
	#assert(offset_of(Breakpoint_Item, enabled) == 64)
	#assert(offset_of(Breakpoint_Item, data) == 136)
	#assert(offset_of(Breakpoint_Item, expr) == 152)
	#assert(size_of(Breakpoint_Item) == 160)
	#assert(offset_of(Breakpoint_Context, get_sw_breakpoint_size_at) == 32)
	#assert(size_of(Breakpoint_Context) == 40)
	#assert(offset_of(Breakpoint, iob) == 64)
	#assert(offset_of(Breakpoint, nhwbps) == 388 - WITHOUT_PTRACE)
	#assert(offset_of(Breakpoint, baddr) == 416 - WITHOUT_PTRACE)
	#assert(size_of(Breakpoint) == 424 - WITHOUT_PTRACE)
	#assert(offset_of(Breakpoint_Trace, length) == 40)
	#assert(offset_of(Breakpoint_Trace, bitlen) == 44)
	#assert(size_of(Breakpoint_Trace) == 48)
	#assert(offset_of(Core_Bind, puts) == 40)
	#assert(offset_of(Core_Bind, archbits) == 88)
	#assert(offset_of(Core_Bind, config_get_bool) == 136)
	#assert(offset_of(Core_Bind, flagsGet) == 184)
	#assert(offset_of(Core_Bind, consPop) == 208)
	#assert(size_of(Core_Bind) == 216)
	#assert(offset_of(Core, cons) == 144)
	#assert(offset_of(Core, dbg) == 1288)
	#assert(offset_of(Command_Output, d) == 8)
	#assert(size_of(Command_Output) == 16)
	#assert(offset_of(Analysis_Function, labels) == 32)
	#assert(offset_of(Analysis_Function, stack) == 128)
	#assert(offset_of(Analysis_Function, ninstr) == 140)
	#assert(offset_of(Analysis_Value, delta) == 24)
	#assert(offset_of(Analysis_Value, plugin_specific) == 72)
	#assert(size_of(Analysis_Value) == 80)
	#assert(offset_of(Analysis_Hint, ret) == 40)
	#assert(offset_of(Analysis_Hint, type) == 88)
	#assert(offset_of(Analysis_Hint, nword) == 120)
	#assert(offset_of(Analysis_Hint, enum_name) == 136)
	#assert(size_of(Analysis_Hint) == 144)
	#assert(offset_of(Analysis_Op, stackop) == 28)
	#assert(offset_of(Analysis_Op, family) == 52)
	#assert(offset_of(Analysis_Op, fail) == 80)
	#assert(offset_of(Analysis_Op, stackptr) == 600)
	#assert(offset_of(Analysis_Op, access) == 720)
	#assert(offset_of(Analysis_Op, scale) == 832)
	#assert(offset_of(Analysis_Op, datatype) == 1000)
	#assert(size_of(Analysis_Op) == 1008)
	#assert(offset_of(Esil_Callbacks, hook_mem_write) == 40)
	#assert(offset_of(Esil_Callbacks, reg_write) == 80)
	#assert(size_of(Esil_Callbacks) == 88)
	#assert(offset_of(Esil_Config, verbose) == 8)
	#assert(offset_of(Esil, addrmask) == 40)
	#assert(offset_of(Esil, parse_goto) == 68)
	#assert(offset_of(Esil, trap) == 108)
	#assert(offset_of(Esil, current_opstr) == 152)
	#assert(offset_of(Esil, cmd) == 344)
	#assert(offset_of(Esil, config) == 376)
	#assert(size_of(Esil) == 384)
	#assert(offset_of(Bin_Object_Load_Options, elf_load_sections) == 26)
	#assert(offset_of(Bin_Object_Load_Options, elf_checks_segments) == 28)
	#assert(size_of(Bin_Object_Load_Options) == 32)
	#assert(offset_of(Bin_Options, filename) == 56)
	#assert(size_of(Bin_Options) == 64)
	#assert(offset_of(Bin_Info, cpu) == 40)
	#assert(offset_of(Bin_Info, rpath) == 88)
	#assert(offset_of(Bin_Info, bits) == 136)
	#assert(offset_of(Bin_Object, vfiles) == 64)
	#assert(offset_of(Bin_Object, binsym) == 248)
	#assert(offset_of(Bin_Object, bin_obj) == 304)
	#assert(size_of(Bin_Object) == 312)
	#assert(offset_of(Bin_Section, perm) == 40)
	#assert(offset_of(Bin_File, offset) == 32)
	#assert(offset_of(Bin_File, o) == 40)
	#assert(offset_of(Bin, maxstrbuf) == 40)
	#assert(offset_of(Bin, binfiles) == 88)
	#assert(offset_of(Bin, force) == 456 - WITHOUT_PTRACE)
	#assert(offset_of(Bin, srcdir) == 488 - WITHOUT_PTRACE)
	#assert(offset_of(Bin, filter_rules) == 504 - WITHOUT_PTRACE)
}

@(export)
rz_debug_version :: proc "c" () -> cstring {
	return util.RZ_VERSION
}

// The list may be nil, like for rz_list_foreach().
first_node :: #force_inline proc "contextless" (list: ^util.List) -> ^util.List_Node {
	return list.head if list != nil else nil
}

// Returns the value of the node and moves on to the next one, to be used as
// `for item in next_value(&node, ^Debug_Map)`. The current node may be deleted.
next_value :: #force_inline proc "contextless" (node: ^^util.List_Node, $T: typeid) -> (value: T, ok: bool) {
	current := node^
	if current == nil {
		return
	}
	node^ = current.next
	return (T)(current.val), true
}
