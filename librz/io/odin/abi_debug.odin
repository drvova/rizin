// SPDX-FileCopyrightText: 2010-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2017 LemonBoy <thatlemon@gmail.com>
// SPDX-FileCopyrightText: 2016 madprogrammer
// SPDX-FileCopyrightText: 2022 GustavoLCR <gugulcr@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Types of the libraries which are used by the plugins for debuggers: rz_core,
// rz_debug and rzgdb, rzwinkd and rzqnx in subprojects. They only name the
// members which rz_io uses.
package rz_io

import "core:c"
import util "rz:util/odin"

// Whether the native debugger is built. Mirrors DEBUGGER in rz_userconf.h.
DEBUGGER :: #config(DEBUGGER, true)

// The part of RzCore up to dbg.
Core :: struct {
	_:     [161]rawptr,
	debug: ^Debug,
}

// The part of RzDebug up to cur.
Debug :: struct {
	_:      [70]rawptr,
	plugin: ^Debug_Plugin,
}

// The part of RzDebugPlugin up to pids.
Debug_Plugin :: struct {
	_:    [14]rawptr,
	// Returns an owned list of ^Debug_Process, can be nil.
	pids: proc "c" (debug: ^Debug, pid: c.int) -> ^util.List,
}

// Mirrors RzDebugPid.
Debug_Process :: struct {
	pid:                 c.int,
	parent_pid:          c.int,
	status:              i8,
	runnable:            c.int,
	signalled:           c.bool,
	// Can be nil.
	path:                cstring,
	uid:                 c.int,
	gid:                 c.int,
	pc:                  u64,
	thread_local_memory: u64,
}

// Mirrors libgdbr_t, a connection to a gdbserver.
Gdb :: struct {
	send_buffer:           [^]u8,
	send_length, send_max: c.ssize_t,
	read_buffer:           [^]u8,
	read_max, read_length: c.ssize_t,
	socket:                rawptr,
	connected:             c.int,
	acks:                  c.int,
	// The last reply, with space for a terminator
	data:                  [^]u8,
	data_length, data_max: c.ssize_t,
	registers:             rawptr,
	last_code:             c.int,
	pid:                   c.int,
	tid:                   c.int,
	page_size:             c.int,
	attached:              c.bool,
	stub_features:         Gdb_Stub_Features,
	remote_file_fd:        c.int,
	num_retries:           c.int,
	remote_type:           c.int,
	no_ack:                c.bool,
	is_server:             c.bool,
	server_debug:          c.bool,
	// Whether the next request for the maps is for the base address.
	get_base:              c.bool,
	stop_reason:           Gdb_Stop_Reason,
	lock:                  rawptr,
	lock_depth:            c.int,
	target:                struct {
		profile:    cstring,
		arch, bits: c.int,
		valid:      c.bool,
		described:  c.bool,
	},
	is_breaked:            c.bool,
	interrupt:             ^util.Interrupt,
}

// Mirrors libgdbr_stub_features_t.
Gdb_Stub_Features :: struct {
	packet_size:      u32,
	_:                [36]c.bool,
	reverse_continue: c.bool,
	reverse_step:     c.bool,
	_:                [8]c.bool,
	multiprocess:     c.bool,
	_:                [9]c.bool,
	extended_mode:    c.int,
	_:                [7]c.bool,
}

// Mirrors libgdbr_stop_reason_t.
Gdb_Stop_Reason :: struct {
	signal:              c.uint,
	core:                c.int,
	reason:              c.int,
	_:                   [6]c.bool,
	is_valid:            c.bool,
	watchpoint:          struct {
		present: c.bool,
		addr:    u64,
	},
	exec:                struct {
		present: c.bool,
		path:    cstring,
	},
	thread, fork, vfork: struct {
		present:  c.bool,
		pid, tid: c.int,
	},
}

// Mirrors libqnxr_t, a connection to a pdebug server.
Qnx :: struct {
	read_buffer:      [^]u8,
	send_buffer:      [^]u8,
	send_length:      c.ssize_t,
	read_length:      c.ssize_t,
	read_position:    c.ssize_t,
	socket:           rawptr,
	host:             [256]u8,
	port:             c.int,
	connected:        c.int,
	message_id:       u8,
	send, receive:    [132]u64,
	data_length:      c.ssize_t,
	architecture:     u8,
	registers:        rawptr,
	channels:         [2]c.int,
	protocol:         [2]c.int,
	stop_flags:       c.int,
	notify_type:      u8,
	stop_pc:          u32,
	signal:           c.int,
	inferior:         struct {
		pid: i32,
		tid: i64,
	},
	waiting_for_stop: c.int,
}

// Mirrors WindProc. A process whose address space is given by directory_table.
Windows_Process :: struct {
	eprocess:        u64,
	id:              u32,
	vad_root:        u64,
	directory_table: u64,
	peb:             u64,
	name:            [17]u8,
}

// Mirrors WindThread.
Windows_Thread :: struct {
	id:          u32,
	runnable:    c.bool,
	status:      i8,
	ethread:     u64,
	entry_point: u64,
}

Windows_Read :: proc "c" (user: rawptr, addr: u64, data: [^]u8, length: c.int) -> c.int
Windows_Write :: proc "c" (user: rawptr, addr: u64, data: [^]u8, length: c.int) -> c.int

// Mirrors WindCtx. The access procedures return the number of bytes.
Windows_Context :: struct {
	// Owned, like user.
	profile:                 rawptr,
	read_physical:           Windows_Read,
	read_kernel_virtual:     Windows_Read,
	write_physical:          Windows_Write,
	// The first argument of the access procedures.
	user:                    rawptr,
	kd_debugger_data_block:  u64,
	ps_loaded_module_list:   u64,
	ps_active_process_head:  u64,
	is_64bit, is_pae, is_arm: c.bool,
	target:                  Windows_Process,
	target_thread:           Windows_Thread,
}

// Mirrors KdCtx, a connection to the kernel debugger. Only rzwinkd accesses the
// members after the first one.
Kd_Context :: struct {
	windows: Windows_Context,
}

// Mirrors TARGET_*, the address space which a dump file is accessed in.
DUMP_TARGET_BACKEND :: 0
DUMP_TARGET_PHYSICAL :: 1
DUMP_TARGET_KERNEL :: 2

// Mirrors DMP_DUMPTYPE_TRIAGE.
DUMP_TYPE_TRIAGE :: 4

// Mirrors DmpCtx, the data of a descriptor for a dump file. The debug plugin
// sets most members.
Dump_Context :: struct {
	windows:                 Windows_Context,
	type:                    u32,
	// DUMP_TARGET_*, or the directory table of a process.
	target:                  u64,
	kernel_directory_table:  u64,
	// Owned, but not in the list of the open files.
	backend:                 ^Descriptor,
	// Elements are u64.
	processor_blocks:        util.Vector,
	context_offset:          u32,
	switch_frame_offset:     u32,
	thread_process_offset:   u32,
	thread_context:          [^]u8,
	thread_context_size:     c.size_t,
	binary_file:             rawptr,
}

// Mirrors io_backend_t: how to connect to a kernel debugger.
Kd_Backend :: struct {
	name:   cstring,
	type:   c.int,
	init:   proc "c" () -> c.int,
	deinit: proc "c" () -> c.int,
	open:   proc "c" (path: cstring) -> rawptr,
	close:  proc "c" (connection: rawptr) -> c.bool,
	config: rawptr,
	read:   rawptr,
	write:  rawptr,
}

// test_io_debug_layout.c and test_io_qnx_layout.c check the C side.
#assert(offset_of(Kd_Context, windows) == 0)
#assert(offset_of(Dump_Context, windows) == 0)
#assert(offset_of(Gdb_Stub_Features, reverse_continue) == 40)
#assert(offset_of(Gdb_Stub_Features, reverse_step) == 41)
#assert(offset_of(Gdb_Stub_Features, multiprocess) == 50)
#assert(size_of(Gdb_Stub_Features) == 72)
#assert(offset_of(Gdb_Stop_Reason, reason) == 8)
#assert(offset_of(Gdb_Stop_Reason, is_valid) == 18)
when size_of(rawptr) == 8 {
	#assert(offset_of(Core, debug) == 1288)
	#assert(offset_of(Debug, plugin) == 560)
	#assert(offset_of(Debug_Plugin, pids) == 112)
	#assert(offset_of(Debug_Process, path) == 24)
	#assert(size_of(Debug_Process) == 56)
	#assert(offset_of(Gdb, read_max) == 32)
	#assert(offset_of(Gdb, data) == 64)
	#assert(offset_of(Gdb, data_length) == 72)
	#assert(offset_of(Gdb, pid) == 100)
	#assert(offset_of(Gdb, page_size) == 108)
	#assert(offset_of(Gdb, stub_features) == 116)
	#assert(offset_of(Gdb, num_retries) == 192)
	#assert(offset_of(Gdb, no_ack) == 200)
	#assert(offset_of(Gdb, get_base) == 203)
	#assert(offset_of(Gdb, stop_reason) == 208)
	#assert(offset_of(Gdb_Stop_Reason, thread) == 56)
	#assert(size_of(Gdb_Stop_Reason) == 96)
	#assert(size_of(Gdb) == 360)
	#assert(offset_of(Qnx, socket) == 40)
	#assert(offset_of(Qnx, send) == 320)
	#assert(offset_of(Qnx, data_length) == 2432)
	#assert(offset_of(Qnx, inferior) == 2488)
	#assert(size_of(Qnx) == 2512)
	#assert(offset_of(Windows_Process, directory_table) == 24)
	#assert(size_of(Windows_Process) == 64)
	#assert(size_of(Windows_Thread) == 24)
	#assert(offset_of(Windows_Context, read_physical) == 8)
	#assert(offset_of(Windows_Context, user) == 32)
	#assert(offset_of(Windows_Context, target) == 72)
	#assert(size_of(Windows_Context) == 160)
	#assert(offset_of(Dump_Context, type) == 160)
	#assert(offset_of(Dump_Context, target) == 168)
	#assert(offset_of(Dump_Context, backend) == 184)
	#assert(offset_of(Dump_Context, processor_blocks) == 192)
	#assert(offset_of(Dump_Context, thread_context) == 264)
	#assert(size_of(Dump_Context) == 288)
	#assert(offset_of(Kd_Backend, open) == 32)
	#assert(offset_of(Kd_Backend, close) == 40)
}
