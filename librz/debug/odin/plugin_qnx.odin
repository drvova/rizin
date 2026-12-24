// SPDX-FileCopyrightText: 2009-2016 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2016 defragger <rlaemmert@gmail.com>
// SPDX-FileCopyrightText: 2009-2016 madprogrammer
// SPDX-License-Identifier: LGPL-3.0-only

// Debugs through a pdebug server of QNX. The io plugin of the same name opens the
// connection. rzqnx has the GPL license, so the plugin only exists WITH_GPL.
package rz_debug

import "core:c"
import "core:c/libc"
import io "rz:io/odin"
import reg "rz:reg/odin"
import util "rz:util/odin"

// Mirrors libqnxr_t. test_debug_qnx_layout.c checks the C side.
@(private = "file")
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
	inferior:         Target_ID,
	waiting_for_stop: c.int,
}

// Mirrors ptid_t.
@(private = "file")
Target_ID :: struct {
	pid: i32,
	tid: i64,
}

#assert(size_of(Target_ID) == 16)
when size_of(rawptr) == 8 {
	#assert(offset_of(Qnx, receive) == 1376)
	#assert(offset_of(Qnx, data_length) == 2432)
	#assert(offset_of(Qnx, notify_type) == 2476)
	#assert(offset_of(Qnx, signal) == 2484)
	#assert(size_of(Qnx) == 2512)
}

// Mirrors ARCH_X86_32 and ARCH_ARM_32 of rzqnx.
@(private = "file")
QNX_X86_32 :: 1
@(private = "file")
QNX_ARM_32 :: 2

// Mirrors RZ_SYS_ARCH_X86 and RZ_SYS_ARCH_ARM.
@(private = "file")
ARCH_X86 :: 1
@(private = "file")
ARCH_ARM :: 2

@(private = "file", default_calling_convention = "c")
foreign _ {
	// From subprojects/rzqnx
	null_ptid: Target_ID
	ptid_equal :: proc(a, b: Target_ID) -> c.int ---
	qnxr_set_architecture :: proc(qnx: ^Qnx, architecture: u8) -> c.int ---
	qnxr_disconnect :: proc(qnx: ^Qnx) -> c.int ---
	qnxr_pidlist :: proc(qnx: ^Qnx, user: rawptr, callback: proc "c" (user: rawptr, pid: c.int, name: cstring)) ---
	qnxr_select :: proc(qnx: ^Qnx, pid: i32, tid: c.int) -> c.int ---
	qnxr_attach :: proc(qnx: ^Qnx, pid: i32) -> Target_ID ---
	qnxr_wait :: proc(qnx: ^Qnx, pid: i32) -> Target_ID ---
	qnxr_stop :: proc(qnx: ^Qnx) -> c.int ---
	qnxr_continue :: proc(qnx: ^Qnx, tid: c.int) -> c.int ---
	qnxr_step :: proc(qnx: ^Qnx, tid: c.int) -> c.int ---
	// Returns the size of the registers, which are at the start of receive.
	qnxr_read_registers :: proc(qnx: ^Qnx) -> c.int ---
	qnxr_write_reg :: proc(qnx: ^Qnx, name: cstring, value: rawptr, length: c.int) -> c.int ---
	// These return 0 on success.
	qnxr_set_bp :: proc(qnx: ^Qnx, addr: u64, conditions: cstring) -> c.int ---
	qnxr_set_hwbp :: proc(qnx: ^Qnx, addr: u64, conditions: cstring) -> c.int ---
	qnxr_remove_bp :: proc(qnx: ^Qnx, addr: u64) -> c.int ---
	qnxr_remove_hwbp :: proc(qnx: ^Qnx, addr: u64) -> c.int ---
}

@(private = "file")
State :: struct {
	// The file of the connection.
	fd:             c.int,
	// Belongs to the file, only use it through get_connection().
	connection:     ^Qnx,
	using registers: Remote_Registers,
}

@(private = "file")
file_data :: proc "contextless" (descriptor: ^io.Descriptor) -> ^Qnx {
	if descriptor == nil ||
	   descriptor.plugin == nil ||
	   descriptor.plugin.name == nil ||
	   util.strcmp(descriptor.plugin.name, "qnx") != 0 {
		return nil
	}
	return (^Qnx)(descriptor.data)
}

// Returns the connection, or nil if there is none or if its file was closed.
@(private = "file")
get_connection :: proc "contextless" (debug: ^Debug) -> ^Qnx {
	state := (^State)(debug.plugin_data)
	if state == nil || state.connection == nil {
		return nil
	}
	if file_data(debug.iob.desc_get(debug.iob.io, state.fd)) != state.connection {
		state.connection = nil
	}
	return state.connection
}

@(export = #config(WITH_GPL, true))
__r_debug_pid_new :: proc "c" (path: cstring, pid: c.int, status: i8, pc: u64) -> ^Debug_Process {
	process := (^Debug_Process)(util.calloc(1, size_of(Debug_Process)))
	if process != nil {
		process^ = {
			path     = util.rz_str_dup(path),
			pid      = pid,
			status   = status,
			runnable = 1,
			pc       = pc,
		}
	}
	return process
}

@(export = #config(WITH_GPL, true))
__r_debug_pid_free :: proc "c" (process: ^Debug_Process) -> rawptr {
	if process != nil {
		util.free(rawptr(process.path))
		util.free(process)
	}
	return nil
}

@(private = "file")
free_process :: proc "c" (process: rawptr) {
	__r_debug_pid_free((^Debug_Process)(process))
}

@(private = "file")
init :: proc "c" (debug: ^Debug, user: ^rawptr) -> c.bool {
	user^ = util.calloc(1, size_of(State))
	return user^ != nil
}

@(private = "file")
fini :: proc "c" (debug: ^Debug, user: rawptr) {
	state := (^State)(user)
	if state != nil {
		util.free(state.data)
		util.free(state)
	}
}

@(private = "file")
select :: proc "c" (debug: ^Debug, pid, tid: c.int) -> c.int {
	connection := get_connection(debug)
	return qnxr_select(connection, pid, tid) if connection != nil else -1
}

@(private = "file")
pids :: proc "c" (debug: ^Debug, pid: c.int) -> ^util.List {
	append_process :: proc "c" (user: rawptr, pid: c.int, name: cstring) {
		util.rz_list_append((^util.List)(user), __r_debug_pid_new(name, pid, PROCESS_STOP, 0))
	}
	connection := get_connection(debug)
	list := util.rz_list_newf(free_process)
	if list == nil {
		return nil
	}
	if pid != 0 {
		append_process(list, pid, "(current)")
	} else if connection != nil {
		qnxr_pidlist(connection, list, append_process)
	}
	return list
}

@(private = "file")
reg_read :: proc "c" (debug: ^Debug, type: c.int, data: [^]u8, size: c.int) -> c.int {
	connection := get_connection(debug)
	if connection == nil {
		return -1
	}
	length := qnxr_read_registers(connection)
	if length <= 0 {
		return -1
	}
	if size < length {
		libc.fprintf(libc.stderr, "debug_qnx_reg_read: small buffer %d vs %d\n", size, length)
	}
	state := (^State)(debug.plugin_data)
	return store_remote_registers(&state.registers, debug, type, &connection.receive, length, data, size)
}

@(private = "file")
reg_write :: proc "c" (debug: ^Debug, type: c.int, data: [^]u8, size: c.int) -> c.int {
	connection := get_connection(debug)
	if connection == nil {
		return -1
	}
	state := (^State)(debug.plugin_data)
	length, bits, ok := prepare_remote_registers(&state.registers, debug, type)
	if !ok {
		return -1
	}
	item: ^reg.Item
	for {
		item = reg.rz_reg_next_diff(debug.reg, type, state.data, length, item, bits)
		if item == nil {
			return 1
		}
		value := reg.rz_reg_get_value(debug.reg, item)
		qnxr_write_reg(connection, item.name, &value, bits / 8)
	}
}

@(private = "file")
map_get :: proc "c" (debug: ^Debug) -> ^util.List {
	return nil
}

@(private = "file")
cont :: proc "c" (debug: ^Debug, pid, tid, signal: c.int) -> c.int {
	connection := get_connection(debug)
	if connection == nil {
		return 0
	}
	qnxr_continue(connection, -1)
	return 1
}

@(private = "file")
step :: proc "c" (debug: ^Debug) -> c.bool {
	connection := get_connection(debug)
	if connection == nil {
		return false
	}
	qnxr_step(connection, -1)
	return true
}

@(private = "file")
wait :: proc "c" (debug: ^Debug, pid: c.int) -> Reason_Type {
	connection := get_connection(debug)
	if connection == nil || ptid_equal(qnxr_wait(connection, pid), null_ptid) != 0 {
		return .None
	}
	debug.reason.signum = connection.signal
	return Reason_Type(connection.notify_type)
}

@(private = "file")
stop :: proc "c" (debug: ^Debug) -> c.int {
	connection := get_connection(debug)
	if connection == nil {
		return 0
	}
	qnxr_stop(connection)
	return 1
}

@(private = "file")
attach :: proc "c" (debug: ^Debug, pid: c.int) -> c.int {
	state := (^State)(debug.plugin_data)
	descriptor := debug.iob.io.descriptor
	debug.swstep = false
	if state == nil {
		return 0
	}
	if descriptor != nil && descriptor.plugin != nil && descriptor.plugin.name != nil && descriptor.data != nil {
		connection := file_data(descriptor)
		if connection == nil {
			libc.fprintf(libc.stderr, "debug_qnx_attach: error: underlying IO descriptor isn't a QNX one\n")
			return 0
		}
		state.fd = descriptor.fd
		state.connection = connection
		arch := util.rz_sys_arch_id(debug.arch)
		if arch == ARCH_X86 || arch == ARCH_ARM {
			bits := rz_analysis_get_bits(debug.analysis)
			if bits != 16 && bits != 32 {
				libc.fprintf(libc.stderr, "Not supported register %s %d profile\n", debug.arch, bits)
				return 0
			}
			qnxr_set_architecture(connection, QNX_X86_32 if arch == ARCH_X86 else QNX_ARM_32)
		}
		if pid != 0 {
			qnxr_attach(connection, pid)
		}
	}
	debug.pid = 0
	return 1
}

@(private = "file")
detach :: proc "c" (debug: ^Debug, pid: c.int) -> c.int {
	state := (^State)(debug.plugin_data)
	if state == nil {
		return 0
	}
	if connection := get_connection(debug); connection != nil {
		qnxr_disconnect(connection)
	}
	util.free(state.data)
	state.registers = {}
	return 1
}

@(private = "file")
X86_PROFILE: cstring : `=PC	eip
=SP	esp
=BP	ebp
=A0	eax
=A1	ebx
=A2	ecx
=A3	edi
gpr	eax	.32	0	0
gpr	ecx	.32	4	0
gpr	edx	.32	8	0
gpr	ebx	.32	12	0
gpr	esp	.32	16	0
gpr	ebp	.32	20	0
gpr	esi	.32	24	0
gpr	edi	.32	28	0
gpr	eip	.32	32	0
gpr	eflags	.32	36	0
seg	cs	.32	40	0
seg	ss	.32	44	0
`

@(private = "file")
ARM_PROFILE: cstring : `=PC	r15
=SP	r14
=A0	r0
=A1	r1
=A2	r2
=A3	r3
gpr	r0	.32	0	0
gpr	r1	.32	4	0
gpr	r2	.32	8	0
gpr	r3	.32	12	0
gpr	r4	.32	16	0
gpr	r5	.32	20	0
gpr	r6	.32	24	0
gpr	r7	.32	28	0
gpr	r8	.32	32	0
gpr	r9	.32	36	0
gpr	r10	.32	40	0
gpr	r11	.32	44	0
gpr	r12	.32	48	0
gpr	sp	.32	52	0
gpr	lr	.32	56	0
gpr	pc	.32	60	0
gpr	r13	.32	52	0
gpr	r14	.32	56	0
gpr	r15	.32	60	0
gpr	cpsr	.96	64	0
mmx	d0	.64	68	0
mmx	d1	.64	76	0
mmx	d2	.64	84	0
mmx	d3	.64	92	0
mmx	d4	.64	100	0
mmx	d5	.64	108	0
mmx	d6	.64	116	0
mmx	d7	.64	124	0
mmx	d8	.64	132	0
mmx	d9	.64	140	0
mmx	d10	.64	148	0
mmx	d11	.64	156	0
mmx	d12	.64	164	0
mmx	d13	.64	172	0
mmx	d14	.64	180	0
mmx	d15	.64	188	0
mmx	d16	.64	196	0
mmx	d17	.64	204	0
mmx	d18	.64	212	0
mmx	d19	.64	220	0
mmx	d20	.64	228	0
mmx	d21	.64	236	0
mmx	d22	.64	244	0
mmx	d23	.64	252	0
mmx	d24	.64	260	0
mmx	d25	.64	268	0
mmx	d26	.64	276	0
mmx	d27	.64	284	0
mmx	d28	.64	292	0
mmx	d29	.64	300	0
mmx	d30	.64	308	0
mmx	d31	.64	316	0
mmx	fpscr	.32	324	0
`

@(private = "file")
reg_profile :: proc "c" (debug: ^Debug) -> cstring {
	arch := util.rz_sys_arch_id(debug.arch)
	bits := rz_analysis_get_bits(debug.analysis)
	if arch == ARCH_X86 {
		return util.rz_str_dup(X86_PROFILE)
	}
	return util.rz_str_dup(ARM_PROFILE) if arch == ARCH_ARM && bits == 32 else nil
}

@(private = "file")
breakpoint :: proc "c" (bp: ^Breakpoint, item: ^Breakpoint_Item, set: c.bool) -> c.int {
	connection := get_connection((^Debug)(bp.user)) if item != nil && bp != nil && bp.user != nil else nil
	if connection == nil {
		return 0
	}
	result: c.int
	if set {
		result = qnxr_set_hwbp(connection, item.addr, "") if item.hw != 0 else qnxr_set_bp(connection, item.addr, "")
	} else {
		result = qnxr_remove_hwbp(connection, item.addr) if item.hw != 0 else qnxr_remove_bp(connection, item.addr)
	}
	return c.int(result == 0)
}

@(export = #config(WITH_GPL, true))
rz_debug_plugin_qnx: Debug_Plugin = {
	name        = "qnx",
	license     = "LGPL3",
	arch        = "x86,arm",
	bits        = BITS_32,
	init        = init,
	fini        = fini,
	step        = step,
	cont        = cont,
	attach      = attach,
	detach      = detach,
	pids        = pids,
	select      = select,
	stop        = stop,
	canstep     = 1,
	wait        = wait,
	map_get     = map_get,
	breakpoint  = breakpoint,
	reg_read    = reg_read,
	reg_write   = reg_write,
	reg_profile = reg_profile,
}
