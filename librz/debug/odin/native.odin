#+build linux amd64
// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The native debugger of Linux for x86-64, which uses ptrace(). It depends on the
// CPU, so nothing outside of the native_*.odin files refers to these procedures.
package rz_debug

import "core:c"
import "core:sys/posix"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	perror :: proc(prefix: cstring) ---
}

@(private = "file")
descriptor_plugin :: Debug_Descriptor_Plugin {
	open = open_descriptor,
	list = native_descriptors,
}

@(private = "file")
open_descriptor :: proc "c" (path: cstring) -> c.int {
	return 0
}

@(private = "file")
init :: proc "c" (debug: ^Debug, user: ^rawptr) -> c.bool {
	debug.cur.desc = descriptor_plugin
	return true
}

@(private = "file")
fini :: proc "c" (debug: ^Debug, user: rawptr) {
	util.free(user)
}

@(private = "file")
step :: proc "c" (debug: ^Debug) -> c.bool {
	if native_ptrace(debug, PTRACE_SINGLESTEP, debug.tid, data = rawptr(uintptr(debug.step_signum))) == -1 {
		perror("native-singlestep")
		return false
	}
	debug.step_signum = 0
	return true
}

@(private = "file")
continue_until_syscall :: proc "c" (debug: ^Debug, pid, number: c.int) -> c.int {
	if !native_set_options(debug, pid) {
		return -1
	}
	return c.int(native_ptrace(debug, PTRACE_SYSCALL, pid))
}

@(private = "file")
stop :: proc "c" (debug: ^Debug) -> c.int {
	return c.int(native_stop_threads(debug, debug.reason.tid))
}

@(private = "file")
interrupt_process :: proc "c" (user: rawptr) {
	debug := (^Debug)(user)
	rz_debug_kill(debug, debug.pid, debug.tid, c.int(posix.Signal.SIGINT))
	util.rz_interrupt_break_pop(debug.intr)
}

// signal is -1 for the one that has stopped the thread. Only that thread gets it
// if all threads continue.
@(private = "file")
cont :: proc "c" (debug: ^Debug, pid, tid, signal: c.int) -> c.int {
	if debug.consbreak {
		util.rz_interrupt_break_push(debug.intr, interrupt_process, debug)
	}
	delivered := rawptr(uintptr(debug.reason.signum if signal == -1 else signal))
	if debug.continue_all_threads && debug.n_threads != 0 && debug.threads != nil {
		node := first_node(debug.threads)
		for thread in next_value(&node, ^Debug_Process) {
			if native_ptrace(debug, PTRACE_CONT, thread.pid, data = delivered if thread.pid == tid else nil) != 0 {
				util.rz_log(#procedure, #file, #line, .Error, nil, "(%d) is running or dead.\n", thread.pid)
			}
		}
		return tid
	}
	if native_ptrace(debug, PTRACE_CONT, tid, data = delivered) != 0 {
		util.rz_sys_perror_str("PTRACE_CONT")
	}
	return tid
}

// pid 0 is the current process. A process which the debugger may not send a
// signal to counts as a success.
@(private = "file")
kill :: proc "c" (debug: ^Debug, pid, tid, signal: c.int) -> c.bool {
	if signal == c.int(posix.Signal.SIGKILL) {
		free_native_threads(debug)
	}
	result := util.rz_sys_kill(debug.pid if pid == 0 else pid, signal)
	return result != -1 || posix.get_errno() == .EPERM
}

@(private = "file")
generate_core :: proc "c" (debug: ^Debug, path: cstring, destination: ^util.Buffer) -> c.bool {
	return c.bool(write_native_core(debug, destination))
}

@(export = DEBUGGER)
rz_debug_plugin_native: Debug_Plugin = {
	name        = "native",
	license     = "LGPL3",
	bits        = BITS_32 | BITS_64,
	arch        = "x86",
	canstep     = 1,
	init        = init,
	fini        = fini,
	step        = step,
	cont        = cont,
	stop        = stop,
	contsc      = continue_until_syscall,
	attach      = native_attach,
	detach      = native_detach,
	select      = native_select,
	pids        = native_processes,
	threads     = rz_debug_native_threads,
	wait        = native_wait,
	kill        = kill,
	frames      = native_frames,
	reg_profile = native_register_profile,
	reg_read    = native_read_registers,
	info        = native_info,
	reg_write   = native_write_registers,
	map_alloc   = native_map_alloc,
	map_dealloc = native_map_dealloc,
	map_get     = native_maps,
	modules_get = native_modules,
	map_protect = native_map_protect,
	breakpoint  = native_breakpoint,
	drx         = native_drx,
	gcore       = generate_core,
}
