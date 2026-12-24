#+build linux amd64
// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Waits for the threads of the debugged processes and finds out why they stop.
package rz_debug

import "core:c"
import "core:c/libc"
import "core:sys/posix"
import cons "rz:cons/odin"
import reg "rz:reg/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	perror :: proc(prefix: cstring) ---
	rz_bp_get_ending_at :: proc(bp: ^Breakpoint, addr: u64) -> ^Breakpoint_Item ---
	rz_bp_get_index_at :: proc(bp: ^Breakpoint, addr: u64) -> c.int ---
	rz_bp_restore :: proc(bp: ^Breakpoint, set: c.bool) -> c.int ---
	rz_debug_bp_update :: proc(debug: ^Debug) ---
	rz_debug_drx_unset :: proc(debug: ^Debug, index: c.int) -> c.int ---
	rz_debug_reg_get :: proc(debug: ^Debug, name: cstring) -> u64 ---
	rz_debug_reg_sync :: proc(debug: ^Debug, type, write: c.int) -> c.bool ---
	rz_debug_select :: proc(debug: ^Debug, pid, tid: c.int) -> c.bool ---
}

@(private = "file")
Wait_Kind :: enum {
	Exited,
	Signalled,
	Stopped,
	Continued,
}

// What waitpid() reports about a thread.
@(private = "file")
Wait_Status :: struct {
	kind:  Wait_Kind,
	// The exit status or the signal
	value: c.int,
	// One of PTRACE_EVENT_*, 0 for other stops.
	event: c.int,
}

@(private = "file")
decode_status :: proc "contextless" (status: c.int) -> Wait_Status {
	switch low := status & 0x7f; {
	case status == 0xffff:
		return {kind = .Continued}
	case status & 0xff == 0x7f:
		return {.Stopped, status >> 8 & 0xff, status >> 16}
	case low != 0:
		return {.Signalled, low, 0}
	}
	return {.Exited, status >> 8 & 0xff, 0}
}

// How an internal breakpoint reports that a library was loaded or unloaded: its
// data has the value of dbg.libs or dbg.unlibs behind "dbg.".
@(private = "file")
library_reason :: proc "contextless" (debug: ^Debug) -> (reason: Reason_Type, found: bool) {
	if debug.glob_libs == nil && debug.glob_unlibs == nil {
		return
	}
	item := rz_bp_get_ending_at(debug.bp, rz_debug_reg_get(debug, "PC"))
	if item == nil || item.internal == 0 || item.data == nil {
		return
	}
	command := libc.strstr(item.data, "dbg.")
	if command == nil {
		return
	}
	if libc.strncmp(cstring(command), "dbg.unlibs", len("dbg.unlibs")) == 0 {
		return .Exit_Lib, true
	}
	if libc.strncmp(cstring(command), "dbg.libs", len("dbg.libs")) != 0 {
		return
	}
	// The path of the library is the first argument of dlopen() and the second
	// one of the internal functions.
	is_dlopen := libc.strstr(item.data, "sym.imp.dlopen") != nil
	register := reg.rz_reg_get_name(debug.reg, ROLE_A0 if is_dlopen else ROLE_A0 + 1)
	print_name := util.rz_str_newf(";ps@r:%s", register)
	defer util.free(rawptr(print_name))
	// The same breakpoint is hit for each library.
	if !util.rz_str_endswith(item.data, print_name) {
		item.data = cstring(util.rz_str_append(([^]u8)(item.data), print_name))
	}
	return .New_Lib, true
}

@(private = "file")
trap_reason :: proc "contextless" (debug: ^Debug, tid: c.int, info: Signal_Info) -> Reason_Type {
	if reason, found := library_reason(debug); found {
		return reason
	}
	if info.code == TRAP_TRACE {
		return .Step
	}
	debug.reason.type = .Breakpoint
	debug.reason.bp_addr = info.fields.addr
	rz_debug_select(debug, debug.pid, tid)
	debug.tid = tid
	return .Breakpoint
}

// Sets Debug.reason for a thread which a signal has stopped. Returns false if
// its signal is not known.
@(private = "file")
handle_signal :: proc "contextless" (debug: ^Debug, tid: c.int) -> bool {
	info, ok := native_signal_info(debug, tid)
	if !ok {
		if posix.get_errno() == .ESRCH {
			// The thread is already gone.
			debug.reason.type = .Dead
			return true
		}
		util.rz_sys_perror_str("ptrace GETSIGINFO")
		return false
	}
	if info.signo <= 0 {
		return false
	}
	reason := &debug.reason
	reason.type = .Signal
	reason.signum = info.signo
	debug.stopaddr = info.fields.addr
	switch info.code {
	case SI_USER, SI_QUEUE, SI_TKILL:
		reason.sig_source = .External
	case:
		reason.sig_source = .Internal
	}
	signal := posix.Signal(info.signo)
	#partial switch signal {
	case .SIGTRAP:
		reason.type = trap_reason(debug, tid, info)
	case .SIGINT:
		reason.type = .User_Suspended
	case .SIGABRT:
		reason.type = .Abort
	case .SIGSEGV:
		reason.type = .Segfault
	}
	if signal != .SIGTRAP && (signal != .SIGINT || !util.rz_interrupt_is_breaked(debug.intr)) {
		cons.rz_cons_printf(
			debug.cons,
			"[+] SIGNAL %d errno=%d addr=0x%08llx code=%d si_pid=%d ret=%d\n",
			info.signo,
			info.errno,
			info.fields.addr,
			info.code,
			info.fields.pid,
			c.int(0),
		)
	}
	return true
}

// Removes the breakpoints from a new process, which has a copy of those of its
// parent. Without the debugger it would die at the first one.
@(private = "file")
remove_fork_breakpoints :: proc "contextless" (debug: ^Debug) {
	parent_pid, parent_tid := debug.pid, debug.tid
	debug.pid = debug.forked_pid
	debug.tid = debug.forked_pid
	rz_debug_select(debug, debug.forked_pid, debug.forked_pid)

	rz_debug_reg_sync(debug, c.int(reg.Register_Type.Drx), 0)
	node := first_node(debug.bp.bps)
	for item in next_value(&node, ^Breakpoint_Item) {
		rz_debug_drx_unset(debug, rz_bp_get_index_at(debug.bp, item.addr))
	}
	rz_debug_reg_sync(debug, c.int(reg.Register_Type.Drx), 1)

	rz_debug_bp_update(debug)
	rz_bp_restore(debug.bp, false)

	debug.pid = parent_pid
	debug.tid = parent_tid
	rz_debug_select(debug, debug.pid, debug.pid)
	rz_bp_restore(debug.bp, true)
}

// A new thread or process has a pending SIGSTOP. Nothing else works until it has
// received that.
@(private = "file")
wait_for_new_task :: proc "contextless" (tid: c.int) {
	status: c.int
	if posix.waitpid(posix.pid_t(tid), &status, {}) == -1 {
		perror("waitpid")
	}
}

// Handles a PTRACE_EVENT_* of the thread. If must_wait is true, the new task has
// not been waited for. Returns .Unknown for other stops and .Error if ptrace()
// fails.
@(private = "file")
handle_event :: proc "contextless" (debug: ^Debug, tid: c.int, status: Wait_Status, must_wait: bool) -> Reason_Type {
	if status.kind != .Stopped || status.value != c.int(posix.Signal.SIGTRAP) || status.event == 0 {
		return .Unknown
	}
	switch status.event {
	case PTRACE_EVENT_CLONE, PTRACE_EVENT_VFORK, PTRACE_EVENT_FORK, PTRACE_EVENT_EXIT:
	case:
		util.rz_log(#procedure, #file, #line, .Error, nil, "Unknown PTRACE_EVENT encountered: %d\n", status.event)
		return .Unknown
	}
	// The id of the new task or the status of the one that exits
	message: u64
	if native_ptrace(debug, PTRACE_GETEVENTMSG, tid, data = &message) == -1 {
		util.rz_sys_perror_str("ptrace GETEVENTMSG")
		return .Error
	}
	if status.event == PTRACE_EVENT_EXIT {
		is_thread := tid != debug.pid
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"(%d) %s exited with status=0x%llx\n",
			tid,
			cstring("Thread" if is_thread else "Process"),
			message,
		)
		return .Exit_Tid if is_thread else .Exit_Pid
	}

	id := c.int(message)
	if status.event == PTRACE_EVENT_CLONE {
		if must_wait {
			wait_for_new_task(id)
		}
		add_native_thread(debug, id)
		if debug.trace_clone != 0 {
			rz_debug_select(debug, debug.pid, id)
		}
		cons.rz_cons_printf(debug.cons, "(%d) Created thread %d\n", tid, id)
		return .New_Tid
	}
	debug.forked_pid = id
	if must_wait {
		wait_for_new_task(id)
	}
	util.rz_log(#procedure, #file, #line, .Warn, nil, "(%d) Created process %d\n", tid, id)
	if debug.trace_forks == 0 {
		remove_fork_breakpoints(debug)
		if native_ptrace(debug, PTRACE_DETACH, id) == -1 {
			perror("PTRACE_DETACH")
		}
	}
	return .New_Pid
}

// Finds the thread which has created the task and handles its pending event.
@(private = "file")
handle_new_task :: proc "contextless" (debug: ^Debug, new_tid: c.int) -> Reason_Type {
	node := first_node(debug.threads)
	for thread in next_value(&node, ^Debug_Process) {
		if thread.pid == new_tid {
			continue
		}
		info, is_stopped := native_signal_info(debug, thread.pid)
		if !is_stopped || info.signo != c.int(posix.Signal.SIGTRAP) {
			continue
		}
		switch info.code >> 8 {
		case PTRACE_EVENT_CLONE, PTRACE_EVENT_VFORK, PTRACE_EVENT_FORK:
			status: c.int
			tid := posix.waitpid(posix.pid_t(thread.pid), &status, {})
			return handle_event(debug, c.int(tid), decode_status(status), false)
		}
	}
	return .Unknown
}

// Called for ^C during waitpid(). The process has received its own SIGINT if it
// is in the process group of the debugger, that is, if it was not attached.
@(private = "file")
interrupt_wait :: proc "c" (user: rawptr) {
	debug := (^Debug)(user)
	own_group := posix.getpgid(0)
	if own_group == -1 {
		util.rz_sys_perror_str("getpgid")
		return
	}
	group := posix.getpgid(posix.pid_t(debug.pid))
	if group == -1 {
		util.rz_sys_perror_str("getpgid")
		return
	}
	if own_group != group && !native_signal_thread(debug.pid, .SIGINT) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Could not interrupt pid (%d)\n", debug.pid)
	}
}

// Waits for the thread, or for any if continue_all_threads is set, until there
// is a reason to stop. .Unknown means that waitpid() has failed.
@(private = "file")
wait_for_reason :: proc "contextless" (debug: ^Debug, wait_tid: c.int) -> (reason: Reason_Type, tid: c.int) {
	target := c.int(-1) if debug.continue_all_threads else wait_tid
	for {
		status: c.int
		util.rz_interrupt_break_push(debug.intr, interrupt_wait, debug)
		bed := native_sleep_begin(debug)
		result := posix.waitpid(posix.pid_t(target), &status, NATIVE_WAIT_ALL)
		native_sleep_end(debug, bed)
		util.rz_interrupt_break_pop(debug.intr)
		if result == -1 {
			if posix.get_errno() == .EINTR {
				continue
			}
			perror("waitpid")
			return .Unknown, tid
		}
		tid = c.int(result)
		decoded := decode_status(status)
		if reason = handle_event(debug, tid, decoded, true); reason != .Unknown {
			return
		}
		switch decoded.kind {
		case .Exited:
			if tid == debug.main_pid {
				free_native_threads(debug)
				util.rz_log(#procedure, #file, #line, .Warn, nil, "(%d) Process terminated with status %d\n", tid, decoded.value)
				return .Dead, tid
			}
			util.rz_log(#procedure, #file, #line, .Warn, nil, "(%d) Child terminated with status %d\n", tid, decoded.value)
			remove_native_thread(debug, tid)
		case .Signalled:
			util.rz_log(#procedure, #file, #line, .Warn, nil, "child received signal %d\n", decoded.value)
			return .Signal, tid
		case .Continued:
			util.rz_log(#procedure, #file, #line, .Warn, nil, "child continued...\n")
			return .None, tid
		case .Stopped:
			// The stop of a new task can come before the event of the thread that
			// has created it.
			if decoded.value == c.int(posix.Signal.SIGSTOP) && find_native_thread(debug.threads, tid) == nil {
				if reason = handle_new_task(debug, tid); reason != .Unknown {
					return
				}
			}
			if !handle_signal(debug, tid) {
				util.rz_log(#procedure, #file, #line, .Error, nil, "can't handle signals\n")
				return .Error, debug.reason.tid
			}
			if reason = debug.reason.type; reason != .Unknown {
				return
			}
		}
	}
}

// Implements Debug_Plugin.wait.
native_wait :: proc "c" (debug: ^Debug, pid: c.int) -> Reason_Type {
	if pid == -1 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz_debug_native_wait called with pid -1\n")
		return .Error
	}
	debug.reason.type, debug.reason.tid = wait_for_reason(debug, debug.tid)
	return debug.reason.type
}
