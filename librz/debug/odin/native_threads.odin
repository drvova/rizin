#+build linux amd64
// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Attaches to the threads of a process and lists threads and processes.
package rz_debug

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import "core:sys/linux"
import "core:sys/posix"
import reg "rz:reg/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	perror :: proc(prefix: cstring) ---
	rz_debug_map_sync :: proc(debug: ^Debug) -> c.bool ---
	rz_debug_pid_new :: proc(path: cstring, pid, uid: c.int, status: i8, pc: u64) -> ^Debug_Process ---
	rz_debug_reg_get :: proc(debug: ^Debug, name: cstring) -> u64 ---
	rz_debug_reg_sync :: proc(debug: ^Debug, type, write: c.int) -> c.bool ---
	rz_debug_select :: proc(debug: ^Debug, pid, tid: c.int) -> c.bool ---
	usleep :: proc(microseconds: c.uint) -> c.int ---
}

// How long to wait before the options of a thread that runs are set again.
@(private = "file")
OPTIONS_RETRY_MICROSECONDS :: 1000

// The last id to try if /proc hides the threads.
@(private = "file")
MAX_PID :: 99999

find_native_thread :: proc "contextless" (threads: ^util.List, tid: c.int) -> ^util.List_Node {
	for node := first_node(threads); node != nil; node = node.next {
		if (^Debug_Process)(node.val).pid == tid {
			return node
		}
	}
	return nil
}

free_native_threads :: proc "contextless" (debug: ^Debug) {
	util.rz_list_free(debug.threads)
	debug.threads = nil
}

// A thread that is dead, a zombie or traced by someone else can't be controlled.
@(private = "file")
is_traced_by_debugger :: proc "contextless" (tid: c.int) -> bool {
	buffer: [1024]u8
	status, ok := read_process_file(tid, "status", buffer[:])
	if !ok {
		return false
	}
	state, _ := status_field(status, "State:")
	if len(state) > 0 && (state[0] == 'Z' || state[0] == 'X') {
		return false
	}
	if _, found := status_field(status, "TracerPid:"); !found {
		return true
	}
	// Any thread of the debugger can be the tracer.
	tracer := status_number(status, "TracerPid:")
	path: [64]u8
	libc.snprintf(raw_data(&path), len(path), "/proc/self/task/%d", tracer)
	return tracer > 0 && bool(util.rz_file_is_directory(cstring(raw_data(&path))))
}

// Sets the events that stop the thread. This waits until the thread is stopped.
// Returns false if the debugger does not trace it or if it is dead.
native_set_options :: proc "contextless" (debug: ^Debug, tid: c.int) -> bool {
	options: uintptr = PTRACE_OPTION_FORK | PTRACE_OPTION_VFORK | PTRACE_OPTION_CLONE | PTRACE_OPTION_SYSGOOD
	if debug.trace_forks != 0 {
		options |= PTRACE_OPTION_VFORK_DONE
	}
	if debug.trace_execs != 0 {
		options |= PTRACE_OPTION_EXEC
	}
	if debug.trace_aftersyscall != 0 {
		options |= PTRACE_OPTION_EXIT
	}
	for native_ptrace(debug, PTRACE_SETOPTIONS, tid, data = rawptr(options)) == -1 {
		if !is_traced_by_debugger(tid) {
			return false
		}
		bed := native_sleep_begin(debug)
		usleep(OPTIONS_RETRY_MICROSECONDS)
		native_sleep_end(debug, bed)
	}
	return true
}

// Mirrors rz_interrupt_sleep_begin() and rz_interrupt_sleep_end(): other
// threads may use the core between the two calls.
native_sleep_begin :: proc "contextless" (debug: ^Debug) -> rawptr {
	interrupt := debug.intr
	if interrupt == nil || interrupt.sleep_begin == nil {
		return nil
	}
	return interrupt.sleep_begin(interrupt.user)
}

native_sleep_end :: proc "contextless" (debug: ^Debug, bed: rawptr) {
	interrupt := debug.intr
	if interrupt != nil && interrupt.sleep_end != nil {
		interrupt.sleep_end(interrupt.user, bed)
	}
}

native_signal_thread :: proc "contextless" (tid: c.int, signal: posix.Signal) -> bool {
	result := int(intrinsics.syscall(linux.SYS_tkill, uintptr(tid), uintptr(signal)))
	if result < 0 {
		posix.set_errno(posix.Errno(-result))
		perror("tkill")
		return false
	}
	return true
}

@(private = "file")
stop_thread :: proc "contextless" (debug: ^Debug, tid: c.int) -> bool {
	if _, is_stopped := native_signal_info(debug, tid); is_stopped {
		return true
	}
	if !native_signal_thread(tid, .SIGSTOP) {
		return false
	}
	status: c.int
	result := posix.waitpid(posix.pid_t(tid), &status, {})
	if result == -1 {
		perror("waitpid")
	}
	return c.int(result) == tid
}

// Stops all threads except for one. Returns whether all of them have stopped.
native_stop_threads :: proc "contextless" (debug: ^Debug, except: c.int) -> bool {
	is_stopped := true
	node := first_node(debug.threads)
	for thread in next_value(&node, ^Debug_Process) {
		if thread.pid != 0 && thread.pid != except && !stop_thread(debug, thread.pid) {
			is_stopped = false
		}
	}
	return is_stopped
}

@(private = "file")
attach_thread :: proc "contextless" (debug: ^Debug, tid: c.int) -> bool {
	if tid < 0 {
		return false
	}
	// PTRACE_ATTACH fails for a process which has started with PTRACE_TRACEME.
	if _, is_attached := native_signal_info(debug, tid); !is_attached {
		if native_ptrace(debug, PTRACE_ATTACH, tid) == -1 {
			perror("ptrace (PT_ATTACH)")
			return false
		}
		// Nothing else works until it has received the SIGSTOP of PTRACE_ATTACH.
		// A second one could stop the thread again when it continues.
		status: c.int
		if posix.waitpid(posix.pid_t(tid), &status, NATIVE_WAIT_ALL) == -1 {
			perror("waitpid")
			util.rz_log(#procedure, #file, #line, .Error, nil, "Could not stop pid (%d)\n", tid)
			return false
		}
	}
	if !native_set_options(debug, tid) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "failed set_options on %d\n", tid)
		return false
	}
	return true
}

// Selects a thread for the registers, without rz_debug_select().
@(private = "file")
switch_thread :: proc "contextless" (debug: ^Debug, tid: c.int) {
	attach_thread(debug, tid)
	debug.tid = tid
	rz_debug_reg_sync(debug, c.int(reg.Register_Type.Gpr), 0)
}

// Implements Debug_Plugin.attach. The first call attaches to all threads of the
// process, later ones to a single thread.
native_attach :: proc "c" (debug: ^Debug, pid: c.int) -> c.int {
	if debug.threads == nil {
		debug.threads = rz_debug_native_threads(debug, pid)
		debug.main_pid = pid
	} else if find_native_thread(debug.threads, pid) == nil {
		attach_thread(debug, pid)
	}
	return pid
}

// Implements Debug_Plugin.detach.
native_detach :: proc "c" (debug: ^Debug, pid: c.int) -> c.int {
	return c.int(native_ptrace(debug, PTRACE_DETACH, pid))
}

@(private = "file")
detach_all :: proc "contextless" (debug: ^Debug) {
	node := first_node(debug.threads)
	for thread in next_value(&node, ^Debug_Process) {
		if thread.pid != debug.main_pid && native_ptrace(debug, PTRACE_DETACH, thread.pid) == -1 {
			perror("PTRACE_DETACH")
		}
	}
	if native_ptrace(debug, PTRACE_DETACH, debug.main_pid) == -1 {
		perror("PTRACE_DETACH")
	}
}

// Implements Debug_Plugin.select.
native_select :: proc "c" (debug: ^Debug, pid, tid: c.int) -> c.int {
	if debug.pid != -1 && debug.pid != pid {
		return c.int(linux_attach_new_process(debug, pid))
	}
	return c.int(native_attach(debug, tid) != 0)
}

// Detaches from the current process and attaches to another one.
// rz_debug_continue_kill() finds this at run time by its name.
@(export)
linux_attach_new_process :: proc "c" (debug: ^Debug, pid: c.int) -> c.bool {
	detach_all(debug)
	free_native_threads(debug)
	// native_attach() returns to the selected thread and attaches to it.
	debug.pid = pid
	debug.tid = pid
	if native_attach(debug, pid) == 0 {
		return false
	}
	rz_debug_select(debug, pid, pid)
	return true
}

add_native_thread :: proc "contextless" (debug: ^Debug, tid: c.int) {
	buffer: [1024]u8
	thread: ^Debug_Process
	if status, ok := read_process_file(tid, "status", buffer[:]); ok {
		thread = new_native_process(status, nil, tid)
	} else {
		thread = rz_debug_pid_new("new_path", tid, c.int(posix.getuid()), PROCESS_STOP, 0)
	}
	native_set_options(debug, tid)
	util.rz_list_append(debug.threads, thread)
	debug.n_threads += 1
}

remove_native_thread :: proc "contextless" (debug: ^Debug, tid: c.int) {
	if node := find_native_thread(debug.threads, tid); node != nil {
		util.rz_list_delete(debug.threads, node)
		debug.n_threads -= 1
	}
}

// Attaches to the thread and creates its entry.
@(private = "file")
inspect_thread :: proc "contextless" (debug: ^Debug, tid, uid: c.int) -> ^Debug_Process {
	if debug.tid != tid {
		attach_thread(debug, tid)
		debug.tid = tid
	}
	rz_debug_reg_sync(debug, c.int(reg.Register_Type.Gpr), 0)
	pc := rz_debug_reg_get(debug, "PC")
	tls := get_linux_tls_val(debug, tid)
	buffer: [PROCESS_FILE_SIZE]u8 = ---
	thread: ^Debug_Process
	if status, ok := read_process_file(tid, "status", buffer[:]); ok {
		thread = new_native_process(status, nil, tid)
	} else {
		thread = rz_debug_pid_new(nil, tid, uid, PROCESS_STOP, 0)
	}
	if thread != nil {
		thread.pc = pc
		thread.tls = tls
	}
	return thread
}

// Whether the thread belongs to another process. uid is the user it runs as.
@(private = "file")
read_thread_group :: proc "contextless" (tid: c.int) -> (group, uid: c.int, found: bool) {
	buffer: [PROCESS_FILE_SIZE]u8 = ---
	status, _ := read_process_file(tid, "status", buffer[:])
	if _, found = status_field(status, "Tgid:"); found {
		group = status_number(status, "Tgid:")
	}
	return group, status_number(status, "Uid:"), found
}

// Some systems have no /proc/<pid>/task, so this tries all ids. It does not
// attach to the threads.
@(private = "file")
find_hidden_threads :: proc "contextless" (pid: c.int, threads: ^util.List) {
	unnamed := c.int(0)
	for tid in pid ..< c.int(MAX_PID) {
		group, uid, found := read_thread_group(tid)
		if !found || group != pid {
			continue
		}
		buffer: [PROCESS_FILE_SIZE]u8 = ---
		if name, ok := read_process_file(tid, "comm", buffer[:]); ok {
			buffer[len(name)] = 0
		} else {
			libc.snprintf(raw_data(&buffer), len(buffer), "thread_%d", unnamed)
			unnamed += 1
		}
		if thread := rz_debug_pid_new(cstring(raw_data(&buffer)), tid, uid, PROCESS_STOP, 0); thread != nil {
			util.rz_list_append(threads, thread)
		}
	}
}

// Implements Debug_Plugin.threads. Attaches to all threads of the process, but
// selects the current one at the end. The list is empty without the debugger.
@(export)
rz_debug_native_threads :: proc "c" (debug: ^Debug, pid: c.int) -> ^util.List {
	if !DEBUGGER {
		return util.rz_list_new()
	}
	if pid == 0 {
		return nil
	}
	path: [64]u8
	libc.snprintf(raw_data(&path), len(path), "/proc/%d/task", pid)
	has_tasks := util.rz_file_is_directory(cstring(raw_data(&path)))
	directory: posix.DIR
	if has_tasks {
		directory = posix.opendir(cstring(raw_data(&path)))
		if directory == nil {
			util.rz_sys_perror_str("opendir /proc/x/task")
			return nil
		}
	}
	defer if directory != nil {
		posix.closedir(directory)
	}
	threads := util.rz_list_newf(free_native_process)
	if threads == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot create list\n")
		return nil
	}
	if !has_tasks {
		find_hidden_threads(pid, threads)
		return threads
	}
	selected_tid := debug.tid
	rz_debug_map_sync(debug)
	for entry := posix.readdir(directory); entry != nil; entry = posix.readdir(directory) {
		if entry.d_name[0] == '.' {
			continue
		}
		tid := native_entry_id(entry)
		group, uid, found := read_thread_group(tid)
		if found && group != pid {
			continue
		}
		if thread := inspect_thread(debug, tid, uid); thread != nil {
			util.rz_list_append(threads, thread)
		}
	}
	debug.n_threads = c.int(threads.length)
	switch_thread(debug, selected_tid)
	return threads
}

// Returns the address of the thread-local storage of a thread. Another thread
// than the current one is selected for that, but only until the end.
@(export)
get_linux_tls_val :: proc "c" (debug: ^Debug, tid: c.int) -> u64 {
	if !util.precondition(debug != nil) {
		return 0
	}
	selected_tid := debug.tid
	if selected_tid != tid {
		switch_thread(debug, tid)
	}
	tls: u64
	item := reg.rz_reg_get(debug.reg, "fs", c.int(reg.Register_Type.Any))
	if item != nil {
		tls = reg.rz_reg_get_value(debug.reg, item)
	} else if debug.arch != nil && debug.arch == "x86" {
		// The profile of 32-bit processes has no such register.
		registers: User_Registers
		if native_ptrace(debug, PTRACE_GETREGS, debug.tid, data = &registers) != -1 {
			tls = registers.gs_base
		}
	}
	if selected_tid != tid {
		switch_thread(debug, selected_tid)
	}
	return tls
}

@(export)
rz_debug_get_tls :: proc "c" (debug: ^Debug, tid: c.int) -> u64 {
	if !DEBUGGER {
		return 0
	}
	if !util.precondition(debug != nil) {
		return 0
	}
	return get_linux_tls_val(debug, tid)
}
