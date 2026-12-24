// SPDX-FileCopyrightText: 2009-2017 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_debug

import "core:c"
import util "rz:util/odin"

@(export)
rz_debug_pid_new :: proc "c" (path: cstring, pid, uid: c.int, status: i8, pc: u64) -> ^Debug_Process {
	process := (^Debug_Process)(util.calloc(1, size_of(Debug_Process)))
	if process == nil {
		return nil
	}
	process.path = util.rz_str_dup(path)
	process.pid = pid
	process.uid = uid
	process.status = status
	process.runnable = 1
	process.pc = pc
	return process
}

// Returns nil.
@(export)
rz_debug_pid_free :: proc "c" (process: ^Debug_Process) -> ^Debug_Process {
	util.free(rawptr(process.path))
	util.free(process)
	return nil
}

// Returns an owned list of ^Debug_Process, or nil.
@(export)
rz_debug_pids :: proc "c" (debug: ^Debug, pid: c.int) -> ^util.List {
	if debug != nil && debug.cur != nil && debug.cur.pids != nil {
		return debug.cur.pids(debug, pid)
	}
	return nil
}

@(export)
rz_debug_pid_parent :: proc "c" (process: ^Debug_Process) -> c.int {
	return 0
}

@(export)
rz_debug_pid_set_state :: proc "c" (debug: ^Debug, status: c.int) -> c.int {
	return 1
}

@(export)
rz_debug_pid_get_status :: proc "c" (debug: ^Debug, pid: c.int) -> ^Debug_Process {
	return nil
}

@(private = "file")
compare_thread :: proc "c" (tid, thread, user: rawptr) -> c.int {
	found := thread != nil && (^Debug_Process)(thread).pid == (^c.int)(tid)^
	return 0 if found else 1
}

// Returns a borrowed element of a list of ^Debug_Process.
@(export)
rz_debug_get_thread :: proc "c" (threads: ^util.List, tid: c.int) -> ^Debug_Process {
	if threads == nil {
		return nil
	}
	tid := tid
	node := util.rz_list_find(threads, &tid, compare_thread, nil)
	return (^Debug_Process)(node.val) if node != nil else nil
}

@(export)
rz_debug_switch_to_first_thread :: proc "c" (debug: ^Debug) {
	if !util.precondition(debug != nil) {
		return
	}
	threads := rz_debug_pids(debug, debug.pid)
	if node := first_node(threads); node != nil {
		rz_debug_select(debug, debug.pid, (^Debug_Process)(node.val).pid)
	}
	util.rz_list_free(threads)
}
