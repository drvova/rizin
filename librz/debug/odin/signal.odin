// SPDX-FileCopyrightText: 2014-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_debug

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file")
Signal_Name :: struct {
	name:   cstring,
	// A number, or the name of the signal with the same number.
	number: cstring,
}

// The signals of Linux. The order is significant, because a later entry with
// the same number replaces the name of it.
@(private = "file", rodata)
signals := [?]Signal_Name {
	{"SIGHUP", "1"},
	{"SIGINT", "2"},
	{"SIGQUIT", "3"},
	{"SIGILL", "4"},
	{"SIGTRAP", "5"},
	{"SIGABRT", "6"},
	{"SIGBUS", "7"},
	{"SIGFPE", "8"},
	{"SIGKILL", "9"},
	{"SIGUSR1", "10"},
	{"SIGSEGV", "11"},
	{"SIGUSR2", "12"},
	{"SIGPIPE", "13"},
	{"SIGALRM", "14"},
	{"SIGTERM", "15"},
	{"SIGSTKFLT", "16"},
	{"SIGCHLD", "17"},
	{"SIGCONT", "18"},
	{"SIGSTOP", "19"},
	{"SIGTSTP", "20"},
	{"SIGTTIN", "21"},
	{"SIGTTOU", "22"},
	{"SIGURG", "23"},
	{"SIGXCPU", "24"},
	{"SIGXFSZ", "25"},
	{"SIGVTALRM", "26"},
	{"SIGPROF", "27"},
	{"SIGWINCH", "28"},
	{"SIGIO", "29"},
	{"SIGPOLL", "SIGIO"},
	{"SIGLOST", "29"},
	{"SIGPWR", "30"},
	{"SIGSYS", "31"},
	{"SIGRTMIN", "32"},
	{"SIGRTMAX", "NSIG"},
}

@(export)
rz_debug_signal_init :: proc "c" (debug: ^Debug) {
	debug.sgnls = util.sdb_new(nil, "signals", 0)
	for &signal in signals {
		util.sdb_set(debug.sgnls, signal.name, signal.number)
		util.sdb_set(debug.sgnls, signal.number, signal.name)
	}
}

@(export)
rz_debug_signal_send :: proc "c" (debug: ^Debug, signal: c.int) -> c.int {
	return util.rz_sys_kill(debug.pid, signal)
}

// options is a combination of SIGNAL_CONT and SIGNAL_SKIP.
@(export)
rz_debug_signal_setup :: proc "c" (debug: ^Debug, signal, options: c.int) {
	util.sdb_queryf(debug.sgnls, "cfg.%d=%d", signal, options)
}

// Returns the options of rz_debug_signal_setup().
@(export)
rz_debug_signal_what :: proc "c" (debug: ^Debug, signal: c.int) -> c.int {
	key: [32]u8
	libc.snprintf(raw_data(&key), len(key), "cfg.%d", signal)
	return c.int(util.sdb_num_get(debug.sgnls, cstring(raw_data(&key))))
}

@(export)
rz_debug_signal_set :: proc "c" (debug: ^Debug, signal: c.int, addr: u64) -> c.int {
	return 0
}

@(export)
rz_debug_kill_list :: proc "c" (debug: ^Debug) -> ^util.List {
	if debug.cur != nil && debug.cur.kill_list != nil {
		return debug.cur.kill_list(debug)
	}
	return nil
}
