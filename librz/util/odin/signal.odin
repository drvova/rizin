// SPDX-FileCopyrightText: 2017-2020 polsha3 <polsha3@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"
import "core:c/libc"
import "core:sys/linux"
import "core:sys/posix"

// Other systems have fewer signals.
when ODIN_OS != .Linux {
	#panic("The names of signals were only ported for Linux")
}

@(private = "file")
Signal_Name :: struct {
	name:   cstring,
	signal: linux.Signal,
}

// The first name is used for a number which has several ones.
@(private = "file", rodata)
signal_names := [?]Signal_Name {
	{"SIGINT", .SIGINT},
	{"SIGILL", .SIGILL},
	{"SIGABRT", .SIGABRT},
	{"SIGFPE", .SIGFPE},
	{"SIGSEGV", .SIGSEGV},
	{"SIGTERM", .SIGTERM},
	{"SIGSTKFLT", .SIGSTKFLT},
	{"SIGWINCH", .SIGWINCH},
	{"SIGIO", .SIGIO},
	{"SIGPWR", .SIGPWR},
	{"SIGPOLL", .SIGPOLL},
	{"SIGHUP", .SIGHUP},
	{"SIGQUIT", .SIGQUIT},
	{"SIGTRAP", .SIGTRAP},
	{"SIGBUS", .SIGBUS},
	{"SIGKILL", .SIGKILL},
	{"SIGUSR1", .SIGUSR1},
	{"SIGUSR2", .SIGUSR2},
	{"SIGPIPE", .SIGPIPE},
	{"SIGALRM", .SIGALRM},
	{"SIGCHLD", .SIGCHLD},
	{"SIGCONT", .SIGCONT},
	{"SIGSTOP", .SIGSTOP},
	{"SIGTSTP", .SIGTSTP},
	{"SIGTTIN", .SIGTTIN},
	{"SIGTTOU", .SIGTTOU},
	{"SIGURG", .SIGURG},
	{"SIGXCPU", .SIGXCPU},
	{"SIGXFSZ", .SIGXFSZ},
	{"SIGVTALRM", .SIGVTALRM},
	{"SIGPROF", .SIGPROF},
	{"SIGSYS", .SIGSYS},
}

// Returns the number at the start of text if it is not the name of a signal.
@(export)
rz_signal_from_string :: proc "c" (text: cstring) -> c.int {
	for entry in signal_names {
		if strcmp(text, entry.name) == 0 {
			return c.int(entry.signal)
		}
	}
	return libc.atoi(text)
}

// Returns nil if there is no signal with this number.
@(export)
rz_signal_to_string :: proc "c" (code: c.int) -> cstring {
	for entry in signal_names {
		if c.int(entry.signal) == code {
			return entry.name
		}
	}
	return nil
}

// Change the signal mask of the current thread.
@(export)
rz_signal_sigmask :: proc "c" (how: c.int, new_mask, old_mask: ^posix.sigset_t) {
	posix.pthread_sigmask(posix.Sig(how), new_mask, old_mask)
}
