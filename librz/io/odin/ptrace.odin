// SPDX-FileCopyrightText: 2008-2019 condret <condr3t@protonmail.com>
// SPDX-FileCopyrightText: 2008-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2019 alvaro_fe <alvaro.felipe91@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_io

// Which imports are used depends on the configuration.
@(require) import "core:c"
@(require) import "core:c/libc"
@(require) import util "rz:util/odin"

when HAVE_PTRACE && USE_PTRACE_WRAP {
	// From subprojects/ptrace-wrap
	@(private = "file", default_calling_convention = "c")
	foreign {
		ptrace_wrap_instance_start :: proc(instance: ^Ptrace_Wrap) -> c.int ---
		ptrace_wrap_instance_stop :: proc(instance: ^Ptrace_Wrap) ---
		ptrace_wrap :: proc(instance: ^Ptrace_Wrap, request: Ptrace_Request, pid: c.int, addr: rawptr, data: Ptrace_Data) -> c.long ---
		ptrace_wrap_fork :: proc(instance: ^Ptrace_Wrap, child: proc "c" (user: rawptr), user: rawptr) -> c.int ---
		ptrace_wrap_func :: proc(instance: ^Ptrace_Wrap, func: Ptrace_Func, user: rawptr) -> rawptr ---
	}

	// Linux only accepts the ptrace calls of the thread which is attached to the
	// process, so a single thread makes all of them. Starts it if necessary.
	@(private = "file")
	acquire_ptrace_wrap :: proc "contextless" (io: ^Io) -> ^Ptrace_Wrap {
		if io.ptrace_wrap != nil {
			return io.ptrace_wrap
		}
		instance := (^Ptrace_Wrap)(util.malloc(size_of(Ptrace_Wrap)))
		if instance == nil {
			return nil
		}
		if ptrace_wrap_instance_start(instance) < 0 {
			util.free(instance)
			return nil
		}
		io.ptrace_wrap = instance
		return instance
	}

	release_ptrace_wrap :: proc "contextless" (io: ^Io) {
		if io.ptrace_wrap != nil {
			ptrace_wrap_instance_stop(io.ptrace_wrap)
			util.free(io.ptrace_wrap)
		}
	}

	// Returns -1 with errno 0 if the thread can't be started, like
	// rz_io_ptrace_fork().
	@(export)
	rz_io_ptrace :: proc "c" (io: ^Io, request: Ptrace_Request, pid: c.int, addr: rawptr, data: Ptrace_Data) -> c.long {
		instance := acquire_ptrace_wrap(io)
		if instance == nil {
			libc.errno()^ = 0
			return -1
		}
		return ptrace_wrap(instance, request, pid, addr, data)
	}

	// Forks in the thread which makes the ptrace calls. The child process calls
	// child.
	@(export)
	rz_io_ptrace_fork :: proc "c" (io: ^Io, child: proc "c" (user: rawptr), user: rawptr) -> c.int {
		instance := acquire_ptrace_wrap(io)
		if instance == nil {
			libc.errno()^ = 0
			return -1
		}
		return ptrace_wrap_fork(instance, child, user)
	}

	// Calls func in the thread which makes the ptrace calls.
	@(export)
	rz_io_ptrace_func :: proc "c" (io: ^Io, func: Ptrace_Func, user: rawptr) -> rawptr {
		instance := acquire_ptrace_wrap(io)
		return ptrace_wrap_func(instance, func, user) if instance != nil else func(user)
	}
} else when HAVE_PTRACE {
	@(private = "file", default_calling_convention = "c")
	foreign {
		ptrace :: proc(request: Ptrace_Request, #c_vararg args: ..any) -> c.long ---
	}

	@(export)
	rz_io_ptrace :: proc "c" (io: ^Io, request: Ptrace_Request, pid: c.int, addr: rawptr, data: Ptrace_Data) -> c.long {
		return ptrace(request, pid, addr, data)
	}

	@(export)
	rz_io_ptrace_fork :: proc "c" (io: ^Io, child: proc "c" (user: rawptr), user: rawptr) -> c.int {
		pid := util.rz_sys_fork()
		if pid == 0 {
			child(user)
		}
		return pid
	}

	@(export)
	rz_io_ptrace_func :: proc "c" (io: ^Io, func: Ptrace_Func, user: rawptr) -> rawptr {
		return func(user)
	}
}
