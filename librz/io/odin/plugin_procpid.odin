// SPDX-FileCopyrightText: 2010-2016 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The memory of a process through /proc, "procpid://1234".
package rz_io

import "core:c"
import "core:c/libc"
import "core:sys/posix"
import util "rz:util/odin"

when ODIN_OS != .Linux {
	#panic("/proc/<pid>/mem only exists on Linux")
}

@(private = "file", default_calling_convention = "c")
foreign _ {
	ptrace :: proc(request: c.int, #c_vararg args: ..any) -> c.long ---
	rz_io_desc_new :: proc(io: ^Io, plugin: ^Plugin, uri: cstring, perm: c.int, data: rawptr) -> ^Descriptor ---
}

@(private = "file")
SCHEME :: "procpid://"

@(private = "file")
Process :: struct {
	file: posix.FD,
	pid:  c.int,
}

@(private = "file")
check :: proc "c" (io: ^Io, uri: cstring, many: c.bool) -> c.bool {
	return c.bool(has_scheme(uri, SCHEME))
}

@(private = "file")
open :: proc "c" (io: ^Io, uri: cstring, perm, mode: c.int) -> ^Descriptor {
	if !has_scheme(uri, SCHEME) {
		return nil
	}
	path: [64]u8
	pid := libc.atoi(after_scheme(uri, SCHEME))
	util.snprintf(raw_data(&path), size_of(path), "/proc/%d/mem", pid)
	file := posix.FD(util.rz_sys_open(cstring(raw_data(&path)), transmute(c.int)posix.O_Flags{.RDWR}, 0))
	if file == -1 {
		libc.fprintf(libc.stderr, "Cannot open /proc/%d/mem of already attached process\n", pid)
		ptrace(PTRACE_DETACH, pid, rawptr(nil), rawptr(nil))
		return nil
	}
	process := (^Process)(util.malloc(size_of(Process)))
	if process == nil {
		posix.close(file)
		return nil
	}
	process^ = {file, pid}
	descriptor := rz_io_desc_new(io, &rz_io_plugin_procpid, uri, perm, process)
	if descriptor == nil {
		posix.close(file)
		util.free(process)
		return nil
	}
	descriptor.name = cstring(util.rz_sys_pid_to_path(pid))
	return descriptor
}

@(private = "file")
read :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	process := (^Process)(descriptor.data)
	util.memset(data, 0xff, length)
	if posix.lseek(process.file, posix.off_t(io.offset), .SET) < 0 {
		return -1
	}
	return c.int(posix.read(process.file, data, c.size_t(c.int(length))))
}

@(private = "file")
write :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	process := (^Process)(descriptor.data)
	if posix.lseek(process.file, posix.off_t(io.offset), .SET) < 0 {
		return -1
	}
	return c.int(posix.write(process.file, data, c.size_t(c.int(length))))
}

@(private = "file")
close :: proc "c" (descriptor: ^Descriptor) -> c.int {
	process := (^Process)(descriptor.data)
	if process == nil {
		return -1
	}
	// The process is only attached if somebody else did it.
	ptrace(PTRACE_DETACH, process.pid, rawptr(nil), rawptr(nil))
	posix.close(process.file)
	util.free(process)
	descriptor.data = nil
	return 0
}

@(private = "file")
system :: proc "c" (io: ^Io, descriptor: ^Descriptor, command: cstring) -> cstring {
	process := (^Process)(descriptor.data)
	if !has_scheme(command, "pid") {
		libc.fprintf(libc.stderr, "Try: 'R! pid'\n")
		return nil
	}
	if pid := libc.atoi(after_scheme(command, "pid")); pid > 0 {
		process.pid = pid
	}
	io.cb_printf(io.cb_printf_user, "%d\n", process.pid)
	return nil
}

@(export)
rz_io_plugin_procpid: Plugin = {
	name    = "procpid",
	desc    = "Open /proc/[pid]/mem io",
	license = "LGPL3",
	uris    = "procpid://",
	open    = open,
	close   = close,
	read    = read,
	check   = check,
	lseek   = seek_process_memory,
	system  = system,
	write   = write,
}
