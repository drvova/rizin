// SPDX-FileCopyrightText: 2008-2017 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The memory of a process through ptrace(), "ptrace://1234" or "attach://1234".
// All calls use rz_io_ptrace(), because only the thread which has attached to a
// process may access it.
package rz_io

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import "core:sys/posix"
import util "rz:util/odin"

when ODIN_OS != .Linux {
	#panic("the ptrace plugin was only ported for Linux")
}

// Mirrors enum __ptrace_request in sys/ptrace.h.
PTRACE_TRACEME :: 0
PTRACE_PEEKTEXT :: 1
PTRACE_POKEDATA :: 5
PTRACE_ATTACH :: 16
PTRACE_DETACH :: 17
PTRACE_GETSIGINFO :: 0x4202

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_io_desc_new :: proc(io: ^Io, plugin: ^Plugin, uri: cstring, perm: c.int, data: rawptr) -> ^Descriptor ---
	rz_io_ptrace :: proc(io: ^Io, request: Ptrace_Request, pid: c.int, addr: rawptr, data: Ptrace_Data) -> c.long ---
}

// Mirrors RzIOPtrace, whose start debug plugins may read. fd is always -1:
// /proc/<pid>/mem sometimes reads ff instead of the memory.
@(private = "file")
Process :: struct {
	pid:         c.int,
	tid:         c.int,
	fd:          c.int,
	previous_id: c.int,
}

// What a single request transfers
@(private = "file")
Word :: uint

// How many bytes a read requests at once
@(private = "file")
READ_SIZE :: 4

// The pages of all systems have at least this size.
@(private = "file")
MIN_PAGE_SIZE :: 0x1000

@(private = "file")
peek :: #force_inline proc "contextless" (io: ^Io, pid: c.int, addr: u64) -> (word: Word, ok: bool) {
	libc.errno()^ = 0
	word = Word(rz_io_ptrace(io, PTRACE_PEEKTEXT, pid, rawptr(uintptr(addr)), nil))
	return word, libc.errno()^ == 0
}

@(private = "file")
poke :: #force_inline proc "contextless" (io: ^Io, pid: c.int, addr: u64, word: Word) -> bool {
	return rz_io_ptrace(io, PTRACE_POKEDATA, pid, rawptr(uintptr(addr)), rawptr(uintptr(word))) == 0
}

// Reads the word which contains size bytes at addr, and returns their offset in
// it. A word can't be read if its end is not mapped, even if these bytes are.
// Then it is the one which ends behind them.
@(private = "file")
read_word :: #force_inline proc "contextless" (
	io: ^Io,
	pid: c.int,
	addr: u64,
	size: int,
) -> (
	word: Word,
	offset: int,
	ok: bool,
) {
	word, ok = peek(io, pid, addr)
	if intrinsics.expect(ok, true) {
		return
	}
	shift := size_of(Word) - size
	crosses_page := addr % MIN_PAGE_SIZE + size_of(Word) > MIN_PAGE_SIZE
	if shift == 0 || addr < u64(shift) || !crosses_page {
		return
	}
	word, ok = peek(io, pid, addr - u64(shift))
	return word, shift if ok else 0, ok
}

// Hot path of the debugger, where the system calls take nearly all of the time.
// Bytes which can't be read are ff, because their word is -1.
@(private = "file")
read :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	if descriptor == nil || descriptor.data == nil {
		return -1
	}
	size := int(c.int(length))
	if size < 1 || io.offset == max(u64) {
		util.memset(data, 0xff, length)
		return -1
	}
	pid := (^Process)(descriptor.data).pid
	for done := 0; done < size; done += READ_SIZE {
		count := min(size - done, READ_SIZE)
		word, offset, _ := read_word(io, pid, io.offset + u64(done), count)
		intrinsics.mem_copy_non_overlapping(data[done:], ([^]u8)(&word)[offset:], count)
	}
	return c.int(size)
}

@(private = "file")
write :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	size := int(c.int(length))
	if descriptor == nil || descriptor.data == nil || size < 1 || io.offset == max(u64) {
		return -1
	}
	pid := (^Process)(descriptor.data).pid
	rest := size % size_of(Word)
	whole := size - rest
	for done := 0; done < whole; done += size_of(Word) {
		word := intrinsics.unaligned_load((^Word)(data[done:]))
		if !poke(io, pid, io.offset + u64(done), word) {
			return -1
		}
	}
	if rest == 0 {
		return c.int(size)
	}
	// Keep the other bytes of the last word.
	addr := io.offset + u64(whole)
	word, offset, ok := read_word(io, pid, addr, rest)
	if !ok {
		return c.int(whole)
	}
	intrinsics.mem_copy_non_overlapping(([^]u8)(&word)[offset:], data[whole:], rest)
	return c.int(size if poke(io, pid, addr - u64(offset), word) else whole)
}

@(private = "file")
check :: proc "c" (io: ^Io, uri: cstring, many: c.bool) -> c.bool {
	return c.bool(has_scheme(uri, "ptrace://") || has_scheme(uri, "attach://"))
}

// Asks for the last signal, so that a process which is already attached causes
// no error message.
@(private = "file")
is_attached :: proc "contextless" (io: ^Io, pid: c.int) -> bool {
	signal: posix.siginfo_t
	return rz_io_ptrace(io, PTRACE_GETSIGINFO, pid, nil, &signal) != -1
}

@(private = "file")
attach :: proc "contextless" (io: ^Io, pid: c.int) -> bool {
	if rz_io_ptrace(io, PTRACE_ATTACH, pid, nil, nil) == -1 {
		#partial switch posix.get_errno() {
		case .EPERM:
			libc.fprintf(libc.stderr, "ptrace_attach: Operation not permitted\n")
		case .EINVAL:
			libc.perror("ptrace: Cannot attach")
			libc.fprintf(libc.stderr, "ERRNO: %d (EINVAL)\n", libc.errno()^)
		}
		return false
	}
	status: c.int
	if posix.waitpid(posix.pid_t(pid), &status, {}) == -1 {
		libc.fprintf(libc.stderr, "Error in waitpid\n")
		return false
	}
	return true
}

@(private = "file")
open :: proc "c" (io: ^Io, uri: cstring, perm, mode: c.int) -> ^Descriptor {
	if !check(io, uri, false) {
		return nil
	}
	pid := libc.atoi(after_scheme(uri, "ptrace://"))
	if !is_attached(io, pid) && !attach(io, pid) {
		return nil
	}
	process := (^Process)(util.malloc(size_of(Process)))
	if process == nil {
		return nil
	}
	process^ = {
		pid = pid,
		tid = pid,
		fd  = -1,
	}
	descriptor := rz_io_desc_new(io, &rz_io_plugin_ptrace, uri, perm | PERM_X, process)
	if descriptor == nil {
		util.free(process)
		return nil
	}
	descriptor.name = cstring(util.rz_sys_pid_to_path(pid))
	return descriptor
}

@(private = "file")
close :: proc "c" (descriptor: ^Descriptor) -> c.int {
	if descriptor == nil || descriptor.data == nil {
		return -1
	}
	process := (^Process)(descriptor.data)
	descriptor.data = nil
	result := rz_io_ptrace(descriptor.io, PTRACE_DETACH, process.pid, nil, nil)
	if posix.get_errno() == .ESRCH {
		// The process does not exist, it may have been killed earlier.
		result = 0
	}
	util.free(process)
	return c.int(result)
}

@(private = "file")
system :: proc "c" (io: ^Io, descriptor: ^Descriptor, command: cstring) -> cstring {
	process := (^Process)(descriptor.data)
	switch command {
	case "":
		return nil
	case "help":
		libc.fprintf(
			libc.stderr,
			"Usage: R! <cmd> [args]\n" +
			" R! ptrace   - use ptrace io\n" +
			" R! mem      - use /proc/pid/mem io if possible\n" +
			" R! pid      - show targeted pid\n" +
			" R! pid <#>  - select new pid\n",
		)
		return nil
	case "ptrace", "mem":
		// There is only one way to access the memory.
		return nil
	}
	if !has_scheme(command, "pid") {
		libc.fprintf(libc.stderr, "Try: 'R! pid'\n")
		return nil
	}
	if process == nil {
		return nil
	}
	if !has_scheme(command, "pid ") {
		io.cb_printf(io.cb_printf_user, "%d\n", process.pid)
	} else if pid := libc.atoi(after_scheme(command, "pid ")); pid > 0 && pid != process.pid {
		// It is selected even if this fails.
		rz_io_ptrace(io, PTRACE_ATTACH, pid, nil, nil)
		process.pid = pid
		process.tid = pid
	}
	return util.rz_str_newf("%d", process.pid)
}

@(private = "file")
get_pid :: proc "c" (descriptor: ^Descriptor) -> c.int {
	process := (^Process)(descriptor.data)
	return process.pid if process != nil else -1
}

when DEBUGGER {
	@(export)
	rz_io_plugin_ptrace: Plugin = {
		name    = "ptrace",
		desc    = "Ptrace and /proc/pid/mem (if available) io plugin",
		license = "LGPL3",
		uris    = "ptrace://,attach://",
		open    = open,
		close   = close,
		read    = read,
		check   = check,
		lseek   = seek_process_memory,
		system  = system,
		write   = write,
		getpid  = get_pid,
		gettid  = get_pid,
		isdbg   = true,
	}
} else {
	@(export)
	rz_io_plugin_ptrace: Plugin = {}
}
