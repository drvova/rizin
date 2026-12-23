// SPDX-FileCopyrightText: 2015-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Commands for a Rizin core, which is in this process or at the other end of two
// pipes. A command ends with a newline and NUL, its output with NUL.
package rz_socket

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import "core:sys/posix"
import util "rz:util/odin"

when ODIN_OS != .Linux {
	#panic("rzpipe was only ported for Linux")
}

// The parent process is the core, and tells the child the files of its ends.
@(private = "file")
INPUT_VARIABLE :: "RZ_PIPE_IN"
@(private = "file")
OUTPUT_VARIABLE :: "RZ_PIPE_OUT"

@(private = "file")
READ_SIZE :: 4096

// The child sends this if it ends without starting a connection.
@(private = "file")
LINK_ERROR :: 0xff

// Mirrors RzCoreBind, as far as it is used here.
Core_Bind :: struct {
	core:   rawptr,
	cmd:    rawptr,
	cmdf:   rawptr,
	cmdstr: proc "c" (core: rawptr, command: cstring) -> [^]u8,
	others: [23]rawptr,
}

#assert(offset_of(Core_Bind, cmdstr) == 3 * size_of(rawptr))
#assert(size_of(Core_Bind) == 27 * size_of(rawptr))

// Mirrors RzPipe. Files which are not used are -1, and so is child. Commands are
// written to input[1], and their output is read from output[0].
Pipe :: struct {
	child:  c.int,
	input:  [2]c.int,
	output: [2]c.int,
	coreb:  Core_Bind,
}

#assert(offset_of(Pipe, input) == 4 && offset_of(Pipe, output) == 12)
#assert(offset_of(Pipe, coreb) == 16 + size_of(rawptr))

@(private = "file")
new_pipe :: proc "contextless" () -> ^Pipe {
	rzpipe := (^Pipe)(util.calloc(1, size_of(Pipe)))
	if rzpipe != nil {
		rzpipe.child = -1
		rzpipe.input = -1
		rzpipe.output = -1
	}
	return rzpipe
}

@(private = "file")
set_variable :: proc "contextless" (name: cstring, value: c.int) {
	text := util.rz_str_newf("%d", value)
	util.rz_sys_setenv(name, text)
	util.free(rawptr(text))
}

@(private = "file")
read_byte :: proc "contextless" (fd: c.int, byte: [^]u8) -> bool {
	for {
		result := posix.read(posix.FD(fd), byte, 1)
		if result >= 0 || !was_interrupted() {
			return result == 1
		}
	}
}

@(private = "file")
write_all :: proc "contextless" (fd: c.int, data: []u8) -> bool {
	rest := data
	for len(rest) > 0 {
		result := posix.write(posix.FD(fd), raw_data(rest), len(rest))
		if result < 0 && was_interrupted() {
			continue
		}
		if result < 1 {
			return false
		}
		rest = rest[result:]
	}
	return true
}

@(private = "file")
close_ends :: proc "contextless" (ends: ^[2]c.int) {
	// Both are the same file if the parent process has opened it.
	if ends[0] == ends[1] {
		ends[1] = -1
	}
	for &fd in ends {
		if fd != -1 {
			util.rz_sys_pipe_close(fd)
			fd = -1
		}
	}
}

// Send a command. Returns 1 on success, 0 on failure and -1 if an argument is
// nil.
@(export)
rzpipe_write :: proc "c" (rzpipe: ^Pipe, command: cstring) -> c.int {
	if rzpipe == nil || command == nil {
		return -1
	}
	length := int(util.strlen(command))
	message := ([^]u8)(util.malloc(c.size_t(length) + 2))
	if message == nil {
		return 0
	}
	defer util.free(message)
	intrinsics.mem_copy_non_overlapping(message, rawptr(command), length)
	message[length] = '\n'
	message[length + 1] = 0
	return 1 if write_all(rzpipe.input[1], message[:length + 2]) else 0
}

// Read the output of a command until its NUL or the end of the pipe. The caller
// has to free it.
@(export)
rzpipe_read :: proc "c" (rzpipe: ^Pipe) -> [^]u8 {
	if rzpipe == nil {
		return nil
	}
	size := READ_SIZE
	output := ([^]u8)(util.calloc(1, READ_SIZE))
	if output == nil {
		return nil
	}
	for length := 0;; length += 1 {
		if length == size {
			size += READ_SIZE
			grown := ([^]u8)(util.realloc(output, c.size_t(size)))
			if grown == nil {
				util.free(output)
				return nil
			}
			output = grown
		}
		// The other end does not send anything after the NUL, but it may belong to
		// the next command, so that must not be read here.
		if !read_byte(rzpipe.output[0], output[length:]) {
			output[length] = 0
			return output
		}
		if output[length] == 0 {
			return output
		}
	}
}

// Close the pipe and end the process which was started for it.
@(export)
rzpipe_close :: proc "c" (rzpipe: ^Pipe) -> c.int {
	if rzpipe == nil {
		return 0
	}
	close_ends(&rzpipe.input)
	close_ends(&rzpipe.output)
	if rzpipe.child != -1 {
		posix.kill(posix.pid_t(rzpipe.child), .SIGTERM)
		reap(rzpipe.child)
	}
	util.free(rzpipe)
	return 0
}

// Use a core of this process, which must outlive the pipe.
@(export)
rzpipe_open_corebind :: proc "c" (coreb: ^Core_Bind) -> ^Pipe {
	rzpipe := new_pipe()
	if rzpipe != nil {
		rzpipe.coreb = coreb^
	}
	return rzpipe
}

// Create a core with the library at path, or with the program itself if it is
// nil.
@(export)
rzpipe_open_dl :: proc "c" (path: cstring) -> ^Pipe {
	library := util.rz_sys_dlopen(path)
	if library == nil {
		return nil
	}
	new_core := (proc "c" () -> rawptr)(util.rz_sys_dlsym(library, "rz_core_new"))
	run := (proc "c" (core: rawptr, command: cstring) -> [^]u8)(util.rz_sys_dlsym(library, "rz_core_cmd_str"))
	if new_core == nil || run == nil {
		libc.fprintf(libc.stderr, "Cannot resolve rz_core_cmd, rz_core_cmd_str, rz_core_free\n")
		util.rz_sys_dlclose(library)
		return nil
	}
	rzpipe := new_pipe()
	if rzpipe != nil {
		rzpipe.coreb.core = new_core()
		rzpipe.coreb.cmdstr = run
	}
	return rzpipe
}

// Use the files which the parent process has opened. The pipe is freed on
// failure.
@(private = "file")
open_inherited :: proc "contextless" (rzpipe: ^Pipe) -> ^Pipe {
	replies := util.rz_sys_getenv(INPUT_VARIABLE)
	defer util.free(replies)
	commands := util.rz_sys_getenv(OUTPUT_VARIABLE)
	defer util.free(commands)
	if replies != nil && commands != nil {
		input := libc.atoi(cstring(commands))
		output := libc.atoi(cstring(replies))
		if input >= 0 && output >= 0 {
			rzpipe.input = input
			rzpipe.output = output
			return rzpipe
		}
	}
	libc.fprintf(libc.stderr, "Cannot find RZ_PIPE_IN or RZ_PIPE_OUT environment\n")
	util.free(rzpipe)
	return nil
}

// Run the command with the other ends of the pipes as its standard streams.
@(private = "file")
run_child :: proc "contextless" (rzpipe: ^Pipe, command: cstring) -> ! {
	posix.close(posix.STDIN_FILENO)
	posix.close(posix.STDOUT_FILENO)
	posix.dup2(posix.FD(rzpipe.input[0]), posix.STDIN_FILENO)
	posix.dup2(posix.FD(rzpipe.output[1]), posix.STDOUT_FILENO)
	util.rz_sys_pipe_close(rzpipe.input[1])
	util.rz_sys_pipe_close(rzpipe.output[0])
	result := libc.system(command)
	if result != 0 {
		libc.fprintf(libc.stderr, "return code %d for %s\n", result, command)
	}
	// The parent still waits for the first byte if the command has sent nothing.
	message := [1]u8{LINK_ERROR}
	if posix.write(posix.STDOUT_FILENO, raw_data(&message), len(message)) == -1 {
		file := #file
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"write(1, \"\\xff\", 1) at %.*s:%d failed: %s\n",
			c.int(len(file)),
			raw_data(file),
			c.int(#line),
			cstring(libc.strerror(libc.errno()^)),
		)
	}
	// This also closes the pipes. Don't run the handlers of the parent and don't
	// write its buffered output again.
	util.rz_sys_exit(result, true)
}

// Start a process which sends a byte when it is ready, or use the files of the
// parent process if command is nil or empty.
@(export)
rzpipe_open :: proc "c" (command: cstring) -> ^Pipe {
	rzpipe := new_pipe()
	if rzpipe == nil {
		return nil
	}
	if command == nil || ([^]u8)(command)[0] == 0 {
		return open_inherited(rzpipe)
	}
	if util.rz_sys_pipe(&rzpipe.input, false) != 0 {
		libc.fprintf(libc.stderr, "pipe failed on input\n")
		rzpipe_close(rzpipe)
		return nil
	}
	if util.rz_sys_pipe(&rzpipe.output, false) != 0 {
		libc.fprintf(libc.stderr, "pipe failed on output\n")
		rzpipe_close(rzpipe)
		return nil
	}
	rzpipe.child = util.rz_sys_fork()
	if rzpipe.child == -1 {
		rzpipe_close(rzpipe)
		return nil
	}
	set_variable(INPUT_VARIABLE, rzpipe.input[0])
	set_variable(OUTPUT_VARIABLE, rzpipe.output[1])
	if rzpipe.child == 0 {
		run_child(rzpipe, command)
	}

	first: [1]u8
	if !read_byte(rzpipe.output[0], raw_data(&first)) {
		libc.fprintf(libc.stderr, "Failed to read 1 byte\n")
		rzpipe_close(rzpipe)
		return nil
	}
	if first[0] == LINK_ERROR {
		libc.fprintf(libc.stderr, "[+] rzpipe link error.\n")
		rzpipe_close(rzpipe)
		return nil
	}
	util.rz_sys_pipe_close(rzpipe.input[0])
	util.rz_sys_pipe_close(rzpipe.output[1])
	rzpipe.input[0] = -1
	rzpipe.output[1] = -1
	return rzpipe
}

// Returns the output of the command, which the caller has to free, or nil on
// failure.
@(export)
rzpipe_cmd :: proc "c" (rzpipe: ^Pipe, command: cstring) -> [^]u8 {
	if !util.precondition(rzpipe != nil && command != nil) {
		return nil
	}
	if rzpipe.coreb.core != nil && rzpipe.coreb.cmdstr != nil {
		return rzpipe.coreb.cmdstr(rzpipe.coreb.core, command)
	}
	if ([^]u8)(command)[0] == 0 || rzpipe_write(rzpipe, command) == 0 {
		posix.perror("rzpipe_write")
		return nil
	}
	return rzpipe_read(rzpipe)
}

@(export)
rzpipe_cmdf :: proc "c" (rzpipe: ^Pipe, format: cstring, #c_vararg args: ..any) -> [^]u8 {
	arguments, again: c.va_list
	intrinsics.c_va_start(&arguments, args)
	defer intrinsics.c_va_end(&arguments)
	intrinsics.c_va_copy(&again, &arguments)
	defer intrinsics.c_va_end(&again)

	short: [1024]u8 = ---
	length := util.vsnprintf(raw_data(&short), size_of(short), format, util.va_list_argument(&arguments))
	if length < 1 {
		return nil
	}
	if length < size_of(short) {
		return rzpipe_cmd(rzpipe, cstring(raw_data(&short)))
	}
	long := ([^]u8)(util.malloc(c.size_t(length) + 1))
	if long == nil {
		return nil
	}
	defer util.free(long)
	util.vsnprintf(long, c.size_t(length) + 1, format, util.va_list_argument(&again))
	return rzpipe_cmd(rzpipe, cstring(long))
}
