// SPDX-FileCopyrightText: 2022 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2022 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The memory of the PC emulator Bochs, "bochs:///path/to/bochs#/path/to/bochsrc",
// which is started with its debugger. "xp /<n>mb <addr>" prints n bytes and
// "setpmem <addr> 1 <value>" writes one.
package rz_io

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_io_desc_new :: proc(io: ^Io, plugin: ^Plugin, uri: cstring, perm: c.int, data: rawptr) -> ^Descriptor ---
}

@(private = "file")
SCHEME :: "bochs://"
@(private = "file")
PROMPT :: "<bochs:"
@(private = "file")
LINE_SIZE :: 64

// How many bytes a command reads
@(private = "file")
READ_SIZE :: 512

@(private = "file")
START_TIMEOUT_MILLISECONDS :: 5
@(private = "file")
REPLY_TIMEOUT_MILLISECONDS :: 10
@(private = "file")
MICROSECONDS_PER_MILLISECOND :: 1000

@(private = "file")
check :: proc "c" (io: ^Io, uri: cstring, many: c.bool) -> c.bool {
	return c.bool(has_scheme(uri, SCHEME))
}

@(private = "file")
show_usage :: proc "contextless" () {
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Error,
		nil,
		"io: bochs: Expected 'bochs://<path to bochs bin>#<path to bochs rc file>\n",
	)
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Error,
		nil,
		"io: bochs: Usage example: 'rizin bochs:///bin/bochs#/path/to/bochsrc\n",
	)
}

// Reads one line, or a part of it after the timeout. It is empty if nothing has
// arrived. Returns nil if Bochs has closed its output.
@(private = "file")
read_line :: proc "contextless" (bochs: ^util.Subprocess, timeout: u64) -> ^util.String_Buffer {
	start := util.rz_time_now_mono()
	line := util.rz_subprocess_stdout_readline(bochs, timeout)
	if line == nil {
		return nil
	}
	// There is also no output after a timeout, but that takes longer.
	elapsed := util.rz_time_now_mono() - start
	if util.rz_strbuf_is_empty(line) && elapsed < timeout * MICROSECONDS_PER_MILLISECOND {
		return nil
	}
	return line
}

// Waits until Bochs expects a command. Returns all lines before the prompt, or nil
// if Bochs has ended. show prints the lines when they are complete.
@(private = "file")
read_until_prompt :: proc "contextless" (bochs: ^util.Subprocess, timeout: u64, show: bool) -> [^]u8 {
	output := util.rz_strbuf_new("")
	if output == nil {
		return nil
	}
	line_start: c.size_t
	for {
		part := read_line(bochs, timeout)
		if part == nil {
			break
		}
		if util.rz_strbuf_is_empty(part) {
			continue
		}
		util.rz_strbuf_append_n(output, util.rz_strbuf_get(part), util.rz_strbuf_length(part))
		text := util.rz_strbuf_get(output)
		line := cstring(text[line_start:])
		// The prompt can arrive in more than one part.
		if util.strstr(line, PROMPT) != nil {
			util.rz_strbuf_slice(output, 0, line_start)
			return util.rz_strbuf_drain(output)
		}
		length := util.rz_strbuf_length(output)
		if text[length - 1] != '\n' {
			continue
		}
		if show {
			libc.fprintf(libc.stderr, "%s", line)
		}
		line_start = length
	}
	if show {
		libc.fprintf(libc.stderr, "%s", util.rz_strbuf_get(output)[line_start:])
	}
	util.rz_strbuf_free(output)
	return nil
}

// Sends a command, which includes its newline, and returns its output, or nil if
// Bochs has ended.
@(private = "file")
run_command :: proc "contextless" (bochs: ^util.Subprocess, command: cstring) -> [^]u8 {
	if util.rz_subprocess_stdin_write(bochs, ([^]u8)(command), util.strlen(command)) < 0 {
		return nil
	}
	return read_until_prompt(bochs, REPLY_TIMEOUT_MILLISECONDS, false)
}

@(private = "file")
start :: proc "contextless" (program, configuration: cstring) -> ^util.Subprocess {
	arguments := [3]cstring{"-f", configuration, "-q"}
	options := util.Subprocess_Options {
		file        = program,
		args        = raw_data(&arguments),
		args_size   = len(arguments),
		stdin_pipe  = .Create,
		stdout_pipe = .Create,
		stderr_pipe = .Stdout,
	}
	util.rz_subprocess_init()
	bochs := util.rz_subprocess_start_opt(&options)
	if bochs == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "io: bochs: Failed to spawn program '%s'.\n", program)
		util.rz_subprocess_fini()
		return nil
	}
	output := read_until_prompt(bochs, START_TIMEOUT_MILLISECONDS, true)
	if output == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "io: bochs: '%s' has ended.\n", program)
		stop(bochs)
		return nil
	}
	util.free(output)
	return bochs
}

@(private = "file")
stop :: proc "contextless" (bochs: ^util.Subprocess) {
	util.rz_subprocess_free(bochs)
	util.rz_subprocess_fini()
}

@(private = "file")
open :: proc "c" (io: ^Io, uri: cstring, perm, mode: c.int) -> ^Descriptor {
	if !has_scheme(uri, SCHEME) {
		return nil
	}
	program := ([^]u8)(util.rz_str_dup(after_scheme(uri, SCHEME)))
	if program == nil {
		return nil
	}
	defer util.free(program)
	configuration := split_text(program, '#')
	if configuration == nil {
		show_usage()
		return nil
	}
	bochs := start(cstring(program), cstring(configuration))
	if bochs == nil {
		return nil
	}
	descriptor := rz_io_desc_new(io, &rz_io_plugin_bochs, uri, perm, bochs)
	if descriptor == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "io: bochs: Failed create RzIODesc.\n")
		stop(bochs)
	}
	return descriptor
}

// Reads the hexadecimal numbers behind the colons of all lines. Returns false
// unless they are exactly the bytes that data has space for. data can be changed
// anyway.
@(private = "file")
parse_dump :: proc "contextless" (dump: [^]u8, data: []u8) -> bool {
	// Every byte needs at least two characters.
	bytes := ([^]u8)(util.malloc(util.strlen(cstring(dump)) / 2 + 1))
	if bytes == nil {
		return false
	}
	defer util.free(bytes)
	written := 0
	position := dump
	for {
		position = ([^]u8)(libc.strchr(cstring(position[1:]), ':'))
		if position == nil {
			return written == len(data)
		}
		newline := ([^]u8)(libc.strchr(cstring(position), '\n'))
		if newline != nil {
			newline[0] = 0
		}
		length := int(util.rz_hex_str2bin(position[1:], bytes))
		if length < 0 || length > len(data) - written {
			return false
		}
		copy(data[written:], bytes[:length])
		written += length
		if newline != nil {
			newline[0] = '\n'
		}
	}
}

@(private = "file")
read_memory :: proc "contextless" (bochs: ^util.Subprocess, addr: u64, data: []u8) -> bool {
	HEADER :: "[bochs]:"
	command: [LINE_SIZE]u8
	util.snprintf(raw_data(&command), size_of(command), "xp /%dmb 0x%llx\n", c.int(len(data)), addr)
	output := run_command(bochs, cstring(raw_data(&command)))
	defer util.free(output)
	dump := util.strstr(cstring(output), HEADER) if output != nil else nil
	if dump == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "io: bochs: Failed to read memory at 0x%llx.\n", addr)
		return false
	}
	return parse_dump(([^]u8)(dump)[len(HEADER) - 1:], data)
}

@(private = "file")
read :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	if descriptor == nil || descriptor.data == nil {
		return -1
	}
	util.memset(data, 0xff, length)
	addr := io.offset
	done: c.size_t
	for done < length {
		part := data[done:][:min(READ_SIZE, length - done)]
		if !read_memory((^util.Subprocess)(descriptor.data), addr + u64(done), part) {
			break
		}
		done += len(part)
	}
	return c.int(done)
}

// Writes single bytes, because the order of the bytes in larger units depends on
// the emulated machine.
@(private = "file")
write :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	if descriptor == nil || descriptor.data == nil {
		return -1
	}
	for i in 0 ..< length {
		command: [LINE_SIZE]u8
		util.snprintf(
			raw_data(&command),
			size_of(command),
			"setpmem 0x%llx 1 0x%02x\n",
			io.offset + u64(i),
			c.uint(data[i]),
		)
		output := run_command((^util.Subprocess)(descriptor.data), cstring(raw_data(&command)))
		if output == nil {
			return c.int(i) if i > 0 else -1
		}
		util.free(output)
	}
	return c.int(length)
}

@(private = "file")
seek :: proc "c" (io: ^Io, descriptor: ^Descriptor, offset: u64, whence: c.int) -> u64 {
	return seek_memory(io, offset, whence, offset + u64(max(u32)))
}

@(private = "file")
close :: proc "c" (descriptor: ^Descriptor) -> c.int {
	if descriptor.data == nil {
		return -1
	}
	stop((^util.Subprocess)(descriptor.data))
	descriptor.data = nil
	return 0
}

@(private = "file")
system :: proc "c" (io: ^Io, descriptor: ^Descriptor, command: cstring) -> cstring {
	// The debug plugin sends it to all plugins.
	if has_scheme(command, "pid ") {
		return nil
	}
	line := util.rz_str_newf("%s\n", command)
	if line == nil {
		return nil
	}
	defer util.free(rawptr(line))
	output := run_command((^util.Subprocess)(descriptor.data), line)
	if output == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "io: bochs: Failed to send command '%s'.\n", command)
		return nil
	}
	io.cb_printf(io.cb_printf_user, "%s\n", output)
	util.free(output)
	return nil
}

@(export)
rz_io_plugin_bochs: Plugin = {
	name    = "bochs",
	desc    = "Attach to a BOCHS debugger instance",
	license = "LGPL3",
	uris    = "bochs://",
	open    = open,
	close   = close,
	read    = read,
	write   = write,
	check   = check,
	lseek   = seek,
	system  = system,
	isdbg   = true,
}
