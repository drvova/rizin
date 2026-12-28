// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Functions which run command lines, scripts and files with commands.
package rz_core

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import "core:strings"
import "core:sys/posix"
import cons "rz:cons/odin"
import util "rz:util/odin"

// The commands of rz_core_cmdf() and rz_core_cmd_strf() are cut to this size.
@(private = "file")
MAX_FORMATTED_COMMAND :: 4096

@(private = "file")
free_descriptor :: proc "c" (descriptor: rawptr) {
	util.free(descriptor)
}

// Creates the registry with all commands.
@(export)
rz_core_cmd_init :: proc "c" (core: ^Core) {
	if !util.precondition(core != nil) {
		return
	}
	core.rcmd = rz_core_cmd_new(core, core.cons != nil)
	core.rcmd.nullcallback = run_null_command
	core.cmd_descriptors = util.rz_list_newf(free_descriptor)
	rzshell_cmddescs_init(core)
}

@(private = "file")
run_null_command :: proc "c" (user: rawptr) -> c.int {
	core := (^Core)(user)
	if util.rz_interrupt_is_breaked(core.intr) {
		util.interrupt_set_breaked(core.intr, false)
		return 0
	}
	if core.cmdrepeat == 0 {
		return 0
	}
	rz_core_cmd_lastcmd_repeat(core, true)
	return 1
}

// Shows the bytes after or before those which the last command showed.
@(private = "file")
seek_to_next_block :: proc "contextless" (core: ^Core, is_forward: bool) {
	size := u64(core.blocksize)
	switch {
	case is_forward:
		rz_core_seek(core, core.offset + size, true)
	case size > core.offset:
		rz_core_seek(core, 0, true)
	case:
		rz_core_seek(core, core.offset - size, true)
	}
}

// Runs the last command again: `pd` and others which print continue at the next address. Returns
// whether it succeeded.
rz_core_cmd_lastcmd_repeat :: proc "c" (core: ^Core, is_forward: c.bool) -> c.bool {
	if core.lastcmd == nil || core.cons.current.cmd_depth < 1 {
		return false
	}
	status: c.int = -1
	command := string(core.lastcmd)
	first := command[0] if command != "" else 0
	second := command[1] if len(command) > 1 else 0
	switch first {
	case '.':
		if second == '(' {
			status = rz_core_cmd0(core, core.lastcmd)
		}
	case 'd':
		status = rz_core_cmd0(core, core.lastcmd)
		if second == 's' || second == 'c' {
			rz_core_seek_to_register(core, "PC", false)
			rz_core_cmd0(core, "pd 1")
		}
	case 'p', 'x', '$':
		if util.rz_str_startswith(core.lastcmd, "pd ") {
			count := util.rz_num_math_ut64(core.num, cstring(raw_data(command)[3:]))
			rz_core_seek_opcode(core, c.int(count), false)
		} else if util.rz_str_startswith(core.lastcmd, "pd") {
			rz_core_cmd0(core, "so `pi~?`")
		} else {
			seek_to_next_block(core, bool(is_forward))
		}
		status = rz_core_cmd0(core, core.lastcmd)
	}
	core.is_lastcmd = true
	return status != -1
}

// Runs a line. With log, it can be repeated and is added to the history.
@(export)
rz_core_cmd_rzshell :: proc "c" (core: ^Core, command: cstring, log: c.int) -> Command_Status {
	return run_line(core, command, false, log != 0)
}

@(export)
rz_core_cmd0_rzshell :: proc "c" (core: ^Core, command: cstring) -> Command_Status {
	return run_line(core, command, false, false)
}

// Runs a script and shows the output after each statement.
@(export)
rz_core_cmd_lines_rzshell :: proc "c" (core: ^Core, lines: cstring) -> Command_Status {
	return run_line(core, lines, true, false)
}

@(export)
rz_core_cmd :: proc "c" (core: ^Core, command: cstring, log: c.int) -> c.int {
	return status_to_int(run_line(core, command, false, log != 0))
}

@(export)
rz_core_cmd0 :: proc "c" (core: ^Core, command: cstring) -> c.int {
	return status_to_int(run_line(core, command, false, false))
}

@(export)
rz_core_cmd_lines :: proc "c" (core: ^Core, lines: cstring) -> c.int {
	return c.int(run_line(core, lines, true, false) == .Ok)
}

@(export)
rz_core_flush :: proc "c" (core: ^Core, command: cstring) -> c.int {
	result := rz_core_cmd0(core, command)
	cons.rz_cons_flush(core.cons)
	return result
}

// Runs a file with commands. It fails if one of them fails, also if `q` ends it.
@(export)
rz_core_cmd_file :: proc "c" (core: ^Core, file: cstring) -> c.int {
	path := util.rz_file_abspath(file)
	if path == nil {
		return 0
	}
	content := util.rz_file_slurp(cstring(path), nil)
	util.free(path)
	if content == nil {
		return 0
	}
	defer util.free(content)
	status := rz_core_cmd_lines_rzshell(core, cstring(content))
	if status == .Exit {
		status = core.last_cmd_status
	}
	if status != .Ok && status != .Exit {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Failed to run script '%s'\n", file)
		return 0
	}
	return 1
}

// Runs the output of a program as commands.
@(export)
rz_core_cmd_command :: proc "c" (core: ^Core, program: cstring) -> c.int {
	rz_core_sysenv_begin(core)
	length: c.int
	output := util.rz_sys_cmd_str(program, nil, &length)
	if output == nil {
		return -1
	}
	defer util.free(output)
	defer rz_core_sysenv_end(core)
	return rz_core_cmd0(core, cstring(output))
}

// Runs all lines, also if some fail.
@(export)
rz_core_cmd_buffer :: proc "c" (core: ^Core, text: cstring) -> c.int {
	lines := util.rz_str_dup(text)
	if lines == nil {
		return 0
	}
	defer util.free(rawptr(lines))
	line := ([^]u8)(lines)
	for {
		end := strings.index_byte(string(cstring(line)), '\n')
		if end >= 0 {
			line[end] = 0
		}
		rz_core_cmd0(core, cstring(line))
		if end < 0 {
			return 1
		}
		line = line[end + 1:]
	}
}

@(export)
rz_core_cmdf :: proc "c" (core: ^Core, format: cstring, #c_vararg args: ..any) -> c.int {
	command: [MAX_FORMATTED_COMMAND]u8
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	libc.vsnprintf(raw_data(&command), len(command), format, &arguments)
	intrinsics.c_va_end(&arguments)
	return rz_core_cmd0(core, cstring(raw_data(&command)))
}

@(export)
rz_core_cmd_strf :: proc "c" (core: ^Core, format: cstring, #c_vararg args: ..any) -> cstring {
	command: [MAX_FORMATTED_COMMAND]u8
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	libc.vsnprintf(raw_data(&command), len(command), format, &arguments)
	intrinsics.c_va_end(&arguments)
	return rz_core_cmd_str(core, cstring(raw_data(&command)))
}

@(private = "file")
Captured_Output :: struct {
	text:   [^]u8,
	length: c.int,
	status: Command_Status,
}

// The text also exists if the command fails, unless the caller only wants that of a success.
@(private = "file")
capture_output :: proc "contextless" (core: ^Core, command: cstring, needs_success: bool) -> (output: Captured_Output) {
	console := core.cons
	cons.rz_cons_push(console)
	was_pipe := core.is_pipe
	core.is_pipe = true
	output.status = rz_core_cmd0_rzshell(core, command)
	core.is_pipe = was_pipe
	if needs_success && status_to_int(output.status) == -1 {
		cons.rz_cons_pop(console)
		return
	}
	cons.rz_cons_filter(console)
	output.length = cons.rz_cons_get_buffer_len(console)
	output.text = util.rz_str_newlen(cstring(cons.rz_cons_get_buffer(console)), output.length)
	cons.rz_cons_pop(console)
	cons.rz_cons_echo(console, nil)
	return
}

// Returns the output of a command until its first NUL byte, or nil if it fails.
@(export)
rz_core_cmd_str :: proc "c" (core: ^Core, command: cstring) -> cstring {
	if !util.precondition(core != nil && command != nil) {
		return nil
	}
	return cstring(capture_output(core, command, true).text)
}

// Returns what a command printed, also if it fails, and its status. Messages are not included.
@(export)
rz_core_cmd_str_status :: proc "c" (core: ^Core, command: cstring, status: ^Command_Status) -> cstring {
	if !util.precondition(core != nil && command != nil && status != nil) {
		return nil
	}
	output := capture_output(core, command, false)
	status^ = output.status
	return cstring(output.text)
}

// Returns the output of a command with its length, or nil if it fails.
@(export)
rz_core_cmd_raw :: proc "c" (core: ^Core, command: cstring, length: ^c.int) -> [^]u8 {
	if !util.precondition(core != nil && command != nil && length != nil) {
		return nil
	}
	output := capture_output(core, command, true)
	if output.text != nil {
		length^ = output.length
	}
	return output.text
}

// Like rz_core_cmd_str(), but also returns what programs write to the standard output.
@(export)
rz_core_cmd_str_pipe :: proc "c" (core: ^Core, command: cstring) -> cstring {
	first := ([^]u8)(command)[0]
	runs_program := first == '!' || first == '.' || first != '"' && strings.index_byte(string(command), '|') >= 0
	if !runs_program {
		return rz_core_cmd_str(core, command)
	}
	cons.rz_cons_reset(core.cons)
	path: [^]u8
	fd := util.rz_file_mkstemp("cmd", &path)
	if fd == -1 {
		return nil
	}
	posix.close(posix.FD(fd))
	defer util.free(path)
	defer util.rz_file_rm(cstring(path))
	pipe := cons.rz_cons_pipe_open(cstring(path), 1, false)
	if pipe == nil {
		return rz_core_cmd_str(core, command)
	}
	rz_core_cmd0(core, command)
	cons.rz_cons_flush(core.cons)
	cons.rz_cons_pipe_close(pipe)
	if util.rz_file_exists(cstring(path)) {
		output := util.rz_file_slurp(cstring(path), nil)
		return cstring(output) if output != nil else util.rz_str_dup("")
	}
	util.rz_log(#procedure, #file, #line, .Error, nil, "core: slurp %s fails\n", cstring(path))
	return rz_core_cmd_str(core, command)
}

// Returns the text of instructions.
@(export)
rz_core_disassemble_instr :: proc "c" (core: ^Core, addr: u64, count: c.int) -> cstring {
	command := util.rz_str_newf("pd %i @ 0x%08llx", count, addr)
	defer util.free(rawptr(command))
	return rz_core_cmd_str(core, command)
}

// Returns the text of the instructions in a number of bytes.
@(export)
rz_core_disassemble_bytes :: proc "c" (core: ^Core, addr: u64, size: c.int) -> cstring {
	command := util.rz_str_newf("pD %i @ 0x%08llx", size, addr)
	defer util.free(rawptr(command))
	return rz_core_cmd_str(core, command)
}

@(export)
rz_core_cmd_help :: proc "c" (core: ^Core, help: [^]cstring) {
	cons.rz_cons_cmd_help(core.cons, help, .Color in core.print.flags)
}
