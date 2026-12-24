// SPDX-FileCopyrightText: 2016-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Debugs with the commands of the io plugin of the current file, which either
// returns the output of a command or prints it to the console.
package rz_debug

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_debug_map_new :: proc(name: cstring, begin, end: u64, perm, user: c.int) -> ^Debug_Map ---
	rz_debug_map_list_new :: proc() -> ^util.List ---
}

// Returns the owned output, or nil if there is none.
@(private = "file")
run :: proc "contextless" (debug: ^Debug, command: cstring) -> [^]u8 {
	return ([^]u8)(rawptr(debug.iob.system(debug.iob.io, command)))
}

@(private = "file")
step :: proc "c" (debug: ^Debug) -> c.bool {
	util.free(run(debug, "ds"))
	return true
}

@(private = "file")
step_over :: proc "c" (debug: ^Debug) -> c.bool {
	util.free(run(debug, "dso"))
	return true
}

// Removes a column with one letter, like " s ", that is between spaces.
@(private = "file")
remove_column :: proc "contextless" (line, column: cstring) {
	start := ([^]u8)(rawptr(util.strstr(line, column)))
	if start != nil {
		intrinsics.mem_copy(start, start[2:], util.strlen(cstring(start)) - 1)
	}
}

// Lines are like "sys 4K 0x1000 - 0x2000 s r-x name".
@(private = "file")
parse_map :: proc "contextless" (line: [^]u8) -> ^Debug_Map {
	line := line
	if util.rz_str_startswith(cstring(line), "sys ") {
		line = line[4:]
		if space := libc.strchr(cstring(line), ' '); space != nil {
			line = space[1:]
		}
	}
	remove_column(cstring(line), " s ")
	remove_column(cstring(line), " ? ")
	start, end: u64
	perm: [32 + 1]u8
	name: [512 + 1]u8
	libc.sscanf(
		cstring(line),
		"0x%llx - 0x%llx %32s %512s",
		&start,
		&end,
		raw_data(&perm),
		raw_data(&name),
	)
	if end == 0 {
		return nil
	}
	return rz_debug_map_new(cstring(raw_data(&name)), start, end, util.rz_str_rwx(cstring(raw_data(&perm))), 0)
}

@(private = "file")
map_get :: proc "c" (debug: ^Debug) -> ^util.List {
	list := rz_debug_map_list_new()
	if list == nil {
		return nil
	}
	output := run(debug, "dm")
	if output == nil {
		util.rz_list_free(list)
		return nil
	}
	// Text after the last line feed is ignored.
	line := output
	for end := libc.strchr(cstring(line), '\n'); end != nil; end = libc.strchr(cstring(line), '\n') {
		end[0] = 0
		if m := parse_map(line); m != nil {
			util.rz_list_append(list, m)
		}
		line = end[1:]
	}
	util.free(output)
	cons.rz_cons_reset(debug.cons)
	return list
}

@(private = "file")
wait :: proc "c" (debug: ^Debug, pid: c.int) -> Reason_Type {
	return .None
}

@(private = "file")
attach :: proc "c" (debug: ^Debug, pid: c.int) -> c.int {
	return 1
}

@(private = "file")
is_empty :: proc "contextless" (text: cstring) -> bool {
	return text == nil || ([^]u8)(text)[0] == 0
}

@(private = "file")
reg_profile :: proc "c" (debug: ^Debug) -> cstring {
	cons.rz_cons_push(debug.cons)
	defer cons.rz_cons_pop(debug.cons)
	if output := run(debug, "drp"); output != nil {
		return cstring(output)
	}
	printed := cons.rz_cons_get_buffer_dup(debug.cons)
	if !is_empty(printed) {
		return printed
	}
	util.free(rawptr(printed))
	return rz_analysis_get_reg_profile(debug.analysis)
}

// The io plugin gives the registers as hexadecimal digits.
@(private = "file")
reg_read :: proc "c" (debug: ^Debug, type: c.int, data: [^]u8, size: c.int) -> c.int {
	digits := run(debug, "dr8")
	defer util.free(digits)
	if digits == nil {
		digits = ([^]u8)(rawptr(cons.rz_cons_get_buffer_dup(debug.cons)))
		if is_empty(cstring(digits)) {
			libc.fprintf(libc.stderr, "debug.io: Failed to get dr8 from io\n")
			return -1
		}
		cons.rz_cons_reset(debug.cons)
	}
	util.rz_str_trim(digits)
	registers := ([^]u8)(util.malloc(util.strlen(cstring(digits)) + 1))
	if registers == nil {
		return -1
	}
	defer util.free(registers)
	count := util.rz_hex_str2bin(digits, registers)
	if count <= 0 {
		return -1
	}
	count = min(count, size)
	intrinsics.mem_copy_non_overlapping(data, registers, max(count, 0))
	return count
}

@(private = "file")
cont :: proc "c" (debug: ^Debug, pid, tid, signal: c.int) -> c.int {
	util.free(run(debug, "dc"))
	cons.rz_cons_flush(debug.cons)
	return 1
}

@(private = "file")
kill :: proc "c" (debug: ^Debug, pid, tid, signal: c.int) -> c.bool {
	command: [32]u8
	util.snprintf(raw_data(&command), size_of(command), "dk %d", signal)
	util.free(run(debug, cstring(raw_data(&command))))
	cons.rz_cons_flush(debug.cons)
	return true
}

@(export)
rz_debug_plugin_io: Debug_Plugin = {
	name        = "io",
	license     = "MIT",
	arch        = "any",
	bits        = BITS_32 | BITS_64,
	step        = step,
	map_get     = map_get,
	attach      = attach,
	wait        = wait,
	reg_read    = reg_read,
	cont        = cont,
	kill        = kill,
	reg_profile = reg_profile,
	step_over   = step_over,
	canstep     = 1,
}
