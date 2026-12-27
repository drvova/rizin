// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Commands of the shell which belong to no other group.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
show_sdb_history :: proc "contextless" (line: ^cons.Line, node: ^util.List_Node) -> c.int {
	if node == nil {
		return 0
	}
	line.sdbshell_hist_iter = node
	text := string(cstring(node.val))
	length := min(len(text), len(line.buffer.data) - 1)
	copy(line.buffer.data[:length], text)
	line.buffer.data[length] = 0
	line.buffer.length = c.int(length)
	line.buffer.index = line.buffer.length
	return 1
}

@(export)
rz_line_hist_sdb_up :: proc "c" (line: ^cons.Line) -> c.int {
	if !util.precondition(line != nil && line.sdbshell_hist_iter != nil) {
		return 0
	}
	return show_sdb_history(line, line.sdbshell_hist_iter.next)
}

@(export)
rz_line_hist_sdb_down :: proc "c" (line: ^cons.Line) -> c.int {
	if !util.precondition(line != nil && line.sdbshell_hist_iter != nil) {
		return 0
	}
	return show_sdb_history(line, line.sdbshell_hist_iter.prev)
}

@(export)
rz_core_kuery_print :: proc "c" (core: ^Core, query: cstring) {
	output := util.sdb_querys(core.sdb, nil, 0, query)
	if output != nil {
		print_text(core, cstring(output))
		util.free(output)
	}
}

// "<": the input of the next commands which read some
@(export)
rz_push_escaped_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	input := util.rz_str_array_join(argv[1:], c.size_t(argc - 1), " ")
	defer util.free(input)
	length := util.rz_str_unescape(input)
	return status_from_success(bool(cons.rz_cons_readpush(core.cons, input, length)))
}

@(private = "file")
read_pointer :: proc "contextless" (core: ^Core, expression: cstring) -> Command_Status {
	addr := util.rz_num_math_ut64(core.num, expression)
	if core.num.dbz != 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: RzNum ERROR: Division by Zero\n")
		return .Error
	}
	value: u64
	size := arch.rz_asm_get_bits(core.rasm) / 8
	if !io.rz_io_read_i(core.io, addr, &value, size, arch.rz_asm_is_big_endian_set(core.rasm)) {
		return .Error
	}
	cons.rz_cons_printf(core.cons, "0x%llx\n", value)
	return .Ok
}

// Writes hexpairs, or a number with the size of a pointer.
@(private = "file")
write_pointer :: proc "contextless" (core: ^Core, target, content: cstring) -> Command_Status {
	addr := util.rz_num_math_ut64(core.num, target)
	if core.num.nc.errors != 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Could not convert address argument to number\n")
		return .Error
	}
	if util.rz_hex_str_is_valid(([^]u8)(content), false) > 0 {
		return status_from_success(rz_core_write_hexpair(core, addr, content) > 0)
	}
	value := util.rz_num_math_ut64(core.num, content)
	if core.num.nc.errors != 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Could not convert value argument to number\n")
		return .Error
	}
	size := arch.rz_asm_get_bits(core.rasm) / 8
	return status_from_success(bool(rz_core_write_value_at(core, addr, value, size)))
}

// "*"
@(export)
rz_pointer_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	switch argc {
	case 2:
		return read_pointer(core, argv[1])
	case 3:
		return write_pointer(core, argv[1], argv[2])
	}
	return .Wrong_Args
}

// "_"
@(export)
rz_last_output_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	cons.rz_cons_last(core.cons)
	return .Ok
}

// "_s"
@(export)
rz_last_cmd_status_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	#partial switch state.mode {
	case .Json:
		rz_cmd_status_json(state.d.pj, core.last_cmd_status, nil)
	case .Standard:
		cons.rz_cons_println(core.cons, rz_cmd_status_tostring(core.last_cmd_status))
	case:
		util.warn_if_reached()
		return .Error
	}
	return .Ok
}

// "B"
@(export)
rz_basefind_compute_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	pointer_size: u32 = 32
	if argc == 2 && !util.str_is_empty(argv[1]) {
		switch string(argv[1]) {
		case "32":
			pointer_size = 32
		case "64":
			pointer_size = 64
		case:
			pointer_size = 0
		}
	}
	return status_from_success(bool(rz_core_bin_basefind_print(core, pointer_size, state)))
}

// "{" and "}" mark a command, "[" and "]" a heading.
@(private = "file")
WELCOME :: `Welcome to Rizin!

[Fastest way to help yourself]
Type {?**} to search all commands' short descriptions.
Type {?***} to search all commands' long descriptions.
Type {?**e} to search all settings' descriptions.

Type {?} for a list of commands available.
Append {?} to any command to get the list of sub-commands or more details about a specific command.
Append {??} to any command to get the full description of a command, e.g. with examples.

Commands output can be redirected as in a regular shell, see {>?} for more info.
You can grep commands output with the 'internal grep', see {~?} for more info.
You can pipe an internal Rizin command to a system program, see {|?} for more info.

Chain multiple commands with {;}.
Temporary modifiers are your friends, see {@?} for more info, but here some useful ones:
 - {@ } temporarily switch to a different address
 - {@a:<arch>} temporarily switch to a different architecture
 - {@e:<varname>=<varvalue>} temporarily change an eval variable

There are a lot of settings that customize Rizin's behaviour, see them with {el}. Have a look at {e?} to know how to interact with them.
You can save your preferred settings in {~/.rizinrc}.
`

// "h"
@(export)
rz_help_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	is_colored := config.rz_config_get_i(core.config, "scr.color") != 0
	palette := &core.cons.current.pal
	text: string = WELCOME
	start := 0
	for character, i in transmute([]u8)text {
		color: cstring
		switch character {
		case '{':
			color = palette.help
		case '[':
			color = palette.btext
		case '}', ']':
			color = palette.reset
		case:
			continue
		}
		cons.rz_cons_memcat(core.cons, raw_data(text)[start:], c.int(i - start))
		if is_colored {
			print_text(core, color)
		}
		start = i + 1
	}
	cons.rz_cons_memcat(core.cons, raw_data(text)[start:], c.int(len(text) - start))
	return .Ok
}
