// SPDX-FileCopyrightText: 2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands y.
package rz_core

import "core:c"
import util "rz:util/odin"

// The length in the first argument, or 0 without one.
@(private = "file")
yank_length :: proc "contextless" (core: ^Core, argc: c.int, argv: [^]cstring) -> (length: u64, ok: bool) {
	if argc < 2 {
		return 0, true
	}
	length = data_number(core, argv[1])
	if i64(length) < 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Yank length cannot be negative\n")
		return 0, false
	}
	return length, true
}

@(private = "file")
print_yanked :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	print: proc "c" (core: ^Core, position: u64) -> c.bool,
) -> Command_Status {
	position, ok := yank_length(core, argc, argv)
	return data_status(ok && bool(print(core, position)))
}

@(export)
rz_yank_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if argc == 1 {
		rz_core_yank_dump(core, 0, state)
		return .Ok
	}
	length, ok := yank_length(core, argc, argv)
	if ok {
		rz_core_yank(core, core.offset, length)
	}
	return data_status(ok)
}

@(export)
rz_yank_editor_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	old := rz_core_yank_as_string(core, 0)
	if old == nil {
		return .Error
	}
	defer util.free(rawptr(old))
	new := rz_core_editor(core, nil, old)
	if new == nil {
		return .Error
	}
	defer util.free(rawptr(new))
	return data_status(bool(rz_core_yank_hexpair(core, new)))
}

@(export)
rz_yank_file_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	length, ok := yank_length(core, argc, argv)
	return data_status(ok && bool(rz_core_yank_file(core, length, core.offset, argv[2])))
}

@(export)
rz_yank_whole_file_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return data_status(bool(rz_core_yank_file_all(core, argv[1])))
}

@(export)
rz_yank_print_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_yanked(core, argc, argv, rz_core_yank_print)
}

@(export)
rz_yank_string_print_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_yanked(core, argc, argv, rz_core_yank_print_string)
}

@(export)
rz_yank_hex_print_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_yanked(core, argc, argv, rz_core_yank_print_hexdump)
}

@(export)
rz_yank_string_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	length, ok := yank_length(core, argc, argv)
	return data_status(ok && bool(rz_core_yank_string(core, core.offset, length)))
}

@(export)
rz_yank_to_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	length, ok := yank_length(core, argc, argv)
	return data_status(ok && bool(rz_core_yank_to(core, length, data_number(core, argv[2]))))
}

@(export)
rz_yank_hexpairs_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return data_status(bool(rz_core_yank_hexpair(core, argv[1])))
}

@(export)
rz_yank_paste_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	length, ok := yank_length(core, argc, argv)
	return data_status(ok && bool(rz_core_yank_paste(core, core.offset, length)))
}
