// SPDX-FileCopyrightText: 2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands C for metadata: data, strings, formats, magics, hidden ranges, types
// and spaces. See comment_commands.odin for the comments.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import util "rz:util/odin"

@(private = "file")
list_all :: proc "contextless" (
	core: ^Core,
	type: arch.Analysis_Meta_Type,
	state: ^Command_Output,
) -> Command_Status {
	rz_core_meta_print_list_all(core, type, state)
	return .Ok
}

@(private = "file")
remove :: proc "contextless" (core: ^Core, type: arch.Analysis_Meta_Type) -> Command_Status {
	arch.rz_meta_del(core.analysis, type, core.offset, 1)
	return .Ok
}

@(private = "file")
remove_all :: proc "contextless" (core: ^Core, type: arch.Analysis_Meta_Type) -> Command_Status {
	arch.rz_meta_del(core.analysis, type, 0, max(u64))
	return .Ok
}

// The text of the item is the name of the flag at addr, or text without one.
@(private = "file")
set_with_flag :: proc "contextless" (
	core: ^Core,
	type: arch.Analysis_Meta_Type,
	addr, size: u64,
	text: cstring,
) -> bool {
	item := flag.rz_flag_get_i(core.flags, addr)
	name := item.name if item != nil else nil
	return bool(arch.rz_meta_set(core.analysis, type, addr, size, name if name != nil else text))
}

@(private = "file")
set_with_text :: proc "contextless" (
	core: ^Core,
	type: arch.Analysis_Meta_Type,
	argv: [^]cstring,
) -> Command_Status {
	size := data_number(core, argv[1])
	return data_status(bool(arch.rz_meta_set(core.analysis, type, core.offset, size, argv[2])))
}

@(export)
rz_meta_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return list_all(core, .Any, state)
}

@(export)
rz_meta_list_at_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	rz_core_meta_print_list_at(core, core.offset, state)
	return .Ok
}

@(export)
rz_meta_remove_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return remove(core, .Any)
}

@(export)
rz_meta_remove_all_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return remove_all(core, .Any)
}

@(export)
rz_meta_space_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	util.rz_spaces_add(arch.rz_analysis_get_meta_spaces(core.analysis), argv[1])
	return .Ok
}

@(export)
rz_meta_space_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	rz_core_spaces_print(core, arch.rz_analysis_get_meta_spaces(core.analysis), state)
	return .Ok
}

@(export)
rz_meta_space_rename_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	util.rz_spaces_rename(arch.rz_analysis_get_meta_spaces(core.analysis), argv[1], argv[2])
	return .Ok
}

@(export)
rz_meta_space_remove_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	util.rz_spaces_unset(arch.rz_analysis_get_meta_spaces(core.analysis), argv[1])
	return .Ok
}

@(export)
rz_meta_space_remove_all_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	util.rz_spaces_unset(arch.rz_analysis_get_meta_spaces(core.analysis), nil)
	return .Ok
}

@(private = "file")
size_and_repeat :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> (size, repeat: u64, ok: bool) {
	size = data_number(core, argv[1])
	repeat = data_number(core, argv[2]) if argc > 2 else 1
	if size == 0 || repeat == 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Data size or repeat count cannot be zero\n")
		return 0, 0, false
	}
	return size, repeat, true
}

@(export)
rz_meta_data_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	size, repeat, ok := size_and_repeat(core, argc, argv)
	if !ok {
		return .Error
	}
	addr := core.offset
	for _ in 0 ..< repeat {
		set_with_flag(core, .Data, addr, size, argv[1])
		addr += size
	}
	return .Ok
}

@(export)
rz_meta_data_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return list_all(core, .Data, state)
}

@(export)
rz_meta_data_at_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	size: u64
	if arch.rz_meta_get_at(core.analysis, core.offset, .Data, &size) != nil {
		cons.rz_cons_printf(core.cons, "%llu\n", size)
	}
	return .Ok
}

@(export)
rz_meta_data_remove_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if argc == 1 {
		return remove(core, .Data)
	}
	size, repeat, ok := size_and_repeat(core, argc, argv)
	if !ok {
		return .Error
	}
	addr := core.offset
	for _ in 0 ..< repeat {
		arch.rz_meta_del(core.analysis, .Data, addr, size)
		addr += size
	}
	return .Ok
}

@(export)
rz_meta_data_remove_all_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return remove_all(core, .Data)
}

// The first argument is the size, which is searched without one.
@(private = "file")
add_string :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	encoding: util.String_Encoding,
) -> Command_Status {
	size := data_number(core, argv[1]) if argc > 1 else 0
	return data_status(bool(rz_core_meta_string_add(core, core.offset, size, encoding, nil)))
}

@(export)
rz_meta_string_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return add_string(core, argc, argv, .Guess)
}

@(export)
rz_meta_string_utf8_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return add_string(core, argc, argv, .Utf8)
}

@(export)
rz_meta_string_8bit_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return add_string(core, argc, argv, .Ascii)
}

@(export)
rz_meta_string_wide16_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	is_big_endian := config.rz_config_get_b(core.config, "cfg.bigendian")
	return add_string(core, argc, argv, .Utf16_BE if is_big_endian else .Utf16_LE)
}

@(export)
rz_meta_string_wide32_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	is_big_endian := config.rz_config_get_b(core.config, "cfg.bigendian")
	return add_string(core, argc, argv, .Utf32_BE if is_big_endian else .Utf32_LE)
}

@(export)
rz_meta_string_pascal_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return data_status(bool(rz_core_meta_pascal_string_add(core, core.offset, .Utf8, nil)))
}

@(export)
rz_meta_string_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return list_all(core, .String, state)
}

@(export)
rz_meta_string_at_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	size: u64
	item := arch.rz_meta_get_at(core.analysis, core.offset, .String, &size)
	if item != nil {
		rz_core_meta_print(core, item, core.offset, size, false, state)
	}
	return .Ok
}

@(export)
rz_meta_string_remove_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return remove(core, .String)
}

@(export)
rz_meta_string_remove_all_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return remove_all(core, .String)
}

@(export)
rz_meta_format_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return set_with_text(core, .Format, argv)
}

@(export)
rz_meta_format_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return list_all(core, .Format, state)
}

@(export)
rz_meta_format_remove_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return remove(core, .Format)
}

@(export)
rz_meta_format_remove_all_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return remove_all(core, .Format)
}

@(export)
rz_meta_magic_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return set_with_text(core, .Magic, argv)
}

@(export)
rz_meta_magic_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return list_all(core, .Magic, state)
}

@(export)
rz_meta_magic_remove_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return remove(core, .Magic)
}

@(export)
rz_meta_magic_remove_all_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return remove_all(core, .Magic)
}

@(export)
rz_meta_hidden_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	size := data_number(core, argv[1])
	return data_status(set_with_flag(core, .Hide, core.offset, size, argv[1]))
}

@(export)
rz_meta_hidden_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return list_all(core, .Hide, state)
}

@(export)
rz_meta_hidden_remove_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return remove(core, .Hide)
}

@(export)
rz_meta_hidden_remove_all_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return remove_all(core, .Hide)
}

@(export)
rz_meta_type_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	set_with_flag(core, .Vartype, core.offset, 1, argv[1])
	return .Ok
}

@(export)
rz_meta_type_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return list_all(core, .Vartype, state)
}

@(export)
rz_meta_type_current_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	type := arch.rz_meta_get_string(core.analysis, .Vartype, core.offset)
	if type != nil {
		cons.rz_cons_println(core.cons, type)
	}
	return .Ok
}

@(export)
rz_meta_type_editor_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_meta_editor(core, .Vartype, core.offset)
	return .Ok
}

@(export)
rz_meta_type_remove_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return remove(core, .Vartype)
}

@(export)
rz_meta_type_remove_all_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return remove_all(core, .Vartype)
}
