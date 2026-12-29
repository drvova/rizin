// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints bytes as they are, inflated, or as formatted JSON.
package rz_core

import "core:c"
import config "rz:config/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
print_raw :: proc "contextless" (core: ^Core, argc: c.int, argv: [^]cstring, stops_at_nil: bool) -> Command_Status {
	length := length_argument(core, argc, argv)
	if length < 0 || length > i64(max(c.int)) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: the length %lld is not between 0 and %d\n",
			length,
			max(c.int),
		)
		return .Error
	}
	data := ([^]u8)(util.malloc(c.size_t(max(length, 1))))
	if data == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: cannot allocate %lld byte(s)\n", length)
		return .Error
	}
	defer util.free(data)
	if io.rz_io_read_at_mapped(core.io, core.offset, data, c.size_t(length)) {
		if stops_at_nil {
			length = i64(util.rz_str_nlen(data, c.size_t(length)))
		}
		util.rz_print_raw(core.print, core.offset, data, c.int(length))
	}
	core.cons.newline = !core.cmd_in_backticks
	return .Ok
}

rz_cmd_print_raw_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_raw(core, argc, argv, false)
}

rz_cmd_print_raw_string_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_raw(core, argc, argv, true)
}

rz_cmd_print_raw_colors_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	length := signed_length(core, argc, argv)
	if length < 0 {
		return .Error
	}
	if length == 0 {
		return .Ok
	}
	bytes := bytes_at_seek(core, i64(length))
	if bytes == nil {
		return .Error
	}
	defer util.free(bytes)
	print_color_dump(core, bytes[:length])
	return .Ok
}

@(private = "file")
print_inflated :: proc "contextless" (core: ^Core, shows_sizes: bool) -> Command_Status {
	consumed, produced: c.int
	data := util.rz_inflate(loaded_block(core), c.int(core.blocksize), &consumed, &produced)
	if data == nil {
		return .Error
	}
	defer util.free(data)
	if shows_sizes {
		cons.rz_cons_printf(core.cons, "consumed: %d produced: %d\n", consumed, produced)
	}
	cons.rz_cons_memcat(core.cons, data, produced)
	return .Ok
}

rz_cmd_print_raw_gunzip_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_inflated(core, false)
}

rz_cmd_print_raw_gunzip_verbose_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_inflated(core, true)
}

rz_print_current_block_json_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !util.precondition(core != nil) {
		return .Error
	}
	text := util.rz_str_ndup(loaded_block(core), int(core.blocksize))
	if text == nil {
		return .Error
	}
	defer util.free(rawptr(text))
	has_color := i32(config.rz_config_get_i(core.config, "scr.color")) != 0
	indented := util.rz_print_json_indent(text, c.bool(has_color), "  ", nil)
	if util.str_is_empty(cstring(indented)) {
		util.free(indented)
		report_error("Couldn't find a JSON string.\n")
		return .Error
	}
	return print_owned_line(core, indented)
}
