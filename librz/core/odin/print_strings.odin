// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints strings from the block.
package rz_core

import "core:c"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	// cprint.c
	rz_core_print_string_c_cpp :: proc(core: ^Core) -> [^]u8 ---
}

@(private = "file")
String_End :: enum {
	Block,
	Nil,
	Unprintable,
}

// Prints the text which the options describe.
@(private)
print_stringified :: proc "contextless" (core: ^Core, options: ^util.Stringify_Options) {
	text := util.rz_str_stringify_raw_buffer(options, nil)
	if text == nil {
		return
	}
	defer util.free(text)
	print_text(core, cstring(text))
}

@(private = "file")
print_string_json :: proc "contextless" (core: ^Core, options: util.Stringify_Options) {
	options := options
	options.json = true
	section := section_name_at(core, core.offset)
	defer util.free(rawptr(section))
	length: u32
	text := util.rz_str_stringify_raw_buffer(&options, &length)
	defer util.free(text)
	pj := util.pj_new()
	defer util.pj_free(pj)
	if section == nil || text == nil || pj == nil {
		return
	}
	util.pj_o(pj)
	// The text is escaped already
	util.pj_k(pj, "string")
	util.pj_raw(pj, "\"")
	util.pj_raw(pj, cstring(text))
	util.pj_raw(pj, "\"")
	util.pj_kn(pj, "offset", core.offset)
	util.pj_ks(pj, "section", section)
	util.pj_kn(pj, "length", u64(length))
	util.pj_ks(pj, "type", util.rz_str_enc_as_string(options.encoding))
	util.pj_end(pj)
	print_line(core, cstring(util.pj_string(pj)))
}

@(private = "file")
print_string :: proc "contextless" (core: ^Core, options: ^util.Stringify_Options, mode: Output_Mode) -> Command_Status {
	#partial switch mode {
	case .Standard:
		print_stringified(core, options)
	case .Json:
		print_string_json(core, options^)
	case:
		report_error("core: unsupported output mode\n")
		return .Error
	}
	return .Ok
}

// Prints the string at an offset of the block.
@(private = "file")
print_string_of_block :: proc "contextless" (
	core: ^Core,
	encoding: util.String_Encoding,
	end: String_End,
	mode: Output_Mode,
	offset: u32 = 0,
) -> Command_Status {
	settings := &core.bin.str_search_cfg
	buffer := core.block[offset:]
	length := core.blocksize - offset
	encoding := settings.string_encoding if encoding == .Settings else encoding
	if encoding == .Guess {
		encoding = util.rz_str_guess_encoding_from_buffer(buffer, length)
	}
	options := util.Stringify_Options {
		buffer              = buffer,
		length              = length,
		encoding            = encoding,
		stop_at_nil         = end == .Nil,
		stop_at_unprintable = end == .Unprintable,
		user_unprintable    = settings.user_unprintable if mode == .Standard else nil,
	}
	return print_string(core, &options, mode)
}

@(export)
rz_print_string_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status {
	end := String_End.Block
	if argv[2] == "null" {
		end = .Nil
	} else if argv[2] == "unprintable" {
		end = .Unprintable
	}
	return print_string_of_block(core, util.rz_str_enc_string_as_type(argv[1]), end, mode)
}

// A libc++ string has three words. The lowest bit of the first byte tells whether the last word
// is the address of the text, otherwise the text follows after that byte.
@(export)
rz_print_string_as_libcpp_string_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	bits := u32(config.rz_config_get_i(core.config, "asm.bits"))
	if bits != 32 && bits != 64 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: %u bits are not supported by %s\n", bits, argv[0])
		return .Error
	}
	word_size := bits / 8
	if core.blocksize < 3 * word_size {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: the block size is too small to read string (expected at least %u but got %u bytes).\n",
			3 * word_size,
			core.blocksize,
		)
		return .Error
	}
	if core.block[0] & 1 == 0 {
		return print_string_of_block(core, .Settings, .Nil, mode, 1)
	}
	is_big_endian := bool(config.rz_config_get_b(core.config, "cfg.bigendian"))
	addr := read_word(core.block[2 * word_size:][:word_size], is_big_endian)
	previous := core.offset
	rz_core_seek(core, addr, false)
	rz_core_block_read(core)
	defer {
		rz_core_seek(core, previous, false)
		rz_core_block_read(core)
	}
	return print_string_of_block(core, .Settings, .Nil, mode)
}

// Elements are ^Detected_String.
@(private = "file")
strings_of_block :: proc "contextless" (core: ^Core) -> ^util.List {
	settings := &core.bin.str_search_cfg
	options := util.Scan_Options {
		max_str_length   = c.size_t(core.blocksize),
		min_str_length   = settings.min_length,
		check_ascii_freq = settings.check_ascii_freq,
	}
	found := util.rz_list_newf(util.List_Free(util.rz_detected_string_free))
	if found == nil {
		report_error("core: failed to allocate RzList\n")
		return nil
	}
	if util.rz_scan_strings_raw(core.block, found, &options, 0, u64(core.blocksize), .Guess) < 0 {
		util.rz_list_free(found)
		return nil
	}
	return found
}

@(private = "file")
add_detected_string :: proc "contextless" (core: ^Core, detected: ^util.Detected_String, pj: ^util.Pj) {
	util.pj_o(pj)
	util.pj_kn(pj, "addr", core.offset + detected.address)
	util.pj_kn(pj, "size", u64(detected.size))
	util.pj_kn(pj, "length", u64(detected.length))
	util.pj_ks(pj, "type", util.rz_str_enc_as_string(detected.encoding))
	util.pj_ks(pj, "string", cstring(detected.text))
	util.pj_end(pj)
}

@(export)
rz_print_strings_current_block_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	found := strings_of_block(core)
	if found == nil {
		return .Error
	}
	defer util.rz_list_free(found)
	rz_cmd_state_output_array_start(state)
	node := found.head
	for detected in next_list_value(&node, ^util.Detected_String) {
		if state.mode == .Json {
			add_detected_string(core, detected, state.d.pj)
			continue
		}
		if state.mode != .Quiet {
			rz_print_offset(core.print, core.offset + detected.address, 0, 0, 0, 0, nil)
		}
		options := util.Escape_Options{keep_printable = true}
		escaped := util.rz_str_escape_utf8(cstring(detected.text), &options)
		defer util.free(escaped)
		cons.rz_cons_printf(core.cons, "%s\n", escaped)
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}

@(export)
rz_print_first_string_current_block_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	found := strings_of_block(core)
	if found == nil {
		return .Error
	}
	defer util.rz_list_free(found)
	detected := (^util.Detected_String)(list_first(found))
	if state.mode != .Json {
		if detected != nil {
			print_line(core, cstring(detected.text))
		}
	} else if detected != nil {
		add_detected_string(core, detected, state.d.pj)
	} else {
		util.pj_o(state.d.pj)
		util.pj_end(state.d.pj)
	}
	return .Ok
}

// The number of bytes of the length in front of a Pascal string
@(private = "file")
pascal_length_size :: proc "contextless" (bits: cstring) -> u32 {
	switch bits {
	case "8":
		return 1
	case "16":
		return 2
	case "32":
		return 4
	}
	return 8
}

@(export)
rz_print_pascal_string_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	is_big_endian := bool(config.rz_config_get_b(core.config, "cfg.bigendian"))
	offset := pascal_length_size(argv[1])
	if offset > core.blocksize {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: the block size is too small to read the length (expected at least %u but got %u bytes).\n",
			offset,
			core.blocksize,
		)
		return .Error
	}
	length := read_word(core.block[:offset], is_big_endian)
	if length == 0 {
		report_error("core: string length is zero\n")
		return .Error
	}
	if length > u64(core.blocksize - offset) {
		report_error("core: string length exceeds block size\n")
		return .Error
	}
	options := util.Stringify_Options {
		buffer              = core.block[offset:],
		length              = u32(length),
		encoding            = .Ascii,
		stop_at_nil         = true,
		stop_at_unprintable = true,
	}
	return print_string(core, &options, mode)
}

@(export)
rz_print_string_wrap_width_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	rows: c.int
	columns := cons.rz_cons_get_size(core.cons, &rows)
	width := c.int(config.rz_config_get_i(core.config, "hex.cols")) * 2
	length := min(i64(rows) * i64(columns) / 3, i64(core.blocksize_max))
	if length == 0 {
		return .Ok
	}
	bytes := bytes_at_seek(core, length)
	if bytes == nil {
		return .Error
	}
	defer util.free(bytes)
	// The default number of bytes stands for the whole screen
	options := util.Stringify_Options {
		buffer   = bytes,
		length   = u32(length),
		encoding = .Ascii,
		wrap_at  = u32(columns if width == 32 else width),
	}
	print_stringified(core, &options)
	return .Ok
}

@(export)
rz_print_string_escaped_newlines_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	options := util.Stringify_Options {
		buffer    = core.block,
		length    = core.blocksize,
		encoding  = .Ascii,
		escape_nl = true,
	}
	print_stringified(core, &options)
	return .Ok
}

@(export)
rz_print_string_c_cpp_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	return print_owned_line(core, rz_core_print_string_c_cpp(core))
}

@(export)
rz_print_utf8_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status {
	return print_string_of_block(core, .Utf8, .Nil, mode)
}

@(export)
rz_print_utf16le_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status {
	return print_string_of_block(core, .Utf16_LE, .Nil, mode)
}

@(export)
rz_print_utf32le_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status {
	return print_string_of_block(core, .Utf32_LE, .Nil, mode)
}

@(export)
rz_print_utf16be_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status {
	return print_string_of_block(core, .Utf16_BE, .Nil, mode)
}

@(export)
rz_print_utf32be_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status {
	return print_string_of_block(core, .Utf32_BE, .Nil, mode)
}
