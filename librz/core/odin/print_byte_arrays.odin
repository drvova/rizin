// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints the bytes of a range as an array of a programming language.
package rz_core

import "core:c"
import config "rz:config/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	// cprint.c. The result is released with free().
	rz_core_print_bytes_with_inst :: proc(core: ^Core, bytes: [^]u8, addr: u64, length: c.int) -> [^]u8 ---
}

@(private = "file")
array_size :: proc "contextless" (core: ^Core, argc: c.int, argv: [^]cstring) -> (size: c.int, ok: bool) {
	size = c.int(length_argument(core, argc, argv))
	if i64(size) > i64(core.blocksize_max) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Size exceeds max size (%u)\n", core.blocksize_max)
		return size, false
	}
	if size <= 0 {
		report_error("Size must be greater than 0\n")
		return size, false
	}
	return size, true
}

@(private = "file")
print_code :: proc "contextless" (core: ^Core, code: [^]u8) -> Command_Status {
	if code == nil {
		return .Error
	}
	defer util.free(code)
	if code[0] != 0 {
		print_line(core, cstring(code))
	}
	return .Ok
}

@(private = "file")
print_array :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	type: util.Byte_Array_Type,
) -> Command_Status {
	size, is_valid := array_size(core, argc, argv)
	if !is_valid {
		return .Error
	}
	bytes := bytes_at_seek(core, i64(size))
	if bytes == nil {
		return .Error
	}
	defer util.free(bytes)
	return print_code(core, util.rz_lang_byte_array(bytes, c.size_t(size), type))
}

// Prints the words of the block.
@(private = "file")
print_word_array :: proc "contextless" (core: ^Core, big_endian, little_endian: util.Byte_Array_Type) -> Command_Status {
	type := big_endian if config.rz_config_get_b(core.config, "cfg.bigendian") else little_endian
	return print_code(core, util.rz_lang_byte_array(core.block, c.size_t(core.blocksize), type))
}

@(export)
rz_cmd_print_byte_array_rizin_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_array(core, argc, argv, .Rizin)
}

@(export)
rz_cmd_print_byte_array_asm_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_array(core, argc, argv, .Asm)
}

@(export)
rz_cmd_print_byte_array_bash_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_array(core, argc, argv, .Bash)
}

@(export)
rz_cmd_print_byte_array_c_cpp_bytes_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_array(core, argc, argv, .C_Bytes)
}

@(export)
rz_cmd_print_byte_array_c_cpp_half_word_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return print_word_array(core, .C_Halfwords_BE, .C_Halfwords_LE)
}

@(export)
rz_cmd_print_byte_array_c_cpp_word_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_word_array(core, .C_Words_BE, .C_Words_LE)
}

@(export)
rz_cmd_print_byte_array_c_cpp_double_word_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return print_word_array(core, .C_Doublewords_BE, .C_Doublewords_LE)
}

@(export)
rz_cmd_print_byte_array_golang_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_array(core, argc, argv, .Golang)
}

@(export)
rz_cmd_print_byte_array_java_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_array(core, argc, argv, .Java)
}

@(export)
rz_cmd_print_byte_array_json_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_array(core, argc, argv, .Json)
}

@(export)
rz_cmd_print_byte_array_kotlin_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_array(core, argc, argv, .Kotlin)
}

@(export)
rz_cmd_print_byte_array_nodejs_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_array(core, argc, argv, .Nodejs)
}

@(export)
rz_cmd_print_byte_array_objc_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_array(core, argc, argv, .Objective_C)
}

@(export)
rz_cmd_print_byte_array_python_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_array(core, argc, argv, .Python)
}

@(export)
rz_cmd_print_byte_array_rust_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_array(core, argc, argv, .Rust)
}

@(export)
rz_cmd_print_byte_array_swift_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_array(core, argc, argv, .Swift)
}

@(export)
rz_cmd_print_byte_array_yara_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_array(core, argc, argv, .Yara)
}

// Prints one instruction in every line.
@(export)
rz_cmd_print_byte_array_with_inst_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_block_read(core)
	size, is_valid := array_size(core, argc, argv)
	if !is_valid {
		return .Error
	}
	bytes := bytes_at_seek(core, i64(size))
	if bytes == nil {
		return .Error
	}
	defer util.free(bytes)
	return print_owned_line(core, rz_core_print_bytes_with_inst(core, bytes, core.offset, size))
}
