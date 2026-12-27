// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands w for values, strings, bytes and instructions at the current offset. See also
// write_file_commands.odin, write_cache_commands.odin and write_operation_commands.odin.
package rz_core

import "core:c"
import config "rz:config/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// The bytes of a text with hexadecimal digits. The caller owns the result, which is nil if
// the text has none.
write_hex_argument :: proc "contextless" (text: cstring) -> []u8 {
	data := ([^]u8)(util.malloc(c.size_t(len(text)) / 2 + 1))
	if data == nil {
		return nil
	}
	length := util.rz_hex_str2bin(([^]u8)(text), data)
	if length <= 0 {
		util.free(data)
		return nil
	}
	return data[:length]
}

@(private = "file")
write_value :: proc "contextless" (core: ^Core, expression: cstring, size: c.int) -> Command_Status {
	value := data_number(core, expression)
	if core.num.nc.errors != 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Could not convert argument to number\n")
		return .Error
	}
	return data_status(bool(rz_core_write_value_at(core, core.offset, value, size)))
}

// The size depends on the value.
@(export)
rz_write_value_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return write_value(core, argv[1], 0)
}

@(export)
rz_write_value1_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return write_value(core, argv[1], 1)
}

@(export)
rz_write_value2_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return write_value(core, argv[1], 2)
}

@(export)
rz_write_value4_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return write_value(core, argv[1], 4)
}

@(export)
rz_write_value8_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return write_value(core, argv[1], 8)
}

// The commands for incrementing and decrementing only differ in their last character.
@(private = "file")
change_value :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	size: c.int,
) -> Command_Status {
	addend := i64(data_number(core, argv[1])) if argc > 1 else 1
	if util.rz_str_endswith(argv[0], "-") {
		addend = -addend
	}
	return data_status(bool(rz_core_write_value_inc_at(core, core.offset, addend, size)))
}

@(export)
rz_write_1_inc_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return change_value(core, argc, argv, 1)
}

@(export)
rz_write_1_dec_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return change_value(core, argc, argv, 1)
}

@(export)
rz_write_2_inc_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return change_value(core, argc, argv, 2)
}

@(export)
rz_write_2_dec_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return change_value(core, argc, argv, 2)
}

@(export)
rz_write_4_inc_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return change_value(core, argc, argv, 4)
}

@(export)
rz_write_4_dec_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return change_value(core, argc, argv, 4)
}

@(export)
rz_write_8_inc_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return change_value(core, argc, argv, 8)
}

@(export)
rz_write_8_dec_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return change_value(core, argc, argv, 8)
}

@(private = "file")
fail_to_change_bits :: proc "contextless" (core: ^Core) {
	util.rz_log(#procedure, #file, #line, .Error, nil, "core: Failed to write\n")
	core.num.value = 1
}

// Changes the 8 bytes at the current offset to (value & mask) | bits.
@(private = "file")
change_bits :: proc "contextless" (core: ^Core, mask, bits: u64) -> Command_Status {
	is_big_endian := config.rz_config_get_b(core.config, "cfg.bigendian")
	bytes: [size_of(u64)]u8
	if !io.rz_io_read_at_mapped(core.io, core.offset, raw_data(&bytes), len(bytes)) {
		fail_to_change_bits(core)
		return .Ok
	}
	if is_big_endian {
		bytes = transmute([8]u8)u64be(u64(transmute(u64be)bytes) & mask | bits)
	} else {
		bytes = transmute([8]u8)u64le(u64(transmute(u64le)bytes) & mask | bits)
	}
	if !rz_core_write_at(core, core.offset, raw_data(&bytes), len(bytes)) {
		fail_to_change_bits(core)
	}
	return .Ok
}

@(export)
rz_write_bits_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return change_bits(core, max(u64), data_number(core, argv[1]))
}

@(export)
rz_write_unset_bits_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return change_bits(core, ~data_number(core, argv[1]), 0)
}

@(export)
rz_write_zero_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	length := data_number(core, argv[1])
	if length > u64(max(i32)) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot write more than %d bytes\n", max(i32))
		return .Error
	}
	zeros := ([^]u8)(util.calloc(1, c.size_t(length)))
	if zeros == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot allocate %lld bytes\n", length)
		return .Error
	}
	defer util.free(zeros)
	return data_status(bool(rz_core_write_at(core, core.offset, zeros, c.int(length))))
}

@(export)
rz_write_random_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if util.rz_num_is_valid_input(core.num, argv[1]) == 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid length '%s'\n", argv[1])
		return .Error
	}
	length := c.size_t(data_number(core, argv[1]))
	return data_status(bool(rz_core_write_random_at(core, core.offset, length)))
}

@(export)
rz_write_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return data_status(bool(rz_core_write_string_at(core, core.offset, argv[1])))
}

@(export)
rz_write_zero_string_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return data_status(bool(rz_core_write_string_zero_at(core, core.offset, argv[1])))
}

@(export)
rz_write_wide_string_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return data_status(bool(rz_core_write_string_wide_at(core, core.offset, argv[1])))
}

@(export)
rz_write_length_string_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return data_status(bool(rz_core_write_length_string_at(core, core.offset, argv[1])))
}

@(export)
rz_write_base64_encode_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return data_status(bool(rz_core_write_base64_at(core, core.offset, argv[1])))
}

@(export)
rz_write_base64_decode_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return data_status(bool(rz_core_write_base64d_at(core, core.offset, argv[1])))
}

@(export)
rz_write_hex_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return data_status(rz_core_write_hexpair(core, core.offset, argv[1]) > 0)
}

// Fills the block with the bytes.
@(export)
rz_write_block_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	data := write_hex_argument(argv[1])
	if data == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot convert '%s' to hex data.\n", argv[1])
		return .Error
	}
	defer util.free(raw_data(data))
	return data_status(bool(rz_core_write_block(core, core.offset, raw_data(data), len(data))))
}

@(export)
rz_write_mask_set_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	mask := write_hex_argument(argv[1])
	if mask == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot convert '%s' to hex data.\n", argv[1])
		return .Error
	}
	defer util.free(raw_data(mask))
	return data_status(bool(io.rz_io_set_write_mask(core.io, raw_data(mask), len(mask))))
}

@(export)
rz_write_mask_reset_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return data_status(bool(io.rz_io_set_write_mask(core.io, nil, 0)))
}

@(export)
rz_write_duplicate_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	source := data_number(core, argv[1])
	length := c.int(data_number(core, argv[2]))
	if length < 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Negative length is not valid.\n")
		return .Error
	}
	return data_status(bool(rz_core_write_duplicate_at(core, core.offset, source, length)))
}

@(export)
rz_write_extend_zero_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	length := data_number(core, argv[1])
	addr := data_number(core, argv[2]) if argc > 2 else core.offset
	return data_status(bool(rz_core_extend_at(core, addr, length)))
}

@(export)
rz_write_extend_shift_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	distance := i64(data_number(core, argv[1]))
	size := data_number(core, argv[2]) if argc > 2 else 0
	if distance == 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot use '%s' as a distance.\n", argv[1])
		return .Error
	}
	return data_status(bool(rz_core_shift_block(core, core.offset, size, distance)))
}

@(export)
rz_write_extend_hexbytes_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	data := write_hex_argument(argv[1])
	if data == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot convert '%s' to bytes values.\n", argv[1])
		return .Error
	}
	defer util.free(raw_data(data))
	addr := data_number(core, argv[2]) if argc > 2 else core.offset
	if !rz_core_extend_at(core, addr, u64(len(data))) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot extend the file.\n")
		return .Error
	}
	return data_status(bool(rz_core_write_at(core, addr, raw_data(data), c.int(len(data)))))
}

@(private = "file")
Write_Assembly :: proc "c" (core: ^Core, addr: u64, instructions: cstring) -> c.int

@(private = "file")
assemble_arguments :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	write: Write_Assembly,
) -> Command_Status {
	instructions := util.rz_str_array_join(argv[1:], uint(argc - 1), "\n")
	if instructions == nil {
		return .Error
	}
	defer util.free(instructions)
	return data_status(write(core, core.offset, cstring(instructions)) >= 0)
}

@(export)
rz_write_assembly_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return assemble_arguments(core, argc, argv, rz_core_write_assembly)
}

// Fills the rest of the replaced instructions.
@(export)
rz_write_assembly_inside_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return assemble_arguments(core, argc, argv, rz_core_write_assembly_fill)
}

@(export)
rz_write_assembly_file_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	instructions := util.rz_file_slurp(argv[1], nil)
	if instructions == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot read file '%s'\n", argv[1])
		return .Error
	}
	defer util.free(instructions)
	return data_status(rz_core_write_assembly(core, core.offset, cstring(instructions)) >= 0)
}

@(export)
rz_write_assembly_opcode_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return data_status(bool(rz_core_hack(core, argv[1])))
}

@(export)
rz_write_debruijn_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	length := c.int(data_number(core, argv[1]))
	if length < 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid length: %d\n", length)
		return .Error
	}
	pattern := util.rz_debruijn_pattern(length, 0, nil)
	if pattern == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot create Debrujn sequence of length %d\n",
			length,
		)
		return .Error
	}
	defer util.free(pattern)
	return data_status(bool(rz_core_write_string_at(core, core.offset, cstring(pattern))))
}

@(export)
rz_write_debruijn_find_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	value := data_number(core, argv[1])
	is_big_endian := config.rz_config_get_b(core.config, "cfg.bigendian")
	offset := util.rz_debruijn_offset(0, nil, value, is_big_endian)
	if offset < 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Could not find value %llx in Debruijn sequence.\n",
			value,
		)
		return .Error
	}
	cons.rz_cons_printf(core.cons, "%d\n", offset)
	return .Ok
}
