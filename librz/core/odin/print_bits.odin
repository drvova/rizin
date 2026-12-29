// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints bytes as bits and in base64.
package rz_core

import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

// Prints and releases the text.
@(private = "file")
print_base64 :: proc "contextless" (core: ^Core, text: [^]u8, procedure: cstring) -> Command_Status {
	if text == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "%s: error\n", procedure)
	}
	return print_owned_line(core, text)
}

rz_cmd_base64_encode_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	return print_base64(core, util.rz_base64_encode_dyn(loaded_block(core), c.size_t(core.blocksize)), "rz_base64_encode_dyn")
}

rz_cmd_base64_decode_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	return print_base64(core, util.rz_base64_decode_dyn(loaded_block(core), i64(core.blocksize)), "rz_base64_decode_dyn")
}

@(private = "file")
BITS_PER_INTERRUPT_CHECK :: 0x10000

// The bits of data, the highest one of each byte first. An interrupt leaves the rest out. The result is
// released with free().
@(private = "file")
bits_of :: proc "contextless" (core: ^Core, data: [^]u8, count: int) -> [^]u8 {
	text := ([^]u8)(util.calloc(c.size_t(count) + 1, 1))
	if text == nil {
		report_error("Fail to allocate memory\n")
		return nil
	}
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	for i := 0; i < count && !util.rz_interrupt_is_breaked(core.intr); i += BITS_PER_INTERRUPT_CHECK {
		util.rz_str_bits(text[i:], data[i / 8:], c.int(min(count - i, BITS_PER_INTERRUPT_CHECK)), nil)
	}
	return text
}

rz_print_bitstream_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	length := int(clamped_argument(core, argc, argv, 1, 0))
	skipped := int(clamped_argument(core, argc, argv, 2, 0))
	if length < 0 || (length == 0 && skipped == 0) {
		report_error("`len` should be a positive number\n")
		return .Error
	}
	if skipped < 0 {
		report_error("`skip` should be a positive number\n")
		return .Error
	}
	skipped_bytes, skipped_bits := skipped / 8, skipped % 8
	count := length + (8 if skipped_bits != 0 else 0)
	if count > int(core.blocksize) * 8 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"cannot print %d bits when current block size is %zu bits\n",
			c.int(length),
			c.size_t(core.blocksize) * 8,
		)
		return .Error
	}
	previous := core.offset
	if skipped_bytes != 0 {
		rz_core_seek(core, previous + u64(skipped_bytes), true)
	}
	bits := bits_of(core, loaded_block(core), count)
	if skipped_bytes != 0 {
		rz_core_seek(core, previous, true)
	}
	if bits == nil {
		return .Error
	}
	defer util.free(bits)
	bits[skipped_bits + length] = 0
	print_line(core, cstring(bits[skipped_bits:]))
	return .Ok
}

// Prints the bits of bytes, for a negative number of those in front of the seek.
rz_print_byte_bitstream_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	length := i64(util.rz_num_math_ut64(core.num, argv[1]))
	if length > i64(print_length_max(core)) || length < -i64(print_length_max(core)) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: cannot print more than %u bytes\n",
			print_length_max(core),
		)
		return .Error
	}
	addr := core.offset + u64(min(length, 0))
	size := int(abs(length))
	bytes := ([^]u8)(util.calloc(c.size_t(size), 1))
	if bytes == nil {
		report_error("Fail to allocate memory\n")
		return .Error
	}
	defer util.free(bytes)
	io.rz_io_read_at_mapped(core.io, addr, bytes, c.size_t(size))
	return print_owned_line(core, bits_of(core, bytes, size * 8))
}
