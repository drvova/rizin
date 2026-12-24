// SPDX-FileCopyrightText: 2017 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2017 cgvwzq
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// A part of a module, up to an offset which is not included.
Wasm_Reader :: struct {
	buffer: ^util.Buffer,
	offset: u64,
	end:    u64,
}

// Longer than every encoded number.
@(private = "file")
NUMBER_BYTES :: 16

@(private = "file")
read_encoded :: #force_inline proc "contextless" (
	reader: ^Wasm_Reader,
	decode: proc "c" (data, end: [^]u8, value: ^$T) -> c.size_t,
) -> (
	value: T,
	ok: bool,
) {
	if reader.offset >= reader.end {
		return
	}
	bytes: [NUMBER_BYTES]u8 = ---
	count := util.rz_buf_read_at(
		reader.buffer,
		reader.offset,
		raw_data(&bytes),
		min(NUMBER_BYTES, reader.end - reader.offset),
	)
	if count < 1 {
		return
	}
	used := decode(raw_data(&bytes), raw_data(&bytes)[count:], &value)
	if used == 0 {
		return 0, false
	}
	reader.offset += u64(used)
	return value, true
}

wasm_read_u32 :: proc "contextless" (reader: ^Wasm_Reader) -> (value: u32, ok: bool) {
	return read_encoded(reader, util.read_u32_leb128)
}

// Only the lowest 7 bits are used.
wasm_read_u7 :: proc "contextless" (reader: ^Wasm_Reader) -> (value: u8, ok: bool) {
	encoded := wasm_read_u32(reader) or_return
	return u8(encoded & 0x7f), true
}

// Same as wasm_read_u7() for a number which is encoded with a sign.
wasm_read_value_type :: proc "contextless" (reader: ^Wasm_Reader) -> (type: i8, ok: bool) {
	encoded := read_encoded(reader, util.read_i32_leb128) or_return
	return i8(encoded & 0x7f), true
}

wasm_read_flag :: proc "contextless" (reader: ^Wasm_Reader) -> (flag: u8, ok: bool) {
	encoded := wasm_read_u32(reader) or_return
	return u8(encoded & 1), true
}

// The text is not nil and owned by the caller.
wasm_read_text :: proc "contextless" (reader: ^Wasm_Reader) -> (text: cstring, length: u32, ok: bool) {
	length = wasm_read_u32(reader) or_return
	if u64(length) > reader.end - reader.offset {
		return nil, 0, false
	}
	content := new_zeroed_array(u8, u64(length) + 1)
	if content == nil {
		return nil, 0, false
	}
	if length != 0 {
		if util.rz_buf_read_at(reader.buffer, reader.offset, content, u64(length)) != i64(length) {
			util.free(content)
			return nil, 0, false
		}
		reader.offset += u64(length)
	}
	return cstring(content), length, true
}

wasm_read_limits :: proc "contextless" (reader: ^Wasm_Reader) -> (limits: Wasm_Limits, ok: bool) {
	limits.flags = wasm_read_u7(reader) or_return
	limits.initial = wasm_read_u32(reader) or_return
	if limits.flags != 0 {
		limits.maximum = wasm_read_u32(reader) or_return
	}
	return limits, true
}

@(private = "file")
read_byte :: proc "contextless" (reader: ^Wasm_Reader) -> (byte: u8, ok: bool) {
	if reader.offset >= reader.end {
		return
	}
	buffer_read(reader.buffer, reader.offset, &byte) or_return
	reader.offset += 1
	return byte, true
}

// Skip a number with up to 64 bits.
@(private = "file")
skip_number :: proc "contextless" (reader: ^Wasm_Reader) -> bool {
	MAX_BYTES :: 10
	for _ in 0 ..< MAX_BYTES {
		byte := read_byte(reader) or_return
		if byte & 0x80 == 0 {
			return true
		}
	}
	return false
}

// Skip a constant expression, see 3.4.12 and 5.4.9 of the core specification 2.0.
// Returns the number of bytes including the end. The immediates of the instructions
// can contain the byte which ends an expression.
wasm_skip_expression :: proc "contextless" (reader: ^Wasm_Reader) -> (length: u64, ok: bool) {
	start := reader.offset
	for {
		opcode := read_byte(reader) or_return
		switch opcode {
		case WASM_END_OF_CODE:
			return reader.offset - start, true
		// global.get, i32.const, i64.const, ref.null, ref.func
		case 0x23, 0x41, 0x42, 0xd0, 0xd2:
			skip_number(reader) or_return
		// f32.const
		case 0x43:
			reader.offset += 4
		// f64.const
		case 0x44:
			reader.offset += 8
		// vector instructions, only v128.const is constant
		case 0xfd:
			skip_number(reader) or_return
			reader.offset += 16
		}
	}
}
