// SPDX-FileCopyrightText: 2024 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

@(private = "file")
LEB128_CONTINUE :: 0x80
@(private = "file")
LEB128_SIGN :: 0x40

// The reader takes ownership of data if owned is true.
reader_new :: proc "contextless" (data: [^]u8, length: u64, big_endian, owned: bool) -> ^Endian_Reader {
	if !util.precondition(data != nil) {
		return nil
	}
	reader := (^Endian_Reader)(util.calloc(1, size_of(Endian_Reader)))
	if reader == nil {
		return nil
	}
	reader^ = {
		data       = data,
		owned      = owned,
		length     = length,
		big_endian = big_endian,
	}
	return reader
}

reader_free :: proc "contextless" (reader: ^Endian_Reader) {
	if reader == nil {
		return
	}
	if reader.owned {
		util.free(reader.data)
		util.ht_up_free(reader.relocations)
	}
	util.free(reader)
}

// Copy which starts at the beginning again. It must not be released.
reader_rewound :: proc "contextless" (reader: ^Endian_Reader) -> Endian_Reader {
	copy := reader^
	copy.offset = 0
	return copy
}

reader_remaining :: #force_inline proc "contextless" (reader: ^Endian_Reader) -> u64 {
	return reader.length - reader.offset if reader.length > reader.offset else 0
}

// Whether length bytes can be read. A sum of offset and length could wrap around.
reader_has :: #force_inline proc "contextless" (reader: ^Endian_Reader, length: u64) -> bool {
	return reader.data != nil && reader.offset <= reader.length && length <= reader.length - reader.offset
}

// Positions after the end are valid, but nothing can be read there. Positions
// which do not fit into a signed number are not.
reader_seek :: #force_inline proc "contextless" (reader: ^Endian_Reader, offset: u64) -> bool {
	if !util.precondition(reader != nil) || i64(offset) < 0 {
		return false
	}
	reader.offset = offset
	return true
}

// Moves the position by a distance which can be negative.
reader_move :: proc "contextless" (reader: ^Endian_Reader, distance: i64) -> bool {
	position := reader.offset + u64(distance)
	if position > reader.offset if distance < 0 else position < reader.offset {
		return false
	}
	reader.offset = position
	return true
}

// Reads an unsigned number in the byte order of the section.
reader_read :: #force_inline proc "contextless" (reader: ^Endian_Reader, $T: typeid) -> (value: T, ok: bool) {
	if !reader_has(reader, size_of(T)) {
		return
	}
	value = intrinsics.unaligned_load((^T)(reader.data[reader.offset:]))
	when size_of(T) > 1 {
		if reader.big_endian != (ODIN_ENDIAN == .Big) {
			value = intrinsics.byte_swap(value)
		}
	}
	reader.offset += size_of(T)
	return value, true
}

reader_read_u24 :: proc "contextless" (reader: ^Endian_Reader) -> (value: u64, ok: bool) {
	if !reader_has(reader, 3) {
		return
	}
	bytes := reader.data[reader.offset:][:3]
	reader.offset += 3
	if reader.big_endian {
		return u64(bytes[0]) << 16 | u64(bytes[1]) << 8 | u64(bytes[2]), true
	}
	return u64(bytes[2]) << 16 | u64(bytes[1]) << 8 | u64(bytes[0]), true
}

// The low half is first.
reader_read_u128 :: proc "contextless" (reader: ^Endian_Reader) -> (value: [2]u64, ok: bool) {
	if !reader_has(reader, 16) {
		return
	}
	first, _ := reader_read(reader, u64)
	second, _ := reader_read(reader, u64)
	return {second, first} if reader.big_endian else {first, second}, true
}

// Reads an ULEB128 number.
reader_read_unsigned :: #force_inline proc "contextless" (reader: ^Endian_Reader) -> (value: u64, ok: bool) {
	if !reader_has(reader, 1) {
		return
	}
	// Most numbers have one byte.
	first := reader.data[reader.offset]
	if first & LEB128_CONTINUE == 0 {
		reader.offset += 1
		return u64(first), true
	}
	length := util.read_u64_leb128(reader.data[reader.offset:], reader.data[reader.length:], &value)
	reader.offset += u64(length)
	return value, length > 0
}

// Reads a SLEB128 number.
reader_read_signed :: #force_inline proc "contextless" (reader: ^Endian_Reader) -> (value: i64, ok: bool) {
	if !reader_has(reader, 1) {
		return
	}
	first := reader.data[reader.offset]
	if first & LEB128_CONTINUE == 0 {
		reader.offset += 1
		return i64(first) - i64(first & LEB128_SIGN) * 2, true
	}
	length := util.read_i64_leb128(reader.data[reader.offset:], reader.data[reader.length:], &value)
	reader.offset += u64(length)
	return value, length > 0
}

// Reads a string with its NUL byte. The result is borrowed from the section.
reader_read_string :: proc "contextless" (reader: ^Endian_Reader) -> (text: cstring, ok: bool) {
	if !reader_has(reader, 1) {
		return
	}
	data := reader.data[reader.offset:]
	remaining := reader_remaining(reader)
	length := u64(util.rz_str_nlen(data, c.size_t(remaining)))
	if length >= remaining {
		return
	}
	reader.offset += length + 1
	return cstring(data), true
}

// Skips length bytes and returns their address.
reader_take :: proc "contextless" (reader: ^Endian_Reader, length: u64) -> (data: [^]u8, ok: bool) {
	if !reader_has(reader, length) {
		return
	}
	data = reader.data[reader.offset:]
	reader.offset += length
	return data, true
}

// Skips length bytes and returns a reader for them. Offsets have the same
// meaning in both readers, relocations depend on it.
reader_split :: proc "contextless" (reader: ^Endian_Reader, length: u64) -> (part: Endian_Reader, ok: bool) {
	if !reader_has(reader, length) {
		return
	}
	part = reader^
	part.length = reader.offset + length
	part.owned = false
	reader.offset += length
	return part, true
}

// Skips length bytes and returns a block of them, which starts at offset 0.
reader_read_block :: proc "contextless" (reader: ^Endian_Reader, length: u64) -> (block: Dwarf_Block, ok: bool) {
	block.length = length
	block.data, ok = reader_take(reader, length)
	if ok {
		block.big_endian = reader.big_endian
	}
	return
}

// Reads the length of a unit, which also tells whether it has the 64 bit format.
reader_read_initial_length :: proc "contextless" (reader: ^Endian_Reader) -> (length: u64, is_64bit, ok: bool) {
	MAX_LENGTH :: 0xfffffff0
	FORMAT_64_BIT :: 0xffffffff

	short := reader_read(reader, u32) or_return
	switch {
	case short <= MAX_LENGTH:
		return u64(short), false, true
	case short == FORMAT_64_BIT:
		length = reader_read(reader, u64) or_return
		return length, true, true
	}
	util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid initial length: 0x%x\n", short)
	return
}

// Largest address of address_size bytes. Sizes which can not be read count as 8.
address_mask :: #force_inline proc "contextless" (address_size: u8) -> u64 {
	return max(u64) if address_size == 0 || address_size >= 8 else 1 << (address_size * 8) - 1
}

// Returns the relocated value at the offset, or value if there is none.
@(private = "file")
relocated :: #force_inline proc "contextless" (reader: ^Endian_Reader, offset, value: u64) -> u64 {
	if reader.relocations == nil || reader.relocations.size == 0 {
		return value
	}
	addend := (^u64)(util.ht_up_find(reader.relocations, offset, nil))
	if addend == nil {
		return value
	}
	when BUILD_DEBUG {
		util.rz_log(#procedure, #file, #line, .Debug, nil, "Relocating 0x%llx\n", offset)
	}
	return addend^
}

// Reads a number with the size of an offset in the 64 bit or 32 bit format.
reader_read_offset :: proc "contextless" (reader: ^Endian_Reader, is_64bit: bool) -> (value: u64, ok: bool) {
	offset := reader.offset
	if is_64bit {
		value = reader_read(reader, u64) or_return
	} else {
		value = u64(reader_read(reader, u32) or_return)
	}
	return relocated(reader, offset, value), true
}

reader_read_address :: proc "contextless" (reader: ^Endian_Reader, address_size: u8) -> (value: u64, ok: bool) {
	offset := reader.offset
	switch address_size {
	case 1:
		value = u64(reader_read(reader, u8) or_return)
	case 2:
		value = u64(reader_read(reader, u16) or_return)
	case 4:
		value = u64(reader_read(reader, u32) or_return)
	case 8:
		value = reader_read(reader, u64) or_return
	case:
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"DWARF: unexpected address size: %u\n",
			c.uint(address_size),
		)
		return
	}
	return relocated(reader, offset, value), true
}
