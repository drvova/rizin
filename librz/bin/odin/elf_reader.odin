// SPDX-FileCopyrightText: 2021 08A <dev@08a.re>
// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Reads values and records of an ELF file in its byte order.
package rz_bin

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// The part of a record which was not decoded yet.
Elf_Record :: struct {
	data:       [^]u8,
	big_endian: bool,
}

// Whether the numbers of the file have to be swapped for this machine.
@(private = "file")
is_foreign :: #force_inline proc "contextless" (big_endian: bool) -> bool {
	return big_endian != (ODIN_ENDIAN == .Big)
}

// Decodes the next field. The record must have enough bytes left.
elf_next :: #force_inline proc "contextless" (record: ^Elf_Record, $T: typeid) -> T {
	value := intrinsics.unaligned_load((^T)(record.data))
	record.data = record.data[size_of(T):]
	when size_of(T) > 1 {
		if is_foreign(record.big_endian) {
			value = intrinsics.byte_swap(value)
		}
	}
	return value
}

// Whether all bytes could be read.
elf_read_bytes :: proc "contextless" (object: ^Elf_Object($A, $P, $S), offset: u64, data: []u8) -> bool {
	return util.rz_buf_read_at(object.b, offset, raw_data(data), u64(len(data))) == i64(len(data))
}

// Reads a whole record into storage.
elf_read_record :: proc "contextless" (
	object: ^Elf_Object($A, $P, $S),
	offset: u64,
	storage: []u8,
) -> (
	record: Elf_Record,
	ok: bool,
) {
	elf_read_bytes(object, offset, storage) or_return
	return {raw_data(storage), bool(object.big_endian)}, true
}

// Reads one number.
elf_read :: proc "contextless" (object: ^Elf_Object($A, $P, $S), offset: u64, $T: typeid) -> (value: T, ok: bool) {
	storage: [size_of(T)]u8
	record := elf_read_record(object, offset, storage[:]) or_return
	return elf_next(&record, T), true
}

// Reads one number and moves the offset behind it, unless it fails.
elf_read_next :: proc "contextless" (object: ^Elf_Object($A, $P, $S), offset: ^u64, $T: typeid) -> (value: T, ok: bool) {
	value = elf_read(object, offset^, T) or_return
	offset^ += size_of(T)
	return value, true
}

// Whether the array is in the file and not empty. The numbers have the size of
// an address of the file.
elf_is_array_in_file :: proc "contextless" (object: ^Elf_Object($A, $P, $S), offset, length, entry_size: A) -> bool {
	size, is_too_large := intrinsics.overflow_mul(length, entry_size)
	end, wraps := intrinsics.overflow_add(offset, size)
	return !is_too_large && !wraps && size != 0 && u64(end) <= object.size
}

// The sum of two numbers of the file, not ok if it is too large for an address.
elf_add :: #force_inline proc "contextless" (a, b: $A) -> (sum: A, ok: bool) {
	wraps: bool
	sum, wraps = intrinsics.overflow_add(a, b)
	return sum, !wraps
}

// Returns nil if there is no memory left. The value is zero.
elf_allocate :: #force_inline proc "contextless" ($T: typeid) -> ^T {
	return (^T)(util.calloc(1, size_of(T)))
}

elf_free_text :: #force_inline proc "contextless" (text: cstring) {
	util.free(rawptr(text))
}

elf_log :: #force_no_inline proc "contextless" (
	level: util.Log_Level,
	message, procedure: cstring,
	location := #caller_location,
) {
	util.rz_log(procedure, #file, u32(location.line), level, nil, "%s", message)
}

// Logs a message with a format for one number of 64 bits.
elf_log_number :: #force_no_inline proc "contextless" (
	level: util.Log_Level,
	format: cstring,
	number: u64,
	procedure: cstring,
	location := #caller_location,
) {
	util.rz_log(procedure, #file, u32(location.line), level, nil, format, number)
}

// Reads the number and moves the offset for the C functions below.
@(private = "file")
read_to :: #force_inline proc "contextless" (object: ^Elf_Object($A, $P, $S), offset: ^u64, result: ^$T) -> c.bool {
	if !util.precondition(object != nil && offset != nil && result != nil) {
		return false
	}
	value, ok := elf_read_next(object, offset, T)
	if ok {
		result^ = value
	}
	return c.bool(ok)
}

@(export)
Elf32_rz_bin_elf_read_addr :: proc "c" (object: ^Elf32_Object, offset: ^u64, result: ^u32) -> c.bool {
	return read_to(object, offset, result)
}

@(export)
Elf64_rz_bin_elf_read_addr :: proc "c" (object: ^Elf64_Object, offset: ^u64, result: ^u64) -> c.bool {
	return read_to(object, offset, result)
}

@(export)
Elf32_rz_bin_elf_read_word_xword :: proc "c" (object: ^Elf32_Object, offset: ^u64, result: ^u32) -> c.bool {
	return read_to(object, offset, result)
}

@(export)
Elf64_rz_bin_elf_read_word_xword :: proc "c" (object: ^Elf64_Object, offset: ^u64, result: ^u64) -> c.bool {
	return read_to(object, offset, result)
}

@(export)
Elf32_rz_bin_elf_read_sword_sxword :: proc "c" (object: ^Elf32_Object, offset: ^u64, result: ^i32) -> c.bool {
	return read_to(object, offset, result)
}

@(export)
Elf64_rz_bin_elf_read_sword_sxword :: proc "c" (object: ^Elf64_Object, offset: ^u64, result: ^i64) -> c.bool {
	return read_to(object, offset, result)
}
