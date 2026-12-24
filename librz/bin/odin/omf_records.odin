// SPDX-FileCopyrightText: 2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// An OMF file is a sequence of records: a type of one byte, the size of the rest in
// two bytes, the content and a checksum. The dialects OMF166, OMF51 and OMF96 have
// different types of records, but share the coding of numbers, indices and names.

// Record types which are not only used by one dialect.
OMF_DEPLST :: 0x70
OMF166_REGMSK :: 0x72
OMF_THEADR :: 0x80
OMF_LHEADR :: 0x82
OMF_COMMENT :: 0x88
OMF_MODEND :: 0x8a
OMF_EXTDEF :: 0x8c
OMF_PUBDEF :: 0x90
OMF_LINNUM :: 0x94
OMF_LNAMES :: 0x96
OMF_GRPDEF :: 0x9a
OMF_ALIAS :: 0xc6
// Debug information of the compiler. Only the meaning of the one with the included
// files is known.
OMF_UNKNOWN0 :: 0x60
OMF_INCLUDES :: 0x61
OMF_UNKNOWN2 :: 0x62
OMF_UNKNOWN3 :: 0x63
OMF_UNKNOWN4 :: 0x64

OMF_HEADER_SIZE :: 3

// Position in a record, which starts with the header and ends with the checksum.
Omf_Cursor :: struct {
	record: []u8,
	at:     int,
}

omf_cursor :: #force_inline proc "contextless" (buffer: [^]u8, size: c.size_t) -> Omf_Cursor {
	return {buffer[:size], OMF_HEADER_SIZE}
}

// Numbers are little endian. Missing bytes are 0, the cursor moves in any case.
omf_read_u8 :: #force_inline proc "contextless" (cursor: ^Omf_Cursor) -> u8 {
	at := cursor.at
	cursor.at += 1
	return cursor.record[at] if at < len(cursor.record) else 0
}

omf_read_u16 :: proc "contextless" (cursor: ^Omf_Cursor) -> u16 {
	low := u16(omf_read_u8(cursor))
	return low | u16(omf_read_u8(cursor)) << 8
}

omf_read_u32 :: proc "contextless" (cursor: ^Omf_Cursor) -> u32 {
	low := u32(omf_read_u16(cursor))
	return low | u32(omf_read_u16(cursor)) << 16
}

// Read an index of one or two bytes. At least one byte has to follow it, otherwise
// the result is 0 and the cursor does not move.
omf_read_index :: proc "contextless" (cursor: ^Omf_Cursor) -> u16 {
	left := len(cursor.record) - cursor.at
	if left < 2 {
		return 0
	}
	first := cursor.record[cursor.at]
	if first < 0x80 {
		cursor.at += 1
		return u16(first)
	}
	if left < 3 {
		return 0
	}
	second := cursor.record[cursor.at + 1]
	cursor.at += 2
	return u16(first & 0x7f) << 8 | u16(second)
}

// Whether length bytes and the checksum follow the cursor.
omf_has_name :: #force_inline proc "contextless" (cursor: Omf_Cursor, length: u8) -> bool {
	return cursor.at + int(length) + 1 <= len(cursor.record)
}

// Copy a name of length bytes, but at most those which are left in the record. The
// cursor does not move. The last character of a name with 255 is cut off.
omf_copy_name :: proc "contextless" (name: ^Omf_Name, cursor: Omf_Cursor, length: int) {
	copied := min(length, max(len(cursor.record) - cursor.at, 0), OMF_NAME_SIZE - 1)
	if copied > 0 {
		intrinsics.mem_copy_non_overlapping(&name[0], &cursor.record[cursor.at], copied)
	}
	name[copied] = 0
}

// A type of comments.
OMF_COMMENT_FILENAME :: 0x4b

// Copy the rest of a record with the checksum. Returns its length.
omf_read_comment_text :: proc "contextless" (cursor: Omf_Cursor, text: ^Omf_Name) -> u8 {
	length := clamp(len(cursor.record) - cursor.at, 0, OMF_NAME_SIZE)
	omf_copy_name(text, cursor, length)
	return u8(length)
}

omf_text :: #force_inline proc "contextless" (name: ^Omf_Name) -> cstring {
	return cstring(&name[0])
}

// The pointer at an index, or nil if the index is out of range.
omf_at :: #force_inline proc "contextless" (vector: ^util.Pointer_Vector, index: int, $T: typeid) -> ^T {
	values := elements(vector, T)
	return values[index] if uint(index) < uint(len(values)) else nil
}

omf_last :: #force_inline proc "contextless" (vector: ^util.Pointer_Vector, $T: typeid) -> ^T {
	return omf_at(vector, vector_length(vector) - 1, T)
}

// Allocate a zeroed value and add it to the vector, which owns it.
omf_add_new :: proc "contextless" (vector: ^util.Pointer_Vector, $T: typeid) -> ^T {
	value := new_zeroed(T)
	if value != nil {
		append_pointer(vector, value)
	}
	return value
}

// Create the vectors, whose elements have no other owner.
omf_init_vectors :: proc "contextless" (vectors: []^^util.Pointer_Vector) -> bool {
	for vector in vectors {
		vector^ = util.rz_pvector_new(util.free)
		if vector^ == nil {
			return false
		}
	}
	return true
}

omf_free_vectors :: proc "contextless" (vectors: []^util.Pointer_Vector) {
	for vector in vectors {
		if vector != nil {
			util.rz_pvector_free(vector)
		}
	}
}

@(private = "file")
size_of_record :: #force_inline proc "contextless" (record: []u8) -> u16 {
	return u16(record[1]) | u16(record[2]) << 8
}

// Whether data starts with a complete record, whose bytes have the sum 0. A checksum
// of 0 means that there is none.
@(private = "file")
is_checksum_ok :: proc "contextless" (data: []u8) -> bool {
	if len(data) < OMF_HEADER_SIZE {
		log_error("Invalid record (too short)\n", "rz_bin_checksum_omf_ok")
		return false
	}
	size := size_of_record(data)
	if size == 0 || size == max(u16) || len(data) < int(size) + OMF_HEADER_SIZE {
		return false
	}
	record := data[:int(size) + OMF_HEADER_SIZE]
	if record[len(record) - 1] == 0 {
		return true
	}
	sum: u8
	for value in record {
		sum += value
	}
	return sum == 0
}

// Load the record at the start of data and return its size, or 0 if it is invalid.
@(private = "file")
load_record :: proc "contextless" (object: ^Omf_Object, data: []u8, file_offset: u64) -> int {
	if !object.is_valid_omf_type(data[0]) || !is_checksum_ok(data) {
		return 0
	}
	record := Omf_Record {
		type = data[0],
		size = size_of_record(data),
	}
	if record.size > object.max_record_size() {
		log_error("Invalid record (too long)\n", "rz_bin_format_omf_load_record_omf")
		return 0
	}
	size := int(record.size) + OMF_HEADER_SIZE
	record.checksum = data[size - 1]
	if !object.load_omf_content(object.target_obj, &record, raw_data(data), file_offset, c.size_t(size)) {
		return 0
	}
	return size
}

omf_load_all_records :: proc "contextless" (object: ^Omf_Object, data: []u8) -> bool {
	object.init_internal_storage(object.target_obj)
	at := 0
	for at < len(data) {
		size := load_record(object, data[at:], u64(at))
		if size == 0 {
			return false
		}
		at += size
	}
	object.bits = object.get_bits(object.target_obj)
	object.post_init(object.target_obj)
	return true
}

// Read the names of an LNAMES record.
omf_load_names :: proc "contextless" (names: ^util.Pointer_Vector, record: ^Omf_Record, cursor: ^Omf_Cursor) -> bool {
	if names == nil || record.size <= 3 {
		return false
	}
	for cursor.at < len(cursor.record) - 1 {
		length := omf_read_u8(cursor)
		// A name can include the checksum.
		if cursor.at + int(length) > len(cursor.record) {
			log_error("Invalid Lnames record (bad size)\n", "load_omf_lnames")
			return false
		}
		index := u16(vector_length(names))
		name := omf_add_new(names, Omf_Logical_Name)
		if name == nil {
			return false
		}
		omf_copy_name(&name.name, cursor^, int(length))
		name.index = index
		omf_trace_name(name, length)
		cursor.at += int(length)
	}
	return true
}

omf_log_invalid_type :: proc "contextless" (type: u8, procedure: cstring) {
	util.rz_log(procedure, #file, #line, .Error, nil, "Invalid record type: 0x%02x\n", c.int(type))
}

Omf_Dialect :: enum {
	None,
	Omf166,
	Omf51,
	Omf96,
}

// Detect the dialect by the first record, which has the name of the source file or
// of the translator.
omf_dialect_of :: proc "contextless" (buffer: ^util.Buffer) -> Omf_Dialect {
	length := util.rz_buf_size(buffer)
	type: u8
	size: u16le
	if length == 0 || util.rz_buf_read_at(buffer, 0, &type, 1) == 0 || !buffer_read(buffer, 1, &size) {
		return .None
	}
	dialect := Omf_Dialect.None
	switch type {
	case OMF_THEADR, OMF_LHEADR:
		name_length: u8
		if !buffer_read(buffer, 3, &name_length) ||
		   int(name_length) + 2 != int(size) ||
		   length < u64(size) + OMF_HEADER_SIZE {
			return .None
		}
		for i in 0 ..< u64(name_length) {
			character: u8
			if util.rz_buf_read_at(buffer, 4 + i, &character, 1) == 0 || character > 0x7f {
				return .None
			}
		}
		dialect = .Omf96
	case OMF_DEPLST, OMF166_REGMSK:
		translator: [5]u8
		if length < u64(size) + OMF_HEADER_SIZE || !buffer_read(buffer, 5, &translator) {
			return .None
		}
		switch string(translator[:]) {
		case "C166 ", "A166 ":
			dialect = .Omf166
		case "CX51 ", "AX51 ":
			dialect = .Omf51
		}
	}
	if dialect == .None {
		return .None
	}
	start: [1024]u8
	util.rz_buf_read_at(buffer, 0, &start[0], len(start))
	return dialect if is_checksum_ok(start[:]) else .None
}

// Orders Omf_Line by address, line and file name.
omf_compare_lines :: proc "c" (a, b, user: rawptr) -> c.int {
	a, b := (^Omf_Line)(a), (^Omf_Line)(b)
	if a.address != b.address {
		return -1 if a.address < b.address else 1
	}
	if a.line_number != b.line_number {
		return -1 if a.line_number < b.line_number else 1
	}
	return util.strcmp(omf_text(&a.filename), omf_text(&b.filename))
}
