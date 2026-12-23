// SPDX-FileCopyrightText: 2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"

// A tree of maps, arrays and values, which can be printed as JSON or YAML.
// This is the opaque RzStructuredData of rz_structured_data.h.
Structured_Data :: struct {
	value: Structured_Value,
}

@(private = "file")
Structured_Map :: struct {
	// Its keys are those of the vector below.
	children: ^HtSP,
	// Owns the keys and has them in the order in which they were added.
	keys:     ^Pointer_Vector,
}

@(private = "file")
Structured_Array :: struct {
	children: ^Pointer_Vector,
}

@(private = "file")
Hexadecimal :: distinct u64

@(private = "file")
Structured_Value :: union {
	// nil is the null value.
	Structured_Map,
	Structured_Array,
	u64,
	Hexadecimal,
	i64,
	f64,
	f32,
	bool,
	// Allocated with malloc().
	cstring,
}

// Mirrors RzStructuredDataBlock.
Structured_Data_Block :: enum u32 {
	Map,
	Array,
}

// Mirrors RzStructuredDataFormat. A value from C can be out of range.
Structured_Data_Format :: enum u32 {
	Default,
	Colon,
	Hexdump,
}

// Mirrors RzStructuredDataIterator.
Structured_Data_Iterator :: struct {
	new_struct:   proc "c" (user: rawptr, block: Structured_Data_Block, count: c.size_t),
	end_struct:   proc "c" (user: rawptr),
	key:          proc "c" (user: rawptr, key: cstring),
	val_unsigned: proc "c" (user: rawptr, value: u64, hex: c.bool),
	val_signed:   proc "c" (user: rawptr, value: i64),
	val_double:   proc "c" (user: rawptr, value: f64),
	val_bool:     proc "c" (user: rawptr, value: c.bool),
	val_string:   proc "c" (user: rawptr, value: cstring),
	val_null:     proc "c" (user: rawptr),
	// Optional, val_double is called if it is nil.
	val_float:    proc "c" (user: rawptr, value: f32),
}

// test_structured_data_iterator_layout checks the C side of the same layout.
#assert(offset_of(Structured_Data_Iterator, new_struct) == 0)
#assert(offset_of(Structured_Data_Iterator, end_struct) == size_of(rawptr))
#assert(offset_of(Structured_Data_Iterator, key) == 2 * size_of(rawptr))
#assert(offset_of(Structured_Data_Iterator, val_unsigned) == 3 * size_of(rawptr))
#assert(offset_of(Structured_Data_Iterator, val_signed) == 4 * size_of(rawptr))
#assert(offset_of(Structured_Data_Iterator, val_double) == 5 * size_of(rawptr))
#assert(offset_of(Structured_Data_Iterator, val_bool) == 6 * size_of(rawptr))
#assert(offset_of(Structured_Data_Iterator, val_string) == 7 * size_of(rawptr))
#assert(offset_of(Structured_Data_Iterator, val_null) == 8 * size_of(rawptr))
#assert(offset_of(Structured_Data_Iterator, val_float) == 9 * size_of(rawptr))
#assert(size_of(Structured_Data_Iterator) == 10 * size_of(rawptr))

@(private = "file")
HEXDUMP_ROW :: 16

// "00 " for every byte, "|", the characters, "|" and "\n".
@(private = "file")
HEXDUMP_ROW_WIDTH :: 3 * HEXDUMP_ROW + 1 + HEXDUMP_ROW + 1 + 1

@(private = "file")
write_hex_byte :: #force_inline proc "contextless" (output: []u8, byte: u8, separator: u8) {
	digits := "0123456789abcdef"
	output[0] = digits[byte >> 4]
	output[1] = digits[byte & 0xf]
	output[2] = separator
}

@(private = "file")
bytes_to_colons :: proc "contextless" (data: []u8) -> cstring {
	size, overflow := intrinsics.overflow_mul(len(data), 3)
	if overflow {
		return nil
	}
	output := ([^]u8)(malloc(c.size_t(size)))
	if output == nil {
		return nil
	}
	for byte, i in data {
		write_hex_byte(output[3 * i:][:3], byte, ':')
	}
	// Replaces the last colon.
	output[size - 1] = 0
	return cstring(output)
}

@(private = "file")
bytes_to_hexdump :: proc "contextless" (data: []u8) -> cstring {
	rows := (len(data) - 1) / HEXDUMP_ROW + 1
	size, overflow := intrinsics.overflow_mul(rows, HEXDUMP_ROW_WIDTH)
	if overflow {
		return nil
	}
	output := ([^]u8)(malloc(c.size_t(size)))
	if output == nil {
		return nil
	}
	memset(output, ' ', c.size_t(size))
	left := data
	for i in 0 ..< rows {
		row := output[i * HEXDUMP_ROW_WIDTH:][:HEXDUMP_ROW_WIDTH]
		characters := row[3 * HEXDUMP_ROW + 1:]
		row[3 * HEXDUMP_ROW] = '|'
		characters[HEXDUMP_ROW] = '|'
		characters[HEXDUMP_ROW + 1] = '\n'
		for byte, j in left[:min(len(left), HEXDUMP_ROW)] {
			write_hex_byte(row[3 * j:][:3], byte, ' ')
			characters[j] = byte if byte >= ' ' && byte <= '~' else '.'
		}
		left = left[min(len(left), HEXDUMP_ROW):]
	}
	// Replaces the last new line.
	output[size - 1] = 0
	return cstring(output)
}

@(private = "file")
bytes_to_string :: proc "contextless" (data: [^]u8, length: c.size_t, format: Structured_Data_Format) -> cstring {
	if length == 0 {
		return rz_str_dup("")
	}
	if length > c.size_t(max(int)) {
		return nil
	}
	switch format {
	case .Colon:
		return bytes_to_colons(data[:length])
	case .Hexdump:
		return bytes_to_hexdump(data[:length])
	case .Default:
	}
	if length > c.size_t(max(c.int)) {
		return nil
	}
	return cstring(rz_hex_bin2strdup(data, c.int(length)))
}

@(private = "file")
new_data :: proc "contextless" (value: Structured_Value) -> ^Structured_Data {
	data := (^Structured_Data)(malloc(size_of(Structured_Data)))
	if data != nil {
		data.value = value
	}
	return data
}

// Takes the ownership of value, which must not be nil.
@(private = "file")
new_string :: proc "contextless" (value: cstring) -> ^Structured_Data {
	data := new_data(value)
	if data == nil {
		free(rawptr(value))
	}
	return data
}

@(private = "file")
new_number :: proc "contextless" (number: u64, hex: c.bool) -> ^Structured_Data {
	return new_data(Hexadecimal(number)) if hex else new_data(number)
}

// Returns nil if data is not a map.
@(private = "file")
as_map :: #force_inline proc "contextless" (data: ^Structured_Data) -> ^Structured_Map {
	return &data.value.(Structured_Map) or_else nil if data != nil else nil
}

// Returns nil if data is not an array.
@(private = "file")
as_array :: #force_inline proc "contextless" (data: ^Structured_Data) -> ^Structured_Array {
	return &data.value.(Structured_Array) or_else nil if data != nil else nil
}

// Add child, which is freed on failure. It is nil if its allocation failed.
// With CHECKS_LEVEL 0, parent is nil if it is not a map.
@(private = "file")
map_add :: proc "contextless" (parent: ^Structured_Map, key: cstring, child: ^Structured_Data) -> bool {
	if parent == nil || child == nil || key == nil || ([^]u8)(key)[0] == 0 {
		rz_structured_data_free(child)
		rz_log(#procedure, #file, #line, .Error, nil, "struct_factory: invalid key: '%s'\n", key)
		return false
	}

	owned_key := rz_str_dup(key)
	result: Hash_Result = .Error
	if owned_key != nil {
		result = ht_sp_insert_ex(parent.children, owned_key, child, nil)
	}
	if result == .Inserted {
		if rz_vector_push(&parent.keys.v, &owned_key) != nil {
			return true
		}
		// Frees child as well.
		ht_sp_delete(parent.children, owned_key)
		result = .Error
	} else {
		rz_structured_data_free(child)
	}
	free(rawptr(owned_key))
	if result == .Existing {
		rz_log(#procedure, #file, #line, .Error, nil, "struct_factory: found duplicated key: '%s'\n", key)
	} else {
		rz_log(#procedure, #file, #line, .Error, nil, "struct_factory: cannot add value with key: '%s'\n", key)
	}
	return false
}

// Add child, which is freed on failure. It is nil if its allocation failed.
// With CHECKS_LEVEL 0, parent is nil if it is not an array.
@(private = "file")
array_add :: proc "contextless" (parent: ^Structured_Array, child: ^Structured_Data) -> bool {
	child := child
	if parent == nil || child == nil || rz_vector_push(&parent.children.v, &child) == nil {
		rz_log(#procedure, #file, #line, .Error, nil, "struct_factory: invalid array value\n")
		rz_structured_data_free(child)
		return false
	}
	return true
}

@(private = "file")
iterate :: proc "contextless" (data: ^Structured_Data, iterator: ^Structured_Data_Iterator, user: rawptr) {
	switch value in data.value {
	case Structured_Map:
		keys := ([^]cstring)(value.keys.v.a)[:value.keys.v.len]
		iterator.new_struct(user, .Map, len(keys))
		for key in keys {
			iterator.key(user, key)
			iterate((^Structured_Data)(ht_sp_find(value.children, key, nil)), iterator, user)
		}
		iterator.end_struct(user)
	case Structured_Array:
		children := ([^]^Structured_Data)(value.children.v.a)[:value.children.v.len]
		iterator.new_struct(user, .Array, len(children))
		for child in children {
			iterate(child, iterator, user)
		}
		iterator.end_struct(user)
	case u64:
		iterator.val_unsigned(user, value, false)
	case Hexadecimal:
		iterator.val_unsigned(user, u64(value), true)
	case i64:
		iterator.val_signed(user, value)
	case f64:
		iterator.val_double(user, value)
	case f32:
		if iterator.val_float != nil {
			iterator.val_float(user, value)
		} else {
			iterator.val_double(user, f64(value))
		}
	case bool:
		iterator.val_bool(user, value)
	case cstring:
		iterator.val_string(user, value)
	case:
		iterator.val_null(user)
	}
}

@(export)
rz_structured_data_free :: proc "c" (data: ^Structured_Data) {
	if data == nil {
		return
	}
	#partial switch value in data.value {
	case Structured_Map:
		ht_sp_free(value.children)
		rz_pvector_free(value.keys)
	case Structured_Array:
		rz_pvector_free(value.children)
	case cstring:
		free(rawptr(value))
	}
	free(data)
}

@(export)
rz_structured_data_new_map :: proc "c" () -> ^Structured_Data {
	children := ht_sp_new(.Constant, nil, Pointer_Free(rz_structured_data_free))
	keys := rz_pvector_new(free)
	if children != nil && keys != nil {
		if data := new_data(Structured_Map{children, keys}); data != nil {
			return data
		}
	}
	ht_sp_free(children)
	rz_pvector_free(keys)
	return nil
}

@(export)
rz_structured_data_new_array :: proc "c" () -> ^Structured_Data {
	children := rz_pvector_new(Pointer_Free(rz_structured_data_free))
	if children == nil {
		return nil
	}
	data := new_data(Structured_Array{children})
	if data == nil {
		rz_pvector_free(children)
	}
	return data
}

// The functions which add to a map fail if the key is empty or already used.

// Returns the new map, which belongs to parent.
@(export)
rz_structured_data_map_add_map :: proc "c" (parent: ^Structured_Data, key: cstring) -> ^Structured_Data {
	target := as_map(parent)
	if !precondition(target != nil && key != nil) {
		return nil
	}
	child := rz_structured_data_new_map()
	return child if map_add(target, key, child) else nil
}

// Returns the new array, which belongs to parent.
@(export)
rz_structured_data_map_add_array :: proc "c" (parent: ^Structured_Data, key: cstring) -> ^Structured_Data {
	target := as_map(parent)
	if !precondition(target != nil && key != nil) {
		return nil
	}
	child := rz_structured_data_new_array()
	return child if map_add(target, key, child) else nil
}

// Takes the ownership of child. It is freed on failure.
@(export)
rz_structured_data_map_add :: proc "c" (parent: ^Structured_Data, key: cstring, child: ^Structured_Data) -> c.bool {
	target := as_map(parent)
	if !precondition(target != nil && key != nil && child != nil) {
		return false
	}
	return map_add(target, key, child)
}

@(export)
rz_structured_data_map_add_unsigned :: proc "c" (
	parent: ^Structured_Data,
	key: cstring,
	number: u64,
	hex: c.bool,
) -> c.bool {
	target := as_map(parent)
	if !precondition(target != nil && key != nil) {
		return false
	}
	return map_add(target, key, new_number(number, hex))
}

@(export)
rz_structured_data_map_add_signed :: proc "c" (parent: ^Structured_Data, key: cstring, number: i64) -> c.bool {
	target := as_map(parent)
	if !precondition(target != nil && key != nil) {
		return false
	}
	return map_add(target, key, new_data(number))
}

@(export)
rz_structured_data_map_add_double :: proc "c" (parent: ^Structured_Data, key: cstring, number: f64) -> c.bool {
	target := as_map(parent)
	if !precondition(target != nil && key != nil) {
		return false
	}
	return map_add(target, key, new_data(number))
}

// Unlike a double, a float is printed with the precision of a float.
@(export)
rz_structured_data_map_add_float :: proc "c" (parent: ^Structured_Data, key: cstring, number: f32) -> c.bool {
	target := as_map(parent)
	if !precondition(target != nil && key != nil) {
		return false
	}
	return map_add(target, key, new_data(number))
}

@(export)
rz_structured_data_map_add_boolean :: proc "c" (parent: ^Structured_Data, key: cstring, value: c.bool) -> c.bool {
	target := as_map(parent)
	if !precondition(target != nil && key != nil) {
		return false
	}
	return map_add(target, key, new_data(value))
}

@(export)
rz_structured_data_map_add_string :: proc "c" (parent: ^Structured_Data, key: cstring, value: cstring) -> c.bool {
	target := as_map(parent)
	if !precondition(target != nil && key != nil && value != nil) {
		return false
	}
	copied := rz_str_dup(value)
	return copied != nil && map_add(target, key, new_string(copied))
}

// Add a string of at most length bytes, which ends at the first NUL.
@(export)
rz_structured_data_map_add_string_n :: proc "c" (
	parent: ^Structured_Data,
	key: cstring,
	value: [^]u8,
	length: c.size_t,
) -> c.bool {
	target := as_map(parent)
	if !precondition(target != nil && key != nil && value != nil) {
		return false
	}
	copied := rz_str_ndup(value, int(length))
	return copied != nil && map_add(target, key, new_string(copied))
}

@(export)
rz_structured_data_map_add_bytes :: proc "c" (
	parent: ^Structured_Data,
	key: cstring,
	data: [^]u8,
	length: c.size_t,
	format: Structured_Data_Format,
) -> c.bool {
	target := as_map(parent)
	if !precondition(target != nil && key != nil && data != nil && format <= max(Structured_Data_Format)) {
		return false
	}
	text := bytes_to_string(data, length, format)
	return text != nil && map_add(target, key, new_string(text))
}

@(export)
rz_structured_data_map_add_null :: proc "c" (parent: ^Structured_Data, key: cstring) -> c.bool {
	target := as_map(parent)
	if !precondition(target != nil && key != nil) {
		return false
	}
	return map_add(target, key, new_data(nil))
}

// Returns the new map, which belongs to parent.
@(export)
rz_structured_data_array_add_map :: proc "c" (parent: ^Structured_Data) -> ^Structured_Data {
	target := as_array(parent)
	if !precondition(target != nil) {
		return nil
	}
	child := rz_structured_data_new_map()
	return child if array_add(target, child) else nil
}

// Returns the new array, which belongs to parent.
@(export)
rz_structured_data_array_add_array :: proc "c" (parent: ^Structured_Data) -> ^Structured_Data {
	target := as_array(parent)
	if !precondition(target != nil) {
		return nil
	}
	child := rz_structured_data_new_array()
	return child if array_add(target, child) else nil
}

// Takes the ownership of child.
@(export)
rz_structured_data_array_add :: proc "c" (parent, child: ^Structured_Data) -> c.bool {
	target := as_array(parent)
	if !precondition(target != nil && child != nil) {
		return false
	}
	return array_add(target, child)
}

@(export)
rz_structured_data_array_add_unsigned :: proc "c" (parent: ^Structured_Data, number: u64, hex: c.bool) -> c.bool {
	target := as_array(parent)
	if !precondition(target != nil) {
		return false
	}
	return array_add(target, new_number(number, hex))
}

@(export)
rz_structured_data_array_add_signed :: proc "c" (parent: ^Structured_Data, number: i64) -> c.bool {
	target := as_array(parent)
	if !precondition(target != nil) {
		return false
	}
	return array_add(target, new_data(number))
}

@(export)
rz_structured_data_array_add_double :: proc "c" (parent: ^Structured_Data, number: f64) -> c.bool {
	target := as_array(parent)
	if !precondition(target != nil) {
		return false
	}
	return array_add(target, new_data(number))
}

// Unlike a double, a float is printed with the precision of a float.
@(export)
rz_structured_data_array_add_float :: proc "c" (parent: ^Structured_Data, number: f32) -> c.bool {
	target := as_array(parent)
	if !precondition(target != nil) {
		return false
	}
	return array_add(target, new_data(number))
}

@(export)
rz_structured_data_array_add_boolean :: proc "c" (parent: ^Structured_Data, value: c.bool) -> c.bool {
	target := as_array(parent)
	if !precondition(target != nil) {
		return false
	}
	return array_add(target, new_data(value))
}

@(export)
rz_structured_data_array_add_string :: proc "c" (parent: ^Structured_Data, value: cstring) -> c.bool {
	target := as_array(parent)
	if !precondition(target != nil && value != nil) {
		return false
	}
	copied := rz_str_dup(value)
	return copied != nil && array_add(target, new_string(copied))
}

// Add a string of at most length bytes, which ends at the first NUL.
@(export)
rz_structured_data_array_add_string_n :: proc "c" (
	parent: ^Structured_Data,
	value: [^]u8,
	length: c.size_t,
) -> c.bool {
	target := as_array(parent)
	if !precondition(target != nil && value != nil) {
		return false
	}
	copied := rz_str_ndup(value, int(length))
	return copied != nil && array_add(target, new_string(copied))
}

@(export)
rz_structured_data_array_add_bytes :: proc "c" (
	parent: ^Structured_Data,
	data: [^]u8,
	length: c.size_t,
	format: Structured_Data_Format,
) -> c.bool {
	target := as_array(parent)
	if !precondition(target != nil && data != nil && format <= max(Structured_Data_Format)) {
		return false
	}
	text := bytes_to_string(data, length, format)
	return text != nil && array_add(target, new_string(text))
}

@(export)
rz_structured_data_array_add_null :: proc "c" (parent: ^Structured_Data) -> c.bool {
	target := as_array(parent)
	if !precondition(target != nil) {
		return false
	}
	return array_add(target, new_data(nil))
}

// Call the iterator for data and everything in it, depth first and in the order
// of insertion.
@(export)
rz_structured_data_iterate :: proc "c" (data: ^Structured_Data, iterator: ^Structured_Data_Iterator, user: rawptr) {
	if precondition(data != nil && iterator != nil) {
		iterate(data, iterator, user)
	}
}
