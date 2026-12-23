// SPDX-FileCopyrightText: 2011-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: MIT

package rz_util

import "base:intrinsics"
import "core:c"
import "core:c/libc"

// Arrays are strings whose elements are separated by ','. A missing key and an
// empty value are an empty array.

// Mirrors SDB_RS and SDB_NUM_BASE in sdb.h.
SDB_SEPARATOR :: ','
SDB_NUMBER_BASE :: 16

@(private = "file", default_calling_convention = "c")
foreign _ {
	sdb_const_get :: proc(db: ^Sdb, key: cstring) -> cstring ---
	sdb_get :: proc(db: ^Sdb, key: cstring) -> cstring ---
	sdb_set :: proc(db: ^Sdb, key, value: cstring) -> c.bool ---
	// Takes the value, also on failure.
	sdb_set_owned :: proc(db: ^Sdb, key: cstring, value: [^]u8) -> c.bool ---
	sdb_unset :: proc(db: ^Sdb, key: cstring) -> c.int ---
	sdb_atoi :: proc(text: cstring) -> u64 ---
	sdb_itoa :: proc(n: u64, output: [^]u8, base: c.int) -> [^]u8 ---
	sdb_alen :: proc(text: cstring) -> c.int ---
	sdb_alen_ignore_empty :: proc(text: cstring) -> c.int ---
}

// View an array, which may be nil.
sdb_elements :: #force_inline proc "contextless" (list: cstring) -> string {
	return string(input_bytes(([^]u8)(list), -1)) if list != nil else ""
}

// Take the first element from rest. is_last tells if there is no other one, which
// an empty rest does not mean.
sdb_next_element :: #force_inline proc "contextless" (rest: ^string) -> (element: string, is_last: bool) {
	data := raw_data(rest^)
	found := libc.memchr(data, SDB_SEPARATOR, c.size_t(len(rest)))
	if found == nil {
		element = rest^
		rest^ = rest[len(rest):]
		return element, true
	}
	length := int(uintptr(found) - uintptr(data))
	element = rest[:length]
	rest^ = rest[length + 1:]
	return element, false
}

// The array from the element at index on.
@(private = "file")
skip_elements :: proc "contextless" (array: string, index: c.int) -> (rest: string, ok: bool) {
	if index < 0 {
		return "", false
	}
	rest = array
	for _ in 0 ..< index {
		if _, is_last := sdb_next_element(&rest); is_last {
			return "", false
		}
	}
	return rest, true
}

// Same as skip_elements() without reading the elements behind index.
@(private = "file")
find_element :: proc "contextless" (list: cstring, index: c.int) -> cstring {
	if index < 0 {
		return nil
	}
	element := list
	for _ in 0 ..< index {
		separator := libc.strchr(element, SDB_SEPARATOR)
		if separator == nil {
			return nil
		}
		element = cstring(([^]u8)(separator)[1:])
	}
	return element
}

@(private = "file")
offset_in :: #force_inline proc "contextless" (array, rest: string) -> int {
	return int(uintptr(raw_data(rest)) - uintptr(raw_data(array)))
}

// Returns a new string, which is released with free().
sdb_concatenate :: proc "contextless" (parts: ..string) -> [^]u8 {
	total := 0
	for part in parts {
		total += len(part)
	}
	result := ([^]u8)(malloc(c.size_t(total) + 1))
	if result == nil {
		return nil
	}
	position := 0
	for part in parts {
		intrinsics.mem_copy_non_overlapping(result[position:], raw_data(part), len(part))
		position += len(part)
	}
	result[total] = 0
	return result
}

@(private = "file")
store :: proc "contextless" (db: ^Sdb, key: cstring, value: [^]u8) -> c.bool {
	return value != nil && sdb_set_owned(db, key, value)
}

// The sign of a char, which strings are ordered by, depends on the platform.
when ODIN_ARCH == .amd64 || ODIN_ARCH == .i386 {
	@(private = "file")
	Char :: i8
} else {
	@(private = "file")
	Char :: u8
}

// Compare the elements which a and b start with.
@(private = "file")
compare_elements :: proc "contextless" (a, b: [^]u8) -> c.int {
	for i := 0;; i += 1 {
		a_ends := a[i] == 0 || a[i] == SDB_SEPARATOR
		b_ends := b[i] == 0 || b[i] == SDB_SEPARATOR
		if a_ends || b_ends {
			return c.int(b_ends) - c.int(a_ends)
		}
		if a[i] != b[i] {
			return 1 if Char(a[i]) > Char(b[i]) else -1
		}
	}
}

@(private = "file")
compare_strings :: proc "c" (a, b: rawptr) -> c.int {
	return compare_elements((^[^]u8)(a)^, (^[^]u8)(b)^)
}

@(private = "file")
compare_numbers :: proc "c" (a, b: rawptr) -> c.int {
	x, y := (^u64)(a)^, (^u64)(b)^
	return c.int(x > y) - c.int(x < y)
}

// The first element of value, which may be an array itself.
@(private = "file")
first_element :: #force_inline proc "contextless" (value: cstring) -> string {
	rest := sdb_elements(value)
	element, _ := sdb_next_element(&rest)
	return element
}

// Returns false without setting number if there is no element at index. Negative
// indices are the same as 0.
@(export)
sdb_array_get_num :: proc "c" (db: ^Sdb, key: cstring, index: c.int, number: ^u64) -> c.bool {
	if !precondition(db != nil && key != nil && number != nil) {
		return false
	}
	list := sdb_const_get(db, key)
	if list == nil || ([^]u8)(list)[0] == 0 {
		return false
	}
	element := find_element(list, max(index, 0))
	if element == nil {
		return false
	}
	number^ = sdb_atoi(element)
	return true
}

// Returns a copy of the element at index, or nil. Negative indices count from the
// end, -1 is the last element.
@(export)
sdb_array_get :: proc "c" (db: ^Sdb, key: cstring, index: c.int) -> [^]u8 {
	list := sdb_const_get(db, key)
	if list == nil || ([^]u8)(list)[0] == 0 {
		return nil
	}
	index := index
	if index < 0 {
		index += sdb_alen(list)
	}
	element := find_element(list, index)
	if element == nil {
		return nil
	}
	end := libc.strchr(element, SDB_SEPARATOR)
	length := int(uintptr(end) - uintptr(rawptr(element))) if end != nil else int(strlen(element))
	return sdb_concatenate(string(([^]u8)(element)[:length]))
}

@(export)
sdb_array_insert_num :: proc "c" (db: ^Sdb, key: cstring, index: c.int, number: u64) -> c.int {
	text: [SDB_NUMBER_SIZE]u8 = ---
	return c.int(sdb_array_insert(db, key, index, cstring(sdb_itoa(number, raw_data(&text), SDB_NUMBER_BASE))))
}

// Insert value in front of the element at index, or at the end if it is -1. Same as
// sdb_array_set() if there is no such element.
@(export)
sdb_array_insert :: proc "c" (db: ^Sdb, key: cstring, index: c.int, value: cstring) -> c.bool {
	array := sdb_elements(sdb_const_get(db, key))
	if len(array) == 0 {
		return sdb_set(db, key, value)
	}
	if index == -1 {
		return store(db, key, sdb_concatenate(array, ",", sdb_elements(value)))
	}
	rest, ok := skip_elements(array, index)
	if !ok {
		return sdb_array_set(db, key, index, value)
	}
	return store(db, key, sdb_concatenate(array[:offset_in(array, rest)], sdb_elements(value), ",", rest))
}

@(export)
sdb_array_set_num :: proc "c" (db: ^Sdb, key: cstring, index: c.int, number: u64) -> c.bool {
	text: [SDB_NUMBER_SIZE]u8 = ---
	return sdb_array_set(db, key, index, cstring(sdb_itoa(number, raw_data(&text), SDB_NUMBER_BASE)))
}

// Add a number if it is not there in hexadecimal. A new one below 256 is written
// in decimal, and only if it is not there either.
@(export)
sdb_array_add_num :: proc "c" (db: ^Sdb, key: cstring, number: u64) -> c.bool {
	text: [SDB_NUMBER_SIZE]u8 = ---
	value := cstring(sdb_itoa(number, raw_data(&text), SDB_NUMBER_BASE))
	if number < 256 && !sdb_array_contains(db, key, value) {
		value = cstring(sdb_itoa(number, raw_data(&text), 10))
	}
	return sdb_array_add(db, key, value)
}

// Append value if it is not in the array. Returns false if it is.
@(export)
sdb_array_add :: proc "c" (db: ^Sdb, key, value: cstring) -> c.bool {
	if sdb_array_contains(db, key, value) {
		return false
	}
	return sdb_array_insert(db, key, -1, value)
}

// Insert all elements of value into an array which is sorted. Returns 0 unless
// there is nothing to insert or on failure.
@(export)
sdb_array_add_sorted :: proc "c" (db: ^Sdb, key, value: cstring) -> c.int {
	array := sdb_elements(sdb_const_get(db, key))
	new_elements := sdb_fmt_array(value)
	if new_elements == nil {
		return 1
	}
	defer free(new_elements)
	count := 0
	for new_elements[count] != nil {
		count += 1
	}
	if count > 1 {
		libc.qsort(new_elements, c.size_t(count), size_of(cstring), compare_strings)
	}
	// One separator may be added behind each of both arrays.
	result := ([^]u8)(malloc(c.size_t(len(array)) + strlen(value) + 3))
	if result == nil {
		return 1
	}
	length := 0
	append_part :: #force_inline proc "contextless" (result: [^]u8, length: ^int, part: string) {
		intrinsics.mem_copy_non_overlapping(result[length^:], raw_data(part), len(part))
		length^ += len(part)
	}
	data := raw_data(array)
	copied, position := 0, 0
	for element in new_elements[:count] {
		for position < len(array) && compare_elements(([^]u8)(element), data[position:]) >= 0 {
			rest := array[position:]
			_, is_last := sdb_next_element(&rest)
			position = len(array) if is_last else offset_in(array, rest)
		}
		append_part(result, &length, array[copied:position])
		if position == len(array) && copied != position {
			append_part(result, &length, ",")
		}
		copied = position
		append_part(result, &length, sdb_elements(element))
		append_part(result, &length, ",")
	}
	if copied < len(array) {
		append_part(result, &length, array[copied:])
	} else {
		length -= 1
	}
	result[length] = 0
	sdb_set_owned(db, key, result)
	return 0
}

// Insert a number into an array whose numbers are sorted.
@(export)
sdb_array_add_sorted_num :: proc "c" (db: ^Sdb, key: cstring, number: u64) -> c.bool {
	rest := sdb_elements(sdb_const_get(db, key))
	if len(rest) > 0 {
		for index: c.int = 0;; index += 1 {
			if number <= sdb_atoi(cstring(raw_data(rest))) {
				return sdb_array_insert_num(db, key, index, number) != 0
			}
			if _, is_last := sdb_next_element(&rest); is_last {
				break
			}
		}
	}
	return sdb_array_insert_num(db, key, -1, number) != 0
}

// Make the element at index empty.
@(export)
sdb_array_unset :: proc "c" (db: ^Sdb, key: cstring, index: c.int) -> c.int {
	return c.int(sdb_array_set(db, key, index, ""))
}

@(export)
sdb_array_append :: proc "c" (db: ^Sdb, key, value: cstring) -> c.bool {
	if value == nil {
		return false
	}
	array := sdb_elements(sdb_const_get(db, key))
	if len(array) == 0 {
		sdb_set(db, key, value)
		return true
	}
	joined := sdb_concatenate(array, ",", sdb_elements(value))
	if joined == nil {
		return false
	}
	sdb_set_owned(db, key, joined)
	return true
}

@(export)
sdb_array_append_num :: proc "c" (db: ^Sdb, key: cstring, number: u64) -> c.bool {
	return sdb_array_set_num(db, key, -1, number)
}

// Replace the element at index. A negative index appends the value, one behind the
// end fills the array with empty elements. The index has no effect if the array is
// empty.
@(export)
sdb_array_set :: proc "c" (db: ^Sdb, key: cstring, index: c.int, value: cstring) -> c.bool {
	list := sdb_const_get(db, key)
	array := sdb_elements(list)
	if len(array) == 0 {
		return sdb_set(db, key, value)
	}
	element := sdb_elements(value)
	count := sdb_alen(list)
	if index < 0 || index == count {
		return sdb_array_insert(db, key, -1, value)
	}
	if index > count {
		fill := int(index - count)
		// Lengths of values are int.
		if fill > int(max(i32)) - len(element) - 2 - len(array) {
			return false
		}
		start := len(array) + 1 + fill
		result := ([^]u8)(malloc(c.size_t(start + len(element) + 1)))
		if result == nil {
			return false
		}
		intrinsics.mem_copy_non_overlapping(result, raw_data(array), len(array))
		memset(result[len(array):], SDB_SEPARATOR, c.size_t(fill + 1))
		intrinsics.mem_copy_non_overlapping(result[start:], raw_data(element), len(element))
		result[start + len(element)] = 0
		return sdb_set_owned(db, key, result)
	}
	rest, _ := skip_elements(array, index)
	start := offset_in(array, rest)
	old, _ := sdb_next_element(&rest)
	return store(db, key, sdb_concatenate(array[:start], element, array[start + len(old):]))
}

// Remove the first element with this number. Returns 0 if there is none.
@(export)
sdb_array_remove_num :: proc "c" (db: ^Sdb, key: cstring, number: u64) -> c.int {
	rest := sdb_elements(sdb_const_get(db, key))
	if len(rest) == 0 {
		return 0
	}
	for index: c.int = 0;; index += 1 {
		if sdb_atoi(cstring(raw_data(rest))) == number {
			return sdb_array_delete(db, key, index)
		}
		if _, is_last := sdb_next_element(&rest); is_last {
			return 0
		}
	}
}

// Returns the index of value, or -1.
@(export)
sdb_array_indexof :: proc "c" (db: ^Sdb, key, value: cstring) -> c.int {
	list := sdb_const_get(db, key)
	if list == nil {
		return -1
	}
	rest := sdb_elements(list)
	wanted := first_element(value)
	for index: c.int = 0;; index += 1 {
		element, is_last := sdb_next_element(&rest)
		if element == wanted {
			return index
		}
		if is_last {
			return -1
		}
	}
}

// Remove the first element which is equal to value. Returns 0 if there is none.
@(export)
sdb_array_remove :: proc "c" (db: ^Sdb, key, value: cstring) -> c.int {
	index := sdb_array_indexof(db, key, value)
	return sdb_array_delete(db, key, index) if index >= 0 else 0
}

// Remove the element at index, or the last one if it is negative. Returns 0 if
// there is none.
@(export)
sdb_array_delete :: proc "c" (db: ^Sdb, key: cstring, index: c.int) -> c.int {
	list := sdb_get(db, key)
	array := sdb_elements(list)
	rest, ok := skip_elements(array, index if index >= 0 else max(sdb_alen(list) - 1, 0))
	if len(array) == 0 || !ok {
		free(rawptr(list))
		return 0
	}
	data := raw_data(array)
	start := offset_in(array, rest)
	if _, is_last := sdb_next_element(&rest); is_last {
		// Together with the separator in front of it.
		data[max(start - 1, 0)] = 0
	} else {
		intrinsics.mem_copy(data[start:], raw_data(rest), len(rest) + 1)
	}
	sdb_set_owned(db, key, data)
	return 1
}

// Numbers which are not in hexadecimal are not found.
@(export)
sdb_array_contains_num :: proc "c" (db: ^Sdb, key: cstring, number: u64) -> c.bool {
	text: [SDB_NUMBER_SIZE]u8 = ---
	return sdb_array_contains(db, key, cstring(sdb_itoa(number, raw_data(&text), SDB_NUMBER_BASE)))
}

// Unlike sdb_array_indexof(), this uses the whole value, also behind a ','.
@(export)
sdb_array_contains :: proc "c" (db: ^Sdb, key, value: cstring) -> c.bool {
	if db == nil || key == nil || value == nil {
		return false
	}
	rest := sdb_elements(sdb_const_get(db, key))
	if len(rest) == 0 {
		return false
	}
	wanted := sdb_elements(value)
	for {
		element, is_last := sdb_next_element(&rest)
		if element == wanted {
			return true
		}
		if is_last {
			return false
		}
	}
}

@(export)
sdb_array_size :: proc "c" (db: ^Sdb, key: cstring) -> c.int {
	return sdb_alen(sdb_const_get(db, key))
}

// Returns the number of elements without empty ones.
@(export)
sdb_array_length :: proc "c" (db: ^Sdb, key: cstring) -> c.int {
	return sdb_alen_ignore_empty(sdb_const_get(db, key))
}

@(export)
sdb_array_push_num :: proc "c" (db: ^Sdb, key: cstring, number: u64) -> c.int {
	return c.int(sdb_array_prepend_num(db, key, number))
}

@(export)
sdb_array_push :: proc "c" (db: ^Sdb, key, value: cstring) -> c.bool {
	return sdb_array_prepend(db, key, value)
}

@(export)
sdb_array_prepend_num :: proc "c" (db: ^Sdb, key: cstring, number: u64) -> c.bool {
	text: [SDB_NUMBER_SIZE]u8 = ---
	return sdb_array_prepend(db, key, cstring(sdb_itoa(number, raw_data(&text), SDB_NUMBER_BASE)))
}

@(export)
sdb_array_prepend :: proc "c" (db: ^Sdb, key, value: cstring) -> c.bool {
	if db == nil || key == nil || value == nil {
		return false
	}
	array := sdb_elements(sdb_const_get(db, key))
	if len(array) == 0 {
		sdb_set(db, key, value)
		return true
	}
	joined := sdb_concatenate(sdb_elements(value), ",", array)
	if joined == nil {
		return false
	}
	sdb_set_owned(db, key, joined)
	return true
}

// Same as sdb_array_pop() for a number. Returns max(u64) if the array is empty.
@(export)
sdb_array_pop_num :: proc "c" (db: ^Sdb, key: cstring) -> u64 {
	element := sdb_array_pop(db, key)
	if element == nil {
		return max(u64)
	}
	defer free(element)
	return sdb_atoi(cstring(element))
}

@(export)
sdb_array_pop :: proc "c" (db: ^Sdb, key: cstring) -> [^]u8 {
	return sdb_array_pop_head(db, key)
}

// Remove the first element and return it, or nil if the array is empty.
@(export)
sdb_array_pop_head :: proc "c" (db: ^Sdb, key: cstring) -> [^]u8 {
	list := sdb_get(db, key)
	array := sdb_elements(list)
	if len(array) == 0 {
		free(rawptr(list))
		return nil
	}
	data := raw_data(array)
	rest := array
	element, is_last := sdb_next_element(&rest)
	if is_last {
		sdb_unset(db, key)
	} else {
		data[len(element)] = 0
		sdb_set(db, key, cstring(raw_data(rest)))
	}
	return data
}

// Remove the last element and return it, or nil if the array is empty.
@(export)
sdb_array_pop_tail :: proc "c" (db: ^Sdb, key: cstring) -> [^]u8 {
	list := sdb_get(db, key)
	array := sdb_elements(list)
	if len(array) == 0 {
		free(rawptr(list))
		return nil
	}
	data := raw_data(array)
	end := len(array) - 1
	for end >= 0 && data[end] != SDB_SEPARATOR {
		end -= 1
	}
	if end < 0 {
		sdb_unset(db, key)
		return data
	}
	tail := sdb_concatenate(array[end + 1:])
	data[end] = 0
	sdb_set_owned(db, key, data)
	return tail
}

@(export)
sdb_array_sort :: proc "c" (db: ^Sdb, key: cstring) {
	list := sdb_get(db, key)
	elements := sdb_fmt_array(list)
	if elements == nil {
		free(rawptr(list))
		return
	}
	defer free(elements)
	count := 0
	for elements[count] != nil {
		count += 1
	}
	libc.qsort(elements, c.size_t(count), size_of(cstring), compare_strings)
	// The length does not change.
	output := ([^]u8)(list)
	for element, i in elements[:count] {
		length := strlen(element)
		intrinsics.mem_copy_non_overlapping(output, rawptr(element), int(length))
		output[length] = SDB_SEPARATOR if i + 1 < count else 0
		output = output[length + 1:]
	}
	sdb_set_owned(db, key, ([^]u8)(list))
}

// Sort numbers and write all of them in decimal.
@(export)
sdb_array_sort_num :: proc "c" (db: ^Sdb, key: cstring) {
	numbers := sdb_fmt_array_num(sdb_const_get(db, key))
	if numbers == nil {
		return
	}
	defer free(numbers)
	count := int(numbers[0])
	sorted := numbers[1:][:count]
	libc.qsort(raw_data(sorted), c.size_t(count), size_of(u64), compare_numbers)
	// A number has up to 20 digits and is followed by a separator. sdb_itoa() needs
	// more space while it writes.
	MAX_LENGTH :: 21
	result := ([^]u8)(malloc(c.size_t(count * MAX_LENGTH + SDB_NUMBER_SIZE)))
	if result == nil {
		return
	}
	length := 0
	for number, i in sorted {
		if i > 0 {
			result[length] = SDB_SEPARATOR
			length += 1
		}
		length += int(strlen(cstring(sdb_itoa(number, result[length:], 10))))
	}
	sdb_set_owned(db, key, result)
}
