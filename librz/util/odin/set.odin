// SPDX-FileCopyrightText: 2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2024 pelijah
// SPDX-License-Identifier: MIT

package rz_util

import "base:intrinsics"
import "core:c"

// Mirror RzSetS and RzSetU in rz_set.h: hash tables with PRESENT as every value.
String_Set :: HtSP
Integer_Set :: HtUP

@(private = "file")
PRESENT :: rawptr(uintptr(1))

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_str_split_duplist :: proc(source, delimiter: cstring, trim: c.bool) -> ^List ---
}

// Returns the next used slot starting at index^, which is advanced behind it.
// Slots may be deleted during the iteration, but none may be inserted.
@(private = "file")
next_pair :: #force_inline proc "contextless" (
	table: ^Hash_Table($K, $V, $L),
	index: ^u32,
) -> (
	pair: ^Hash_Pair(K, V, L),
	ok: bool,
) {
	for index^ < table.capacity {
		slot := index^
		index^ += 1
		// Only the control bytes of used slots have a clear high bit.
		if table.ctrl[slot] & 0x80 == 0 {
			return &table.slots[slot], true
		}
	}
	return nil, false
}

@(export)
rz_set_s_new :: proc "c" (ownership: String_Ownership) -> ^String_Set {
	set := ht_sp_new(ownership, nil, nil)
	if set != nil && ownership == .Constant {
		// A set has no values to free, so finalize is only set if it owns the strings.
		set.options.finalize = nil
	}
	return set
}

// Split source at every delimiter and return a set with copies of the parts,
// optionally without the whitespace around them.
@(export)
rz_str_split_dupset :: proc "c" (source, delimiter: cstring, trim: c.bool) -> ^String_Set {
	if !precondition(source != nil && delimiter != nil) {
		return nil
	}
	list := rz_str_split_duplist(source, delimiter, trim)
	if list == nil {
		return nil
	}
	defer rz_list_free(list)
	set := rz_set_s_new(.Duplicate)
	if set == nil {
		return nil
	}
	for node := list.head; node != nil; node = node.next {
		rz_set_s_add(set, cstring(node.val))
	}
	return set
}

// A set which owns its strings only takes the ownership of element if it does
// not contain an equal string yet.
@(export)
rz_set_s_add :: proc "c" (set: ^String_Set, element: cstring) {
	if precondition(set != nil) {
		table_insert(set, element, PRESENT, false, nil)
	}
}

@(export)
rz_set_s_contains :: proc "c" (set: ^String_Set, element: cstring) -> c.bool {
	if !precondition(set != nil) {
		return false
	}
	return table_find(set, element, nil) != nil
}

@(export)
rz_set_s_delete :: proc "c" (set: ^String_Set, element: cstring) {
	if precondition(set != nil) {
		table_delete(set, element)
	}
}

// Fill iterator with one over pointers to the elements, which are immutable.
@(export)
rz_set_s_as_iter :: proc "c" (set: ^String_Set, iterator: ^Iterator) -> c.bool {
	if !precondition(set != nil) {
		return false
	}
	return ht_sp_as_iter_keys(set, iterator)
}

// Returns a vector with the elements, or nil on failure. It takes the ownership
// of the strings if the set has it. The set keeps the pointers in any case.
@(export)
rz_set_s_to_vector :: proc "c" (set: ^String_Set) -> ^Pointer_Vector {
	if !precondition(set != nil) {
		return nil
	}
	vector := rz_pvector_new(free if set.options.finalize != nil else nil)
	if vector == nil {
		return nil
	}
	// Reserving nothing returns nil as well, but is not an error.
	if set.size != 0 && rz_vector_reserve(&vector.v, c.size_t(set.size)) == nil {
		rz_pvector_free(vector)
		return nil
	}
	elements := ([^]rawptr)(vector.v.a)
	index: u32
	for pair in next_pair(set, &index) {
		elements[vector.v.len] = rawptr(pair.key)
		vector.v.len += 1
	}
	set.options.finalize = nil
	set.options.finalize_user = nil
	return vector
}

@(export)
rz_set_s_free :: proc "c" (set: ^String_Set) {
	table_free(set)
}

@(export)
rz_set_s_clear :: proc "c" (set: ^String_Set) {
	if precondition(set != nil) {
		table_clear(set)
	}
}

// The size of nil is 0.
@(export)
rz_set_s_size :: proc "c" (set: ^String_Set) -> u32 {
	return set.size if set != nil else 0
}

@(export)
rz_set_u_new :: proc "c" () -> ^Integer_Set {
	return ht_up_new(nil, nil)
}

@(export)
rz_set_u_add :: proc "c" (set: ^Integer_Set, element: u64) {
	if precondition(set != nil) {
		table_insert(set, element, PRESENT, false, nil)
	}
}

// Remove any element and return it. The set must not be empty, otherwise a
// warning is logged and max(u64) returned.
@(export)
rz_set_u_take :: proc "c" (set: ^Integer_Set) -> u64 {
	if !precondition(set != nil) {
		return max(u64)
	}
	index: u32
	pair, ok := next_pair(set, &index)
	if !ok {
		warn_if_reached()
		return max(u64)
	}
	element := pair.key
	table_delete(set, element)
	return element
}

@(export)
rz_set_u_contains :: proc "c" (set: ^Integer_Set, element: u64) -> c.bool {
	if !precondition(set != nil) {
		return false
	}
	return table_find(set, element, nil) != nil
}

@(export)
rz_set_u_delete :: proc "c" (set: ^Integer_Set, element: u64) {
	if precondition(set != nil) {
		table_delete(set, element)
	}
}

@(export)
rz_set_u_clear :: proc "c" (set: ^Integer_Set) {
	if precondition(set != nil) {
		table_clear(set)
	}
}

@(export)
rz_set_u_free :: proc "c" (set: ^Integer_Set) {
	table_free(set)
}

@(export)
rz_set_u_size :: proc "c" (set: ^Integer_Set) -> u32 {
	if !precondition(set != nil) {
		return 0
	}
	return set.size
}

// Fill iterator with one over pointers to the elements, which are immutable.
@(export)
rz_set_u_as_iter :: proc "c" (set: ^Integer_Set, iterator: ^Iterator) -> c.bool {
	if !precondition(set != nil) {
		return false
	}
	return ht_up_as_iter_keys(set, iterator)
}

// Add the elements of all sets in the list, which ends with nil, to union_set.
// Returns the size of union_set, or of the union if it is nil, or
// max(c.size_t) on failure.
@(export)
rz_set_u_union :: proc "c" (union_set: ^Integer_Set, #c_vararg args: ..any) -> c.size_t {
	sets: c.va_list
	intrinsics.c_va_start(&sets, args)
	defer intrinsics.c_va_end(&sets)

	result := union_set
	if result == nil {
		result = rz_set_u_new()
		if result == nil {
			warn_if_reached()
			return max(c.size_t)
		}
	}
	defer if union_set == nil {
		table_free(result)
	}
	for {
		set := intrinsics.c_va_arg(&sets, ^Integer_Set)
		if set == nil {
			break
		}
		// Inserting into a set invalidates an iteration over it.
		if set == result {
			continue
		}
		index: u32
		for pair in next_pair(set, &index) {
			table_insert(result, pair.key, PRESENT, false, nil)
		}
	}
	return c.size_t(result.size)
}

// Check all sets in the list except for skipped, whose element this is.
@(private = "file")
is_in_all :: #force_inline proc "contextless" (sets: ^c.va_list, skipped: ^Integer_Set, element: u64) -> bool {
	rest: c.va_list
	intrinsics.c_va_copy(&rest, sets)
	defer intrinsics.c_va_end(&rest)
	for {
		set := intrinsics.c_va_arg(&rest, ^Integer_Set)
		if set == nil {
			return true
		}
		if set != skipped && table_find(set, element, nil) == nil {
			return false
		}
	}
}

// Intersect all sets in the list, which ends with nil. If inter_set is one of
// them, it is reduced to the intersection. Otherwise the elements of the
// intersection are added to it. Returns the size of inter_set, or of the
// intersection if it is nil.
@(export)
rz_set_u_intersection :: proc "c" (inter_set: ^Integer_Set, #c_vararg args: ..any) -> c.size_t {
	sets: c.va_list
	intrinsics.c_va_start(&sets, args)
	defer intrinsics.c_va_end(&sets)

	// Only elements of the smallest set have to be checked.
	smallest: ^Integer_Set
	is_reduced := false
	{
		rest: c.va_list
		intrinsics.c_va_copy(&rest, &sets)
		defer intrinsics.c_va_end(&rest)
		for {
			set := intrinsics.c_va_arg(&rest, ^Integer_Set)
			if set == nil {
				break
			}
			is_reduced ||= set == inter_set
			if smallest == nil || set.size < smallest.size {
				smallest = set
			}
		}
	}

	index: u32
	if is_reduced {
		for pair in next_pair(inter_set, &index) {
			if element := pair.key; !is_in_all(&sets, inter_set, element) {
				table_delete(inter_set, element)
			}
		}
		return c.size_t(inter_set.size)
	}

	count: c.size_t
	if smallest != nil {
		for pair in next_pair(smallest, &index) {
			if !is_in_all(&sets, smallest, pair.key) {
				continue
			}
			count += 1
			if inter_set != nil {
				table_insert(inter_set, pair.key, PRESENT, false, nil)
			}
		}
	}
	return c.size_t(inter_set.size) if inter_set != nil else count
}
