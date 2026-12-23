// SPDX-FileCopyrightText: 2019 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: MIT

package rz_util

import "base:intrinsics"
import "core:c"

@(private = "file", default_calling_convention = "c")
foreign _ {
	sdb_const_get :: proc(db: ^Sdb, key: cstring) -> cstring ---
	sdb_ns :: proc(db: ^Sdb, name: cstring, create: c.int) -> ^Sdb ---
	sdb_foreach :: proc(db: ^Sdb, callback: proc "c" (user: rawptr, pair: ^HtSSKv) -> c.bool, user: rawptr) -> c.bool ---
}

// Mirrors SdbDiff in sdb.h.
Sdb_Diff :: struct {
	// Names of the namespaces which contain the difference.
	path:  ^List,
	key:   cstring,
	// nil if key is the name of a namespace.
	value: cstring,
	add:   c.bool,
}

// test_sdb_layout checks the C side of the same layout.
#assert(offset_of(Sdb_Diff, path) == 0)
#assert(offset_of(Sdb_Diff, key) == size_of(rawptr))
#assert(offset_of(Sdb_Diff, value) == 2 * size_of(rawptr))
#assert(offset_of(Sdb_Diff, add) == 3 * size_of(rawptr))
#assert(size_of(Sdb_Diff) == 4 * size_of(rawptr))

Sdb_Diff_Callback :: proc "c" (diff: ^Sdb_Diff, user: rawptr)
Sdb_Value_Equals :: proc "c" (a, b: cstring) -> c.bool

// Collects a string as snprintf() does: length counts everything, but only
// what fits is written.
@(private = "file")
Bounded_String :: struct {
	bytes:    [^]u8,
	// Without the space for the NUL.
	capacity: int,
	length:   int,
}

@(private = "file")
append_bounded :: proc "contextless" (output: ^Bounded_String, text: cstring) {
	text := text if text != nil else "(null)"
	length := int(strlen(text))
	if fitting := min(length, output.capacity - output.length); fitting > 0 {
		intrinsics.mem_copy_non_overlapping(output.bytes[output.length:], rawptr(text), fitting)
	}
	output.length += length
}

// Format diff in a readable form. The parameters and the result are like those
// of snprintf(). Nothing is written if size is negative.
@(export)
sdb_diff_format :: proc "c" (text: [^]u8, size: c.int, diff: ^Sdb_Diff) -> c.int {
	output := Bounded_String {
		bytes    = text,
		capacity = max(int(size), 0) - 1,
	}
	append_bounded(&output, "+" if diff.add else "-")
	append_bounded(&output, "   " if diff.value != nil else "NS ")
	if diff.path != nil {
		for node := diff.path.head; node != nil; node = node.next {
			append_bounded(&output, cstring(node.val))
			append_bounded(&output, "/")
		}
	}
	append_bounded(&output, diff.key)
	if diff.value != nil {
		append_bounded(&output, "=")
		append_bounded(&output, diff.value)
	}
	if size > 0 {
		text[min(output.length, output.capacity)] = 0
	}
	return c.int(output.length)
}

@(private = "file")
Comparison :: struct {
	// The namespaces which are compared at the moment.
	a, b:     ^Sdb,
	equal:    bool,
	// Compares values, strcmp() is used if it is nil.
	equals:   Sdb_Value_Equals,
	path:     ^List,
	// If it is nil, the comparison ends at the first difference.
	callback: Sdb_Diff_Callback,
	user:     rawptr,
}

// The user data for iterating over the keys of one side.
@(private = "file")
Side :: struct {
	comparison: ^Comparison,
	add:        bool,
}

@(private = "file")
report :: proc "contextless" (comparison: ^Comparison, key, value: cstring, add: bool) {
	diff := Sdb_Diff{comparison.path, key, value, c.bool(add)}
	comparison.callback(&diff, comparison.user)
}

// Keys with an empty value count as not set, but can be stored on the disk.
@(private = "file")
is_unset :: #force_inline proc "contextless" (value: cstring) -> bool {
	return value == nil || ([^]u8)(value)[0] == 0
}

@(private = "file")
report_pair :: proc "c" (user: rawptr, pair: ^HtSSKv) -> c.bool {
	if !is_unset(pair.value) {
		side := (^Side)(user)
		report(side.comparison, pair.key, pair.value, side.add)
	}
	return true
}

@(private = "file")
report_contents :: proc "contextless" (comparison: ^Comparison, db: ^Sdb, add: bool, parent: ^Sdb_Ancestor) {
	if db.ns != nil {
		self := Sdb_Ancestor{db, parent}
		for node := db.ns.head; node != nil; node = node.next {
			// The pointer to self is only used during the call.
			report_namespace(comparison, (^SdbNs)(node.val), add, (^Sdb_Ancestor)(rawptr(&self)))
		}
	}
	side := Side{comparison, add}
	sdb_foreach(db, report_pair, &side)
}

// Report a namespace which only one side has, with everything in it unless this
// is already being reported.
@(private = "file")
report_namespace :: proc "contextless" (
	comparison: ^Comparison,
	namespace: ^SdbNs,
	add: bool,
	ancestors: ^Sdb_Ancestor,
) {
	report(comparison, namespace.name, nil, add)
	if sdb_is_ancestor(ancestors, namespace.sdb) {
		return
	}
	rz_list_append(comparison.path, rawptr(namespace.name))
	report_contents(comparison, namespace.sdb, add, ancestors)
	rz_list_pop(comparison.path)
}

// Changed values are reported when iterating over the keys of a, so that only
// missing ones are left for b.
@(private = "file")
compare_pair :: proc "c" (user: rawptr, pair: ^HtSSKv) -> c.bool {
	if is_unset(pair.value) {
		return true
	}
	side := (^Side)(user)
	comparison := side.comparison
	other := sdb_const_get(comparison.a if side.add else comparison.b, pair.key)
	missing := is_unset(other)
	if !missing {
		if side.add {
			return true
		}
		if comparison.equals != nil {
			if comparison.equals(pair.value, other) {
				return true
			}
		} else if strcmp(pair.value, other) == 0 {
			return true
		}
	}
	comparison.equal = false
	if comparison.callback == nil {
		return false
	}
	report(comparison, pair.key, pair.value, side.add)
	if !missing {
		report(comparison, pair.key, other, true)
	}
	return true
}

// Two namespaces which are being compared, inside of the ones of parent.
@(private = "file")
Pair :: struct {
	a, b:   ^Sdb,
	parent: ^Pair,
}

// Compare the current namespaces of comparison.
@(private = "file")
compare :: proc "contextless" (comparison: ^Comparison, parent: ^Pair) {
	a, b := comparison.a, comparison.b
	self := Pair{a, b, parent}
	// The pointer to self is only used during the calls.
	pairs := (^Pair)(rawptr(&self))
	if a.ns != nil {
		namespaces: for node := a.ns.head; node != nil; node = node.next {
			namespace := (^SdbNs)(node.val)
			other := sdb_ns(b, namespace.name, 0)
			if other == nil {
				comparison.equal = false
				if comparison.callback == nil {
					return
				}
				report_namespace(comparison, namespace, false, nil)
				continue
			}
			for pair := pairs; pair != nil; pair = pair.parent {
				// Both sides have a cycle.
				if pair.a == namespace.sdb && pair.b == other {
					continue namespaces
				}
			}
			comparison.a, comparison.b = namespace.sdb, other
			rz_list_append(comparison.path, rawptr(namespace.name))
			compare(comparison, pairs)
			rz_list_pop(comparison.path)
			comparison.a, comparison.b = a, b
		}
	}
	if b.ns != nil {
		for node := b.ns.head; node != nil; node = node.next {
			namespace := (^SdbNs)(node.val)
			if sdb_ns(a, namespace.name, 0) != nil {
				continue
			}
			comparison.equal = false
			if comparison.callback == nil {
				return
			}
			report_namespace(comparison, namespace, true, nil)
		}
	}
	side := Side{comparison, false}
	if !sdb_foreach(a, compare_pair, &side) {
		return
	}
	side.add = true
	sdb_foreach(b, compare_pair, &side)
}

// Returns whether a and b have the same contents, including the namespaces.
// callback, which may be nil, is called for every difference.
@(export)
sdb_diff :: proc "c" (a, b: ^Sdb, callback: Sdb_Diff_Callback, user: rawptr) -> c.bool {
	return sdb_diff_eq(a, b, nil, callback, user)
}

// Same as sdb_diff(), but values are compared by equals unless it is nil.
@(export)
sdb_diff_eq :: proc "c" (
	a, b: ^Sdb,
	equals: Sdb_Value_Equals,
	callback: Sdb_Diff_Callback,
	user: rawptr,
) -> c.bool {
	path := rz_list_new()
	if path == nil {
		return false
	}
	defer rz_list_free(path)
	comparison := Comparison{a, b, true, equals, path, callback, user}
	compare(&comparison, nil)
	return c.bool(comparison.equal)
}
