// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Small procedures which the files for searching, comparing and graphs share.
package rz_core

import "core:c"
import cons "rz:cons/odin"
import util "rz:util/odin"

// Enables messages like RZ_LOG_DEBUG(). Mirrors RZ_BUILD_DEBUG in rz_userconf.h.
@(private)
SEARCH_DEBUG_MESSAGES :: #config(RZ_BUILD_DEBUG, false)

// Visits the values of a list: `node := list.head; for x in next_list_value(&node, ^X)`.
// The node of the current value may be deleted in the loop.
@(private)
next_list_value :: #force_inline proc "contextless" (node: ^^util.List_Node, $T: typeid) -> (value: T, ok: bool) {
	current := node^
	if current == nil {
		return
	}
	node^ = current.next
	return (T)(current.val), true
}

@(private)
pointers_of :: #force_inline proc "contextless" (vector: ^util.Pointer_Vector, $T: typeid) -> []T {
	return ([^]T)(vector.v.a)[:vector.v.len]
}

@(private)
elements_of :: #force_inline proc "contextless" (vector: ^util.Vector, $T: typeid) -> []T {
	return ([^]T)(vector.a)[:vector.len]
}

@(private)
new_zeroed :: #force_inline proc "contextless" ($T: typeid) -> ^T {
	return (^T)(util.calloc(1, size_of(T)))
}

// Prints text which can contain percent signs. Mirrors rz_cons_print().
@(private)
print_text :: #force_inline proc "contextless" (core: ^Core, text: cstring) {
	cons.rz_cons_strcat(core.cons, text)
}

// Mirrors IS_PRINTABLE(). Other bytes are shown as a space.
@(private)
printable_or_space :: #force_inline proc "contextless" (byte: u8) -> c.int {
	return c.int(byte) if ' ' <= byte && byte <= '~' else ' '
}

// For messages without arguments.
@(private)
report_error :: #force_no_inline proc "contextless" (message: cstring, location := #caller_location) {
	// The names are string literals, which are followed by a NUL
	util.rz_log_str(
		cstring(raw_data(location.procedure)),
		cstring(raw_data(location.file_path)),
		u32(location.line),
		.Error,
		nil,
		message,
	)
}
