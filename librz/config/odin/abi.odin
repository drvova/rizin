// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2006-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Odin implementation of rz_config, exported through the C ABI declared in
// librz/include/rz_config.h. See doc/odin.md for the porting rules.
//
// A configuration has two kinds of entries: variables with a type, and nodes,
// which are the deprecated interface and hold every value as a string.
package rz_config

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

@(private = "file")
BUILD_DEBUG :: #config(RZ_BUILD_DEBUG, false)

// Mirrors the RZ_CONFIG_VAR_TYPE_* values. Bound variables may have others.
Type :: enum u32 {
	None,
	Boolean,
	Integer,
	String,
	Set,
	Interval,
}

// The flags of a variable have its type in the lower half.
TYPE_MASK :: 0x0000_ffff
FLAG_BIND :: 0x4000_0000
FLAG_WRITABLE :: 0x8000_0000

// Mirrors the CN_* values, which are the flags of a node.
NODE_BOOLEAN :: 0x01
NODE_INTEGER :: 0x02
NODE_STRING :: 0x08
NODE_READONLY :: 0x10

Node_Setter :: proc "c" (user, node: rawptr) -> c.bool

// The value is a pointer to the C type of the value for booleans, integers and
// intervals. A getter also gets a pointer to the string or set, but a setter
// and a validator get the string or set itself.
Bind_Get :: proc "c" (user, value: rawptr) -> c.bool
Bind_Set :: proc "c" (user, value: rawptr) -> c.bool
Bind_Options :: proc "c" (user: rawptr, options: ^^util.String_Set) -> c.bool

Entry_Callback :: proc "c" (entry: ^Entry, user: rawptr) -> c.bool

// Mirrors RzInterval in rz_itv.h.
Interval :: struct {
	addr: u64,
	size: u64,
}

// The member is selected by the type of the variable.
Value :: struct #raw_union {
	boolean:  c.bool,
	integer:  u64,
	text:     cstring,
	set:      ^util.String_Set,
	interval: Interval,
}

// Mirrors RzConfigOwned.
Owned :: struct {
	using value:    Value,
	validator:      Bind_Set,
	validator_user: rawptr,
}

// Mirrors RzConfigBind.
Bind :: struct {
	user:        rawptr,
	get_value:   Bind_Get,
	// The variable is always read-only without it.
	set_value:   Bind_Set,
	get_options: Bind_Options,
}

// Mirrors RzConfigVar.
Variable :: struct {
	name:    cstring,
	desc:    cstring,
	options: ^util.String_Set,
	flags:   u32,
	using _: struct #raw_union {
		owned: Owned,
		// Used if FLAG_BIND is set.
		bind:  Bind,
	},
}

// Mirrors RzConfigNode.
Node :: struct {
	name:     cstring,
	flags:    c.int,
	value:    cstring,
	i_value:  u64,
	cb_ptr_q: ^u64,
	cb_ptr_i: ^c.int,
	cb_ptr_s: ^cstring,
	setter:   Node_Setter,
	desc:     cstring,
	options:  ^util.String_Set,
}

// Mirrors RzConfigEntry.
Entry :: struct {
	is_variable: c.bool,
	using _:     struct #raw_union {
		variable: Variable,
		node:     Node,
	},
}

// Mirrors RzConfig.
Config :: struct {
	user:        rawptr,
	// Entry by value, sorted by name. Entries are never removed, but adding one
	// moves the others.
	sorted_vars: util.Vector,
}

// test_config_layout checks the C side of the same layouts.
#assert(offset_of(Config, sorted_vars) == size_of(rawptr))
when size_of(rawptr) == 8 {
	#assert(offset_of(Variable, options) == 16)
	#assert(offset_of(Variable, flags) == 24)
	#assert(offset_of(Variable, owned) == 32)
	#assert(offset_of(Variable, bind) == 32)
	#assert(offset_of(Owned, validator) == 16)
	#assert(offset_of(Owned, validator_user) == 24)
	#assert(offset_of(Bind, get_options) == 24)
	#assert(offset_of(Node, flags) == 8)
	#assert(offset_of(Node, value) == 16)
	#assert(offset_of(Node, i_value) == 24)
	#assert(offset_of(Node, setter) == 56)
	#assert(offset_of(Node, desc) == 64)
	#assert(offset_of(Node, options) == 72)
	#assert(offset_of(Entry, variable) == 8)
	#assert(offset_of(Entry, node) == 8)
	#assert(size_of(Entry) == 88)
}

type_of_flags :: #force_inline proc "contextless" (flags: u32) -> Type {
	return Type(flags & TYPE_MASK)
}

is_empty :: #force_inline proc "contextless" (text: cstring) -> bool {
	return text == nil || ([^]u8)(text)[0] == 0
}

// Counterpart of rz_str_get(), which is inline in C.
text_or_empty :: #force_inline proc "contextless" (text: cstring) -> cstring {
	return text if text != nil else ""
}

// Log a message with one string as its argument.
log_error :: #force_no_inline proc "contextless" (
	format, argument, procedure: cstring,
	location := #caller_location,
) {
	util.rz_log(procedure, #file, u32(location.line), .Error, nil, format, argument)
}

log_debug :: #force_inline proc "contextless" (
	format, argument, procedure: cstring,
	location := #caller_location,
) {
	when BUILD_DEBUG {
		util.rz_log(procedure, #file, u32(location.line), .Debug, nil, format, argument)
	}
}

next_element :: #force_inline proc "contextless" (iterator: ^util.Iterator) -> (element: cstring, ok: bool) {
	pointer := (^cstring)(util.rz_iterator_next(iterator))
	if pointer == nil {
		return nil, false
	}
	return pointer^, true
}

// Returns a set with copies of the elements, which is empty if set is nil, or
// nil on failure.
copy_set :: proc "contextless" (set: ^util.String_Set) -> ^util.String_Set {
	copy := util.rz_set_s_new(.Duplicate)
	if copy == nil || set == nil {
		return copy
	}
	elements: util.Iterator
	if !util.rz_set_s_as_iter(set, &elements) {
		util.rz_set_s_free(copy)
		return nil
	}
	defer util.rz_iterator_fini(&elements)
	for element in next_element(&elements) {
		util.rz_set_s_add(copy, element)
	}
	return copy
}

// Add the strings of a list which ends with nil.
add_arguments :: proc "contextless" (set: ^util.String_Set, arguments: ^c.va_list) {
	for {
		element := intrinsics.c_va_arg(arguments, cstring)
		if element == nil {
			return
		}
		util.rz_set_s_add(set, element)
	}
}
