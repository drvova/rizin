// SPDX-FileCopyrightText: 2010-2013 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The parts which are common to the emitters. An emitter is a table of callbacks,
// see Emit.
package rz_egg

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// The size of the output of Emit.get_var and of the operands in general.
OPERAND_SIZE :: 32

// Mirrors RZ_EGG_WHILE_END_SIZE, the size of the output of Emit.get_while_end.
WHILE_END_SIZE :: 1280

#assert(WHILE_END_SIZE > size_of(Lang{}.elem) + 128)

Comparison :: enum {
	Less,
	Less_Equal,
	Greater,
	Greater_Equal,
	Equal,
	Not_Equal,
	// Without an operator
	Zero,
	Not_Zero,
}

// Split a condition at its operator. The arguments are the first '<', '>', '='
// and '!' of the condition, or nil. Returns the operand on the right side.
split_condition :: proc "contextless" (
	less, greater, equal, not: [^]u8,
) -> (
	comparison: Comparison,
	operand: cstring,
) {
	text: [^]u8
	switch {
	case less != nil:
		less[0] = 0
		text = less[1:]
		comparison = .Less_Equal if equal != nil else .Less
	case greater != nil:
		greater[0] = 0
		text = greater[1:]
		comparison = .Greater_Equal if equal != nil else .Greater
	case equal != nil:
		text = equal[1:]
		comparison = .Not_Equal if not != nil else .Equal
	case:
		return .Not_Zero if not != nil else .Zero, "0"
	}
	if text[0] == '=' {
		text = text[1:]
	}
	return comparison, cstring(text)
}

emit_comment :: proc "c" (egg: ^Egg, format: cstring, #c_vararg args: ..any) {
	text: [1024]u8 = ---
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	util.vsnprintf(raw_data(&text), size_of(text), format, util.va_list_argument(&arguments))
	intrinsics.c_va_end(&arguments)
	rz_egg_printf(egg, "# %s\n", cstring(raw_data(&text)))
}

emit_nothing :: proc "c" (egg: ^Egg) {}

// The size of the frame with the variables of the current function, which is 0 without one.
frame_size_of_variables :: proc "contextless" (lang: ^Lang) -> c.int {
	size := lang.stackframe + lang.stackfixed
	if size == 0 {
		libc.fprintf(libc.stderr, "WARNING: Using stack vars in a function without a frame\n")
	}
	return size
}

// The name of the register with the given number, which may be any number.
register_name :: proc "contextless" (registers: []cstring, index: c.int) -> cstring {
	return registers[c.size_t(index) % len(registers)]
}

log_missing_register :: proc "contextless" (number: c.int) {
	libc.fprintf(libc.stderr, "Cannot find gpr %d\n", number)
}
