// SPDX-FileCopyrightText: 2011 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_egg

import "core:c"
import util "rz:util/odin"

// An emitter for debugging, which writes the calls of the callbacks. It uses
// the names of the instructions of ARM.

@(rodata, private = "file")
registers := [5]cstring{"a0", "a1", "a2", "a3", "a4"}

@(private = "file")
syscall_code :: proc "c" (egg: ^Egg, number: c.int) -> cstring {
	return util.rz_str_newf("syscall (%d)\n", number)
}

@(private = "file")
frame :: proc "c" (egg: ^Egg, size: c.int) {
	rz_egg_printf(egg, "frame (%d)\n", size)
}

@(private = "file")
frame_end :: proc "c" (egg: ^Egg, size, context_: c.int) {
	rz_egg_printf(egg, "frame_end (%d, %d)\n", size, context_)
}

@(private = "file")
equ :: proc "c" (egg: ^Egg, key, value: cstring) {
	rz_egg_printf(egg, "equ (%s, %s)\n", key, value)
}

@(private = "file")
syscall_args :: proc "c" (egg: ^Egg, count: c.int) {
	rz_egg_printf(egg, "syscall_args (%d)\n", count)
}

@(private = "file")
set_string :: proc "c" (egg: ^Egg, destination, text: cstring, length: c.int) {
	rz_egg_printf(egg, "set (\"%s\", \"%s\", %d)\n", destination, text, length)
}

@(private = "file")
call :: proc "c" (egg: ^Egg, address: cstring, is_pointer: c.int) {
	rz_egg_printf(egg, "call ([%s])\n" if is_pointer != 0 else "call (%s)\n", address)
}

@(private = "file")
jmp :: proc "c" (egg: ^Egg, address: cstring, is_pointer: c.int) {
	rz_egg_printf(egg, "goto ([%s])\n" if is_pointer != 0 else "goto (%s)\n", address)
}

@(private = "file")
push_arg :: proc "c" (egg: ^Egg, prefix, number: c.int, text: cstring) {
	rz_egg_printf(egg, "arg.%d.%d=%s\n", prefix, number, text)
}

@(private = "file")
get_result :: proc "c" (egg: ^Egg, destination: cstring) {
	rz_egg_printf(egg, "get_result (%s)\n", destination)
}

@(private = "file")
restore_stack :: proc "c" (egg: ^Egg, size: c.int) {
	rz_egg_printf(egg, "restore_stack (%d)\n", size)
}

@(private = "file")
get_while_end :: proc "c" (egg: ^Egg, output: [^]u8, condition, label: cstring) {
	prefix := [2]u8{u8(egg.lang.varxs), 0}
	util.snprintf(
		output,
		WHILE_END_SIZE,
		"get_while_end (%s%s, %s)\n",
		cstring(raw_data(&prefix)),
		"" if condition == nil else condition,
		label,
	)
}

@(private = "file")
while_end :: proc "c" (egg: ^Egg, label: cstring) {
	rz_egg_printf(egg, "while_end (%s)\n", label)
}

@(private = "file")
get_var :: proc "c" (egg: ^Egg, type: c.int, output: [^]u8, index: c.int) {
	switch type {
	case 0:
		util.snprintf(output, OPERAND_SIZE, "fp,$%d", -index)
	case 1, 3:
		util.snprintf(output, OPERAND_SIZE, "sp,$%d", index)
	case 2:
		util.snprintf(output, OPERAND_SIZE, "fp,$%d", index)
	}
}

@(private = "file")
trap :: proc "c" (egg: ^Egg) {
	rz_egg_printf(egg, "trap\n")
}

@(private = "file")
load_ptr :: proc "c" (egg: ^Egg, text: cstring) {
	rz_egg_printf(egg, "loadptr (%s)\n", text)
}

// The branch over a block, thus with the opposite condition.
@(rodata, private = "file")
skip_branches := [Comparison]cstring {
	.Less          = "bge",
	.Less_Equal    = "bgt",
	.Greater       = "ble",
	.Greater_Equal = "blt",
	.Equal         = "bne",
	.Not_Equal     = "beq",
	.Zero          = "beq",
	.Not_Zero      = "bne",
}

@(private = "file")
operation_name :: proc "contextless" (operation: c.int) -> cstring {
	switch operation {
	case '^':
		return "eor"
	case '&':
		return "and"
	case '|':
		return "orr"
	case '-':
		return "sub"
	case '+':
		return "add"
	case '*':
		return "mul"
	case '/':
		return "div"
	}
	return "mov"
}

@(private = "file")
branch :: proc "c" (egg: ^Egg, less, greater, equal, not: [^]u8, size: c.int, destination: cstring) {
	comparison, text := split_condition(less, greater, equal, not)
	operand_buffer: [OPERAND_SIZE]u8 = ---
	operand := rz_egg_lang_mkvar(egg, raw_data(&operand_buffer), text, 0)
	if operand != nil && egg.lang.varxs != 0 {
		if egg.lang.varxs == '*' {
			load(egg, operand, egg.lang.varsize)
		} else {
			load_ptr(egg, operand)
		}
		replace_text(&operand, util.rz_str_dup("a0"))
	}
	rz_egg_printf(egg, "%s (%s) => (%s)\n", skip_branches[comparison], operand, destination)
	util.free(rawptr(operand))
}

@(private = "file")
load :: proc "c" (egg: ^Egg, text: cstring, size: c.int) {
	rz_egg_printf(egg, "load (\"%s\", %c)\n", text, size)
}

@(private = "file")
mathop :: proc "c" (egg: ^Egg, operation, size, type: c.int, source, destination: cstring) {
	rz_egg_printf(
		egg,
		"%s (%s, [%s])\n" if type == '*' else "%s (%s, %s)\n",
		operation_name(operation),
		"a0" if destination == nil else destination,
		"a0" if source == nil else source,
	)
}

@(private = "file")
regs :: proc "c" (egg: ^Egg, index: c.int) -> cstring {
	return register_name(registers[:], index)
}

emit_trace: Emit = {
	arch          = "trace",
	size          = 8,
	retvar        = "a0",
	regs          = regs,
	begin         = emit_nothing,
	call          = call,
	jmp           = jmp,
	frame         = frame,
	syscall       = syscall_code,
	trap          = trap,
	frame_end     = frame_end,
	comment       = emit_comment,
	push_arg      = push_arg,
	set_string    = set_string,
	equ           = equ,
	get_result    = get_result,
	restore_stack = restore_stack,
	syscall_args  = syscall_args,
	get_var       = get_var,
	while_end     = while_end,
	load          = load,
	load_ptr      = load_ptr,
	branch        = branch,
	mathop        = mathop,
	get_while_end = get_while_end,
}
