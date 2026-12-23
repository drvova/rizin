// SPDX-FileCopyrightText: 2010-2011 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_egg

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file")
REGISTER_SIZE :: 8

@(rodata, private = "file")
registers := [5]cstring{"r0", "r1", "r2", "r3", "r4"}

// The arguments of the next call, which are on the stack until then.
@(private = "file")
Arguments :: struct {
	count:    c.int,
	operands: [16][OPERAND_SIZE]u8,
}

@(private = "file")
init :: proc "c" (egg: ^Egg, context_: ^rawptr) {
	context_^ = util.calloc(1, size_of(Arguments))
}

@(private = "file")
fini :: proc "c" (egg: ^Egg, context_: rawptr) {
	util.free(context_)
}

@(private = "file")
syscall_code :: proc "c" (egg: ^Egg, number: c.int) -> cstring {
	service: c.int
	switch egg.os {
	case OS_DARWIN, OS_OSX, OS_IOS, OS_MACOS:
		service = 0x80
	case OS_WATCHOS:
		service = 0x8000
	}
	return util.rz_str_newf(": mov r7, `.arg`\n: svc 0x%x\n", service)
}

@(private = "file")
frame :: proc "c" (egg: ^Egg, size: c.int) {
	rz_egg_printf(egg, "  push {fp,lr}\n")
	if size > 0 {
		rz_egg_printf(egg, "  add fp, sp, $4\n  sub sp, %d\n", size)
	}
}

@(private = "file")
frame_end :: proc "c" (egg: ^Egg, size, context_: c.int) {
	if size > 0 {
		rz_egg_printf(egg, "  add sp, fp, %d\n", size)
	}
	if context_ > 0 {
		rz_egg_printf(egg, "  pop {fp,pc}\n")
	}
}

@(private = "file")
equ :: proc "c" (egg: ^Egg, key, value: cstring) {
	rz_egg_printf(egg, ".equ %s, %s\n", key, value)
}

@(private = "file")
syscall_args :: proc "c" (egg: ^Egg, count: c.int) {
	for i in 0 ..< count {
		if i + 1 >= len(registers) {
			log_missing_register(i + 1)
			break
		}
		offset := i * REGISTER_SIZE + 4 if i > 0 else 8
		rz_egg_printf(egg, "  ldr %s, [sp, %d]\n", registers[i + 1], offset)
	}
}

// Put text into the code, jump over it and store its address.
@(private = "file")
set_string :: proc "c" (egg: ^Egg, destination, text: cstring, length: c.int) {
	size := c.int(util.strlen(text)) + 1
	padding := -size & 3
	offset := size + padding - 4
	escaped := util.rz_str_escape(text)
	rz_egg_printf(egg, "  add pc, %d\n.string \"%s\"\n", offset, cstring(escaped))
	util.free(escaped)
	if padding != 0 {
		rz_egg_printf(egg, ".fill %d, 1, 0\n", padding)
	}
	rz_egg_printf(egg, "  sub r0, pc, %d\n", offset + 12)

	operand_buffer: [OPERAND_SIZE]u8 = ---
	operand := rz_egg_lang_mkvar(egg, raw_data(&operand_buffer), destination, 0)
	rz_egg_printf(egg, "  str r0, [%s]\n", operand)
	util.free(rawptr(operand))
}

@(private = "file")
jmp :: proc "c" (egg: ^Egg, address: cstring, is_pointer: c.int) {
	rz_egg_printf(egg, "  ldr r0, %s  bx r0\n" if is_pointer != 0 else "  b %s\n", address)
}

@(private = "file")
call :: proc "c" (egg: ^Egg, address: cstring, is_pointer: c.int) {
	arguments := (^Arguments)(egg.emit_context)
	count := min(arguments.count, len(arguments.operands))
	for i in 0 ..< count {
		operand := &arguments.operands[i]
		rz_egg_printf(egg, "  ldr r%d, [%s]\n", count - 1 - i, cstring(raw_data(operand)))
		operand[0] = 0
	}
	arguments.count = 0
	rz_egg_printf(egg, "  ldr r0, %s  blx r0\n" if is_pointer != 0 else "  bl %s\n", address)
}

@(private = "file")
push_arg :: proc "c" (egg: ^Egg, prefix, number: c.int, text: cstring) {
	arguments := (^Arguments)(egg.emit_context)
	text := text
	offset := libc.atoi(text)
	if ([^]u8)(text)[0] == '$' {
		text = cstring(([^]u8)(text)[1:])
	}
	if number < 1 || number > len(arguments.operands) {
		return
	}
	arguments.count = number
	switch prefix {
	case 0:
		operand := &arguments.operands[number - 1]
		if libc.strchr(text, ',') != nil {
			// Already an operand for memory
			libc.strncpy(raw_data(operand), text, len(operand) - 1)
			operand[len(operand) - 1] = 0
			return
		}
		if libc.atoi(text) == 0 {
			libc.fprintf(libc.stderr, "WARNING: probably a bug?\n")
		}
		rz_egg_printf(egg, "  mov r0, %s\n", text)
		util.snprintf(raw_data(operand), len(operand), "sp, %d", 8 + number * 4)
		rz_egg_printf(egg, "  str r0, [%s]\n", cstring(raw_data(operand)))
	case '*':
		rz_egg_printf(egg, "  push {%s}\n", text)
	case '&':
		if offset != 0 {
			rz_egg_printf(egg, "  add fp, %d\n", offset)
		}
		rz_egg_printf(egg, "  push {fp}\n")
		if offset != 0 {
			rz_egg_printf(egg, "  sub fp, %d\n", offset)
		}
	}
}

@(private = "file")
get_result :: proc "c" (egg: ^Egg, destination: cstring) {
	rz_egg_printf(egg, "  mov %s, r0\n", destination)
}

// frame_end() restores the stack.
@(private = "file")
restore_stack :: proc "c" (egg: ^Egg, size: c.int) {}

@(private = "file")
get_while_end :: proc "c" (egg: ^Egg, output: [^]u8, condition, label: cstring) {
	util.snprintf(output, WHILE_END_SIZE, "  push {%s}\n  b %s\n", condition, label)
}

@(private = "file")
while_end :: proc "c" (egg: ^Egg, label: cstring) {
	rz_egg_printf(egg, "  pop r7\n  cmp r7, 0\n  bne %s\n", label)
}

@(private = "file")
get_var :: proc "c" (egg: ^Egg, type: c.int, output: [^]u8, index: c.int) {
	switch type {
	case 0:
		util.snprintf(output, OPERAND_SIZE, "sp, %d", index - 1)
	case 1:
		util.snprintf(output, OPERAND_SIZE, "r%d", index)
	case 2:
		util.snprintf(output, OPERAND_SIZE, "fp, %d", index)
	}
}

@(private = "file")
trap :: proc "c" (egg: ^Egg) {
	rz_egg_printf(egg, "  udf 16\n")
}

@(private = "file")
load_ptr :: proc "c" (egg: ^Egg, text: cstring) {
	rz_egg_printf(egg, "  ldr r0, [fp, %d]\n", libc.atoi(text))
}

@(private = "file")
branch :: proc "c" (egg: ^Egg, less, greater, equal, not: [^]u8, size: c.int, destination: cstring) {
	comparison, text := split_condition(less, greater, equal, not)
	operand_buffer: [OPERAND_SIZE]u8 = ---
	operand := rz_egg_lang_mkvar(egg, raw_data(&operand_buffer), text, 0)
	rz_egg_printf(egg, "  pop r7\n  cmp %s, r7\n  %s %s\n", operand, arm_skip_branches[comparison], destination)
	util.free(rawptr(operand))
}

@(private = "file")
load :: proc "c" (egg: ^Egg, text: cstring, size: c.int) {
	name: cstring = "ldrb" if size == 'b' else "ldr"
	rz_egg_printf(egg, "  mov r7, %s\n  %s r7, [r7]\n", text, name)
}

@(private = "file")
mathop :: proc "c" (egg: ^Egg, operation, size, type: c.int, source, destination: cstring) {
	rz_egg_printf(
		egg,
		"  %s %s, [%s]\n" if type == '*' else "  %s %s, %s\n",
		arm_operation_name(operation),
		"r7" if destination == nil else destination,
		"r7" if source == nil else source,
	)
}

@(private = "file")
regs :: proc "c" (egg: ^Egg, index: c.int) -> cstring {
	return register_name(registers[:], index)
}

// The branch over a block, thus with the opposite condition.
@(rodata)
arm_skip_branches := [Comparison]cstring {
	.Less          = "bgt",
	.Less_Equal    = "bge",
	.Greater       = "blt",
	.Greater_Equal = "ble",
	.Equal         = "bne",
	.Zero          = "beq",
	.Not_Zero      = "bne",
}

arm_operation_name :: proc "contextless" (operation: c.int) -> cstring {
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

@(export)
emit_arm: Emit = {
	arch          = "arm",
	size          = REGISTER_SIZE,
	retvar        = "r0",
	regs          = regs,
	init          = init,
	begin         = emit_nothing,
	fini          = fini,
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
