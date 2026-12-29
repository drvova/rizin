// SPDX-FileCopyrightText: 2010-2011 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_egg

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file")
SLOT_SIZE :: 4

@(rodata, private = "file")
registers := [5]cstring{"r0", "r1", "r2", "r3", "r4"}

// The registers with arguments of a function in the AAPCS
@(private = "file")
ARGUMENT_REGISTERS :: 4

// fp and lr are saved below the arguments of a function.
@(private = "file")
SAVED_FP_SIZE :: 4
@(private = "file")
SAVED_LR_SIZE :: 4

// Tells if an operand is the address of a variable, see get_var.
@(private = "file")
is_memory :: proc "contextless" (operand: cstring) -> bool {
	return libc.strchr(operand, ',') != nil
}

@(private = "file")
is_number :: proc "contextless" (operand: cstring) -> bool {
	text := ([^]u8)(operand)
	digit := text[1] if text[0] == '-' else text[0]
	return digit >= '0' && digit <= '9'
}

@(private = "file")
parse_number :: proc "contextless" (operand: cstring) -> u32 {
	return u32(libc.strtoll(operand, nil, 0))
}

// Tells if the value is 8 bits rotated by an even number, like an immediate of the
// most instructions.
@(private = "file")
is_immediate :: proc "contextless" (value: u32) -> bool {
	for rotation: uint = 0; rotation < 32; rotation += 2 {
		if value << rotation | value >> (32 - rotation) <= 0xff {
			return true
		}
	}
	return false
}

// Returns the code which loads a variable, a number, a register or a symbol. With the size
// 'b', it loads only one byte of a variable, which is extended with zeros.
@(private = "file")
load_operand :: proc "contextless" (register, operand: cstring, size: c.int = 'l') -> cstring {
	operand := operand
	if ([^]u8)(operand)[0] == '$' {
		operand = cstring(([^]u8)(operand)[1:])
	}
	if is_memory(operand) {
		return util.rz_str_newf("  %s %s, [%s]\n", load_name(size), register, operand)
	}
	if !is_number(operand) {
		return util.rz_str_newf("  mov %s, %s\n", register, operand)
	}
	value := parse_number(operand)
	if is_immediate(value) {
		return util.rz_str_newf("  mov %s, %u\n", register, value)
	}
	if value <= 0xffff {
		return util.rz_str_newf("  movw %s, %u\n", register, value)
	}
	return util.rz_str_newf("  movw %s, %u\n  movt %s, %u\n", register, value & 0xffff, register, value >> 16)
}

@(private = "file")
emit_load_operand :: proc "contextless" (egg: ^Egg, register, operand: cstring, size: c.int = 'l') {
	code := load_operand(register, operand, size)
	rz_egg_printf(egg, "%s", code if code != nil else "")
	util.free(rawptr(code))
}

@(private = "file")
load_name :: proc "contextless" (size: c.int) -> cstring {
	return "ldrb" if size == 'b' else "ldr"
}

@(private = "file")
store_name :: proc "contextless" (size: c.int) -> cstring {
	return "strb" if size == 'b' else "str"
}

// Returns the code which sets the destination to the sum of the base and the offset. This
// changes r7 for some offsets.
@(private = "file")
add_code :: proc "contextless" (destination, base: cstring, offset: i32) -> cstring {
	operation: cstring = "sub" if offset < 0 else "add"
	distance := -u32(offset) if offset < 0 else u32(offset)
	number: [16]u8 = ---
	util.snprintf(raw_data(&number), len(number), "%u", distance)
	operand := cstring(raw_data(&number))
	if is_immediate(distance) {
		return util.rz_str_newf("  %s %s, %s, %s\n", operation, destination, base, operand)
	}
	load := load_operand("r7", operand)
	defer util.free(rawptr(load))
	return util.rz_str_newf(
		"%s  %s %s, %s, r7\n",
		load if load != nil else "",
		operation,
		destination,
		base,
	)
}

@(private = "file")
emit_add :: proc "contextless" (egg: ^Egg, destination, base: cstring, offset: i32) {
	code := add_code(destination, base, offset)
	rz_egg_printf(egg, "%s", code if code != nil else "")
	util.free(rawptr(code))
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
	rz_egg_printf(egg, "  push {fp,lr}\n  add fp, sp, 4\n")
	if size > 0 {
		emit_add(egg, "sp", "sp", -size)
	}
}

@(private = "file")
frame_end :: proc "c" (egg: ^Egg, size, context_: c.int) {
	if context_ > 0 {
		rz_egg_printf(egg, "  sub sp, fp, 4\n  pop {fp,pc}\n")
	}
}

@(private = "file")
equ :: proc "c" (egg: ^Egg, key, value: cstring) {
	rz_egg_printf(egg, ".equ %s, %s\n", key, value)
}

@(private = "file")
syscall_args :: proc "c" (egg: ^Egg, count: c.int) {
	for i in 0 ..< count {
		if i >= len(registers) {
			log_missing_register(i)
			break
		}
		rz_egg_printf(egg, "  ldr %s, [sp, %d]\n", registers[i], i * SLOT_SIZE)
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
	for _ in 0 ..< padding {
		rz_egg_printf(egg, ".byte 0\n") // not .fill, whose size is in words
	}
	rz_egg_printf(egg, "  sub r0, pc, %d\n", offset + 12)

	operand_buffer: [OPERAND_SIZE]u8 = ---
	operand := rz_egg_lang_mkvar(egg, raw_data(&operand_buffer), destination, 0)
	rz_egg_printf(egg, "  str r0, [%s]\n", operand)
	util.free(rawptr(operand))
}

@(private = "file")
jmp :: proc "c" (egg: ^Egg, address: cstring, is_pointer: c.int) {
	if is_pointer != 0 {
		emit_load_operand(egg, "r7", address)
		rz_egg_printf(egg, "  bx r7\n")
	} else {
		rz_egg_printf(egg, "  b %s\n", address)
	}
}

// Call a function. The arguments are on the stack for functions of the program, and in
// registers for others.
@(private = "file")
call :: proc "c" (egg: ^Egg, address: cstring, is_pointer: c.int) {
	if is_pointer != 0 {
		emit_load_operand(egg, "r7", address)
	}
	syscall_args(egg, min(egg.lang.nargs, ARGUMENT_REGISTERS))
	if is_pointer != 0 {
		rz_egg_printf(egg, "  blx r7\n")
	} else {
		rz_egg_printf(egg, "  bl %s\n", address)
	}
}

@(private = "file")
load_ptr :: proc "c" (egg: ^Egg, text: cstring) {
	comma := libc.strchr(text, ',')
	if comma == nil {
		emit_load_operand(egg, "r0", text)
		return
	}
	base := util.rz_str_ndup(([^]u8)(text), int(uintptr(comma) - uintptr(rawptr(text))))
	emit_add(egg, "r0", base if base != nil else "", libc.atoi(cstring(comma[1:])))
	util.free(rawptr(base))
}

// The result is in r0, which the parser uses.
@(private = "file")
load :: proc "c" (egg: ^Egg, text: cstring, size: c.int) {
	emit_load_operand(egg, "r7", text)
	rz_egg_printf(egg, "  %s r7, [r7]\n  mov r0, r7\n", load_name(size))
}

// Loads an operand with the prefix and the size which the parser found into r0. This changes
// r7.
@(private = "file")
load_value :: proc "contextless" (egg: ^Egg, text: cstring) {
	switch egg.lang.varxs {
	case '*':
		load(egg, text, egg.lang.varsize)
	case '&':
		load_ptr(egg, text)
	case:
		emit_load_operand(egg, "r0", text, egg.lang.varsize)
	}
}

@(private = "file")
push_arg :: proc "c" (egg: ^Egg, prefix, number: c.int, text: cstring) {
	load_value(egg, text)
	rz_egg_printf(egg, "  push {r0}\n")
}

@(private = "file")
get_result :: proc "c" (egg: ^Egg, destination: cstring) {
	if is_memory(destination) {
		rz_egg_printf(egg, "  %s r0, [%s]\n", store_name(egg.lang.varsize), destination)
	} else {
		rz_egg_printf(egg, "  mov %s, r0\n", destination)
	}
}

@(private = "file")
restore_stack :: proc "c" (egg: ^Egg, size: c.int) {
	emit_add(egg, "sp", "sp", size)
}

@(private = "file")
get_while_end :: proc "c" (egg: ^Egg, output: [^]u8, condition, label: cstring) {
	operand: cstring = condition if condition != nil else ""
	comma := libc.strchr(operand, ',')
	size := egg.lang.varsize
	code: cstring
	second: cstring = ""
	switch {
	case egg.lang.varxs == '&' && comma != nil:
		base := util.rz_str_ndup(([^]u8)(operand), int(uintptr(comma) - uintptr(rawptr(operand))))
		code = add_code("r7", base if base != nil else "", libc.atoi(cstring(comma[1:])))
		util.free(rawptr(base))
	case egg.lang.varxs == 0:
		code = load_operand("r7", operand, size)
	case:
		code = load_operand("r7", operand)
		if egg.lang.varxs == '*' {
			second = "  ldrb r7, [r7]\n" if size == 'b' else "  ldr r7, [r7]\n"
		}
	}
	util.snprintf(
		output,
		WHILE_END_SIZE,
		"%s%s  push {r7}\n  b %s\n",
		code if code != nil else "",
		second,
		label,
	)
	util.free(rawptr(code))
}

@(private = "file")
while_end :: proc "c" (egg: ^Egg, label: cstring) {
	rz_egg_printf(egg, "  pop r7\n  cmp r7, 0\n  bne %s\n", label)
}

// Variables (type 0) and arguments on the stack (1 if the frame has no size, 2) are
// relative to fp, because the arguments of calls change sp. fp is the address of the saved
// lr, which is below the arguments. The variables start at the lowest address of the frame.
//
// A naked function without a size has no frame (3), so fp belongs to its caller, and lr is
// not on the stack. A naked function with a size makes a frame of this size like frame on
// its own.
@(private = "file")
get_var :: proc "c" (egg: ^Egg, type: c.int, output: [^]u8, index: c.int) {
	offset := index - SLOT_SIZE // the parser adds the size
	switch type {
	case 0:
		offset -= SAVED_FP_SIZE + frame_size_of_variables(&egg.lang)
	case 3:
		// The parser adds the size of a return address.
		util.snprintf(output, OPERAND_SIZE, "sp, %d", offset + egg.lang.nargs * SLOT_SIZE)
		return
	case 1:
		offset += SAVED_LR_SIZE
	case 2: // The parser adds the sizes of fp and of lr.
	case:
		return
	}
	util.snprintf(output, OPERAND_SIZE, "fp, %d", offset)
}

@(private = "file")
trap :: proc "c" (egg: ^Egg) {
	rz_egg_printf(egg, "  udf 16\n")
}

@(private = "file")
branch :: proc "c" (egg: ^Egg, less, greater, equal, not: [^]u8, size: c.int, destination: cstring) {
	comparison, text := split_condition(less, greater, equal, not)
	operation := skip_branches[comparison]
	operand_buffer: [OPERAND_SIZE]u8 = ---
	must_load := must_load_operand(text)
	// The left side is on the stack until a pop, and loading a value can change r7.
	egg.lang.nargs = c.int(must_load)
	operand := rz_egg_lang_mkvar(egg, raw_data(&operand_buffer), text, 0)
	egg.lang.nargs = 0
	if must_load {
		load_value(egg, operand if operand != nil else "")
	}
	rz_egg_printf(egg, "  pop r7\n")
	if !must_load {
		emit_load_operand(egg, "r0", operand if operand != nil else "")
	}
	rz_egg_printf(egg, "  cmp r7, r0\n  %s %s\n", operation, destination)
	util.free(rawptr(operand))
}

// `sdiv` without the registers. The assembler does not know the instruction.
@(private = "file")
SDIV :: 0xe710_f010

@(private = "file")
mathop :: proc "c" (egg: ^Egg, operation, size, type: c.int, source, destination: cstring) {
	source := source if source != nil else "r7"
	destination := destination if destination != nil else "r7"
	if type == '*' {
		rz_egg_printf(egg, "  ldr r7, [%s]\n", source)
		source = "r7"
	}
	name := operation_name(operation)
	if name == nil {
		if !is_memory(destination) {
			emit_load_operand(egg, destination, source, size)
			return
		}
		if is_memory(source) || is_number(source) {
			emit_load_operand(egg, "r7", source)
			source = "r7"
		}
		rz_egg_printf(egg, "  %s %s, [%s]\n", store_name(size), source, destination)
		return
	}
	if operation == '*' ||
	   operation == '/' ||
	   is_memory(source) ||
	   (is_number(source) && !is_immediate(parse_number(source))) {
		emit_load_operand(egg, "r7", source, size)
		source = "r7"
	}
	if operation == '/' {
		register := u32(libc.atoi(cstring(([^]u8)(destination)[1:])))
		rz_egg_printf(
			egg,
			"# sdiv %s, %s, r7\n  .int32 0x%x\n",
			destination,
			destination,
			SDIV | register << 16 | 7 << 8 | register,
		)
		return
	}
	rz_egg_printf(egg, "  %s %s, %s\n", name, destination, source)
}

@(private = "file")
regs :: proc "c" (egg: ^Egg, index: c.int) -> cstring {
	return register_name(registers[:], index)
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

// Returns nil for an assignment.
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
		return "sdiv"
	}
	return nil
}

emit_arm: Emit = {
	arch          = "arm",
	size          = SLOT_SIZE,
	retvar        = "r0",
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
