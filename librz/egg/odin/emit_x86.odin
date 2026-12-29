// SPDX-FileCopyrightText: 2010-2013 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_egg

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// The emitters of x86 and x64, which differ only by these parameters.
@(private = "file")
Machine :: struct {
	size:           c.int,
	ax, dx, bp, sp: cstring,
	// Name of the size
	word:           cstring,
	registers:      [7]cstring,
	// Number of the register with the first argument of a function
	first_argument: u32,
	syscall:        cstring,
	// Format of the syscalls of macOS
	syscall_macos:  cstring,
}

@(rodata, private = "file")
x86 := Machine {
	size           = 4,
	ax             = "eax",
	dx             = "edx",
	bp             = "ebp",
	sp             = "esp",
	word           = "dword",
	registers      = {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp"},
	first_argument = 0,
	syscall        = "\n : mov eax, `.arg`\n : int 0x80\n",
	syscall_macos  = "\n  : mov eax, `.arg`\n  : push eax\n  : int 0x80\n  : add esp, 4\n",
}

@(rodata, private = "file")
x64 := Machine {
	size           = 8,
	ax             = "rax",
	dx             = "rdx",
	bp             = "rbp",
	sp             = "rsp",
	word           = "qword",
	registers      = {"rax", "rdi", "rsi", "rdx", "r10", "r8", "r9"},
	first_argument = 1,
	syscall        = "\n : mov rax, `.arg`\n : syscall\n",
	syscall_macos  = "\n  : mov rax, `.arg`\n  : syscall\n",
}

// The callbacks are only called through the current emitter of egg.
@(private = "file")
machine :: #force_inline proc "contextless" (egg: ^Egg) -> ^Machine {
	return &x64 if egg.remit.size == 8 else &x86
}

@(private = "file")
begin :: proc "c" (egg: ^Egg) {
	m := machine(egg)
	rz_egg_printf(egg, "mov %s, %s\n", m.bp, m.sp)
}

@(private = "file")
syscall_code :: proc "c" (egg: ^Egg, count: c.int) -> cstring {
	switch egg.os {
	case OS_LINUX:
		return util.rz_str_dup(machine(egg).syscall)
	case OS_OSX, OS_MACOS, OS_DARWIN:
		return util.rz_str_dup(machine(egg).syscall_macos)
	}
	return nil
}

@(private = "file")
frame :: proc "c" (egg: ^Egg, size: c.int) {
	if size > 0 {
		m := machine(egg)
		rz_egg_printf(egg, "  push %s\n  mov %s, %s\n  sub %s, %d\n", m.bp, m.bp, m.sp, m.sp, size)
	}
}

@(private = "file")
frame_end :: proc "c" (egg: ^Egg, size, context_: c.int) {
	if size > 0 {
		m := machine(egg)
		rz_egg_printf(egg, "  add %s, %d\n  pop %s\n", m.sp, size, m.bp)
	}
	if context_ > 0 {
		rz_egg_printf(egg, "  ret\n")
	}
}

@(private = "file")
equ :: proc "c" (egg: ^Egg, key, value: cstring) {
	rz_egg_printf(egg, ".equ %s,%s\n", key, value)
}

@(private = "file")
syscall_args :: proc "c" (egg: ^Egg, count: c.int) {
	m := machine(egg)
	for i in 0 ..< count {
		if i + 1 >= len(m.registers) {
			log_missing_register(i + 1)
			break
		}
		if i == 0 {
			rz_egg_printf(egg, "  mov %s, [%s]\n", m.registers[i + 1], m.sp)
		} else {
			rz_egg_printf(egg, "  mov %s, [%s+%d]\n", m.registers[i + 1], m.sp, i * m.size)
		}
	}
}

// Store the first length bytes of text, which is padded with zeros, at the
// variable destination of the stack and a pointer to it in front of it.
@(private = "file")
set_string :: proc "c" (egg: ^Egg, destination, text: cstring, length: c.int) {
	m := machine(egg)
	lang := &egg.lang
	if has_prefix(([^]u8)(destination), ".fix") {
		// The pointer, the string and a zero of 4 bytes, which the next string can overwrite
		end := libc.atoi(cstring(([^]u8)(destination)[4:])) + m.size + length
		frame_size := lang.stackframe + lang.stackfixed
		if frame_size > 0 && end + 4 > frame_size {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"egg: no room for the string \"%s\" in the stack frame, which needs %d bytes\n",
				text,
				end + 4,
			)
			lang.failed = 1
			return
		}
		lang.strings_end = max(lang.strings_end, end)
	}
	// The first variable is behind the pointer.
	base := m.size - 4
	operand_buffer: [OPERAND_SIZE]u8 = ---
	output := raw_data(&operand_buffer)

	bytes := ([^]u8)(text)[:util.strlen(text)]
	offset: c.int = 4
	for ; offset <= length; offset += 4 {
		value: u32
		for i in 0 ..< 4 {
			if at := int(offset) - 4 + i; at < len(bytes) {
				value |= u32(bytes[at]) << (8 * uint(i))
			}
		}
		operand := rz_egg_lang_mkvar(egg, output, destination, offset + base)
		rz_egg_printf(egg, "  mov dword %s, 0x%x\n", operand, value)
		util.free(rawptr(operand))
	}

	operand := rz_egg_lang_mkvar(egg, output, destination, offset + base)
	rz_egg_printf(egg, "  mov dword %s, 0\n", operand)
	util.free(rawptr(operand))

	operand = rz_egg_lang_mkvar(egg, output, destination, length - offset + 8 + base)
	rz_egg_printf(egg, "  lea %s, %s\n", m.ax, operand)
	util.free(rawptr(operand))

	operand = rz_egg_lang_mkvar(egg, output, destination, 0)
	rz_egg_printf(egg, "  mov %s, %s\n", operand, m.ax)
	util.free(rawptr(operand))
}

@(private = "file")
call :: proc "c" (egg: ^Egg, address: cstring, is_pointer: c.int) {
	// The operand of a variable has its brackets already.
	rz_egg_printf(egg, "  call %s\n", address)
}

@(private = "file")
jmp :: proc "c" (egg: ^Egg, address: cstring, is_pointer: c.int) {
	if address == nil {
		libc.fprintf(libc.stderr, "Jump without destination\n")
		return
	}
	rz_egg_printf(egg, "  jmp [%s]\n" if is_pointer != 0 else "  jmp %s\n", address)
}

@(private = "file")
is_memory :: proc "contextless" (operand: cstring) -> bool {
	return libc.strchr(operand, '[') != nil
}

// Returns the code which loads an operand of the parser into ax. The prefix is '*' for the
// value at the address in the operand, '&' for its address, or 0 for its value. With the
// size 'b', it loads only one byte, which is extended with zeros.
@(private = "file")
load_code :: proc "contextless" (m: ^Machine, prefix: c.int, operand: cstring, size: c.int) -> cstring {
	switch prefix {
	case '*':
		return util.rz_str_newf(
			"  mov %s, %s\n  movzx %s, byte [%s]\n" if size == 'b' else "  mov %s, %s\n  mov %s, [%s]\n",
			m.ax,
			operand,
			m.ax,
			m.ax,
		)
	case '&':
		// A register has no address.
		return util.rz_str_newf("  lea %s, %s\n" if is_memory(operand) else "  mov %s, %s\n", m.ax, operand)
	}
	return util.rz_str_newf(
		"  movzx %s, byte %s\n" if size == 'b' && is_memory(operand) else "  mov %s, %s\n",
		m.ax,
		operand,
	)
}

@(private = "file")
emit_load_code :: proc "contextless" (egg: ^Egg, prefix: c.int, operand: cstring, size: c.int) {
	code := load_code(machine(egg), prefix, operand, size)
	rz_egg_printf(egg, "%s", code if code != nil else "")
	util.free(rawptr(code))
}

// Store ax in a variable or a register.
@(private = "file")
emit_store :: proc "contextless" (egg: ^Egg, destination: cstring, size: c.int) {
	if size == 'b' && is_memory(destination) {
		rz_egg_printf(egg, "  mov byte %s, al\n", destination)
	} else {
		rz_egg_printf(egg, "  mov %s, %s\n", destination, machine(egg).ax)
	}
}

@(private = "file")
load_ptr :: proc "c" (egg: ^Egg, text: cstring) {
	emit_load_code(egg, '&', text, 'l')
}

@(private = "file")
load :: proc "c" (egg: ^Egg, text: cstring, size: c.int) {
	emit_load_code(egg, '*', text, size)
}

@(private = "file")
push_arg :: proc "c" (egg: ^Egg, prefix, number: c.int, text: cstring) {
	m := machine(egg)
	text := text
	if ([^]u8)(text)[0] == '$' {
		text = cstring(([^]u8)(text)[1:])
	}
	size := egg.lang.varsize
	if prefix == 0 && m.size == 4 && !(size == 'b' && is_memory(text)) {
		rz_egg_printf(egg, "  push %s\n", text)
		return
	}
	// There is no push with an immediate operand of 64 bits.
	emit_load_code(egg, prefix, text, size)
	rz_egg_printf(egg, "  push %s\n", m.ax)
}

@(private = "file")
get_result :: proc "c" (egg: ^Egg, destination: cstring) {
	emit_store(egg, destination, egg.lang.varsize)
}

@(private = "file")
restore_stack :: proc "c" (egg: ^Egg, size: c.int) {
	rz_egg_printf(egg, "  add %s, %d\n", machine(egg).sp, size)
}

@(private = "file")
get_while_end :: proc "c" (egg: ^Egg, output: [^]u8, condition, label: cstring) {
	prefix, size := egg.lang.varxs, egg.lang.varsize
	if prefix == 0 && !(size == 'b' && condition != nil && is_memory(condition)) {
		util.snprintf(output, WHILE_END_SIZE, "  push %s\n  jmp %s\n", condition, label)
		return
	}
	m := machine(egg)
	code := load_code(m, prefix, condition if condition != nil else "", size)
	util.snprintf(
		output,
		WHILE_END_SIZE,
		"%s  push %s\n  jmp %s\n",
		code if code != nil else "",
		m.ax,
		label,
	)
	util.free(rawptr(code))
}

@(private = "file")
while_end :: proc "c" (egg: ^Egg, label: cstring) {
	ax := machine(egg).ax
	rz_egg_printf(egg, "  pop %s\n  test %s, %s\n  jnz %s\n", ax, ax, ax, label)
}

// The operand of a variable (type 0) or of an argument on the stack (1 and 3 without a
// frame, 2). The variables start at the lowest address of the frame, which is below bp.
// Functions without a frame have no variables. Their arguments are relative to sp, which
// the arguments of a call change until it is done.
@(private = "file")
get_var :: proc "c" (egg: ^Egg, type: c.int, output: [^]u8, index: c.int) {
	m := machine(egg)
	base := m.bp
	offset := index
	switch type {
	case 0:
		frame_size := frame_size_of_variables(&egg.lang)
		offset -= m.size + frame_size // the parser adds the size
	case 1, 3:
		base = m.sp
		offset += egg.lang.nargs * m.size
	case 2:
	case:
		return
	}
	if offset != 0 {
		util.snprintf(output, OPERAND_SIZE, "[%s%+d]", base, offset)
	} else {
		util.snprintf(output, OPERAND_SIZE, "[%s]", base)
	}
}

@(private = "file")
trap :: proc "c" (egg: ^Egg) {
	rz_egg_printf(egg, "  int3\n")
}

// The jump over a block, thus with the opposite condition.
@(rodata, private = "file")
skip_jumps := [Comparison]cstring {
	.Less          = "jge",
	.Less_Equal    = "jg",
	.Greater       = "jle",
	.Greater_Equal = "jl",
	.Equal         = "jne",
	.Not_Equal     = "je",
	.Zero          = "jz",
	.Not_Zero      = "jnz",
}

@(private = "file")
branch :: proc "c" (egg: ^Egg, less, greater, equal, not: [^]u8, size: c.int, destination: cstring) {
	m := machine(egg)
	ax := m.ax
	comparison, text := split_condition(less, greater, equal, not)
	operand_buffer: [OPERAND_SIZE]u8 = ---
	if must_load_operand(text) {
		egg.lang.nargs = 1 // the left side is still on the stack
		operand := rz_egg_lang_mkvar(egg, raw_data(&operand_buffer), text, 0)
		egg.lang.nargs = 0
		emit_load_code(egg, egg.lang.varxs, operand if operand != nil else "", egg.lang.varsize)
		util.free(rawptr(operand))
		rz_egg_printf(egg, "  cmp [%s], %s\n  pop %s\n", m.sp, ax, ax)
		rz_egg_printf(egg, "  %s %s\n", skip_jumps[comparison], destination)
		return
	}
	operand := rz_egg_lang_mkvar(egg, raw_data(&operand_buffer), text, 0)
	rz_egg_printf(egg, "  pop %s\n  cmp %s, %s\n", ax, ax, operand)
	util.free(rawptr(operand))
	rz_egg_printf(egg, "  %s %s\n", skip_jumps[comparison], destination)
}

@(private = "file")
operation_name :: proc "contextless" (operation: c.int) -> cstring {
	switch operation {
	case '^':
		return "xor"
	case '&':
		return "and"
	case '|':
		return "or"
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
mathop :: proc "c" (egg: ^Egg, operation, size, type: c.int, source, destination: cstring) {
	m := machine(egg)
	ax := m.ax
	source, type := source, type
	if size == 'b' && source != nil && is_memory(source) {
		emit_load_code(egg, 0, source, size)
		source = ax
		type = ' '
	}
	if size == 'b' && operation == '=' && destination != nil && is_memory(destination) {
		if source != nil && !equals_text(source, ax) {
			emit_load_code(egg, 0, source, 'l')
		}
		emit_store(egg, destination, size)
		return
	}
	if (operation == '*' || operation == '/') && source != nil && destination != nil {
		// Signed like the comparisons
		rz_egg_printf(egg, "  mov %s, %s\n", ax, source)
		if operation == '*' {
			rz_egg_printf(egg, "  imul %s, %s\n", destination, ax)
			return
		}
		// The dividend is in dx:ax, and dx can be in use.
		dx := m.dx
		rz_egg_printf(egg, "  push %s\n  push %s\n  mov %s, %s\n", ax, dx, ax, destination)
		rz_egg_printf(egg, "  mov %s, %s\n  sar %s, %d\n", dx, ax, dx, m.size * 8 - 1)
		rz_egg_printf(egg, "  idiv %s [%s+%d]\n  mov %s, %s\n", m.word, m.sp, m.size, destination, ax)
		rz_egg_printf(egg, "  pop %s\n  add %s, %d\n", dx, m.sp, m.size)
		return
	}
	rz_egg_printf(
		egg,
		"  %s %s, [%s]\n" if type == '*' else "  %s %s, %s\n",
		operation_name(operation),
		ax if destination == nil else destination,
		ax if source == nil else source,
	)
}

@(private = "file")
regs :: proc "c" (egg: ^Egg, index: c.int) -> cstring {
	return register_name(machine(egg).registers[:], index)
}

@(private = "file")
get_ar :: proc "c" (egg: ^Egg, output: [^]u8, index: c.int) {
	m := machine(egg)
	name := register_name(m.registers[:], c.int(m.first_argument + u32(index)))
	intrinsics.mem_copy_non_overlapping(output, rawptr(name), int(util.strlen(name)) + 1)
}

emit_x86: Emit = {
	arch          = "x86",
	size          = 4,
	retvar        = "eax",
	regs          = regs,
	begin         = begin,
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
	get_ar        = get_ar,
	while_end     = while_end,
	load          = load,
	load_ptr      = load_ptr,
	branch        = branch,
	mathop        = mathop,
	get_while_end = get_while_end,
}

emit_x64: Emit = {
	arch          = "x64",
	size          = 8,
	retvar        = "rax",
	regs          = regs,
	begin         = begin,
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
	get_ar        = get_ar,
	while_end     = while_end,
	load          = load,
	load_ptr      = load_ptr,
	branch        = branch,
	mathop        = mathop,
	get_while_end = get_while_end,
}
