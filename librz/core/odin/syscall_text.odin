// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_core

import "core:c"
import arch "rz:arch/odin"
import io "rz:io/odin"
import regs "rz:reg/odin"
import syscall "rz:syscall/odin"
import util "rz:util/odin"

// The longest text of an argument with its terminator.
@(private = "file")
TEXT_SIZE :: 64

// Without a length, or with -1
@(private = "file")
DEFAULT_TEXT_LENGTH :: 16

// Mirrors RZ_REG_NAME_SN.
@(private = "file")
ROLE_SYSCALL_NUMBER :: 23

@(private = "file")
number_format :: proc "contextless" (number: c.int) -> cstring {
	return "0x%x" if number > 1000 else "%d"
}

@(private = "file")
append_text :: proc "contextless" (result: [^]u8, buffer: ^[TEXT_SIZE]u8) -> [^]u8 {
	util.rz_str_filter(&buffer[0])
	return util.rz_str_appendf(result, "\"%s\"", cstring(&buffer[0]))
}

// The number of the system call from the registers, or -1.
@(private = "file")
number_from_registers :: proc "contextless" (core: ^Core) -> i64 {
	number := c.int(rz_core_reg_getv_by_role_or_name(core, "oeax"))
	if number != 0 && number != -1 {
		return i64(number)
	}
	name := regs.rz_reg_get_name(arch.rz_analysis_get_reg(core.analysis), ROLE_SYSCALL_NUMBER)
	return -1 if name == nil else i64(c.int(rz_core_reg_getv_by_role_or_name(core, name)))
}

// Describes the system call with its name and arguments for the values of asm.arch and asm.os.
// The number -1 stands for the value in the register which the calling convention uses for it.
@(export)
rz_core_syscall_as_string :: proc "c" (core: ^Core, requested: i64, addr: u64) -> cstring {
	is_x86_32 := arch.rz_asm_is_arch(core.rasm, "x86") && arch.rz_asm_get_bits(core.rasm) == 32
	database := arch.rz_analysis_get_syscall(core.analysis)
	vector := syscall.rz_syscall_get_swi(database)
	number := requested
	if number == -1 || vector > 0 {
		number = number_from_registers(core)
	}
	item := syscall.rz_syscall_get(database, c.int(number), vector)
	if item == nil {
		item = syscall.rz_syscall_get(database, c.int(requested), -1)
	}
	number_text: [32]u8
	if item == nil {
		util.snprintf(&number_text[0], len(number_text), number_format(c.int(number)), c.int(number))
		return util.rz_str_newf("%s = unknown ()", cstring(&number_text[0]))
	}
	util.snprintf(&number_text[0], len(number_text), number_format(item.num), item.num)
	result := ([^]u8)(util.rz_str_newf("%s = %s (", cstring(&number_text[0]), item.name))

	// If the memory of an argument cannot be read, a text of type Z is the previous one
	text: [TEXT_SIZE]u8
	convention := arch.rz_analysis_syscc_default(core.analysis)
	for i in 0 ..< item.args {
		// The first register of 32-bit x86 has the number of the system call
		register_index := i + 1 if is_x86_32 else i
		value := rz_core_arg_get(core, convention, c.int(register_index))
		kind := item.sargs[i] if item.sargs != nil else 'p'
		switch kind {
		case 'i':
			result = util.rz_str_appendf(result, "%llu", value)
		case 'z':
			text = {}
			io.rz_io_read_at_mapped(core.io, value, &text[0], len(text) - 1)
			result = append_text(result, &text)
		case 'Z':
			length := rz_core_arg_get(core, convention, i + 2)
			length = min(length + 1, len(text) - 1)
			if length == 0 {
				length = DEFAULT_TEXT_LENGTH
			}
			io.rz_io_read_at_mapped(core.io, value, &text[0], c.size_t(length))
			text[length] = 0
			result = append_text(result, &text)
		case:
			result = util.rz_str_appendf(result, "0x%08llx", value)
		}
		if i + 1 < item.args {
			result = util.rz_str_appendf(result, ", ")
		}
	}
	syscall.rz_syscall_item_free(item)
	return cstring(util.rz_str_appendf(result, ")"))
}
