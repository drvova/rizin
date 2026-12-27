// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands as: system calls.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import syscall "rz:syscall/odin"
import util "rz:util/odin"

// Greater numbers of system calls are printed in base 16.
@(private = "file")
DECIMAL_LIMIT :: 1000

// Any number of a software interrupt
@(private = "file")
ANY_INTERRUPT :: -1

@(export)
rz_analysis_syscall_show_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	number := i64(evaluate_argument(core, argc, argv, 1, max(u64)))
	text := rz_core_syscall_as_string(core, number, core.offset)
	if text == nil {
		log_failure("Cannot resolve syscall: %lld\n", u64(number))
		return .Error
	}
	cons.rz_cons_println(core.cons, text)
	util.free(rawptr(text))
	return .Ok
}

@(export)
rz_analysis_syscall_print_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	list := syscall.rz_syscall_list(arch.rz_analysis_get_syscall(core.analysis))
	rz_cmd_state_output_array_start(state)
	for node := list.head if list != nil else nil; node != nil; node = node.next {
		item := (^syscall.Syscall_Item)(node.val)
		#partial switch state.mode {
		case .Standard:
			format: cstring = "%s = 0x%02x.%x\n" if item.num > DECIMAL_LIMIT else "%s = 0x%02x.%d\n"
			cons.rz_cons_printf(core.cons, format, item.name, item.swi, item.num)
		case .Json:
			util.pj_o(state.d.pj)
			util.pj_ks(state.d.pj, "name", item.name)
			util.pj_ki(state.d.pj, "swi", item.swi)
			util.pj_ki(state.d.pj, "num", item.num)
			util.pj_end(state.d.pj)
		case:
			util.warn_if_reached()
		}
	}
	rz_cmd_state_output_array_end(state)
	util.rz_list_free(list)
	return .Ok
}

// Prints the number for a name.
@(export)
rz_analysis_syscall_name_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	number: c.int
	if !syscall.rz_syscall_get_num(arch.rz_analysis_get_syscall(core.analysis), argv[1], &number) {
		return .Error
	}
	if number < 0 {
		log_failure("Cannot resolve syscall: %s\n", argv[1])
		return .Error
	}
	cons.rz_cons_printf(core.cons, "%x\n" if number > DECIMAL_LIMIT else "%d\n", number)
	return .Ok
}

@(private = "file")
find_syscall :: proc "contextless" (core: ^Core, number: i64) -> ^syscall.Syscall_Item {
	item := syscall.rz_syscall_get(
		arch.rz_analysis_get_syscall(core.analysis),
		c.int(number),
		ANY_INTERRUPT,
	)
	if item == nil {
		log_failure("Cannot resolve syscall: %lld\n", u64(number))
	}
	return item
}

// Prints the name for a number.
@(export)
rz_analysis_syscall_number_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	number := i64(util.rz_num_math_ut64(nil, argv[1]))
	if number < 0 {
		log_failure("Cannot resolve syscall: %s\n", argv[1])
		return .Error
	}
	item := find_syscall(core, number)
	if item == nil {
		return .Error
	}
	cons.rz_cons_println(core.cons, item.name)
	syscall.rz_syscall_item_free(item)
	return .Ok
}

// The formats of the definition of a constant.
@(private = "file")
Definition :: struct {
	decimal, hexadecimal: cstring,
}

@(private = "file")
C_DEFINITION :: Definition{"#define SYS_%s %d\n", "#define SYS_%s %x\n"}
@(private = "file")
ASSEMBLY_DEFINITION :: Definition{".equ SYS_%s %d\n", ".equ SYS_%s %x\n"}

@(private = "file")
print_definition :: proc "contextless" (
	console: ^cons.Cons,
	definition: Definition,
	name: cstring,
	number: c.int,
) {
	format := definition.hexadecimal if number > DECIMAL_LIMIT else definition.decimal
	cons.rz_cons_printf(console, format, name, number)
}

// Prints constants for the system call with the name or number, or for all.
@(private = "file")
print_definitions :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	definition: Definition,
) -> Command_Status {
	syscalls := arch.rz_analysis_get_syscall(core.analysis)
	if argc <= 1 {
		list := syscall.rz_syscall_list(syscalls)
		for node := list.head if list != nil else nil; node != nil; node = node.next {
			item := (^syscall.Syscall_Item)(node.val)
			print_definition(core.cons, definition, item.name, item.num)
		}
		util.rz_list_free(list)
		return .Ok
	}
	if number := i64(evaluate(core, argv[1])); number >= 1 {
		item := find_syscall(core, number)
		if item == nil {
			return .Error
		}
		// The item can have the number of another interrupt.
		print_definition(core.cons, definition, item.name, c.int(number))
		syscall.rz_syscall_item_free(item)
		return .Ok
	}
	number: c.int
	if !syscall.rz_syscall_get_num(syscalls, argv[1], &number) {
		return .Error
	}
	if number == -1 {
		log_failure("Cannot resolve syscall: %s\n", argv[1])
		return .Error
	}
	print_definition(core.cons, definition, argv[1], number)
	return .Ok
}

@(export)
rz_analysis_syscall_dump_assembly_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return print_definitions(core, argc, argv, ASSEMBLY_DEFINITION)
}

@(export)
rz_analysis_syscall_dump_c_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return print_definitions(core, argc, argv, C_DEFINITION)
}
