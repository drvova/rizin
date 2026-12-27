// SPDX-FileCopyrightText: 2009-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import regs "rz:reg/odin"
import types "rz:type/odin"
import util "rz:util/odin"

// The most characters of a string argument which are shown.
@(private = "file")
MAX_STRING_LENGTH :: 50

// How many arguments are shown for a function without a known type.
@(private = "file")
DEFAULT_ARGUMENT_COUNT :: 4

// Reads the num-th argument in memory, for conventions which pass all of them on the stack.
// Assumes that execution is inside of the call, after the return address.
@(private = "file")
stack_argument :: proc "contextless" (core: ^Core, num: c.int) -> u64 {
	is_64_bit := rz_core_is_debug(core) ? core.dbg.bits & debug.BITS_64 != 0 : arch.rz_analysis_get_bits(core.analysis) == 64
	sp := regs.rz_reg_get_value_by_role(rz_core_reg_default(core), debug.ROLE_SP)
	// The endianness of the platform is not considered, as in C
	if is_64_bit {
		value := max(u64)
		io.rz_io_read_at_mapped(core.io, sp + 8 + u64(i64(num) * 8), ([^]u8)(&value), size_of(value))
		return value
	}
	value := max(u32)
	io.rz_io_read_at_mapped(core.io, sp + 4 + u64(i64(num) * 4), ([^]u8)(&value), size_of(value))
	return u64(value)
}

@(private = "file")
argument_role :: proc "contextless" (buffer: ^[32]u8, num: c.int) -> cstring {
	util.snprintf(raw_data(buffer), len(buffer), "A%d", num)
	return cstring(raw_data(buffer))
}

@(export)
rz_core_arg_get :: proc "c" (core: ^Core, cc: cstring, num: c.int) -> u64 {
	if !util.precondition(core != nil) {
		return max(u64)
	}
	cc := cc if cc != nil else arch.rz_analysis_syscc_default(core.analysis)
	if rz_core_is_debug(core) {
		debug.rz_debug_reg_sync(core.dbg, REGISTER_TYPE_ANY, 0)
	}
	if !util.str_is_empty(cc) {
		if cc == "stdcall" || cc == "pascal" {
			return stack_argument(core, num)
		}
		if register := arch.rz_analysis_cc_arg(core.analysis, cc, num); register != nil {
			return rz_core_reg_getv_by_role_or_name(core, register)
		}
	}
	buffer: [32]u8
	return rz_core_reg_getv_by_role_or_name(core, argument_role(&buffer, num))
}

@(export)
rz_core_arg_set :: proc "c" (core: ^Core, cc: cstring, num: c.int, val: u64) -> c.bool {
	if !util.precondition(core != nil) {
		return false
	}
	cc := arch.rz_analysis_syscc_default(core.analysis) if util.str_is_empty(cc) else cc
	buffer: [32]u8
	register := arch.rz_analysis_cc_arg(core.analysis, cc, num)
	if register == nil {
		register = argument_role(&buffer, num)
	}
	rz_core_reg_set_by_role_or_name(core, register, val)
	return true
}

@(private = "file")
print_argument_name :: proc "contextless" (
	console: ^cons.Cons,
	index: int,
	name: cstring,
	use_color: bool,
) {
	format: cstring = " arg [%d] -  %s : "
	if use_color {
		format =
			cons.ANSI_BRIGHT_YELLOW +
			" arg [%d]" +
			cons.ANSI_RESET +
			" -" +
			cons.ANSI_BRIGHT_CYAN +
			" %s" +
			cons.ANSI_RESET +
			" : "
	}
	cons.rz_cons_printf(console, format, c.int(index), name)
}

@(private = "file")
print_character :: proc "contextless" (console: ^cons.Cons, value: u8) {
	format: cstring = "%c" if util.str_is_printable(value) else "\\x%02x"
	cons.rz_cons_printf(console, format, c.int(value))
}

@(private = "file")
print_string_value :: proc "contextless" (console: ^cons.Cons, text: []u8) {
	cons.rz_cons_strcat(console, "\"")
	is_complete := false
	for value in text[:MAX_STRING_LENGTH] {
		if value == 0 {
			is_complete = true
			break
		}
		print_character(console, value)
	}
	if !is_complete {
		cons.rz_cons_strcat(console, "...")
	}
	cons.rz_cons_strcat(console, "\"")
}

// The format is one of pf, nil for a pointer.
@(private = "file")
print_argument_value :: proc "contextless" (
	core: ^Core,
	format: cstring,
	is_on_stack: bool,
	source: u64,
	use_color: bool,
) {
	console := core.cons
	is_big_endian := core.print.big_endian != 0
	width := 8 if arch.rz_analysis_get_bits(core.analysis) == 64 else 4
	kind := ([^]u8)(format)[0] if format != nil else 'p'
	is_number := kind == 'd' || kind == 'x'
	value := source
	data: [64]u8
	if is_on_stack || !is_number {
		address_format: cstring = "0x%08llx --> "
		if use_color {
			address_format = cons.ANSI_BRIGHT_GREEN + "0x%08llx" + cons.ANSI_RESET + " --> "
		}
		cons.rz_cons_printf(console, address_format, value)
		io.rz_io_read_at_mapped(core.io, value, &data[0], len(data))
	}
	if is_on_stack {
		value = read_word(data[:width], is_big_endian)
		if !is_number {
			io.rz_io_read_at_mapped(core.io, value, &data[0], len(data))
		}
	}
	if use_color {
		cons.rz_cons_strcat(console, cons.ANSI_BRIGHT_GREEN)
	}
	switch kind {
	case 'z':
		if use_color {
			cons.rz_cons_strcat(console, cons.ANSI_RESET + cons.ANSI_BRIGHT_WHITE)
		}
		print_string_value(console, data[:])
	case 'd', 'x':
		cons.rz_cons_printf(console, "0x%08llx", value)
	case 'c':
		cons.rz_cons_strcat(console, "'")
		print_character(console, data[0])
		cons.rz_cons_strcat(console, "'")
	case 'p':
		cons.rz_cons_printf(console, "0x%08llx", read_word(data[:width], is_big_endian))
	case:
		// Structs and unions are not supported
		cons.rz_cons_strcat(console, "unk_format")
	}
	cons.rz_cons_newline(console)
	cons.rz_cons_strcat(console, cons.ANSI_RESET)
}

@(private = "file")
called_function_name :: proc "contextless" (core: ^Core, op: ^arch.Analysis_Op) -> cstring {
	address := op.jump if op.jump != max(u64) else u64(op.ptr)
	if function := arch.rz_analysis_get_function_at(core.analysis, address); function != nil {
		return function.name
	}
	if core.flags != nil {
		if item := flag.rz_flag_get_i(core.flags, address); item != nil {
			return item.name
		}
	}
	return nil
}

// Prints the arguments of the call at the program counter.
@(export)
rz_core_print_func_args :: proc "c" (core: ^Core) {
	use_color := config.rz_config_get_i(core.config, "scr.color") != 0
	if core.analysis == nil {
		return
	}
	reg := arch.rz_analysis_get_reg(core.analysis)
	if reg == nil {
		return
	}
	pc := regs.rz_reg_getv(reg, regs.rz_reg_get_name(reg, debug.ROLE_PC))
	op := rz_core_analysis_op(core, pc, arch.OP_MASK_BASIC)
	if op == nil {
		return
	}
	defer arch.rz_analysis_op_free(op)
	if op.type != arch.OP_TYPE_CALL {
		return
	}
	arguments := rz_core_get_func_args(core, called_function_name(core, op))
	defer util.rz_list_free(arguments)
	if arguments != nil && arguments.head != nil {
		is_on_stack := false
		index := 0
		for node := arguments.head; node != nil; node = node.next {
			argument := (^arch.Analysis_Func_Arg)(node.val)
			if is_stack_source(argument.cc_source) {
				is_on_stack = true
			}
			print_argument_name(core.cons, index, argument.name, use_color)
			print_argument_value(core, argument.fmt, is_on_stack, argument.src, use_color)
			index += 1
		}
		return
	}
	cc := arch.rz_analysis_cc_default(core.analysis) // or use "reg" ?
	for i in 0 ..< DEFAULT_ARGUMENT_COUNT {
		value := rz_core_arg_get(core, cc, c.int(i))
		print_argument_name(core.cons, i, "", use_color)
		cons.rz_cons_printf(core.cons, "0x%08llx", value)
		cons.rz_cons_newline(core.cons)
	}
}

@(private = "file")
is_stack_source :: proc "contextless" (source: cstring) -> bool {
	return source != nil && util.rz_str_startswith(source, "stack")
}

@(private = "file")
argument_free :: proc "c" (data: rawptr) {
	argument := (^arch.Analysis_Func_Arg)(data)
	if argument == nil {
		return
	}
	util.free(rawptr(argument.fmt))
	util.free(argument)
}

@(private = "file")
argument_new :: proc "contextless" (
	analysis: ^arch.Analysis,
	name, cc: cstring,
	index: int,
) -> ^arch.Analysis_Func_Arg {
	argument := (^arch.Analysis_Func_Arg)(util.calloc(1, size_of(arch.Analysis_Func_Arg)))
	if argument == nil {
		return nil
	}
	typedb := arch.rz_analysis_get_type_db(analysis)
	argument.name = types.rz_type_func_args_name(typedb, name, c.int(index))
	argument.orig_c_type = types.rz_type_func_args_type(typedb, name, c.int(index))
	if argument.name == nil || argument.orig_c_type == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: missing type for function argument (%s)\n",
			name,
		)
		return argument
	}
	argument.c_type = argument.orig_c_type
	argument.fmt = types.rz_type_as_format(typedb, argument.c_type)
	argument.size = types.rz_type_db_get_bitsize(typedb, argument.c_type) / 8
	argument.cc_source = arch.rz_analysis_cc_arg(analysis, cc, c.int(index))
	return argument
}

// Appends the arguments of a function whose source is the stack. The last one is at the
// lowest address if is_reversed.
@(private = "file")
add_stack_arguments :: proc "contextless" (
	list: ^util.List,
	core: ^Core,
	name, cc: cstring,
	count: int,
	is_reversed: bool,
) -> bool {
	reg := arch.rz_analysis_get_reg(core.analysis)
	address := regs.rz_reg_getv(reg, regs.rz_reg_get_name(reg, debug.ROLE_SP))
	word := u64(8 if arch.rz_analysis_get_bits(core.analysis) == 64 else 4)
	for i in 0 ..< count {
		argument := argument_new(core.analysis, name, cc, count - 1 - i if is_reversed else i)
		if argument == nil {
			return false
		}
		argument.src = address
		address += argument.size if argument.size != 0 else word
		if argument.size == 0 && !is_reversed {
			argument.size = word
		}
		util.rz_list_append(list, argument)
	}
	return true
}

@(private = "file")
add_register_arguments :: proc "contextless" (
	list: ^util.List,
	core: ^Core,
	name, cc: cstring,
	count: int,
) -> bool {
	reg := arch.rz_analysis_get_reg(core.analysis)
	for i in 0 ..< count {
		argument := argument_new(core.analysis, name, cc, i)
		if argument == nil {
			return false
		}
		source := argument.cc_source
		if source == nil {
			source = arch.rz_analysis_cc_default(core.analysis)
		}
		if source != nil {
			argument.src = regs.rz_reg_getv(reg, source)
		}
		util.rz_list_append(list, argument)
	}
	return true
}

// Returns a list of ^arch.Analysis_Func_Arg.
@(export)
rz_core_get_func_args :: proc "c" (core: ^Core, fcn_name: cstring) -> ^util.List {
	if fcn_name == nil || core.analysis == nil {
		return nil
	}
	name := arch.rz_analysis_function_name_resolve(core.analysis, fcn_name)
	if name == nil {
		return nil
	}
	defer util.free(rawptr(name))
	cc := util.rz_str_dup(arch.rz_analysis_cc_func(core.analysis, name))
	if cc == nil {
		return nil
	}
	defer util.free(rawptr(cc))
	list := util.rz_list_newf(argument_free)
	count := int(types.rz_type_func_args_count(arch.rz_analysis_get_type_db(core.analysis), name))
	first_source := arch.rz_analysis_cc_arg(core.analysis, cc, 0)
	ok: bool
	if is_stack_source(first_source) {
		ok = add_stack_arguments(list, core, name, cc, count, first_source == "stack_rev")
	} else {
		ok = add_register_arguments(list, core, name, cc, count)
	}
	if !ok {
		util.rz_list_free(list)
		return nil
	}
	return list
}
