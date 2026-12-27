// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

// The comments about the target of a jump or a call and about ports and registers in the memory.
package rz_core

import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import syscall "rz:syscall/odin"
import types "rz:type/odin"
import util "rz:util/odin"

// Prints the name of the port or the register which the instruction accesses.
@(private)
print_system_register :: proc "contextless" (ds: ^Disassembly) {
	if !ds.settings.comments {
		return
	}
	op := &ds.analysis_op
	names := arch.rz_analysis_get_syscall(ds.core.analysis)
	format, name: cstring
	switch op.type {
	case arch.OP_TYPE_IO:
		format = "; IO %s"
		name = syscall.rz_sysreg_get(names, "mmio", u64(i64(i32(op.val))))
	case arch.OP_TYPE_MOV, arch.OP_TYPE_LEA, arch.OP_TYPE_LOAD, arch.OP_TYPE_STORE:
		format = "; REG %s - "
		name = syscall.rz_sysreg_get(names, "reg", u64(i64(i32(op.ptr))))
	}
	if name == nil {
		return
	}
	print_comment_margin(ds)
	continue_comment(ds)
	cons.rz_cons_printf(ds.core.cons, format, name)
	end_comment(ds)
	ds.is_described = true
}

@(private = "file")
is_real_name_shown :: proc "contextless" (ds: ^Disassembly, target: u64) -> bool {
	flags := ds.core.flags
	if flags == nil || !flags.realnames {
		return false
	}
	item := flag.rz_flag_get_by_spaces(
		flags,
		target,
		cstring(FLAG_SPACE_FUNCTIONS),
		cstring(FLAG_SPACE_IMPORTS),
		cstring(FLAG_SPACE_SYMBOLS),
		cstring(FLAG_SPACE_CLASSES),
		cstring(nil),
	)
	return item != nil && operands_contain(ds, item.realname)
}

@(private = "file")
is_symbol_demangled :: proc "contextless" (flags: ^flag.Flag, target: u64) -> bool {
	item := flag.rz_flag_get_by_spaces(flags, target, cstring(FLAG_SPACE_SYMBOLS), cstring(nil))
	return item != nil && item.demangled
}

// Prints the flag of a target which is not a function. Returns whether there is one.
@(private = "file")
print_target_symbol :: proc "contextless" (ds: ^Disassembly, target: u64) -> bool {
	core := ds.core
	item := flag.rz_flag_get_by_spaces(
		core.flags,
		target,
		cstring(FLAG_SPACE_CLASSES),
		cstring(FLAG_SPACE_SYMBOLS),
		cstring(nil),
	)
	if item == nil || item.name == nil || operands_contain(ds, item.name) {
		return false
	}
	is_symbol := has_prefix(item.name, "sym.")
	architecture := config.rz_config_get(core.config, "asm.arch")
	if (!is_symbol && !has_prefix(item.name, "method.")) ||
	   architecture == nil ||
	   util.strcmp(architecture, "dalvik") == 0 {
		return false
	}
	is_demangled := bool(item.demangled) if is_symbol else is_symbol_demangled(core.flags, target)
	if core.flags.realnames && item.realname != nil && !(core.vmode && is_demangled) {
		print_comment(ds, item.name)
	}
	return true
}

// Prints the name of the function or the symbol to which the instruction jumps, unless the
// operands show it already.
@(private)
print_target_name :: proc "contextless" (ds: ^Disassembly) {
	op := &ds.analysis_op
	if !ds.settings.comments {
		return
	}
	switch op.type {
	case arch.OP_TYPE_JMP, arch.OP_TYPE_CJMP, arch.OP_TYPE_CALL:
	case:
		return
	}
	core := ds.core
	target := op.jump
	if is_real_name_shown(ds, target) {
		return
	}
	// The visual mode shows the names only in the operands if they can be there
	is_hidden := core.vmode && (ds.settings.jump_names || ds.settings.names)
	function := function_around(ds, target, arch.FCN_TYPE_NULL)
	if function == nil && core.flags != nil && !is_hidden && print_target_symbol(ds, target) {
		return
	}
	if function == nil || function.name == nil {
		return
	}
	label := arch.rz_analysis_function_get_label_at(function, target)
	if label != nil {
		begin_comment(ds)
		cons.rz_cons_printf(core.cons, "; %s.%s", function.name, label)
		end_comment(ds)
		return
	}
	if function == function_around(ds, ds.at, arch.FCN_TYPE_NULL) {
		return
	}
	distance := i64(target - function.addr)
	if distance != 0 {
		begin_comment(ds)
		cons.rz_cons_printf(
			core.cons,
			"; %s%s0x%llx",
			function.name,
			cstring("+") if distance > 0 else cstring("-"),
			u64(distance) if distance > 0 else -u64(distance),
		)
		end_comment(ds)
		return
	}
	if !is_hidden &&
	   !operands_contain(ds, function.name) &&
	   !(core.vmode && is_symbol_demangled(core.flags, target)) {
		print_comment(ds, function.name)
	}
}

@(private)
is_shown_call :: proc "contextless" (ds: ^Disassembly) -> bool {
	type := ds.analysis_op.type
	return ds.settings.calls && (type == arch.OP_TYPE_CALL || type & arch.OP_TYPE_UCALL != 0)
}

// The name of the function which the instruction calls, or nil.
@(private = "file")
called_name :: proc "contextless" (ds: ^Disassembly) -> cstring {
	op := &ds.analysis_op
	if op.type == arch.OP_TYPE_CALL {
		function := function_around(ds, op.jump, arch.FCN_TYPE_ANY)
		return function.name if function != nil else nil
	}
	if u64(op.ptr) == max(u64) {
		return nil
	}
	item := flag.rz_flag_get_i(ds.core.flags, u64(op.ptr))
	if item != nil && item.space != nil && util.strcmp(item.space.name, FLAG_SPACE_IMPORTS) == 0 {
		return item.realname
	}
	return nil
}

@(private = "file")
type_separator :: proc "contextless" (type: ^types.Type) -> cstring {
	return "" if type != nil && type.kind == .Pointer else " "
}

// Prints "; type name(".
@(private)
print_signature_start :: proc "contextless" (ds: ^Disassembly, typedb: ^types.Type_DB, name: cstring) {
	type := types.rz_type_func_ret(typedb, name)
	text := types.rz_type_as_string(typedb, type) if type != nil else nil
	defer util.free(rawptr(text))
	cons.rz_cons_printf(ds.core.cons, "; %s%s%s(", text_or_empty(text), type_separator(type), name)
}

// Prints the signature of the function which the instruction calls if its type is known.
@(private)
print_call_signature :: proc "contextless" (ds: ^Disassembly) {
	if ds.settings.emulation && ds.settings.emulate_writes {
		// The emulation prints the call with its arguments
		return
	}
	core := ds.core
	typedb := arch.rz_analysis_get_type_db(core.analysis)
	full_name := called_name(ds)
	if full_name == nil {
		return
	}
	name :=
		util.rz_str_dup(full_name) if types.rz_type_func_exist(typedb, full_name) else arch.rz_analysis_function_name_guess(typedb, full_name)
	if name == nil {
		return
	}
	defer util.free(rawptr(name))

	begin_comment(ds)
	print_signature_start(ds, typedb, name)
	count := types.rz_type_func_args_count(typedb, name)
	if count == 0 {
		print_text(core, "void)")
	}
	for i in 0 ..< count {
		start: cstring = "" if i == 0 else " "
		end: cstring = ")" if i == count - 1 else ","
		type := types.rz_type_func_args_type(typedb, name, i)
		argument := types.rz_type_func_args_name(typedb, name, i)
		if type != nil {
			text := types.rz_type_as_string(typedb, type)
			separator := type_separator(type)
			cons.rz_cons_printf(core.cons, "%s%s%s%s%s", start, text, separator, argument, end)
			util.free(rawptr(text))
		} else if argument != nil && util.strcmp(argument, "...") == 0 {
			cons.rz_cons_printf(core.cons, "%s%s%s", start, argument, end)
		}
	}
	end_comment(ds)
	print_color_reset(ds)
}
