// SPDX-FileCopyrightText: 2016-2020 oddcoder <ahmedsoliman@oddcoder.com>
// SPDX-FileCopyrightText: 2016-2020 sivaramaaa <sivaramaaa@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Type matching and propagation: runs a function with ESIL, and gives the variables types from
// the called functions, their results, format strings and the kind of instructions.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import config "rz:config/odin"
import debug "rz:debug/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import regs "rz:reg/odin"
import types "rz:type/odin"
import util "rz:util/odin"

// Visits of an instruction by all functions together.
@(private = "file")
MAX_VISITS :: 10
// Arguments on the stack for functions without a type.
@(private = "file")
DEFAULT_STACK_ARGUMENTS :: 3
// Instructions after a branch in which a return is looked for.
@(private = "file")
MAX_BRANCH_INSTRUCTIONS :: 5
@(private = "file")
OP_CACHE_LIMIT :: 8192

// Mirrors RZ_IL_TRACE_INS_HAS_*.
@(private = "file")
TRACE_READS_MEMORY :: 1
@(private = "file")
TRACE_WRITES_MEMORY :: 2
@(private = "file")
TRACE_WRITES_REGISTER :: 8

// The name of a register, terminated with 0 and cut to 9 characters. Empty if there is none.
@(private = "file")
Register_Name :: [10]u8

// What the emulation of a function replaces.
@(private = "file")
Emulation :: struct {
	settings:    ^config.Hold,
	debug_trace: ^debug.Debug_Trace,
	esil_trace:  ^arch.Esil_Trace,
}

// The result of the last call, which is followed until something stores it.
@(private = "file")
Return_Value :: struct {
	is_resolved: bool,
	// Borrowed from the type database
	type:        ^types.Type,
	// Owned
	register:    cstring,
}

@(private = "file")
Matcher :: struct {
	core:                 ^Core,
	analysis:             ^arch.Analysis,
	typedb:               ^types.Type_DB,
	esil:                 ^arch.Esil,
	// Bytes to skip for an invalid instruction
	step:                 c.int,
	// Address to ^arch.Analysis_Op
	ops:                  ^util.HtUP,
	result:               Return_Value,
	// Of the last instruction in the trace
	trace_index:          c.int,
	// The register which the last instruction wrote, from the constants of the analysis
	previous_destination: cstring,
	// The last instruction loaded the address of a string
	has_string:           bool,
}

// The callee of a call.
@(private = "file")
Callee :: struct {
	name:       cstring,
	convention: cstring,
	// The types are not known, so its arguments get the types of what is passed
	is_user:    bool,
}

// Follows one argument from the call back to where it comes from.
@(private = "file")
Argument :: struct {
	type:              ^types.Type,
	name:              cstring,
	is_on_stack:       bool,
	place:             cstring,
	stack_offset:      c.int,
	register:          Register_Name,
	value:             u64,
	is_reference:      bool,
	has_comment:       bool,
	is_resolved:       bool,
}

// Types of the arguments which a format string gives. Elements are cstring, borrowed.
@(private = "file")
Format_Types :: struct {
	is_set: bool,
	list:   ^util.List,
}

@(private = "file")
is_kind :: proc "contextless" (op: ^arch.Analysis_Op, kind: u32) -> bool {
	return op.type & arch.OP_TYPE_MASK == kind
}

@(private = "file")
trace_at :: proc "contextless" (matcher: ^Matcher, index: c.int) -> ^arch.IL_Trace_Instruction {
	return(
		(^arch.IL_Trace_Instruction)(
			arch.rz_analysis_esil_get_instruction_trace(matcher.esil.trace, index),
		) \
	)
}

// The first register which the instruction wrote. More than one are not supported.
@(private = "file")
written_register :: proc "contextless" (
	trace: ^arch.IL_Trace_Instruction,
) -> ^arch.IL_Trace_Reg_Op {
	if trace == nil || trace.stats & TRACE_WRITES_REGISTER == 0 {
		return nil
	}
	return (^arch.IL_Trace_Reg_Op)(util.pointers(trace.write_reg_ops)[0])
}

@(private = "file")
cached_op :: proc "contextless" (matcher: ^Matcher, addr: u64) -> ^arch.Analysis_Op {
	op := (^arch.Analysis_Op)(util.ht_up_find(matcher.ops, addr, nil))
	if op != nil {
		return op
	}
	op = rz_core_analysis_op(matcher.core, addr, arch.OP_MASK_BASIC | arch.OP_MASK_VAL)
	if !util.ht_up_insert(matcher.ops, addr, op) {
		arch.rz_analysis_op_free(op)
		return nil
	}
	return op
}

@(private = "file")
reset_op_cache :: proc "contextless" (matcher: ^Matcher) -> bool {
	util.ht_up_free(matcher.ops)
	matcher.ops = util.ht_up_new(nil, arch.rz_analysis_op_free)
	return matcher.ops != nil
}

@(private = "file")
begin_emulation :: proc "contextless" (core: ^Core, esil: ^arch.Esil, saved: ^Emulation) -> bool {
	reg := arch.rz_analysis_get_reg(core.analysis)
	saved.debug_trace = core.dbg.trace
	saved.esil_trace = esil.trace
	core.dbg.trace = debug.rz_debug_trace_new()
	esil.trace = arch.rz_analysis_esil_trace_new(esil)
	config.rz_config_hold_var(
		saved.settings,
		cstring("esil.romem"),
		cstring("dbg.trace"),
		cstring("dbg.follow"),
		cstring(nil),
	)
	config.rz_config_set(core.config, "esil.romem", "true")
	config.rz_config_set(core.config, "dbg.trace", "true")
	config.rz_config_set_i(core.config, "dbg.follow", 0)
	base := regs.rz_reg_get_name(reg, debug.ROLE_BP)
	stack := regs.rz_reg_get_name(reg, debug.ROLE_SP)
	if base != nil &&
	   stack != nil &&
	   regs.rz_reg_getv(reg, base) == 0 &&
	   regs.rz_reg_getv(reg, stack) == 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: stack isn't initialized.\n")
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: try running aei and aeim commands before aft for default stack initialization\n",
		)
		return false
	}
	return core.dbg.trace != nil && esil.trace != nil
}

@(private = "file")
end_emulation :: proc "contextless" (core: ^Core, esil: ^arch.Esil, saved: ^Emulation) {
	config.rz_config_hold_restore(saved.settings)
	config.rz_config_hold_free(saved.settings)
	debug.rz_debug_trace_free(core.dbg.trace)
	arch.rz_analysis_esil_trace_free(esil.trace)
	esil.trace = saved.esil_trace
	core.dbg.trace = saved.debug_trace
}

// Whether the instruction puts the argument to its place.
@(private = "file")
is_argument_written :: proc "contextless" (
	matcher: ^Matcher,
	trace: ^arch.IL_Trace_Instruction,
	argument: ^Argument,
) -> bool {
	if !argument.is_on_stack {
		return bool(arch.rz_analysis_il_reg_trace_contains(trace, argument.place, .Write))
	}
	reg := arch.rz_analysis_get_reg(matcher.analysis)
	stack := regs.rz_reg_getv(reg, regs.rz_reg_get_name(reg, debug.ROLE_SP))
	addr := u64(0)
	if trace != nil && trace.stats & TRACE_WRITES_MEMORY != 0 {
		// Only the first write counts, some architectures have more
		addr = (^arch.IL_Trace_Mem_Op)(util.pointers(trace.write_mem_ops)[0]).addr
	}
	return addr == stack + u64(argument.stack_offset)
}

@(private = "file")
rename_variable :: proc "contextless" (
	analysis: ^arch.Analysis,
	variable: ^arch.Analysis_Var,
	name: cstring,
	addr: u64,
) {
	name := name
	if variable == nil || util.str_is_empty(name) || name == "..." {
		return
	}
	is_default := has_prefix(variable.name, "var") || has_prefix(variable.name, "arg")
	if ([^]u8)(name)[0] == '*' {
		util.warn_if_reached()
		name = text_after(name, 1)
	}
	// A longer name tends to say more, like "src" instead of "s1"
	if !is_default && len(variable.name) > len(name) {
		return
	}
	if arch.rz_analysis_get_fcn_in(analysis, addr, arch.FCN_TYPE_NULL) != nil {
		arch.rz_analysis_var_rename(variable, name, false)
	}
}

@(private = "file")
set_sign :: proc "contextless" (
	typedb: ^types.Type_DB,
	variable: ^arch.Analysis_Var,
	is_signed: bool,
) {
	if types.rz_type_is_integral(typedb, variable.type) {
		types.rz_type_integral_set_sign(typedb, &variable.type, c.bool(is_signed))
	}
}

// Types which only say how many bytes are accessed.
@(private = "file")
is_access_type :: proc "contextless" (type: ^types.Type) -> bool {
	if type.kind != .Identifier || type.identifier.name == nil || type.identifier.is_const {
		return false
	}
	switch type.identifier.name {
	case "int8_t", "int16_t", "int32_t", "int64_t":
		return true
	}
	return false
}

@(private = "file")
can_refine_type :: proc "contextless" (typedb: ^types.Type_DB, old, new: ^types.Type) -> bool {
	is_new_integral := bool(types.rz_type_is_integral(typedb, new))
	if is_access_type(old) && is_new_integral {
		// Signatures and formats can refine them if the size stays
		size := types.rz_type_db_get_bitsize(typedb, old)
		if size != 0 && size == types.rz_type_db_get_bitsize(typedb, new) {
			return true
		}
	}
	return(
		bool(types.rz_type_is_integral(typedb, old)) &&
		!types.rz_type_is_char_ptr_nested(old) &&
		(!is_new_integral || new.kind != .Identifier) \
	)
}

// Gives the variable a copy of the type, or a pointer to it, unless it has a better one.
@(private = "file")
set_type :: proc "contextless" (
	typedb: ^types.Type_DB,
	variable: ^arch.Analysis_Var,
	type: ^types.Type,
	is_reference: bool,
	resolves_overlaps: bool,
) {
	if !util.precondition(variable != nil && type != nil) {
		return
	}
	if types.rz_type_is_default(typedb, type) || types.rz_type_atomic_is_void(typedb, type) {
		return
	}
	if !types.rz_type_is_default(typedb, variable.type) &&
	   !types.rz_type_is_void_ptr(variable.type) &&
	   !can_refine_type(typedb, variable.type, type) {
		return
	}
	message: cstring
	new := types.rz_type_clone(type)
	if new == nil {
		message = "core: cannot clone the type for the variable \"%s.%s\"\n"
	} else if is_reference {
		new = types.rz_type_pointer_of_type(typedb, new, false)
		if new == nil {
			message = "core: cannot convert the type for the variable \"%s.%s\" into pointer\n"
		}
	}
	if message != nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			message,
			variable.fcn.name,
			variable.name,
		)
		return
	}
	arch.rz_analysis_var_set_type(variable, new, c.bool(resolves_overlaps))
}

@(private = "file")
set_type_by_name :: proc "contextless" (
	typedb: ^types.Type_DB,
	variable: ^arch.Analysis_Var,
	name: cstring,
	is_reference: bool,
) {
	message: cstring
	type := types.rz_type_parse_string_single(typedb.parser, name, &message)
	if type == nil && message != nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: fail to parse type \"%s\":\n%s\n",
			name,
			message,
		)
		util.free(rawptr(message))
		return
	}
	set_type(typedb, variable, type, is_reference, true)
	types.rz_type_free(type)
}

// Resolving can remove variables from the vector.
@(private = "file")
resolve_overlaps :: proc "contextless" (variables: ^util.Pointer_Vector) {
	for i := 0; i < len(util.pointers(variables)); i += 1 {
		arch.rz_analysis_var_resolve_overlaps((^arch.Analysis_Var)(util.pointers(variables)[i]))
	}
}

@(private = "file")
set_all_types :: proc "contextless" (
	matcher: ^Matcher,
	variables: ^util.Pointer_Vector,
	type: ^types.Type,
	is_reference: bool,
) {
	for variable in util.pointers(variables) {
		set_type(matcher.typedb, (^arch.Analysis_Var)(variable), type, is_reference, false)
	}
	resolve_overlaps(variables)
}

@(private = "file")
register_text :: proc "contextless" (name: ^Register_Name) -> cstring {
	return cstring(&name[0])
}

// Sets the name to the register which the instruction reads first. It stays as it is if there is
// no ESIL.
@(private = "file")
set_source_register :: proc "contextless" (matcher: ^Matcher, addr: u64, name: ^Register_Name) {
	reg := arch.rz_analysis_get_reg(matcher.analysis)
	op := rz_core_analysis_op(matcher.core, addr, arch.OP_MASK_VAL | arch.OP_MASK_ESIL)
	defer arch.rz_analysis_op_free(op)
	if op == nil || util.rz_strbuf_is_empty(&op.esil) {
		return
	}
	name^ = {}
	esil := util.rz_strbuf_get(&op.esil)[:util.rz_strbuf_length(&op.esil)]
	end := 0
	for end < len(esil) && esil[end] != ',' && esil[end] != 0 {
		end += 1
	}
	source := util.rz_str_ndup(raw_data(esil), end)
	defer util.free(rawptr(source))
	item := regs.rz_reg_get(reg, source, REGISTER_TYPE_ANY)
	if item == nil {
		return
	}
	full := source
	if arch.rz_analysis_get_bits(matcher.analysis) == 64 && item.size == 32 {
		if wide := regs.rz_reg_32_to_64(reg, source); wide != nil {
			full = wide
		}
	}
	copy(name[:len(name) - 1], string(full))
}

// The value which the instruction read from the register, or max(u64).
@(private = "file")
value_of_register :: proc "contextless" (
	matcher: ^Matcher,
	name: ^Register_Name,
	index: c.int,
) -> u64 {
	if name[0] == 0 {
		return max(u64)
	}
	access := arch.rz_analysis_il_get_reg_op_trace(
		trace_at(matcher, index),
		register_text(name),
		.Read,
	)
	return access.value if access != nil else max(u64)
}

@(private = "file")
is_letter :: proc "contextless" (character: u8) -> bool {
	return character | 0x20 >= 'a' && character | 0x20 <= 'z'
}

// Returns the types of the arguments for the conversions in the format.
@(private = "file")
types_of_format :: proc "contextless" (core: ^Core, format: []u8) -> ^util.List {
	list := util.rz_list_new()
	if list == nil {
		return nil
	}
	formats := arch.rz_analysis_get_sdb_formats(core.analysis)
	dialect := config.rz_config_get(core.config, "analysis.types.spec")
	for i := 0; i < len(format); i += 1 {
		if format[i] != '%' {
			continue
		}
		i += 1
		if i < len(format) && format[i] == '%' {
			continue
		}
		for i < len(format) && format[i] >= '0' && format[i] <= '9' {
			i += 1
		}
		conversion: [9]u8
		length := 0
		for i + length < len(format) &&
		    length < len(conversion) - 1 &&
		    is_letter(format[i + length]) {
			conversion[length] = format[i + length]
			length += 1
		}
		key: [0x300]u8
		util.snprintf(
			&key[0],
			len(key),
			"spec.%s.%s",
			dialect,
			cstring(&conversion[0]),
		)
		if type := util.sdb_const_get(formats, cstring(&key[0])); type != nil {
			util.rz_list_append(list, rawptr(type))
		}
		// The next conversion can start right after the width
		i -= 1
	}
	return list
}

// Gives the argument of the called function the type of what is passed to it.
@(private = "file")
retype_callee_argument :: proc "contextless" (
	matcher: ^Matcher,
	callee: cstring,
	argument: ^Argument,
	type: ^types.Type,
) {
	fcn := arch.rz_analysis_get_function_byname(matcher.analysis, callee)
	if fcn == nil {
		return
	}
	if argument.is_on_stack {
		offset := i64(argument.stack_offset) - fcn.bp_off + 8
		if variable := arch.rz_analysis_function_get_stack_var_at(fcn, offset); variable != nil {
			set_type(matcher.typedb, variable, type, false, true)
		}
		return
	}
	variable := arch.rz_analysis_function_get_reg_var_at(fcn, argument.place)
	if variable == nil {
		return
	}
	set_type(matcher.typedb, variable, type, false, true)
	if local := arch.rz_analysis_var_get_dst_var(variable); local != nil {
		set_type(matcher.typedb, local, type, false, true)
	}
}

// The type of the function by its name. The caller owns it if is_owned.
@(private = "file")
type_of_function :: proc "contextless" (
	matcher: ^Matcher,
	name: cstring,
) -> (
	callable: ^types.Callable,
	is_owned: bool,
) {
	callable = types.rz_type_func_get(matcher.typedb, name)
	if callable != nil {
		return callable, false
	}
	fcn := arch.rz_analysis_get_function_byname(matcher.analysis, name)
	if fcn == nil {
		return nil, false
	}
	callable = arch.rz_analysis_function_derive_type(matcher.analysis, fcn)
	return callable, callable != nil
}

// The flag of the string which is passed as the format. A short one has no flag yet, because
// only longer strings are searched.
@(private = "file")
flag_of_format :: proc "contextless" (core: ^Core, op: ^arch.Analysis_Op) -> ^flag.Flag_Item {
	addr := u64(op.ptr)
	item := flag.rz_flag_get_by_spaces(
		core.flags,
		addr,
		cstring(FLAG_SPACE_STRINGS),
		cstring(nil),
	)
	if item != nil {
		return item
	}
	options := &core.bin.str_search_cfg
	saved := options.min_length
	options.min_length = 1
	rz_core_add_string_ref(core, op.addr, addr)
	options.min_length = saved
	return flag.rz_flag_get_by_spaces(
		core.flags,
		addr,
		cstring(FLAG_SPACE_STRINGS),
		cstring(nil),
	)
}

@(private = "file")
read_format :: proc "contextless" (
	core: ^Core,
	op: ^arch.Analysis_Op,
	format: ^Format_Types,
) -> (
	count: c.int,
) {
	item := flag_of_format(core, op)
	if item == nil {
		return 0
	}
	buffer: [0x200]u8
	size := min(u64(len(buffer) - 1), u64(item.size))
	read := io.rz_io_nread_at(core.io, item.offset, &buffer[0], c.size_t(size))
	if read <= 0 {
		return 0
	}
	text := string(cstring(&buffer[0]))
	format.is_set = true
	util.rz_list_free(format.list)
	format.list = types_of_format(core, transmute([]u8)text) if text != "" else nil
	return c.int(list_length(format.list))
}

// Shows the type and name of the argument where it is passed.
@(private = "file")
set_argument_comment :: proc "contextless" (matcher: ^Matcher, argument: ^Argument, addr: u64) {
	type := types.rz_type_as_string(matcher.typedb, argument.type)
	separator: cstring = "" if argument.type.kind == .Pointer else " "
	text: [1024]u8
	util.snprintf(&text[0], len(text), "%s%s%s", type, separator, argument.name)
	arch.rz_meta_set_string(matcher.analysis, .Vartype, addr, cstring(&text[0]))
	util.free(rawptr(type))
	argument.has_comment = true
}

// Moves the type between the argument and the variable which is passed for it.
@(private = "file")
match_variable :: proc "contextless" (
	matcher: ^Matcher,
	callee: ^Callee,
	argument: ^Argument,
	variable: ^arch.Analysis_Var,
	addr: u64,
) {
	if callee.is_user {
		retype_callee_argument(matcher, callee.name, argument, variable.type)
	} else {
		set_type(matcher.typedb, variable, argument.type, argument.is_reference, true)
		rename_variable(matcher.analysis, variable, argument.name, addr)
	}
	argument.is_resolved = true
}

// Handles the instruction as a step on the way from where the argument is passed to its source.
@(private = "file")
trace_argument :: proc "contextless" (
	matcher: ^Matcher,
	callee: ^Callee,
	argument: ^Argument,
	op: ^arch.Analysis_Op,
	index: c.int,
	call_addr: u64,
	format: ^Format_Types,
) -> (
	added: c.int,
) {
	trace := trace_at(matcher, index)
	variable := arch.rz_analysis_get_used_function_var(matcher.analysis, op.addr)
	if op.type == arch.OP_TYPE_MOV && trace.stats & TRACE_READS_MEMORY != 0 {
		is_first := !argument.is_reference
		argument.is_reference =
			!(is_first && variable != nil && variable.storage.type == .Stack)
	}
	if is_argument_written(matcher, trace, argument) {
		if !argument.has_comment && argument.type != nil && argument.name != nil {
			set_argument_comment(matcher, argument, trace.addr)
			if op.ptr != 0 && op.ptr != -1 && argument.name == "format" {
				added = read_format(matcher.core, op, format)
			}
		}
		if variable != nil {
			match_variable(matcher, callee, argument, variable, call_addr)
		} else {
			set_source_register(matcher, trace.addr, &argument.register)
			argument.value = value_of_register(matcher, &argument.register, index)
		}
	}
	if !argument.is_resolved &&
	   argument.register[0] != 0 &&
	   arch.rz_analysis_il_get_reg_op_trace(trace, register_text(&argument.register), .Write) !=
		   nil {
		if variable != nil {
			match_variable(matcher, callee, argument, variable, call_addr)
			return
		}
		switch op.type {
		case arch.OP_TYPE_MOV, arch.OP_TYPE_PUSH:
			set_source_register(matcher, trace.addr, &argument.register)
		case arch.OP_TYPE_LEA, arch.OP_TYPE_LOAD, arch.OP_TYPE_STORE:
			argument.is_resolved = true
		}
	} else if variable != nil &&
	   argument.is_resolved &&
	   argument.value != 0 &&
	   argument.value != max(u64) {
		// Another variable with the same value
		source: Register_Name
		set_source_register(matcher, trace.addr, &source)
		if value_of_register(matcher, &source, index) != argument.value {
			return
		}
		if argument.type != nil {
			set_type(matcher.typedb, variable, argument.type, argument.is_reference, true)
		} else {
			set_type_by_name(matcher.typedb, variable, "int", argument.is_reference)
		}
	}
	return
}

// Goes back from the call at the end of the trace, until the start of the block or another call.
@(private = "file")
find_source :: proc "contextless" (
	matcher: ^Matcher,
	callee: ^Callee,
	argument: ^Argument,
	call_addr, block_addr: u64,
	format: ^Format_Types,
) -> (
	added: c.int,
) {
	last := c.int(len(util.pointers(matcher.esil.trace.instructions))) - 1
	for index := last; index >= 0; index -= 1 {
		addr := trace_at(matcher, index).addr
		if addr < block_addr {
			break
		}
		op := cached_op(matcher, addr)
		if op == nil {
			break
		}
		next := cached_op(matcher, addr + u64(op.size))
		if next == nil ||
		   (index != last && (next.type == arch.OP_TYPE_CALL || next.type == arch.OP_TYPE_JMP)) {
			break
		}
		added += trace_argument(matcher, callee, argument, op, index, call_addr, format)
	}
	return
}

// Mirrors rz_str_startswith("stack", place) of the C code: the place is "stack" or a part of it.
@(private = "file")
is_stack_place :: proc "contextless" (place: cstring) -> bool {
	return place != nil && util.rz_str_startswith("stack", place)
}

// Matches the types of the arguments at the call with the variables which are passed.
@(private = "file")
match_arguments :: proc "contextless" (
	matcher: ^Matcher,
	callee: ^Callee,
	call_addr, block_addr: u64,
) {
	core, analysis := matcher.core, matcher.analysis
	convention := callee.convention
	is_reversed := false
	if place := arch.rz_analysis_cc_arg(analysis, convention, max(c.int)); place != nil {
		is_reversed = place == "stack_rev"
	}
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	place := arch.rz_analysis_cc_arg(analysis, convention, 0)
	is_on_stack := is_stack_place(place)
	if config.rz_config_get_i(core.config, "analysis.types.verbose") != 0 &&
	   has_prefix(callee.name, "sym.imp.") {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: %s missing function definition\n",
			text_after(callee.name, len("sym.imp.")),
		)
	}
	count := types.rz_type_func_args_count(matcher.typedb, callee.name)
	if count == 0 || count == -1 {
		count =
			DEFAULT_STACK_ARGUMENTS if is_on_stack else arch.rz_analysis_cc_max_arg(analysis, convention)
	}
	callable, is_owned := type_of_function(matcher, callee.name)
	format: Format_Types
	word_size := arch.rz_analysis_get_bits(analysis) / 8
	format_index := u32(0)
	stack_offset := c.int(0)
	for i := c.int(0); i < count; i += 1 {
		index := count - 1 - i if is_reversed else i
		argument := Argument {
			value        = max(u64),
			stack_offset = stack_offset,
		}
		if format.is_set {
			if list_is_empty(format.list) {
				break
			}
			name := cstring(util.rz_list_get_n(format.list, format_index))
			format_index += 1
			if name != nil {
				argument.type = types.rz_type_parse_string_single(
					matcher.typedb.parser,
					name,
					nil,
				)
			}
		} else {
			known := util.pointers(callable.args) if callable != nil else nil
			if int(index) >= len(known) || known[index] == nil {
				continue
			}
			known_argument := (^types.Callable_Arg)(known[index])
			argument.type = types.rz_type_clone(known_argument.type)
			argument.name = util.rz_str_dup(known_argument.name)
		}
		if argument.type != nil || callee.is_user {
			if !is_on_stack {
				// Registers for floating point are not supported
				place = arch.rz_analysis_cc_arg(analysis, convention, index)
				is_on_stack = is_stack_place(place)
			}
			argument.is_on_stack = is_on_stack
			argument.place = place
			count += find_source(matcher, callee, &argument, call_addr, block_addr, &format)
			stack_offset += word_size
		}
		types.rz_type_free(argument.type)
		util.free(rawptr(argument.name))
	}
	if is_owned {
		types.rz_type_callable_free(callable)
	}
	util.rz_list_free(format.list)
}

// Names the variable which is compared before the call of __stack_chk_fail().
@(private = "file")
name_canary :: proc "contextless" (matcher: ^Matcher, call_addr: u64) {
	trace := trace_at(matcher, matcher.trace_index - 1)
	if trace == nil {
		return
	}
	op := rz_core_analysis_op(matcher.core, trace.addr, arch.OP_MASK_VAL | arch.OP_MASK_BASIC)
	if op == nil {
		return
	}
	if is_kind(op, arch.OP_TYPE_MOV) {
		variable := arch.rz_analysis_get_used_function_var(matcher.analysis, op.addr)
		rename_variable(matcher.analysis, variable, "canary", call_addr)
	}
	arch.rz_analysis_op_free(op)
}

// The name of the called function or import, borrowed, or nil.
@(private = "file")
name_of_callee :: proc "contextless" (matcher: ^Matcher, op: ^arch.Analysis_Op) -> cstring {
	if op.type == arch.OP_TYPE_CALL {
		fcn := arch.rz_analysis_get_fcn_in(matcher.analysis, op.jump, arch.FCN_TYPE_ANY)
		return fcn.name if fcn != nil else nil
	}
	if op.ptr == -1 {
		return nil
	}
	item := flag.rz_flag_get_by_spaces(
		matcher.core.flags,
		u64(op.ptr),
		cstring("imports"),
		cstring(nil),
	)
	if item == nil || item.realname == nil {
		return nil
	}
	reloc := util.rz_str_rstr(item.realname, "reloc.")
	return text_after(reloc, len("reloc.")) if reloc != nil else item.realname
}

@(private = "file")
expect_result :: proc "contextless" (matcher: ^Matcher, callee: ^Callee) {
	result := &matcher.result
	util.free(rawptr(result.register))
	result^ = {
		is_resolved = true,
	}
	type := types.rz_type_func_ret(matcher.typedb, callee.name)
	if type == nil || types.rz_type_atomic_is_void(matcher.typedb, type) {
		return
	}
	result.type = type
	result.is_resolved = false
	if place := arch.rz_analysis_cc_ret(matcher.analysis, callee.convention); place != nil {
		result.register = util.rz_str_dup(place)
	}
}

@(private = "file")
handle_call :: proc "contextless" (matcher: ^Matcher, op: ^arch.Analysis_Op, block_addr: u64) {
	full_name := name_of_callee(matcher, op)
	if full_name == nil {
		return
	}
	callee: Callee
	if types.rz_type_func_exist(matcher.typedb, full_name) {
		callee.name = util.rz_str_dup(full_name)
	} else {
		callee.name = arch.rz_analysis_function_name_guess(matcher.typedb, full_name)
	}
	if callee.name == nil {
		callee.name = util.rz_str_dup(full_name)
		callee.is_user = true
	}
	defer util.free(rawptr(callee.name))
	convention := arch.rz_analysis_cc_func(matcher.analysis, callee.name)
	if convention != nil && arch.rz_analysis_cc_exist(matcher.analysis, convention) {
		callee.convention = util.rz_str_dup(convention)
		match_arguments(matcher, &callee, op.addr, block_addr)
		expect_result(matcher, &callee)
		util.free(rawptr(callee.convention))
	}
	if callee.name == "__stack_chk_fail" {
		name_canary(matcher, op.addr)
	}
}

@(private = "file")
is_part_of_register :: proc "contextless" (register, part: cstring) -> bool {
	return register != nil && part != nil && libc.strstr(register, part) != nil
}

// Follows the result of the last call to the variable which stores it.
@(private = "file")
follow_result :: proc "contextless" (
	matcher: ^Matcher,
	op, next: ^arch.Analysis_Op,
	variables: ^util.Pointer_Vector,
) {
	result := &matcher.result
	written := written_register(trace_at(matcher, matcher.trace_index))
	is_move := is_kind(op, arch.OP_TYPE_MOV)
	has_variables := variables != nil && variables.v.len != 0
	source: Register_Name
	set_source_register(matcher, op.addr, &source)
	if source[0] != 0 && is_part_of_register(result.register, register_text(&source)) {
		if has_variables && op.direction == arch.OP_DIR_WRITE {
			set_all_types(matcher, variables, result.type, false)
			result.is_resolved = true
		} else if is_move {
			util.free(rawptr(result.register))
			result.register = util.rz_str_dup(written.reg_name) if written != nil else nil
		}
		return
	}
	if written == nil {
		return
	}
	if is_part_of_register(result.register, written.reg_name) {
		// Overwritten
		result.is_resolved = true
	} else if is_move && next != nil && next.type == arch.OP_TYPE_MOV && has_variables {
		// int *ret; *ret = strlen(s);
		pointer: Register_Name
		set_source_register(matcher, next.addr, &pointer)
		if pointer[0] != 0 &&
		   is_part_of_register(result.register, register_text(&pointer)) &&
		   op.direction == arch.OP_DIR_READ {
			set_all_types(matcher, variables, result.type, true)
		}
	}
}

// Whether the code at the target returns or branches within a few instructions.
@(private = "file")
leaves_soon :: proc "contextless" (
	core: ^Core,
	block: ^arch.Analysis_Block,
	target: u64,
) -> bool {
	addr := target
	for _ in 0 ..< MAX_BRANCH_INSTRUCTIONS {
		op := rz_core_analysis_op(core, addr, arch.OP_MASK_BASIC)
		if op == nil {
			break
		}
		type, size := op.type, op.size
		arch.rz_analysis_op_free(op)
		is_in_block := addr >= block.addr && addr < block.addr + block.size
		if (type == arch.OP_TYPE_RET && is_in_block) || type == arch.OP_TYPE_CJMP {
			return true
		}
		addr += u64(size)
	}
	return false
}

// Records what the variable is compared to before a branch.
@(private = "file")
add_constraint :: proc "contextless" (
	matcher: ^Matcher,
	fcn: ^arch.Analysis_Function,
	op, next: ^arch.Analysis_Op,
	variable: ^arch.Analysis_Var,
) {
	block := arch.rz_analysis_fcn_bbget_in(matcher.analysis, fcn, next.jump)
	if block == nil {
		return
	}
	constraint := types.Constraint {
		cond = next.cond,
		val  = op.val,
	}
	if leaves_soon(matcher.core, block, next.jump) {
		constraint.cond = types.rz_type_cond_invert(next.cond)
	}
	if constraint.val == max(u64) {
		return
	}
	#partial switch constraint.cond {
	case .Le, .Lt, .Ge, .Gt, .Eq, .Ne:
		existing := ([^]types.Constraint)(variable.constraints.a)[:variable.constraints.len]
		for other in existing {
			if other.cond == constraint.cond && other.val == constraint.val {
				return
			}
		}
		arch.rz_analysis_var_add_constraint(variable, &constraint)
	}
}

// Gives the variables types because of the instruction which uses them.
@(private = "file")
type_by_use :: proc "contextless" (
	matcher: ^Matcher,
	fcn: ^arch.Analysis_Function,
	op, next: ^arch.Analysis_Op,
	variables: ^util.Pointer_Vector,
) {
	is_compare := is_kind(op, arch.OP_TYPE_CMP)
	is_store := is_kind(op, arch.OP_TYPE_MOV) || is_kind(op, arch.OP_TYPE_STORE)
	records_constraints :=
		config.rz_config_get_b(matcher.core.config, "analysis.types.constraint") &&
		is_compare &&
		op.disp != max(u64) &&
		next != nil &&
		next.type == arch.OP_TYPE_CJMP
	// Setting a type can remove variables
	for i := 0; i < len(util.pointers(variables)); i += 1 {
		variable := (^arch.Analysis_Var)(util.pointers(variables)[i])
		if is_compare && next != nil && !next.sign {
			// cmp [local_ch], rax ; jb
			set_sign(matcher.typedb, variable, false)
		}
		if op.sign || (is_compare && next != nil && next.sign) {
			// cmp [local_ch], rax ; jge
			set_sign(matcher.typedb, variable, true)
		}
		if matcher.has_string && matcher.previous_destination != nil && is_store {
			// lea rax, str.hello ; mov [local_ch], rax
			source: Register_Name
			set_source_register(matcher, op.addr, &source)
			if is_part_of_register(matcher.previous_destination, register_text(&source)) {
				set_type_by_name(matcher.typedb, variable, "const char *", false)
			}
		}
		if records_constraints {
			add_constraint(matcher, fcn, op, next, variable)
		}
	}
	resolve_overlaps(variables)
}

@(private = "file")
loads_string :: proc "contextless" (core: ^Core, op: ^arch.Analysis_Op) -> bool {
	if op.ptr == 0 || op.refptr == 0 || op.ptr == -1 {
		return false
	}
	if !is_kind(op, arch.OP_TYPE_LOAD) {
		return bool(flag.rz_flag_exist_at(core.flags, "str", 3, u64(op.ptr)))
	}
	buffer: [256]u8
	io.rz_io_read_at_mapped(core.io, u64(op.ptr), &buffer[0], len(buffer) - 1)
	addr := read_integer(&buffer[0], core.print.big_endian != 0, int(op.refptr) * 8)
	return(
		addr != 0 &&
		addr != max(u64) &&
		flag.rz_flag_get_by_spaces(
				core.flags,
				addr,
				cstring(FLAG_SPACE_STRINGS),
				cstring(nil),
			) !=
			nil \
	)
}

@(private = "file")
propagate_types :: proc "contextless" (
	matcher: ^Matcher,
	fcn: ^arch.Analysis_Function,
	block_addr: u64,
	op: ^arch.Analysis_Op,
) {
	variables := arch.rz_analysis_function_get_vars_used_at(fcn, op.addr)
	next := cached_op(matcher, op.addr + u64(op.size))
	if op.type == arch.OP_TYPE_CALL || op.type & arch.OP_TYPE_UCALL != 0 {
		handle_call(matcher, op, block_addr)
	} else if result := &matcher.result;
	   !result.is_resolved && result.type != nil && result.register != nil {
		follow_result(matcher, op, next, variables)
	}
	if variables != nil && variables.v.len != 0 {
		type_by_use(matcher, fcn, op, next, variables)
	}
	matcher.has_string = false
	matcher.previous_destination = nil
	switch op.type & arch.OP_TYPE_MASK {
	case arch.OP_TYPE_MOV, arch.OP_TYPE_LEA, arch.OP_TYPE_LOAD:
	case:
		return
	}
	matcher.has_string = loads_string(matcher.core, op)
	if written := written_register(trace_at(matcher, matcher.trace_index)); written != nil {
		pool := arch.rz_analysis_get_const_pool(matcher.analysis)
		matcher.previous_destination = util.rz_str_constpool_get(pool, written.reg_name)
	}
	if matcher.has_string && variables != nil {
		// mov dword [local_4h], str.hello
		for i := 0; i < len(util.pointers(variables)); i += 1 {
			variable := (^arch.Analysis_Var)(util.pointers(variables)[i])
			set_type_by_name(matcher.typedb, variable, "const char *", false)
		}
	}
}

// Runs the block while the program counter stays in it. Returns false on an interruption.
@(private = "file")
match_block :: proc "contextless" (
	matcher: ^Matcher,
	block: ^arch.Analysis_Block,
	pc: ^regs.Item,
	visits: ^util.HtUU,
) -> bool {
	core := matcher.core
	reg := arch.rz_analysis_get_reg(matcher.analysis)
	addr := block.addr
	regs.rz_reg_set_value(reg, pc, addr)
	for {
		if util.rz_interrupt_is_breaked(core.intr) {
			return false
		}
		if addr < block.addr ||
		   addr >= block.addr + block.size ||
		   regs.rz_reg_getv(reg, pc.name) != addr {
			return true
		}
		op := cached_op(matcher, addr)
		if op == nil {
			return true
		}
		if op.type == arch.OP_TYPE_ILL {
			addr += u64(matcher.step)
			continue
		}
		if visits != nil {
			count := util.ht_uu_find(visits, addr, nil)
			if count > MAX_VISITS || op.type == arch.OP_TYPE_RET {
				return true
			}
			util.ht_uu_update(visits, addr, count + 1)
		}
		if arch.rz_analysis_op_nonlinear(c.int(op.type)) {
			regs.rz_reg_set_value(reg, pc, addr + u64(op.size))
		} else {
			rz_core_esil_step(core, max(u64), nil, nil, false)
		}
		matcher.trace_index = c.int(len(util.pointers(matcher.esil.trace.instructions))) - 1
		functions := arch.rz_analysis_get_functions_in(matcher.analysis, op.addr)
		if functions == nil {
			return true
		}
		for node := functions.head; node != nil; node = node.next {
			propagate_types(matcher, (^arch.Analysis_Function)(node.val), block.addr, op)
		}
		addr += u64(op.size)
		util.rz_list_free(functions)
		// Keep the memory small for large blocks
		if util.ht_up_size(matcher.ops) > OP_CACHE_LIMIT && !reset_op_cache(matcher) {
			return true
		}
	}
}

@(private = "file")
match_blocks :: proc "contextless" (
	matcher: ^Matcher,
	fcn: ^arch.Analysis_Function,
	visits: ^util.HtUU,
) -> bool {
	reg := arch.rz_analysis_get_reg(matcher.analysis)
	name := regs.rz_reg_get_name(reg, debug.ROLE_PC)
	pc := regs.rz_reg_get(reg, name, REGISTER_TYPE_ANY) if name != nil else nil
	if pc == nil {
		return false
	}
	util.rz_pvector_sort(fcn.bbs, compare_block_addresses, nil)
	for block in util.pointers(fcn.bbs) {
		if !reset_op_cache(matcher) {
			break
		}
		match_block(matcher, (^arch.Analysis_Block)(block), pc, visits) or_return
	}
	return true
}

@(private = "file")
compare_block_addresses :: proc "c" (a, b, user: rawptr) -> c.int {
	return compare_addresses((^arch.Analysis_Block)(a).addr, (^arch.Analysis_Block)(b).addr)
}

// Arguments in registers and the variables which they are stored to get the same type.
@(private = "file")
match_register_arguments :: proc "contextless" (
	typedb: ^types.Type_DB,
	fcn: ^arch.Analysis_Function,
) {
	for item in util.pointers(&fcn.vars) {
		variable := (^arch.Analysis_Var)(item)
		if variable.storage.type != .Reg {
			continue
		}
		if local := arch.rz_analysis_var_get_dst_var(variable); local != nil {
			set_type(typedb, variable, local.type, false, false)
			set_type(typedb, local, variable.type, false, false)
		}
	}
	resolve_overlaps(&fcn.vars)
}

// Finds the types of the variables of the function. loop_table counts the visits of
// instructions for all functions, it can be nil.
@(export)
rz_core_analysis_type_match :: proc "c" (
	core: ^Core,
	fcn: ^arch.Analysis_Function,
	loop_table: ^util.HtUU,
) {
	if !util.precondition(core != nil && core.analysis != nil && fcn != nil) {
		return
	}
	esil := arch.rz_analysis_get_esil(core.analysis)
	if esil == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: please run aeim first.\n")
		return
	}
	saved := Emulation {
		settings = config.rz_config_hold_new(core.config),
	}
	if saved.settings == nil {
		return
	}
	defer end_emulation(core, esil, &saved)
	if !begin_emulation(core, esil, &saved) {
		return
	}
	// Large enough to not be rehashed
	trace := core.dbg.trace
	options := trace.ht.options
	util.ht_sp_free(trace.ht)
	trace.ht = util.ht_sp_new_opt_size(&options, u32(fcn.ninstr))

	matcher := Matcher {
		core     = core,
		analysis = core.analysis,
		typedb   = arch.rz_analysis_get_type_db(core.analysis),
		esil     = esil,
		step     = max(1, arch.rz_analysis_archinfo(core.analysis, .Min_Op_Size)),
	}
	util.rz_interrupt_break_push(core.intr, nil, nil)
	if match_blocks(&matcher, fcn, loop_table) {
		match_register_arguments(matcher.typedb, fcn)
	}
	util.free(rawptr(matcher.result.register))
	util.ht_up_free(matcher.ops)
	util.rz_interrupt_break_pop(core.intr)
}
