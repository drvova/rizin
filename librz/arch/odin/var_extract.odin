// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2010-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2010-2020 oddcoder <ahmedsoliman@oddcoder.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Recovery of variables and arguments from the operands of instructions.
package rz_arch

import "core:c"
import flag "rz:flag/odin"
import regs "rz:reg/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_analysis_guessed_mem_access_width :: proc(analysis: ^Analysis) -> u32 ---
	rz_analysis_get_function_at :: proc(analysis: ^Analysis, addr: u64) -> ^Analysis_Function ---
	rz_analysis_function_name_guess :: proc(typedb: ^types.Type_DB, name: cstring) -> cstring ---
	rz_meta_set_string :: proc(analysis: ^Analysis, type: Analysis_Meta_Type, addr: u64, text: cstring) -> c.bool ---
}

// Mirrors RZ_REG_NAME_SP and RZ_REG_NAME_BP.
@(private = "file")
REG_ROLE_SP :: 1
@(private = "file")
REG_ROLE_BP :: 3

// The states of an argument register in reg_set of rz_analysis_extract_rarg().
@(private = "file")
REG_UNSEEN :: 0
@(private = "file")
REG_IS_ARG :: 1
// Written before it was read, so it does not have the value of the caller anymore.
@(private = "file")
REG_CLOBBERED :: 2

@(private = "file")
is_same :: #force_inline proc "contextless" (a, b: cstring) -> bool {
	return a != nil && b != nil && util.strcmp(a, b) == 0
}

@(private = "file")
is_memory_access :: #force_inline proc "contextless" (op: ^Analysis_Op) -> bool {
	return op.direction == OP_DIR_READ || op.direction == OP_DIR_WRITE
}

@(private = "file")
Operand :: struct {
	addend:     i64,
	// Of the access in bytes, 0 if it is unknown.
	width:      c.int,
	is_found:   bool,
	// The address also depends on another register.
	is_indexed: bool,
}

// Searches a source operand which is the memory at reg + addend, or reg - addend
// if is_negative is set. The width can also come from the destination.
@(private = "file")
find_operand :: proc "contextless" (op: ^Analysis_Op, reg: cstring, is_negative: bool) -> (operand: Operand) {
	for i in 0 ..= len(op.src) {
		value := op.src[i] if i < len(op.src) else op.dst
		if value == nil || value.type != .Mem || value.reg == nil || value.reg.name == nil {
			continue
		}
		if util.strcmp(reg, value.reg.name) != 0 {
			continue
		}
		if value.regdelta != nil {
			operand.is_indexed = true
			return
		}
		switch value.memref {
		case 1, 2, 4, 8:
			operand.width = value.memref
		}
		if value == op.dst || (value.delta < 0) != is_negative {
			continue
		}
		// Instructions like mov rbp, rsp do not access a variable.
		if value.delta == 0 && !is_memory_access(op) {
			continue
		}
		operand.addend = value.delta
		operand.is_found = true
		return
	}
	return
}

// The offset of ",reg,sign," in text, or -1.
@(private = "file")
find_reg_offset :: proc "contextless" (text, reg: string, sign: u8) -> int {
	for start in 0 ..< len(text) - len(reg) - 3 {
		if text[start] == ',' &&
		   text[start + len(reg) + 1] == ',' &&
		   text[start + len(reg) + 2] == sign &&
		   text[start + len(reg) + 3] == ',' &&
		   text[start + 1:][:len(reg)] == reg {
			return start
		}
	}
	return -1
}

@(private = "file")
is_stack_reg :: proc "contextless" (analysis: ^Analysis, name: cstring) -> bool {
	return(
		is_same(regs.rz_reg_get_name(analysis.reg, REG_ROLE_SP), name) ||
		is_same(regs.rz_reg_get_name(analysis.reg, REG_ROLE_BP), name) \
	)
}

// Searches a number which is added to or subtracted from reg in the ESIL of op.
@(private = "file")
find_addend_in_esil :: proc "contextless" (
	analysis: ^Analysis,
	op: ^Analysis_Op,
	reg: cstring,
	is_negative: bool,
) -> (
	addend: i64,
	ok: bool,
) {
	esil := cstring(util.rz_strbuf_get(&op.esil))
	if esil == nil {
		return
	}
	text := string(esil)
	end := find_reg_offset(text, string(reg), '-' if is_negative else '+')
	if end < 0 {
		return
	}
	text = text[:end]
	start := end
	is_hex := false
	for start > 0 {
		start -= 1
		if text[start] == ',' {
			break
		}
		if start + 1 < end && text[start] == '0' && text[start + 1] == 'x' {
			is_hex = true
			break
		}
	}
	if !is_hex {
		// The ESIL of some instructions is inconsistent.
		if op.stackop == .Null && op.dst != nil && op.dst.reg != nil && is_stack_reg(analysis, op.dst.reg.name) {
			when BUILD_DEBUG {
				util.rz_log(
					"extract_stack_var",
					#file,
					#line,
					.Debug,
					nil,
					"Analysis didn't fill op->stackop for instruction that alters stack at 0x%llx.\n",
					c.ulonglong(op.addr),
				)
			}
			return
		}
		if start < end && text[start] == ',' {
			start += 1
		}
	}
	token := cstring(util.rz_str_ndup(raw_data(text)[start:], end - start))
	if token == nil {
		return
	}
	defer util.free(rawptr(token))
	if is_hex {
		addend = i64(util.rz_num_get(nil, token))
	} else if op.stackop == .Null &&
	   op.type != OP_TYPE_PUSH &&
	   op.type != OP_TYPE_POP &&
	   op.type != OP_TYPE_RET &&
	   util.rz_str_isnumber(token) {
		addend = i64(util.rz_num_get(nil, token))
		if addend != 0 && op.src[0] != nil && addend == op.src[0].imm {
			return
		}
	} else if op.stackop == .Set || op.stackop == .Get {
		if op.ptr % 4 != 0 {
			return
		}
		addend = op.ptr
	} else {
		return
	}
	if is_negative {
		addend = -addend
	}
	return addend, addend != 0 || is_memory_access(op)
}

// Returns the argument at offset according to the known type of the function.
// The name may be nil even if there is a type.
@(private = "file")
find_typed_stack_arg :: proc "contextless" (
	analysis: ^Analysis,
	fcn: ^Analysis_Function,
	offset: Stack_Addr,
) -> (
	type: ^types.Type,
	name: cstring,
) {
	typedb := analysis.typedb
	fcn_name := rz_analysis_function_name_guess(typedb, fcn.name)
	if fcn_name == nil {
		return
	}
	defer util.free(rawptr(fcn_name))
	place := rz_analysis_cc_arg(analysis, fcn.cc, max(c.int)) if fcn.cc != nil else nil
	is_reversed := is_same(place, "stack_rev")
	reg_count := c.size_t(rz_analysis_cc_max_arg(analysis, fcn.cc) if fcn.cc != nil else 0)
	arg_count := c.size_t(types.rz_type_func_args_count(typedb, fcn_name))

	// There are architectures with less than 8 bits, like the i4004.
	slot := u64(max((fcn.bits if fcn.bits != 0 else analysis.bits) / 8, 1))
	arg_offset: u64
	if is_same(analysis.cur.arch, "x86") {
		// The return address
		arg_offset = slot
	}
	i := reg_count
	if is_reversed {
		i = arg_count - 1 if arg_count != 0 else 0
	}
	for (i >= reg_count if is_reversed else i < arg_count) {
		arg_type := types.rz_type_func_args_type(typedb, fcn_name, c.int(i))
		if arg_type == nil {
			break
		}
		if arg_offset == u64(offset) {
			return arg_type, types.rz_type_func_args_name(typedb, fcn_name, c.int(i))
		}
		bits := types.rz_type_db_get_bitsize(typedb, arg_type)
		arg_offset += bits / 8 if bits != 0 else slot
		if rest := arg_offset % slot; rest != 0 {
			arg_offset += slot - rest
		}
		i = i - 1 if is_reversed else i + 1
	}
	return nil, nil
}

// Records an access of op to the stack relative to reg, which is the stack
// pointer with the value sp, or the base pointer if is_sp is not set. The
// variable is created if there is none yet.
@(private = "file")
extract_stack_var :: proc "contextless" (
	analysis: ^Analysis,
	fcn: ^Analysis_Function,
	op: ^Analysis_Op,
	reg: cstring,
	is_negative, is_sp: bool,
	sp: Stack_Addr,
) {
	operand := find_operand(op, reg, is_negative)
	if operand.is_indexed {
		return
	}
	addend := operand.addend
	if !operand.is_found {
		ok: bool
		addend, ok = find_addend_in_esil(analysis, op, reg, is_negative)
		if !ok {
			return
		}
	}
	when BUILD_DEBUG {
		if op.src[0] == nil || op.dst == nil {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Debug,
				nil,
				"Analysis didn't fill op->src/dst at 0x%llx.\n",
				c.ulonglong(op.addr),
			)
		}
	}

	offset: Stack_Addr
	if is_sp {
		if sp == STACK_ADDR_INVALID ||
		   (sp > 0 && addend > max(i64) - sp) ||
		   (sp < 0 && addend < min(i64) - sp) {
			return
		}
		// Other paths may have changed fcn.stack since this block was analyzed.
		offset = addend + sp
	} else {
		offset = addend - fcn.bp_off
	}
	// The return address, which is at 0, is not a variable.
	if offset == min(i64) || offset == STACK_ADDR_INVALID || offset == 0 {
		return
	}

	access_type: c.int = VAR_ACCESS_TYPE_WRITE if op.direction == OP_DIR_WRITE else VAR_ACCESS_TYPE_READ
	var := rz_analysis_function_get_stack_var_at(fcn, offset)
	if var == nil {
		type: ^types.Type
		type_name: cstring
		is_arg := !is_negative && var_is_stack_arg(fcn, offset)
		if is_arg {
			type, type_name = find_typed_stack_arg(analysis, fcn, offset)
		}
		buffer: [32]u8
		name := type_name
		if name == nil {
			prefix: cstring = ARG_PREFIX if is_arg else VAR_PREFIX
			util.snprintf(raw_data(&buffer), len(buffer), "%s_%llxh", prefix, c.ulonglong(abs(offset)))
			name = cstring(raw_data(&buffer))
		}
		width := operand.width
		if width == 0 {
			width = c.int(rz_analysis_guessed_mem_access_width(analysis))
		}
		storage := var_storage_stack(offset)
		var = rz_analysis_function_set_var(fcn, &storage, type, width, name)
	}
	if var != nil {
		rz_analysis_var_set_access(var, reg, op.addr, access_type, addend)
	}
}

// Creates variables for the accesses of op to the stack. sp is the value of the
// stack pointer before op in the context of fcn.
@(export)
rz_analysis_extract_vars :: proc "c" (
	analysis: ^Analysis,
	fcn: ^Analysis_Function,
	op: ^Analysis_Op,
	sp: Stack_Addr,
) {
	if !util.precondition(analysis != nil && fcn != nil && op != nil) {
		return
	}
	bp_name := regs.rz_reg_get_name(analysis.reg, REG_ROLE_BP)
	sp_name := regs.rz_reg_get_name(analysis.reg, REG_ROLE_SP)
	if bp_name != nil && fcn.bp_frame {
		extract_stack_var(analysis, fcn, op, bp_name, false, false, sp)
		extract_stack_var(analysis, fcn, op, bp_name, true, false, sp)
	}
	if sp_name != nil {
		extract_stack_var(analysis, fcn, op, sp_name, false, true, sp)
	}
}

// Returns the name of the register of value. A register of 32 bits stands for the
// one of 64 bits that contains it.
@(private = "file")
reg_name :: proc "contextless" (analysis: ^Analysis, value: ^Analysis_Value) -> cstring {
	if value == nil || value.reg == nil || value.reg.name == nil {
		return nil
	}
	if analysis.bits == 64 {
		item := regs.rz_reg_get(analysis.reg, value.reg.name, -1)
		if item != nil && item.size == 32 {
			return regs.rz_reg_32_to_64(analysis.reg, value.reg.name)
		}
	}
	return value.reg.name
}

// An instruction with the names of the registers in its operands.
@(private = "file")
Reg_Use :: struct {
	op:          ^Analysis_Op,
	src:         [3]cstring,
	dst:         cstring,
	// Whether arithmetic instructions overwrite dst without reading it.
	writes_only: bool,
}

@(private = "file")
is_source :: proc "contextless" (use: ^Reg_Use, reg: cstring) -> bool {
	return is_same(use.src[0], reg) || is_same(use.src[1], reg) || is_same(use.src[2], reg)
}

@(private = "file")
is_used :: proc "contextless" (use: ^Reg_Use, reg: cstring) -> bool {
	return is_source(use, reg) || is_same(use.dst, reg)
}

@(private = "file")
is_arithmetic :: proc "contextless" (type: u32) -> bool {
	switch type {
	case OP_TYPE_ADD,
	     OP_TYPE_SUB,
	     OP_TYPE_MUL,
	     OP_TYPE_DIV,
	     OP_TYPE_SHR,
	     OP_TYPE_SHL,
	     OP_TYPE_SAL,
	     OP_TYPE_SAR,
	     OP_TYPE_OR,
	     OP_TYPE_AND,
	     OP_TYPE_XOR,
	     OP_TYPE_NOR,
	     OP_TYPE_NOT,
	     OP_TYPE_ROR,
	     OP_TYPE_ROL,
	     OP_TYPE_CAST:
		return true
	}
	return false
}

@(private = "file")
is_writing_only :: proc "contextless" (arch: cstring) -> bool {
	return(
		arch != nil &&
		bool(
			util.rz_str_startswith(arch, "arm") ||
			util.rz_str_startswith(arch, "mips") ||
			util.rz_str_startswith(arch, "ppc") ||
			util.rz_str_startswith(arch, "riscv"),
		) \
	)
}

// Whether the instruction needs the value that reg had before.
@(private = "file")
is_read :: proc "contextless" (use: ^Reg_Use, reg: cstring) -> bool {
	op := use.op
	switch op.type {
	case OP_TYPE_POP:
		return false
	case OP_TYPE_MOV:
		return is_source(use, reg) || (is_same(use.dst, reg) && op.dst.memref != 0)
	case OP_TYPE_CMOV:
		return !is_same(use.dst, reg) && is_source(use, reg)
	case OP_TYPE_LEA, OP_TYPE_LOAD:
		return is_source(use, reg)
	case OP_TYPE_XOR:
		// Sets the register to 0.
		if is_same(use.src[0], use.dst) && op.src[0].memref == 0 && op.dst.memref == 0 {
			return false
		}
	}
	if use.writes_only && is_arithmetic(op.type) {
		return is_source(use, reg)
	}
	return is_used(use, reg)
}

@(private = "file")
count_reg_args :: proc "contextless" (fcn: ^Analysis_Function) -> (count: c.int) {
	for element in util.pointers(&fcn.vars) {
		var := (^Analysis_Var)(element)
		if var.storage.type == .Reg && rz_analysis_var_is_arg(var) {
			count += 1
		}
	}
	return
}

@(private = "file")
set_reg_var :: proc "contextless" (
	fcn: ^Analysis_Function,
	reg: cstring,
	type: ^types.Type,
	size: c.int,
	name: cstring,
) -> ^Analysis_Var {
	storage := var_storage_reg(reg)
	return rz_analysis_function_set_var(fcn, &storage, type, size, name)
}

// The function that an instruction calls. Its name is the one in the database of
// types and may be nil, like the function.
@(private = "file")
Callee :: struct {
	name:      cstring,
	fcn:       ^Analysis_Function,
	arg_count: c.int,
}

@(private = "file")
find_callee :: proc "contextless" (
	analysis: ^Analysis,
	op: ^Analysis_Op,
	cc: cstring,
	max_count: c.int,
) -> (
	callee: Callee,
) {
	typedb := analysis.typedb
	addr := u64(op.ptr) if op.jump == max(u64) else op.jump
	fcn := rz_analysis_get_function_at(analysis, addr)
	if fcn == nil {
		// There are no flags without a core.
		if analysis.flb.flag == nil {
			return
		}
		item := flag.rz_flag_get_by_spaces(analysis.flb.flag, addr, cstring("imports"), cstring(nil))
		if item == nil {
			return
		}
		callee.name = rz_analysis_function_name_guess(typedb, item.name)
		if callee.name != nil && is_same(cc, rz_analysis_cc_func(analysis, callee.name)) {
			callee.arg_count = min(max_count, types.rz_type_func_args_count(typedb, callee.name))
		}
		return
	}
	if fcn.is_variadic || !is_same(cc, fcn.cc) {
		return
	}
	callee.fcn = fcn
	callee.name = rz_analysis_function_name_guess(typedb, fcn.name)
	if callee.name != nil {
		callee.arg_count = min(max_count, types.rz_type_func_args_count(typedb, callee.name))
	}
	if callee.arg_count == 0 {
		callee.arg_count = min(max_count, count_reg_args(fcn))
	}
	return
}

@(private = "file")
find_reg_arg :: proc "contextless" (fcn: ^Analysis_Function, index: c.int) -> ^Analysis_Var {
	if fcn == nil {
		return nil
	}
	for element in util.pointers(&fcn.vars) {
		var := (^Analysis_Var)(element)
		if var.storage.type == .Reg && rz_analysis_var_get_argnum(var) == index {
			return var
		}
	}
	return nil
}

// Returns the argument according to the database of types.
@(private = "file")
find_typed_arg :: proc "contextless" (
	analysis: ^Analysis,
	fcn_name: cstring,
	index: c.int,
) -> (
	type: ^types.Type,
	name: cstring,
) {
	typedb := analysis.typedb
	known_name := rz_analysis_function_name_guess(typedb, fcn_name)
	if known_name == nil {
		return
	}
	defer util.free(rawptr(known_name))
	if index < types.rz_type_func_args_count(typedb, known_name) {
		type = types.rz_type_func_args_type(typedb, known_name, index)
		name = types.rz_type_func_args_name(typedb, known_name, index)
	}
	return
}

// "arg1" for the index 0.
@(private = "file")
default_arg_name :: proc "contextless" (buffer: ^[32]u8, index: c.int) -> cstring {
	util.snprintf(raw_data(buffer), len(buffer), "arg%d", index + 1)
	return cstring(raw_data(buffer))
}

// Registers which fcn did not touch before a call are passed on to the callee.
@(private = "file")
extract_forwarded_args :: proc "contextless" (
	analysis: ^Analysis,
	op: ^Analysis_Op,
	fcn: ^Analysis_Function,
	size, max_count: c.int,
	reg_set: [^]c.int,
	count: ^c.int,
) {
	typedb := analysis.typedb
	callee := find_callee(analysis, op, fcn.cc, max_count)
	defer util.free(rawptr(callee.name))
	for i in 0 ..< callee.arg_count {
		if reg_set[i] != REG_UNSEEN {
			continue
		}
		reg := rz_analysis_cc_arg(analysis, fcn.cc, i)
		if reg == nil {
			continue
		}
		type, name := find_typed_arg(analysis, fcn.name, i)
		if name == nil && callee.name != nil {
			type = types.rz_type_func_args_type(typedb, callee.name, i)
			name = types.rz_type_func_args_name(typedb, callee.name, i)
		}
		// The variable of the callee is the one of fcn in a recursive function.
		name_copy: cstring
		if name != nil {
			reg_set[i] = REG_IS_ARG
		} else if arg := find_reg_arg(callee.fcn, i); arg != nil {
			type = arg.type
			name_copy = util.rz_str_dup(arg.name)
			name = name_copy
		}
		buffer: [32]u8
		if name == nil {
			name = default_arg_name(&buffer, i)
		}
		set_reg_var(fcn, reg, type, size, name)
		count^ += 1
		util.free(rawptr(name_copy))
	}
}

// Creates a variable for a register like the one of self, which is not in the
// list of arguments.
@(private = "file")
extract_special_arg :: proc "contextless" (
	analysis: ^Analysis,
	op: ^Analysis_Op,
	fcn: ^Analysis_Function,
	reg: cstring,
	size: c.int,
	name: cstring,
	count: ^c.int,
) {
	if var := set_reg_var(fcn, reg, nil, size, name); var != nil {
		rz_analysis_var_set_access(var, reg, op.addr, VAR_ACCESS_TYPE_READ, 0)
	}
	rz_meta_set_string(analysis, .Vartype, op.addr, name)
	count^ += 1
}

// Creates variables for the argument registers of fcn whose value op uses.
//
// reg_set and count are the state for all instructions of a function, and zero
// before the first one. reg_set has an element for each argument of the calling
// convention, followed by the ones for the registers of self and error.
@(export)
rz_analysis_extract_rarg :: proc "c" (
	analysis: ^Analysis,
	op: ^Analysis_Op,
	fcn: ^Analysis_Function,
	reg_set: [^]c.int,
	count: ^c.int,
) {
	if !util.precondition(analysis != nil && op != nil && fcn != nil) {
		return
	}
	if fcn.cc == nil {
		when BUILD_DEBUG {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Debug,
				nil,
				"No calling convention for function '%s' to extract register arguments\n",
				fcn.name,
			)
		}
		return
	}
	size := (fcn.bits if fcn.bits != 0 else analysis.bits) / 8
	max_count := rz_analysis_cc_max_arg(analysis, fcn.cc)
	if max_count == 0 || count^ >= max_count {
		return
	}
	switch op.type & OP_TYPE_MASK {
	case OP_TYPE_CALL, OP_TYPE_UCALL:
		extract_forwarded_args(analysis, op, fcn, size, max_count, reg_set, count)
		return
	}

	use := Reg_Use {
		op          = op,
		src         = {reg_name(analysis, op.src[0]), reg_name(analysis, op.src[1]), reg_name(analysis, op.src[2])},
		dst         = reg_name(analysis, op.dst),
		writes_only = is_writing_only(analysis.cur.arch),
	}
	for i in 0 ..< max_count {
		reg := rz_analysis_cc_arg(analysis, fcn.cc, i)
		if reg == nil || !is_used(&use, reg) {
			continue
		}
		if reg_set[i] == REG_CLOBBERED || !is_read(&use, reg) {
			reg_set[i] = REG_CLOBBERED
			continue
		}
		var: ^Analysis_Var
		if reg_set[i] == REG_IS_ARG {
			var = rz_analysis_function_get_reg_var_at(fcn, reg)
		} else {
			type, name := find_typed_arg(analysis, fcn.name, i)
			buffer: [32]u8
			if name == nil {
				name = default_arg_name(&buffer, i)
			}
			var = set_reg_var(fcn, reg, type, size, name)
			count^ += 1
		}
		reg_set[i] = REG_IS_ARG
		if var != nil {
			rz_analysis_var_set_access(var, reg, op.addr, VAR_ACCESS_TYPE_READ, 0)
			rz_meta_set_string(analysis, .Vartype, op.addr, var.name)
		}
	}

	special := max_count
	if self := rz_analysis_cc_self(analysis, fcn.cc); self != nil {
		if is_used(&use, self) {
			if reg_set[special] != REG_CLOBBERED && is_read(&use, self) {
				extract_special_arg(analysis, op, fcn, self, size, "self", count)
			} else {
				reg_set[special] = REG_CLOBBERED
			}
		}
		special += 1
	}
	if error := rz_analysis_cc_error(analysis, fcn.cc); error != nil {
		if reg_set[special] == REG_UNSEEN && is_same(use.dst, error) {
			extract_special_arg(analysis, op, fcn, error, size, "error", count)
			reg_set[special] = REG_CLOBBERED
		}
	}
}
