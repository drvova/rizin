// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2010-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2010-2020 oddcoder <ahmedsoliman@oddcoder.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The instructions which use variables. Each variable has a vector of its
// accesses, sorted by their offset in the function, and Analysis_Function.inst_vars
// has the variables of each offset.
package rz_arch

import "core:c"
import regs "rz:reg/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_analysis_get_functions_in :: proc(analysis: ^Analysis, addr: u64) -> ^util.List ---
	rz_analysis_fcn_bbget_in :: proc(analysis: ^Analysis, fcn: ^Analysis_Function, addr: u64) -> ^Analysis_Block ---
	rz_analysis_block_get_sp_at :: proc(block: ^Analysis_Block, addr: u64) -> Stack_Addr ---
}

// Mirrors RZ_REG_NAME_SP and RZ_REG_NAME_BP.
@(private = "file")
REG_ROLE_SP :: 1
@(private = "file")
REG_ROLE_BP :: 3

@(private = "file")
accesses_of :: #force_inline proc "contextless" (var: ^Analysis_Var) -> []Analysis_Var_Access {
	return ([^]Analysis_Var_Access)(var.accesses.a)[:var.accesses.len]
}

// Returns the index of the first access at or after offset.
@(private = "file")
find_access :: proc "contextless" (var: ^Analysis_Var, offset: i64) -> (index: int, found: bool) {
	accesses := accesses_of(var)
	low, high := 0, len(accesses)
	for low < high {
		middle := low + (high - low) / 2
		// Offsets are relative to the function, so the difference may wrap around.
		if offset - accesses[middle].offset > 0 {
			low = middle + 1
		} else {
			high = middle
		}
	}
	return low, low < len(accesses) && accesses[low].offset == offset
}

@(private = "file")
vars_at_offset :: #force_inline proc "contextless" (fcn: ^Analysis_Function, offset: i64) -> ^util.Pointer_Vector {
	return (^util.Pointer_Vector)(util.ht_up_find(fcn.inst_vars, u64(offset), nil))
}

// Returns the variables used by the instruction at addr, or nil.
@(export)
rz_analysis_function_get_vars_used_at :: proc "c" (fcn: ^Analysis_Function, addr: u64) -> ^util.Pointer_Vector {
	if !util.precondition(fcn != nil) {
		return nil
	}
	return vars_at_offset(fcn, i64(addr - fcn.addr))
}

// Deprecated, because several functions may use variables at addr.
@(export)
rz_analysis_get_used_function_var :: proc "c" (analysis: ^Analysis, addr: u64) -> ^Analysis_Var {
	fcns := rz_analysis_get_functions_in(analysis, addr)
	if fcns == nil {
		return nil
	}
	defer util.rz_list_free(fcns)
	for node := fcns.head; node != nil; node = node.next {
		used := rz_analysis_function_get_vars_used_at((^Analysis_Function)(node.val), addr)
		if used != nil && used.v.len != 0 {
			return (^Analysis_Var)(util.pointers(used)[0])
		}
	}
	return nil
}

// Returns another variable which is written by an instruction that reads var.
@(export)
rz_analysis_var_get_dst_var :: proc "c" (var: ^Analysis_Var) -> ^Analysis_Var {
	if !util.precondition(var != nil) {
		return nil
	}
	for access in accesses_of(var) {
		if access.type & VAR_ACCESS_TYPE_READ == 0 {
			continue
		}
		used := vars_at_offset(var.fcn, access.offset)
		if used == nil {
			continue
		}
		for element in util.pointers(used) {
			other := (^Analysis_Var)(element)
			if other == var {
				continue
			}
			other_access := rz_analysis_var_get_access_at(other, var.fcn.addr + u64(access.offset))
			if other_access != nil && other_access.type & VAR_ACCESS_TYPE_WRITE != 0 {
				return other
			}
		}
	}
	return nil
}

// Records that the instruction at addr accesses the variable as reg + reg_addend.
// type is added to the VAR_ACCESS_TYPE_* flags of an existing access.
@(export)
rz_analysis_var_set_access :: proc "c" (
	var: ^Analysis_Var,
	reg: cstring,
	addr: u64,
	type: c.int,
	reg_addend: i64,
) {
	if !util.precondition(var != nil) {
		return
	}
	fcn := var.fcn
	offset := i64(addr - fcn.addr)
	index, found := find_access(var, offset)
	if !found {
		access := Analysis_Var_Access {
			offset = offset,
		}
		if util.rz_vector_insert(&var.accesses, c.size_t(index), &access) == nil {
			return
		}
	}
	access := &accesses_of(var)[index]
	access.type |= u8(type)
	access.reg_addend = reg_addend
	access.reg = util.rz_str_constpool_get(&fcn.analysis.constpool, reg)

	users := vars_at_offset(fcn, offset)
	if users == nil {
		users = util.rz_pvector_new(nil)
		if users == nil {
			return
		}
		util.ht_up_insert(fcn.inst_vars, u64(offset), users)
	}
	if util.rz_pvector_contains(users, var) == nil {
		element := var
		util.rz_vector_push(&users.v, &element)
	}
}

@(export)
rz_analysis_var_remove_access_at :: proc "c" (var: ^Analysis_Var, addr: u64) {
	if !util.precondition(var != nil) {
		return
	}
	offset := i64(addr - var.fcn.addr)
	index, found := find_access(var, offset)
	if !found {
		return
	}
	util.rz_vector_remove_at(&var.accesses, c.size_t(index), nil)
	util.rz_pvector_remove_data(vars_at_offset(var.fcn, offset), var)
}

@(export)
rz_analysis_var_clear_accesses :: proc "c" (var: ^Analysis_Var) {
	if !util.precondition(var != nil) {
		return
	}
	if fcn := var.fcn; fcn != nil && fcn.inst_vars != nil {
		for access in accesses_of(var) {
			if users := vars_at_offset(fcn, access.offset); users != nil {
				util.rz_pvector_remove_data(users, var)
			}
		}
	}
	util.rz_vector_clear(&var.accesses)
}

@(export)
rz_analysis_var_get_access_at :: proc "c" (var: ^Analysis_Var, addr: u64) -> ^Analysis_Var_Access {
	if !util.precondition(var != nil) {
		return nil
	}
	index, found := find_access(var, i64(addr - var.fcn.addr))
	return &accesses_of(var)[index] if found else nil
}

// Returns the variable whose recorded access at addr is reg + reg_addend, which
// always points to its start.
@(private = "file")
find_by_access :: proc "contextless" (
	fcn: ^Analysis_Function,
	addr: u64,
	reg: cstring,
	reg_addend: i64,
) -> ^Analysis_Var {
	users := rz_analysis_function_get_vars_used_at(fcn, addr)
	if users == nil {
		return nil
	}
	for element in util.pointers(users) {
		var := (^Analysis_Var)(element)
		access := rz_analysis_var_get_access_at(var, addr)
		if access != nil && access.reg_addend == reg_addend && util.strcmp(access.reg, reg) == 0 {
			return var
		}
	}
	return nil
}

// Returns the variable which reg + reg_addend at addr points into, according to
// the tracked stack pointer.
@(private = "file")
find_by_stack :: proc "contextless" (
	fcn: ^Analysis_Function,
	addr: u64,
	reg: cstring,
	reg_addend: i64,
) -> (
	var: ^Analysis_Var,
	offset: u64,
) {
	analysis := fcn.analysis
	sp := regs.rz_reg_get_name(analysis.reg, REG_ROLE_SP)
	bp := regs.rz_reg_get_name(analysis.reg, REG_ROLE_BP)
	stack_addr: Stack_Addr
	if sp != nil && util.rz_str_casecmp(sp, reg) == 0 {
		block := rz_analysis_fcn_bbget_in(analysis, fcn, addr)
		if block == nil {
			return nil, 0
		}
		stack_addr = rz_analysis_block_get_sp_at(block, addr)
		if stack_addr == STACK_ADDR_INVALID {
			return nil, 0
		}
		stack_addr += reg_addend
	} else if fcn.bp_frame && bp != nil && util.rz_str_casecmp(bp, reg) == 0 {
		stack_addr = reg_addend - fcn.bp_off
	} else {
		return nil, 0
	}
	var = rz_analysis_function_get_stack_var_in(fcn, stack_addr)
	if var == nil {
		return nil, 0
	}
	offset = u64(stack_addr) - u64(var.storage.stack_off)
	// The nearest variable may end before this address. In particular, a saved
	// register above a local buffer is not a field of that buffer.
	size := rz_analysis_var_size(analysis, var)
	if offset != 0 && offset >= size / 8 + u64(size % 8 != 0) {
		return nil, 0
	}
	return var, offset
}

// Describes the address reg + reg_addend at the instruction at addr in terms of
// variables:
// "myvar" if it is the start of myvar,
// "myvar.member" if it is the start of a member of myvar,
// "myvar + 0x4" if it is somewhere else inside of myvar,
// nil if there is no variable.
@(export)
rz_analysis_function_var_expr_for_reg_access_at :: proc "c" (
	fcn: ^Analysis_Function,
	addr: u64,
	reg: cstring,
	reg_addend: i64,
) -> cstring {
	if !util.precondition(fcn != nil && reg != nil) {
		return nil
	}
	// The recorded accesses come first, because the ones which ESIL found may
	// use registers which are not related to the stack here.
	offset: u64
	var := find_by_access(fcn, addr, reg, reg_addend)
	if var == nil {
		var, offset = find_by_stack(fcn, addr, reg, reg_addend)
	}
	if var == nil {
		return nil
	}
	paths := types.rz_type_path_by_offset(fcn.analysis.typedb, var.type, offset, 1)
	defer util.rz_list_free(paths)
	if paths != nil && paths.head != nil {
		return util.rz_str_newf("%s%s", var.name, (^types.Type_Path)(paths.head.val).path)
	}
	if offset != 0 {
		return util.rz_str_newf("%s + 0x%llx", var.name, c.ulonglong(offset))
	}
	return util.rz_str_dup(var.name)
}
