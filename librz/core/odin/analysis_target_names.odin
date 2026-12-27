// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Names and renames what the instruction at an address uses.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// What an instruction uses. The address is max(u64) for none.
@(private = "file")
Named_Target :: struct {
	op_addr:  u64,
	variable: ^arch.Analysis_Var,
	addr:     u64,
}

@(private = "file")
target_at :: proc "contextless" (core: ^Core, addr: u64) -> (target: Named_Target, ok: bool) {
	buffer: [128]u8
	if !io.rz_io_read_at_mapped(core.io, addr, &buffer[0], len(buffer)) {
		return
	}
	op: arch.Analysis_Op
	arch.rz_analysis_op_init(&op)
	arch.rz_analysis_op(
		core.analysis,
		&op,
		addr,
		&buffer[0],
		len(buffer),
		arch.OP_MASK_BASIC,
	)
	target.op_addr = op.addr
	target.variable = arch.rz_analysis_get_used_function_var(core.analysis, op.addr)
	target.addr = op.jump if op.jump != max(u64) else u64(op.ptr)
	arch.rz_analysis_op_fini(&op)
	return target, true
}

@(export)
rz_core_analysis_name_type_to_str :: proc "c" (typ: Analysis_Name_Type) -> cstring {
	switch typ {
	case .Var:
		return "var"
	case .Function:
		return "function"
	case .Flag:
		return "flag"
	case .Address:
		return "address"
	}
	util.warn_if_reached()
	return nil
}

@(export)
rz_core_analysis_name_free :: proc "c" (p: ^Analysis_Name) {
	if p == nil {
		return
	}
	util.free(rawptr(p.name))
	util.free(rawptr(p.realname))
	util.free(p)
}

// Renames the variable, function or flag which the instruction at the address uses. A new flag
// is set if the target has no name.
@(export)
rz_core_analysis_rename :: proc "c" (core: ^Core, name: cstring, addr: u64) -> c.bool {
	if !util.precondition(core != nil && core.analysis != nil && !util.str_is_empty(name)) {
		return false
	}
	target := target_at(core, addr) or_return
	if target.variable != nil {
		return arch.rz_analysis_var_rename(target.variable, name, true)
	}
	if target.addr == max(u64) {
		return false
	}
	if arch.rz_analysis_get_function_at(core.analysis, target.addr) != nil {
		return rz_core_analysis_function_rename(core, target.addr, name)
	}
	if item := flag.rz_flag_get_i(core.flags, target.addr); item != nil {
		return flag.rz_flag_rename(core.flags, item, name) != 0
	}
	return flag.rz_flag_set(core.flags, name, target.addr, 1) != nil
}

// Describes the variable, function, flag or address which the instruction at the address uses,
// or returns nil.
@(export)
rz_core_analysis_name :: proc "c" (core: ^Core, addr: u64) -> ^Analysis_Name {
	if !util.precondition(core != nil && core.analysis != nil) {
		return nil
	}
	target, ok := target_at(core, addr)
	if !ok || (target.variable == nil && target.addr == max(u64)) {
		return nil
	}
	name := (^Analysis_Name)(util.calloc(1, size_of(Analysis_Name)))
	if name == nil {
		return nil
	}
	name.offset = target.addr
	if target.variable != nil {
		name.type = .Var
		name.name = util.rz_str_dup(target.variable.name)
		name.offset = target.op_addr
	} else if fcn := arch.rz_analysis_get_function_at(core.analysis, target.addr); fcn != nil {
		name.type = .Function
		name.name = util.rz_str_dup(fcn.name)
	} else if item := flag.rz_flag_get_i(core.flags, target.addr); item != nil {
		name.type = .Flag
		name.name = util.rz_str_dup(item.name)
		name.realname = util.rz_str_dup(item.realname)
	} else {
		name.type = .Address
	}
	return name
}
