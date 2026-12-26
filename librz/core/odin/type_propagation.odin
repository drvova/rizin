// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 oddcoder <ahmedsoliman@oddcoder.com>
// SPDX-FileCopyrightText: 2009-2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Types of the variables and operands which refer to global variables, found by emulation.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import debug "rz:debug/odin"
import io "rz:io/odin"
import regs "rz:reg/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file")
REGISTER_ANY :: c.int(regs.Register_Type.Any)

@(private = "file")
MIN_BUFFER_SIZE :: 64

// Sets the result register at a call to the value of the hint.
@(private = "file")
set_result_register :: proc "contextless" (analysis: ^arch.Analysis, at: u64) {
	hint := arch.rz_analysis_hint_get(analysis, at)
	function := arch.rz_analysis_get_fcn_in(analysis, at, 0)
	if hint != nil && function != nil && function.name != nil && hint.ret != max(u64) {
		convention := arch.rz_analysis_cc_func(analysis, function.name)
		name := arch.rz_analysis_cc_ret(analysis, convention)
		if name != nil {
			reg := arch.rz_analysis_get_reg(analysis)
			item := regs.rz_reg_get(reg, name, REGISTER_ANY)
			if item != nil {
				regs.rz_reg_set_value(reg, item, hint.ret)
			}
		}
	}
	arch.rz_analysis_hint_free(hint)
}

@(private = "file")
last_path :: proc "contextless" (paths: ^util.List) -> ^types.Type_Path_Tuple {
	return (^types.Type_Path_Tuple)(paths.tail.val) if paths != nil && paths.length > 0 else nil
}

// What an operand refers to: an address and a displacement from it.
@(private = "file")
Operand :: struct {
	addr:         u64,
	displacement: c.int,
}

@(private = "file")
set_offset_hint :: proc "contextless" (
	core: ^Core,
	op: ^arch.Analysis_Op,
	path: ^types.Type_Path_Tuple,
	operand: Operand,
	at: u64,
) {
	if path.root.kind != .Identifier {
		return
	}
	if operand.displacement > 0 {
		// Only if a member with an exactly matching offset exists
		paths := arch.rz_analysis_type_paths_by_address(core.analysis, operand.addr + u64(operand.displacement))
		match := last_path(paths)
		if match != nil {
			arch.rz_analysis_hint_set_offset(core.analysis, at, match.path.path)
		}
		util.rz_list_free(paths)
		return
	}
	if !arch.rz_analysis_op_ismemref(c.int(op.type)) {
		return
	}
	if operand.displacement == 0 {
		if path.path.path != nil {
			arch.rz_meta_set_string(core.analysis, .Vartype, at, path.path.path)
		}
		return
	}
	text := types.rz_type_as_string(arch.rz_analysis_get_type_db(core.analysis), path.root)
	if text != nil {
		arch.rz_meta_set_string(core.analysis, .Vartype, at, text)
		util.free(rawptr(text))
	}
}

// at is the address of the instruction. A variable is only changed if is_resolved is not set yet.
@(private = "file")
resolve_types :: proc "contextless" (
	core: ^Core,
	at: u64,
	op: ^arch.Analysis_Op,
	source, destination: Operand,
	is_resolved: ^bool,
) {
	variable := arch.rz_analysis_get_used_function_var(core.analysis, op.addr)
	source_paths := arch.rz_analysis_type_paths_by_address(core.analysis, source.addr)
	destination_paths := arch.rz_analysis_type_paths_by_address(core.analysis, destination.addr)
	member_paths := arch.rz_analysis_type_paths_by_address(core.analysis, source.addr + u64(source.displacement))

	member := last_path(member_paths)
	if member != nil && variable != nil && variable.storage.type == .Stack {
		// The variable gets the type and its name
		if !is_resolved^ {
			is_resolved^ = true
			arch.rz_analysis_var_set_type(variable, member.root, true)
			name := types.rz_type_identifier(member.root)
			if name != nil {
				arch.rz_analysis_var_rename(variable, name, false)
			}
			// Now it belongs to the variable
			member.root = nil
		}
	} else if source_path := last_path(source_paths); source_path != nil {
		set_offset_hint(core, op, source_path, source, at)
	} else if destination_path := last_path(destination_paths); destination_path != nil {
		set_offset_hint(core, op, destination_path, destination, at)
	}
	util.rz_list_free(source_paths)
	util.rz_list_free(destination_paths)
	util.rz_list_free(member_paths)
}

@(private = "file")
update_operand :: proc "contextless" (operand: ^Operand, value: ^arch.Analysis_Value, reg: ^regs.Reg) {
	has_register := value.reg != nil && value.reg.name != nil
	switch value.type {
	case .Reg:
		if has_register {
			operand.addr = regs.rz_reg_getv(reg, value.reg.name)
		}
		operand.displacement = 0
	case .Mem:
		if has_register {
			operand.addr = regs.rz_reg_getv(reg, value.reg.name)
			if value.regdelta != nil && value.regdelta.name != nil {
				operand.addr += regs.rz_reg_getv(reg, value.regdelta.name) * value.mul
			}
		}
		operand.displacement = c.int(value.base + u64(value.delta))
	case .Imm:
		operand.addr = u64(value.imm)
		operand.displacement = 0
	case .Unk:
	}
}

@(private = "file")
Emulation :: struct {
	core:            ^Core,
	reg:             ^regs.Reg,
	program_counter: ^regs.Item,
	buffer:          []u8,
	min_op_size:     int,
	max_op_size:     int,
	is_resolved:     bool,
}

// Returns false if the user stopped it.
@(private = "file")
propagate_in_block :: proc "contextless" (emulation: ^Emulation, block: ^arch.Analysis_Block) -> bool {
	core, reg := emulation.core, emulation.reg
	buffer := emulation.buffer
	at := block.addr
	end := block.addr + block.size
	regs.rz_reg_set_value(reg, emulation.program_counter, at)
	offset := 0
	for at < end {
		if util.rz_interrupt_is_breaked(core.intr) {
			return false
		}
		if at < block.addr {
			break
		}
		if offset >= len(buffer) - emulation.max_op_size {
			offset = 0
		}
		if offset == 0 {
			io.rz_io_read_at_mapped(core.io, at, raw_data(buffer), c.size_t(len(buffer)))
		}
		op: arch.Analysis_Op
		arch.rz_analysis_op_init(&op)
		size := arch.rz_analysis_op(
			core.analysis,
			&op,
			at,
			raw_data(buffer[offset:]),
			u64(len(buffer) - offset),
			arch.OP_MASK_VAL,
		)
		if size <= 0 {
			offset += emulation.min_op_size
			at += u64(emulation.min_op_size)
			arch.rz_analysis_op_fini(&op)
			continue
		}
		source := Operand{max(u64), -1}
		destination := Operand{max(u64), -1}
		for value in op.src[:3] {
			if value != nil {
				update_operand(&source, value, reg)
			}
		}
		if op.dst != nil {
			update_operand(&destination, op.dst, reg)
		}
		resolve_types(core, at, &op, source, destination, &emulation.is_resolved)
		if arch.rz_analysis_op_nonlinear(c.int(op.type)) {
			regs.rz_reg_set_value(reg, emulation.program_counter, at + u64(size))
			set_result_register(core.analysis, at)
		} else {
			rz_core_esil_step(core, max(u64), nil, nil, false)
		}
		arch.rz_analysis_op_fini(&op)
		offset += int(size)
		at += u64(size)
	}
	return true
}

@(export)
rz_core_global_vars_propagate_types :: proc "c" (core: ^Core, function: ^arch.Analysis_Function) {
	if !util.precondition(core != nil && core.analysis != nil && function != nil) {
		return
	}
	use_cache := config.rz_config_get_i(core.config, "io.cache") != 0
	follow := c.int(config.rz_config_get_i(core.config, "dbg.follow"))
	reg := arch.rz_analysis_get_reg(core.analysis)
	pc_name := regs.rz_reg_get_name(reg, debug.ROLE_PC)
	sp_name := regs.rz_reg_get_name(reg, debug.ROLE_SP)
	program_counter := regs.rz_reg_get(reg, pc_name, REGISTER_ANY) if pc_name != nil else nil
	if program_counter == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: cannot find program counter register in the current profile.\n",
		)
		return
	}

	esil := arch.rz_analysis_esil_new(arch.rz_analysis_get_esil_config(core.analysis))
	if esil == nil {
		return
	}
	arch.rz_analysis_esil_setup(esil, core.analysis, core)
	buffer_size := max(MIN_BUFFER_SIZE, int(core.blocksize))
	buffer := ([^]u8)(util.malloc(c.size_t(buffer_size)))
	if buffer == nil {
		arch.rz_analysis_esil_free(esil)
		return
	}
	emulation := Emulation {
		core            = core,
		reg             = reg,
		program_counter = program_counter,
		buffer          = buffer[:buffer_size],
		min_op_size     = max(1, int(arch.rz_analysis_archinfo(core.analysis, .Min_Op_Size))),
		max_op_size     = max(1, int(arch.rz_analysis_archinfo(core.analysis, .Max_Op_Size))),
	}
	regs.rz_reg_arena_push(reg)
	debug.rz_debug_reg_sync(core.dbg, REGISTER_ANY, 1)
	stack := regs.rz_reg_getv(reg, sp_name)
	if stack != 0 {
		// The value at the start of the function
		stack_pointer := regs.rz_reg_get(reg, sp_name, REGISTER_ANY)
		stack_size := rz_core_get_stacksz(core, function.addr, regs.rz_reg_getv(reg, pc_name))
		if stack_size > 0 {
			regs.rz_reg_arena_zero(reg, REGISTER_ANY)
			regs.rz_reg_set_value(reg, stack_pointer, stack + u64(stack_size))
		}
	} else {
		rz_core_analysis_esil_init_mem(core, nil, max(u64), max(u32))
	}
	config.rz_config_set_i(core.config, "io.cache", 1)
	config.rz_config_set_i(core.config, "dbg.follow", 0)
	offset := core.offset
	util.rz_interrupt_break_push(core.intr, nil, nil)

	// In the order of the addresses instead of the control flow
	util.rz_pvector_sort(function.bbs, bb_cmpaddr, nil)
	blocks := ([^]^arch.Analysis_Block)(function.bbs.v.a)[:function.bbs.v.len]
	for block in blocks {
		if !propagate_in_block(&emulation, block) {
			break
		}
	}

	// Drop the writes of the emulation
	io.rz_io_cache_reset(core.io, core.io.cached)
	config.rz_config_set_i(core.config, "io.cache", u64(use_cache))
	config.rz_config_set_i(core.config, "dbg.follow", u64(follow))
	if stack == 0 {
		rz_core_analysis_esil_init_mem_del(core, nil, max(u64), max(u32))
	}
	rz_core_seek(core, offset, true)
	arch.rz_analysis_esil_free(esil)
	regs.rz_reg_arena_pop(reg)
	rz_core_reg_update_flags(core)
	util.rz_interrupt_break_pop(core.intr)
	util.free(buffer)
}
