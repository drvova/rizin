// SPDX-FileCopyrightText: 2021 Heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The registers and the memory which an instruction reads and writes, for the
// traces of ESIL and RzIL.
package rz_arch

import "core:c"
import util "rz:util/odin"

// Counterpart of rz_pvector_push(), which is an inline function.
il_push_pointer :: proc "contextless" (vector: ^util.Pointer_Vector, pointer: rawptr) -> c.bool {
	element := pointer
	return util.rz_vector_push(&vector.v, &element) != nil
}

@(private = "file")
destroy_instruction_trace :: proc "contextless" (instruction: ^IL_Trace_Instruction) {
	util.rz_pvector_free(instruction.write_reg_ops)
	util.rz_pvector_free(instruction.read_reg_ops)
	util.rz_pvector_free(instruction.write_mem_ops)
	util.rz_pvector_free(instruction.read_mem_ops)
	util.free(instruction)
}

@(export)
rz_analysis_il_trace_instruction_new :: proc "c" (addr: u64) -> ^IL_Trace_Instruction {
	instruction := (^IL_Trace_Instruction)(util.calloc(1, size_of(IL_Trace_Instruction)))
	if instruction == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot create instruction trace\n")
		return nil
	}
	instruction.addr = addr
	instruction.read_mem_ops = util.rz_pvector_new(util.free)
	instruction.read_reg_ops = util.rz_pvector_new(util.free)
	instruction.write_mem_ops = util.rz_pvector_new(util.free)
	instruction.write_reg_ops = util.rz_pvector_new(util.free)
	if instruction.read_reg_ops == nil ||
	   instruction.read_mem_ops == nil ||
	   instruction.write_reg_ops == nil ||
	   instruction.write_mem_ops == nil {
		destroy_instruction_trace(instruction)
		return nil
	}
	return instruction
}

@(export)
rz_analysis_il_trace_instruction_free :: proc "c" (instruction: ^IL_Trace_Instruction) {
	if instruction != nil {
		destroy_instruction_trace(instruction)
	}
}

// Takes the ownership of mem on success. Returns false if the instruction
// already has such an access to the same address.
@(export)
rz_analysis_il_trace_add_mem :: proc "c" (trace: ^IL_Trace_Instruction, mem: ^IL_Trace_Mem_Op) -> c.bool {
	if trace == nil || mem == nil {
		return false
	}
	if rz_analysis_il_mem_trace_contains(trace, mem.addr, mem.behavior) {
		return false
	}
	switch mem.behavior {
	case .Write:
		trace.stats |= u32(IL_Trace_Ins_Op.Mem_W)
		return il_push_pointer(trace.write_mem_ops, mem)
	case .Read:
		trace.stats |= u32(IL_Trace_Ins_Op.Mem_R)
		return il_push_pointer(trace.read_mem_ops, mem)
	}
	util.warn_if_reached()
	return false
}

// Takes the ownership of reg on success. Returns false if the instruction
// already has such an access to the same register.
@(export)
rz_analysis_il_trace_add_reg :: proc "c" (trace: ^IL_Trace_Instruction, reg: ^IL_Trace_Reg_Op) -> c.bool {
	if trace == nil || reg == nil {
		return false
	}
	if rz_analysis_il_reg_trace_contains(trace, reg.reg_name, reg.behavior) {
		return false
	}
	switch reg.behavior {
	case .Write:
		trace.stats |= u32(IL_Trace_Ins_Op.Reg_W)
		return il_push_pointer(trace.write_reg_ops, reg)
	case .Read:
		trace.stats |= u32(IL_Trace_Ins_Op.Reg_R)
		return il_push_pointer(trace.read_reg_ops, reg)
	}
	util.warn_if_reached()
	return false
}

@(export)
rz_analysis_il_get_mem_op_trace :: proc "c" (
	trace: ^IL_Trace_Instruction,
	addr: u64,
	op_type: IL_Trace_Op_Type,
) -> ^IL_Trace_Mem_Op {
	if trace == nil {
		return nil
	}
	accesses: ^util.Pointer_Vector
	switch op_type {
	case .Write:
		accesses = trace.write_mem_ops
	case .Read:
		accesses = trace.read_mem_ops
	case:
		util.warn_if_reached()
		return nil
	}
	for pointer in util.pointers(accesses) {
		access := (^IL_Trace_Mem_Op)(pointer)
		if access.addr == addr {
			return access
		}
	}
	return nil
}

@(export)
rz_analysis_il_get_reg_op_trace :: proc "c" (
	trace: ^IL_Trace_Instruction,
	name: cstring,
	op_type: IL_Trace_Op_Type,
) -> ^IL_Trace_Reg_Op {
	if trace == nil || name == nil {
		return nil
	}
	accesses: ^util.Pointer_Vector
	switch op_type {
	case .Write:
		accesses = trace.write_reg_ops
	case .Read:
		accesses = trace.read_reg_ops
	case:
		util.warn_if_reached()
		return nil
	}
	for pointer in util.pointers(accesses) {
		access := (^IL_Trace_Reg_Op)(pointer)
		if util.strcmp(access.reg_name, name) == 0 {
			return access
		}
	}
	return nil
}

@(export)
rz_analysis_il_mem_trace_contains :: proc "c" (
	trace: ^IL_Trace_Instruction,
	addr: u64,
	op_type: IL_Trace_Op_Type,
) -> c.bool {
	return rz_analysis_il_get_mem_op_trace(trace, addr, op_type) != nil
}

@(export)
rz_analysis_il_reg_trace_contains :: proc "c" (
	trace: ^IL_Trace_Instruction,
	name: cstring,
	op_type: IL_Trace_Op_Type,
) -> c.bool {
	return rz_analysis_il_get_reg_op_trace(trace, name, op_type) != nil
}
