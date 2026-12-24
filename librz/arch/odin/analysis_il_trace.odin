// SPDX-FileCopyrightText: 2021 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The trace of an RzIL VM. Nothing records instructions in it yet.
package rz_arch

import "core:c"
import regs "rz:reg/odin"
import util "rz:util/odin"

release_change_vector :: proc "c" (vector: rawptr) {
	util.rz_vector_free((^util.Vector)(vector))
}

release_instruction_trace :: proc "c" (instruction: rawptr) {
	rz_analysis_il_trace_instruction_free((^IL_Trace_Instruction)(instruction))
}

// Copies the contents of all registers. Returns false if there is not enough
// memory, with nil for the arenas which are missing.
copy_register_arenas :: proc "contextless" (copies: ^[regs.TYPE_COUNT]^regs.Arena, reg: ^regs.Reg) -> bool {
	for &copied, i in copies {
		original := reg.sets[i].arena
		copied = regs.rz_reg_arena_new(c.size_t(original.size))
		if copied == nil {
			return false
		}
		if copied.bytes != nil && original.bytes != nil && copied.size > 0 {
			copy(copied.bytes[:copied.size], original.bytes[:copied.size])
		}
	}
	return true
}

// Prepares a trace of the current values of the registers.
@(export)
rz_analysis_il_trace_new :: proc "c" (analysis: ^Analysis, rzil: ^Analysis_IL_VM) -> ^Analysis_IL_Trace {
	if !util.precondition(rzil != nil) {
		return nil
	}
	trace := (^Analysis_IL_Trace)(util.calloc(1, size_of(Analysis_IL_Trace)))
	if trace == nil {
		return nil
	}
	trace.registers = util.ht_up_new(nil, release_change_vector)
	trace.memory = util.ht_up_new(nil, release_change_vector)
	trace.instructions = util.rz_pvector_new(release_instruction_trace)
	switch {
	case trace.registers == nil:
		util.rz_log(#procedure, #file, #line, .Error, nil, "rzil: Cannot allocate hasmap for trace registers\n")
	case trace.memory == nil:
		util.rz_log(#procedure, #file, #line, .Error, nil, "rzil: Cannot allocate hasmap for trace memory\n")
	case trace.instructions == nil:
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"rzil: Cannot allocate vector for trace instructions\n",
		)
	case !copy_register_arenas(&trace.arena, analysis.reg):
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"rzil: Cannot allocate register arena for trace\n",
		)
	case:
		return trace
	}
	rz_analysis_il_trace_free(trace)
	return nil
}

@(export)
rz_analysis_il_trace_free :: proc "c" (trace: ^Analysis_IL_Trace) {
	if trace == nil {
		return
	}
	util.ht_up_free(trace.registers)
	util.ht_up_free(trace.memory)
	for arena in trace.arena {
		regs.rz_reg_arena_free(arena)
	}
	util.rz_pvector_free(trace.instructions)
	util.free(trace)
}

// Does nothing in the C version either.
@(export)
rz_analysis_il_trace_op :: proc "c" (analysis: ^Analysis, rzil: ^Analysis_IL_VM, op: Analysis_Lifted_IL_Op) {
}
