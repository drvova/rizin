// SPDX-FileCopyrightText: 2021 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Evaluation of code by the VM. The theory_*.odin files have the handlers of the
// single opcodes. A handler is only called by eval_pure() and eval_effect(),
// which check its arguments. The operands of an operation are evaluated from
// left to right, all of them unless noted otherwise, because each evaluation can
// record events.
package rz_il

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_il_bool_free :: proc(value: ^Bool) ---
	rz_il_value_new_bitv :: proc(bv: ^util.Bit_Vector) -> ^Value ---
	rz_il_value_new_bool :: proc(b: ^Bool) -> ^Value ---
	rz_il_value_new_float :: proc(f: ^util.Float) -> ^Value ---
	rz_il_var_set_reset :: proc(set: ^Variable_Set) ---
	rz_il_mem_load :: proc(memory: ^Memory, key: ^util.Bit_Vector) -> ^util.Bit_Vector ---
	rz_il_mem_store :: proc(memory: ^Memory, key, value: ^util.Bit_Vector) -> c.bool ---
	rz_il_mem_loadw :: proc(
		memory: ^Memory,
		key: ^util.Bit_Vector,
		n_bits: u32,
		big_endian: c.bool,
	) -> ^util.Bit_Vector ---
	rz_il_mem_storew :: proc(memory: ^Memory, key, value: ^util.Bit_Vector, big_endian: c.bool) -> c.bool ---
}

@(rodata)
DEFAULT_PURE_HANDLERS := [Pure_Code]Pure_Handler {
	.Var          = handle_var,
	.Ite          = handle_ite,
	.Let          = handle_let,
	.B0           = handle_bool_false,
	.B1           = handle_bool_true,
	.Inv          = handle_bool_inv,
	.And          = handle_bool_and,
	.Or           = handle_bool_or,
	.Xor          = handle_bool_xor,
	.Bitv         = handle_bitv,
	.Msb          = handle_msb,
	.Lsb          = handle_lsb,
	.Is_Zero      = handle_is_zero,
	.Neg          = handle_neg,
	.Lognot       = handle_logical_not,
	.Add          = handle_add,
	.Sub          = handle_sub,
	.Mul          = handle_mul,
	.Div          = handle_div,
	.Sdiv         = handle_sdiv,
	.Mod          = handle_mod,
	.Smod         = handle_smod,
	.Logand       = handle_logical_and,
	.Logor        = handle_logical_or,
	.Logxor       = handle_logical_xor,
	.Shiftr       = handle_shiftr,
	.Shiftl       = handle_shiftl,
	.Eq           = handle_eq,
	.Sle          = handle_sle,
	.Ule          = handle_ule,
	.Cast         = handle_cast,
	.Append       = handle_append,
	.Float        = handle_float,
	.Fbits        = handle_fbits,
	.Is_Finite    = handle_is_finite,
	.Is_Nan       = handle_is_nan,
	.Is_Inf       = handle_is_inf,
	.Is_Fzero     = handle_is_fzero,
	.Is_Fneg      = handle_is_fneg,
	.Is_Fpos      = handle_is_fpos,
	.Fneg         = handle_fneg,
	.Fabs         = handle_fabs,
	.Fcast_Int    = handle_fcast_int,
	.Fcast_Sint   = handle_fcast_sint,
	.Fcast_Float  = handle_fcast_float,
	.Fcast_Sfloat = handle_fcast_sfloat,
	.Fconvert     = handle_fconvert,
	.Frequal      = handle_frequal,
	.Fsucc        = handle_fsucc,
	.Fpred        = handle_fpred,
	.Forder       = handle_forder,
	.Fround       = handle_fround,
	.Fsqrt        = handle_fsqrt,
	.Frsqrt       = handle_unimplemented,
	.Fadd         = handle_fadd,
	.Fsub         = handle_fsub,
	.Fmul         = handle_fmul,
	.Fdiv         = handle_fdiv,
	.Fmod         = handle_fmod,
	.Fhypot       = handle_unimplemented,
	.Fpow         = handle_unimplemented,
	.Fmad         = handle_fmad,
	.Frootn       = handle_unimplemented,
	.Fpown        = handle_unimplemented,
	.Fcompound    = handle_unimplemented,
	.Fexcept      = handle_fexcept,
	.Load         = handle_load,
	.Loadw        = handle_loadw,
}

@(rodata)
DEFAULT_EFFECT_HANDLERS := [Effect_Code]Effect_Handler {
	.Store  = handle_store,
	.Storew = handle_storew,
	.Empty  = handle_empty,
	.Nop    = handle_nop,
	.Set    = handle_set,
	.Jmp    = handle_jmp,
	.Goto   = handle_goto,
	.Seq    = handle_seq,
	.Blk    = handle_blk,
	.Repeat = handle_repeat,
	.Branch = handle_branch,
}

@(private = "file")
find_memory :: proc "contextless" (vm: ^Vm, index: Memory_Index) -> ^Memory {
	memory := rz_il_vm_get_mem(vm, index)
	if memory == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Non-existent mem %u referenced\n", index)
	}
	return memory
}

@(private = "file")
record_load :: #force_inline proc "contextless" (vm: ^Vm, index: Memory_Index, key, value: ^util.Bit_Vector) {
	if value != nil {
		rz_il_vm_event_add(vm, rz_il_event_mem_read_new(index, key, value))
	}
}

// Load one memory cell. Returns nil on failure.
@(export)
rz_il_vm_mem_load :: proc "c" (vm: ^Vm, index: Memory_Index, key: ^util.Bit_Vector) -> ^util.Bit_Vector {
	if !util.precondition(vm != nil && key != nil) {
		return nil
	}
	memory := find_memory(vm, index)
	if memory == nil {
		return nil
	}
	value := rz_il_mem_load(memory, key)
	record_load(vm, index, key, value)
	return value
}

// Store one memory cell.
@(export)
rz_il_vm_mem_store :: proc "c" (vm: ^Vm, index: Memory_Index, key, value: ^util.Bit_Vector) {
	if !util.precondition(vm != nil && key != nil && value != nil) {
		return
	}
	memory := find_memory(vm, index)
	if memory == nil {
		return
	}
	old_value := rz_il_mem_load(memory, key)
	if rz_il_mem_store(memory, key, value) {
		rz_il_vm_event_add(vm, rz_il_event_mem_write_new(index, key, old_value, value))
	} else {
		log_failed_store("Store mem %u 0x%llx failed\n", index, key)
	}
	util.rz_bv_free(old_value)
}

// Load n_bits in the byte order of the VM. Returns nil on failure.
@(export)
rz_il_vm_mem_loadw :: proc "c" (
	vm: ^Vm,
	index: Memory_Index,
	key: ^util.Bit_Vector,
	n_bits: u32,
) -> ^util.Bit_Vector {
	if !util.precondition(vm != nil && key != nil) {
		return nil
	}
	memory := find_memory(vm, index)
	if memory == nil {
		return nil
	}
	value := rz_il_mem_loadw(memory, key, n_bits, vm.big_endian)
	record_load(vm, index, key, value)
	return value
}

// Store all bits of the value in the byte order of the VM.
@(export)
rz_il_vm_mem_storew :: proc "c" (vm: ^Vm, index: Memory_Index, key, value: ^util.Bit_Vector) {
	if !util.precondition(vm != nil && key != nil && value != nil) {
		return
	}
	memory := find_memory(vm, index)
	if memory == nil {
		return
	}
	old_value := rz_il_mem_loadw(memory, key, value.len, vm.big_endian)
	if rz_il_mem_storew(memory, key, value, vm.big_endian) {
		rz_il_vm_event_add(vm, rz_il_event_mem_write_new(index, key, old_value, value))
	} else {
		log_failed_store("StoreW mem %u 0x%llx failed\n", index, key)
	}
	util.rz_bv_free(old_value)
}

@(private = "file")
log_failed_store :: proc "contextless" (format: cstring, index: Memory_Index, key: ^util.Bit_Vector) {
	util.rz_log(#procedure, #file, #line, .Error, nil, format, index, c.ulonglong(util.rz_bv_to_ut64(key)))
}

// Record an event. The VM takes ownership of it.
@(export)
rz_il_vm_event_add :: proc "c" (vm: ^Vm, event: ^Event) {
	if !util.precondition(vm != nil && vm.events != nil && event != nil) {
		return
	}
	pushed := event
	if util.rz_vector_push(&vm.events.v, &pushed) == nil {
		util.warn_if_reached()
		rz_il_event_free(event)
		return
	}
	if event.type == .Exception && vm.halt_exceptions & event.data.exception != {} {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"Reached exception '%s'. Requesting VM to halt.\n",
			rz_il_event_exception_msg(event.data.exception),
		)
		vm.halt = true
	}
}

@(export)
rz_il_vm_clear_events :: proc "c" (vm: ^Vm) {
	util.rz_pvector_clear(vm.events)
}

// Set the program counter, whose old value is freed, and record that.
set_pc :: proc "contextless" (vm: ^Vm, pc: ^util.Bit_Vector) {
	rz_il_vm_event_add(vm, rz_il_event_pc_write_new(vm.pc, pc))
	util.rz_bv_free(vm.pc)
	vm.pc = pc
}

// Execute the code of one instruction. The program counter is set to the
// address of the following instruction, unless the code jumps. The events of the
// last step are dropped.
@(export)
rz_il_vm_step :: proc "c" (vm: ^Vm, op: ^Effect, fallthrough_address: u64) -> c.bool {
	if !util.precondition(vm != nil && op != nil) {
		return false
	}
	rz_il_vm_clear_events(vm)

	old_pc := util.rz_bv_to_ut64(vm.pc)
	// Before the evaluation, so that jumps can change it again.
	set_pc(vm, util.rz_bv_new_from_ut64(vm.pc.len, fallthrough_address))
	success := eval_effect(vm, op)
	if vm.halt {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "Halting VM at 0x%llx!\n", c.ulonglong(old_pc))
		// The caller has to initialize the VM again, so halt stays set.
		pc := util.rz_bv_new_from_ut64(vm.pc.len, old_pc)
		util.rz_bv_free(vm.pc)
		vm.pc = pc
		return false
	}
	rz_il_var_set_reset(&vm.local_vars)
	return success
}

// Hot path: called for each operation of the code, like eval_effect().
eval_pure :: #force_inline proc "contextless" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	if !util.precondition(vm != nil && op != nil && type != nil) {
		return nil
	}
	handler := vm.op_handler_pure_table[op.code]
	if !util.precondition(handler != nil) {
		return nil
	}
	return handler(vm, op, type)
}

eval_effect :: #force_inline proc "contextless" (vm: ^Vm, op: ^Effect) -> c.bool {
	if !util.precondition(vm != nil && op != nil) {
		return false
	}
	handler := vm.op_handler_effect_table[op.code]
	if !util.precondition(handler != nil) {
		return false
	}
	return handler(vm, op)
}

@(private = "file")
type_name :: proc "contextless" (type: Pure_Type) -> cstring {
	switch type {
	case .Bit_Vector:
		return "bitvector"
	case .Bool:
		return "bool"
	case .Float:
		return "float"
	}
	return "unknown"
}

// Drop a result which has another type than the operation needs.
@(private = "file")
reject_result :: #force_no_inline proc "contextless" (result: rawptr, type: Pure_Type, expected: cstring) {
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Error,
		nil,
		"RzIL: type error: expected %s, got %s\n",
		expected,
		type_name(type),
	)
	switch type {
	case .Bit_Vector:
		util.rz_bv_free((^util.Bit_Vector)(result))
	case .Bool:
		rz_il_bool_free((^Bool)(result))
	case .Float:
		util.rz_float_free((^util.Float)(result))
	case:
		util.free(result)
	}
}

// No type, for handlers which fail to set one.
@(private = "file")
NO_TYPE :: Pure_Type(max(c.uint))

@(private = "file")
evaluate_typed :: #force_inline proc "contextless" (vm: ^Vm, op: ^Pure, $type: Pure_Type) -> rawptr {
	got := NO_TYPE
	result := eval_pure(vm, op, &got)
	if result != nil && got != type {
		reject_result(result, got, type_name(type))
		return nil
	}
	return result
}

// The evaluation functions return a value which the caller owns, or nil if an
// operation failed or gives a value of another type.

evaluate_bits :: #force_inline proc "contextless" (vm: ^Vm, op: ^Pure) -> ^util.Bit_Vector {
	return (^util.Bit_Vector)(evaluate_typed(vm, op, .Bit_Vector))
}

evaluate_bool :: #force_inline proc "contextless" (vm: ^Vm, op: ^Pure) -> ^Bool {
	return (^Bool)(evaluate_typed(vm, op, .Bool))
}

evaluate_float :: #force_inline proc "contextless" (vm: ^Vm, op: ^Pure) -> ^util.Float {
	return (^util.Float)(evaluate_typed(vm, op, .Float))
}

@(export)
rz_il_evaluate_bitv :: proc "c" (vm: ^Vm, op: ^Pure) -> ^util.Bit_Vector {
	return evaluate_bits(vm, op)
}

@(export)
rz_il_evaluate_bool :: proc "c" (vm: ^Vm, op: ^Pure) -> ^Bool {
	return evaluate_bool(vm, op)
}

@(export)
rz_il_evaluate_float :: proc "c" (vm: ^Vm, op: ^Pure) -> ^util.Float {
	return evaluate_float(vm, op)
}

// Returns a value of any type.
@(export)
rz_il_evaluate_val :: proc "c" (vm: ^Vm, op: ^Pure) -> ^Value {
	type := NO_TYPE
	result := eval_pure(vm, op, &type)
	if result == nil {
		return nil
	}
	switch type {
	case .Bool:
		return rz_il_value_new_bool((^Bool)(result))
	case .Bit_Vector:
		return rz_il_value_new_bitv((^util.Bit_Vector)(result))
	case .Float:
		return rz_il_value_new_float((^util.Float)(result))
	}
	util.rz_log(#procedure, #file, #line, .Error, nil, "RzIL: type error: got %s\n", type_name(type))
	return nil
}

// Returns a value whose type is stored in type.
@(export)
rz_il_evaluate_pure :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return eval_pure(vm, op, type)
}

// Execute an effect. Returns false if the execution has to be aborted.
@(export)
rz_il_evaluate_effect :: proc "c" (vm: ^Vm, op: ^Effect) -> c.bool {
	return eval_effect(vm, op)
}
