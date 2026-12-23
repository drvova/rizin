// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// Events which the VM records while it executes an instruction.
package rz_il

import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_il_value_dup :: proc(value: ^Value) -> ^Value ---
	rz_il_value_free :: proc(value: ^Value) ---
}

@(export)
rz_il_event_exception_msg :: proc "c" (id: Exceptions) -> cstring {
	switch id {
	case {}:
		return "None"
	case {.Div_Zero}:
		return "division by zero"
	case {.Fp_Invalid_Op}:
		return "float invalid operation"
	case {.Fp_Div_Zero}:
		return "float division by zero"
	case {.Fp_Overflow}:
		return "float overflow"
	case {.Fp_Underflow}:
		return "float underflow"
	case {.Fp_Inexact}:
		return "float inexact"
	}
	return "unknown exception"
}

@(export)
rz_il_event_free :: proc "c" (event: ^Event) {
	if event == nil {
		return
	}
	switch event.type {
	case .Exception:
	case .Pc_Write:
		util.rz_bv_free(event.data.pc_write.old_pc)
		util.rz_bv_free(event.data.pc_write.new_pc)
	case .Mem_Read:
		util.rz_bv_free(event.data.mem_read.address)
		util.rz_bv_free(event.data.mem_read.value)
	case .Var_Read:
		util.free(rawptr(event.data.var_read.variable))
		rz_il_value_free(event.data.var_read.value)
	case .Mem_Write:
		util.rz_bv_free(event.data.mem_write.address)
		util.rz_bv_free(event.data.mem_write.old_value)
		util.rz_bv_free(event.data.mem_write.new_value)
	case .Var_Write:
		util.free(rawptr(event.data.var_write.variable))
		rz_il_value_free(event.data.var_write.old_value)
		rz_il_value_free(event.data.var_write.new_value)
	case:
		util.warn_if_reached()
	}
	util.free(event)
}

@(private = "file")
event_new :: #force_inline proc "contextless" (type: Event_Type) -> ^Event {
	event := (^Event)(util.malloc(size_of(Event)))
	if event != nil {
		event.type = type
	}
	return event
}

@(private = "file")
free_unless :: #force_inline proc "contextless" (event: ^Event, complete: bool) -> ^Event {
	if !complete {
		rz_il_event_free(event)
		return nil
	}
	return event
}

@(export)
rz_il_event_exception_new :: proc "c" (id: Exceptions) -> ^Event {
	if !util.precondition(id != {}) {
		return nil
	}
	event := event_new(.Exception)
	if event == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "RzIL: cannot allocate exception RzILEvent\n")
		return nil
	}
	event.data.exception = id
	return event
}

@(export)
rz_il_event_pc_write_new :: proc "c" (old_pc, new_pc: ^util.Bit_Vector) -> ^Event {
	if !util.precondition(old_pc != nil && new_pc != nil) {
		return nil
	}
	event := event_new(.Pc_Write)
	if event == nil {
		return nil
	}
	data := &event.data.pc_write
	data.old_pc = util.rz_bv_dup(old_pc)
	data.new_pc = util.rz_bv_dup(new_pc)
	return free_unless(event, data.old_pc != nil && data.new_pc != nil)
}

@(export)
rz_il_event_mem_read_new :: proc "c" (index: Memory_Index, address, value: ^util.Bit_Vector) -> ^Event {
	if !util.precondition(address != nil && value != nil) {
		return nil
	}
	event := event_new(.Mem_Read)
	if event == nil {
		return nil
	}
	data := &event.data.mem_read
	data.index = index
	data.address = util.rz_bv_dup(address)
	data.value = util.rz_bv_dup(value)
	return free_unless(event, data.address != nil && data.value != nil)
}

@(export)
rz_il_event_mem_write_new :: proc "c" (
	index: Memory_Index,
	address, old_value, new_value: ^util.Bit_Vector,
) -> ^Event {
	if !util.precondition(address != nil && old_value != nil && new_value != nil) {
		return nil
	}
	event := event_new(.Mem_Write)
	if event == nil {
		return nil
	}
	data := &event.data.mem_write
	data.index = index
	data.address = util.rz_bv_dup(address)
	data.old_value = util.rz_bv_dup(old_value)
	data.new_value = util.rz_bv_dup(new_value)
	return free_unless(event, data.address != nil && data.old_value != nil && data.new_value != nil)
}

@(export)
rz_il_event_var_read_new :: proc "c" (name: cstring, value: ^Value) -> ^Event {
	if !util.precondition(name != nil && value != nil) {
		return nil
	}
	event := event_new(.Var_Read)
	if event == nil {
		return nil
	}
	data := &event.data.var_read
	data.variable = util.rz_str_dup(name)
	data.value = rz_il_value_dup(value)
	return free_unless(event, data.variable != nil && data.value != nil)
}

@(export)
rz_il_event_var_write_new :: proc "c" (name: cstring, old_value, new_value: ^Value) -> ^Event {
	if !util.precondition(name != nil && old_value != nil && new_value != nil) {
		return nil
	}
	event := event_new(.Var_Write)
	if event == nil {
		return nil
	}
	data := &event.data.var_write
	data.variable = util.rz_str_dup(name)
	data.old_value = rz_il_value_dup(old_value)
	data.new_value = rz_il_value_dup(new_value)
	return free_unless(event, data.variable != nil && data.old_value != nil && data.new_value != nil)
}
