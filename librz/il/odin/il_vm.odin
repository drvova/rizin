// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2021 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Setup of the VM: its memories, variables and labels. il_vm_eval.odin has the
// evaluation of code.
package rz_il

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_il_mem_free :: proc(memory: ^Memory) ---
	rz_il_effect_label_new :: proc(name: cstring, type: Label_Type) -> ^Label ---
	rz_il_effect_label_free :: proc(label: ^Label) ---
	rz_il_value_new_zero_of :: proc(sort: Sort) -> ^Value ---
	rz_il_value_get_sort :: proc(value: ^Value) -> Sort ---
	rz_il_value_free :: proc(value: ^Value) ---
	rz_il_var_set_init :: proc(set: ^Variable_Set) -> c.bool ---
	rz_il_var_set_fini :: proc(set: ^Variable_Set) ---
	rz_il_var_set_create_var :: proc(set: ^Variable_Set, name: cstring, sort: Sort) -> ^Variable ---
	rz_il_var_set_remove_var :: proc(set: ^Variable_Set, name: cstring) -> ^Value ---
	rz_il_var_set_bind :: proc(set: ^Variable_Set, name: cstring, value: ^Value) -> c.bool ---
	rz_il_var_set_get :: proc(set: ^Variable_Set, name: cstring) -> ^Variable ---
	rz_il_var_set_get_all :: proc(set: ^Variable_Set) -> ^util.Pointer_Vector ---
	rz_il_var_set_get_value :: proc(set: ^Variable_Set, name: cstring) -> ^Value ---
}

// Counterpart of rz_warn_if_fail().
vm_warn_unless :: proc "contextless" (ok: bool, expression := #caller_expression(ok), location := #caller_location) {
	if ok {
		return
	}
	util.rz_assert_log(
		.Warn,
		"(%.*s:%d):%.*s: runtime check failed: (%.*s)\n",
		c.int(len(location.file_path)),
		raw_data(location.file_path),
		c.int(location.line),
		c.int(len(location.procedure)),
		raw_data(location.procedure),
		c.int(len(expression)),
		raw_data(expression),
	)
}

// Initialize a VM without variables, memories and labels. If this fails, there
// is nothing left to be freed and rz_il_vm_fini() must not be called.
@(export)
rz_il_vm_init :: proc "c" (
	vm: ^Vm,
	start_address: u64,
	address_size: u32,
	big_endian: c.bool,
	halt_exceptions: Exceptions,
) -> c.bool {
	if !util.precondition(vm != nil) {
		return false
	}
	// rz_il_vm_fini() must only see valid members if something below fails.
	vm^ = {}
	if address_size == 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"RzIL: cannot create a VM with an address size of 0 bits\n",
		)
		return false
	}
	if failure := init_members(vm, start_address, address_size); failure != nil {
		if ([^]u8)(failure)[0] != 0 {
			util.rz_log(#procedure, #file, #line, .Error, nil, "RzIL: cannot allocate VM %s\n", failure)
		}
		rz_il_vm_fini(vm)
		return false
	}
	vm.addr_size = address_size
	vm.big_endian = big_endian
	vm.halt_exceptions = halt_exceptions
	return true
}

// Returns the name of the member which can't be allocated, empty for the
// variables, or nil on success.
@(private = "file")
init_members :: proc "contextless" (vm: ^Vm, start_address: u64, address_size: u32) -> (failure: cstring) {
	if !rz_il_var_set_init(&vm.global_vars) ||
	   !rz_il_var_set_init(&vm.local_vars) ||
	   !rz_il_var_set_init(&vm.local_pure_vars) {
		return ""
	}
	util.rz_pvector_init(&vm.vm_memory, util.Pointer_Free(rz_il_mem_free))
	vm.vm_global_label_table = util.ht_sp_new(.Duplicate, nil, util.Pointer_Free(rz_il_effect_label_free))
	if vm.vm_global_label_table == nil {
		return "label hashmap"
	}
	vm.pc = util.rz_bv_new_from_ut64(address_size, start_address)
	if vm.pc == nil {
		return "program counter"
	}
	vm.op_handler_pure_table = ([^]Pure_Handler)(util.malloc(size_of(DEFAULT_PURE_HANDLERS)))
	vm.op_handler_effect_table = ([^]Effect_Handler)(util.malloc(size_of(DEFAULT_EFFECT_HANDLERS)))
	if vm.op_handler_pure_table == nil || vm.op_handler_effect_table == nil {
		return "handler tables"
	}
	(^[Pure_Code]Pure_Handler)(vm.op_handler_pure_table)^ = DEFAULT_PURE_HANDLERS
	(^[Effect_Code]Effect_Handler)(vm.op_handler_effect_table)^ = DEFAULT_EFFECT_HANDLERS
	vm.events = util.rz_pvector_new(util.Pointer_Free(rz_il_event_free))
	if vm.events == nil {
		return "event list"
	}
	return nil
}

@(export)
rz_il_vm_fini :: proc "c" (vm: ^Vm) {
	rz_il_var_set_fini(&vm.global_vars)
	rz_il_var_set_fini(&vm.local_vars)
	rz_il_var_set_fini(&vm.local_pure_vars)
	util.rz_pvector_fini(&vm.vm_memory)
	util.ht_sp_free(vm.vm_global_label_table)
	vm.vm_global_label_table = nil
	util.free(vm.op_handler_pure_table)
	vm.op_handler_pure_table = nil
	util.free(vm.op_handler_effect_table)
	vm.op_handler_effect_table = nil
	util.rz_bv_free(vm.pc)
	vm.pc = nil
	util.rz_pvector_free(vm.events)
	vm.events = nil
}

@(export)
rz_il_vm_new :: proc "c" (
	start_address: u64,
	address_size: u32,
	big_endian: c.bool,
	halt_exceptions: Exceptions,
) -> ^Vm {
	vm := (^Vm)(util.malloc(size_of(Vm)))
	if vm == nil {
		return nil
	}
	if !rz_il_vm_init(vm, start_address, address_size, big_endian, halt_exceptions) {
		util.free(vm)
		return nil
	}
	return vm
}

@(export)
rz_il_vm_free :: proc "c" (vm: ^Vm) {
	if vm == nil {
		return
	}
	rz_il_vm_fini(vm)
	util.free(vm)
}

// Get the number of bits of the program counter.
@(export)
rz_il_vm_get_pc_len :: proc "c" (vm: ^Vm) -> u32 {
	return util.rz_bv_len(vm.pc)
}

// Add a memory at the index in place of the one which was there. The VM takes
// ownership, also on failure.
@(export)
rz_il_vm_add_mem :: proc "c" (vm: ^Vm, index: Memory_Index, memory: ^Memory) {
	count := c.size_t(index) + 1
	vector := &vm.vm_memory.v
	if index == max(Memory_Index) || util.rz_vector_reserve(vector, count) == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "RzIL: cannot add a VM memory at index %u\n", index)
		rz_il_mem_free(memory)
		return
	}
	memories := ([^]^Memory)(vector.a)
	if vector.len < count {
		for i in vector.len ..< count {
			memories[i] = nil
		}
		vector.len = count
	}
	rz_il_mem_free(memories[index])
	memories[index] = memory
}

@(export)
rz_il_vm_get_mem :: proc "c" (vm: ^Vm, index: Memory_Index) -> ^Memory {
	vector := &vm.vm_memory.v
	return ([^]^Memory)(vector.a)[index] if c.size_t(index) < vector.len else nil
}

// Create a global variable whose value is zero or false. Returns nil if there
// is already a variable with this name.
@(export)
rz_il_vm_create_global_var :: proc "c" (vm: ^Vm, name: cstring, sort: Sort) -> ^Variable {
	if !util.precondition(vm != nil && name != nil) {
		return nil
	}
	variable := rz_il_var_set_create_var(&vm.global_vars, name, sort)
	if variable == nil {
		return nil
	}
	value := rz_il_value_new_zero_of(sort)
	if value == nil {
		rz_il_var_set_remove_var(&vm.global_vars, name)
		return nil
	}
	rz_il_var_set_bind(&vm.global_vars, name, value)
	return variable
}

// Set the value of a global variable, which must exist. Takes ownership of the
// value.
@(export)
rz_il_vm_set_global_var :: proc "c" (vm: ^Vm, name: cstring, value: ^Value) {
	if !util.precondition(vm != nil && name != nil && value != nil) {
		return
	}
	rz_il_var_set_bind(&vm.global_vars, name, value)
}

// Set the value of a local variable, which is created with the sort of the
// value if it does not exist. Takes ownership of the value.
@(export)
rz_il_vm_set_local_var :: proc "c" (vm: ^Vm, name: cstring, value: ^Value) {
	if !util.precondition(vm != nil && name != nil && value != nil) {
		return
	}
	rz_il_var_set_create_var(&vm.local_vars, name, rz_il_value_get_sort(value))
	rz_il_var_set_bind(&vm.local_vars, name, value)
}

// Bind a name before the body of a let expression is evaluated. Returns the
// value of an outer binding of the same name, which must be passed to
// rz_il_vm_pop_local_pure_var() after the evaluation.
@(export)
rz_il_vm_push_local_pure_var :: proc "c" (vm: ^Vm, name: cstring, value: ^Value) -> ^Value {
	if !util.precondition(vm != nil && name != nil && value != nil) {
		return nil
	}
	previous := rz_il_var_set_remove_var(&vm.local_pure_vars, name)
	rz_il_var_set_create_var(&vm.local_pure_vars, name, rz_il_value_get_sort(value))
	rz_il_var_set_bind(&vm.local_pure_vars, name, value)
	return previous
}

// Remove a binding of a let expression and restore the outer one.
@(export)
rz_il_vm_pop_local_pure_var :: proc "c" (vm: ^Vm, name: cstring, previous: ^Value) {
	if !util.precondition(vm != nil && name != nil) {
		return
	}
	value := rz_il_var_set_remove_var(&vm.local_pure_vars, name)
	vm_warn_unless(value != nil)
	rz_il_value_free(value)
	if previous != nil {
		rz_il_var_set_create_var(&vm.local_pure_vars, name, rz_il_value_get_sort(previous))
		rz_il_var_set_bind(&vm.local_pure_vars, name, previous)
	}
}

@(private = "file")
variables_of_kind :: #force_inline proc "contextless" (vm: ^Vm, kind: Variable_Kind) -> ^Variable_Set {
	switch kind {
	case .Global:
		return &vm.global_vars
	case .Local:
		return &vm.local_vars
	case .Local_Pure:
		return &vm.local_pure_vars
	}
	util.warn_if_reached()
	return nil
}

@(export)
rz_il_vm_get_var :: proc "c" (vm: ^Vm, kind: Variable_Kind, name: cstring) -> ^Variable {
	if !util.precondition(vm != nil && name != nil) {
		return nil
	}
	return rz_il_var_set_get(variables_of_kind(vm, kind), name)
}

// Get a new vector with the borrowed variables of this kind.
@(export)
rz_il_vm_get_all_vars :: proc "c" (vm: ^Vm, kind: Variable_Kind) -> ^util.Pointer_Vector {
	if !util.precondition(vm != nil) {
		return nil
	}
	return rz_il_var_set_get_all(variables_of_kind(vm, kind))
}

@(export)
rz_il_vm_get_var_value :: proc "c" (vm: ^Vm, kind: Variable_Kind, name: cstring) -> ^Value {
	if !util.precondition(vm != nil && name != nil) {
		return nil
	}
	return rz_il_var_set_get_value(variables_of_kind(vm, kind), name)
}

// Get the address of a label, or nil if it has a hook or no address yet.
@(export)
rz_il_hash_find_addr_by_lblname :: proc "c" (vm: ^Vm, name: cstring) -> ^util.Bit_Vector {
	if !util.precondition(vm != nil && name != nil) {
		return nil
	}
	label := (^Label)(util.ht_sp_find(vm.vm_global_label_table, name, nil))
	if label == nil || label.type != .Address {
		return nil
	}
	return label.target.address
}

@(export)
rz_il_vm_find_label_by_name :: proc "c" (vm: ^Vm, name: cstring) -> ^Label {
	if !util.precondition(vm != nil && name != nil) {
		return nil
	}
	return (^Label)(util.ht_sp_find(vm.vm_global_label_table, name, nil))
}

// Add a label in place of one with the same name. The VM takes ownership.
@(export)
rz_il_vm_add_label :: proc "c" (vm: ^Vm, label: ^Label) {
	if !util.precondition(vm != nil && label != nil) {
		return
	}
	util.ht_sp_update(vm.vm_global_label_table, label.name, label)
}

@(export)
rz_il_vm_create_label :: proc "c" (vm: ^Vm, name: cstring, address: ^util.Bit_Vector) -> ^Label {
	if !util.precondition(vm != nil && name != nil && address != nil) {
		return nil
	}
	return create_label(vm, name, address)
}

// Create a label whose address is set by rz_il_vm_update_label() later.
@(export)
rz_il_vm_create_label_lazy :: proc "c" (vm: ^Vm, name: cstring) -> ^Label {
	if !util.precondition(vm != nil && name != nil) {
		return nil
	}
	return create_label(vm, name, nil)
}

@(private = "file")
create_label :: proc "contextless" (vm: ^Vm, name: cstring, address: ^util.Bit_Vector) -> ^Label {
	label := rz_il_effect_label_new(name, .Address)
	if label == nil {
		return nil
	}
	if address != nil {
		label.target.address = util.rz_bv_dup(address)
	}
	rz_il_vm_add_label(vm, label)
	return label
}

// Returns nil if there is no label of this name which can have an address.
@(export)
rz_il_vm_update_label :: proc "c" (vm: ^Vm, name: cstring, address: ^util.Bit_Vector) -> ^Label {
	if !util.precondition(vm != nil && name != nil && address != nil) {
		return nil
	}
	label := (^Label)(util.ht_sp_find(vm.vm_global_label_table, name, nil))
	if label == nil || label.type != .Address {
		return nil
	}
	// The new address may be the one which the label has now.
	old_address := label.target.address
	label.target.address = util.rz_bv_dup(address)
	util.rz_bv_free(old_address)
	return label
}
