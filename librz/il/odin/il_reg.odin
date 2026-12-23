// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_il

import "core:c"
import "core:c/libc"
import reg "rz:reg/odin"
import util "rz:util/odin"

// Binds variables of the VM to registers of an rz_reg.

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_il_vm_create_global_var :: proc(vm: ^Vm, name: cstring, sort: Sort) -> ^Variable ---
	rz_il_vm_set_global_var :: proc(vm: ^Vm, name: cstring, value: ^Value) ---
	rz_il_vm_get_var :: proc(vm: ^Vm, kind: Variable_Kind, name: cstring) -> ^Variable ---
	rz_il_vm_get_var_value :: proc(vm: ^Vm, kind: Variable_Kind, name: cstring) -> ^Value ---
}

// RZ_REG_NAME_PC
@(private = "file")
PROGRAM_COUNTER :: 0

@(private = "file")
ANY_TYPE :: c.int(reg.Register_Type.Any)

// Registers with a negative offset are not stored anywhere.
@(private = "file")
is_overlapping :: #force_inline proc "contextless" (a, b: ^reg.Item) -> bool {
	return a.offset >= 0 && b.offset >= 0 && a.offset < b.offset + b.size && b.offset < a.offset + a.size
}

@(private = "file")
is_overlapping_any :: proc "contextless" (item: ^reg.Item, others: ^util.List) -> bool {
	node := reg.first_node(others)
	for other in reg.next_value(&node, ^reg.Item) {
		if is_overlapping(other, item) {
			return true
		}
	}
	return false
}

@(private = "file")
compare_offsets :: proc "c" (value, other, user: rawptr) -> c.int {
	return (^reg.Item)(value).offset - (^reg.Item)(other).offset
}

@(private = "file")
release_binding :: proc "c" (binding, user: rawptr) {
	util.free(rawptr((^Register_Binding)(binding).name))
}

@(private = "file")
bind_item :: proc "contextless" (bindings: ^util.Vector, item: ^reg.Item) -> bool {
	name := util.rz_str_dup(item.name)
	if name == nil {
		return false
	}
	binding := (^Register_Binding)(util.rz_vector_push(bindings, nil))
	if binding == nil {
		util.free(rawptr(name))
		return false
	}
	binding^ = {name, u32(item.size)}
	return true
}

// Bind registers of one set: all flags first, then the largest ones of the
// others which contain no flag. Returns false if memory is exhausted.
@(private = "file")
bind_set :: proc "contextless" (bindings: ^util.Vector, registers: ^util.List, program_counter: cstring) -> bool {
	flags := util.rz_list_new()
	others := util.rz_list_new()
	defer util.rz_list_free(flags)
	defer util.rz_list_free(others)
	if flags == nil || others == nil {
		return false
	}
	node := reg.first_node(registers)
	for item in reg.next_value(&node, ^reg.Item) {
		if item.size != 1 || is_overlapping_any(item, flags) {
			continue
		}
		if util.rz_list_push(flags, item) == nil || !bind_item(bindings, item) {
			return false
		}
	}
	node = reg.first_node(registers)
	for item in reg.next_value(&node, ^reg.Item) {
		if item.size != 1 && !is_overlapping_any(item, flags) && util.rz_list_push(others, item) == nil {
			return false
		}
	}

	largest := reg.rz_reg_filter_items_covered(others)
	if largest == nil {
		return false
	}
	defer util.rz_list_free(largest)
	util.rz_list_sort(largest, compare_offsets, nil)
	previous: ^reg.Item
	node = reg.first_node(largest)
	for item in reg.next_value(&node, ^reg.Item) {
		if previous != nil && is_overlapping(previous, item) {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Warn,
				nil,
				"Could not bind register \"%s\"\n\t It is not fully contained in another but overlaps with one.\n",
				item.name,
			)
			continue
		}
		// The VM has its own program counter.
		if program_counter != nil && libc.strcmp(item.name, program_counter) == 0 {
			continue
		}
		if !bind_item(bindings, item) {
			return false
		}
		previous = item
	}
	return true
}

// Choose which registers of a profile to bind, so that these do not overlap and
// contain as much as possible. Flags, which are registers with a single bit, are
// preferred to the registers which contain them. If two others have the same
// offset and size, it is undefined which one is bound.
@(export)
rz_il_reg_binding_derive :: proc "c" (registers: ^reg.Reg) -> ^Register_Bindings {
	if !util.precondition(registers != nil) {
		return nil
	}
	result := (^Register_Bindings)(util.calloc(1, size_of(Register_Bindings)))
	if result == nil {
		return nil
	}
	bindings: util.Vector
	util.rz_vector_init(&bindings, size_of(Register_Binding), release_binding, nil)
	defer util.rz_vector_fini(&bindings)
	program_counter := reg.rz_reg_get_name(registers, PROGRAM_COUNTER)
	for &set in registers.sets {
		if !bind_set(&bindings, set.regs, program_counter) {
			util.free(result)
			return nil
		}
	}
	result.regs_count = bindings.len
	result.regs = ([^]Register_Binding)(util.rz_vector_take_array(&bindings))
	return result
}

// Bind exactly the registers with the given names. Returns nil if one of them
// does not exist or overlaps with another one of the same type.
@(export)
rz_il_reg_binding_exactly :: proc "c" (
	registers: ^reg.Reg,
	count: c.size_t,
	names: [^]cstring,
) -> ^Register_Bindings {
	if !util.precondition(registers != nil && names != nil) {
		return nil
	}
	result := (^Register_Bindings)(util.calloc(1, size_of(Register_Bindings)))
	items := ([^]^reg.Item)(util.calloc(count, size_of(^reg.Item)))
	defer util.free(items)
	if result == nil || items == nil {
		util.free(result)
		return nil
	}
	result.regs = ([^]Register_Binding)(util.calloc(count, size_of(Register_Binding)))
	if result.regs == nil {
		util.free(result)
		return nil
	}
	result.regs_count = count
	for name, i in names[:count] {
		item := reg.rz_reg_get(registers, name, ANY_TYPE)
		if item == nil {
			rz_il_reg_binding_free(result)
			return nil
		}
		for other, j in items[:i] {
			if other.type == item.type && is_overlapping(other, item) {
				util.rz_log(
					#procedure,
					#file,
					#line,
					.Error,
					nil,
					"Register \"%s\" overlaps with \"%s\".\n",
					name,
					names[j],
				)
				rz_il_reg_binding_free(result)
				return nil
			}
		}
		result.regs[i] = {util.rz_str_dup(name), u32(item.size)}
		if result.regs[i].name == nil {
			rz_il_reg_binding_free(result)
			return nil
		}
		items[i] = item
	}
	return result
}

@(export)
rz_il_reg_binding_free :: proc "c" (bindings: ^Register_Bindings) {
	if bindings == nil {
		return
	}
	for binding in bindings.regs[:bindings.regs_count] {
		util.free(rawptr(binding.name))
	}
	util.free(bindings.regs)
	util.free(bindings)
}

// Create a global variable for each bound register, which is a bool for flags.
@(export)
rz_il_vm_setup_reg_binding :: proc "c" (vm: ^Vm, bindings: ^Register_Bindings) {
	if !util.precondition(vm != nil && bindings != nil) {
		return
	}
	for binding in bindings.regs[:bindings.regs_count] {
		rz_il_vm_create_global_var(vm, binding.name, sort_bool() if binding.size == 1 else sort_bv(binding.size))
	}
}

// Returns a copy which is shortened or extended with zeroes.
@(private = "file")
resize :: proc "contextless" (bv: ^util.Bit_Vector, length: u32) -> ^util.Bit_Vector {
	result := util.rz_bv_new(length)
	if result != nil {
		util.rz_bv_copy_nbits(result, 0, bv, 0, min(bv.len, length))
	}
	return result
}

@(private = "file")
sync_register :: proc "contextless" (registers: ^reg.Reg, item: ^reg.Item, value: ^Value) -> bool {
	length := u32(item.size)
	bits: ^util.Bit_Vector
	switch {
	case value == nil:
		zero := util.rz_bv_new(length)
		if zero != nil {
			reg.rz_reg_set_bv(registers, item, zero)
			util.rz_bv_free(zero)
		}
		return false
	case value.type == .Bool:
		bit := util.rz_bv_new_from_ut64(length, u64(value.data.b.b))
		defer util.rz_bv_free(bit)
		return bit != nil && bool(reg.rz_reg_set_bv(registers, item, bit))
	case value.type == .Float:
		bits = value.data.f.bits
	case:
		bits = value.data.bv
	}
	if bits.len == length {
		return bool(reg.rz_reg_set_bv(registers, item, bits))
	}
	adjusted: ^util.Bit_Vector
	if length == 1 {
		// A flag of a profile which has replaced a larger register.
		adjusted = util.rz_bv_new_from_ut64(1, u64(!util.rz_bv_is_zero_vector(bits)))
	} else {
		adjusted = resize(bits, length)
	}
	if adjusted != nil {
		reg.rz_reg_set_bv(registers, item, adjusted)
		util.rz_bv_free(adjusted)
	}
	return false
}

// Copy the program counter and the variables of the bound registers to
// registers, whose profile can have changed since the binding. It applies
// everything it can and shortens or extends values with zeroes.
//
// Returns whether everything could be copied without adjustments.
@(export)
rz_il_vm_sync_to_reg :: proc "c" (vm: ^Vm, bindings: ^Register_Bindings, registers: ^reg.Reg) -> c.bool {
	if !util.precondition(vm != nil && bindings != nil && registers != nil) {
		return false
	}
	perfect := false
	if item := reg.rz_reg_get_by_role(registers, PROGRAM_COUNTER); item != nil {
		if pc := resize(vm.pc, u32(item.size)); pc != nil {
			perfect = pc.len == vm.pc.len
			reg.rz_reg_set_bv(registers, item, pc)
			util.rz_bv_free(pc)
		}
	}
	for binding in bindings.regs[:bindings.regs_count] {
		item := reg.rz_reg_get(registers, binding.name, ANY_TYPE)
		if item == nil || !sync_register(registers, item, rz_il_vm_get_var_value(vm, .Global, binding.name)) {
			perfect = false
		}
	}
	return perfect
}

// The value of a register for a variable of the given size. Registers which do
// not exist any more are zero.
@(private = "file")
load_register :: proc "contextless" (registers: ^reg.Reg, item: ^reg.Item, size: u32) -> ^Value {
	if size == 1 {
		b := rz_il_bool_new(item != nil && reg.rz_reg_get_value(registers, item) != 0)
		return rz_il_value_new_bool(b) if b != nil else nil
	}
	bv := reg.rz_reg_get_bv(registers, item) if item != nil else util.rz_bv_new(size)
	if bv != nil && bv.len != size {
		original := bv
		bv = resize(original, size)
		util.rz_bv_free(original)
	}
	return rz_il_value_new_bitv(bv) if bv != nil else nil
}

// Counterpart of rz_il_vm_sync_to_reg() for the opposite direction.
@(export)
rz_il_vm_sync_from_reg :: proc "c" (vm: ^Vm, bindings: ^Register_Bindings, registers: ^reg.Reg) {
	if !util.precondition(vm != nil && bindings != nil && registers != nil) {
		return
	}
	if item := reg.rz_reg_get_by_role(registers, PROGRAM_COUNTER); item != nil {
		util.rz_bv_set_all(vm.pc, false)
		if pc := reg.rz_reg_get_bv(registers, item); pc != nil {
			util.rz_bv_copy_nbits(vm.pc, 0, pc, 0, min(pc.len, vm.pc.len))
			util.rz_bv_free(pc)
		}
	}
	for binding in bindings.regs[:bindings.regs_count] {
		variable := rz_il_vm_get_var(vm, .Global, binding.name)
		if variable == nil {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"IL Variable \"%s\" does not exist for bound register of the same name.\n",
				binding.name,
			)
			continue
		}
		value := load_register(registers, reg.rz_reg_get(registers, binding.name, ANY_TYPE), binding.size)
		if value != nil {
			rz_il_vm_set_global_var(vm, variable.name, value)
		}
	}
}
