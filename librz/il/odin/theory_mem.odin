// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2021 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Handlers of the operations on memories.
package rz_il

import "core:c"
import util "rz:util/odin"

handle_load :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	key := evaluate_bits(vm, op.op.load.key)
	if key == nil {
		return nil
	}
	value := rz_il_vm_mem_load(vm, op.op.load.memory, key)
	util.rz_bv_free(key)
	type^ = .Bit_Vector
	return value
}

handle_loadw :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	key := evaluate_bits(vm, op.op.loadw.key)
	if key == nil {
		return nil
	}
	value := rz_il_vm_mem_loadw(vm, op.op.loadw.memory, key, op.op.loadw.n_bits)
	util.rz_bv_free(key)
	type^ = .Bit_Vector
	return value
}

handle_store :: proc "c" (vm: ^Vm, op: ^Effect) -> c.bool {
	return store(vm, op, rz_il_vm_mem_store)
}

handle_storew :: proc "c" (vm: ^Vm, op: ^Effect) -> c.bool {
	return store(vm, op, rz_il_vm_mem_storew)
}

// Only fails if an operand fails. A failed store is just logged.
@(private = "file")
store :: #force_inline proc "contextless" (
	vm: ^Vm,
	op: ^Effect,
	operation: proc "c" (vm: ^Vm, index: Memory_Index, key, value: ^util.Bit_Vector),
) -> c.bool {
	args := &op.op.store
	key := evaluate_bits(vm, args.key)
	value := evaluate_bits(vm, args.value)
	success := key != nil && value != nil
	if success {
		operation(vm, args.memory, key, value)
	}
	util.rz_bv_free(key)
	util.rz_bv_free(value)
	return c.bool(success)
}
