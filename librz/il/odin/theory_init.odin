// SPDX-FileCopyrightText: 2021 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Handlers of the operations on values of any type.
package rz_il

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_il_bool_new :: proc(value: c.bool) -> ^Bool ---
	rz_il_bool_free :: proc(value: ^Bool) ---
	rz_il_var_kind_name :: proc(kind: Variable_Kind) -> cstring ---
}

handle_ite :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	args := &op.op.ite
	condition := evaluate_bool(vm, args.condition)
	if condition == nil {
		return nil
	}
	branch := args.x if condition.b else args.y
	rz_il_bool_free(condition)
	return eval_pure(vm, branch, type)
}

handle_var :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	args := &op.op.var
	value := rz_il_vm_get_var_value(vm, args.kind, args.name)
	if value == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"RzIL: reading value of variable \"%s\" of kind %s failed.\n",
			args.name,
			rz_il_var_kind_name(args.kind),
		)
		return nil
	}
	if args.kind == .Global {
		rz_il_vm_event_add(vm, rz_il_event_var_read_new(args.name, value))
	}
	switch value.type {
	case .Bool:
		type^ = .Bool
		return rz_il_bool_new(value.data.b.b)
	case .Bit_Vector:
		type^ = .Bit_Vector
		return util.rz_bv_dup(value.data.bv)
	case .Float:
		type^ = .Float
		return util.rz_float_dup(value.data.f)
	}
	return nil
}

handle_let :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	args := &op.op.let
	value := rz_il_evaluate_val(vm, args.value)
	if value == nil {
		return nil
	}
	previous := rz_il_vm_push_local_pure_var(vm, args.name, value)
	result := eval_pure(vm, args.body, type)
	rz_il_vm_pop_local_pure_var(vm, args.name, previous)
	return result
}

handle_unimplemented :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	util.rz_log(#procedure, #file, #line, .Error, nil, "RzIL: unimplemented op handler (%d).\n", i32(op.code))
	return nil
}
