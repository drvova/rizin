// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2021 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Handlers of the effects which change variables or the control flow.
package rz_il

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_il_bool_free :: proc(value: ^Bool) ---
	rz_il_value_get_sort :: proc(value: ^Value) -> Sort ---
}

handle_empty :: proc "c" (vm: ^Vm, op: ^Effect) -> c.bool {
	pc := util.rz_bv_as_hex_string(vm.pc, true)
	util.rz_log(#procedure, #file, #line, .Info, nil, "Encountered an empty instruction at %s\n", pc)
	util.free(rawptr(pc))
	return true
}

handle_nop :: proc "c" (vm: ^Vm, op: ^Effect) -> c.bool {
	return true
}

handle_set :: proc "c" (vm: ^Vm, op: ^Effect) -> c.bool {
	args := &op.op.set
	value := rz_il_evaluate_val(vm, args.x)
	if value == nil {
		return false
	}
	if args.is_local {
		rz_il_vm_set_local_var(vm, args.name, value)
		return true
	}
	// Setting an unknown variable or one of another sort only logs an error. That
	// changes nothing, so there is no event.
	variable := rz_il_vm_get_var(vm, .Global, args.name)
	if variable != nil && sort_is_equal(variable.sort, rz_il_value_get_sort(value)) {
		if old_value := rz_il_vm_get_var_value(vm, .Global, args.name); old_value != nil {
			if event := rz_il_event_var_write_new(args.name, old_value, value); event != nil {
				rz_il_vm_event_add(vm, event)
			}
		}
	}
	rz_il_vm_set_global_var(vm, args.name, value)
	return true
}

handle_jmp :: proc "c" (vm: ^Vm, op: ^Effect) -> c.bool {
	destination := evaluate_bits(vm, op.op.jmp.destination)
	if destination == nil {
		return false
	}
	set_pc(vm, destination)
	return true
}

handle_goto :: proc "c" (vm: ^Vm, op: ^Effect) -> c.bool {
	label := rz_il_vm_find_label_by_name(vm, op.op.goto_.label)
	if label == nil {
		return false
	}
	if label.type == .Syscall || label.type == .Hook {
		Vm_Hook(label.target.hook)(vm, op)
		return true
	}
	if label.target.address == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"RzIL: label \"%s\" has no address.\n",
			op.op.goto_.label,
		)
		return false
	}
	set_pc(vm, util.rz_bv_dup(label.target.address))
	return true
}

handle_seq :: proc "c" (vm: ^Vm, op: ^Effect) -> c.bool {
	return eval_effect(vm, op.op.seq.x) && eval_effect(vm, op.op.seq.y)
}

// A label of the block gets the address of the program counter.
handle_blk :: proc "c" (vm: ^Vm, op: ^Effect) -> c.bool {
	args := &op.op.blk
	if args.label != nil {
		rz_il_vm_create_label(vm, args.label, vm.pc)
	}
	return eval_effect(vm, args.data_effect) && eval_effect(vm, args.control_effect)
}

@(private = "file")
evaluate_condition :: #force_inline proc "contextless" (vm: ^Vm, op: ^Pure) -> (holds, ok: bool) {
	condition := evaluate_bool(vm, op)
	if condition == nil {
		return false, false
	}
	holds = bool(condition.b)
	rz_il_bool_free(condition)
	return holds, true
}

handle_repeat :: proc "c" (vm: ^Vm, op: ^Effect) -> c.bool {
	args := &op.op.repeat
	for {
		again, ok := evaluate_condition(vm, args.condition)
		if !ok {
			return false
		}
		if !again {
			return true
		}
		if !eval_effect(vm, args.data_effect) {
			return false
		}
	}
}

handle_branch :: proc "c" (vm: ^Vm, op: ^Effect) -> c.bool {
	args := &op.op.branch
	holds, ok := evaluate_condition(vm, args.condition)
	if !ok {
		return false
	}
	return eval_effect(vm, args.true_effect if holds else args.false_effect)
}
