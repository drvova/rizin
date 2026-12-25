// SPDX-FileCopyrightText: 2011-2016 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2021 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Lifts Brainfuck to RzIL.
package rz_arch

import "core:c"
import "core:c/libc"
import il "rz:il/odin"
import util "rz:util/odin"

// Where the memory of the program begins
@(private = "file")
MEMORY_ADDRESS :: 0x10000
@(private = "file")
ADDRESS_BITS :: 64
@(private = "file")
BYTE_BITS :: 8

// The value of the data pointer in the virtual machine
@(private = "file")
data_pointer :: proc "contextless" (vm: ^il.Vm) -> ^util.Bit_Vector {
	value := il.rz_il_vm_get_var_value(vm, .Global, "ptr")
	if value.type != .Bit_Vector {
		util.warn_if_reached()
		return nil
	}
	return value.data.bv
}

@(private = "file")
read_input :: proc "c" (vm: ^il.Vm, op: ^il.Effect) {
	// The end of the input is the byte 0xff.
	byte := u8(libc.getc(libc.stdin))
	pointer := data_pointer(vm)
	if pointer == nil {
		return
	}
	value := util.rz_bv_new_from_ut64(BYTE_BITS, u64(byte))
	il.rz_il_vm_mem_store(vm, 0, pointer, value)
	util.rz_bv_free(value)
}

@(private = "file")
write_output :: proc "c" (vm: ^il.Vm, op: ^il.Effect) {
	pointer := data_pointer(vm)
	if pointer == nil {
		return
	}
	value := il.rz_il_vm_mem_load(vm, 0, pointer)
	byte := util.rz_bv_to_ut32(value)
	if byte != 0 {
		libc.putchar(c.int(byte))
		libc.fflush(libc.stdout)
	}
	util.rz_bv_free(value)
}

// Returns nil if the target of the loop is max(u64), which means that it is
// unknown, and for a trap.
bf_lift :: proc "contextless" (command: Bf_Command, target: u64) -> ^il.Effect {
	pointer :: proc "contextless" () -> ^il.Pure {
		return il_varg("ptr")
	}
	byte :: proc "contextless" () -> ^il.Pure {
		return il_load(pointer())
	}
	switch command {
	case .Nop:
		return il_nop()
	case .Loop_Begin:
		return il_branch(il_non_zero(byte()), nil, il_jmp(il_u64(target))) if target != max(u64) else nil
	case .Loop_End:
		return il_branch(il_non_zero(byte()), il_jmp(il_u64(target)), nil) if target != max(u64) else nil
	case .Left:
		return il_setg("ptr", il_sub(pointer(), il_un(ADDRESS_BITS, 1)))
	case .Right:
		return il_setg("ptr", il_add(pointer(), il_un(ADDRESS_BITS, 1)))
	case .Increment:
		return il_store(pointer(), il_add(byte(), il_un(BYTE_BITS, 1)))
	case .Decrement:
		return il_store(pointer(), il_sub(byte(), il_un(BYTE_BITS, 1)))
	case .Input:
		return il_goto("read")
	case .Output:
		return il_goto("write")
	case .Trap:
	}
	return nil
}

bf_il_config :: proc "c" (analysis: ^Analysis) -> ^Analysis_IL_Config {
	config := rz_analysis_il_config_new(ADDRESS_BITS, false, ADDRESS_BITS)
	if config == nil {
		return nil
	}
	config.init_state = rz_analysis_il_init_state_new()
	if config.init_state == nil {
		rz_analysis_il_config_free(config)
		return nil
	}
	start := il.rz_il_value_new_bitv(util.rz_bv_new_from_ut64(ADDRESS_BITS, MEMORY_ADDRESS))
	rz_analysis_il_init_state_set_var(config.init_state, "ptr", start)
	add_label(config, "read", .Syscall, read_input)
	add_label(config, "write", .Hook, write_output)
	return config
}

@(private = "file")
add_label :: proc "contextless" (config: ^Analysis_IL_Config, name: cstring, type: il.Label_Type, hook: il.Vm_Hook) {
	label := il.rz_il_effect_label_new(name, type)
	if label != nil {
		label.target.hook = rawptr(hook)
		rz_analysis_il_config_add_label(config, label)
	}
}
