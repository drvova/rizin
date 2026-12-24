// SPDX-FileCopyrightText: 2021 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL VM for the code of the current analysis plugin.
//
// rz_analysis_il_vm_set_float() is in il/analysis_il_long_double.c, because Odin
// has no type for a long double.
package rz_arch

import "core:c"
import cons "rz:cons/odin"
import il "rz:il/odin"
import regs "rz:reg/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_analysis_op :: proc(analysis: ^Analysis, op: ^Analysis_Op, addr: u64, data: [^]u8, length: u64, mask: c.uint) -> c.int ---
	rz_analysis_op_fini :: proc(op: ^Analysis_Op) -> c.bool ---
}

// The number of bytes which are read for an instruction.
@(private = "file")
IL_MAX_INSTRUCTION_SIZE :: 32

// The exceptions which stop the VM, from the configuration. There is no core in
// rz-asm.
@(private = "file")
halt_exceptions :: proc "contextless" (bind: ^util.Core_Bind, core: rawptr) -> il.Exceptions {
	text := bind.cfgGet(core, "rzil.step.events.halt_on_exc") if core != nil else nil
	if text == nil {
		return nil
	}
	switch string(text) {
	case "", "none":
		return nil
	case "all":
		return {.Div_Zero, .Fp_Div_Zero, .Fp_Invalid_Op, .Fp_Overflow, .Fp_Underflow, .Fp_Inexact}
	}
	exceptions: il.Exceptions
	names := util.rz_str_split_duplist_n(text, ",", 0, true)
	if names == nil {
		return nil
	}
	for node := names.head; node != nil; node = node.next {
		name := cstring(node.val)
		switch string(name) {
		case "div0":
			exceptions += {.Div_Zero}
		case "fp_div0":
			exceptions += {.Fp_Div_Zero}
		case "fp_inexact":
			exceptions += {.Fp_Inexact}
		case "fp_underflow":
			exceptions += {.Fp_Underflow}
		case "fp_overflow":
			exceptions += {.Fp_Overflow}
		case "fp_invalid_op":
			exceptions += {.Fp_Invalid_Op}
		case:
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Warn,
				nil,
				"Exception type '%s' in rzil.step.events.halt_on_exc is not handled!\n",
				name,
			)
		}
	}
	util.rz_list_free(names)
	return exceptions
}

@(private = "file")
release_state_variable :: proc "c" (element, user: rawptr) {
	if element != nil {
		il.rz_il_value_free((^Analysis_IL_Init_State_Var)(element).val)
	}
}

@(export)
rz_analysis_il_init_state_new :: proc "c" () -> ^Analysis_IL_Init_State {
	state := (^Analysis_IL_Init_State)(util.calloc(1, size_of(Analysis_IL_Init_State)))
	if state != nil {
		util.rz_vector_init(&state.vars, size_of(Analysis_IL_Init_State_Var), release_state_variable, nil)
	}
	return state
}

// Releases the variables, but not the state itself.
@(export)
rz_analysis_il_init_state_free :: proc "c" (state: ^Analysis_IL_Init_State) {
	if state != nil {
		util.rz_vector_fini(&state.vars)
	}
}

// Sets the initial value of a global variable. The state borrows the name and
// owns the value, which is also released on failure.
@(export)
rz_analysis_il_init_state_set_var :: proc "c" (
	state: ^Analysis_IL_Init_State,
	name: cstring,
	value: ^il.Value,
) {
	if !util.precondition(state != nil && name != nil && value != nil) {
		return
	}
	variable := Analysis_IL_Init_State_Var{name, value}
	if util.rz_vector_push(&state.vars, &variable) == nil {
		il.rz_il_value_free(value)
	}
}

@(private = "file")
release_label :: proc "c" (label: rawptr) {
	il.rz_il_effect_label_free((^il.Label)(label))
}

@(export)
rz_analysis_il_config_new :: proc "c" (pc_size: u32, big_endian: c.bool, mem_key_size: u32) -> ^Analysis_IL_Config {
	if !util.precondition(pc_size != 0 && mem_key_size != 0) {
		return nil
	}
	config := (^Analysis_IL_Config)(util.calloc(1, size_of(Analysis_IL_Config)))
	if config == nil {
		return nil
	}
	config.pc_size = pc_size
	config.big_endian = big_endian
	config.mem_key_size = mem_key_size
	util.rz_pvector_init(&config.labels, release_label)
	return config
}

@(export)
rz_analysis_il_config_free :: proc "c" (config: ^Analysis_IL_Config) {
	if config == nil {
		return
	}
	rz_analysis_il_init_state_free(config.init_state)
	util.free(config.init_state)
	util.rz_pvector_fini(&config.labels)
	util.free(config)
}

// Makes a label available in the VMs of this config, which owns it.
@(export)
rz_analysis_il_config_add_label :: proc "c" (config: ^Analysis_IL_Config, label: ^il.Label) {
	if util.precondition(config != nil && label != nil) {
		il_push_pointer(&config.labels, label)
	}
}

// Binds the variables to the registers of the profile which the plugin supplies.
// The user can change analysis.reg, but plugins expect exactly their own profile.
// The synchronization adjusts the contents of the registers if necessary.
@(private = "file")
bind_registers :: proc "contextless" (analysis: ^Analysis, config: ^Analysis_IL_Config) -> ^il.Register_Bindings {
	if analysis.cur.get_reg_profile == nil {
		return nil
	}
	reg := regs.rz_reg_new()
	if reg == nil {
		return nil
	}
	defer regs.rz_reg_free(reg)
	profile := analysis.cur.get_reg_profile(analysis)
	if profile == nil {
		return nil
	}
	is_valid := regs.rz_reg_set_profile_string(reg, profile)
	util.free(rawptr(profile))
	if !is_valid {
		return nil
	}
	if config.reg_bindings == nil {
		return il.rz_il_reg_binding_derive(reg)
	}
	count: c.size_t
	for config.reg_bindings[count] != nil {
		count += 1
	}
	return il.rz_il_reg_binding_exactly(reg, count, config.reg_bindings)
}

@(private = "file")
release_memory :: proc "c" (element, user: rawptr) {
	util.rz_buf_free((^Analysis_IL_Mem)(element).base_buf)
}

@(private = "file")
initialize_context :: proc "contextless" (ctx: ^Analysis_IL_Context, analysis: ^Analysis) -> bool {
	ctx.config = analysis.cur.il_config(analysis)
	if ctx.config == nil {
		return false
	}
	ctx.reg_binding = bind_registers(analysis, ctx.config)
	if ctx.reg_binding == nil {
		return false
	}
	// Only a single memory, which is bound to io, is supported.
	memory := Analysis_IL_Mem {
		type     = .Io,
		key_size = ctx.config.mem_key_size,
		base_buf = util.rz_buf_new_with_io(&analysis.iob),
	}
	if memory.base_buf == nil {
		return false
	}
	if util.rz_vector_push(&ctx.memory, &memory) == nil {
		util.rz_buf_free(memory.base_buf)
		return false
	}
	return true
}

// Resolves a concrete IL context from the config of the current plugin.
@(export)
rz_analysis_il_context_resolve :: proc "c" (analysis: ^Analysis) -> ^Analysis_IL_Context {
	if !util.precondition(analysis != nil && analysis.cur != nil && analysis.cur.il_config != nil) {
		return nil
	}
	ctx := (^Analysis_IL_Context)(util.calloc(1, size_of(Analysis_IL_Context)))
	if ctx == nil {
		return nil
	}
	util.rz_vector_init(&ctx.memory, size_of(Analysis_IL_Mem), release_memory, nil)
	if !initialize_context(ctx, analysis) {
		rz_analysis_il_context_free(ctx)
		return nil
	}
	return ctx
}

@(export)
rz_analysis_il_context_free :: proc "c" (ctx: ^Analysis_IL_Context) {
	if ctx == nil {
		return
	}
	rz_analysis_il_config_free(ctx.config)
	il.rz_il_reg_binding_free(ctx.reg_binding)
	util.rz_vector_fini(&ctx.memory)
	util.free(ctx)
}

// Creates a VM for the current plugin. The initial values of the variables come
// from reg, which can be nil, unless the plugin overrides them.
@(export)
rz_analysis_il_vm_new :: proc "c" (analysis: ^Analysis, reg: ^regs.Reg) -> ^Analysis_IL_VM {
	if !util.precondition(analysis != nil && analysis.cur != nil && analysis.cur.il_config != nil) {
		return nil
	}
	ctx := rz_analysis_il_context_resolve(analysis)
	if ctx == nil {
		return nil
	}
	vm := (^Analysis_IL_VM)(util.calloc(1, size_of(Analysis_IL_VM)))
	if vm != nil {
		vm.vm = create_vm(analysis, ctx)
	}
	if vm == nil || vm.vm == nil {
		util.free(vm)
		rz_analysis_il_context_free(ctx)
		return nil
	}
	vm.ctx = ctx
	set_initial_state(vm, ctx.config.init_state, reg)
	return vm
}

@(export)
rz_analysis_il_vm_free :: proc "c" (vm: ^Analysis_IL_VM) {
	if vm == nil {
		return
	}
	il.rz_il_vm_free(vm.vm)
	rz_analysis_il_context_free(vm.ctx)
	util.free(vm)
}

@(private = "file")
create_vm :: proc "contextless" (analysis: ^Analysis, ctx: ^Analysis_IL_Context) -> ^il.Vm {
	vm := il.rz_il_vm_new(
		0,
		ctx.config.pc_size,
		ctx.config.big_endian,
		halt_exceptions(&analysis.coreb, analysis.core),
	)
	if vm == nil {
		return nil
	}
	il.rz_il_vm_setup_reg_binding(vm, ctx.reg_binding)
	for &memory in ([^]Analysis_IL_Mem)(ctx.memory.a)[:ctx.memory.len] {
		il.rz_il_vm_add_mem(vm, 0, il.rz_il_mem_new_borrowed(memory.base_buf, memory.key_size))
	}
	for label in util.pointers(&ctx.config.labels) {
		il.rz_il_vm_add_label(vm, il.rz_il_effect_label_dup((^il.Label)(label)))
	}
	return vm
}

@(private = "file")
set_initial_state :: proc "contextless" (vm: ^Analysis_IL_VM, state: ^Analysis_IL_Init_State, reg: ^regs.Reg) {
	if reg != nil {
		il.rz_il_vm_sync_from_reg(vm.vm, vm.ctx.reg_binding, reg)
	}
	if state == nil {
		return
	}
	for variable in ([^]Analysis_IL_Init_State_Var)(state.vars.a)[:state.vars.len] {
		il.rz_il_vm_set_global_var(vm.vm, variable.name, il.rz_il_value_dup(variable.val))
	}
	if state.cb != nil {
		state.cb(vm, reg)
	}
}

// Like rz_il_vm_sync_from_reg(), with the binding of the VM.
@(export)
rz_analysis_il_vm_sync_from_reg :: proc "c" (vm: ^Analysis_IL_VM, reg: ^regs.Reg) {
	if util.precondition(vm != nil && reg != nil) {
		il.rz_il_vm_sync_from_reg(vm.vm, vm.ctx.reg_binding, reg)
	}
}

// Like rz_il_vm_sync_to_reg(), with the binding of the VM.
@(export)
rz_analysis_il_vm_sync_to_reg :: proc "c" (vm: ^Analysis_IL_VM, reg: ^regs.Reg) -> c.bool {
	if !util.precondition(vm != nil && reg != nil) {
		return false
	}
	return il.rz_il_vm_sync_to_reg(vm.vm, vm.ctx.reg_binding, reg)
}

@(private = "file")
print_step :: proc "contextless" (vm: ^Analysis_IL_VM, op: ^Analysis_Op, code: []u8, addr: u64, output: ^cons.Cons) {
	text: util.String_Buffer
	util.rz_strbuf_init(&text)
	defer util.rz_strbuf_fini(&text)
	il.rz_il_op_effect_stringify(op.il_op, &text, false)
	util.rz_strbuf_append(&text, "\n")
	for event in util.pointers(vm.vm.events) {
		il.rz_il_event_stringify((^il.Event)(event), &text)
		util.rz_strbuf_append(&text, "\n")
	}

	cons.rz_cons_printf(output, "0x%08llx [", addr)
	for byte in code[:clamp(int(op.size), 0, len(code))] {
		cons.rz_cons_printf(output, "%02x", c.uint(byte))
	}
	cons.rz_cons_printf(output, "] %s\n%s\n", op.mnemonic, util.rz_strbuf_get(&text))
	cons.rz_cons_flush(output)
}

// Executes the instruction at the program counter.
@(private = "file")
step_instruction :: proc "contextless" (
	analysis: ^Analysis,
	vm: ^Analysis_IL_VM,
	op: ^Analysis_Op,
	output: ^cons.Cons,
	with_events: bool,
) -> Analysis_IL_Step_Result {
	addr := util.rz_bv_to_ut64(vm.vm.pc)
	code: [IL_MAX_INSTRUCTION_SIZE]u8
	analysis.cb.read_at(analysis, addr, raw_data(&code), size_of(code))
	MASK :: OP_MASK_IL | OP_MASK_HINT | OP_MASK_DISASM
	if rz_analysis_op(analysis, op, addr, raw_data(&code), size_of(code), MASK) < 0 {
		return .Invalid_Op
	}
	if op.il_op == nil {
		return .Unimplemented_Il
	}
	if !il.rz_il_vm_step(vm.vm, op.il_op, addr + u64(max(op.size, 1))) {
		return .Il_Runtime_Error
	}
	if with_events {
		print_step(vm, op, code[:], addr, output)
	}
	return .Success
}

@(private = "file")
step_while :: proc "contextless" (
	analysis: ^Analysis,
	vm: ^Analysis_IL_VM,
	reg: ^regs.Reg,
	with_events: bool,
	output: ^cons.Cons,
	condition: Analysis_IL_VM_Cond_Callback,
	user: rawptr,
) -> Analysis_IL_Step_Result {
	if !util.precondition(analysis != nil && vm != nil) {
		return .Success
	}
	if analysis.cur == nil || analysis.cb.read_at == nil {
		return .Not_Set_Up
	}
	if reg != nil {
		rz_analysis_il_vm_sync_from_reg(vm, reg)
	}
	result := Analysis_IL_Step_Result.Success
	for result == .Success && condition(vm, user) {
		op: Analysis_Op
		result = step_instruction(analysis, vm, &op, output, with_events)
		rz_analysis_op_fini(&op)
	}
	if reg != nil {
		rz_analysis_il_vm_sync_to_reg(vm, reg)
	}
	return result
}

// Executes instructions until the condition is false or one fails. The registers
// in reg, which can be nil, are copied to the VM before and back afterwards.
@(export)
rz_analysis_il_vm_step_while :: proc "c" (
	analysis: ^Analysis,
	vm: ^Analysis_IL_VM,
	reg: ^regs.Reg,
	output: ^cons.Cons,
	condition: Analysis_IL_VM_Cond_Callback,
	user: rawptr,
) -> Analysis_IL_Step_Result {
	return step_while(analysis, vm, reg, false, output, condition, user)
}

// Same as rz_analysis_il_vm_step_while(), but prints each instruction and the
// changes which it makes.
@(export)
rz_analysis_il_vm_step_while_with_events :: proc "c" (
	analysis: ^Analysis,
	vm: ^Analysis_IL_VM,
	reg: ^regs.Reg,
	output: ^cons.Cons,
	condition: Analysis_IL_VM_Cond_Callback,
	user: rawptr,
) -> Analysis_IL_Step_Result {
	return step_while(analysis, vm, reg, true, output, condition, user)
}

@(private = "file")
is_first_step :: proc "c" (vm: ^Analysis_IL_VM, user: rawptr) -> c.bool {
	is_done := (^bool)(user)
	defer is_done^ = true
	return c.bool(!is_done^)
}

@(export)
rz_analysis_il_vm_step :: proc "c" (
	analysis: ^Analysis,
	vm: ^Analysis_IL_VM,
	reg: ^regs.Reg,
	output: ^cons.Cons,
) -> Analysis_IL_Step_Result {
	is_done: bool
	return step_while(analysis, vm, reg, false, output, is_first_step, &is_done)
}

// Creates the VM which the user works with, or replaces it. The registers get the
// initial values which the plugin overrides.
@(export)
rz_analysis_il_vm_setup :: proc "c" (analysis: ^Analysis) -> c.bool {
	if !util.precondition(analysis != nil) {
		return false
	}
	rz_analysis_il_vm_cleanup(analysis)
	if analysis.cur == nil || analysis.cur.il_config == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"Could not set up VM. Analysis plugin or RZIL config was NULL.\n",
		)
		return false
	}
	analysis.il_vm = rz_analysis_il_vm_new(analysis, analysis.reg)
	if analysis.il_vm == nil {
		return false
	}
	il.rz_il_vm_sync_to_reg(analysis.il_vm.vm, analysis.il_vm.ctx.reg_binding, analysis.reg)
	return true
}

@(export)
rz_analysis_il_vm_cleanup :: proc "c" (analysis: ^Analysis) {
	if util.precondition(analysis != nil) {
		rz_analysis_il_vm_free(analysis.il_vm)
		analysis.il_vm = nil
	}
}

// Takes the ownership of the value, which can be nil.
@(private = "file")
set_variable :: proc "contextless" (analysis: ^Analysis, name: cstring, value: ^il.Value) -> c.bool {
	if value == nil {
		return false
	}
	il.rz_il_vm_set_global_var(analysis.il_vm.vm, name, value)
	rz_analysis_il_vm_sync_to_reg(analysis.il_vm, analysis.reg)
	return true
}

// Sets a global variable or "PC" of the VM which the user works with.
@(export)
rz_analysis_il_vm_set_unsigned :: proc "c" (analysis: ^Analysis, name: cstring, value: u64) -> c.bool {
	if !util.precondition(analysis != nil) {
		return false
	}
	if analysis.il_vm == nil || util.str_is_empty(name) {
		return false
	}
	vm := analysis.il_vm.vm
	if util.strcmp(name, "PC") == 0 {
		util.rz_bv_set_from_ut64(vm.pc, value)
		return true
	}
	variable := il.rz_il_vm_get_var(vm, .Global, name)
	if variable == nil || variable.sort.type != .Bit_Vector {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"RzIL: cannot set non-bitvector var with a bitvector\n",
		)
		return false
	}
	bits := util.rz_bv_new_from_ut64(variable.sort.props.bv.length, value)
	return set_variable(analysis, name, il.rz_il_value_new_bitv(bits))
}

@(export)
rz_analysis_il_vm_set_bool :: proc "c" (analysis: ^Analysis, name: cstring, value: c.bool) -> c.bool {
	if !util.precondition(analysis != nil && name != nil) {
		return false
	}
	if analysis.il_vm == nil || util.str_is_empty(name) {
		return false
	}
	variable := il.rz_il_vm_get_var(analysis.il_vm.vm, .Global, name)
	if variable == nil || variable.sort.type != .Bool {
		util.rz_log(#procedure, #file, #line, .Error, nil, "RzIL: cannot set non-bool var with a bool\n")
		return false
	}
	return set_variable(analysis, name, il.rz_il_value_new_bool(il.rz_il_bool_new(value)))
}
