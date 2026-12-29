// SPDX-FileCopyrightText: 2021 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Emulation with RzIL.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import il "rz:il/odin"
import util "rz:util/odin"

// The standard output breaks the line after so many characters.
@(private = "file")
MAX_STATUS_WIDTH :: 95

// Prints variables of the VM. Only the member for the mode is set.
@(private = "file")
Status_Printer :: struct {
	console: ^cons.Cons,
	mode:    Output_Mode,
	line:    ^util.String_Buffer,
	table:   ^util.Table,
	pj:      ^util.Pj,
}

@(private = "file")
print_variable :: proc "contextless" (printer: Status_Printer, name, type, value: cstring) {
	#partial switch printer.mode {
	case .Standard:
		util.rz_strbuf_appendf(printer.line, " %s: %s", name, value)
	case .Table:
		util.rz_table_add_rowf(printer.table, "sss", name, type, value)
	case .Json:
		util.pj_ks(printer.pj, name, value)
	case:
		cons.rz_cons_printf(printer.console, "%s\n", value)
	}
}

@(private = "file")
print_bit_vector :: proc "contextless" (
	printer: Status_Printer,
	name: cstring,
	number: ^util.Bit_Vector,
) {
	text := util.rz_bv_as_hex_string(number, true)
	print_variable(printer, name, "bitv", text)
	util.free(rawptr(text))
}

@(private = "file")
print_value :: proc "contextless" (printer: Status_Printer, name: cstring, value: ^il.Value) {
	switch value.type {
	case .Bit_Vector:
		print_bit_vector(printer, name, value.data.bv)
	case .Bool:
		if printer.mode == .Json {
			util.pj_kb(printer.pj, name, value.data.b.b)
		} else {
			print_variable(printer, name, "bool", "true" if value.data.b.b else "false")
		}
	case .Float:
		text := util.rz_float_as_hex_string(value.data.f, true)
		print_variable(printer, name, "float", text)
		util.free(rawptr(text))
	case:
		util.warn_if_reached()
	}
}

@(private = "file")
compare_variables :: proc "c" (a, b, user: rawptr) -> c.int {
	return util.strcmp((^il.Variable)(a).name, (^il.Variable)(b).name)
}

@(private = "file")
initialized_vm :: proc "contextless" (core: ^Core) -> ^arch.Analysis_IL_VM {
	vm := arch.rz_analysis_get_il_vm(core.analysis)
	if vm == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"RzIL: Run 'aezi' first to initialize the VM\n",
		)
	}
	return vm
}

// Prints one variable, or all of them if name is nil.
rz_core_analysis_il_vm_status :: proc "c" (core: ^Core, name: cstring, mode: Output_Mode) -> c.bool {
	analysis_vm := initialized_vm(core)
	if analysis_vm == nil {
		return false
	}
	vm := analysis_vm.vm
	printer := Status_Printer {
		console = core.cons,
		mode    = mode,
	}
	#partial switch mode {
	case .Standard:
		printer.line = util.rz_strbuf_new("")
	case .Table:
		printer.table = util.rz_table_new()
		util.rz_table_set_columnsf(
			printer.table,
			"sss",
			cstring("variable"),
			cstring("type"),
			cstring("value"),
		)
	case .Json:
		printer.pj = util.pj_new()
		util.pj_o(printer.pj)
	}

	if name == nil || name == "PC" {
		print_bit_vector(printer, "PC", vm.pc)
	}
	variables := il.rz_il_vm_get_all_vars(vm, .Global)
	if variables != nil {
		util.rz_pvector_sort(variables, compare_variables, nil)
		for variable in ([^]^il.Variable)(variables.v.a)[:variables.v.len] {
			if name != nil && name != variable.name {
				continue
			}
			value := il.rz_il_vm_get_var_value(vm, .Global, variable.name)
			if value == nil {
				continue
			}
			print_value(printer, variable.name, value)
			if name != nil {
				break
			}
			if mode == .Standard && util.rz_strbuf_length(printer.line) > MAX_STATUS_WIDTH {
				cons.rz_cons_println(core.cons, cstring(util.rz_strbuf_get(printer.line)))
				util.rz_strbuf_fini(printer.line)
			}
		}
		util.rz_pvector_free(variables)
	}

	#partial switch mode {
	case .Standard:
		if util.rz_strbuf_length(printer.line) > 0 {
			cons.rz_cons_println(core.cons, cstring(util.rz_strbuf_get(printer.line)))
		}
		util.rz_strbuf_free(printer.line)
	case .Table:
		text := util.rz_table_tostring(printer.table)
		cons.rz_cons_println(core.cons, cstring(text))
		util.free(text)
		util.rz_table_free(printer.table)
	case .Json:
		util.pj_end(printer.pj)
		cons.rz_cons_println(core.cons, cstring(util.pj_string(printer.pj)))
		util.pj_free(printer.pj)
	}
	return true
}

@(private = "file")
finish_step :: proc "contextless" (
	core: ^Core,
	vm: ^arch.Analysis_IL_VM,
	result: arch.Analysis_IL_Step_Result,
) -> bool {
	if result == .Success {
		rz_core_reg_update_flags(core)
		return true
	}
	// The VM knows where it stopped. The PC register can be stale: when an architecture binds it as
	// an IL variable, the sync from the VM overwrites it with the old value of that variable.
	addr := util.rz_bv_to_ut64(vm.vm.pc)
	format: cstring = "RzIL: stepping failed with PC at 0x%llx.\n"
	#partial switch result {
	case .Unimplemented_Il:
		format = "RzIL: lifting not implemented at address 0x%08llx\n"
	case .Invalid_Op:
		format = "RzIL: invalid instruction at address 0x%08llx\n"
	}
	util.rz_log(#procedure, #file, #line, .Error, nil, format, addr)
	return false
}

@(private = "file")
is_interrupted :: proc "contextless" (core: ^Core) -> bool {
	if !util.rz_interrupt_is_breaked(core.intr) {
		return false
	}
	cons.rz_cons_strcat(core.cons, "Stepping was interrupted.\n")
	return true
}

@(private = "file")
Step_Counter :: struct {
	core:      ^Core,
	remaining: u64,
}

@(private = "file")
should_step_count :: proc "c" (vm: ^arch.Analysis_IL_VM, user: rawptr) -> c.bool {
	counter := (^Step_Counter)(user)
	if is_interrupted(counter.core) || counter.remaining == 0 {
		return false
	}
	counter.remaining -= 1
	return true
}

// Does count steps from the PC of the analysis registers.
@(export)
rz_core_il_step :: proc "c" (core: ^Core, count: u64) -> c.bool {
	if !util.precondition(core != nil && count != 0) {
		return false
	}
	vm := initialized_vm(core)
	if vm == nil {
		return false
	}
	counter := Step_Counter{core, count}
	reg := arch.rz_analysis_get_reg(core.analysis)
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	result := arch.rz_analysis_il_vm_step_while(
		core.analysis,
		vm,
		reg,
		core.cons,
		should_step_count,
		&counter,
	)
	return c.bool(finish_step(core, vm, result))
}

@(private = "file")
Step_Target :: struct {
	core:      ^Core,
	addr:      u64,
	has_limit: bool,
	// One more than the number of allowed steps, thus 0 means that there were too many.
	remaining: u64,
}

@(private = "file")
should_step_until :: proc "c" (vm: ^arch.Analysis_IL_VM, user: rawptr) -> c.bool {
	target := (^Step_Target)(user)
	if is_interrupted(target.core) || util.rz_bv_to_ut64(vm.vm.pc) == target.addr {
		return false
	}
	if target.has_limit {
		target.remaining -= 1
		return target.remaining != 0
	}
	return true
}

@(private = "file")
step_until :: proc "contextless" (core: ^Core, addr: u64, with_events: bool) -> bool {
	vm := initialized_vm(core)
	if vm == nil {
		return false
	}
	max_steps := i64(config.rz_config_get_i(core.config, "rzil.step.max"))
	target := Step_Target {
		core      = core,
		addr      = addr,
		has_limit = max_steps > 0,
		remaining = u64(max_steps) + 1 if max_steps > 0 else 0,
	}
	step_while :=
		arch.rz_analysis_il_vm_step_while_with_events if with_events else arch.rz_analysis_il_vm_step_while
	reg := arch.rz_analysis_get_reg(core.analysis)
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	result := step_while(core.analysis, vm, reg, core.cons, should_step_until, &target)
	if !finish_step(core, vm, result) {
		return false
	}
	if target.has_limit && target.remaining == 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"RzIL: reached rzil.step.max limit (%llu) before reaching 0x%llx\n",
			u64(max_steps),
			addr,
		)
		return false
	}
	return true
}

// Steps from the PC of the analysis registers until it has the address. Fails after rzil.step.max
// steps if that is not 0.
@(export)
rz_core_il_step_until :: proc "c" (core: ^Core, addr: u64) -> c.bool {
	if !util.precondition(core != nil) {
		return false
	}
	return c.bool(step_until(core, addr, false))
}

// Also prints what the steps read and wrote.
@(export)
rz_core_il_step_until_with_events :: proc "c" (core: ^Core, addr: u64) -> c.bool {
	if !util.precondition(core != nil) {
		return false
	}
	return c.bool(step_until(core, addr, true))
}

// Does one step. Its events go to pj, or to the console if that is nil.
rz_core_analysis_il_step_with_events :: proc "c" (core: ^Core, pj: ^util.Pj) -> c.bool {
	vm := initialized_vm(core)
	if vm == nil || !rz_core_il_step(core, 1) {
		return false
	}
	show_reads := config.rz_config_get_b(core.config, "rzil.step.events.read")
	show_writes := config.rz_config_get_b(core.config, "rzil.step.events.write")
	if !show_reads && !show_writes {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"RzIL: cannot print events when all the events are disabled.\n",
		)
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"RzIL: please set 'rzil.step.events.read' or/and 'rzil.step.events.write' to true and try again.\n",
		)
		return false
	}
	buffer: util.String_Buffer
	util.rz_strbuf_init(&buffer)
	events := &vm.vm.events.v
	for event in ([^]^il.Event)(events.a)[:events.len] {
		is_read := event.type == .Mem_Read || event.type == .Var_Read
		if !(show_reads if is_read else show_writes) {
			continue
		}
		if pj != nil {
			il.rz_il_event_json(event, pj)
		} else {
			il.rz_il_event_stringify(event, &buffer)
			util.rz_strbuf_append(&buffer, "\n")
		}
	}
	if pj == nil {
		cons.rz_cons_strcat(core.cons, cstring(util.rz_strbuf_get(&buffer)))
	}
	util.rz_strbuf_fini(&buffer)
	return true
}
