// SPDX-FileCopyrightText: 2026 MrQuantum1915 <darshanpatelgdh@gmail.com>
// SPDX-FileCopyrightText: 2024 z3phyr <giridh1337@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Finds out what a gadget does, and filters gadgets by it.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import il "rz:il/odin"
import io "rz:io/odin"
import reg "rz:reg/odin"
import util "rz:util/odin"

// Mirrors RzRegisterId.
@(private)
ROLE_SP :: 1
@(private)
ROLE_BP :: 3
@(private = "file")
ROLE_PC :: 0

// Returns whether a gadget of the type ends with the operation. Direct jumps and calls
// are not useful.
@(private)
is_gadget_end :: proc "contextless" (type: Gadget_Type, op: ^arch.Analysis_Op, allow_conditional: bool) -> bool {
	unconditional, conditional: u32
	switch type {
	case .Rop:
		unconditional, conditional = arch.OP_TYPE_RET, arch.OP_TYPE_CRET
	case .Jop:
		unconditional, conditional = arch.OP_TYPE_UJMP, arch.OP_TYPE_UCJMP
	case .Cop:
		unconditional, conditional = arch.OP_TYPE_UCALL, arch.OP_TYPE_UCCALL
	case:
		return false
	}
	// The mask removes the flags of targets in registers and in memory
	kind := u32(op.type) & arch.OP_TYPE_MASK
	return kind == unconditional || allow_conditional && kind == conditional
}

// Returns nil if there are not enough instructions behind the terminator.
@(private)
gadget_terminator :: proc "contextless" (hits: []^Asm_Hit, delay_size: c.int) -> ^Asm_Hit {
	if delay_size < 0 || int(delay_size) + 1 > len(hits) {
		return nil
	}
	return hits[len(hits) - 1 - int(delay_size)]
}

@(private)
is_gadget_terminator :: proc "contextless" (
	core: ^Core,
	type: Gadget_Type,
	hit: ^Asm_Hit,
	allow_conditional: bool,
) -> bool {
	if !util.precondition(hit != nil) {
		return false
	}
	data := ([^]u8)(util.malloc(c.size_t(hit.len)))
	defer util.free(data)
	if data == nil || io.rz_io_nread_at(core.io, hit.addr, data, c.size_t(hit.len)) < 0 {
		return false
	}
	op: arch.Analysis_Op
	arch.rz_analysis_op_init(&op)
	defer arch.rz_analysis_op_fini(&op)
	return(
		arch.rz_analysis_op(core.analysis, &op, hit.addr, data, u64(hit.len), arch.OP_MASK_DISASM) >= 0 &&
		is_gadget_end(type, &op, allow_conditional) \
	)
}

// Returns zero for the number of bits if the value could not be converted.
@(private = "file")
number_of :: proc "contextless" (value: ^il.Value) -> (number: u64, bits: u32) {
	vector := il.rz_il_value_to_bv(value)
	if vector == nil {
		return
	}
	defer util.rz_bv_free(vector)
	return util.rz_bv_to_ut64(vector), util.rz_bv_len(vector)
}

@(private = "file")
sign_extend :: proc "contextless" (value: u64, bits: u32) -> u64 {
	unused_bits := 64 - min(bits, 64)
	return u64(i64(value << unused_bits) >> unused_bits)
}

// The events of one instruction. A read of a variable is only a dependency if there is a
// write or an access to memory behind it.
@(private = "file")
Gadget_Events :: struct {
	core:      ^Core,
	registers: ^reg.Reg,
	info:      ^Gadget_Info,
	// Of ^il.Event
	reads:     util.Pointer_Vector,
}

// Adds a copy of the register, which the event depends on.
@(private = "file")
add_dependency :: proc "contextless" (events: ^Gadget_Events, event: ^il.Event, register: ^Gadget_Register) {
	if register == nil {
		return
	}
	dependency := rz_core_gadget_reg_info_dup(register)
	if dependency == nil {
		return
	}
	#partial switch event.type {
	case .Mem_Read:
		dependency.is_mem_read = true
		dependency.is_mem_write = false
		dependency.is_var_write = false
		dependency.new_val = util.rz_bv_to_ut64(event.data.mem_read.address)
	case .Mem_Write:
		dependency.is_mem_write = true
		dependency.is_mem_read = false
		dependency.is_var_write = false
		dependency.init_val = util.rz_bv_to_ut64(event.data.mem_write.old_value)
		dependency.new_val = util.rz_bv_to_ut64(event.data.mem_write.new_value)
	case .Var_Write:
		// Only the modified register is one which was written, the dependency was read
		register.is_var_write = true
		register.is_mem_read = false
		register.is_mem_write = false
		write := &event.data.var_write
		old_value := il.rz_il_value_to_bv(write.old_value)
		new_value := il.rz_il_value_to_bv(write.new_value)
		if old_value != nil && new_value != nil {
			dependency.new_val = util.rz_bv_to_ut64(new_value)
		}
		util.rz_bv_free(old_value)
		util.rz_bv_free(new_value)
	}
	util.rz_list_append(events.info.dependencies, dependency)
}

// Adds the pending reads as dependencies of the event, the last one first.
@(private = "file")
add_reads :: proc "contextless" (events: ^Gadget_Events, event: ^il.Event) {
	for events.reads.v.len > 0 {
		read_event := (^il.Event)(util.rz_pvector_pop(&events.reads))
		read := &read_event.data.var_read
		is_known :=
			!reg.rz_reg_is_role(events.registers, read.variable, ROLE_SP) &&
			rz_core_gadget_reg_info_has_event(events.info, .Var_Read, read.variable)
		if is_known {
			register := rz_core_gadget_info_get_modified_register(events.info, read.variable)
			add_dependency(events, event, register)
			continue
		}
		value, bits := number_of(read.value)
		if bits == 0 {
			continue
		}
		register := rz_core_gadget_reg_info_new(events.core, read_event, value, value)
		add_dependency(events, event, register)
		rz_core_gadget_reg_info_free(register)
	}
}

@(private = "file")
add_written_register :: proc "contextless" (events: ^Gadget_Events, event: ^il.Event) {
	write := &event.data.var_write
	if !is_general_register(events.registers, write.variable) {
		return
	}
	add_reads(events, event)
	old_value, old_bits := number_of(write.old_value)
	new_value, new_bits := number_of(write.new_value)
	if old_bits == 0 || new_bits == 0 {
		return
	}
	if reg.rz_reg_is_role(events.registers, write.variable, ROLE_SP) {
		// A signed number with the width of the stack pointer
		change := events.info.stack_change + new_value - old_value
		events.info.stack_change = sign_extend(change, new_bits)
	}
	if !rz_core_gadget_info_has_register(events.info, write.variable) {
		register := rz_core_gadget_reg_info_new(events.core, event, old_value, new_value)
		rz_core_gadget_info_add_register(events.info, register, false)
	}
}

@(private = "file")
add_event :: proc "contextless" (events: ^Gadget_Events, event: ^il.Event) {
	#partial switch event.type {
	case .Var_Read:
		value, bits := number_of(event.data.var_read.value)
		if bits == 0 {
			return
		}
		register := rz_core_gadget_info_get_modified_register(events.info, event.data.var_read.variable)
		if register != nil {
			register.new_val = value
		}
		push_pointer(&events.reads, event)
	case .Var_Write:
		add_written_register(events, event)
	case .Mem_Read, .Mem_Write:
		add_reads(events, event)
	case .Pc_Write:
		// The second one of a gadget is taken for a system call
		events.info.is_syscall = events.info.is_syscall || events.info.is_pc_write
		events.info.is_pc_write = true
	}
}

// Lets the VM write into an overlay instead of the IO, whose cache belongs to the user.
// Returns the overlay to release after the VM, or nil.
@(private = "file")
use_memory_overlay :: proc "contextless" (il_vm: ^arch.Analysis_IL_VM) -> ^util.Buffer {
	memory := (^arch.Analysis_IL_Mem)(il_vm.ctx.memory.a)
	overlay := util.rz_buf_new_sparse_overlay(memory.base_buf, .Sparse)
	if overlay == nil {
		return nil
	}
	il_memory := il.rz_il_mem_new_borrowed(overlay, memory.key_size)
	if il_memory == nil {
		util.rz_buf_free(overlay)
		return nil
	}
	il.rz_il_vm_add_mem(il_vm.vm, 0, il_memory)
	return overlay
}

// Executes an instruction in the VM of the analysis, and adds what it does.
@(private = "file")
analyze_instruction :: proc "contextless" (core: ^Core, hit: ^Asm_Hit, info: ^Gadget_Info) {
	il_vm := arch.rz_analysis_get_il_vm(core.analysis)
	events := Gadget_Events {
		core      = core,
		registers = arch.rz_analysis_get_reg(core.analysis),
		info      = info,
	}
	// An instruction without RzIL does not replace the events of the previous one
	il.rz_il_vm_clear_events(il_vm.vm)
	reg.rz_reg_set_value_by_role(events.registers, ROLE_PC, hit.addr)
	// rz_core_il_step() would also change the flags of the registers
	if arch.rz_analysis_il_vm_step(core.analysis, il_vm, events.registers, core.cons) != .Success {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"RzIL: cannot execute the instruction at 0x%08llx of a gadget\n",
			hit.addr,
		)
	}
	if reg.rz_reg_get_list(events.registers, c.int(reg.Register_Type.Gpr)) == nil {
		return
	}
	util.rz_pvector_init(&events.reads, nil)
	defer util.rz_pvector_fini(&events.reads)
	for event in pointers_of(il_vm.vm.events, ^il.Event) {
		add_event(&events, event)
	}
}

// Executes the instructions of a gadget, and adds what they do. Returns false if that is
// not possible.
//
// Each gadget starts with all registers set to zero, so that its description depends on
// nothing else than its code and the memory. The registers, the VM and the IO cache of
// the user are kept.
@(private = "file")
execute_gadget :: proc "contextless" (core: ^Core, hits: []^Asm_Hit, info: ^Gadget_Info) -> bool {
	registers := arch.rz_analysis_get_reg(core.analysis)
	reg.rz_reg_arena_push(registers)
	defer reg.rz_reg_arena_pop(registers)
	reg.rz_reg_arena_zero(registers, c.int(reg.Register_Type.Any))
	user_vm := arch.rz_analysis_get_il_vm(core.analysis)
	defer arch.rz_analysis_set_il_vm(core.analysis, user_vm)
	arch.rz_analysis_set_il_vm(core.analysis, nil)

	if !arch.rz_analysis_il_vm_setup(core.analysis) {
		return false
	}
	overlay := use_memory_overlay(arch.rz_analysis_get_il_vm(core.analysis))
	defer util.rz_buf_free(overlay)
	defer arch.rz_analysis_il_vm_cleanup(core.analysis)
	if overlay == nil {
		return false
	}
	for hit in hits {
		analyze_instruction(core, hit, info)
	}
	return true
}

@(private = "file")
free_info :: proc "c" (info: rawptr) {
	rz_core_gadget_info_free((^Gadget_Info)(info))
}

// Returns the information about the gadget, which the analysis owns, or nil.
@(private)
analyze_gadget :: proc "contextless" (
	core: ^Core,
	type: Gadget_Type,
	allow_conditional: bool,
	hits: []^Asm_Hit,
	delay_size: c.int,
) -> ^Gadget_Info {
	known := arch.rz_analysis_get_gadget_semantics(core.analysis)
	if known == nil {
		known = util.ht_up_new(nil, free_info)
		arch.rz_analysis_set_gadget_semantics(core.analysis, known)
	}
	if !is_gadget_terminator(core, type, gadget_terminator(hits, delay_size), allow_conditional) {
		return nil
	}
	start := hits[0].addr
	size: u32
	for hit in hits {
		size += u32(hit.len)
	}
	// Gadgets with another end can start at the same address
	info := (^Gadget_Info)(util.ht_up_find(known, start, nil))
	if info != nil && info.size == size {
		return info
	}
	info = rz_core_gadget_info_new(start)
	if info == nil {
		return nil
	}
	info.size = size
	if !execute_gadget(core, hits, info) {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "Failed to analyze gadget at 0x%llx\n", start)
	}
	util.ht_up_update(known, start, info)
	return info
}

@(private = "file")
Comparison_Operator :: enum {
	Equal,
	Greater,
	Greater_Equal,
	Less,
	Less_Equal,
}

@(private = "file")
Operator_Text :: struct {
	text:     cstring,
	operator: Comparison_Operator,
}

// Longer texts first
@(private = "file", rodata)
OPERATORS := [?]Operator_Text {
	{">=", .Greater_Equal},
	{"<=", .Less_Equal},
	{"==", .Equal},
	{">", .Greater},
	{"<", .Less},
	{"=", .Equal},
}

@(private = "file")
skip_spaces :: proc "contextless" (text: [^]u8) -> [^]u8 {
	text := text
	for libc.isspace(c.int(text[0])) != 0 {
		text = text[1:]
	}
	return text
}

// Parses a number with an optional operator in front. Without a number it is "== 0".
@(private = "file")
parse_detail :: proc "contextless" (
	core: ^Core,
	text: cstring,
) -> (
	operator: Comparison_Operator,
	value: i64,
	ok: bool,
) {
	if text == nil {
		return .Equal, 0, true
	}
	rest := skip_spaces(([^]u8)(text))
	if rest[0] == 0 {
		return .Equal, 0, true
	}
	for i in 0 ..< len(OPERATORS) {
		if util.rz_str_startswith(cstring(rest), OPERATORS[i].text) {
			operator = OPERATORS[i].operator
			rest = rest[util.strlen(OPERATORS[i].text):]
			break
		}
	}
	rest = skip_spaces(rest)
	if rest[0] == 0 {
		report_error("Missing value after comparison operator\n")
		return
	}
	return operator, i64(util.rz_num_math_ut64(core.num, cstring(rest))), true
}

@(private = "file")
matches_detail :: proc "contextless" (core: ^Core, search: ^Gadget_Search_Context, info: ^Gadget_Info) -> bool {
	value := i64(info.stack_change) if .Stack in search.detail_mask else i64(info.size)
	operator, expected := parse_detail(core, search.greparg) or_return
	switch operator {
	case .Equal:
		return value == expected
	case .Greater:
		return value > expected
	case .Greater_Equal:
		return value >= expected
	case .Less:
		return value < expected
	case .Less_Equal:
		return value <= expected
	}
	return false
}

// Like strtoull() of C23 with base 0.
@(private = "file")
parse_constant :: proc "contextless" (text: cstring) -> u64 {
	if digits, is_negative := util.binary_digits(text); digits != nil {
		value := u64(libc.strtoull(digits, nil, 2))
		return -value if is_negative else value
	}
	return u64(libc.strtoull(text, nil, 0))
}

@(private = "file")
matches_constraint :: proc "contextless" (info: ^Gadget_Info, constraint: ^Gadget_Constraint) -> bool {
	args := constraint.args
	if args[.Dst_Reg] == nil {
		return false
	}
	register := rz_core_gadget_info_get_modified_register(info, args[.Dst_Reg])
	if register == nil {
		return false
	}
	is_read :: proc "contextless" (info: ^Gadget_Info, name: cstring) -> bool {
		return name != nil && rz_core_gadget_reg_info_has_event(info, .Var_Read, name)
	}
	#partial switch constraint.type {
	case .Mov_Const:
		return args[.Src_Const] != nil && register.new_val == parse_constant(args[.Src_Const])
	case .Mov_Reg:
		return is_read(info, args[.Src_Reg])
	case .Mov_Op_Const:
		return args[.Src_Const] != nil && is_read(info, args[.Src_Reg])
	case .Mov_Op_Reg:
		return args[.Src_Reg_Second] != nil && is_read(info, args[.Src_Reg]) && is_read(info, args[.Src_Reg_Second])
	}
	return false
}

// Applies the filters which depend on the behaviour and the address of a gadget.
@(private)
passes_filters :: proc "contextless" (
	core: ^Core,
	search: ^Gadget_Search_Context,
	hits: []^Asm_Hit,
	delay_size: c.int,
	addr: u64,
) -> bool {
	has_constraints := search.constraints != nil && search.constraints.v.len > 0
	if has_constraints || search.detail_mask != {} {
		info := analyze_gadget(core, search.type, search.allow_conditional, hits, delay_size)
		if info == nil {
			return false
		}
		if has_constraints {
			for constraint in pointers_of(search.constraints, ^Gadget_Constraint) {
				if constraint == nil || !matches_constraint(info, constraint) {
					return false
				}
			}
		}
		if search.detail_mask != {} && !matches_detail(core, search, info) {
			return false
		}
	}
	alignment := core.search.alignment
	return alignment == 0 || addr % u64(alignment) == 0
}
