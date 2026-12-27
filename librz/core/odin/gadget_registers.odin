// SPDX-FileCopyrightText: 2026 MrQuantum1915 <darshanpatelgdh@gmail.com>
// SPDX-FileCopyrightText: 2024 z3phyr <giridh1337@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The types of rz_gadget.h, and the registers which a gadget reads and changes.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import il "rz:il/odin"
import reg "rz:reg/odin"
import util "rz:util/odin"

// Mirrors RzGadgetRegInfo.
Gadget_Register :: struct {
	name:                  cstring,
	is_mem_read:           c.bool,
	is_pc_write:           c.bool,
	is_var_read:           c.bool,
	is_var_write:          c.bool,
	is_mem_write:          c.bool,
	init_val:              u64,
	new_val:               u64,
	bits:                  u64,
	// Not used yet
	value_transformations: rawptr,
}

#assert(offset_of(Gadget_Register, is_mem_write) == 12)
#assert(offset_of(Gadget_Register, init_val) == 16)
#assert(size_of(Gadget_Register) == 48)

// Mirrors RzGadgetInfo.
Gadget_Info :: struct {
	address:            u64,
	stack_change:       u64,
	curr_pc_val:        u64,
	size:               u32,
	is_pc_write:        c.bool,
	is_syscall:         c.bool,
	analysis_cache:     ^util.Iterator,
	// Of ^Gadget_Register
	modified_registers: ^util.Pointer_Vector,
	// Of ^Gadget_Register, in the order of the events
	dependencies:       ^util.List,
}

#assert(offset_of(Gadget_Info, is_syscall) == 29)
#assert(offset_of(Gadget_Info, dependencies) == 48)
#assert(size_of(Gadget_Info) == 56)

// Mirrors RzGadgetType: return-, jump- and call-oriented programming.
Gadget_Type :: enum c.uint {
	Rop,
	Jop,
	Cop,
}

// Mirrors RzGadgetCacheNode.
Gadget_Cache_Node :: struct {
	using rb:   util.RB_Node,
	addr:       u64,
	// Of ^Asm_Hit
	hitlist:    ^util.Pointer_Vector,
	delay_size: c.int,
}

#assert(offset_of(Gadget_Cache_Node, rb) == 0)
#assert(offset_of(Gadget_Cache_Node, delay_size) == 40)
#assert(size_of(Gadget_Cache_Node) == 48)

// Mirrors RzGadgetILInstructionType.
Gadget_Constraint_Type :: enum c.uint {
	Mov_Const,
	Mov_Reg,
	Mov_Op_Const,
	Mov_Op_Reg,
	Syscall,
}

// Mirrors RzGadgetArgType.
Gadget_Argument :: enum {
	Src_Reg,
	Dst_Reg,
	Src_Const,
	Src_Reg_Second,
	Op,
}

// Mirrors RzGadgetConstraint.
Gadget_Constraint :: struct {
	type: Gadget_Constraint_Type,
	args: [Gadget_Argument]cstring,
}

#assert(offset_of(Gadget_Constraint, args) == 8)
#assert(size_of(Gadget_Constraint) == 48)

// Mirrors the flags of RzGadgetRequestMask.
Gadget_Request :: enum {
	Print,
	Print_Detail,
	Analyze,
}

Gadget_Requests :: distinct bit_set[Gadget_Request;c.uint]

// Mirrors the flags of RzGadgetDetailSearchMask.
Gadget_Detail :: enum {
	Stack,
	Size,
}

Gadget_Details :: distinct bit_set[Gadget_Detail;c.uint]

// Mirrors RzGadgetSearchContext.
Gadget_Search_Context :: struct {
	type:              Gadget_Type,
	// Number of instructions
	max_instr:         c.size_t,
	// Print also all parts at the end of a gadget with at least two instructions
	subchains:         c.bool,
	allow_conditional: c.bool,
	comments:          c.bool,
	greparg:           cstring,
	arch:              cstring,
	regexp:            c.bool,
	cache:             c.bool,
	mask:              Gadget_Requests,
	detail_mask:       Gadget_Details,
	state:             ^Command_Output,
	increment:         c.int,
	// 0 is no limit
	max_count:         u64,
	from:              u64,
	to:                u64,
	// Private in C, and not used here
	end_list:          ^util.List,
	unique_hitlists:   ^util.HtSU,
	// Append the results to buf instead of printing them
	ret_val:           c.bool,
	buf:               ^util.String_Buffer,
	// Of ^Gadget_Constraint
	constraints:       ^util.Pointer_Vector,
}

#assert(offset_of(Gadget_Search_Context, greparg) == 24)
#assert(offset_of(Gadget_Search_Context, mask) == 44)
#assert(offset_of(Gadget_Search_Context, max_count) == 72)
#assert(offset_of(Gadget_Search_Context, constraints) == 128)
#assert(size_of(Gadget_Search_Context) == 136)

// Mirrors RzGadgetEvent.
Gadget_Event :: enum c.uint {
	Var_Read,
	Var_Write,
	Mem_Read,
	Mem_Write,
	Pc_Write,
}

// Mirrors rz_gadget_event_check_fn.
Gadget_Event_Check :: proc "c" (register: ^Gadget_Register) -> c.bool

@(private = "file")
is_var_read :: proc "c" (register: ^Gadget_Register) -> c.bool {
	return register.is_var_read && !register.is_mem_read && !register.is_var_write && !register.is_mem_write
}

@(private = "file")
is_var_write :: proc "c" (register: ^Gadget_Register) -> c.bool {
	return register.is_var_write
}

@(private = "file")
is_mem_read :: proc "c" (register: ^Gadget_Register) -> c.bool {
	return register.is_mem_read
}

@(private = "file")
is_mem_write :: proc "c" (register: ^Gadget_Register) -> c.bool {
	return register.is_mem_write
}

@(private = "file")
is_pc_write :: proc "c" (register: ^Gadget_Register) -> c.bool {
	return register.is_pc_write
}

@(private)
rz_gadget_event_functions: [Gadget_Event]Gadget_Event_Check = {
	.Var_Read  = is_var_read,
	.Var_Write = is_var_write,
	.Mem_Read  = is_mem_read,
	.Mem_Write = is_mem_write,
	.Pc_Write  = is_pc_write,
}

@(private = "file")
is_valid_event :: #force_inline proc "contextless" (event: Gadget_Event) -> bool {
	return int(event) < len(Gadget_Event)
}

// nil is equal to nil. Mirrors RZ_STR_EQ().
@(private)
is_same_text :: #force_inline proc "contextless" (a, b: cstring) -> bool {
	return util.rz_str_cmp(a, b, -1) == 0
}

@(private = "file")
free_register :: proc "c" (register: rawptr) {
	rz_core_gadget_reg_info_free((^Gadget_Register)(register))
}

@(export)
rz_core_gadget_reg_info_free :: proc "c" (register: ^Gadget_Register) {
	if register != nil {
		util.free(rawptr(register.name))
		util.free(register.value_transformations)
		util.free(register)
	}
}

@(private)
is_general_register :: proc "contextless" (registers: ^reg.Reg, name: cstring) -> bool {
	items := reg.rz_reg_get_list(registers, c.int(reg.Register_Type.Gpr))
	if items == nil {
		return false
	}
	node := items.head
	for item in next_list_value(&node, ^reg.Item) {
		if item.type == .Gpr && is_same_text(name, item.name) {
			return true
		}
	}
	return false
}

// Returns nil if the event does not read or write a general purpose register.
@(export)
rz_core_gadget_reg_info_new :: proc "c" (
	core: ^Core,
	event: ^il.Event,
	init_val, new_val: u64,
) -> ^Gadget_Register {
	if !util.precondition(core != nil && event != nil) {
		return nil
	}
	name: cstring
	#partial switch event.type {
	case .Var_Read:
		name = event.data.var_read.variable
	case .Var_Write:
		name = event.data.var_write.variable
	}
	if name == nil || !is_general_register(arch.rz_analysis_get_reg(core.analysis), name) {
		return nil
	}
	register := new_zeroed(Gadget_Register)
	if register == nil {
		return nil
	}
	register^ = {
		name         = util.rz_str_dup(name),
		is_var_read  = event.type == .Var_Read,
		is_var_write = event.type == .Var_Write,
		init_val     = init_val,
		new_val      = new_val,
		bits         = u64(arch.rz_asm_get_bits(core.rasm)),
	}
	return register
}

@(export)
rz_core_gadget_reg_info_dup :: proc "c" (source: ^Gadget_Register) -> ^Gadget_Register {
	if !util.precondition(source != nil) {
		return nil
	}
	register := new_zeroed(Gadget_Register)
	if register != nil {
		register^ = source^
		register.name = util.rz_str_dup(source.name)
		register.value_transformations = nil
	}
	return register
}

@(export)
rz_core_gadget_info_new :: proc "c" (address: u64) -> ^Gadget_Info {
	info := new_zeroed(Gadget_Info)
	if info != nil {
		info.address = address
		info.curr_pc_val = address
		info.modified_registers = util.rz_pvector_new(free_register)
		info.dependencies = util.rz_list_newf(free_register)
	}
	return info
}

@(export)
rz_core_gadget_info_free :: proc "c" (info: ^Gadget_Info) {
	if info == nil {
		return
	}
	util.rz_pvector_free(info.modified_registers)
	util.rz_list_free(info.dependencies)
	util.rz_iterator_fini(info.analysis_cache)
	util.free(info)
}

@(private)
push_pointer :: #force_inline proc "contextless" (vector: ^util.Pointer_Vector, value: rawptr) {
	value := value
	util.rz_vector_push(&vector.v, &value)
}

// Takes over the register if it is not a dependency. Dependencies are not added.
@(export)
rz_core_gadget_info_add_register :: proc "c" (
	info: ^Gadget_Info,
	register: ^Gadget_Register,
	is_dependency: c.bool,
) {
	if util.precondition(info != nil) && !is_dependency && register != nil {
		push_pointer(info.modified_registers, register)
	}
}

@(private = "file")
find_modified_register :: proc "contextless" (info: ^Gadget_Info, name: cstring) -> ^Gadget_Register {
	for register in pointers_of(info.modified_registers, ^Gadget_Register) {
		if is_same_text(register.name, name) {
			return register
		}
	}
	return nil
}

// Returns nil if the gadget does not change the register.
@(export)
rz_core_gadget_info_get_modified_register :: proc "c" (info: ^Gadget_Info, name: cstring) -> ^Gadget_Register {
	if !util.precondition(info != nil && name != nil) {
		return nil
	}
	return find_modified_register(info, name)
}

@(export)
rz_core_gadget_info_has_register :: proc "c" (info: ^Gadget_Info, name: cstring) -> c.bool {
	return util.precondition(info != nil && name != nil) && find_modified_register(info, name) != nil
}

// Changes the modified register with the same name, or takes over the given one if there
// is none.
@(export)
rz_core_gadget_info_update_register :: proc "c" (info: ^Gadget_Info, register: ^Gadget_Register) {
	if !util.precondition(info != nil && register != nil) {
		return
	}
	existing := rz_core_gadget_info_get_modified_register(info, register.name)
	if existing == nil {
		push_pointer(info.modified_registers, register)
		return
	}
	existing.init_val = register.init_val
	existing.new_val = register.new_val
	existing.is_mem_read = register.is_mem_read
	existing.is_pc_write = register.is_pc_write
	existing.is_mem_write = register.is_mem_write
	existing.is_var_read = register.is_var_read
}

// Returns whether the gadget depends on the register because of such an event.
@(export)
rz_core_gadget_reg_info_has_event :: proc "c" (info: ^Gadget_Info, event: Gadget_Event, name: cstring) -> c.bool {
	if !util.precondition(info != nil) || !is_valid_event(event) {
		return false
	}
	node := info.dependencies.head
	for register in next_list_value(&node, ^Gadget_Register) {
		if is_same_text(name, register.name) && rz_gadget_event_functions[event](register) {
			return true
		}
	}
	return false
}

@(private = "file")
new_registers :: proc "contextless" () -> ^util.Pointer_Vector {
	return util.rz_pvector_new(free_register)
}

// Returns copies of the dependencies with the name.
@(export)
rz_core_gadget_reg_info_find :: proc "c" (info: ^Gadget_Info, name: cstring) -> ^util.Pointer_Vector {
	if !util.precondition(info != nil && name != nil) {
		return nil
	}
	matches := new_registers()
	if matches == nil {
		return nil
	}
	node := info.dependencies.head
	for register in next_list_value(&node, ^Gadget_Register) {
		if is_same_text(register.name, name) {
			push_pointer(matches, rz_core_gadget_reg_info_dup(register))
		}
	}
	return matches
}

// Returns copies of the dependencies with the event.
@(export)
rz_core_gadget_get_reg_info_by_event :: proc "c" (info: ^Gadget_Info, event: Gadget_Event) -> ^util.Pointer_Vector {
	if !util.precondition(info != nil) || !is_valid_event(event) {
		return nil
	}
	matches := new_registers()
	if matches == nil {
		return nil
	}
	node := info.dependencies.head
	for register in next_list_value(&node, ^Gadget_Register) {
		if rz_gadget_event_functions[event](register) {
			push_pointer(matches, rz_core_gadget_reg_info_dup(register))
		}
	}
	return matches
}

// Returns copies of the modified registers which are one of the names, a vector of
// cstrings, or nil if there are none.
@(export)
rz_core_gadget_get_reg_info_by_reg_names :: proc "c" (
	info: ^Gadget_Info,
	names: ^util.Pointer_Vector,
) -> ^util.Pointer_Vector {
	if !util.precondition(info != nil && names != nil) {
		return nil
	}
	matches := new_registers()
	if matches == nil {
		return nil
	}
	for register in pointers_of(info.modified_registers, ^Gadget_Register) {
		for name in pointers_of(names, cstring) {
			if is_same_text(register.name, name) {
				push_pointer(matches, rz_core_gadget_reg_info_dup(register))
				break
			}
		}
	}
	if matches.v.len == 0 {
		util.rz_pvector_free(matches)
		return nil
	}
	return matches
}

@(export)
rz_core_gadget_constraint_free :: proc "c" (value: rawptr) {
	constraint := (^Gadget_Constraint)(value)
	if constraint == nil {
		return
	}
	for argument in constraint.args {
		util.free(rawptr(argument))
	}
	util.free(constraint)
}
