// SPDX-FileCopyrightText: 2025 tushar3q34 <tushar3q34@gmail.com>
// SPDX-FileCopyrightText: 2026 historicattle <sirigere.naren@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// What the devirtualization of the languages has in common. A function is
// replayed with RzIL from its start to its end, one instruction after the other,
// without following jumps and calls.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import flag "rz:flag/odin"
import il "rz:il/odin"
import io "rz:io/odin"
import regs "rz:reg/odin"
import util "rz:util/odin"

REPLAY_MAX_ARGUMENTS :: 8
// RZ_REG_NAME_PC
@(private = "file")
PC_ROLE :: 0
@(private = "file")
REPLAY_MEMORY :: 0x10000000
@(private = "file")
REPLAY_MEMORY_SIZE :: 0x50000
@(private = "file")
REPLAY_STACK :: REPLAY_MEMORY + REPLAY_MEMORY_SIZE / 2
REPLAY_OBJECTS :: REPLAY_MEMORY + 0x30000
REPLAY_MEMORY_END :: REPLAY_MEMORY + REPLAY_MEMORY_SIZE

// The values of argument registers at a call.
Call_Seed :: struct {
	regs:      [REPLAY_MAX_ARGUMENTS]cstring,
	values:    [REPLAY_MAX_ARGUMENTS]u64,
	has_value: [REPLAY_MAX_ARGUMENTS]bool,
	count:     int,
}

// The registers of the arguments in the default calling convention.
argument_registers :: proc "contextless" (core: ^Core) -> (seed: Call_Seed) {
	convention := arch.rz_analysis_cc_default(core.analysis)
	for i in 0 ..< REPLAY_MAX_ARGUMENTS {
		reg := arch.rz_analysis_cc_arg(core.analysis, convention, c.int(i))
		if !is_register(core, reg) {
			break
		}
		seed.regs[i] = reg
		seed.count += 1
	}
	return
}

// Adds the seed to a vector of Call_Seed if there is none with the same values.
push_unique_seed :: proc "contextless" (seeds: ^util.Vector, seed: ^Call_Seed) {
	for &known in vector_elements(seeds, Call_Seed) {
		if known.count == seed.count && known.values == seed.values && known.has_value == seed.has_value {
			return
		}
	}
	util.rz_vector_push(seeds, seed)
}

// Like il_register_value() for a register which the instruction or the calling convention may not have.
optional_register_value :: proc "contextless" (analysis: ^arch.Analysis, name: cstring) -> u64 {
	return max(u64) if util.str_is_empty(name) else il_register_value(analysis, name)
}

// The value of a register of the RzIL VM as unsigned number, or max(u64).
il_register_value :: proc "contextless" (analysis: ^arch.Analysis, name: cstring) -> u64 {
	vm := arch.rz_analysis_get_il_vm(analysis)
	if vm == nil || vm.vm == nil {
		return max(u64)
	}
	value := il.rz_il_vm_get_var_value(vm.vm, .Global, name)
	if value == nil {
		return max(u64)
	}
	return take_bit_vector(il.rz_il_value_to_bv(value))
}

// Frees the bit vector and returns its value, or max(u64) for nil.
take_bit_vector :: proc "contextless" (bits: ^util.Bit_Vector) -> u64 {
	if bits == nil {
		return max(u64)
	}
	value := util.rz_bv_to_ut64(bits)
	util.rz_bv_free(bits)
	return value
}

is_register :: proc "contextless" (core: ^Core, name: cstring) -> bool {
	if util.str_is_empty(name) {
		return false
	}
	profile := arch.rz_analysis_get_reg(core.analysis)
	return profile != nil && regs.rz_reg_get(profile, name, c.int(regs.Register_Type.Any)) != nil
}

set_replay_pc :: proc "contextless" (core: ^Core, addr: u64) {
	if profile := arch.rz_analysis_get_reg(core.analysis); profile != nil {
		regs.rz_reg_set_value_by_role(profile, PC_ROLE, addr)
	}
}

is_executable_address :: proc "contextless" (core: ^Core, addr: u64) -> bool {
	section := loaded_section_at(core, addr)
	return section != nil && section.perm & io.PERM_X != 0
}

loaded_section_at :: proc "contextless" (core: ^Core, addr: u64) -> ^binary.Bin_Section {
	object := binary.rz_bin_cur_object(core.bin)
	return binary.rz_bin_get_section_at(object, addr, true) if object != nil else nil
}

// The address of a memory operand with the current values of the registers.
value_address :: proc "contextless" (
	core: ^Core,
	op: ^arch.Analysis_Op,
	value: ^arch.Analysis_Value,
) -> (
	addr: u64,
	ok: bool,
) {
	addr = value.base
	if value.reg != nil && value.reg.name != nil {
		name := value.reg.name
		pc: cstring
		if profile := arch.rz_analysis_get_reg(core.analysis); profile != nil {
			pc = regs.rz_reg_get_name(profile, PC_ROLE)
		}
		base: u64
		if pc != nil && name == pc {
			base = op.addr + u64(op.size)
		} else {
			base = optional_register_value(core.analysis, name)
		}
		if base == 0 || base == max(u64) {
			return 0, false
		}
		addr += base
	}
	if value.regdelta != nil {
		index := optional_register_value(core.analysis, value.regdelta.name)
		if index == max(u64) {
			return 0, false
		}
		addr += index * (value.mul if value.mul != 0 else 1)
	}
	addr += u64(value.delta)
	return addr, addr != 0
}

is_memory_value :: #force_inline proc "contextless" (value: ^arch.Analysis_Value) -> bool {
	return value != nil && value.memref > 0
}

// Only the memory of the replay may be written. If data_only is true, other memory
// has to be in a section which is not executable.
@(private = "file")
is_safe_access :: proc "contextless" (
	core: ^Core,
	op: ^arch.Analysis_Op,
	value: ^arch.Analysis_Value,
	write, data_only: bool,
) -> bool {
	addr, ok := value_address(core, op, value)
	if !ok {
		return false
	}
	size := u64(value.memref)
	if REPLAY_MEMORY <= addr && addr < REPLAY_MEMORY_END && size <= REPLAY_MEMORY_END - addr {
		return true
	}
	if write || !io.rz_io_is_valid_offset(core.io, addr, io.PERM_R) {
		return false
	}
	if !data_only {
		return true
	}
	section := loaded_section_at(core, addr)
	return section != nil && section.perm & io.PERM_X == 0
}

@(private = "file")
has_only_safe_accesses :: proc "contextless" (core: ^Core, op: ^arch.Analysis_Op, data_only: bool) -> bool {
	if op.type & arch.OP_TYPE_MASK == arch.OP_TYPE_LEA {
		return true
	}
	if is_memory_value(op.dst) && !is_safe_access(core, op, op.dst, true, data_only) {
		return false
	}
	for source in op.src {
		if is_memory_value(source) && !is_safe_access(core, op, source, false, data_only) {
			return false
		}
	}
	return true
}

// Executes the instruction, or skips it if it has no RzIL or accesses unknown
// memory. The destination of a skipped one is 0. Returns false if the VM failed.
replay_op :: proc "contextless" (core: ^Core, op: ^arch.Analysis_Op, next: u64, data_only: bool) -> bool {
	if op.il_op != nil && has_only_safe_accesses(core, op, data_only) {
		set_replay_pc(core, op.addr)
		return bool(rz_core_il_step(core, 1))
	}
	if op.dst != nil && op.dst.type == .Reg && op.dst.reg != nil && is_register(core, op.dst.reg.name) {
		arch.rz_analysis_il_vm_set_unsigned(core.analysis, op.dst.reg.name, 0)
	}
	set_replay_pc(core, next)
	return true
}

ends_block_or_calls :: proc "contextless" (op: ^arch.Analysis_Op) -> bool {
	return bool(arch.rz_analysis_op_is_call(op) || arch.rz_analysis_op_is_eob(op))
}

@(private = "file")
INDIRECT_MEMORY :: arch.OP_TYPE_IND | arch.OP_TYPE_MEM

// A call or jump to an address in memory, like call [reg + slot].
is_slot_dispatch :: proc "contextless" (core: ^Core, op: ^arch.Analysis_Op) -> bool {
	return is_register(core, op.reg) && op.type & INDIRECT_MEMORY != 0 && ends_block_or_calls(op)
}

// A call or jump to the address in a register.
is_register_dispatch :: proc "contextless" (core: ^Core, op: ^arch.Analysis_Op) -> bool {
	return(
		is_register(core, op.reg) &&
		op.type & arch.OP_TYPE_REG != 0 &&
		op.type & INDIRECT_MEMORY == 0 &&
		ends_block_or_calls(op) \
	)
}

@(private = "file")
init_vm :: proc "contextless" (
	core: ^Core,
	memory: u64,
	size: u32,
	stack: u64,
	arm_frame, unsupported: cstring,
) {
	rz_core_analysis_esil_init_mem(core, nil, memory, size)
	rz_core_analysis_il_reinit(core)
	if arch.rz_asm_is_arch(core.rasm, "x86") {
		arch.rz_analysis_il_vm_set_unsigned(core.analysis, "rbp", stack)
		arch.rz_analysis_il_vm_set_unsigned(core.analysis, "rsp", stack)
	} else if arch.rz_asm_is_arch(core.rasm, "arm") {
		arch.rz_analysis_il_vm_set_unsigned(core.analysis, arm_frame, stack)
		arch.rz_analysis_il_vm_set_unsigned(core.analysis, "sp", stack)
	} else {
		util.rz_log(#procedure, #file, #line, .Warn, nil, unsupported, rz_core_get_arch(core))
	}
}

replay_init :: proc "contextless" (core: ^Core) {
	init_vm(core, REPLAY_MEMORY, REPLAY_MEMORY_SIZE, REPLAY_STACK, "x29", "arch %s is not supported\n")
}

replay_fini :: proc "contextless" (core: ^Core) {
	rz_core_analysis_il_reinit(core)
	rz_core_analysis_esil_init_mem_del(core, nil, REPLAY_MEMORY, REPLAY_MEMORY_SIZE)
}

// Prepares a replay which only has a small stack and never ends with replay_fini().
small_replay_init :: proc "contextless" (core: ^Core) {
	init_vm(core, 0x1000, 0x1050, 0x1fff, "fp", "arch %s not supported")
}

// The code of a function for a replay, which the caller frees. What cannot be read is
// 0. Returns nil if there is not enough memory, which happens for a function without
// blocks, because its end is max(u64).
read_function_code :: proc "contextless" (core: ^Core, start, end, reported: u64) -> [^]u8 {
	code := ([^]u8)(util.calloc(1, c.size_t(end - start)))
	if code == nil || !io.rz_io_read_at_mapped(core.io, start, code, c.size_t(end - start)) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot read at offset 0x%08llx\n", reported)
	}
	return code
}

report_missing_function :: proc "contextless" (addr: u64) {
	util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot find function at 0x%08llx\n", addr)
}

// Records that the method is called by the instruction at the address.
add_virtual_xref :: proc "contextless" (analysis: ^arch.Analysis, method: cstring, addr: u64) {
	xrefs := arch.rz_analysis_get_virtual_xrefs(analysis)
	if xrefs == nil || util.str_is_empty(method) {
		return
	}
	found: c.bool
	set := (^util.Integer_Set)(util.ht_sp_find(xrefs, method, &found))
	if !found {
		set = util.rz_set_u_new()
		if set == nil || !util.ht_sp_insert(xrefs, method, set) {
			util.rz_set_u_free(set)
			return
		}
	}
	util.rz_set_u_add(set, addr)
}

// As add_virtual_xref(), also for the flags at the address of the method.
add_virtual_xrefs_with_flags :: proc "contextless" (core: ^Core, method: cstring, method_addr, addr: u64) {
	add_virtual_xref(core.analysis, method, addr)
	for node := first_node(flag.rz_flag_get_list(core.flags, method_addr)); node != nil; node = node.next {
		name := (^flag.Flag_Item)(node.val).name
		if !util.str_is_empty(name) && name != method {
			add_virtual_xref(core.analysis, name, addr)
		}
	}
}

// Calls maps the addresses of instructions to sets of names, see virtual_calls_new().
add_virtual_call :: proc "contextless" (calls: ^util.HtUP, addr: u64, method: cstring) -> bool {
	found: c.bool
	names := (^util.String_Set)(util.ht_up_find(calls, addr, &found))
	if !found {
		names = util.rz_set_s_new(.Duplicate)
		if names == nil || !util.ht_up_insert(calls, addr, names) {
			util.rz_set_s_free(names)
			return false
		}
	}
	util.rz_set_s_add(names, method)
	return true
}

virtual_calls_new :: proc "contextless" () -> ^util.HtUP {
	return util.ht_up_new(nil, (proc "c" (_: rawptr))(util.rz_set_s_free))
}

@(private = "file")
Call_Comment :: struct {
	core:   ^Core,
	prefix: cstring,
	text:   ^util.String_Buffer,
}

// Adds a comment to each call with the prefix and the names of its methods.
comment_virtual_calls :: proc "contextless" (core: ^Core, calls: ^util.HtUP, prefix: cstring) {
	append_name :: proc "c" (user: rawptr, name: cstring, _: rawptr) -> c.bool {
		comment := (^Call_Comment)(user)
		separator := comment.prefix if util.rz_strbuf_is_empty(comment.text) else " / "
		util.rz_strbuf_append(comment.text, separator)
		util.rz_strbuf_append(comment.text, name)
		return true
	}
	add_comment :: proc "c" (user: rawptr, addr: u64, names: rawptr) -> c.bool {
		comment := (^Call_Comment)(user)
		text: util.String_Buffer
		util.rz_strbuf_init(&text)
		comment.text = &text
		util.ht_sp_foreach((^util.HtSP)(names), append_name, comment)
		rz_core_meta_comment_add(comment.core, cstring(util.rz_strbuf_get(&text)), addr)
		util.rz_strbuf_fini(&text)
		return true
	}
	comment := Call_Comment{core, prefix, nil}
	util.ht_up_foreach(calls, add_comment, &comment)
}

// Adds a comment made of the prefix and the name.
add_named_comment :: proc "contextless" (core: ^Core, prefix, name: cstring, addr: u64) {
	text: util.String_Buffer
	util.rz_strbuf_init(&text)
	util.rz_strbuf_append(&text, prefix)
	util.rz_strbuf_append(&text, name)
	rz_core_meta_comment_add(core, cstring(util.rz_strbuf_get(&text)), addr)
	util.rz_strbuf_fini(&text)
}

// A virtual table with those of its slots whose methods are known.
Known_Vtable :: struct {
	addr:    u64,
	// Of Known_Method
	methods: util.Vector,
}

Known_Method :: struct {
	addr:       u64,
	// In the virtual table
	offset:     u64,
	// Owned
	name:       cstring,
	// Whether it returns the id of a type in Rust
	is_type_id: bool,
}

Known_Vtables :: struct {
	// Of Known_Vtable
	list:    util.Vector,
	by_addr: ^util.HtUP,
}

known_vtables_init :: proc "contextless" (vtables: ^Known_Vtables) {
	free_vtable :: proc "c" (element, _: rawptr) {
		util.rz_vector_fini(&(^Known_Vtable)(element).methods)
	}
	util.rz_vector_init(&vtables.list, size_of(Known_Vtable), free_vtable, nil)
	vtables.by_addr = util.ht_up_new(nil, nil)
}

known_vtables_fini :: proc "contextless" (vtables: ^Known_Vtables) {
	util.ht_up_free(vtables.by_addr)
	util.rz_vector_fini(&vtables.list)
}

known_vtable_make :: proc "contextless" (addr: u64) -> (vtable: Known_Vtable) {
	free_method :: proc "c" (element, _: rawptr) {
		util.free(rawptr((^Known_Method)(element).name))
	}
	vtable.addr = addr
	util.rz_vector_init(&vtable.methods, size_of(Known_Method), free_method, nil)
	return
}

add_known_method :: proc "contextless" (
	vtable: ^Known_Vtable,
	method: ^arch.Analysis_Method,
	offset: u64,
	is_type_id := false,
) {
	known := Known_Method {
		addr       = method.addr,
		offset     = offset,
		name       = util.rz_str_dup(method.name if util.str_is_empty(method.real_name) else method.real_name),
		is_type_id = is_type_id,
	}
	util.rz_vector_push(&vtable.methods, &known)
}

// Makes the tables available for vtable_at(). None can be added after this.
index_known_vtables :: proc "contextless" (vtables: ^Known_Vtables) {
	for &vtable in vector_elements(&vtables.list, Known_Vtable) {
		util.ht_up_insert(vtables.by_addr, vtable.addr, &vtable)
	}
}

vtable_at :: proc "contextless" (vtables: ^Known_Vtables, addr: u64) -> ^Known_Vtable {
	return (^Known_Vtable)(util.ht_up_find(vtables.by_addr, addr, nil))
}

method_in_slot :: proc "contextless" (vtable: ^Known_Vtable, offset: u64) -> ^Known_Method {
	for &method in vector_elements(&vtable.methods, Known_Method) {
		if method.offset == offset {
			return &method
		}
	}
	return nil
}

// Records the call of a method for the comments and as virtual reference.
add_known_call :: proc "contextless" (core: ^Core, calls: ^util.HtUP, addr: u64, method: ^Known_Method) {
	if !util.str_is_empty(method.name) && add_virtual_call(calls, addr, method.name) {
		add_virtual_xrefs_with_flags(core, method.name, method.addr, addr)
	}
}

@(private = "file", default_calling_convention = "c")
foreign _ {
	// cmd_meta.c
	rz_core_meta_comment_add :: proc(core: ^Core, comment: cstring, addr: u64) ---
}
