// SPDX-FileCopyrightText: 2015-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2015-2020 rkx1209 <rkx1209dev@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The trace of an ESIL VM: what each instruction accessed, for printing, and all
// changes of registers and memory, for going back and forth between instructions.
package rz_arch

import "core:c"
import cons "rz:cons/odin"
import regs "rz:reg/odin"
import util "rz:util/odin"

@(export)
rz_analysis_esil_trace_new :: proc "c" (esil: ^Esil) -> ^Esil_Trace {
	if !util.precondition(
		esil != nil && esil.config != nil && esil.config.stack_addr > 0 && esil.config.stack_size > 0,
	) {
		return nil
	}
	trace := (^Esil_Trace)(util.calloc(1, size_of(Esil_Trace)))
	if trace == nil {
		return nil
	}
	message := initialize_trace(trace, esil)
	if message == nil {
		return trace
	}
	util.rz_log(#procedure, #file, #line, .Error, nil, "%s", message)
	rz_analysis_esil_trace_free(trace)
	return nil
}

// Saves the current registers and the stack. Returns an error message or nil.
@(private = "file")
initialize_trace :: proc "contextless" (trace: ^Esil_Trace, esil: ^Esil) -> cstring {
	trace.registers = util.ht_up_new(nil, release_change_vector)
	if trace.registers == nil {
		return "esil: Cannot allocate hashmap for trace registers\n"
	}
	trace.memory = util.ht_up_new(nil, release_change_vector)
	if trace.memory == nil {
		return "esil: Cannot allocate hashmap for trace memory\n"
	}
	trace.instructions = util.rz_pvector_new(release_instruction_trace)
	if trace.instructions == nil {
		return "esil: Cannot allocate vector for trace instructions\n"
	}
	trace.stack_addr = esil.config.stack_addr
	trace.stack_size = esil.config.stack_size
	trace.stack_data = ([^]u8)(util.malloc(c.size_t(trace.stack_size)))
	if trace.stack_data == nil {
		return "esil: Cannot allocate stack for trace\n"
	}
	analysis := esil_analysis(esil)
	bind := &analysis.iob
	bind.read_at(bind.io, trace.stack_addr, trace.stack_data, c.size_t(trace.stack_size))
	if !copy_register_arenas(&trace.arena, analysis.reg) {
		return "esil: Cannot allocate register arena for trace\n"
	}
	return nil
}

@(export)
rz_analysis_esil_trace_free :: proc "c" (trace: ^Esil_Trace) {
	if trace == nil {
		return
	}
	util.ht_up_free(trace.registers)
	util.ht_up_free(trace.memory)
	for arena in trace.arena {
		regs.rz_reg_arena_free(arena)
	}
	util.free(trace.stack_data)
	util.rz_pvector_free(trace.instructions)
	util.free(trace)
}

// The key of a register in trace.registers.
@(private = "file")
register_key :: #force_inline proc "contextless" (item: ^regs.Item) -> u64 {
	return u64(i64(item.offset | item.arena << 16))
}

// Appends a change to the vector of a key, which is created if necessary.
@(private = "file")
add_change :: proc "contextless" (changes: ^util.HtUP, key: u64, change: ^$T, failure: cstring) {
	vector := (^util.Vector)(util.ht_up_find(changes, key, nil))
	if vector == nil {
		vector = util.rz_vector_new(size_of(T), nil, nil)
		if vector == nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "%s", failure)
			return
		}
		util.ht_up_insert(changes, key, vector)
	}
	util.rz_vector_push(vector, change)
}

@(private = "file")
add_register_change :: proc "contextless" (trace: ^Esil_Trace, index: c.int, item: ^regs.Item, number: u64) {
	change := Esil_Reg_Change{index, number}
	add_change(trace.registers, register_key(item), &change, "Creating a register vector.\n")
}

@(private = "file")
add_memory_change :: proc "contextless" (trace: ^Esil_Trace, index: c.int, addr: u64, byte: u8) {
	change := Esil_Mem_Change{index, byte}
	add_change(trace.memory, addr, &change, "Creating a memory vector.\n")
}

// Returns the last change up to an instruction, or nil.
@(private = "file")
find_last_change :: proc "contextless" (vector: ^util.Vector, $T: typeid, index: c.int) -> ^T {
	changes := ([^]T)(vector.a)
	low, high := 0, int(vector.len)
	for low < high {
		middle := low + (high - low) / 2
		if index < changes[middle].idx {
			high = middle
		} else {
			low = middle + 1
		}
	}
	return &changes[low - 1] if low > 0 else nil
}

@(private = "file")
current_instruction :: proc "contextless" (trace: ^Esil_Trace) -> ^IL_Trace_Instruction {
	return (^IL_Trace_Instruction)(rz_analysis_esil_get_instruction_trace(trace, trace.idx))
}

// Returns false if there is not enough memory.
@(private = "file")
record_register :: proc "contextless" (
	esil: ^Esil,
	name: cstring,
	number: u64,
	behavior: IL_Trace_Op_Type,
	failure: cstring,
) -> bool {
	access := (^IL_Trace_Reg_Op)(util.calloc(1, size_of(IL_Trace_Reg_Op)))
	if access == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "%s", failure)
		return false
	}
	access.reg_name = util.rz_str_constpool_get(&esil_analysis(esil).constpool, name)
	access.behavior = behavior
	access.value = number
	if !rz_analysis_il_trace_add_reg(current_instruction(esil.trace), access) {
		util.free(access)
	}
	return true
}

// Returns false if there is not enough memory or too much data.
@(private = "file")
record_memory :: proc "contextless" (
	esil: ^Esil,
	addr: u64,
	data: [^]u8,
	length: c.int,
	behavior: IL_Trace_Op_Type,
) -> bool {
	access := (^IL_Trace_Mem_Op)(util.calloc(1, size_of(IL_Trace_Mem_Op)))
	if access == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"fail to init memory %s trace\n",
			cstring("read") if behavior == .Read else cstring("write"),
		)
		return false
	}
	if length < 0 || int(length) > len(access.data_buf) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"%s memory more than 32 bytes, cannot trace\n",
			cstring("read") if behavior == .Read else cstring("write"),
		)
		util.free(access)
		return false
	}
	copy(access.data_buf[:], data[:length])
	access.data_len = length
	access.behavior = behavior
	access.addr = addr
	if !rz_analysis_il_trace_add_mem(current_instruction(esil.trace), access) {
		util.free(access)
	}
	return true
}

// The hooks below replace those of the VM while an instruction is traced. They call
// the original one, for which they make its callbacks visible again.

@(private = "file")
trace_reg_read :: proc "c" (esil: ^Esil, name: cstring, number: ^u64, size: ^c.int) -> c.int {
	if ([^]u8)(name)[0] == '0' {
		return 0
	}
	result: c.int
	original := esil.esilinterstate.callbacks.hook_reg_read
	if original != nil {
		callbacks := esil.cb
		esil.cb = esil.esilinterstate.callbacks
		result = original(esil, name, number, size)
		esil.cb = callbacks
	}
	if result == 0 && esil.cb.reg_read != nil {
		result = esil.cb.reg_read(esil, name, number, size)
	}
	if result != 0 && !record_register(esil, name, number^, .Read, "failed to init reg read trace\n") {
		return 0
	}
	return result
}

@(private = "file")
trace_reg_write :: proc "c" (esil: ^Esil, name: cstring, number: ^u64) -> c.int {
	if !record_register(esil, name, number^, .Write, "failed to init reg write\n") {
		return 0
	}
	item := regs.rz_reg_get(esil_analysis(esil).reg, name, -1)
	if item == nil {
		return 0
	}
	add_register_change(esil.trace, esil.trace.idx + 1, item, number^)
	original := esil.esilinterstate.callbacks.hook_reg_write
	if original == nil {
		return 0
	}
	callbacks := esil.cb
	esil.cb = esil.esilinterstate.callbacks
	result := original(esil, name, number)
	esil.cb = callbacks
	return result
}

@(private = "file")
trace_mem_read :: proc "c" (esil: ^Esil, addr: u64, data: [^]u8, length: c.int) -> c.int {
	result: c.int
	if esil.cb.mem_read != nil {
		result = esil.cb.mem_read(esil, addr, data, length)
	}
	if !record_memory(esil, addr, data, length, .Read) {
		return 0
	}
	original := esil.esilinterstate.callbacks.hook_mem_read
	if original != nil {
		callbacks := esil.cb
		esil.cb = esil.esilinterstate.callbacks
		result = original(esil, addr, data, length)
		esil.cb = callbacks
	}
	return result
}

@(private = "file")
trace_mem_write :: proc "c" (esil: ^Esil, addr: u64, data: [^]u8, length: c.int) -> c.int {
	if !record_memory(esil, addr, data, length, .Write) {
		return 0
	}
	for byte, i in data[:length] {
		add_memory_change(esil.trace, esil.trace.idx + 1, addr + u64(i), byte)
	}
	original := esil.esilinterstate.callbacks.hook_mem_write
	if original == nil {
		return 0
	}
	callbacks := esil.cb
	esil.cb = esil.esilinterstate.callbacks
	result := original(esil, addr, data, length)
	esil.cb = callbacks
	return result
}

// Returns the trace of the instruction with this index, or nil.
@(export)
rz_analysis_esil_get_instruction_trace :: proc "c" (trace: ^Esil_Trace, index: c.int) -> rawptr {
	if !util.precondition(trace != nil) {
		return nil
	}
	instructions := util.pointers(trace.instructions)
	if index < 0 || int(index) >= len(instructions) {
		return nil
	}
	return instructions[index]
}

// Evaluates the expression of the instruction at pc and records what it does. If the
// trace is not at its end, applies the recorded changes of the next instruction
// instead.
@(export)
rz_analysis_esil_trace_op :: proc "c" (esil: ^Esil, pc: u64, expression: cstring) {
	if !util.precondition(esil != nil) || util.str_is_empty(expression) {
		return
	}
	if esil.trace == nil {
		esil.trace = rz_analysis_esil_trace_new(esil)
		if esil.trace == nil {
			return
		}
	}
	trace := esil.trace
	if trace.idx != trace.end_idx {
		rz_analysis_esil_trace_restore(esil, trace.idx + 1)
		return
	}
	pc_item := regs.rz_reg_get(esil_analysis(esil).reg, "PC", -1)
	if pc_item == nil {
		return
	}
	state := esil.esilinterstate
	if state.callbacks_set {
		util.rz_log(#procedure, #file, #line, .Error, nil, "esil: Cannot call recursively\n")
	}
	state.callbacks = esil.cb
	state.callbacks_set = true
	il_push_pointer(trace.instructions, rz_analysis_il_trace_instruction_new(pc))
	add_register_change(trace, trace.idx, pc_item, pc)

	verbose := esil.config.verbose
	esil.config.verbose = 0
	esil.cb.hook_reg_read = trace_reg_read
	esil.cb.hook_reg_write = trace_reg_write
	esil.cb.hook_mem_read = trace_mem_read
	esil.cb.hook_mem_write = trace_mem_write
	rz_analysis_esil_parse(esil, expression)
	rz_analysis_esil_stack_free(esil)
	esil.cb = state.callbacks
	state.callbacks_set = false
	esil.config.verbose = verbose
	esil.trace.idx += 1
	esil.trace.end_idx += 1
}

@(private = "file")
restore_byte :: proc "c" (user: rawptr, addr: u64, value: rawptr) -> c.bool {
	esil := (^Esil)(user)
	change := find_last_change((^util.Vector)(value), Esil_Mem_Change, esil.trace.idx)
	if change != nil {
		bind := &esil_analysis(esil).iob
		bind.write_at(bind.io, addr, &change.data, 1)
	}
	return true
}

// Sets the registers and the memory to their contents before an instruction. Going
// back starts from the saved registers and the saved stack.
@(export)
rz_analysis_esil_trace_restore :: proc "c" (esil: ^Esil, index: c.int) {
	if !util.precondition(esil != nil) || esil.trace == nil {
		return
	}
	analysis := esil_analysis(esil)
	trace := esil.trace
	if index < trace.idx {
		for saved, i in trace.arena {
			arena := analysis.reg.sets[i].arena
			if arena != nil && saved != nil && arena.bytes != nil && saved.bytes != nil {
				// The register profile can be another one now.
				count := max(min(arena.size, saved.size), 0)
				copy(arena.bytes[:count], saved.bytes[:count])
			}
		}
		bind := &analysis.iob
		bind.write_at(bind.io, trace.stack_addr, trace.stack_data, c.size_t(trace.stack_size))
	}
	trace.idx = index
	registers := analysis.reg.all
	for node := registers.head if registers != nil else nil; node != nil; node = node.next {
		item := (^regs.Item)(node.val)
		vector := (^util.Vector)(util.ht_up_find(trace.registers, register_key(item), nil))
		if vector == nil {
			continue
		}
		change := find_last_change(vector, Esil_Reg_Change, index)
		if change != nil {
			regs.rz_reg_set_value(analysis.reg, item, change.data)
		}
	}
	util.ht_up_foreach(trace.memory, restore_byte, esil)
}

@(private = "file")
print_registers :: proc "contextless" (
	accesses: ^util.Pointer_Vector,
	index: c.int,
	direction: cstring,
	output: ^cons.Cons,
) {
	pointers := util.pointers(accesses)
	if len(pointers) == 0 {
		return
	}
	cons.rz_cons_printf(output, "%d.reg.%s=", index, direction)
	for pointer, i in pointers {
		if i > 0 {
			cons.rz_cons_strcat(output, ",")
		}
		cons.rz_cons_printf(output, "%s", (^IL_Trace_Reg_Op)(pointer).reg_name)
	}
	cons.rz_cons_newline(output)
	for pointer in pointers {
		access := (^IL_Trace_Reg_Op)(pointer)
		cons.rz_cons_printf(
			output,
			"%d.reg.%s.%s=%s%llx\n",
			index,
			direction,
			access.reg_name,
			cstring("") if access.value < 10 else cstring("0x"),
			access.value,
		)
	}
}

@(private = "file")
print_memory :: proc "contextless" (
	accesses: ^util.Pointer_Vector,
	index: c.int,
	direction: cstring,
	output: ^cons.Cons,
) {
	pointers := util.pointers(accesses)
	if len(pointers) == 0 {
		return
	}
	cons.rz_cons_printf(output, "%d.mem.%s=", index, direction)
	for pointer, i in pointers {
		if i > 0 {
			cons.rz_cons_strcat(output, ",")
		}
		cons.rz_cons_printf(output, "0x%llx", (^IL_Trace_Mem_Op)(pointer).addr)
	}
	cons.rz_cons_newline(output)
	for pointer in pointers {
		access := (^IL_Trace_Mem_Op)(pointer)
		text: [2 * len(access.data_buf) + 1]u8
		util.rz_hex_bin2str(
			raw_data(&access.data_buf),
			min(access.data_len, len(access.data_buf)),
			raw_data(&text),
		)
		cons.rz_cons_printf(
			output,
			"%d.mem.%s.data.0x%llx=%s\n",
			index,
			direction,
			access.addr,
			cstring(raw_data(&text)),
		)
	}
}

// The order of the kinds of accesses is fixed. The instruction can have made them in
// another one.
@(private = "file")
print_instruction :: proc "contextless" (instruction: ^IL_Trace_Instruction, index: c.int, output: ^cons.Cons) {
	cons.rz_cons_printf(output, "%d.addr=0x%llx\n", index, instruction.addr)
	print_registers(instruction.read_reg_ops, index, "read", output)
	print_memory(instruction.read_mem_ops, index, "read", output)
	print_registers(instruction.write_reg_ops, index, "write", output)
	print_memory(instruction.write_mem_ops, index, "write", output)
}

// Prints all instructions.
@(export)
rz_analysis_esil_trace_list :: proc "c" (esil: ^Esil, output: ^cons.Cons) {
	if !util.precondition(esil != nil && output != nil) || esil.trace == nil {
		return
	}
	instructions := util.pointers(esil.trace.instructions)
	for instruction, i in instructions {
		print_instruction((^IL_Trace_Instruction)(instruction), c.int(i), output)
	}
	cons.rz_cons_printf(output, "idx=%d\n", c.int(len(instructions)) - 1)
}

// Prints the instruction with this index.
@(export)
rz_analysis_esil_trace_show :: proc "c" (esil: ^Esil, index: c.int, output: ^cons.Cons) {
	if !util.precondition(esil != nil && output != nil) || esil.trace == nil {
		return
	}
	instruction := (^IL_Trace_Instruction)(rz_analysis_esil_get_instruction_trace(esil.trace, index))
	if instruction == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid trace id : %d\n", index)
		return
	}
	print_instruction(instruction, index, output)
}
