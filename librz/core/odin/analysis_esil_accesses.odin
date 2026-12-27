// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The command aea: the registers and the memory which instructions use.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import regs "rz:reg/odin"
import util "rz:util/odin"

@(private = "file")
Access_Output :: enum {
	Everything,
	Read_Registers,
	Written_Registers,
	// Used, but not written
	Unwritten_Registers,
	Json,
	// Commands which create flags for the memory
	Memory_Flags,
	Memory_Flags_And_Json,
}

// What the emulation accesses. The lists own C strings.
@(private = "file")
Accesses :: struct {
	registers: ^util.List,
	reads:     ^util.List,
	writes:    ^util.List,
	values:    ^util.List,
	// Read before they are written
	inputs:    ^util.List,
}

// The size of an instruction if the architecture does not tell the greatest one.
@(private = "file")
DEFAULT_OP_SIZE :: 16

@(private = "file")
is_listed :: proc "contextless" (list: ^util.List, name: cstring) -> bool {
	for node := list.head; node != nil; node = node.next {
		if cstring(node.val) == name {
			return true
		}
	}
	return false
}

@(private = "file")
list_once :: proc "contextless" (list: ^util.List, name: cstring) {
	if !is_listed(list, name) {
		util.rz_list_push(list, rawptr(util.rz_str_dup(name)))
	}
}

@(private = "file")
is_number :: proc "contextless" (name: cstring) -> bool {
	first := ([^]u8)(name)[0]
	return first >= '0' && first <= '9'
}

// Returns the length if the region is known or valid, otherwise 0.
@(private = "file")
add_region :: proc "contextless" (esil: ^arch.Esil, regions: ^util.List, addr: u64, length: c.int) -> c.int {
	for node := regions.head; node != nil; node = node.next {
		if (^arch.Esil_Memory_Region)(node.val).addr == addr {
			return length
		}
	}
	if !io.rz_io_is_valid_offset((^Core)(esil.pcore).io, addr, 0) {
		return 0
	}
	if region := (^arch.Esil_Memory_Region)(util.malloc(size_of(arch.Esil_Memory_Region))); region != nil {
		region^ = {addr, c.size_t(length)}
		util.rz_list_push(regions, region)
	}
	return length
}

@(private = "file")
on_memory_write :: proc "c" (esil: ^arch.Esil, addr: u64, data: [^]u8, length: c.int) -> c.int {
	return add_region(esil, esil.esilinterstate.memwrites, addr, length)
}

@(private = "file")
on_memory_read :: proc "c" (esil: ^arch.Esil, addr: u64, data: [^]u8, length: c.int) -> c.int {
	return add_region(esil, esil.esilinterstate.memreads, addr, length)
}

@(private = "file")
on_register_write :: proc "c" (esil: ^arch.Esil, name: cstring, value: ^u64) -> c.int {
	if is_number(name) {
		return 0
	}
	accesses := (^Accesses)(esil.user)
	list_once(accesses.registers, name)
	list_once(accesses.writes, name)
	text: [32]u8
	util.snprintf(&text[0], len(text), "%lld", i64(value^))
	list_once(accesses.values, cstring(&text[0]))
	return 0
}

@(private = "file")
on_register_read :: proc "c" (esil: ^arch.Esil, name: cstring, value: ^u64, size: ^c.int) -> c.int {
	if is_number(name) {
		return 0
	}
	accesses := (^Accesses)(esil.user)
	if !is_listed(accesses.writes, name) {
		list_once(accesses.inputs, name)
	}
	list_once(accesses.registers, name)
	list_once(accesses.reads, name)
	return 0
}

@(private = "file")
print_names :: proc "contextless" (console: ^cons.Cons, list: ^util.List) {
	for node := list.head; node != nil; node = node.next {
		cons.rz_cons_strcat(console, cstring(node.val))
		if node.next != nil {
			cons.rz_cons_strcat(console, " ")
		}
	}
	cons.rz_cons_newline(console)
}

@(private = "file")
print_regions :: proc "contextless" (console: ^cons.Cons, label: cstring, regions: ^util.List) {
	if list_is_empty(regions) {
		return
	}
	cons.rz_cons_strcat(console, label)
	for node := regions.head; node != nil; node = node.next {
		cons.rz_cons_printf(console, " 0x%08llx", (^arch.Esil_Memory_Region)(node.val).addr)
	}
	cons.rz_cons_newline(console)
}

@(private = "file")
print_region_flags :: proc "contextless" (console: ^cons.Cons, format: cstring, regions: ^util.List) {
	index := c.int(0)
	for node := regions.head; node != nil; node = node.next {
		region := (^arch.Esil_Memory_Region)(node.val)
		cons.rz_cons_printf(console, format, index, region.size, region.addr)
		index += 1
	}
}

@(private = "file")
put_names :: proc "contextless" (pj: ^util.Pj, key: cstring, list: ^util.List) {
	util.pj_ka(pj, key)
	for node := list.head; node != nil; node = node.next {
		util.pj_s(pj, cstring(node.val))
	}
	util.pj_end(pj)
}

@(private = "file")
put_regions :: proc "contextless" (pj: ^util.Pj, key: cstring, regions: ^util.List) {
	if list_is_empty(regions) {
		return
	}
	util.pj_ka(pj, key)
	for node := regions.head; node != nil; node = node.next {
		util.pj_n(pj, (^arch.Esil_Memory_Region)(node.val).addr)
	}
	util.pj_end(pj)
}

@(private = "file")
print_accesses_json :: proc "contextless" (
	console: ^cons.Cons,
	accesses: ^Accesses,
	unwritten, memory_reads, memory_writes: ^util.List,
) {
	pj := util.pj_new()
	util.pj_o(pj)
	put_names(pj, "A", accesses.registers)
	put_names(pj, "I", accesses.inputs)
	put_names(pj, "R", accesses.reads)
	put_names(pj, "W", accesses.writes)
	if !list_is_empty(accesses.values) {
		put_names(pj, "V", accesses.values)
	}
	if !list_is_empty(unwritten) {
		put_names(pj, "N", unwritten)
	}
	put_regions(pj, "@R", memory_reads)
	put_regions(pj, "@W", memory_writes)
	util.pj_end(pj)
	print_json_document(console, pj)
}

@(private = "file")
print_accesses :: proc "contextless" (
	console: ^cons.Cons,
	accesses: ^Accesses,
	unwritten, memory_reads, memory_writes: ^util.List,
) {
	lists := [?]struct {
		label: cstring,
		names: ^util.List,
	} {
		{" I: ", accesses.inputs},
		{" A: ", accesses.registers},
		{" R: ", accesses.reads},
		{" W: ", accesses.writes},
		{" V: ", accesses.values},
		{" N: ", unwritten},
	}
	for list in lists {
		if !list_is_empty(list.names) {
			cons.rz_cons_strcat(console, list.label)
			print_names(console, list.names)
		}
	}
	print_regions(console, "@R:", memory_reads)
	print_regions(console, "@W:", memory_writes)
}

@(private = "file")
emulate_code :: proc "contextless" (core: ^Core, esil: ^arch.Esil, code: []u8, addr: u64, limit: int) {
	offset := 0
	for count := 0; offset < len(code) && count < limit; count += 1 {
		op: arch.Analysis_Op
		arch.rz_analysis_op_init(&op)
		size := arch.rz_analysis_op(
			core.analysis,
			&op,
			addr + u64(offset),
			raw_data(code[offset:]),
			u64(len(code) - offset),
			arch.OP_MASK_ESIL | arch.OP_MASK_HINT,
		)
		if size < 1 {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"core: Invalid 0x%08llx instruction %02x %02x\n",
				addr + u64(offset),
				c.int(code[offset]),
				c.int(code[offset + 1]) if offset + 1 < len(code) else 0,
			)
			arch.rz_analysis_op_fini(&op)
			return
		}
		if text := buffer_text(&op.esil); !util.str_is_empty(text) {
			arch.rz_analysis_esil_parse(esil, text)
			arch.rz_analysis_esil_stack_free(esil)
		}
		arch.rz_analysis_op_fini(&op)
		offset += int(size)
	}
}

// Where the code ends which shall be emulated.
@(private = "file")
Code_Limit :: struct {
	// The length is the number of bytes, otherwise of instructions.
	is_in_bytes: bool,
	// 0 stands for one instruction.
	length:      u64,
}

// Returns the size of the code in bytes and the greatest number of instructions.
@(private = "file")
code_size :: proc "contextless" (limit: Code_Limit, op_size: u64) -> (size: u64, count: int, ok: bool) {
	size, count = limit.length, max(int)
	if limit.is_in_bytes {
		size = size if size != 0 else op_size
	} else if size <= u64(max(i32)) {
		count = max(int(size), 1)
		size = u64(count) * op_size
	}
	return size, count, size <= u64(max(i32))
}

@(private = "file")
print_code_accesses :: proc "contextless" (
	core: ^Core,
	addr: u64,
	limit: Code_Limit,
	output: Access_Output,
) -> bool {
	op_size := arch.rz_analysis_archinfo(core.analysis, .Max_Op_Size)
	size, count, ok := code_size(limit, u64(op_size) if op_size >= 1 else DEFAULT_OP_SIZE)
	if !ok {
		log_failure("core: The code to analyze is too long\n")
		return false
	}
	code := ([^]u8)(util.calloc(1, c.size_t(size)))
	if code == nil {
		return false
	}
	defer util.free(code)
	io.rz_io_read_at_mapped(core.io, addr, code, c.size_t(size))

	accesses: Accesses
	for list in ([]^^util.List {
			&accesses.registers,
			&accesses.reads,
			&accesses.writes,
			&accesses.values,
			&accesses.inputs,
		}) {
		list^ = util.rz_list_newf(util.free)
	}
	registers := arch.rz_analysis_get_reg(core.analysis)
	regs.rz_reg_arena_push(registers)
	esil := arch.rz_analysis_esil_new(arch.rz_analysis_get_esil_config(core.analysis))
	arch.rz_analysis_esil_setup(esil, core.analysis, core)
	state := esil.esilinterstate
	state.memreads = util.rz_list_newf(util.free)
	state.memwrites = util.rz_list_newf(util.free)
	esil.user = &accesses
	esil.cb.hook_reg_write = on_register_write
	esil.cb.hook_reg_read = on_register_read
	esil.cb.hook_mem_write = on_memory_write
	esil.cb.hook_mem_read = on_memory_read
	esil.nowrite = 1
	emulate_code(core, esil, code[:size], addr, count)
	regs.rz_reg_arena_pop(registers)

	unwritten := util.rz_list_newf(util.free)
	for node := accesses.registers.head; node != nil; node = node.next {
		if !is_listed(accesses.writes, cstring(node.val)) {
			util.rz_list_push(unwritten, rawptr(util.rz_str_dup(cstring(node.val))))
		}
	}
	switch output {
	case .Everything:
		print_accesses(core.cons, &accesses, unwritten, state.memreads, state.memwrites)
	case .Read_Registers:
		print_names(core.cons, accesses.reads)
	case .Written_Registers:
		print_names(core.cons, accesses.writes)
	case .Unwritten_Registers:
		print_names(core.cons, unwritten)
	case .Json:
		print_accesses_json(core.cons, &accesses, unwritten, state.memreads, state.memwrites)
	case .Memory_Flags, .Memory_Flags_And_Json:
		cons.rz_cons_strcat(core.cons, "f-mem.*\n")
		print_region_flags(core.cons, "f mem.read.%d 0x%08zu @ 0x%08llx\n", state.memreads)
		print_region_flags(core.cons, "f mem.write.%d 0x%08zu @ 0x%08llx\n", state.memwrites)
		if output == .Memory_Flags_And_Json {
			print_accesses_json(core.cons, &accesses, unwritten, state.memreads, state.memwrites)
		}
	}

	for list in ([]^util.List {
			unwritten,
			state.memreads,
			state.memwrites,
			accesses.registers,
			accesses.reads,
			accesses.writes,
			accesses.values,
			accesses.inputs,
		}) {
		util.rz_list_free(list)
	}
	esil.cb.hook_reg_write = nil
	esil.cb.hook_reg_read = nil
	arch.rz_analysis_esil_free(esil)
	return true
}

// The meaning of the number depends on the option: it is a length or, for b, an address.
@(private = "file")
print_accesses_for_option :: proc "contextless" (
	core: ^Core,
	number: u64,
	is_in_bytes, is_json: bool,
	option: u8,
) -> Command_Status {
	addr := core.offset
	limit := Code_Limit{is_in_bytes, number}
	output := Access_Output.Json if is_json else .Everything
	switch option {
	case 'r':
		output = .Read_Registers
	case 'w':
		output = .Written_Registers
	case 'n':
		output = .Unwritten_Registers
	case '*':
		output = .Memory_Flags_And_Json if is_json else .Memory_Flags
	case 'b':
		blocks := arch.rz_analysis_get_blocks_in(core.analysis, number if number != 0 else core.offset)
		block := (^arch.Analysis_Block)(list_first(blocks))
		if block != nil {
			addr = block.addr
			limit = {true, block.size}
		}
		util.rz_list_free(blocks)
		if block == nil {
			return .Ok
		}
		output = .Read_Registers
	case 'f':
		function := arch.rz_analysis_get_fcn_in(core.analysis, core.offset, arch.FCN_TYPE_ANY)
		if function == nil {
			log_failure("Failed to decode function at 0x%llx\n", core.offset)
			return .Error
		}
		addr = arch.rz_analysis_function_min_addr(function)
		limit = {true, arch.rz_analysis_function_linear_size(function)}
		output = .Read_Registers
	case 'd':
	case:
		util.rz_log(#procedure, #file, #line, .Error, nil, "Unhandled option: '%c'\n", c.int(i8(option)))
		return .Error
	}
	return status_of(print_code_accesses(core, addr, limit, output))
}

// Arguments: length, option and optionally that the length is in bytes. The PC is only moved
// during the emulation of instructions.
@(export)
rz_analyze_esil_insn_access_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	number := evaluate(core, argv[1])
	option := ([^]u8)(argv[2])[0]
	is_json := mode == .Json
	if argc == 4 {
		return print_accesses_for_option(core, number, true, is_json, option)
	}
	registers := arch.rz_analysis_get_reg(core.analysis)
	pc := regs.rz_reg_getv(registers, "PC")
	op := rz_core_analysis_op(core, pc, 0)
	if op == nil {
		log_failure("Failed to decode at current pc.\n")
		return .Error
	}
	regs.rz_reg_setv(registers, "PC", core.offset + u64(op.size))
	arch.rz_analysis_op_free(op)
	status := print_accesses_for_option(core, number, false, is_json, option)
	regs.rz_reg_setv(registers, "PC", pc)
	return status
}
