// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Disassembles a number of bytes or instructions, a block or a function.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	// disasm.c
	rz_core_backward_offset :: proc(core: ^Core, current: u64, opcodes, bytes: ^c.int) -> u64 ---
	rz_core_disasm_all_possible_opcodes :: proc(core: ^Core, buffer: [^]u8, addr, length: u64) -> ^util.Pointer_Vector ---
	rz_core_disasm_comments_print :: proc(core: ^Core, count: c.int, state: ^Command_Output) ---
	rz_core_disasm_pde :: proc(core: ^Core, count: c.int, state: ^Command_Output) -> c.int ---
	rz_core_print_disasm :: proc(core: ^Core, addr: u64, data: [^]u8, length, lines: c.int, state: ^Command_Output, options: ^Disassembly_Options) -> c.int ---
	rz_core_print_function_disasm_json :: proc(core: ^Core, function: ^arch.Analysis_Function, pj: ^util.Pj) -> c.bool ---
	rz_disasm_check_end :: proc(opcodes, opcode_index, bytes, byte_index: i64) -> c.bool ---
}

@(private = "file")
DEFAULT_INSTRUCTION_COUNT :: 16

// More than the lines of any block
@(private = "file")
BLOCK_LINES_MAX :: 9999

// Bytes and columns of the tree of all possible instructions
@(private = "file")
TREE_BYTE_COUNT :: 28
@(private = "file")
TREE_HEX_WIDTH :: 60

// The addresses to which the instruction refers, or those which refer to it.
// The result is released with free().
@(private = "file")
op_references :: proc "contextless" (core: ^Core, op: ^arch.Analysis_Op, is_incoming: bool) -> [^]u8 {
	text := util.rz_strbuf_new("")
	if is_incoming {
		xrefs := arch.rz_analysis_xrefs_get_to(core.analysis, op.addr)
		defer util.rz_list_free(xrefs)
		node := xrefs.head if xrefs != nil else nil
		for xref in next_list_value(&node, ^arch.Xref) {
			util.rz_strbuf_appendf(text, "0x%08llx ", xref.from)
		}
	} else {
		if op.jump != max(u64) {
			util.rz_strbuf_appendf(text, "0x%08llx ", op.jump)
		}
		if op.fail != max(u64) {
			util.rz_strbuf_appendf(text, "0x%08llx ", op.fail)
		}
		if op.ptr != -1 && bool(io.rz_io_is_valid_offset(core.io, u64(op.ptr), 0)) {
			util.rz_strbuf_appendf(text, "0x%08llx ", op.ptr)
		}
	}
	result := util.rz_strbuf_drain(text)
	util.rz_str_trim(result)
	return result
}

@(private = "file")
add_instruction_row :: proc "contextless" (core: ^Core, table: ^util.Table, addr: u64, op: ^arch.Analysis_Op) -> bool {
	data := ([^]u8)(util.malloc(c.size_t(op.size)))
	if data == nil {
		return false
	}
	defer util.free(data)
	io.rz_io_read_at_mapped(core.io, addr, data, c.size_t(op.size))
	bytes := util.rz_hex_bin2strdup(data, op.size)
	defer util.free(bytes)
	targets := op_references(core, op, false)
	defer util.free(targets)
	sources := op_references(core, op, true)
	defer util.free(sources)
	item := flag.rz_flag_get_i(core.flags, addr)
	util.rz_table_add_rowf(
		table,
		"sXssssss",
		item.name if item != nil else "",
		addr,
		bytes,
		op.mnemonic,
		text_or_empty(arch.rz_meta_get_string(core.analysis, .Comment, addr)),
		text_or_empty(cstring(util.rz_strbuf_get(&op.esil))),
		targets,
		sources,
	)
	return true
}

@(private = "file")
fill_instruction_table :: proc "contextless" (core: ^Core, table: ^util.Table, addr: u64, op_count, byte_count: c.int) {
	names := [?]cstring{"name", "addr", "bytes", "disasm", "comment", "esil", "refs", "xrefs"}
	util.rz_table_set_columnsf(
		table,
		"snssssss",
		names[0],
		names[1],
		names[2],
		names[3],
		names[4],
		names[5],
		names[6],
		names[7],
	)
	index, offset: i64
	for ; rz_disasm_check_end(i64(op_count), index, i64(byte_count), offset); index += 1 {
		position := addr + u64(offset)
		op := rz_core_analysis_op(
			core,
			position,
			arch.OP_MASK_BASIC | arch.OP_MASK_HINT | arch.OP_MASK_DISASM | arch.OP_MASK_ESIL,
		)
		defer arch.rz_analysis_op_free(op)
		if op == nil || op.size < 1 {
			// A byte which can not be decoded counts twice
			index += 1
			offset += 1
			continue
		}
		if !add_instruction_row(core, table, position, op) {
			break
		}
		offset += i64(op.size)
	}
}

// Prints instructions from the seek, or the ones in front of it for negative numbers. If both numbers
// are given, the first one which is reached is the end.
@(private)
print_disassembly :: proc "contextless" (
	core: ^Core,
	byte_count, op_count: c.int,
	state: ^Command_Output,
	respects_length: bool,
) -> bool {
	byte_count, op_count := byte_count, op_count
	is_backward := op_count < 0 || byte_count < 0
	addr := rz_core_backward_offset(core, core.offset, &op_count, &byte_count)
	if is_backward && op_count == 0 && (addr == core.offset || byte_count == 0) {
		rz_cmd_state_output_array_start(state)
		rz_cmd_state_output_array_end(state)
		return true
	}
	if state.mode == .Json && op_count > 0 {
		// The bytes are read when they are needed, so that neither the size of the block nor a guessed
		// size of an instruction limits the number
		rz_cmd_state_output_array_start(state)
		is_ok := rz_core_print_disasm_json(core, addr, nil, 0, op_count, state.d.pj)
		rz_cmd_state_output_array_end(state)
		return is_ok != 0
	}
	if byte_count == 0 {
		byte_count = max(arch.rz_analysis_archinfo(core.analysis, .Max_Op_Size), 1) * op_count
	}
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Verbose,
		nil,
		"disassembly at: 0x%llx blocksize: %d n_bytes: %d n_instrs: %d\n",
		core.offset,
		c.int(core.blocksize),
		byte_count,
		op_count,
	)
	size := c.size_t(int(byte_count)) + 1
	buffer := ([^]u8)(util.malloc(size))
	if buffer == nil {
		report_error("Failed to allocate memory\n")
		return false
	}
	defer util.free(buffer)
	libc.memset(buffer, 0 if respects_length else c.int(core.io.overflow_byte), size)
	if !io.rz_io_read_at_mapped(core.io, addr, buffer, size) {
		// A part of the bytes may have been read, and an error would discard the output in JSON mode
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"Failed to read chunk of size 0x%llx at 0x%llx from io.\n",
			u64(size),
			addr,
		)
	}
	#partial switch state.mode {
	case .Standard:
		options := Disassembly_Options{cbytes = 1 if respects_length else 0}
		lines := byte_count if byte_count > 0 && op_count == 0 else op_count
		rz_core_print_disasm(core, addr, buffer, byte_count, lines, state, &options)
	case .Table:
		fill_instruction_table(core, state.d.t, addr, op_count, byte_count)
	case .Json:
		rz_cmd_state_output_array_start(state)
		rz_core_print_disasm_json(core, addr, buffer, byte_count, op_count, state.d.pj)
		rz_cmd_state_output_array_end(state)
	case .Quiet:
		rz_core_disasm_pdi(core, op_count, byte_count, 0)
	case:
		util.warn_if_reached()
	}
	return true
}

@(export)
rz_cmd_disassembly_n_bytes_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	length := length_argument(core, argc, argv)
	if length == 0 {
		report_error("The argument cannot be zero\n")
		return .Error
	}
	return status_of(print_disassembly(core, c.int(length), 0, state, true))
}

@(export)
rz_cmd_disassembly_n_instructions_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if argc <= 1 {
		rows := c.int(util.rz_num_get(core.num, "$r"))
		return status_of(print_disassembly(core, 0, rows if rows >= 1 else DEFAULT_INSTRUCTION_COUNT, state, false))
	}
	count := c.int(util.rz_num_math_ut64(core.num, argv[1]))
	if count == 0 {
		report_error("The argument cannot be zero\n")
		return .Error
	}
	return status_of(print_disassembly(core, c.int(core.blocksize), count, state, false))
}

@(private = "file")
print_possible_op :: proc "contextless" (core: ^Core, op: ^Disassembly_Op, assembly: cstring, state: ^Command_Output) {
	#partial switch state.mode {
	case .Standard:
		cons.rz_cons_printf(core.cons, "0x%08llx %20s  %s\n", op.offset, op.hex, assembly)
	case .Json:
		util.pj_o(state.d.pj)
		util.pj_kn(state.d.pj, "addr", op.offset)
		util.pj_ks(state.d.pj, "bytes", op.hex)
		util.pj_ks(state.d.pj, "inst", op.assembly)
		util.pj_end(state.d.pj)
	case .Quiet:
		cons.rz_cons_printf(core.cons, "%s\n", assembly)
	case:
		util.warn_if_reached()
	}
}

// Disassembles at every byte.
@(export)
rz_cmd_disassembly_all_possible_opcodes_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	length := u64(length_argument(core, argc, argv))
	if length > u64(core.blocksize_max) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: cannot disassemble more than %u bytes\n",
			core.blocksize_max,
		)
		return .Error
	}
	buffer := ([^]u8)(util.calloc(c.size_t(length), 1))
	defer util.free(buffer)
	if buffer == nil || !io.rz_io_read_at_mapped(core.io, core.offset, buffer, c.size_t(length)) {
		return .Error
	}
	ops := rz_core_disasm_all_possible_opcodes(core, buffer, core.offset, length)
	if ops == nil {
		return .Error
	}
	defer util.rz_pvector_free(ops)
	has_color := i32(config.rz_config_get_i(core.config, "scr.color")) > 0
	rz_cmd_state_output_array_start(state)
	for op in pointers_of(ops, ^Disassembly_Op) {
		print_possible_op(core, op, op.assembly_colored if has_color else op.assembly, state)
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}

@(export)
rz_cmd_disassembly_all_possible_opcodes_treeview_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	buffer: [TREE_BYTE_COUNT]u8
	if !io.rz_io_read_at_mapped(core.io, core.offset, raw_data(buffer[:]), len(buffer)) {
		return .Error
	}
	ops := rz_core_disasm_all_possible_opcodes(core, raw_data(buffer[:]), core.offset, len(buffer))
	if ops == nil {
		return .Error
	}
	defer util.rz_pvector_free(ops)
	has_color := i32(config.rz_config_get_i(core.config, "scr.color")) > 0
	position := 0
	for op in pointers_of(ops, ^Disassembly_Op) {
		if op.size < 1 {
			continue
		}
		padding := position * 2
		room := TREE_HEX_WIDTH - padding
		if (position + int(op.size)) * 2 >= TREE_HEX_WIDTH {
			hex := ([^]u8)(op.hex)
			hex[room - 1] = '.'
			hex[room] = 0
		}
		cons.rz_cons_printf(
			core.cons,
			"0x%08llx %*s%*s %s\n",
			op.offset,
			c.int(padding),
			cstring(""),
			c.int(-room),
			op.hex,
			op.assembly_colored if has_color else op.assembly,
		)
		position += 1
	}
	return .Ok
}

// The block at the seek and its bytes, which are released with free(). Reports if there is none.
@(private = "file")
read_block_at_seek :: proc "contextless" (core: ^Core) -> (block: ^arch.Analysis_Block, bytes: [^]u8) {
	core.num.value = 0
	block = arch.rz_analysis_find_most_relevant_block_in(core.analysis, core.offset)
	if block == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot find function at 0x%08llx\n", core.offset)
		return
	}
	bytes = ([^]u8)(util.malloc(c.size_t(block.size) + 1))
	if bytes == nil {
		report_error("Cannot allocate buffer\n")
		return
	}
	io.rz_io_read_at_mapped(core.io, block.addr, bytes, c.size_t(block.size))
	return
}

@(private = "file")
print_block_lines :: proc "contextless" (
	core: ^Core,
	block: ^arch.Analysis_Block,
	bytes: [^]u8,
	state: ^Command_Output,
) {
	options := Disassembly_Options{cbytes = 2}
	lines := rz_core_print_disasm(core, block.addr, bytes, c.int(block.size), BLOCK_LINES_MAX, state, &options)
	core.num.value = u64(i64(lines))
}

@(export)
rz_cmd_disassembly_basic_block_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	block, bytes := read_block_at_seek(core)
	if bytes == nil {
		return .Error
	}
	defer util.free(bytes)
	rz_cmd_state_output_array_start(state)
	#partial switch state.mode {
	case .Standard:
		print_block_lines(core, block, bytes, state)
	case .Json:
		core.num.value = 1
		rz_core_print_disasm_json(core, block.addr, bytes, c.int(block.size), 0, state.d.pj)
	case:
		util.warn_if_reached()
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}

@(export)
rz_cmd_disassembly_basic_block_as_text_json_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	block, bytes := read_block_at_seek(core)
	if bytes == nil {
		return .Error
	}
	defer util.free(bytes)
	print_block_lines(core, block, bytes, state)
	return .Ok
}

// The number in the first argument. Reports one which is not usable.
@(private = "file")
instruction_count :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	otherwise: u32,
) -> (
	count: c.int,
	ok: bool,
) {
	parsed := i64(number_argument(core, argc, argv, 1, u64(otherwise)))
	if parsed > i64(max(i16)) || parsed < i64(min(i16)) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"the number of instructions is too big (%d < n_instrs < %d).\n",
			c.int(max(i16)),
			c.int(min(i16)),
		)
		return
	}
	return c.int(parsed), true
}

@(export)
rz_cmd_comments_in_n_instructions_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	count, is_valid := instruction_count(core, argc, argv, core.blocksize)
	if !is_valid {
		return .Error
	}
	rz_core_disasm_comments_print(core, count, state)
	return .Ok
}

@(export)
rz_cmd_disassembly_n_instructions_with_flow_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	count, is_valid := instruction_count(core, argc, argv, core.blocksize / 4)
	if !is_valid {
		return .Error
	}
	rz_core_disasm_pde(core, count, state)
	return .Ok
}

@(private = "file")
print_function_lines :: proc "contextless" (
	core: ^Core,
	function: ^arch.Analysis_Function,
	state: ^Command_Output,
) -> Command_Status {
	if arch.rz_analysis_function_realsize(function) + 4096 < arch.rz_analysis_function_linear_size(function) {
		report_error("Linear size differs too much from the bbsum, please use pdr instead.\n")
		return .Error
	}
	// Blocks in front of the entrypoint are not shown
	start := function.addr
	end := arch.rz_analysis_function_max_addr(function)
	if end <= start {
		report_error("Cannot print function because the end offset is less or equal to the start offset\n")
		return .Error
	}
	size := end - start
	bytes := ([^]u8)(util.malloc(c.size_t(size)))
	if bytes == nil {
		report_error("Cannot allocate buffer\n")
		return .Error
	}
	defer util.free(bytes)
	io.rz_io_read_at_mapped(core.io, start, bytes, c.size_t(size))
	options := Disassembly_Options {
		cbytes   = 1,
		function = function,
	}
	lines := rz_core_print_disasm(core, start, bytes, c.int(size), c.int(size), state, &options)
	core.num.value = u64(i64(lines))
	return .Ok
}

@(export)
rz_cmd_disassembly_function_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	core.num.value = 0
	previous := core.blocksize
	function := function_at_seek(core)
	if function == nil {
		return .Error
	}
	status: Command_Status
	if state.mode == .Json {
		status = status_of(bool(rz_core_print_function_disasm_json(core, function, state.d.pj)))
	} else {
		status = print_function_lines(core, function, state)
	}
	rz_core_block_size(core, previous)
	return status
}

@(export)
rz_cmd_disassembly_n_instrs_as_text_json_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	core.num.value = 0
	count, is_valid := instruction_count(core, argc, argv, 0)
	if !is_valid {
		return .Error
	}
	is_forward := count > 0
	is_backward := count < 0
	byte_count: c.int
	addr := rz_core_backward_offset(core, core.offset, &count, &byte_count)
	if is_backward && count == 0 {
		core.num.value = 0
		print_line(core, "[]")
		return .Ok
	}
	// The instructions in front of the seek end there
	size := c.int(core.blocksize)
	if is_backward {
		size = c.int(min(core.offset - addr, u64(max(i32))))
	}
	buffer := ([^]u8)(util.malloc(c.size_t(int(size))))
	if buffer == nil {
		report_error("Cannot allocate buffer\n")
		return .Error
	}
	defer util.free(buffer)
	libc.memset(buffer, c.int(core.io.overflow_byte), c.size_t(int(size)))
	io.rz_io_read_at_mapped(core.io, addr, buffer, c.size_t(int(size)))
	state.mode = .Json
	if core.cons.is_html {
		core.cons.is_html = false
		core.cons.was_html = true
	}
	options := Disassembly_Options{cbytes = 0 if is_forward else 1}
	lines := rz_core_print_disasm(core, addr, buffer, size, count, state, &options)
	core.num.value = u64(i64(lines))
	return .Ok
}

@(private = "file")
first_named_class :: proc "contextless" (core: ^Core) -> ^binary.Bin_Class {
	object := binary.rz_bin_cur_object(core.bin)
	if object == nil {
		return nil
	}
	classes := binary.rz_bin_object_get_classes(object)
	if classes == nil {
		return nil
	}
	for class in pointers_of(classes, ^binary.Bin_Class) {
		if class != nil && !util.str_is_empty(class.name) {
			return class
		}
	}
	return nil
}

// The range from the first method to the last one with everything between them. The disassembler takes
// a signed number of bytes, so that a larger range is not usable.
@(private = "file")
method_range :: proc "contextless" (class: ^binary.Bin_Class) -> (start: u64, size: c.int, ok: bool) {
	start = max(u64)
	end: u64
	node := class.methods.head if class.methods != nil else nil
	for method in next_list_value(&node, ^binary.Bin_Symbol) {
		if method.vaddr == 0 || method.vaddr == max(u64) {
			continue
		}
		if method.vaddr > max(u64) - u64(method.size) {
			return
		}
		start = min(start, method.vaddr)
		end = max(end, method.vaddr + u64(method.size))
	}
	if end <= start || end - start > u64(max(c.int)) {
		return
	}
	return start, c.int(end - start), true
}

// Prints the first class of the binary which has a name, for every seek.
@(export)
rz_cmd_disassembly_all_methods_class_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	class := first_named_class(core)
	if class == nil {
		report_error("No named class found in the binary.\n")
		return .Error
	}
	addr, size, is_valid := method_range(class)
	if !is_valid {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot determine the method range of class '%s'.\n",
			class.name,
		)
		return .Error
	}
	if state.mode == .Json {
		rz_cmd_state_output_array_start(state)
		is_ok := rz_core_print_disasm_json(core, addr, nil, size, 0, state.d.pj)
		rz_cmd_state_output_array_end(state)
		return status_of(is_ok != 0)
	}
	previous_size := core.blocksize
	previous := core.offset
	is_ok := bool(rz_core_seek(core, addr, true)) && print_disassembly(core, size, 0, state, true)
	rz_core_block_size(core, previous_size)
	rz_core_seek(core, previous, true)
	return status_of(is_ok)
}

// Seeks to an instruction in front of the current one, with a block that reaches back to it.
@(private = "file")
seek_backward :: proc "contextless" (core: ^Core, count: c.int) {
	start := core.offset
	target := start
	if !rz_core_prevop_addr(core, start, count, &target) {
		target = rz_core_prevop_addr_force(core, start, count)
	}
	if distance := u32(start - target); distance > core.blocksize {
		rz_core_block_size(core, distance)
	}
	rz_core_seek(core, target, true)
}

@(private = "file")
print_instruction_sizes :: proc "contextless" (core: ^Core, count: int, state: ^Command_Output) -> Command_Status {
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	position := u32(0)
	for index := 0; index < count && position < core.blocksize; index += 1 {
		op: arch.Asm_Op
		size := arch.rz_asm_disassemble(core.rasm, &op, core.block[position:], c.int(core.blocksize - position))
		arch.rz_asm_op_fini(&op)
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		// 0 stands for bytes which are not an instruction
		#partial switch state.mode {
		case .Standard:
			cons.rz_cons_printf(core.cons, "%d\n", max(size, 0))
		case .Json:
			util.pj_N(state.d.pj, i64(max(size, 0)))
		case:
			util.warn_if_reached()
			return .Error
		}
		position += u32(max(size, 1))
	}
	return .Ok
}

@(export)
rz_cmd_sizes_of_n_instructions_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	count, is_valid := instruction_count(core, argc, argv, core.blocksize / 4)
	if !is_valid {
		return .Error
	}
	previous_size := core.blocksize
	previous := core.offset
	if count < 0 {
		seek_backward(core, -count)
	} else {
		rz_core_block_read(core)
	}
	rz_cmd_state_output_array_start(state)
	status := print_instruction_sizes(core, int(abs(count)), state)
	rz_cmd_state_output_array_end(state)
	if count < 0 {
		rz_core_block_size(core, previous_size)
		rz_core_seek(core, previous, true)
	}
	return status
}
