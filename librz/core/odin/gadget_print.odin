// SPDX-FileCopyrightText: 2026 MrQuantum1915 <darshanpatelgdh@gmail.com>
// SPDX-FileCopyrightText: 2024 z3phyr <giridh1337@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints gadgets, and what is known about them.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import reg "rz:reg/odin"
import util "rz:util/odin"

// Empty without colors.
@(private = "file")
Gadget_Colors :: struct {
	highlight: cstring,
	reset:     cstring,
}

@(private = "file")
gadget_colors :: proc "contextless" (core: ^Core) -> Gadget_Colors {
	if config.rz_config_get_i(core.config, "scr.color") == 0 {
		return {"", ""}
	}
	return {"\x1b[36m", "\x1b[0m"}
}

// Takes over the text. It is appended to the buffer of the search if that is wanted.
@(private = "file")
emit :: proc "contextless" (core: ^Core, search: ^Gadget_Search_Context, text: cstring) {
	if search.ret_val {
		util.rz_strbuf_append(search.buf, text)
	} else {
		print_text(core, text)
	}
	util.free(rawptr(text))
}

// The stack pointer and the base pointer are not worth mentioning.
@(private = "file")
is_frame_register :: proc "contextless" (registers: ^reg.Reg, name: cstring) -> bool {
	return reg.rz_reg_is_role(registers, name, ROLE_SP) || reg.rz_reg_is_role(registers, name, ROLE_BP)
}

@(private = "file")
print_info :: proc "contextless" (core: ^Core, info: ^Gadget_Info, is_conditional: bool) {
	registers := arch.rz_analysis_get_reg(core.analysis)
	if registers == nil {
		return
	}
	if is_conditional {
		colors := gadget_colors(core)
		cons.rz_cons_printf(
			core.cons,
			"%sGadget 0x%llx [Conditional]%s\n",
			colors.highlight,
			info.address,
			colors.reset,
		)
	} else {
		cons.rz_cons_printf(core.cons, "Gadget 0x%llx\n", info.address)
	}
	cons.rz_cons_printf(core.cons, "Stack change: 0x%llx\n", info.stack_change)
	print_text(core, "Changed registers: ")
	for register in pointers_of(info.modified_registers, ^Gadget_Register) {
		cons.rz_cons_printf(core.cons, "%s ", register.name)
	}
	print_text(core, "\nRegister dependencies:\n")
	node := info.dependencies.head
	for register in next_list_value(&node, ^Gadget_Register) {
		if !is_frame_register(registers, register.name) {
			print_dependency(core, register)
		}
	}
	cons.rz_cons_newline(core.cons)
}

@(private = "file")
print_dependency :: proc "contextless" (core: ^Core, register: ^Gadget_Register) {
	switch {
	case register.is_var_write:
		cons.rz_cons_printf(
			core.cons,
			"Var write: %s Initial value: 0x%llx New Value: 0x%llx\n",
			register.name,
			register.init_val,
			register.new_val,
		)
	case register.is_mem_read:
		cons.rz_cons_printf(core.cons, "Memory Read: %s Value: 0x%llx\n", register.name, register.new_val)
	case register.is_mem_write:
		cons.rz_cons_printf(
			core.cons,
			"Memory Write: %s Initial Value: 0x%llx New Value: 0x%llx\n",
			register.name,
			register.init_val,
			register.new_val,
		)
	case register.is_var_read:
		// The source of a plain move
		cons.rz_cons_printf(core.cons, "Var Read: %s\n", register.name)
	}
}

@(private = "file")
add_info_json :: proc "contextless" (core: ^Core, pj: ^util.Pj, info: ^Gadget_Info, is_conditional: bool) {
	registers := arch.rz_analysis_get_reg(core.analysis)
	if registers == nil {
		return
	}
	util.pj_o(pj)
	util.pj_kn(pj, "address", info.address)
	util.pj_kn(pj, "stack_change", info.stack_change)
	if is_conditional {
		util.pj_kb(pj, "is_conditional", true)
	}
	util.pj_ka(pj, "modified_registers")
	for register in pointers_of(info.modified_registers, ^Gadget_Register) {
		util.pj_o(pj)
		util.pj_ks(pj, "name", register.name)
		util.pj_ks(pj, "type", "var_write")
		util.pj_end(pj)
	}
	util.pj_end(pj)
	util.pj_ka(pj, "dependencies")
	node := info.dependencies.head
	for register in next_list_value(&node, ^Gadget_Register) {
		if !is_frame_register(registers, register.name) {
			add_dependency_json(pj, register)
		}
	}
	util.pj_end(pj)
	util.pj_end(pj)
}

@(private = "file")
add_dependency_json :: proc "contextless" (pj: ^util.Pj, register: ^Gadget_Register) {
	util.pj_o(pj)
	util.pj_ks(pj, "name", register.name)
	switch {
	case register.is_var_write:
		util.pj_ks(pj, "type", "var_write")
		util.pj_kn(pj, "init_val", register.init_val)
		util.pj_kn(pj, "new_val", register.new_val)
	case register.is_mem_read:
		util.pj_ks(pj, "type", "mem_read")
		util.pj_kn(pj, "new_val", register.new_val)
	case register.is_mem_write:
		util.pj_ks(pj, "type", "mem_write")
		util.pj_kn(pj, "init_val", register.init_val)
		util.pj_kn(pj, "new_val", register.new_val)
	}
	util.pj_end(pj)
}

// Returns the text of the instruction, with colors if they are enabled. It is released
// with free().
@(private = "file")
instruction_text :: proc "contextless" (core: ^Core, op: ^arch.Asm_Op, type: u32) -> cstring {
	plain := arch.rz_asm_op_get_asm(op)
	if config.rz_config_get_i(core.config, "scr.color") == 0 {
		return util.rz_str_dup(plain)
	}
	text := util.rz_strbuf_new(plain)
	defer util.rz_strbuf_free(text)
	param := arch.rz_asm_get_parse_param(arch.rz_analysis_get_reg(core.analysis), type)
	defer arch.rz_asm_parse_param_free(param)
	colored := arch.rz_asm_colorize_asm_str(text, core.print, param, op.asm_toks)
	if colored == nil {
		return util.rz_str_dup(plain)
	}
	defer util.rz_strbuf_free(colored)
	return util.rz_str_dup(cstring(util.rz_strbuf_get(colored)))
}

// A line of the table with details.
@(private = "file")
Gadget_Line :: struct {
	addr:  u64,
	hex:   cstring,
	text:  cstring,
	width: int,
}

@(private = "file")
free_line :: proc "c" (value: rawptr, _: rawptr) {
	line := (^Gadget_Line)(value)
	util.free(rawptr(line.hex))
	util.free(rawptr(line.text))
}

// Prepares the assembler for the instruction at the address. The mode depends on the address, as
// for ARM and Thumb code, and some decoders keep a state for each address, like the one for IT
// blocks.
@(private)
seek_assembler :: proc "contextless" (core: ^Core, addr: u64) {
	rz_core_seek_arch_bits(core, addr)
	arch.rz_asm_set_pc(core.rasm, addr)
}

@(private = "file")
disassemble_lines :: proc "contextless" (core: ^Core, lines: ^util.Vector, addr: u64, data: []u8) {
	for offset := 0; offset < len(data); {
		rest := data[offset:]
		at := addr + u64(offset)
		seek_assembler(core, at)
		op: arch.Asm_Op
		defer arch.rz_asm_op_fini(&op)
		size := int(arch.rz_asm_disassemble(core.rasm, &op, raw_data(rest), c.int(len(rest))))
		if size < 1 {
			return
		}
		analysis_op: arch.Analysis_Op
		defer arch.rz_analysis_op_fini(&analysis_op)
		arch.rz_analysis_op(
			core.analysis,
			&analysis_op,
			at,
			raw_data(rest),
			u64(len(rest)),
			arch.OP_MASK_BASIC,
		)
		line := Gadget_Line {
			addr = at,
			hex  = cstring(util.rz_hex_bin2strdup(raw_data(rest), c.int(size))),
			text = instruction_text(core, &op, u32(analysis_op.type)),
		}
		line.width = int(util.rz_str_ansi_len(line.text))
		util.rz_vector_push(lines, &line)
		offset += size
	}
}

@(private = "file")
print_names :: proc "contextless" (core: ^Core, info: ^Gadget_Info, are_dependencies: bool) {
	is_first := true
	print_name :: proc "contextless" (core: ^Core, name: cstring, is_first: ^bool) {
		if name != nil {
			cons.rz_cons_printf(core.cons, "%s%s", cstring("") if is_first^ else cstring(" "), name)
			is_first^ = false
		}
	}
	if !are_dependencies {
		print_text(core, "Modified regs: ")
		for register in pointers_of(info.modified_registers, ^Gadget_Register) {
			print_name(core, register.name, &is_first)
		}
		return
	}
	print_text(core, "Dependencies:  ")
	node := info.dependencies.head
	for register in next_list_value(&node, ^Gadget_Register) {
		print_name(core, register.name, &is_first)
	}
}

// Prints the instructions, and next to the first three of them what the gadget does.
@(private = "file")
print_long_info :: proc "contextless" (core: ^Core, info: ^Gadget_Info, is_conditional: bool) {
	size := c.size_t(info.size)
	data := ([^]u8)(util.calloc(size, 1))
	defer util.free(data)
	if data == nil || !io.rz_io_read_at_mapped(core.io, info.address, data, size) {
		return
	}
	colors := gadget_colors(core)
	is_utf8 := config.rz_config_get_b(core.config, "scr.utf8")
	if is_conditional {
		cons.rz_cons_printf(
			core.cons,
			"%sGadget 0x%llx (size %d bytes) [Conditional]%s\n",
			colors.highlight,
			info.address,
			info.size,
			colors.reset,
		)
	} else {
		cons.rz_cons_printf(core.cons, "Gadget 0x%llx (size %d bytes)\n", info.address, info.size)
	}
	for _ in 0 ..< 102 {
		print_text(core, "–" if is_utf8 else "-")
	}
	cons.rz_cons_newline(core.cons)

	lines: util.Vector
	util.rz_vector_init(&lines, size_of(Gadget_Line), free_line, nil)
	defer util.rz_vector_fini(&lines)
	disassemble_lines(core, &lines, info.address, data[:size])
	width := 0
	for line in elements_of(&lines, Gadget_Line) {
		width = max(width, line.width)
	}
	for line, i in elements_of(&lines, Gadget_Line) {
		cons.rz_cons_printf(
			core.cons,
			"  0x%08llx  %-16s %s%s%*s",
			line.addr,
			line.hex,
			line.text,
			colors.reset,
			c.int(width - line.width),
			cstring(""),
		)
		print_text(core, " │ " if is_utf8 else " | ")
		switch i {
		case 0:
			cons.rz_cons_printf(core.cons, "Stack change: 0x%llx", info.stack_change)
		case 1:
			print_names(core, info, false)
		case 2:
			print_names(core, info, true)
		}
		cons.rz_cons_newline(core.cons)
	}
	cons.rz_cons_newline(core.cons)
}

@(private)
print_gadget_info :: proc "contextless" (
	core: ^Core,
	search: ^Gadget_Search_Context,
	info: ^Gadget_Info,
	is_conditional: bool,
) {
	if !util.precondition(info != nil) || search.state == nil {
		return
	}
	// Without a filter for details, the argument is the address of the gadget
	if search.detail_mask == {} && (search.greparg == nil || search.greparg != "") {
		addr := util.rz_num_math_ut64(core.num, search.greparg)
		if addr == 0 || addr != info.address {
			return
		}
	}
	#partial switch search.state.mode {
	case .Json:
		add_info_json(core, search.state.d.pj, info, is_conditional)
	case .Standard:
		print_info(core, info, is_conditional)
	case .Long:
		print_long_info(core, info, is_conditional)
	case:
		util.warn_if_reached()
	}
}

// Of the table.
@(private = "file")
Gadget_Row :: struct {
	text: util.String_Buffer,
	hex:  util.String_Buffer,
}

@(private = "file")
print_instruction :: proc "contextless" (
	core: ^Core,
	search: ^Gadget_Search_Context,
	hit: ^Asm_Hit,
	row: ^Gadget_Row,
	is_last: bool,
) -> bool {
	data := ([^]u8)(util.malloc(c.size_t(hit.len)))
	defer util.free(data)
	if data == nil || io.rz_io_nread_at(core.io, hit.addr, data, c.size_t(hit.len)) < 0 {
		return false
	}
	seek_assembler(core, hit.addr)
	op: arch.Asm_Op
	defer arch.rz_asm_op_fini(&op)
	if arch.rz_asm_disassemble(core.rasm, &op, data, hit.len) < 0 {
		return false
	}
	analysis_op: arch.Analysis_Op
	arch.rz_analysis_op_init(&analysis_op)
	defer arch.rz_analysis_op_fini(&analysis_op)
	arch.rz_analysis_op(core.analysis, &analysis_op, hit.addr, data, u64(hit.len), arch.OP_MASK_DISASM)

	#partial switch search.state.mode {
	case .Json:
		pj := search.state.d.pj
		util.pj_o(pj)
		util.pj_kn(pj, "offset", hit.addr)
		util.pj_ki(pj, "size", hit.len)
		util.pj_ks(pj, "opcode", arch.rz_asm_op_get_asm(&op))
		util.pj_ks(pj, "type", arch.rz_analysis_optype_to_string(c.int(analysis_op.type)))
		util.pj_end(pj)
	case .Quiet:
		text := instruction_text(core, &op, u32(analysis_op.type))
		defer util.free(rawptr(text))
		emit(core, search, util.rz_str_newf(" %s%s;", text, gadget_colors(core).reset))
	case .Standard:
		text := instruction_text(core, &op, u32(analysis_op.type))
		defer util.free(rawptr(text))
		hex := arch.rz_asm_op_get_hex(&op)
		defer util.free(rawptr(hex))
		comment: cstring
		if search.comments {
			comment = arch.rz_meta_get_string(core.analysis, .Comment, hit.addr)
		}
		emit(
			core,
			search,
			util.rz_str_newf(
				"  0x%08llx %18s  %s%s%s%s\n",
				hit.addr,
				hex,
				text,
				gadget_colors(core).reset,
				cstring(" ; ") if comment != nil else cstring(""),
				text_or_empty(comment),
			),
		)
	case .Table:
		hex := arch.rz_asm_op_get_hex(&op)
		defer util.free(rawptr(hex))
		util.rz_strbuf_append(&row.hex, hex)
		util.rz_strbuf_append(&row.text, arch.rz_asm_op_get_asm(&op))
		util.rz_strbuf_append(&row.text, "; " if is_last else "; ; ")
	}
	return true
}

@(private = "file")
print_gadget_start :: proc "contextless" (
	core: ^Core,
	search: ^Gadget_Search_Context,
	addr: u64,
	is_conditional: bool,
) {
	#partial switch search.state.mode {
	case .Json:
		util.pj_o(search.state.d.pj)
		util.pj_ka(search.state.d.pj, "opcodes")
	case .Quiet:
		colors := gadget_colors(core) if is_conditional else Gadget_Colors{"", ""}
		emit(core, search, util.rz_str_newf("%s0x%08llx%s:", colors.highlight, addr, colors.reset))
	}
}

@(private = "file")
print_gadget_end :: proc "contextless" (
	core: ^Core,
	search: ^Gadget_Search_Context,
	hits: []^Asm_Hit,
	row: ^Gadget_Row,
	is_conditional: bool,
) {
	colors := gadget_colors(core)
	size := c.int(0)
	for hit in hits {
		size += hit.len
	}
	#partial switch search.state.mode {
	case .Json:
		pj := search.state.d.pj
		util.pj_end(pj)
		if search.ret_val {
			return
		}
		util.pj_kn(pj, "retaddr", hits[len(hits) - 1].addr)
		util.pj_ki(pj, "size", size)
		if is_conditional {
			util.pj_kb(pj, "is_conditional", true)
		}
		util.pj_end(pj)
	case .Quiet:
		text := util.rz_str_dup("\n")
		if is_conditional {
			util.free(rawptr(text))
			text = util.rz_str_newf(" %s[Conditional]%s\n", colors.highlight, colors.reset)
		}
		emit(core, search, text)
	case .Standard:
		if is_conditional {
			cons.rz_cons_printf(
				core.cons,
				"%sGadget size: %d [Conditional]%s\n",
				colors.highlight,
				size,
				colors.reset,
			)
		} else {
			cons.rz_cons_printf(core.cons, "Gadget size: %d\n", size)
		}
		if !search.ret_val {
			cons.rz_cons_newline(core.cons)
		}
	case .Table:
		if search.ret_val {
			return
		}
		text := cstring(util.rz_strbuf_get(&row.text))
		hex := cstring(util.rz_strbuf_get(&row.hex))
		if !is_conditional {
			util.rz_table_add_rowf(search.state.d.t, "Xss", hits[0].addr, hex, text)
			return
		}
		marked := util.rz_str_newf("%s[Conditional]%s %s", colors.highlight, colors.reset, text)
		defer util.free(rawptr(marked))
		util.rz_table_add_rowf(search.state.d.t, "Xss", hits[0].addr, hex, marked)
	}
}

// Prints the instructions of a gadget. Returns false if one could not be read.
@(private)
print_gadget :: proc "contextless" (
	core: ^Core,
	search: ^Gadget_Search_Context,
	hits: []^Asm_Hit,
	is_conditional: bool,
) -> bool {
	state := search.state
	if state == nil {
		return false
	}
	rz_cmd_state_output_set_columnsf(state, "XXs", cstring("addr"), cstring("bytes"), cstring("disasm"))
	if len(hits) == 0 {
		return false
	}
	#partial switch state.mode {
	case .Json, .Quiet, .Standard, .Table:
	case:
		util.warn_if_reached()
		return false
	}
	row: Gadget_Row
	defer {
		util.rz_strbuf_fini(&row.text)
		util.rz_strbuf_fini(&row.hex)
	}
	print_gadget_start(core, search, hits[0].addr, is_conditional)
	last_addr := hits[len(hits) - 1].addr
	for hit in hits {
		print_instruction(core, search, hit, &row, hit.addr == last_addr) or_return
	}
	print_gadget_end(core, search, hits, &row, is_conditional)
	return true
}
