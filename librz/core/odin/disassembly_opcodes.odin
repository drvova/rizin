// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints instructions with only a few columns, as pdq, pie and CCl do, and returns the text of
// single instructions.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// The formats which the callers in C pass
@(private = "file")
FORMAT_ESIL :: 'e'

@(private = "file")
TEXT_SIZE :: 512

@(private = "file")
Opcode_Settings :: struct {
	offset:      bool,
	bytes:       bool,
	flags:       bool,
	instruction: bool,
	esil:        bool,
	decoded:     bool,
	uppercase:   bool,
	trimmed:     bool,
	colors:      bool,
	names:       bool,
	variables:   bool,
	// What the parser replaces
	relative:    bool,
	registers:   bool,
	only_locals: bool,
	// asm.flags.middle and asm.bb.middle
	middle:      c.int,
	blocks:      bool,
}

// The bytes from which instructions are printed, and the limit of their number.
@(private = "file")
Opcode_Range :: struct {
	addr:  u64,
	bytes: []u8,
	count: i64,
	// Set if the range has to free the bytes
	owned: [^]u8,
}

@(private = "file")
read_opcode_settings :: proc "contextless" (options: ^config.Config) -> Opcode_Settings {
	get :: proc "contextless" (options: ^config.Config, name: cstring) -> bool {
		return bool(config.rz_config_get_b(options, name))
	}
	return {
		offset = get(options, "asm.offset"),
		bytes = get(options, "asm.bytes"),
		flags = get(options, "asm.flags"),
		instruction = get(options, "asm.instr"),
		esil = get(options, "asm.esil"),
		decoded = get(options, "asm.decode"),
		uppercase = get(options, "asm.ucase"),
		trimmed = get(options, "asm.imm.trim"),
		colors = config.rz_config_get_i(options, "scr.color") != 0,
		names = get(options, "asm.sub.names"),
		variables = get(options, "asm.sub.var"),
		relative = get(options, "asm.sub.rel"),
		registers = get(options, "asm.sub.reg"),
		only_locals = get(options, "asm.sub.varonly"),
		middle = c.int(config.rz_config_get_i(options, "asm.flags.middle")),
		blocks = get(options, "asm.bb.middle"),
	}
}

// Sets the limits and reads the bytes if there are none. Pair with end_range().
@(private = "file")
begin_range :: proc "contextless" (
	core: ^Core,
	addr: u64,
	bytes: [^]u8,
	op_count, byte_count: u32,
) -> (
	range: Opcode_Range,
	ok: bool,
) {
	size := i64(byte_count)
	range.addr = addr
	range.count = i64(op_count)
	if size == 0 {
		if op_count == 0 {
			return
		}
		size = i64(bytes_for_instructions(core, range.count))
		if size == 0 {
			return
		}
	} else if op_count == 0 {
		range.count = size + 1
	}
	data := bytes
	if data == nil {
		data = read_instructions(core, addr, int(size))
		if data == nil {
			return
		}
		range.owned = data
	}
	range.bytes = data[:size]
	util.rz_interrupt_break_push(core.intr, nil, nil)
	return range, true
}

@(private = "file")
end_range :: proc "contextless" (core: ^Core, range: ^Opcode_Range) {
	util.rz_interrupt_break_pop(core.intr)
	util.free(range.owned)
}

@(private = "file")
print_opcode_offset :: proc "contextless" (core: ^Core, addr: u64) {
	flags := core.print.flags
	rz_print_offset_sg(
		core.print,
		addr,
		0,
		c.int(.Segment_Offset in flags),
		c.int(config.rz_config_get_i(core.config, "asm.seggrn")),
		c.int(.Decimal_Address in flags),
		0,
		nil,
	)
}

// The metadata at an address which covers data instead of instructions.
@(private = "file")
data_metadata_at :: proc "contextless" (core: ^Core, addr: u64) -> (item: ^arch.Analysis_Meta_Item, size: u64) {
	item = arch.rz_meta_get_at(core.analysis, addr, .Any, &size)
	if item != nil {
		#partial switch item.type {
		case .Data, .String, .Format, .Magic:
			return
		}
	}
	return nil, 0
}

// Disassembles an instruction, which ends at a flag or a block inside of it. Returns less than 1
// for the size if it is invalid.
@(private = "file")
disassemble_opcode :: proc "contextless" (
	core: ^Core,
	addr: u64,
	bytes: []u8,
	settings: ^Opcode_Settings,
	op: ^arch.Asm_Op,
) -> c.int {
	arch.rz_asm_set_pc(core.rasm, addr)
	size := arch.rz_asm_disassemble(core.rasm, op, raw_data(bytes), c.int(len(bytes)))
	shortened := length_until_middle(core, addr, size, settings.middle, settings.blocks)
	if shortened != size {
		op.size = shortened
	}
	return shortened
}

@(private = "file")
print_opcode_data :: proc "contextless" (core: ^Core, addr: u64, bytes: []u8) {
	core.print.flags -= {.Header}
	size := c.int(len(bytes))
	if print_data_value(core, raw_data(bytes), 0, size, "", 0) {
		cons.rz_cons_newline(core.cons)
		return
	}
	cons.rz_cons_printf(core.cons, "hex length=%d delta=0\n", size)
	rz_core_print_hexdump(core, addr, raw_data(bytes), size, 16, 1, 1)
}

// Prints the operation as text for asm.decode or as ESIL.
@(private = "file")
print_opcode_operation :: proc "contextless" (
	core: ^Core,
	addr: u64,
	bytes: []u8,
	settings: ^Opcode_Settings,
	assembly: cstring,
) {
	op: arch.Analysis_Op
	arch.rz_analysis_op_init(&op)
	defer arch.rz_analysis_op_fini(&op)
	arch.rz_analysis_op(core.analysis, &op, addr, raw_data(bytes), u64(len(bytes)), arch.OP_MASK_ALL)
	if !settings.decoded {
		cons.rz_cons_println(core.cons, esil_of(&op))
		return
	}
	text := arch.rz_analysis_op_to_string(core.analysis, &op)
	cons.rz_cons_println(core.cons, text if text != nil else assembly)
	util.free(rawptr(text))
}

// The text of an instruction with names instead of addresses.
@(private = "file")
Substitution :: struct {
	op:       arch.Analysis_Op,
	has_op:   bool,
	// With the names of variables
	replaced: [TEXT_SIZE]u8,
	// With the names of flags
	filtered: [TEXT_SIZE]u8,
	// Points into the buffers or to the text of the instruction
	text:     cstring,
}

@(private = "file")
substitute :: proc "contextless" (
	core: ^Core,
	addr: u64,
	bytes: []u8,
	settings: ^Opcode_Settings,
	assembly: cstring,
	state: ^Substitution,
) {
	parser := core.parser
	op := &state.op
	state^ = {text = assembly}
	if settings.uppercase {
		util.rz_str_case(([^]u8)(assembly), true)
	}
	has_variables := settings.variables && !settings.trimmed
	if settings.colors || (settings.names && settings.relative) || has_variables {
		arch.rz_analysis_op_init(op)
		arch.rz_analysis_op(core.analysis, op, addr, raw_data(bytes), u64(len(bytes)), arch.OP_MASK_BASIC)
		state.has_op = true
	}
	parser.subrel = settings.relative
	parser.subreg = settings.registers
	parser.localvar_only = settings.only_locals
	if settings.names && state.has_op {
		rz_core_calc_subrel_addr(core, op)
	} else {
		parser.subrel_addr = 0
	}
	if has_variables {
		functions := arch.rz_analysis_get_functions_in(core.analysis, addr)
		function := (^arch.Analysis_Function)(list_first(functions))
		util.rz_list_free(functions)
		replaced := cstring(&state.replaced[0])
		if arch.rz_parse_subvar(parser, function, op, state.text, replaced, TEXT_SIZE) && state.replaced[0] != 0 {
			state.text = replaced
		}
		if settings.names && settings.relative && op.type == arch.OP_TYPE_LEA {
			if target, ok := loaded_reference(core, addr); ok {
				parser.subrel_addr = target
			}
		}
	}
	if settings.trimmed {
		arch.rz_parse_immtrim(([^]u8)(state.text))
	}
	if settings.names {
		hint := arch.rz_analysis_hint_get(core.analysis, addr)
		filtered := cstring(&state.filtered[0])
		arch.rz_parse_filter(
			parser,
			addr,
			core.flags,
			hint,
			state.text,
			filtered,
			TEXT_SIZE - 1,
			core.print.big_endian != 0,
		)
		arch.rz_analysis_hint_free(hint)
		state.text = filtered
	}
	parser.subrel_addr = 0
}

@(private = "file")
print_opcode_text :: proc "contextless" (
	core: ^Core,
	addr: u64,
	bytes: []u8,
	settings: ^Opcode_Settings,
	op: ^arch.Asm_Op,
) {
	state: Substitution = ---
	substitute(core, addr, bytes, settings, arch.rz_asm_op_get_asm(op), &state)
	defer if state.has_op {
		arch.rz_analysis_op_fini(&state.op)
	}
	if !settings.colors {
		cons.rz_cons_println(core.cons, state.text)
		return
	}
	tokens := op.asm_toks
	if tokens != nil && (tokens.str == nil || util.strcmp(state.text, cstring(util.rz_strbuf_get(tokens.str))) != 0) {
		// They belong to another text
		tokens = nil
	}
	colored := colorize_instruction(core, state.text, state.op.type, tokens)
	cons.rz_cons_printf(core.cons, "%s%s\n", text_or_empty(cstring(colored)), cstring(cons.ANSI_RESET))
	util.free(colored)
}

// Prints an instruction. Returns its size and whether it is valid.
@(private = "file")
print_opcode :: proc "contextless" (
	core: ^Core,
	addr: u64,
	bytes: []u8,
	settings: ^Opcode_Settings,
) -> (
	size: c.int,
	is_valid: bool,
) {
	op: arch.Asm_Op
	defer arch.rz_asm_op_fini(&op)
	if disassemble_opcode(core, addr, bytes, settings, &op) < 1 {
		if settings.bytes {
			cons.rz_cons_printf(core.cons, "%18s%02x  ", cstring(""), c.uint(bytes[0]))
		}
		print_line(core, "invalid")
		return max(op.size, 1), false
	}
	if settings.bytes {
		digits := arch.rz_asm_op_get_hex(&op)
		cons.rz_cons_printf(core.cons, "%20s  ", digits)
		util.free(rawptr(digits))
	}
	switch {
	case !settings.instruction:
		cons.rz_cons_newline(core.cons)
	case settings.decoded || settings.esil:
		print_opcode_operation(core, addr, bytes, settings, arch.rz_asm_op_get_asm(&op))
	case:
		print_opcode_text(core, addr, bytes, settings, &op)
	}
	return op.size, true
}

// Prints instructions with their offsets, bytes and flags as far as the options want them.
// format is 'e' to print only ESIL, or 0. A number of instructions or bytes of 0 disables this
// limit. Reads the bytes if there are none. Returns whether there was an invalid instruction or
// the user interrupted.
@(export)
rz_core_disasm_pdi_with_buf :: proc "c" (
	core: ^Core,
	addr: u64,
	bytes: [^]u8,
	op_count, byte_count: u32,
	format: c.int,
) -> (
	failed: c.int,
) {
	settings := read_opcode_settings(core.config)
	if format == FORMAT_ESIL {
		settings.bytes, settings.flags = false, false
		settings.esil, settings.decoded = true, false
	} else if settings.trimmed {
		settings.esil, settings.decoded = false, false
	}
	range, ok := begin_range(core, addr, bytes, op_count, byte_count)
	if !ok {
		return 0
	}
	defer end_range(core, &range)
	marks := config.rz_config_get_b(core.config, "asm.marks")
	config.rz_config_set_b(core.config, "asm.marks", false)
	defer config.rz_config_set_b(core.config, "asm.marks", marks)

	position := 0
	for index: i64 = 0; index < range.count && position < len(range.bytes); index += 1 {
		if util.rz_interrupt_is_breaked(core.intr) {
			return 1
		}
		at := addr + u64(position)
		rest := range.bytes[position:]
		if settings.flags {
			item := flag.rz_flag_get_i(core.flags, at)
			if item != nil {
				if settings.offset {
					print_opcode_offset(core, at)
				}
				cons.rz_cons_printf(core.cons, "  %s:\n", item.name)
			}
		}
		if settings.offset {
			print_opcode_offset(core, at)
		}
		if item, metadata_size := data_metadata_at(core, at); item != nil {
			size := int(min(metadata_size, u64(len(rest))))
			if item.type == .Data {
				print_opcode_data(core, at, rest[:size])
			}
			position += size
			continue
		}
		size, is_valid := print_opcode(core, at, rest, &settings)
		if !is_valid {
			failed = 1
		}
		position += int(size)
	}
	return
}

// Prints the comments of instructions from the seek on, or before it for a negative number.
@(private)
rz_core_disasm_comments_print :: proc "contextless" (core: ^Core, op_count: c.int, state: ^Command_Output) {
	if !util.precondition(core != nil && state != nil) {
		return
	}
	op_count, byte_count := op_count, c.int(0)
	start := rz_core_backward_offset(core, core.offset, &op_count, &byte_count)
	rz_cmd_state_output_array_start(state)
	defer rz_cmd_state_output_array_end(state)
	settings := read_opcode_settings(core.config)
	range, ok := begin_range(core, start, nil, u32(op_count), 0)
	if !ok {
		return
	}
	defer end_range(core, &range)

	position := 0
	for index: i64 = 0; index < range.count && position < len(range.bytes); index += 1 {
		if util.rz_interrupt_is_breaked(core.intr) {
			return
		}
		at := start + u64(position)
		rest := range.bytes[position:]
		size: u64
		comment := arch.rz_meta_get_at(core.analysis, at, .Comment, &size)
		if comment != nil {
			if state.mode == .Json {
				rz_core_meta_print(core, comment, at, size, true, state)
			} else {
				cons.rz_cons_printf(core.cons, "0x%08llx %s\n", at, comment.str)
			}
		}
		if item, metadata_size := data_metadata_at(core, at); item != nil {
			position += int(min(metadata_size, u64(len(rest))))
			continue
		}
		op: arch.Asm_Op
		length := disassemble_opcode(core, at, rest, &settings, &op)
		if length < 1 {
			// Unaligned and empty instructions would lead to the same address again
			length = max(op.size, 1)
		}
		arch.rz_asm_op_fini(&op)
		position += int(length)
	}
}

// Like rz_core_disasm_pdi_with_buf(), but from the seek on, or before it for negative numbers.
@(export)
rz_core_disasm_pdi :: proc "c" (core: ^Core, op_count, byte_count, format: c.int) -> c.int {
	op_count, byte_count := op_count, byte_count
	is_backward := op_count < 0 || byte_count < 0
	start := rz_core_backward_offset(core, core.offset, &op_count, &byte_count)
	if is_backward && op_count == 0 && byte_count == 0 {
		return 0
	}
	return rz_core_disasm_pdi_with_buf(core, start, nil, u32(op_count), u32(byte_count), format)
}

// Returns the text of an instruction with the names of flags and of the variables of a function,
// which can be nil. target replaces addresses relative to the pc for the option asm.sub.rel.
// The text is released with free().
@(export)
rz_core_disasm_instruction :: proc "c" (
	core: ^Core,
	addr, target: u64,
	function: ^arch.Analysis_Function,
	use_colors: c.bool,
) -> cstring {
	LARGEST :: 12
	if !util.precondition(core != nil) {
		return nil
	}
	parser := core.parser
	has_variables := config.rz_config_get_i(core.config, "asm.sub.var") != 0
	parser.pseudo = config.rz_config_get_i(core.config, "asm.pseudo") != 0
	parser.subrel = config.rz_config_get_i(core.config, "asm.sub.rel") != 0
	parser.localvar_only = config.rz_config_get_i(core.config, "asm.sub.varonly") != 0
	parser.subrel_addr = target if parser.subrel else 0

	bytes: [LARGEST]u8
	io.rz_io_read_at_mapped(core.io, addr, &bytes[0], len(bytes))
	arch.rz_asm_set_pc(core.rasm, addr)
	rz_core_seek_arch_bits(core, addr)
	asm_op: arch.Asm_Op
	defer arch.rz_asm_op_fini(&asm_op)
	arch.rz_asm_disassemble(core.rasm, &asm_op, &bytes[0], len(bytes))
	op: arch.Analysis_Op
	arch.rz_analysis_op_init(&op)
	arch.rz_analysis_op(core.analysis, &op, addr, &bytes[0], len(bytes), arch.OP_MASK_BASIC)
	op_type := op.type

	// The names of variables make the text longer, for which the parser needs space
	assembly := text_or_empty(cstring(util.rz_strbuf_get(&asm_op.buf_asm)))
	capacity := util.strlen(assembly) + 128
	text := ([^]u8)(util.calloc(1, capacity))
	if text == nil {
		arch.rz_analysis_op_fini(&op)
		return nil
	}
	defer util.free(text)
	copy(text[:capacity], ([^]u8)(assembly)[:util.strlen(assembly)])
	if has_variables {
		arch.rz_parse_subvar(parser, function, &op, cstring(text), cstring(text), c.int(capacity))
	}
	arch.rz_analysis_op_fini(&op)

	filtered: [TEXT_SIZE]u8
	hint := arch.rz_analysis_hint_get(core.analysis, addr)
	arch.rz_parse_filter(
		parser,
		addr,
		core.flags,
		hint,
		cstring(text),
		cstring(&filtered[0]),
		len(filtered),
		core.print.big_endian != 0,
	)
	parser.subrel_addr = 0
	arch.rz_analysis_hint_free(hint)
	if use_colors && .Color in core.print.flags {
		return cstring(colorize_instruction(core, cstring(&filtered[0]), op_type, asm_op.asm_toks))
	}
	return util.rz_str_dup(cstring(&filtered[0]))
}

@(export)
rz_core_disasm_op_free :: proc "c" (op: ^Disassembly_Op) {
	if op == nil {
		return
	}
	util.free(rawptr(op.assembly))
	util.free(rawptr(op.assembly_colored))
	util.free(rawptr(op.hex))
	util.free(op)
}

// Fills the description of the instruction at the start of the bytes. Bytes which are none
// are shown one by one.
@(private = "file")
describe_opcode :: proc "contextless" (core: ^Core, description: ^Disassembly_Op, addr: u64, bytes: []u8) {
	length := c.int(len(bytes))
	asm_op: arch.Asm_Op
	defer arch.rz_asm_op_fini(&asm_op)
	size := max(arch.rz_asm_disassemble(core.rasm, &asm_op, raw_data(bytes), length), 1)
	text := arch.rz_asm_op_get_asm(&asm_op)
	description.offset = addr
	description.size = u64(size)
	description.hex = cstring(util.rz_hex_bin2strdup(raw_data(bytes), min(size, length)))
	description.assembly = util.rz_str_dup("illegal" if util.str_is_empty(text) else text)

	op: arch.Analysis_Op
	arch.rz_analysis_op_init(&op)
	defer arch.rz_analysis_op_fini(&op)
	arch.rz_analysis_op(core.analysis, &op, addr, raw_data(bytes), u64(length), arch.OP_MASK_ALL)
	colored := colorize_instruction(core, description.assembly, op.type, asm_op.asm_toks)
	description.assembly_colored = cstring(colored)
}

// Disassembles every byte as if an instruction started there. Returns a vector of
// ^Disassembly_Op, which is released with rz_pvector_free().
@(export)
rz_core_disasm_all_possible_opcodes :: proc "c" (
	core: ^Core,
	bytes: [^]u8,
	addr, byte_count: u64,
) -> ^util.Pointer_Vector {
	if !util.precondition(core != nil && bytes != nil) {
		return nil
	}
	free_op :: proc "c" (op: rawptr) {
		rz_core_disasm_op_free((^Disassembly_Op)(op))
	}
	ops := util.rz_pvector_new(free_op)
	if ops == nil {
		return nil
	}
	util.rz_vector_reserve(&ops.v, uint(byte_count))
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	for position: u64 = 0; position < byte_count && !util.rz_interrupt_is_breaked(core.intr); position += 1 {
		at := addr + position
		arch.rz_asm_set_pc(core.rasm, at)
		op := new_zeroed(Disassembly_Op)
		if op == nil {
			break
		}
		util.rz_vector_push(&ops.v, &op)
		describe_opcode(core, op, at, bytes[position:byte_count])
	}
	return ops
}
