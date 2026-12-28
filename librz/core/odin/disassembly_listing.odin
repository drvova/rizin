// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints a listing of instructions and data, as pd and pdf do.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import io "rz:io/odin"
import regs "rz:reg/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file")
OPERATION_MASK :: arch.OP_MASK_BASIC | arch.OP_MASK_ESIL | arch.OP_MASK_VAL

@(private = "file")
operation_mask :: proc "contextless" (ds: ^Disassembly) -> c.uint {
	return OPERATION_MASK | arch.OP_MASK_IL if ds.settings.comment_il else OPERATION_MASK
}

@(private = "file")
Row_Result :: enum {
	Continue,
	// There are no more bytes
	End,
	Interrupted,
}

@(export)
rz_analysis_disasm_text_free :: proc "c" (text: ^Disassembly_Text) {
	if text == nil {
		return
	}
	util.free(rawptr(text.text))
	util.free(text)
}

// Prints the name of a label in a function.
@(private = "file")
print_label :: proc "contextless" (ds: ^Disassembly, function: ^arch.Analysis_Function) {
	if function == nil {
		return
	}
	label := arch.rz_analysis_function_get_label_at(function, ds.at)
	if label == nil {
		return
	}
	print_margin_before(ds)
	color := color_of(ds, palette_of(ds).label)
	cons.rz_cons_printf(ds.core.cons, "%s .%s:\n%s", color, label, color_of(ds, cons.ANSI_RESET))
}

// Prints everything in front of the columns of an instruction or data.
@(private = "file")
begin_row :: proc "contextless" (ds: ^Disassembly, function: ^arch.Analysis_Function) {
	begin_line(ds)
	print_label(ds, function)
	print_new_border(ds)
	print_left_columns(ds, ds.row)
	ds.core.print.resetbg = ds.highlighted == max(u64)
	if ds.settings.colors && is_line_highlighted(ds) {
		print_text(ds.core, palette_of(ds).linehl)
	}
	print_offset(ds)
}

@(private = "file")
end_highlight :: proc "contextless" (ds: ^Disassembly) {
	if is_line_highlighted(ds) {
		print_color_reset(ds)
	}
}

@(private = "file")
decode_analysis_op :: proc "contextless" (ds: ^Disassembly, bytes: []u8) {
	op := &ds.analysis_op
	arch.rz_analysis_op_fini(op)
	arch.rz_analysis_op_init(op)
	arch.rz_analysis_op(
		ds.core.analysis,
		op,
		ds.at,
		raw_data(bytes),
		u64(len(bytes)),
		operation_mask(ds),
	)
}

// Prints a global variable with its value. Returns its size and whether there is one.
@(private = "file")
print_global_variable :: proc "contextless" (ds: ^Disassembly) -> (size: c.int, ok: bool) {
	PRINT_MUSTSEE :: 1
	core := ds.core
	variable := arch.rz_analysis_var_global_get_byaddr_at(core.analysis, ds.at)
	if variable == nil {
		return
	}
	typedb := arch.rz_analysis_get_type_db(core.analysis)
	format := types.rz_type_as_format_pair(typedb, variable.type)
	defer util.free(rawptr(format))
	name := types.rz_type_identifier(variable.type)
	if format == nil || name == nil {
		return
	}
	// The value can take several lines, so the comment is always above it
	is_right := ds.settings.comments_right
	ds.settings.comments_right = false
	print_user_comment(ds)
	ds.settings.comments_right = is_right

	cons.rz_cons_printf(core.cons, "(%s %s)\n", name, variable.name)
	value := rz_core_print_format(core, format, PRINT_MUSTSEE, ds.at)
	print_text(core, cstring(value))
	util.free(value)
	bits := u32(types.rz_type_db_get_bitsize(typedb, variable.type))
	return c.int(bits / 8 + (1 if bits % 8 != 0 else 0)), true
}

// Prints the comments, one on each line, for the option asm.cmt.right=false.
@(private = "file")
print_comments_above :: proc "contextless" (ds: ^Disassembly) {
	print_reference_comments(ds)
	build_operands(ds, use_colors = false)
	print_operand_details(ds)
	if !ds.settings.pseudo {
		set_operand_text(ds, nil)
	}
	print_emulation(ds)
	if is_shown_call(ds) {
		print_call_signature(ds)
	}
	print_description_above(ds)
}

// Prints the comments about the operands of the instruction.
@(private = "file")
print_operand_details :: proc "contextless" (ds: ^Disassembly) {
	print_esil_comment(ds)
	print_il_comment(ds)
	print_operand_comments(ds)
	print_system_register(ds)
	print_target_name(ds)
	print_color_reset(ds)
}

@(private = "file")
has_right_comments :: proc "contextless" (ds: ^Disassembly) -> bool {
	settings := &ds.settings
	return (settings.comments || settings.user_comments) && settings.comments_right
}

@(private = "file")
print_instruction :: proc "contextless" (ds: ^Disassembly, bytes: []u8, result: c.int) {
	settings := &ds.settings
	if settings.marks {
		print_marks(ds)
	}
	if !settings.bytes_right {
		print_bytes(ds)
	}
	if settings.lines_right && settings.lines_blocks {
		print_reference_row(ds, ds.row)
	}
	print_operation_type(ds)
	build_operands(ds, use_colors = true)
	print_operands(ds)
	end_highlight(ds)
	print_source_line(ds)
	print_jump_inside(ds, result)
	print_payload(ds, bytes)
	if settings.bytes_right && settings.bytes {
		continue_comment(ds)
		end_comment(ds)
		print_bytes(ds)
	}
	if settings.hint_position > 0 {
		print_shortcuts(ds)
	}
	print_division(ds)
	if has_right_comments(ds) {
		print_operand_details(ds)
		print_right_comments(ds)
		print_emulation(ds)
		print_reference_comments(ds)
	}
}

// Prints what follows the metadata on its last line.
@(private = "file")
end_metadata :: proc "contextless" (ds: ^Disassembly, bytes: []u8, result: c.int, is_structure: bool) {
	print_source_line(ds)
	print_jump_inside(ds, result)
	print_payload(ds, bytes)
	if !is_structure && ds.settings.hint_position > 0 {
		print_shortcuts(ds)
	}
	end_highlight(ds)
	if has_right_comments(ds) {
		print_color_reset(ds)
		print_right_comments(ds)
	}
}

// Prints the line with the instruction or the data at the current address.
@(private = "file")
print_content :: proc "contextless" (ds: ^Disassembly, bytes: []u8, result: c.int) {
	begin_row(ds, ds.function)
	has_metadata, is_structure := print_metadata(ds, bytes)
	if ds.settings.hint_position == 0 {
		if has_metadata {
			print_text(ds.core, "      ")
		} else {
			print_shortcuts(ds)
		}
	}
	print_size(ds)
	print_trace(ds)
	print_cycles(ds)
	print_family(ds)
	print_stack_pointer(ds)
	if has_metadata {
		end_metadata(ds, bytes, result, is_structure)
	} else {
		print_instruction(ds, bytes, result)
	}
	ds.core.print.resetbg = true
	end_line(ds)
	print_return_line(ds)
	free_reference_rows(ds)
	set_operand_text(ds, nil)
}

// Skips the bytes which do not belong to the function of the listing. Returns their count.
@(private = "file")
skip_foreign_bytes :: proc "contextless" (ds: ^Disassembly) -> (count: c.int, is_foreign: bool) {
	if ds.only_function == nil {
		return
	}
	analysis := ds.core.analysis
	if arch.rz_analysis_fcn_bbget_in(analysis, ds.only_function, ds.at) != nil {
		ds.skipped = false
		return
	}
	count = 1
	for count < ds.length && arch.rz_analysis_fcn_bbget_in(analysis, ds.only_function, ds.at + u64(count)) == nil {
		count += 1
	}
	set_operand_text(ds, nil)
	if !ds.skipped {
		print_text(ds.core, "..\n")
		ds.skipped = true
	}
	return count, true
}

// The distance to the next line.
@(private = "file")
row_length :: proc "contextless" (ds: ^Disassembly, flag_skip, block_skip: c.int) -> c.int {
	length := ds.length
	if ds.middle.mode == MIDFLAGS_REALIGN && flag_skip != 0 {
		length = flag_skip
	}
	if block_skip != 0 && block_skip < length {
		length = block_skip
	}
	if length < 1 {
		// An architecture without a minimum returns -1, which becomes a step over 255 bytes
		length = c.int(u8(arch.rz_analysis_archinfo(ds.core.analysis, .Min_Op_Size)))
	}
	if ds.asm_op.payload > 0 {
		length = c.int(min(i64(length) + i64(ds.asm_op.payload) + i64(payload_padding(ds)), i64(max(c.int))))
	}
	return length
}

// Prepares the state for the current address and decodes the operation there.
@(private = "file")
begin_instruction :: proc "contextless" (ds: ^Disassembly) -> []u8 {
	core := ds.core
	rz_core_seek_arch_bits(core, ds.at)
	ds.is_described = false
	ds.hint = rz_core_hint_begin(core, ds.hint, ds.at)
	ds.shown_string, ds.shown_flag = max(u64), max(u64)
	arch.rz_asm_set_pc(core.rasm, ds.at)
	update_reference_rows(ds)
	arch.rz_analysis_op_fini(&ds.analysis_op)
	return decode_operation(ds, ds.at, &ds.analysis_op, operation_mask(ds))
}

// Sets the text for asm.decode from the operation. Changes of asm.bits free the registers which
// it refers to, so this must be called before anything else is disassembled or analyzed.
@(private = "file")
set_decoded_text :: proc "contextless" (ds: ^Disassembly) {
	util.free(rawptr(ds.text.decoded))
	ds.text.decoded = nil
	if ds.settings.decode {
		ds.text.decoded = cstring(arch.rz_analysis_op_to_string(ds.core.analysis, &ds.analysis_op))
	}
}

// Corrects the operation with what the disassembler and the hints tell about it.
@(private = "file")
correct_operation :: proc "contextless" (ds: ^Disassembly, bytes: []u8, is_valid: bool) {
	op := &ds.analysis_op
	if op.addr != ds.at {
		decode_analysis_op(ds, bytes)
		set_decoded_text(ds)
	}
	if !is_valid {
		util.free(rawptr(ds.text.decoded))
		ds.text.decoded = nil
		util.rz_strbuf_fini(&op.esil)
		util.rz_strbuf_init(&op.esil)
		op.type = arch.OP_TYPE_ILL
	}
	if ds.hint != nil {
		if ds.hint.size != 0 {
			op.size = c.int(ds.hint.size)
		}
		if ds.hint.ptr != 0 {
			op.ptr = i64(ds.hint.ptr)
		}
	}
}

// Prints all lines for the current address. Returns the distance to the next one.
@(private = "file")
print_address :: proc "contextless" (ds: ^Disassembly, keep_offsets: bool) -> (step: c.int, result: Row_Result) {
	core := ds.core
	if .Unallocated in core.print.flags && !io.rz_io_is_valid_offset(core.io, ds.at, 0) {
		begin_row(ds, function_around(ds, ds.at, arch.FCN_TYPE_NULL))
		print_text(core, "  unmapped")
		end_line(ds)
		return 1, .Continue
	}
	bytes := begin_instruction(ds)
	if bytes == nil {
		return 0, .End
	}
	if is_stripped(ds.settings.strip, ds.analysis_op.type) {
		return ds.analysis_op.size, .Continue
	}
	ds.function = function_around(ds, ds.at, arch.FCN_TYPE_NULL)
	if size, ok := print_global_variable(ds); ok {
		return size, .Continue
	}
	set_decoded_text(ds)
	print_user_comment(ds)
	size, is_shown := decode_instruction(ds, bytes)
	if !is_shown {
		return ds.length, .Continue
	}
	align_operands(ds)
	correct_operation(ds, bytes, size >= 1)

	print_block_line(ds)
	util.rz_print_set_rowoff(core.print, ds.line, u32(ds.at - ds.input.addr), keep_offsets)
	flag_skip := find_middle_flag(ds)
	block_skip := find_middle_block(ds) if ds.settings.in_middle_of_block else 0
	print_references(ds)
	print_flags(ds)
	if flag_skip != 0 && ds.middle.mode == MIDFLAGS_SHOW && (block_skip == 0 || block_skip > flag_skip) {
		ds.at += u64(flag_skip)
		print_references(ds)
		print_flags(ds, is_inside = true)
		ds.at -= u64(flag_skip)
	}
	if count, is_foreign := skip_foreign_bytes(ds); is_foreign {
		return count, .Continue
	}
	print_target_comment(ds)
	if ds.settings.in_middle_comments {
		analysis := core.analysis
		ds.has_jump_inside = bool(
			arch.rz_analysis_reflines_middle(
				analysis,
				arch.rz_analysis_get_reflines(analysis),
				ds.at,
				ds.analysis_op.size,
			),
		)
	}
	print_function(ds)
	if ds.settings.comments && !ds.settings.comments_right {
		print_comments_above(ds)
	}
	print_content(ds, bytes, size)
	return row_length(ds, flag_skip, block_skip), .Continue
}

// Chooses the address whose line is marked.
@(private = "file")
mark_address :: proc "contextless" (ds: ^Disassembly) {
	core := ds.core
	cursor := core.print.cur
	bytes := ds.input.bytes
	if core.print.cur_enabled && 0 <= cursor && int(cursor) < len(bytes) {
		op := &ds.analysis_op
		rest := bytes[cursor:]
		arch.rz_analysis_op_fini(op)
		arch.rz_analysis_op_init(op)
		if arch.rz_analysis_op(
			   core.analysis,
			   op,
			   core.offset + u64(cursor),
			   raw_data(rest),
			   u64(len(rest)),
			   operation_mask(ds),
		   ) >
		   0 {
			ds.marked = op.jump
		}
		return
	}
	registers := rz_core_reg_default(core)
	pc := regs.rz_reg_get_name(registers, debug.ROLE_PC)
	if pc != nil {
		ds.marked = regs.rz_reg_getv(registers, pc)
	}
}

// Prints the lines until the interruption of the caller. Returns how many bytes they cover.
@(private = "file")
print_addresses :: proc "contextless" (ds: ^Disassembly, keep_offsets: bool) -> (length: u64, result: Row_Result) {
	core := ds.core
	input := &ds.input
	limit := u64(len(input.bytes)) if input.is_limited else u64(max(c.int))
	ds.at = input.addr
	for ds.line < ds.line_limit && length < limit && length <= max(u64) - input.addr {
		ds.index = c.int(length)
		ds.at = input.addr + length
		ds.virtual_at = rz_core_pava(core, ds.at)
		if util.rz_interrupt_is_breaked(core.intr) {
			return length, .Interrupted
		}
		step: c.int
		step, result = print_address(ds, keep_offsets)
		if result != .Continue {
			return
		}
		length += min(u64(max(step, 1)), limit - length)
		ds.line += 1
	}
	return
}

// Prints up to line_count lines from an address on, or as many as the block has bytes if that is
// 0. bytes are the first ones there and are borrowed. The option cbytes ends the listing after
// them. Returns how many bytes the lines cover, or 0 if the user interrupts.
@(export)
rz_core_print_disasm :: proc "c" (
	core: ^Core,
	addr: u64,
	bytes: [^]u8,
	length, line_count: c.int,
	state: ^Command_Output,
	options: ^Disassembly_Options,
) -> c.int {
	DEFAULT_MAX_OP_SIZE :: 32
	if !util.precondition(
		core != nil && bytes != nil && length >= 0 && line_count >= 0 && (length != 0 || line_count != 0),
	) {
		return 0
	}
	hold := config.rz_config_hold_new(core.config)
	if hold == nil {
		return 0
	}
	defer config.rz_config_hold_free(hold)
	config.rz_config_hold_var(hold, cstring("asm.arch"), cstring("asm.bits"), cstring(nil))

	ds: Disassembly = ---
	begin_disassembly(&ds, core)
	ds.input.addr = addr
	ds.input.bytes = bytes[:length]
	ds.line_limit = line_count if line_count != 0 else c.int(core.blocksize)
	if options != nil {
		ds.input.is_limited = options.cbytes != 0
		ds.only_function = options.function
		ds.texts = options.vec
	}
	own_json: ^util.Pj
	if ds.texts == nil && state != nil && state.mode == .Json {
		ds.pj = state.d.pj
		if ds.pj == nil {
			own_json = util.pj_new()
			ds.pj = own_json
		}
		if ds.pj == nil {
			end_disassembly(&ds)
			config.rz_config_hold_restore(hold)
			return 0
		}
		cons.rz_cons_push(core.cons)
	}

	// Commands of a listing must not overwrite the offsets of its rows
	keep_offsets := core.print.calc_row_offsets
	core.print.calc_row_offsets = false
	defer core.print.calc_row_offsets = keep_offsets
	registers := arch.rz_analysis_get_reg(core.analysis)
	regs.rz_reg_arena_push(registers)
	defer regs.rz_reg_arena_pop(registers)

	ds.input.max_op_size = arch.rz_analysis_archinfo(core.analysis, .Max_Op_Size)
	if ds.input.max_op_size < 1 {
		ds.input.max_op_size = DEFAULT_MAX_OP_SIZE
	}
	// An interruption of the search for the lines ends the listing too.
	util.rz_interrupt_break_push(core.intr, nil, nil)
	find_reference_lines(&ds)
	reset_jump_shortcuts(core)
	if own_json != nil {
		util.pj_a(own_json)
	}
	arch.rz_asm_set_pc(core.rasm, rz_core_pava(core, addr))
	select_glyphs(core)
	mark_address(&ds)
	begin_emulation(&ds)

	covered, result := print_addresses(&ds, bool(keep_offsets))
	util.rz_interrupt_break_pop(core.intr)

	if ds.pj != nil {
		cons.rz_cons_pop(core.cons)
	}
	if own_json != nil {
		util.pj_end(own_json)
		print_text(core, cstring(util.pj_string(own_json)))
		util.pj_free(own_json)
	}
	util.rz_print_set_rowoff(core.print, ds.line, u32(ds.at - addr), keep_offsets)
	util.rz_print_set_rowoff(core.print, ds.line + 1, max(u32), keep_offsets)
	end_emulation(&ds)
	forget_reference_lines(&ds)
	config.rz_config_hold_restore(hold)
	end_disassembly(&ds)
	return 0 if result == .Interrupted else c.int(min(covered, u64(max(c.int))))
}
