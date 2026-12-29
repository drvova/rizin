// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints only the text of instructions, as pi does, and finds the instructions before an address.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import regs "rz:reg/odin"
import util "rz:util/odin"

// The smallest number of bytes to read for an instruction
@(private = "file")
OPCODE_SIZE :: 16

// Whether the value of the option asm.strip hides instructions of a type.
@(private)
is_stripped :: proc "contextless" (stripped: cstring, type: u32) -> bool {
	if util.str_is_empty(stripped) {
		return false
	}
	name := arch.rz_analysis_optype_to_string(c.int(type))
	return !util.str_is_empty(name) && util.strstr(stripped, name) != nil
}

// Whether a listing goes on. It is limited by the number of instructions, the number of bytes or
// both, of which 0 means no limit.
@(private)
rz_disasm_check_end :: proc "contextless" (op_count, op_index, byte_count, byte_index: i64) -> bool {
	if op_count > 0 {
		return op_index < op_count && (byte_count <= 0 || byte_index < byte_count)
	}
	return byte_index < byte_count
}

// The bytes to read at once for a number of instructions, or 0 with an error if they are too
// many. The last instruction can need bytes behind itself, like the header of a packet.
@(private)
bytes_for_instructions :: proc "contextless" (core: ^Core, count: i64) -> c.int {
	largest := max(arch.rz_analysis_archinfo(core.analysis, .Max_Op_Size), OPCODE_SIZE)
	size := u64(largest) * u64(abs(count)) + 1
	limit := u64(max(c.int) - 1)
	if core.blocksize_max != 0 {
		limit = min(limit, u64(core.blocksize_max))
	}
	if size > limit {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Disassembly range is too large: 0x%llx bytes, the limit is 0x%llx (see `bm`).\n",
			size,
			limit,
		)
		return 0
	}
	return c.int(size)
}

// Reads the bytes at an address and one more, which are released with free().
@(private)
read_instructions :: proc "contextless" (core: ^Core, addr: u64, size: int) -> [^]u8 {
	data := ([^]u8)(util.malloc(uint(size + 1)))
	if data == nil {
		report_error("Failed to alloc memory.\n")
		return nil
	}
	util.memset(data, core.io.overflow_byte, uint(size + 1))
	if io.rz_io_nread_at(core.io, addr, data, uint(size + 1)) == -1 {
		util.free(data)
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to read from 0x%llx.\n", addr)
		return nil
	}
	return data
}

// Sets the names of which the parser replaces addresses for the current instruction.
@(private = "file")
select_flag_space :: proc "contextless" (ds: ^Disassembly) {
	parser := ds.core.parser
	is_port := ds.analysis_op.type == arch.OP_TYPE_IO
	parser.flagspace = ds.ports
	parser.notin_flagspace = nil if is_port else ds.ports
}

// Sets the text of the current instruction.
@(private = "file")
update_plain_text :: proc "contextless" (ds: ^Disassembly) {
	settings := &ds.settings
	assembly := arch.rz_asm_op_get_asm(&ds.asm_op)
	switch {
	case ds.hint != nil && ds.hint.opcode != nil:
		copy_operand_text(ds, ds.hint.opcode)
	case settings.immediate_trimmed:
		copy_operand_text(ds, assembly)
		arch.rz_parse_immtrim(ds.text.shown)
	case settings.decode:
		text := arch.rz_analysis_op_to_string(ds.core.analysis, &ds.analysis_op)
		if text != nil {
			set_operand_text(ds, ([^]u8)(text))
		} else {
			copy_operand_text(ds, assembly)
		}
	case settings.esil:
		esil := esil_of(&ds.analysis_op)
		if util.str_is_empty(esil) {
			set_operand_text(ds, nil)
		} else {
			copy_operand_text(ds, esil)
		}
	case settings.names:
		parser := ds.core.parser
		space := parser.flagspace
		select_flag_space(ds)
		build_operands(ds, use_colors = true)
		parser.flagspace = space
	case:
		copy_operand_text(ds, assembly)
	}
}

// Decodes an instruction and prints it. Returns its size.
@(private = "file")
print_plain_instruction :: proc "contextless" (ds: ^Disassembly, bytes: []u8) -> (size: c.int) {
	core := ds.core
	ds.is_described = false
	arch.rz_asm_set_pc(core.rasm, ds.at)
	arch.rz_asm_op_fini(&ds.asm_op)
	size = arch.rz_asm_disassemble(core.rasm, &ds.asm_op, raw_data(bytes), c.int(len(bytes)))
	ds.length = size
	flag_skip := find_middle_flag(ds)
	block_skip := find_middle_block(ds) if ds.settings.in_middle_of_block else 0
	if flag_skip != 0 && ds.middle.mode > MIDFLAGS_SHOW {
		size = flag_skip
	}
	if block_skip != 0 && block_skip < size {
		size = block_skip
	}
	size = max(size, 1)

	op := &ds.analysis_op
	arch.rz_analysis_op_fini(op)
	arch.rz_analysis_op_init(op)
	arch.rz_analysis_op(core.analysis, op, ds.at, raw_data(bytes), u64(len(bytes)), arch.OP_MASK_ALL)
	if is_stripped(ds.settings.strip, op.type) {
		return
	}
	if ds.hint != nil && ds.hint.size > 0 {
		size = c.int(min(u64(ds.hint.size), u64(max(c.int))))
		ds.length, op.size, ds.asm_op.size = size, size, size
	}
	update_plain_text(ds)
	if ds.settings.instruction {
		cons.rz_cons_println(core.cons, text_or_empty(cstring(ds.text.shown)))
	}
	set_operand_text(ds, nil)
	arch.rz_analysis_hint_free(ds.hint)
	ds.hint = nil
	return
}

// Prints instructions, limited by a number of bytes or instructions. 0 disables one of the
// limits, but not both. Reads the bytes if there are none. Returns the number of the bytes which
// were printed.
@(export)
rz_core_print_disasm_instructions_with_buf :: proc "c" (
	core: ^Core,
	addr: u64,
	bytes: [^]u8,
	byte_count, op_count: c.int,
) -> c.int {
	if !util.precondition(core != nil && (byte_count != 0 || op_count != 0)) {
		return 0
	}
	byte_count, op_count := byte_count, op_count
	if byte_count == 0 {
		byte_count = bytes_for_instructions(core, i64(op_count))
		if byte_count == 0 {
			return 0
		}
	}
	if op_count == 0 {
		op_count = byte_count + 1
	}
	if byte_count < 1 && op_count < 1 {
		return 0
	}
	registers := arch.rz_analysis_get_reg(core.analysis)
	regs.rz_reg_arena_push(registers)
	defer regs.rz_reg_arena_pop(registers)

	ds: Disassembly = ---
	begin_disassembly(&ds, core)
	defer end_disassembly(&ds)
	ds.line_limit = op_count
	data := bytes
	if data == nil {
		data = read_instructions(core, addr, int(abs(byte_count)))
		if data == nil {
			return 0
		}
	}
	defer if bytes == nil {
		util.free(data)
	}

	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	position: c.int = 0
	for index: i64 = 0; rz_disasm_check_end(i64(op_count), index, i64(byte_count), i64(position)); index += 1 {
		ds.at = addr + u64(position)
		ds.virtual_at = rz_core_pava(core, ds.at)
		rz_core_seek_arch_bits(core, ds.at)
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		ds.hint = rz_core_hint_begin(core, ds.hint, ds.at)
		size := print_plain_instruction(&ds, data[position:byte_count])
		position += min(size, byte_count - position)
	}
	return position
}

// Turns negative numbers of instructions and bytes into those which are before an address and
// can be read. Returns where they start.
@(private)
rz_core_backward_offset :: proc "contextless" (core: ^Core, addr: u64, op_count, byte_count: ^c.int) -> u64 {
	if !util.precondition(core != nil && op_count != nil && byte_count != nil) {
		return addr
	}
	op_start := addr
	if op_count^ < 0 {
		wanted := -i64(op_count^)
		op_count^ = 0
		for op_start != 0 && i64(op_count^) < wanted && op_count^ < max(c.int) {
			previous := rz_core_prevop_addr_heuristic(core, op_start)
			if previous >= op_start || !io.rz_io_is_valid_offset(core.io, previous, io.PERM_R) {
				break
			}
			op_start = previous
			op_count^ += 1
		}
	}
	byte_start := addr
	if byte_count^ < 0 {
		byte_count^ = c.int(min(addr, u64(min(-i64(byte_count^), MAX_DISASM))))
		byte_start -= u64(byte_count^)
	}
	return min(op_start, byte_start)
}

// Prints instructions at the seek, or before it for negative numbers. 0 disables a limit.
// Returns the number of the bytes which were printed.
@(export)
rz_core_print_disasm_instructions :: proc "c" (core: ^Core, byte_count, op_count: c.int) -> c.int {
	byte_count, op_count := byte_count, op_count
	is_backward := op_count < 0 || byte_count < 0
	start := rz_core_backward_offset(core, core.offset, &op_count, &byte_count)
	if is_backward && op_count == 0 && byte_count == 0 {
		return 0
	}
	return rz_core_print_disasm_instructions_with_buf(core, start, nil, byte_count, op_count)
}

@(private = "file")
print_filtered_instruction :: proc "contextless" (ds: ^Disassembly, op: ^arch.Asm_Op, addr: u64, bytes: []u8) {
	core := ds.core
	text := arch.rz_asm_op_get_asm(op)
	// Only the parser sees the names, the result is not shown
	filtered: [128]u8 = ---
	arch.rz_parse_filter(
		core.parser,
		ds.virtual_at,
		core.flags,
		ds.hint,
		text,
		cstring(&filtered[0]),
		len(filtered),
		core.print.big_endian != 0,
	)
	if !ds.settings.colors {
		cons.rz_cons_println(core.cons, text)
		return
	}
	analysis_op: arch.Analysis_Op
	arch.rz_analysis_op_init(&analysis_op)
	arch.rz_analysis_op(core.analysis, &analysis_op, addr, raw_data(bytes), u64(len(bytes)), arch.OP_MASK_ALL)
	colored := colorize_instruction(core, text, analysis_op.type, op.asm_toks)
	arch.rz_analysis_op_fini(&analysis_op)
	if colored != nil {
		cons.rz_cons_println(core.cons, cstring(colored))
		util.free(colored)
	}
}

// Prints an instruction for every byte, as if one started there. Returns how many are valid.
@(private)
rz_core_print_disasm_all :: proc "contextless" (core: ^Core, addr: u64, length, default_length: c.int) -> (count: c.int) {
	length := length if length >= 1 else default_length
	ds: Disassembly = ---
	begin_disassembly(&ds, core)
	defer end_disassembly(&ds)
	data := loaded_block(core)
	is_read := i64(length) > i64(core.blocksize) || addr != core.offset
	if is_read {
		data = ([^]u8)(util.malloc(uint(length) + 1))
		if data == nil {
			return 0
		}
		read_filled(core, addr, data, uint(length))
	}
	defer if is_read {
		util.free(data)
	}

	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	for position in 0 ..< length {
		ds.at = addr + u64(position)
		ds.virtual_at = rz_core_pava(core, ds.at)
		arch.rz_asm_set_pc(core.rasm, ds.virtual_at)
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		bytes := data[position:length]
		op: arch.Asm_Op
		if arch.rz_asm_disassemble(core.rasm, &op, raw_data(bytes), c.int(len(bytes))) < 1 {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"Failed to print disassembly due to decoding error at 0x%08llx\n",
				ds.virtual_at,
			)
		} else {
			count += 1
			print_filtered_instruction(&ds, &op, addr, bytes)
		}
		arch.rz_asm_op_fini(&op)
	}
	return
}
