// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands ao: information about the instructions at the current address.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import config "rz:config/odin"
import il "rz:il/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file")
OP_DETAILS :: arch.OP_MASK_ESIL | arch.OP_MASK_IL | arch.OP_MASK_OPEX | arch.OP_MASK_HINT

// Decodes the instructions of some bytes one after the other until a SIGINT arrives.
@(private = "file")
Op_Reader :: struct {
	core:  ^Core,
	data:  []u8,
	addr:  u64,
	// Number of instructions to decode, or 0 for all
	limit: int,
	count: int,
	size:  int,
	op:    arch.Analysis_Op,
}

@(private = "file")
op_reader :: proc "contextless" (core: ^Core, data: []u8, limit: int) -> Op_Reader {
	core.parser.subrel = config.rz_config_get_i(core.config, "asm.sub.rel") != 0
	return {core = core, data = data, addr = core.offset, limit = limit}
}

// Moves to the next instruction. Returns false at the end, the operation is released then.
@(private = "file")
read_op :: proc "contextless" (reader: ^Op_Reader) -> bool {
	arch.rz_analysis_op_fini(&reader.op)
	reader.data = reader.data[reader.size:]
	reader.addr += u64(reader.size)
	if len(reader.data) == 0 ||
	   (reader.limit != 0 && reader.count == reader.limit) ||
	   util.rz_interrupt_is_breaked(reader.core.intr) {
		return false
	}
	reader.count += 1
	arch.rz_asm_set_pc(reader.core.rasm, reader.addr)
	arch.rz_analysis_op_init(&reader.op)
	size := arch.rz_analysis_op(
		reader.core.analysis,
		&reader.op,
		reader.addr,
		raw_data(reader.data),
		u64(len(reader.data)),
		OP_DETAILS,
	)
	if size < 1 {
		log_failure("Invalid instruction at 0x%08llx...\n", reader.addr)
		arch.rz_analysis_op_fini(&reader.op)
		return false
	}
	reader.size = min(int(size), len(reader.data))
	return true
}

@(private = "file")
print_total_size :: proc "contextless" (core: ^Core, data: []u8, limit: int) {
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	reader := op_reader(core, data, limit)
	total := c.int(0)
	for read_op(&reader) {
		total += reader.op.size
	}
	if !util.rz_interrupt_is_breaked(core.intr) {
		cons.rz_cons_printf(core.cons, "%d\n", total)
	}
}

@(private = "file")
print_descriptions :: proc "contextless" (core: ^Core, data: []u8, limit: int) {
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	reader := op_reader(core, data, limit)
	for read_op(&reader) {
		op: arch.Asm_Op
		arch.rz_asm_disassemble(core.rasm, &op, raw_data(reader.data), c.int(len(reader.data)))
		name := util.rz_str_dup(arch.rz_asm_op_get_asm(&op))
		arch.rz_asm_op_fini(&op)
		if name == nil {
			continue
		}
		util.rz_str_split(([^]u8)(name), ' ')
		description := arch.rz_asm_describe(core.rasm, name)
		if util.str_is_empty(description) {
			log_failure("mnemonic %s has no description\n", name)
		} else {
			cons.rz_cons_printf(core.cons, "%s: %s\n", name, description)
		}
		util.free(rawptr(description))
		util.free(rawptr(name))
	}
}

@(private = "file")
print_esil :: proc "contextless" (core: ^Core, data: []u8, limit: int) {
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	reader := op_reader(core, data, limit)
	for read_op(&reader) {
		esil := buffer_text(&reader.op.esil)
		if util.str_is_empty(esil) {
			continue
		}
		if is_colored(core) {
			cons.rz_cons_printf(
				core.cons,
				"%s0x%llx" + util.COLOR_RESET_ALL + " %s\n",
				core.cons.current.pal.label,
				reader.addr,
				esil,
			)
		} else {
			cons.rz_cons_printf(core.cons, "0x%llx %s\n", reader.addr, esil)
		}
	}
}

@(private = "file")
put_text :: proc "contextless" (pj: ^util.Pj, key, value: cstring) {
	if !util.str_is_empty(value) {
		util.pj_ks(pj, key, value)
	}
}

// The greatest number stands for no value.
@(private = "file")
put_number :: proc "contextless" (pj: ^util.Pj, key: cstring, value: u64) {
	if value != max(u64) {
		util.pj_kn(pj, key, value)
	}
}

// Adds the members of the object of the disassembler to the current one.
@(private = "file")
put_operands :: proc "contextless" (pj: ^util.Pj, operands: ^util.Structured_Data) {
	text := util.rz_structured_data_to_json(operands)
	if length := util.strlen(cstring(text)) if text != nil else 0; length > 1 {
		text[length - 1] = 0
		util.pj_j(pj, cstring(text[1:]))
	}
	util.free(text)
}

@(private = "file")
effective_esil :: proc "contextless" (item: ^Decoded_Bytes) -> cstring {
	return(
		item.hint.esil if item.hint != nil && item.hint.esil != nil else buffer_text(&item.an_op.esil) \
	)
}

@(private = "file")
condition_name :: proc "contextless" (op: ^arch.Analysis_Op) -> cstring {
	return types.rz_type_cond_tostring(op.cond) if op.type & arch.OP_TYPE_COND != 0 else nil
}

@(private = "file")
put_instruction :: proc "contextless" (pj: ^util.Pj, item: ^Decoded_Bytes) {
	op := &item.an_op
	util.pj_o(pj)
	put_text(pj, "opcode", item.opcode)
	put_text(pj, "disasm", item.disasm)
	put_text(pj, "pseudo", item.pseudo)
	put_text(pj, "description", item.description)
	put_text(pj, "mnemonic", item.mnemonic)
	put_text(pj, "mask", item.mask)
	if item.hint != nil {
		put_text(pj, "ophint", item.hint.opcode)
	}
	put_number(pj, "jump", op.jump)
	put_number(pj, "fail", op.fail)
	put_text(pj, "esil", effective_esil(item))
	if op.il_op != nil {
		util.pj_k(pj, "rzil")
		il.rz_il_op_effect_json(op.il_op, pj)
	}
	util.pj_kb(pj, "sign", op.sign)
	util.pj_kn(pj, "prefix", u64(op.prefix))
	util.pj_ki(pj, "id", op.id)
	if op.opex != nil {
		put_operands(pj, op.opex)
	}
	put_number(pj, "addr", op.addr)
	put_text(pj, "bytes", item.bytes)
	put_number(pj, "val", op.val)
	put_number(pj, "disp", op.disp)
	put_number(pj, "ptr", u64(op.ptr))
	util.pj_ki(pj, "size", op.size)
	put_text(pj, "type", arch.rz_analysis_optype_to_string(c.int(op.type)))
	put_text(pj, "datatype", arch.rz_analysis_datatype_to_string(op.datatype))
	put_text(pj, "reg", op.reg)
	put_text(pj, "ireg", op.ireg)
	util.pj_ki(pj, "scale", c.int(op.scale))
	if op.refptr != -1 {
		util.pj_ki(pj, "refptr", op.refptr)
	}
	util.pj_ki(pj, "cycles", op.cycles)
	util.pj_ki(pj, "failcycles", op.failcycles)
	util.pj_ki(pj, "delay", op.delay)
	if operation := arch.rz_analysis_stackop_tostring(c.int(op.stackop)); operation != "null" {
		put_text(pj, "stack", operation)
	}
	util.pj_kN(pj, "stackptr", op.stackptr)
	put_text(pj, "cond", condition_name(op))
	put_text(pj, "family", arch.rz_analysis_op_family_to_string(c.int(op.family)))
	util.pj_end(pj)
}

@(private = "file")
print_instructions_json :: proc "contextless" (core: ^Core, data: []u8, limit: int, pj: ^util.Pj) {
	iterator: util.Iterator
	if !rz_core_analysis_bytes(core, core.offset, raw_data(data), u64(len(data)), u64(limit), &iterator) {
		return
	}
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	util.pj_a(pj)
	for item := (^Decoded_Bytes)(util.rz_iterator_next(&iterator));
	    item != nil && !util.rz_interrupt_is_breaked(core.intr);
	    item = (^Decoded_Bytes)(util.rz_iterator_next(&iterator)) {
		put_instruction(pj, item)
	}
	util.pj_end(pj)
	util.rz_iterator_fini(&iterator)
}

// Prints lines which consist of a name and a value.
@(private = "file")
Field_Printer :: struct {
	console: ^cons.Cons,
	// Of the names, or nil without colors
	color:   cstring,
}

@(private = "file")
print_name :: proc "contextless" (printer: Field_Printer, name: cstring) {
	if printer.color != nil {
		cons.rz_cons_printf(printer.console, "%s%s: " + util.COLOR_RESET_ALL, printer.color, name)
	} else {
		cons.rz_cons_printf(printer.console, "%s: ", name)
	}
}

@(private = "file")
print_text :: proc "contextless" (printer: Field_Printer, name, value: cstring) {
	print_name(printer, name)
	cons.rz_cons_printf(printer.console, "%s\n", value)
}

// The color also applies to the value.
@(private = "file")
print_optional_text :: proc "contextless" (printer: Field_Printer, name, value: cstring) {
	if util.str_is_empty(value) {
		return
	}
	if printer.color != nil {
		cons.rz_cons_printf(
			printer.console,
			"%s%s: %s\n" + util.COLOR_RESET_ALL,
			printer.color,
			name,
			value,
		)
	} else {
		cons.rz_cons_printf(printer.console, "%s: %s\n", name, value)
	}
}

@(private = "file")
print_integer :: proc "contextless" (printer: Field_Printer, name: cstring, value: i64) {
	print_name(printer, name)
	cons.rz_cons_printf(printer.console, "%lld\n", value)
}

@(private = "file")
print_optional_integer :: proc "contextless" (printer: Field_Printer, name: cstring, value: i64, none := i64(0)) {
	if value != none {
		print_integer(printer, name, value)
	}
}

// The greatest number stands for no value.
@(private = "file")
print_optional_address :: proc "contextless" (printer: Field_Printer, name: cstring, value: u64) {
	if value != max(u64) {
		print_name(printer, name)
		cons.rz_cons_printf(printer.console, "0x%08llx\n", value)
	}
}

@(private = "file")
print_il :: proc "contextless" (printer: Field_Printer, effect: ^il.Effect) {
	buffer: util.String_Buffer
	util.rz_strbuf_init(&buffer)
	il.rz_il_op_effect_stringify(effect, &buffer, false)
	text := buffer_text(&buffer)
	if !util.str_is_empty(text) {
		print_name(printer, "rzil")
		if printer.color != nil {
			rz_core_il_colorize_body(printer.console.current, text, printer.console)
			cons.rz_cons_newline(printer.console)
		} else {
			cons.rz_cons_printf(printer.console, "%s\n", text)
		}
	}
	util.rz_strbuf_fini(&buffer)
}

@(private = "file")
direction_name :: proc "contextless" (direction: c.uint) -> cstring {
	switch direction {
	case 1:
		return "read"
	case 2:
		return "write"
	case 4:
		return "exec"
	case 8:
		return "ref"
	}
	return "none"
}

@(private = "file")
print_instruction :: proc "contextless" (printer: Field_Printer, item: ^Decoded_Bytes) {
	op := &item.an_op
	print_name(printer, "address")
	cons.rz_cons_printf(printer.console, "0x%llx\n", op.addr)
	print_text(printer, "opcode", item.opcode)
	print_text(printer, "disasm", item.disasm)
	print_optional_text(printer, "pseudo", item.pseudo)
	print_text(printer, "mnemonic", item.mnemonic)
	print_optional_text(printer, "description", item.description)
	print_text(printer, "mask", item.mask)
	print_optional_text(printer, "ophint", item.hint.opcode if item.hint != nil else nil)
	print_integer(printer, "prefix", i64(op.prefix))
	print_integer(printer, "id", i64(op.id))
	print_optional_text(printer, "bytes", item.bytes)
	print_optional_address(printer, "val", op.val)
	print_optional_address(printer, "ptr", u64(op.ptr))
	print_optional_address(printer, "disp", op.disp)
	print_optional_integer(printer, "refptr", i64(op.refptr), -1)
	print_integer(printer, "size", i64(op.size))
	print_optional_text(printer, "sign", util.rz_str_bool(c.int(op.sign)))
	print_optional_text(printer, "type", arch.rz_analysis_optype_to_string(c.int(op.type)))
	print_optional_text(printer, "datatype", arch.rz_analysis_datatype_to_string(op.datatype))
	print_integer(printer, "cycles", i64(op.cycles))
	print_optional_integer(printer, "failcycles", i64(op.failcycles))
	if op.type2 != 0 {
		print_name(printer, "type2")
		cons.rz_cons_printf(printer.console, "0x%x\n", op.type2)
	}
	print_optional_text(printer, "reg", op.reg)
	print_optional_text(printer, "ireg", op.ireg)
	print_optional_integer(printer, "scale", i64(op.scale))
	print_optional_text(printer, "esil", effective_esil(item))
	if op.il_op != nil {
		print_il(printer, op.il_op)
	}
	if op.opex != nil {
		print_owned(printer.console, cstring(util.rz_structured_data_to_yaml(op.opex)))
	}
	print_optional_address(printer, "jump", op.jump)
	if op.direction != 0 {
		print_text(printer, "direction", direction_name(op.direction))
	}
	print_optional_address(printer, "fail", op.fail)
	print_optional_integer(printer, "delay", i64(op.delay))
	print_optional_text(printer, "cond", condition_name(op))
	print_text(printer, "family", arch.rz_analysis_op_family_to_string(c.int(op.family)))
	if op.stackop != .Null {
		print_optional_text(printer, "stackop", arch.rz_analysis_stackop_tostring(c.int(op.stackop)))
	}
	print_optional_integer(printer, "stackptr", op.stackptr)
}

@(private = "file")
print_instructions :: proc "contextless" (core: ^Core, data: []u8, limit: int) {
	iterator: util.Iterator
	if !rz_core_analysis_bytes(core, core.offset, raw_data(data), u64(len(data)), u64(limit), &iterator) {
		return
	}
	printer := Field_Printer{core.cons, core.cons.current.pal.label if is_colored(core) else nil}
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	for item := (^Decoded_Bytes)(util.rz_iterator_next(&iterator));
	    item != nil && !util.rz_interrupt_is_breaked(core.intr);
	    item = (^Decoded_Bytes)(util.rz_iterator_next(&iterator)) {
		print_instruction(printer, item)
	}
	util.rz_iterator_fini(&iterator)
}

// Decodes the text of argv[1] and prints its instructions.
rz_analyze_bytes_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	buffer := ([^]u8)(util.malloc(util.strlen(argv[1]) + 1))
	if buffer == nil {
		return .Error
	}
	defer util.free(buffer)
	size := util.rz_hex_str2bin(([^]u8)(argv[1]), buffer)
	if size <= 0 {
		return .Error
	}
	print_in_mode(core, buffer[:size], 0, state)
	return .Ok
}

@(private = "file")
print_in_mode :: proc "contextless" (core: ^Core, data: []u8, limit: int, state: ^Command_Output) {
	#partial switch state.mode {
	case .Json:
		print_instructions_json(core, data, limit, state.d.pj)
	case .Standard:
		print_instructions(core, data, limit)
	case:
		util.warn_if_reached()
	}
}

@(private = "file")
current_block :: proc "contextless" (core: ^Core) -> []u8 {
	return loaded_block(core)[:core.blocksize]
}

rz_analyze_n_bytes_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	print_in_mode(core, current_block(core), 0, state)
	return .Ok
}

rz_analyze_n_bytes_esil_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	print_esil(core, current_block(core), 0)
	return .Ok
}

rz_analyze_n_bytes_desc_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	print_descriptions(core, current_block(core), 0)
	return .Ok
}

rz_analyze_n_bytes_size_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	print_total_size(core, current_block(core), 0)
	return .Ok
}

// The number of instructions of a command, which is 1 without an argument.
@(private = "file")
instruction_count :: proc "contextless" (core: ^Core, argc: c.int, argv: [^]cstring) -> (count: i32, ok: bool) {
	count = i32(evaluate_argument(core, argc, argv, 1, 1))
	if count <= 0 {
		log_failure("Invalid zero or negative arguments.\n")
		return 0, false
	}
	return count, true
}

// Enlarges the block so that it contains the instructions with 8 bytes each. A single instruction
// without an argument is read from the block as it is.
@(private = "file")
enlarge_block :: proc "contextless" (core: ^Core, argc: c.int, count: i32) {
	size := u64(count) * 8
	if argc > 1 && size > u64(core.blocksize) {
		rz_core_block_size(core, u32(min(size, u64(max(u32)))))
	}
}

@(private = "file")
restore_block :: proc "contextless" (core: ^Core, size: u32) {
	if core.blocksize != size {
		rz_core_block_size(core, size)
	}
}

rz_analyze_n_ins_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	size := core.blocksize
	count, ok := instruction_count(core, argc, argv)
	if !ok {
		return .Error
	}
	enlarge_block(core, argc, count)
	print_in_mode(core, current_block(core), int(count), state)
	restore_block(core, size)
	return .Ok
}

rz_analyze_n_ins_size_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	size := core.blocksize
	count, ok := instruction_count(core, argc, argv)
	if !ok {
		return .Error
	}
	enlarge_block(core, argc, count)
	print_total_size(core, current_block(core), int(count))
	restore_block(core, size)
	return .Ok
}

rz_analyze_n_ins_esil_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	size := core.blocksize
	count, ok := instruction_count(core, argc, argv)
	if !ok {
		return .Error
	}
	enlarge_block(core, argc, count)
	print_esil(core, current_block(core), int(count))
	restore_block(core, size)
	return .Ok
}

// Prints the IL of the instructions at the current address, until length bytes and count
// instructions are read. 0 means no limit for either.
@(export)
rz_core_analysis_bytes_il :: proc "c" (core: ^Core, length, count: u64, pretty, unicode: c.bool) {
	if !util.precondition(core != nil) {
		return
	}
	iterator: util.Iterator
	if !rz_core_analysis_op_chunk_iter(core, core.offset, length, count, arch.OP_MASK_IL, &iterator) {
		return
	}
	rz_core_il_cons_print(core, &iterator, pretty, unicode)
	util.rz_iterator_fini(&iterator)
}

rz_analyze_n_ins_il_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	count, ok := instruction_count(core, argc, argv)
	if !ok {
		return .Error
	}
	rz_core_analysis_bytes_il(core, 0, u64(count), false, false)
	return .Ok
}

rz_analyze_n_ins_il_pretty_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	count, ok := instruction_count(core, argc, argv)
	if !ok {
		return .Error
	}
	rz_core_analysis_bytes_il(core, 0, u64(count), true, false)
	return .Ok
}

rz_analyze_opcode_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if argc < 2 {
		block := current_block(core)
		cursor := max(int(core.print.cur), 0)
		print_descriptions(core, block[cursor if cursor < len(block) else 0:], 1)
		return .Ok
	}
	description := arch.rz_asm_describe(core.rasm, argv[1])
	defer util.free(rawptr(description))
	if util.str_is_empty(description) {
		log_failure("Unknown mnemonic\n")
		return .Error
	}
	cons.rz_cons_println(core.cons, description)
	return .Ok
}

rz_display_opcode_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	arch.rz_asm_describe_iterate(core.rasm, proc "c" (user: rawptr, pair: ^util.SdbKv) -> c.bool {
			core := (^Core)(user)
			cons.rz_cons_printf(core.cons, "%s=%s\n", pair.key, pair.value)
			return true
		}, core)
	return .Ok
}

rz_analyze_cycles_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	total := i32(util.rz_num_get(core.num, argv[1])) if argc > 1 else 0
	if total < 0 {
		log_failure("Invalid negative arguments.\n")
		return .Error
	}
	hold := config.rz_config_hold_new(core.config)
	config.rz_config_hold_var(
		hold,
		cstring("asm.cmt.right"),
		cstring("asm.functions"),
		cstring("asm.lines"),
		cstring("asm.xrefs"),
		cstring(nil),
	)
	config.rz_config_set_i(core.config, "asm.cmt.right", 1)
	config.rz_config_set_i(core.config, "asm.functions", 0)
	config.rz_config_set_i(core.config, "asm.lines", 0)
	config.rz_config_set_i(core.config, "asm.xrefs", 0)

	hooks := rz_core_analysis_cycles(core, total)
	cons.rz_cons_clear_line(core.cons, libc.stderr)
	for node := hooks.head if hooks != nil else nil; node != nil; node = node.next {
		hook := (^arch.Analysis_Cycle_Hook)(node.val)
		text := rz_core_disassemble_instr(core, hook.addr, 1)
		cons.rz_cons_printf(core.cons, "After %4i cycles:\t%s", total - hook.cycles, text)
		cons.rz_cons_flush(core.cons)
		util.free(rawptr(text))
	}
	util.rz_list_free(hooks)
	config.rz_config_hold_restore(hold)
	config.rz_config_hold_free(hold)
	return .Ok
}

// Prints the name for a number or the number for a name.
rz_convert_mne_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !util.rz_str_isnumber(argv[1]) {
		id := arch.rz_asm_mnemonics_byname(core.rasm, argv[1])
		if id <= 0 {
			log_failure("Can not find id by mnemonic.\n")
			return .Error
		}
		cons.rz_cons_printf(core.cons, "%d\n", id)
		return .Ok
	}
	id := i32(evaluate(core, argv[1]))
	if id <= 0 {
		log_failure("Invalid negative or zero arguments.\n")
		return .Error
	}
	name := arch.rz_asm_mnemonics(core.rasm, id, false)
	if name == nil {
		log_failure("Can not find mnemonic by id.\n")
		return .Error
	}
	cons.rz_cons_println(core.cons, name)
	util.free(rawptr(name))
	return .Ok
}

// The width of the column of the mnemonics.
@(private = "file")
MNEMONIC_WIDTH :: 16

rz_list_mne_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	list := arch.rz_asm_mnemonics(core.rasm, -1, false)
	if list == nil {
		return .Error
	}
	line := ([^]u8)(list)
	for {
		end := ([^]u8)(libc.strchr(cstring(line), '\n'))
		if end == nil {
			break
		}
		end[0] = 0
		name := cstring(line)
		if description := arch.rz_asm_describe(core.rasm, name); description != nil {
			padding := max(MNEMONIC_WIDTH - c.int(util.strlen(name)), 0)
			cons.rz_cons_printf(core.cons, "%s%*s%s\n", name, padding, cstring(""), description)
			util.free(rawptr(description))
		} else {
			cons.rz_cons_printf(core.cons, "%s\n", name)
		}
		line = end[1:]
	}
	util.free(rawptr(list))
	return .Ok
}

rz_list_plugins_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return rz_core_asm_plugins_print(core, state, nil)
}

rz_list_cpu_details_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_core_cpu_descs_print(core, argv[1])
}

@(private = "file")
print_analysis_name :: proc "contextless" (core: ^Core, state: ^Command_Output) -> bool {
	name := rz_core_analysis_name(core, core.offset)
	if name == nil {
		return false
	}
	defer rz_core_analysis_name_free(name)
	#partial switch state.mode {
	case .Json:
		pj := state.d.pj
		util.pj_a(pj)
		util.pj_o(pj)
		put_text(pj, "name", name.name)
		put_text(pj, "realname", name.realname)
		util.pj_ks(pj, "type", rz_core_analysis_name_type_to_str(name.type))
		util.pj_kn(pj, "offset", name.offset)
		util.pj_end(pj)
		util.pj_end(pj)
	case .Standard:
		if name.type == .Address {
			cons.rz_cons_printf(core.cons, "0x%llx\n", name.offset)
		} else {
			cons.rz_cons_println(core.cons, name.name)
		}
	case:
		util.warn_if_reached()
		return false
	}
	return true
}

// Prints or changes the name of what the instruction at the current address refers to.
rz_analyse_name_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if argc <= 1 {
		return status_of(print_analysis_name(core, state))
	}
	if util.str_is_empty(argv[1]) {
		log_failure("The new name is empty\n")
		return .Error
	}
	if !rz_core_analysis_rename(core, argv[1], core.offset) {
		log_failure("Error happens while handling name: %s\n", argv[1])
		return .Error
	}
	return .Ok
}
