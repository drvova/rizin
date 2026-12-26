// SPDX-FileCopyrightText: 2021 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The disassembler of Hexagon. hexagon_templates.odin has the instructions.
package rz_arch

import "core:c"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file")
FIELDS_MAX :: 4

Hexagon_Template_Flag :: enum u8 {
	Call,
	Predicated,
	Jump_Target, // an operand is the target
	Loop_Begin,
	Loop_0,
	Loop_1,
}

Hexagon_Template :: struct {
	mask, value: u32,
	id:          Hexagon_Instruction_Id,
	predicate:   Hexagon_Predicate,
	condition:   types.Condition,
	flags:       bit_set[Hexagon_Template_Flag;u8],
	type:        u32,
	// Each $ stands for an operand
	text:        string,
	operands:    [HEXAGON_MAX_OPERANDS]Hexagon_Operand_Id,
}

Hexagon_Operand_Kind :: enum u8 {
	None,
	Immediate,
	Minus_One,
	Register,
}

Hexagon_Register_Flag :: enum u8 {
	Out,
	Pair,
	Quadruple,
	New, // the number tells which instruction computes the value
}

Hexagon_Immediate_Flag :: enum u8 {
	Signed,
	Extendable,
	Pc_Relative,
	Double_Hash, // has 32 bits when it is extended
}

Hexagon_Field :: struct {
	bits, shift: u8,
}

Hexagon_Operand_Template :: struct {
	type:      Hexagon_Operand_Kind,
	// The letter in the manual
	isa_id:    u8,
	class:     Hexagon_Register_Class,
	register:  bit_set[Hexagon_Register_Flag;u8],
	immediate: bit_set[Hexagon_Immediate_Flag;u8],
	scale:     u8,
	// The bits in the opcode, the lowest ones of the value first
	fields:    [FIELDS_MAX]Hexagon_Field,
}

// A part of HEXAGON_CANDIDATES
Hexagon_Index_Range :: struct {
	first, count: u16,
}

@(private = "file")
Sub_Table :: enum u8 {
	A,
	L1,
	L2,
	S1,
	S2,
}

// The kinds of the high and the low instruction for each class of a duplex.
@(rodata, private = "file")
DUPLEXES := [?][2]Sub_Table {
	{.L1, .L1},
	{.L1, .L2},
	{.L2, .L2},
	{.A, .A},
	{.A, .L1},
	{.A, .L2},
	{.A, .S1},
	{.A, .S2},
	{.L1, .S1},
	{.L2, .S1},
	{.S1, .S1},
	{.S1, .S2},
	{.L1, .S2},
	{.L2, .S2},
	{.S2, .S2},
}

@(private = "file")
SUB_INSTRUCTION_MASK :: 0x1fff

@(private = "file")
find_template :: proc "contextless" (opcode: u32) -> ^Hexagon_Template {
	range := HEXAGON_INDEX[opcode >> HEXAGON_INDEX_SHIFT]
	for number in HEXAGON_CANDIDATES[range.first:][:range.count] {
		template := &HEXAGON_TEMPLATES[number]
		if opcode & template.mask == template.value {
			return template
		}
	}
	return nil
}

@(private = "file")
find_sub_template :: proc "contextless" (table: Sub_Table, opcode: u32) -> ^Hexagon_Template {
	templates: []Hexagon_Template
	switch table {
	case .A:
		templates = HEXAGON_SUB_TEMPLATES_A[:]
	case .L1:
		templates = HEXAGON_SUB_TEMPLATES_L1[:]
	case .L2:
		templates = HEXAGON_SUB_TEMPLATES_L2[:]
	case .S1:
		templates = HEXAGON_SUB_TEMPLATES_S1[:]
	case .S2:
		templates = HEXAGON_SUB_TEMPLATES_S2[:]
	}
	for &template in templates {
		if opcode & template.mask == template.value {
			return &template
		}
	}
	return nil
}

@(private = "file")
extract :: proc "contextless" (template: ^Hexagon_Operand_Template, opcode: u32) -> (value: u32, bits: u8) {
	for field in template.fields {
		if field.bits == 0 {
			break
		}
		value |= (opcode >> field.shift & (1 << field.bits - 1)) << bits
		bits += field.bits
	}
	return
}

@(private = "file")
write_immediate :: proc "contextless" (
	w: ^Hexagon_Writer,
	state: ^Hexagon_State,
	template: ^Hexagon_Operand_Template,
	value: i32,
	packet_address: u32,
) {
	if .Pc_Relative in template.immediate {
		hexagon_write_hex(w, packet_address + u32(value))
		return
	}
	if state.immediate_hash {
		hexagon_write(w, "##" if .Double_Hash in template.immediate else "#")
	}
	is_negative := .Signed in template.immediate && value < 0
	switch state.immediate_sign {
	case .None:
		is_negative = false
	case .All:
	case .Some:
		is_negative &&= value >= i32(Hexagon_Print_Sign.Some)
	}
	if is_negative {
		hexagon_write(w, "-")
		hexagon_write_hex(w, -u32(value))
	} else {
		hexagon_write_hex(w, u32(value))
	}
}

// Fills the operand and writes it. False if the register does not exist.
@(private = "file")
decode_operand :: proc "contextless" (
	state: ^Hexagon_State,
	packet: ^Hexagon_Packet,
	container: ^Hexagon_Container,
	instruction: ^Hexagon_Instruction,
	template: ^Hexagon_Operand_Template,
	operand: ^Hexagon_Operand,
	w: ^Hexagon_Writer,
) -> bool {
	operand.isa_id = template.isa_id
	value, bits := extract(template, instruction.opcode)
	switch template.type {
	case .None:
	case .Immediate:
		operand.type = .Immediate
		// The lifter only reads it for registers. In C these are the type and the flags.
		operand.class = u8(Hexagon_Operand_Kind.Immediate) | transmute(u8)template.immediate << 2
		operand.shift = template.scale
		if template.scale != 0 {
			operand.attributes += {.Immediate_Scaled}
		}
		value <<= template.scale
		operand.value.immediate = i64(value)
		if .Signed in template.immediate {
			unused := 64 - u64(bits + template.scale)
			operand.value.immediate = i64(value) << unused >> unused
		}
		if .Extendable in template.immediate {
			hexagon_extend(state, operand, instruction.address)
		}
		write_immediate(w, state, template, i32(operand.value.immediate), packet.address)
	case .Minus_One:
		operand.type = .Immediate
		operand.value.immediate = -1
		hexagon_write(w, "-1")
	case .Register:
		operand.type = .Register
		operand.class = u8(template.class)
		operand.value.register = u8(value)
		if .Out in template.register {
			operand.attributes += {.Register_Out}
		}
		if .Pair in template.register {
			operand.attributes += {.Register_Pair}
		}
		if .Quadruple in template.register {
			operand.attributes += {.Register_Quadruple}
		}
		number := int(value)
		if .New in template.register {
			number = hexagon_resolve_new_register(number, container.address, packet)
		}
		name: cstring = "VTMP"
		if .New not_in template.register || number != HEXAGON_VTMP {
			name = hex_get_reg_in_class(c.uint(template.class), c.int(number), state.register_alias, false, false)
		}
		if name == nil {
			hexagon_write(w, "<err>")
			return false
		}
		hexagon_write(w, string(name))
	}
	return true
}

// The operand with the target: the one which is relative to the packet, or an
// immediate value if it is the only operand.
@(private = "file")
find_jump_target :: proc "contextless" (
	template: ^Hexagon_Template,
	instruction: ^Hexagon_Instruction,
) -> ^Hexagon_Operand {
	if .Jump_Target not_in template.flags {
		return nil
	}
	for id, i in template.operands {
		if .Pc_Relative in HEXAGON_OPERANDS[id].immediate {
			return &instruction.operands[i]
		}
	}
	if instruction.operand_count == 1 && HEXAGON_OPERANDS[template.operands[0]].type == .Immediate {
		return &instruction.operands[0]
	}
	return nil
}

@(private = "file")
set_analysis :: proc "contextless" (
	packet: ^Hexagon_Packet,
	container: ^Hexagon_Container,
	instruction: ^Hexagon_Instruction,
	template: ^Hexagon_Template,
) {
	op := &container.analysis_op
	op.cond = template.condition
	// The second instruction of a duplex overwrites the type of the first one.
	op.type = OP_TYPE_CJMP if op.prefix == OP_PREFIX_HWLOOP_END else template.type
	target := find_jump_target(template, instruction)
	if target != nil {
		if template.flags & {.Call, .Predicated} == {} {
			packet.is_end_of_block = true
		}
		op.jump = u64(packet.address + u32(target.value.immediate))
		if .Predicated in template.flags {
			op.fail = op.addr + HEXAGON_INSTRUCTION_SIZE
		}
		if .Loop_Begin in template.flags {
			if .Loop_0 in template.flags {
				packet.loop0_address = op.jump
			} else if .Loop_1 in template.flags {
				packet.loop1_address = op.jump
			}
		}
	}

	// The operands of the second instruction of a duplex follow the ones of the first.
	first := 0
	if container.is_duplex && instruction == container.instruction.sub[1] {
		first = int(container.instruction.sub[0].operand_count)
	}
	count := int(instruction.operand_count)
	if first + count > len(op.analysis_vals) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"Instruction at 0x%llx has too many ops (%zu). RzAnalysisOp.analysis_vals is full.\n",
			c.ulonglong(instruction.address),
			c.size_t(first + count),
		)
		count = len(op.analysis_vals) - first
	}
	for i in 0 ..< count {
		is_immediate := HEXAGON_OPERANDS[template.operands[i]].type == .Immediate
		if target != nil && is_immediate {
			op.val = op.jump
			op.analysis_vals[first + i].imm = i64(op.jump)
		} else if template.id == .J2_Jumpr {
			// The analysis of blocks has to know whether it is R31, which is a return.
			op.analysis_vals[0].plugin_specific = u64(instruction.operands[0].value.register)
		} else if is_immediate {
			op.analysis_vals[first + i].imm = instruction.operands[i].value.immediate
		}
	}
}

@(private = "file")
decode_instruction :: proc "contextless" (
	state: ^Hexagon_State,
	packet: ^Hexagon_Packet,
	container: ^Hexagon_Container,
	instruction: ^Hexagon_Instruction,
	template: ^Hexagon_Template,
	opcode: u32,
) {
	if template == nil {
		return
	}
	instruction.id = template.id
	instruction.opcode = opcode
	instruction.predicate = template.predicate
	w := Hexagon_Writer {
		text = instruction.text[:],
	}
	start := 0
	for character, i in transmute([]u8)template.text {
		if character != '$' {
			continue
		}
		hexagon_write(&w, template.text[start:i])
		start = i + 1
		position := instruction.operand_count
		instruction.operand_count += 1
		operand := &instruction.operands[position]
		operand_template := &HEXAGON_OPERANDS[template.operands[position]]
		if !decode_operand(state, packet, container, instruction, operand_template, operand, &w) {
			instruction.id = .Invalid_Decode
		}
	}
	hexagon_write(&w, template.text[start:])
	set_analysis(packet, container, instruction, template)
	if template.id == .A4_Ext {
		hexagon_add_extender(state, u32(instruction.operands[0].value.immediate), instruction.address)
	}
}

// The last instruction of a hardware loop jumps to its start.
@(private = "file")
set_loop :: proc "contextless" (packet: ^Hexagon_Packet, op: ^Analysis_Op) {
	packet.loop = hex_get_loop_flag(packet)
	switch packet.loop {
	case .None:
		return
	case .Loop_0:
		op.jump = packet.loop0_address
	case .Loop_1:
		op.jump = packet.loop1_address
	case .Loop_01:
		op.fail = packet.loop0_address
		op.jump = packet.loop1_address
	}
	op.prefix = OP_PREFIX_HWLOOP_END
	op.val = op.jump
}

@(private = "file")
write_invalid :: proc "contextless" (instruction: ^Hexagon_Instruction) {
	w := Hexagon_Writer {
		text = instruction.text[:],
	}
	hexagon_write(&w, "invalid")
}

// False if the class is reserved.
@(private = "file")
decode_duplex :: proc "contextless" (
	state: ^Hexagon_State,
	packet: ^Hexagon_Packet,
	container: ^Hexagon_Container,
) -> bool {
	opcode := container.bytes
	class := opcode >> 28 & 0xe | opcode >> 13 & 1
	opcodes := [2]u32{opcode >> 16 & SUB_INSTRUCTION_MASK, opcode & SUB_INSTRUCTION_MASK}
	subs := container.instruction.sub
	if class >= len(DUPLEXES) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Info,
			nil,
			"Reserved duplex instruction class used at: 0x%x.\n",
			container.address,
		)
		// For both instructions
		for sub, i in subs {
			util.rz_log(#procedure, #file, #line, .Info, nil, "IClasses > 0xe are reserved.\n")
			sub.opcode = opcodes[i]
			write_invalid(sub)
		}
		container.analysis_op.type = OP_TYPE_ILL
		return false
	}
	for table, i in DUPLEXES[class] {
		decode_instruction(state, packet, container, subs[i], find_sub_template(table, opcodes[i]), opcodes[i])
	}
	container.id = u32(subs[0].id) << 16 | u32(subs[1].id)
	container.analysis_op.id = c.int(container.id)
	return true
}

// Decodes the last instruction which was added to the packet.
hexagon_disassemble :: proc "contextless" (
	state: ^Hexagon_State,
	packet: ^Hexagon_Packet,
	container: ^Hexagon_Container,
) {
	op := &container.analysis_op
	is_last := container.packet_info.is_last
	if is_last {
		set_loop(packet, op)
	}
	if container.is_duplex {
		if !decode_duplex(state, packet, container) {
			hexagon_set_text(container)
			return
		}
	} else if container.bytes != 0 {
		instruction := container.instruction.single
		decode_instruction(state, packet, container, instruction, find_template(container.bytes), container.bytes)
		container.id = u32(instruction.id)
	}
	if packet.is_end_of_block && is_last {
		op.eob = true
	}
	if container.id == u32(Hexagon_Instruction_Id.Invalid_Decode) {
		container.is_duplex = false
		op.type = OP_TYPE_ILL
		write_invalid(container.instruction.single)
	}
	hexagon_set_text(container)
	hexagon_mark_tail_calls(packet)
}
