// SPDX-FileCopyrightText: 2021 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The registers and operands of Hexagon instructions, also for the lifter.
package rz_arch

import "core:c"
import util "rz:util/odin"

Hexagon_Register_Names :: struct {
	name, alias:         cstring,
	// Of the value which the other instructions of a packet read as .new
	name_tmp, alias_tmp: cstring,
}

Hexagon_Register_Range :: struct {
	// In the messages
	function:     cstring,
	// In HEXAGON_REGISTER_NAMES
	first, count: u32,
	// In the register profile. Classes without them have registers of another class.
	type:         cstring,
	width:        u32,
}

// By its index in the class
Hexagon_Register :: struct {
	class:  Hexagon_Register_Class,
	number: u8,
}

@(private = "file")
UNKNOWN_REGISTER :: -1

@(private = "file")
UNKNOWN_INDEX :: max(u8)

// The number for a new value which vgather() computes. It has no destination, only
// VTMP. The number follows those of the vector registers.
HEXAGON_VTMP :: 32

hexagon_register_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	text: util.String_Buffer
	util.rz_strbuf_init(&text)
	util.rz_strbuf_append(&text, HEXAGON_PROFILE_ALIASES)
	offset: u32
	for &range in HEXAGON_REGISTER_CLASSES {
		if range.width == 0 {
			continue
		}
		for &register in HEXAGON_REGISTER_NAMES[range.first:][:range.count] {
			if register.name == nil {
				continue
			}
			for name in ([2]cstring{register.name, register.name_tmp}) {
				util.rz_strbuf_appendf(&text, "%s\t%s\t.%u\t%u\t0\n", range.type, name, range.width, offset)
				offset += range.width
			}
		}
	}
	return cstring(util.rz_strbuf_drain_nofree(&text))
}

// The index in its class of a register with this number in an opcode.
@(export)
hex_resolve_reg_enum_id :: proc "c" (class: c.uint, number: u32) -> u32 {
	#partial switch Hexagon_Register_Class(class) {
	case .General_Double_Low8_Regs:
		// R7:R0, R23:R16
		return number << 1 if number <= 3 else (number << 1) & 7 | 0x10
	case .General_Sub_Regs:
		return number if number <= 7 else number & 7 | 0x10
	case .Mod_Regs:
		return number | 6
	}
	return number
}

@(export)
hex_get_reg_in_class :: proc "c" (class: c.uint, number: c.int, alias, new, is_enum: c.bool) -> cstring {
	if class >= len(Hexagon_Register_Class) {
		return nil
	}
	range := &HEXAGON_REGISTER_CLASSES[Hexagon_Register_Class(class)]
	index := hex_resolve_reg_enum_id(class, u32(number))
	if index >= range.count {
		util.rz_log(
			range.function,
			#file,
			#line,
			.Info,
			nil,
			"%s: Index out of range during register name lookup:  i = %d\n",
			range.function,
			c.int(index),
		)
		return nil
	}
	names := &HEXAGON_REGISTER_NAMES[range.first + index]
	name: cstring
	if alias {
		name = names.alias_tmp if new else names.alias
	} else {
		name = names.name_tmp if new else names.name
	}
	if name == nil {
		util.rz_log(
			range.function,
			#file,
			#line,
			.Info,
			nil,
			"%s: No register name present at index: %d\n",
			range.function,
			c.int(index),
		)
	}
	return name
}

@(export)
hex_explicit_to_op :: proc "c" (number: u32, class: c.uint, temporary: c.bool) -> Hexagon_Operand {
	return {type = .Register, class = u8(class), value = {register = u8(number)}}
}

@(export)
hex_alias_to_op :: proc "c" (alias: Hexagon_Register_Alias, temporary: c.bool) -> Hexagon_Operand {
	if !util.precondition(u32(alias) < len(HEXAGON_ALIASES)) {
		return {}
	}
	register := HEXAGON_ALIASES[alias]
	return {type = .Register, class = u8(register.class), value = {register = register.number}}
}

@(private = "file")
find_operand :: proc "contextless" (
	instruction: ^Hexagon_Instruction,
	isa_id: i8,
	type: Hexagon_Operand_Type,
) -> ^Hexagon_Operand {
	for &operand in instruction.operands[:instruction.operand_count] {
		if operand.isa_id == u8(isa_id) && operand.type == type {
			return &operand
		}
	}
	return nil
}

// The register with a letter of the manual: 'd' for Rd. nil if there is none.
@(export)
hex_isa_to_reg :: proc "c" (instruction: ^Hexagon_Instruction, isa_id: i8, new: c.bool) -> ^Hexagon_Operand {
	if !util.precondition(instruction != nil && isa_id != 0) {
		return nil
	}
	operand := find_operand(instruction, isa_id, .Register)
	if operand == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"Could not find equivalent register for ISA variable '%c'\n",
			c.int(isa_id),
		)
	}
	return operand
}

// Like hex_isa_to_reg() for Nt.new, but the register is the one which holds the value.
@(export)
hex_nreg_to_op :: proc "c" (bundle: ^Hexagon_Bundle, isa_id: i8) -> Hexagon_Operand {
	if !util.precondition(bundle != nil && isa_id != 0) {
		return {}
	}
	operand := hex_isa_to_reg(bundle.instruction, isa_id, true)
	if operand == nil {
		return {}
	}
	result := operand^
	producer := hexagon_resolve_new_register(
		int(operand.value.register),
		bundle.instruction.address,
		bundle.packet,
	)
	result.value.register = u8(producer)
	return result
}

// The value of the immediate operand with a letter of the manual.
@(export)
hex_isa_to_imm :: proc "c" (instruction: ^Hexagon_Instruction, isa_id: i8) -> u64 {
	if !util.precondition(instruction != nil && isa_id != 0) {
		return 0
	}
	operand := find_operand(instruction, isa_id, .Immediate)
	if operand == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"No immediate operand for '%c' found.\n",
			c.int(isa_id),
		)
		return 0
	}
	return u64(operand.value.immediate)
}

@(private = "file")
is_vector :: proc "contextless" (id: u32) -> bool {
	return id >= u32(Hexagon_Instruction_Id.V6_Extractw) && id <= u32(Hexagon_Instruction_Id.V6_Zextract)
}

@(private = "file")
is_gather :: proc "contextless" (id: u32) -> bool {
	return id >= u32(Hexagon_Instruction_Id.V6_Vgathermh) && id <= u32(Hexagon_Instruction_Id.V6_Vgathermwq)
}

// The number in Nt.new is not a register, but tells how many instructions before
// the one at the address its value is computed. Constant extenders do not count,
// and scalar instructions do not count for the new value of a vector.
// Returns the number of that register, -1 if there is none.
hexagon_resolve_new_register :: proc "contextless" (number: int, address: u32, packet: ^Hexagon_Packet) -> int {
	if number <= 1 || number >= 8 {
		return UNKNOWN_REGISTER
	}
	position := hexagon_packet_index(packet, address)
	if position == UNKNOWN_INDEX {
		return UNKNOWN_REGISTER
	}
	user := (^Hexagon_Container)(util.rz_list_get_n(packet.containers, u32(position)))
	is_for_vector := is_vector(u32(user.instruction.single.id))
	ahead := number >> 1
	producer: ^Hexagon_Container
	for node := packet.containers.tail; node != nil; node = node.prev {
		container := (^Hexagon_Container)(node.val)
		is_ignored := container.id == u32(Hexagon_Instruction_Id.A4_Ext) || is_for_vector && !is_vector(container.id)
		if container.address >= address || is_ignored {
			continue
		}
		ahead -= 1
		if ahead == 0 {
			producer = container
			break
		}
	}
	if producer == nil {
		return UNKNOWN_REGISTER
	}
	if is_for_vector && is_gather(producer.id) {
		return HEXAGON_VTMP
	}
	instruction := producer.instruction.single
	if producer.is_duplex && instruction.address != address {
		instruction = producer.instruction.sub[1]
	}
	for &operand in instruction.operands[:instruction.operand_count] {
		if .Register_Out not_in operand.attributes {
			continue
		}
		// The lowest bit selects the odd register of a vector pair, or Vy of vshuff(Vy,Vx,Rt).
		// It is reserved for general registers.
		is_odd := number & 1 != 0
		if operand.class == u8(Hexagon_Register_Class.Hvx_Vr) && operand.isa_id == 'y' && !is_odd {
			continue
		}
		// The producer can have less bits for its register (R17 = R5 ; jump 0x0), the consumer has not.
		register := int(hex_resolve_reg_enum_id(c.uint(operand.class), u32(operand.value.register)))
		if operand.class == u8(Hexagon_Register_Class.Hvx_Wr) && is_odd {
			register += 1
		}
		return register
	}
	return UNKNOWN_REGISTER
}
