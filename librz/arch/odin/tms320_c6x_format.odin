// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The text of decoded C6000 instructions, in the syntax of the assembler of TI.
package rz_arch

import "core:c"
import util "rz:util/odin"

// Functional units in the order the bitmap of SPMASK lists them.
@(rodata, private = "file")
UNIT_NAMES := [8]cstring{"l1", "l2", "s1", "s2", "d1", "d2", "m1", "m2"}

// By the data sizes of a fetch packet header, the secondary one (SPRUFE8B Table 3-15)
@(rodata, private = "file")
SECONDARY_SIZES := [8]cstring{"bu", "b", "hu", "h", "w", "b", "nw", "h"}

// The name of the functional unit selected by a bit of an SPMASK unit bitmap.
c6x_unit_name :: proc "contextless" (bit: u8) -> cstring {
	return bit < len(UNIT_NAMES) ? UNIT_NAMES[bit] : nil
}

// The predicate register named by the creg field (SPRU733 Table 3-9), or nil for
// a reserved code and none. A0 is an addition of C64x+; naming it on older parts
// is harmless as the encoding is otherwise reserved there.
c6x_pred_reg_name :: proc "contextless" (creg: u8) -> cstring {
	switch creg & 7 {
	case 1:
		return "b0"
	case 2:
		return "b1"
	case 3:
		return "b2"
	case 4:
		return "a1"
	case 5:
		return "a2"
	case 6:
		return "a0"
	}
	return nil
}

@(private = "file")
side_letter :: proc "contextless" (side: C6x_Side) -> c.int {
	return side == .A ? 'a' : 'b'
}

@(private = "file")
add_register :: proc "contextless" (output: ^util.String_Buffer, side: C6x_Side, number: u8) {
	util.rz_strbuf_appendf(output, "%c%u", side_letter(side), c.uint(number))
}

// How many registers an operand names.
c6x_register_count :: proc "contextless" (kind: C6x_Operand_Kind) -> u8 {
	#partial switch kind {
	case .Reg:
		return 1
	case .Regpair:
		return 2
	case .Regquad:
		return 4
	}
	return 0
}

// Add a register, or the registers of a pair or a quad from the last one to the
// aligned base, as in a3:a2.
@(private = "file")
add_register_operand :: proc "contextless" (output: ^util.String_Buffer, operand: ^C6x_Operand) {
	reg := operand.v.reg
	count := max(c6x_register_count(operand.kind), 1)
	base := reg.num &~ (count - 1)
	for i := count; i > 0; i -= 1 {
		add_register(output, reg.side, base + i - 1)
		if i != 1 {
			util.rz_strbuf_append(output, ":")
		}
	}
}

// A register operand as the disassembly spells it. The caller releases the result.
c6x_reg_operand_str :: proc "contextless" (operand: ^C6x_Operand) -> cstring {
	output: util.String_Buffer
	util.rz_strbuf_init(&output)
	add_register_operand(&output, operand)
	return cstring(util.rz_strbuf_drain_nofree(&output))
}

// Whether the offset of an addressing mode is a register.
c6x_is_register_offset :: proc "contextless" (mode: C6x_Address_Mode) -> bool {
	#partial switch mode {
	case .Neg_Reg, .Pos_Reg, .Predec_Reg, .Preinc_Reg, .Postdec_Reg, .Postinc_Reg:
		return true
	}
	return false
}

// Add the base register with the decoration of the addressing mode, and either a
// register or a constant offset (SPRU733 Table 3-11).
@(private = "file")
add_memory :: proc "contextless" (output: ^util.String_Buffer, memory: ^C6x_Memory_Operand) {
	if memory.mode == .Pos_Cst && memory.off_cst == 0 {
		util.rz_strbuf_append(output, "*")
		add_register(output, memory.base_side, memory.base)
		return
	}
	before, after: cstring = "*+", ""
	#partial switch memory.mode {
	case .Neg_Cst, .Neg_Reg:
		before = "*-"
	case .Predec_Cst, .Predec_Reg:
		before = "*--"
	case .Preinc_Cst, .Preinc_Reg:
		before = "*++"
	case .Postdec_Cst, .Postdec_Reg:
		before, after = "*", "--"
	case .Postinc_Cst, .Postinc_Reg:
		before, after = "*", "++"
	}
	util.rz_strbuf_append(output, before)
	add_register(output, memory.base_side, memory.base)
	util.rz_strbuf_append(output, after)
	// brackets scale the offset by the access size, parentheses leave it bytes
	util.rz_strbuf_append(output, memory.scaled ? "[" : "(")
	if c6x_is_register_offset(memory.mode) {
		add_register(output, memory.base_side, memory.off_reg)
	} else {
		util.rz_strbuf_appendf(output, "0x%x", memory.off_cst)
	}
	util.rz_strbuf_append(output, memory.scaled ? "]" : ")")
}

// Add the units which SPMASK names, low bit first, as in "l1,s2".
c6x_add_unit_list :: proc "contextless" (output: ^util.String_Buffer, units: u8) {
	is_first := true
	for i in 0 ..< len(UNIT_NAMES) {
		if (units >> uint(i)) & 1 == 0 {
			continue
		}
		if !is_first {
			util.rz_strbuf_append(output, ",")
		}
		util.rz_strbuf_append(output, UNIT_NAMES[i])
		is_first = false
	}
}

@(private = "file")
add_operand :: proc "contextless" (
	output: ^util.String_Buffer,
	insn: ^C6x_Instruction,
	pc: u64,
	operand: ^C6x_Operand,
) {
	switch operand.kind {
	case .Reg, .Regpair, .Regquad:
		add_register_operand(output, operand)
	case .Imm:
		// Counts read as counts: NOP cycles, bit positions and widths stay decimal.
		// Everything else is a value, so it reads in hex, negative ones signed rather
		// than as a two's-complement pattern; that includes the whole stage/cycle
		// field of a SPKERNEL whose loop is unknown.
		if operand.v.imm.decimal || (insn.unit == .None && insn.id != .Spkernel) {
			util.rz_strbuf_appendf(output, "%lld", c.longlong(operand.v.imm.value))
		} else {
			util.rz_strbuf_append_signed_hex(output, operand.v.imm.value)
		}
	case .Ctrlreg:
		util.rz_strbuf_append(output, operand.v.ctrl != nil ? operand.v.ctrl : "?")
	case .Mem:
		add_memory(output, &operand.v.mem)
	case .Unitmask:
		c6x_add_unit_list(output, operand.v.units)
	case .Pcrel:
		util.rz_strbuf_appendf(output, "0x%llx", c.ulonglong(c6x_branch_target(pc, operand)))
	case .None:
		util.warn_if_reached()
	}
}

// Add the header of a compact fetch packet (SPRUFE8B 3.10.2): the expansion field
// and which of the seven words hold two 16-bit instructions, as a binary literal.
// The disassembler of TI writes the bits with a trailing "b", a base suffix that
// RzNum warns about when the disassembly filter evaluates the numbers of a line.
@(private = "file")
add_header :: proc "contextless" (output: ^util.String_Buffer, word: u32) {
	header := C6x_Packet_Header(word)
	util.rz_strbuf_append(output, header.protected ? ".fphead p" : ".fphead n")
	util.rz_strbuf_append(output, header.high_registers ? ", h" : ", l")
	util.rz_strbuf_append(output, header.data_size < 4 ? ", w, " : ", dw/ndw, ")
	util.rz_strbuf_append(output, SECONDARY_SIZES[header.data_size])
	util.rz_strbuf_append(output, header.branches ? ", br" : ", nobr")
	util.rz_strbuf_append(output, header.saturate ? ", sat, 0b" : ", nosat, 0b")
	for bit := 6; bit >= 0; bit -= 1 {
		util.rz_strbuf_append(output, (header.layout >> uint(bit)) & 1 != 0 ? "1" : "0")
	}
}

@(private = "file")
add_instruction :: proc "contextless" (output: ^util.String_Buffer, insn: ^C6x_Instruction, pc: u64) {
	if insn.cont {
		util.rz_strbuf_append(output, insn.masked ? "||^ " : "|| ")
	}
	if predicate := c6x_pred_reg_name(insn.creg); predicate != nil {
		util.rz_strbuf_append(output, insn.z ? "[!" : "[")
		util.rz_strbuf_append(output, predicate)
		util.rz_strbuf_append(output, "] ")
	}
	if insn.mnemonic == nil {
		util.rz_strbuf_append(output, "invalid")
		return
	}
	util.rz_strbuf_append(output, insn.mnemonic)
	if bit := c6x_unit_bit(insn); bit != max(u8) {
		util.rz_strbuf_append(output, " .")
		util.rz_strbuf_append(output, UNIT_NAMES[bit])
		if insn.cross {
			util.rz_strbuf_append(output, "x")
		}
	}
	for &operand, i in insn.ops[:insn.nops] {
		util.rz_strbuf_append(output, i == 0 ? " " : ",")
		add_operand(output, insn, pc, &operand)
	}
}

// Render a decoded instruction, whose address resolves the targets of branches.
// The caller releases the result.
@(export)
c6x_format :: proc "c" (architecture: ^C6x_Architecture, insn: ^C6x_Instruction, pc: u64) -> cstring {
	if !util.precondition(architecture != nil && insn != nil) {
		return nil
	}
	output: util.String_Buffer
	util.rz_strbuf_init(&output)
	if insn.is_header {
		add_header(&output, insn.word)
	} else {
		add_instruction(&output, insn, pc)
	}
	return cstring(util.rz_strbuf_drain_nofree(&output))
}
