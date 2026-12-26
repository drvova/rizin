// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Decoding the 16-bit opcodes of compact fetch packets (SPRUFE8B 3.10, Appendices C,
// D, F, G and H). Which format an opcode uses is spread over several fields rather
// than one, so each is picked out by the bits TI's figure for it fixes.
package rz_arch

@(private = "file")
Compact :: struct {
	insn:   ^C6x_Instruction,
	word:   u16,
	side:   C6x_Side, // of the destination
	header: C6x_Packet_Header,
}

// The count bits of an opcode from the index on
@(private = "file")
bits :: #force_inline proc "contextless" (opcode: ^Compact, low, count: uint) -> u8 {
	return u8((opcode.word >> low) & (1 << count - 1))
}

@(private = "file")
bit :: #force_inline proc "contextless" (opcode: ^Compact, index: uint) -> bool {
	return (opcode.word >> index) & 1 != 0
}

// The bits at the indices as a number, the least significant first
@(private = "file")
gather :: #force_inline proc "contextless" (opcode: ^Compact, indices: ..uint) -> (result: u8) {
	for index, i in indices {
		result |= bits(opcode, index, 1) << uint(i)
	}
	return
}

// The register of a 3-bit field at an index. The header selects R0-R7 or R16-R23.
@(private = "file")
register_at :: proc "contextless" (opcode: ^Compact, index: uint) -> C6x_Operand {
	return c6x_register(opcode.side, bits(opcode, index, 3) + (opcode.header.high_registers ? 16 : 0))
}

// As register_at, of the other side if bit 12 selects the cross path
@(private = "file")
crossing_register_at :: proc "contextless" (opcode: ^Compact, index: uint) -> C6x_Operand {
	operand := register_at(opcode, index)
	if bit(opcode, 12) {
		operand.v.reg.side = c6x_other_side(opcode.side)
	}
	return operand
}

@(private = "file")
constant :: proc "contextless" (value: u8) -> C6x_Operand {
	return c6x_immediate(i64(value))
}

// The compact NOP has thirteen fixed low bits, with (count - 1) in bits 15:13.
@(private = "file")
NOP_MASK :: 0x1fff
@(private = "file")
NOP_PATTERN :: 0x0c6e

// Decode a compact opcode of a fetch packet with the header. An instruction which
// stays .Invalid is reserved.
c6x_decode_compact :: proc "contextless" (insn: ^C6x_Instruction, word: u16, header: C6x_Packet_Header) {
	opcode := Compact {
		insn   = insn,
		word   = word,
		side   = word & 1 != 0 ? .B : .A,
		header = header,
	}
	if word & NOP_MASK == NOP_PATTERN {
		c6x_set_name(insn, .Nop, OP_TYPE_NOP)
		c6x_set_operands(insn, constant(bits(&opcode, 13, 3) + 1))
		return
	}
	switch bits(&opcode, 1, 2) {
	case 0:
		decode_l(&opcode)
	case 1:
		decode_s(&opcode)
	case 2:
		decode_d(&opcode)
	case 3:
		if !c6x_decode_compact_loop(insn, word) {
			decode_shared(&opcode)
		}
	}
}

// Decode the loop-buffer group (Uspl, Uspldr, Uspk, Uspm; SPRUFE8B Figures H-5 to
// H-8), whose fields are scattered over the bits 0, 9:7 and 15:14.
c6x_decode_compact_loop :: proc "contextless" (insn: ^C6x_Instruction, word: u16) -> bool {
	opcode := Compact {
		insn = insn,
		word = word,
	}
	if bits(&opcode, 1, 6) != 0b110011 || bits(&opcode, 10, 2) != 3 {
		return false
	}
	switch bits(&opcode, 12, 2) {
	case 0:
		// Uspldr, with bit 15 set, is a SPLOOPD predicated on A0 or B0; in Uspl, bit 0
		// picks SPLOOPD over SPLOOP.
		is_predicated := bit(&opcode, 15)
		c6x_set_name(insn, is_predicated || bit(&opcode, 0) ? .Sploopd : .Sploop, OP_TYPE_NULL)
		if is_predicated {
			insn.creg = bit(&opcode, 0) ? CREG_B0 : CREG_A0
			insn.z = false
		}
		c6x_set_operands(insn, constant(1 + gather(&opcode, 7, 8, 9, 14)))
	case 1:
		// the field of the stage and cycle as the 32-bit form has it
		c6x_set_name(insn, .Spkernel, OP_TYPE_NULL)
		c6x_set_operands(insn, constant(gather(&opcode, 7, 8, 9, 14, 15, 0)))
	case 2, 3:
		c6x_set_name(insn, bit(&opcode, 12) ? .Spmaskr : .Spmask, OP_TYPE_NULL)
		c6x_set_operands(insn, c6x_unit_mask(gather(&opcode, 0, 7, 8, 9, 14, 15)))
	}
	return true
}

@(private = "file")
CREG_B0 :: 1
@(private = "file")
CREG_A0 :: 6

// ADD or SUB of src1 at 13 and the crossing src2 at 7
@(private = "file")
set_add_or_sub :: proc "contextless" (opcode: ^Compact, unit: C6x_Unit, saturates: bool, destination: C6x_Operand) {
	insn := opcode.insn
	if bit(opcode, 11) {
		// .S has no SSUB
		c6x_set_name(insn, saturates && unit == .L ? .Ssub : .Sub, OP_TYPE_SUB)
	} else {
		c6x_set_name(insn, saturates ? .Sadd : .Add, OP_TYPE_ADD)
	}
	c6x_set_unit(insn, unit, opcode.side, bit(opcode, 12))
	c6x_set_operands(insn, register_at(opcode, 13), crossing_register_at(opcode, 7), destination)
}

// .M multiplies (bits 4:1 == 1111). The destination is an even register.
@(private = "file")
decode_multiply :: proc "contextless" (opcode: ^Compact) {
	insn := opcode.insn
	saturates := opcode.header.saturate
	id: C6x_Instruction_Id
	switch bits(opcode, 5, 2) {
	case 0:
		id = saturates ? .Smpy : .Mpy
	case 1:
		id = saturates ? .Smpyh : .Mpyh
	case 2:
		id = saturates ? .Smpylh : .Mpylh
	case 3:
		id = saturates ? .Smpyhl : .Mpyhl
	}
	c6x_set_name(insn, id, OP_TYPE_MUL)
	c6x_set_unit(insn, .M, opcode.side, bit(opcode, 12))
	high: u8 = opcode.header.high_registers ? 16 : 0
	destination := c6x_register(opcode.side, high + 2 * bits(opcode, 10, 2))
	c6x_set_operands(insn, register_at(opcode, 13), crossing_register_at(opcode, 7), destination)
}

// Lx1, Sx1 and Dx1: a register with an implied constant, by bits 15:13
@(private = "file")
decode_one_register :: proc "contextless" (opcode: ^Compact, unit: C6x_Unit) {
	insn := opcode.insn
	operation := bits(opcode, 13, 3)
	register := register_at(opcode, 7)
	switch operation {
	case 0, 1:
		c6x_set_name(insn, .Mvk, OP_TYPE_MOV)
		c6x_set_operands(insn, constant(operation), register)
	case 2:
		if unit == .D {
			return
		}
		c6x_set_name(insn, .Neg, OP_TYPE_MOV)
		c6x_set_operands(insn, register, register)
	case 3:
		c6x_set_name(insn, .Sub, OP_TYPE_SUB)
		c6x_set_operands(insn, register, constant(1), register)
	case 5:
		c6x_set_name(insn, .Add, OP_TYPE_ADD)
		c6x_set_operands(insn, register, constant(1), register)
	case 6:
		if unit != .S || opcode.side == .A {
			return
		}
		c6x_set_name(insn, .Mvc, OP_TYPE_MOV)
		c6x_set_operands(insn, register, c6x_control_register("ilc"))
	case 7:
		c6x_set_name(insn, .Xor, OP_TYPE_XOR)
		c6x_set_operands(insn, register, constant(1), register)
	case:
		return
	}
	c6x_set_unit(insn, unit, opcode.side)
}

// Dpp (Figure C-21): a word or doubleword on the stack. Stores post-decrement B15 and
// loads pre-increment it. The register is a full 4-bit one on the side of bit 12,
// which the header does not change.
@(private = "file")
decode_push_pop :: proc "contextless" (opcode: ^Compact) {
	insn := opcode.insn
	is_doubleword := bit(opcode, 15)
	is_load := bit(opcode, 14)
	number := bits(opcode, 7, 4)
	if is_doubleword && number & 1 != 0 {
		return // a pair starts at an even register
	}
	if is_load {
		c6x_set_name(insn, is_doubleword ? .Lddw : .Ldw, OP_TYPE_LOAD)
	} else {
		c6x_set_name(insn, is_doubleword ? .Stdw : .Stw, OP_TYPE_STORE)
	}
	c6x_set_unit(insn, .D, opcode.side)
	register := c6x_registers(is_doubleword ? .Regpair : .Reg, bit(opcode, 12) ? .B : .A, number)
	memory := C6x_Memory_Operand {
		mode      = is_load ? .Preinc_Cst : .Postdec_Cst,
		base      = 15,
		base_side = .B,
		off_cst   = u32(bits(opcode, 13, 1)) + 1,
		scaled    = true,
	}
	c6x_set_memory_operands(insn, !is_load, register, memory)
}

// The forms which .L, .S and .D share (Appendix G) or which only .M, .S or .D have,
// with bits 2:1 == 11
@(private = "file")
decode_shared :: proc "contextless" (opcode: ^Compact) {
	insn := opcode.insn
	side := opcode.side
	stack_pointer := c6x_register(.B, 15)
	if bits(opcode, 1, 4) == 0b1111 {
		decode_multiply(opcode)
		return
	}
	is_one_register := bits(opcode, 10, 3) == 0b110
	switch bits(opcode, 1, 6) {
	case 0b010111:
		if bit(opcode, 10) { // Sx5, Figure F-30
			c6x_set_name(insn, .Addk, OP_TYPE_ADD)
			c6x_set_unit(insn, .S, side)
			c6x_set_operands(insn, constant(gather(opcode, 13, 14, 15, 11, 12)), register_at(opcode, 7))
		} else { // Sx2op, Figure F-29, which unlike S3 ignores the SAT bit of the header
			set_add_or_sub(opcode, .S, false, register_at(opcode, 13))
		}
		return
	case 0b011011:
		if bit(opcode, 10) { // Dx5, Figure C-18: B15 crosses to a destination on the A side
			c6x_set_name(insn, .Addaw, OP_TYPE_ADD)
			c6x_set_unit(insn, .D, side, side == .A)
			offset := constant(gather(opcode, 13, 14, 15, 11, 12))
			c6x_set_operands(insn, stack_pointer, offset, register_at(opcode, 7))
		} else { // Dx2op, Figure C-17
			set_add_or_sub(opcode, .D, false, register_at(opcode, 13))
		}
		return
	case 0b111011:
		if bits(opcode, 10, 3) == 0b011 && side == .B { // Dx5p, Figure C-19: adjusts B15
			subtracts := bit(opcode, 7)
			c6x_set_name(insn, subtracts ? .Subaw : .Addaw, subtracts ? OP_TYPE_SUB : OP_TYPE_ADD)
			c6x_set_unit(insn, .D, .B)
			offset := constant(gather(opcode, 13, 14, 15, 8, 9))
			c6x_set_operands(insn, stack_pointer, offset, stack_pointer)
			return
		}
	}
	form := bits(opcode, 5, 2)
	unit: C6x_Unit
	switch bits(opcode, 3, 2) {
	case 0:
		unit = .L
	case 1:
		unit = .S
	case 2:
		unit = .D
	}
	if form & 1 == 0 {
		// Figures G-1 and G-2, MV between the registers which the header selects and all
		// 32: five bits name the source of mvto or the destination of mvfr outright.
		high := bits(opcode, 10, 2) << 3
		c6x_set_name(insn, .Mv, OP_TYPE_MOV)
		c6x_set_unit(insn, unit, side, bit(opcode, 12))
		if form == 0 {
			source_side := bit(opcode, 12) ? c6x_other_side(side) : side
			source := c6x_register(source_side, high | bits(opcode, 7, 3))
			c6x_set_operands(insn, source, register_at(opcode, 13))
		} else {
			destination := c6x_register(side, high | bits(opcode, 13, 3))
			c6x_set_operands(insn, crossing_register_at(opcode, 7), destination)
		}
		return
	}
	if form == 3 {
		if is_one_register {
			// bit 5 set here is the form of .D whatever bit 3 says
			decode_one_register(opcode, bit(opcode, 4) ? .D : unit)
		} else if unit == .D && !bit(opcode, 11) {
			decode_push_pop(opcode)
		} else if bits(opcode, 10, 3) == 0b010 { // Figure G-3
			c6x_set_name(insn, .Mvk, OP_TYPE_MOV)
			c6x_set_unit(insn, unit, side)
			insn.creg = bit(opcode, 15) ? CREG_B0 : CREG_A0
			insn.z = bit(opcode, 14)
			c6x_set_operands(insn, constant(bits(opcode, 13, 1)), register_at(opcode, 7))
		} else if unit == .S && bits(opcode, 11, 2) == 0 {
			// Sx1b, the return of the C64x+ ABI: a BNOP even when it counts no cycles,
			// to one of B0-B15
			c6x_set_name(insn, .Bnop, OP_TYPE_RJMP)
			c6x_set_unit(insn, .S, side)
			c6x_set_operands(insn, c6x_register(.B, bits(opcode, 7, 4)), constant(bits(opcode, 13, 3)))
		}
		return
	}
	if unit != .L {
		return
	}
	switch {
	case bit(opcode, 10): // Lx5
		value := c6x_sign_extend(u32(gather(opcode, 13, 14, 15, 11, 12)), 5)
		c6x_set_name(insn, .Mvk, OP_TYPE_MOV)
		c6x_set_operands(insn, c6x_immediate(value), register_at(opcode, 7))
	case bit(opcode, 12): // Lx1c
		operations := [4]C6x_Instruction_Id{.Cmplt, .Cmpgt, .Cmpltu, .Cmpgtu}
		c6x_set_name(insn, operations[bits(opcode, 14, 2)], OP_TYPE_CMP)
		destination := c6x_register(side, bits(opcode, 11, 1))
		c6x_set_operands(insn, constant(bits(opcode, 13, 1)), register_at(opcode, 7), destination)
	case: // Lx3c
		c6x_set_name(insn, .Cmpeq, OP_TYPE_CMP)
		destination := c6x_register(side, bits(opcode, 11, 1))
		c6x_set_operands(insn, constant(bits(opcode, 13, 3)), register_at(opcode, 7), destination)
	}
	c6x_set_unit(insn, .L, side)
}

// .L (Appendix D), by the bits 3 and 10
@(private = "file")
decode_l :: proc "contextless" (opcode: ^Compact) {
	insn := opcode.insn
	switch gather(opcode, 3, 10) {
	case 0: // L3
		set_add_or_sub(opcode, .L, opcode.header.saturate, register_at(opcode, 4))
	case 2:
		// L3i: a constant of one to seven, or of eight to one below zero (Figure D-5)
		value := i64(bits(opcode, 13, 3))
		if bit(opcode, 11) {
			value -= 8
		} else if value == 0 {
			value = 8
		}
		c6x_set_name(insn, .Add, OP_TYPE_ADD)
		c6x_set_unit(insn, .L, opcode.side, bit(opcode, 12))
		c6x_set_operands(insn, c6x_immediate(value), crossing_register_at(opcode, 7), register_at(opcode, 4))
	case 3: // L2c, which writes R0 or R1
		switch gather(opcode, 5, 6, 11) {
		case 0:
			c6x_set_name(insn, .And, OP_TYPE_AND)
		case 1:
			c6x_set_name(insn, .Or, OP_TYPE_OR)
		case 2:
			c6x_set_name(insn, .Xor, OP_TYPE_XOR)
		case 3:
			c6x_set_name(insn, .Cmpeq, OP_TYPE_CMP)
		case 4:
			c6x_set_name(insn, .Cmplt, OP_TYPE_CMP)
		case 5:
			c6x_set_name(insn, .Cmpgt, OP_TYPE_CMP)
		case 6:
			c6x_set_name(insn, .Cmpltu, OP_TYPE_CMP)
		case 7:
			c6x_set_name(insn, .Cmpgtu, OP_TYPE_CMP)
		}
		c6x_set_unit(insn, .L, opcode.side, bit(opcode, 12))
		destination := c6x_register(opcode.side, bits(opcode, 4, 1))
		c6x_set_operands(insn, register_at(opcode, 13), crossing_register_at(opcode, 7), destination)
	}
}

// Loads and stores of .D (Appendix C). The size comes from the header combined with
// bit 9, and the addressing from bits 11:10.
@(private = "file")
decode_d :: proc "contextless" (opcode: ^Compact) {
	// by the two low bits of the data size in the header, the secondary size
	Pair :: struct {
		load, store: C6x_Instruction_Id,
	}
	insn := opcode.insn
	mode := bits(opcode, 10, 2)
	is_load := bit(opcode, 3)
	is_doubleword_packet := opcode.header.data_size & 4 != 0
	// Dstk spends bit 9 on the offset, so it carries no size: the stack access is a word
	// whatever the header says (checked against dis6x)
	is_stack := mode == 3 && bit(opcode, 15)
	is_secondary := !is_stack && bit(opcode, 9)
	is_pair := !is_stack && !is_secondary && is_doubleword_packet
	size := Pair{.Ldw, .Stw}
	if is_pair {
		size = bit(opcode, 4) ? {.Ldndw, .Stndw} : {.Lddw, .Stdw}
	} else if is_secondary {
		switch opcode.header.data_size & 3 {
		case 0:
			size = is_doubleword_packet ? {.Ldw, .Stw} : {.Ldbu, .Stb}
		case 1:
			size = {.Ldb, .Stb}
		case 2:
			size = is_doubleword_packet ? {.Ldnw, .Stnw} : {.Ldhu, .Sth}
		case 3:
			size = {.Ldh, .Sth}
		}
	}
	id := is_load ? size.load : size.store
	c6x_set_name(insn, id, is_load ? OP_TYPE_LOAD : OP_TYPE_STORE)
	c6x_set_unit(insn, .D, opcode.side)

	high: u8 = opcode.header.high_registers ? 16 : 0
	// the pointer is one of R4-R7 whatever the header says
	memory := C6x_Memory_Operand {
		base      = 4 + bits(opcode, 7, 2),
		base_side = opcode.side,
		scaled    = true,
	}
	switch {
	case is_stack: // Figure C-16
		memory.base = 15
		memory.base_side = .B
		memory.mode = .Pos_Cst
		memory.off_cst = u32(gather(opcode, 13, 14, 7, 8, 9))
	case mode == 0 || mode == 2: // Doff4
		memory.mode = .Pos_Cst
		memory.off_cst = u32(gather(opcode, 13, 14, 15, 11))
	case mode == 1: // Dind
		memory.mode = .Pos_Reg
		memory.off_reg = high + bits(opcode, 13, 3)
	case: // Dinc and Ddec
		memory.mode = bit(opcode, 14) ? .Predec_Cst : .Postinc_Cst
		memory.off_cst = u32(bits(opcode, 13, 1)) + 1
	}
	// LDNDW and STNDW offset by bytes; only the forms that modify the pointer scale
	// (SPRUFE8B Figures C-9 to C-15)
	if id == .Ldndw || id == .Stndw {
		memory.scaled = memory.mode != .Pos_Cst && memory.mode != .Pos_Reg
	}
	// a pair is named by bits 6:5, bit 4 telling the alignment
	number := is_pair ? bits(opcode, 5, 2) << 1 : bits(opcode, 4, 3)
	side: C6x_Side = bit(opcode, 12) ? .B : .A
	register := c6x_registers(is_pair ? .Regpair : .Reg, side, high + number)
	c6x_set_memory_operands(insn, !is_load, register, memory)
}

// Sbs7, Sbu8, Scs10 and the conditional variants. The displacement is relative to the
// fetch packet.
@(private = "file")
decode_branch :: proc "contextless" (opcode: ^Compact) {
	insn := opcode.insn
	c6x_set_unit(insn, .S, opcode.side)
	is_conditional := bit(opcode, 5)
	if !is_conditional && bit(opcode, 4) {
		// Scs10 counts in words, unlike the half words of the others; the link register
		// is implied, as in the 32-bit form.
		target := c6x_sign_extend(u32(opcode.word >> 6), 10) * 4
		c6x_set_name(insn, .Callp, OP_TYPE_CALL)
		c6x_set_operands(insn, c6x_displacement(target), c6x_register(opcode.side, 3))
		return
	}
	if is_conditional {
		insn.creg = opcode.side == .B ? CREG_B0 : CREG_A0
		insn.z = bit(opcode, 4)
	}
	nop_cycles := bits(opcode, 13, 3)
	target := c6x_sign_extend(u32(bits(opcode, 6, 7)), 7)
	if nop_cycles >= 6 {
		// Sbu8 has an unsigned displacement, and implies the count
		target = i64(bits(opcode, 6, 8))
		nop_cycles = 5
	}
	c6x_set_name(insn, .Bnop, OP_TYPE_JMP)
	c6x_set_operands(insn, c6x_displacement(target * 2), constant(nop_cycles))
}

// Shifts and field operations (Ssh5, S2sh, Sc5, S2ext), with bits 4:3 == 00
@(private = "file")
decode_shift_or_field :: proc "contextless" (opcode: ^Compact) {
	Operation :: struct {
		id:   C6x_Instruction_Id,
		type: u32,
	}
	FIXED_OPERAND :: 3
	insn := opcode.insn
	operation := bits(opcode, 5, 2)
	variant := bits(opcode, 11, 2)
	is_shift := bit(opcode, 10)
	register := register_at(opcode, 7)
	count := constant(gather(opcode, 13, 14, 15, 11, 12))
	c6x_set_unit(insn, .S, opcode.side)
	switch {
	case is_shift:
		// by a constant, or by a register if the operation is in bits 12:11
		shifts := [4]Operation{{.Shl, OP_TYPE_SHL}, {.Shr, OP_TYPE_SAR}, {.Shru, OP_TYPE_SHR}, {.Sshl, OP_TYPE_SHL}}
		if operation == FIXED_OPERAND {
			operation = variant
			count = register_at(opcode, 13)
		} else if operation == 2 && opcode.header.saturate {
			operation = 3
		}
		c6x_set_name(insn, shifts[operation].id, shifts[operation].type)
		c6x_set_operands(insn, register, count, register)
	case operation == FIXED_OPERAND:
		width := constant(variant & 1 != 0 ? 24 : 16)
		c6x_set_name(insn, variant < 2 ? .Ext : .Extu, OP_TYPE_SHR)
		c6x_set_operands(insn, register, width, width, register_at(opcode, 13))
	case operation == 0:
		// EXTU writes R0, while SET and CLR change src2 in place (Figure F-27)
		c6x_set_name(insn, .Extu, OP_TYPE_SHR)
		c6x_set_operands(insn, register, count, constant(31), c6x_register(opcode.side, 0))
	case operation == 1:
		c6x_set_name(insn, .Set, OP_TYPE_OR)
		c6x_set_operands(insn, register, count, count, register)
	case operation == 2:
		c6x_set_name(insn, .Clr, OP_TYPE_AND)
		c6x_set_operands(insn, register, count, count, register)
	}
}

// .S (Appendix F). Bit 3 marks a branch in a packet whose header says so.
@(private = "file")
decode_s :: proc "contextless" (opcode: ^Compact) {
	insn := opcode.insn
	switch {
	case !bit(opcode, 3) && !bit(opcode, 4):
		decode_shift_or_field(opcode)
	case !bit(opcode, 3): // Smvk8
		value := gather(opcode, 13, 14, 15, 11, 12, 5, 6, 10)
		c6x_set_name(insn, .Mvk, OP_TYPE_MOV)
		c6x_set_unit(insn, .S, opcode.side)
		c6x_set_operands(insn, constant(value), register_at(opcode, 7))
	case opcode.header.branches:
		decode_branch(opcode)
	case !bit(opcode, 10): // S3
		set_add_or_sub(opcode, .S, opcode.header.saturate, register_at(opcode, 4))
	case:
		// Figure F-23: the three bits stand for a ucst5
		count := bits(opcode, 13, 3)
		if count == 0 {
			count = 16
		} else if count == 7 {
			count = 8
		}
		shifts_right := bit(opcode, 11)
		c6x_set_name(insn, shifts_right ? .Shr : .Shl, shifts_right ? OP_TYPE_SAR : OP_TYPE_SHL)
		c6x_set_unit(insn, .S, opcode.side, bit(opcode, 12))
		c6x_set_operands(insn, crossing_register_at(opcode, 7), constant(count), register_at(opcode, 4))
	}
}
