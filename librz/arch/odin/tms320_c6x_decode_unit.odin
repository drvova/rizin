// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Decoding 32-bit C6000 opcodes.
//
// Bit 0 is the parallel bit, bit 1 the destination side, bits 31:28 the creg/z
// predicate; the remaining bits select a functional unit and operation through the
// formats of SPRU733 Appendix C-G. Each format is recognised from its fixed low-bit
// signature, its operand fields are sliced out, and the op field is looked up in the
// table of that format.
package rz_arch

// The fields which most formats share.
C6x_Word :: bit_field u32 {
	parallel:     bool     | 1,
	is_side_b:    bool     | 1, // see c6x_side_of()
	format:       u32      | 10, // together with the opfield, 11:2
	cross:        bool     | 1, // reads src2 through the cross path
	source1:      u8       | 5,
	source2:      u8       | 5,
	destination:  u8       | 5,
	negated:      bool     | 1, // z: the predicate holds when the register is zero
	predicate:    u8       | 3, // creg
}

@(private = "file")
Control_Direction :: enum {
	Read,
	Write,
}

// Bits high:low of a word.
@(private = "file")
bits :: #force_inline proc "contextless" (word: C6x_Word, high, low: uint) -> u32 {
	return (u32(word) >> low) & (1 << (high - low + 1) - 1)
}

@(private = "file")
bit :: #force_inline proc "contextless" (word: C6x_Word, index: uint) -> bool {
	return (u32(word) >> index) & 1 != 0
}

// The data path of the unit. The enum itself would be sign-extended as a bit field.
c6x_side_of :: proc "contextless" (word: C6x_Word) -> C6x_Side {
	return word.is_side_b ? .B : .A
}

// The signed value of the low bits of a field.
c6x_sign_extend :: #force_inline proc "contextless" (field: u32, width: uint) -> i64 {
	return i64(i32(field << (32 - width)) >> (32 - width))
}

c6x_other_side :: #force_inline proc "contextless" (side: C6x_Side) -> C6x_Side {
	return side == .A ? .B : .A
}

// Name an instruction, recording its identity and its printed form together.
c6x_set_name :: proc "contextless" (insn: ^C6x_Instruction, id: C6x_Instruction_Id, type: u32) {
	insn.id = id
	insn.mnemonic = c6x_ins_name(id)
	insn.op_type = i32(type)
}

c6x_register :: proc "contextless" (side: C6x_Side, number: u8) -> C6x_Operand {
	operand := C6x_Operand {
		kind = .Reg,
	}
	operand.v.reg = {
		side = side,
		num  = number,
	}
	return operand
}

// A register, pair or quad. The hardware masks any quad field to four registers,
// but a pair cannot start at an odd one.
c6x_registers :: proc "contextless" (kind: C6x_Operand_Kind, side: C6x_Side, number: u8) -> C6x_Operand {
	operand := C6x_Operand {
		kind = kind,
	}
	operand.v.reg = {
		side = side,
		num  = number &~ (c6x_register_count(kind) - 1),
		odd  = kind == .Regpair && number & 1 != 0,
	}
	return operand
}

c6x_immediate :: proc "contextless" (value: i64, decimal := false) -> C6x_Operand {
	operand := C6x_Operand {
		kind = .Imm,
	}
	operand.v.imm = {
		value   = value,
		decimal = decimal,
	}
	return operand
}

// A displacement from the base of the fetch packet
c6x_displacement :: proc "contextless" (value: i64) -> C6x_Operand {
	operand := c6x_immediate(value)
	operand.kind = .Pcrel
	return operand
}

c6x_control_register :: proc "contextless" (name: cstring) -> C6x_Operand {
	operand := C6x_Operand {
		kind = .Ctrlreg,
	}
	operand.v.ctrl = name
	return operand
}

c6x_unit_mask :: proc "contextless" (units: u8) -> C6x_Operand {
	operand := C6x_Operand {
		kind = .Unitmask,
	}
	operand.v.units = units
	return operand
}

c6x_set_operands :: proc "contextless" (insn: ^C6x_Instruction, operands: ..C6x_Operand) {
	for operand, i in operands {
		insn.ops[i] = operand
	}
	insn.nops = u8(len(operands))
}

// Fill in a load or a store: loads read "*mem, dst", stores "src, *mem".
c6x_set_memory_operands :: proc "contextless" (
	insn: ^C6x_Instruction,
	is_store: bool,
	register: C6x_Operand,
	memory: C6x_Memory_Operand,
) {
	operand := C6x_Operand {
		kind = .Mem,
	}
	operand.v.mem = memory
	if is_store {
		c6x_set_operands(insn, register, operand)
	} else {
		c6x_set_operands(insn, operand, register)
	}
}

c6x_set_unit :: proc "contextless" (insn: ^C6x_Instruction, unit: C6x_Unit, side: C6x_Side, cross := false) {
	insn.unit = unit
	insn.unit_side = side
	insn.cross = cross
}

c6x_has :: proc "contextless" (architecture: ^C6x_Architecture, need: C6x_Need) -> bool {
	switch need {
	case .Base:
		return true
	case .Fp:
		return architecture.features & C6X_FEATURE_FP != 0
	case .Simd:
		return architecture.features & C6X_FEATURE_SIMD != 0
	case .Simd_Fp:
		return c6x_has(architecture, .Fp) && c6x_has(architecture, .Simd)
	case .C66x, .C66x_Fp:
		return architecture.gen == .C66x
	}
	return false
}

@(private = "file")
find_row :: proc "contextless" (architecture: ^C6x_Architecture, rows: []C6x_Row, op: u32) -> ^C6x_Row {
	for &row in rows {
		if u32(row.op) == op && c6x_has(architecture, row.needs) {
			return &row
		}
	}
	return nil
}

@(private = "file")
decode_source1 :: proc "contextless" (row: ^C6x_Row, side: C6x_Side, field: u8) -> C6x_Operand {
	switch row.source1 {
	case .Reg:
		return c6x_registers(.Reg, side, field)
	case .Regpair:
		return c6x_registers(.Regpair, side, field)
	case .Regquad:
		return c6x_registers(.Regquad, side, field)
	case .Signed:
		return c6x_immediate(c6x_sign_extend(u32(field), 5))
	case .Unsigned:
		return c6x_immediate(i64(field))
	case .None:
	}
	return {}
}

// Decode the operation of a row in the format of dst, src2, src1.
@(private = "file")
decode_row :: proc "contextless" (insn: ^C6x_Instruction, unit: C6x_Unit, row: ^C6x_Row) {
	word := C6x_Word(insn.word)
	crosses := word.cross && .No_Cross not_in row.flags
	c6x_set_name(insn, row.id, row.type)
	c6x_set_unit(insn, unit, c6x_side_of(word), crosses)
	// what .D has only with floats are address computations
	insn.is_fp = unit != .D && (row.needs == .Fp || row.needs == .Simd_Fp || row.needs == .C66x_Fp)

	field1, field2 := word.source1, word.source2
	kind_of_field2 := row.source2
	if .Fields_Swapped in row.flags {
		field1, field2 = field2, field1
		kind_of_field2 = row.source1 == .Regquad ? .Regquad : .Regpair
	}
	// The x bit moves the operand of the src2 field to the other register file, or
	// that of src1 in the variants of non-commutative operations. A quad never crosses.
	sides := [2]C6x_Side{c6x_side_of(word), c6x_side_of(word)}
	if crosses && kind_of_field2 != .Regquad {
		first := (.Source1_Crosses in row.flags) != (.Fields_Swapped in row.flags)
		sides[first ? 0 : 1] = c6x_other_side(c6x_side_of(word))
	}
	source1 := decode_source1(row, sides[0], field1)
	if .Odd_Source1 in row.flags {
		source1.v.reg.odd = false
	}
	source2 := c6x_registers(row.source2, sides[1], field2)
	if .No_Cross in row.flags {
		// Read through both ports, so either register names the pair: cl6x puts the
		// odd one in src2 and the even one in src1, where dis6x wants the even one in
		// src2 (SPRUFE8B DPINT, RCPDP).
		source2.v.reg.odd = false
	}
	destination := c6x_registers(row.destination, c6x_side_of(word), word.destination)
	switch {
	case row.source1 == .None:
		c6x_set_operands(insn, source2, destination)
	case .Swapped in row.flags:
		c6x_set_operands(insn, source2, source1, destination)
	case:
		c6x_set_operands(insn, source1, source2, destination)
	}
}

@(private = "file")
is_same_register :: proc "contextless" (a, b: ^C6x_Operand) -> bool {
	return a.kind == .Reg && b.kind == .Reg && a.v.reg.num == b.v.reg.num && a.v.reg.side == b.v.reg.side
}

// Render the idioms the way the tools of TI do so that the output matches theirs:
//
//	MV   src, dst     for  OR or ADD of 0
//	NEG  src, dst     for  SUB from 0
//	NOT  src, dst     for  XOR of -1
//	SUB  src, k, dst  for  ADD of -k
//	ZERO dst          for  SUB of a register from itself
@(private = "file")
rename_idiom :: proc "contextless" (insn: ^C6x_Instruction) {
	if insn.nops != 3 {
		return
	}
	// .D has the constant after the register
	at := insn.ops[0].kind == .Imm ? 0 : 1
	source := insn.ops[1 - at]
	destination := insn.ops[2]
	if insn.ops[at].kind != .Imm {
		if insn.id == .Sub && is_same_register(&insn.ops[0], &insn.ops[1]) {
			c6x_set_name(insn, .Zero, OP_TYPE_MOV)
			c6x_set_operands(insn, destination)
		}
		return
	}
	constant := insn.ops[at].v.imm.value
	#partial switch insn.id {
	case .Or, .Add:
		if constant == 0 {
			c6x_set_name(insn, .Mv, OP_TYPE_MOV)
			c6x_set_operands(insn, source, destination)
		} else if insn.id == .Add && constant < 0 {
			c6x_set_name(insn, .Sub, OP_TYPE_SUB)
			c6x_set_operands(insn, source, c6x_immediate(-constant), destination)
		}
	case .Sub:
		if constant == 0 && at == 0 {
			c6x_set_name(insn, .Neg, OP_TYPE_MOV)
			c6x_set_operands(insn, source, destination)
		}
	case .Xor:
		if constant == -1 {
			c6x_set_name(insn, .Not, OP_TYPE_NOT)
			c6x_set_operands(insn, source, destination)
		}
	}
}

// Decode with the row of a table, or fail if it has none for the opfield.
@(private = "file")
decode_with :: proc "contextless" (
	architecture: ^C6x_Architecture,
	insn: ^C6x_Instruction,
	unit: C6x_Unit,
	rows: []C6x_Row,
	op: u32,
) -> bool {
	row := find_row(architecture, rows, op)
	if row == nil {
		return false
	}
	decode_row(insn, unit, row)
	return true
}

// As decode_with, with the idioms.
@(private = "file")
decode_named_with :: proc "contextless" (
	architecture: ^C6x_Architecture,
	insn: ^C6x_Instruction,
	unit: C6x_Unit,
	rows: []C6x_Row,
	op: u32,
) -> bool {
	decode_with(architecture, insn, unit, rows, op) or_return
	rename_idiom(insn)
	return true
}

// creg = 0 with z = 1 marks a nonconditional form (SPRUFE8B Figure D-3); in a format
// without such forms the predicate is reserved.
@(private = "file")
is_nonconditional :: proc "contextless" (word: C6x_Word) -> bool {
	return word.predicate == 0 && word.negated
}

// The loads and stores by bits 6:4
@(rodata, private = "file")
MEMORY_OPERATIONS := [8]C6x_Instruction_Id{.Ldhu, .Ldbu, .Ldb, .Stb, .Ldh, .Sth, .Ldw, .Stw}

// The same with bit 8 set: doublewords, and words that need not be aligned
@(rodata, private = "file")
WIDE_MEMORY_OPERATIONS := [8]C6x_Instruction_Id{.Invalid, .Invalid, .Ldndw, .Ldnw, .Stdw, .Stnw, .Lddw, .Stndw}

@(private = "file")
is_store :: proc "contextless" (id: C6x_Instruction_Id) -> bool {
	#partial switch id {
	case .Stb, .Sth, .Stw, .Stdw, .Stnw, .Stndw:
		return true
	}
	return false
}

// By bits 12:9 (SPRU733 Table 3-11). Modes 2, 3, 6 and 7 are reserved.
@(rodata, private = "file")
ADDRESS_MODES := [16]C6x_Address_Mode {
	0  = .Neg_Cst,
	1  = .Pos_Cst,
	2  = .None,
	3  = .None,
	4  = .Neg_Reg,
	5  = .Pos_Reg,
	6  = .None,
	7  = .None,
	8  = .Predec_Cst,
	9  = .Preinc_Cst,
	10 = .Postdec_Cst,
	11 = .Postinc_Cst,
	12 = .Predec_Reg,
	13 = .Preinc_Reg,
	14 = .Postdec_Reg,
	15 = .Postinc_Reg,
}

@(private = "file")
decode_load_store :: proc "contextless" (architecture: ^C6x_Architecture, insn: ^C6x_Instruction) -> bool {
	word := C6x_Word(insn.word)
	mode := ADDRESS_MODES[bits(word, 12, 9)]
	if is_nonconditional(word) || mode == .None {
		return false
	}
	is_wide := bit(word, 8)
	id := is_wide ? WIDE_MEMORY_OPERATIONS[bits(word, 6, 4)] : MEMORY_OPERATIONS[bits(word, 6, 4)]
	is_pair := is_wide && id != .Ldnw && id != .Stnw
	if is_wide {
		if id == .Invalid {
			return false
		}
		// LDDW and STDW name an aligned pair, and C67x has LDDW alone of them
		if (id == .Lddw || id == .Stdw) && word.destination & 1 != 0 {
			return false
		}
		if !c6x_has(architecture, .Simd) && !(id == .Lddw && c6x_has(architecture, .Fp)) {
			return false
		}
	}
	base_side := bit(word, 7) ? C6x_Side.B : .A
	memory := C6x_Memory_Operand {
		mode      = mode,
		base      = word.source2,
		base_side = base_side,
		// brackets scale the offset by the access size; LDNDW and STNDW take bit 23 as
		// sc, which can leave it a byte offset, their pair living in bits 27:24
		scaled    = (id != .Ldndw && id != .Stndw) || word.destination & 1 != 0,
	}
	if c6x_is_register_offset(mode) {
		memory.off_reg = word.source1
	} else {
		memory.off_cst = u32(word.source1)
	}
	register := c6x_registers(is_pair ? .Regpair : .Reg, c6x_side_of(word), word.destination)
	register.v.reg.odd = false
	c6x_set_name(insn, id, is_store(id) ? OP_TYPE_STORE : OP_TYPE_LOAD)
	c6x_set_unit(insn, .D, base_side)
	c6x_set_memory_operands(insn, is_store(id), register, memory)
	return true
}

// Loads and stores at *+B14/B15[ucst15] (SPRU733 LDW 15-bit offset), and the address
// arithmetic B14/B15 + ucst15 -> dst, which reuses the slots of the stores of the same
// width with the otherwise reserved nonconditional predicate.
@(private = "file")
decode_long_offset :: proc "contextless" (architecture: ^C6x_Architecture, insn: ^C6x_Instruction) -> bool {
	word := C6x_Word(insn.word)
	id := MEMORY_OPERATIONS[bits(word, 6, 4)]
	base: u8 = bit(word, 7) ? 15 : 14
	offset := bits(word, 22, 8)
	register := c6x_register(c6x_side_of(word), word.destination)
	if !is_nonconditional(word) {
		c6x_set_name(insn, id, is_store(id) ? OP_TYPE_STORE : OP_TYPE_LOAD)
		c6x_set_unit(insn, .D, .B)
		memory := C6x_Memory_Operand {
			mode      = .Pos_Cst,
			base      = base,
			base_side = .B,
			off_cst   = offset,
			scaled    = true,
		}
		c6x_set_memory_operands(insn, is_store(id), register, memory)
		return true
	}
	if !c6x_has(architecture, .Simd) { // SPRU732J ADDAB, ADDAH, ADDAW
		return false
	}
	#partial switch id {
	case .Stb:
		id = .Addab
	case .Sth:
		id = .Addah
	case .Stw:
		id = .Addaw
	case:
		return false
	}
	c6x_set_name(insn, id, OP_TYPE_ADD)
	// a destination on the A side reads the base across
	c6x_set_unit(insn, .D, c6x_side_of(word), c6x_side_of(word) == .A)
	c6x_set_operands(insn, c6x_register(.B, base), c6x_immediate(i64(offset), decimal = true), register)
	return true
}

// MVK of a scst5 on .L and .D
@(private = "file")
decode_short_move :: proc "contextless" (insn: ^C6x_Instruction, unit: C6x_Unit, constant: u8) {
	word := C6x_Word(insn.word)
	c6x_set_name(insn, .Mvk, OP_TYPE_MOV)
	c6x_set_unit(insn, unit, c6x_side_of(word))
	value := c6x_immediate(c6x_sign_extend(u32(constant), 5), decimal = true)
	c6x_set_operands(insn, value, c6x_register(c6x_side_of(word), word.destination))
}

@(private = "file")
decode_l :: proc "contextless" (architecture: ^C6x_Architecture, insn: ^C6x_Instruction) -> bool {
	OP_UNARY :: 0x1a // ABS, whose src1 field selects one of a group
	UNARY_ABS :: 0
	UNARY_MVK :: 5
	word := C6x_Word(insn.word)
	op := bits(word, 11, 5)
	if is_nonconditional(word) {
		return decode_with(architecture, insn, .L, c6x_l_nonconditional_rows[:], op)
	}
	if decode_with(architecture, insn, .S, c6x_s_fp_rows[:], op) {
		return true
	}
	if op == OP_UNARY && word.source1 != UNARY_ABS {
		if word.source1 == UNARY_MVK && c6x_has(architecture, .Simd) {
			decode_short_move(insn, .L, word.source2)
			return true
		}
		return decode_with(architecture, insn, .L, c6x_l_unary_rows[:], u32(word.source1))
	}
	row := find_row(architecture, c6x_l_rows[:], op)
	if row == nil {
		return false
	}
	// C62x and C67x compare against a ucst4: with the most significant bit of the
	// field set the result is invalid (SPRU732J CMPGTU, CMPLTU)
	if (row.id == .Cmpgtu || row.id == .Cmpltu) &&
	   row.source1 == .Unsigned &&
	   word.source1 >= 16 &&
	   !c6x_has(architecture, .Simd) {
		return false
	}
	decode_row(insn, .L, row)
	rename_idiom(insn)
	return true
}

// EXTU, EXT, SET and CLR of a field bounded by two constants
@(private = "file")
decode_field :: proc "contextless" (insn: ^C6x_Instruction) -> bool {
	word := C6x_Word(insn.word)
	if is_nonconditional(word) {
		return false
	}
	switch bits(word, 7, 6) {
	case 0:
		c6x_set_name(insn, .Extu, OP_TYPE_SHR)
	case 1:
		c6x_set_name(insn, .Ext, OP_TYPE_SHR)
	case 2:
		c6x_set_name(insn, .Set, OP_TYPE_OR)
	case 3:
		c6x_set_name(insn, .Clr, OP_TYPE_AND)
	}
	c6x_set_unit(insn, .S, c6x_side_of(word))
	c6x_set_operands(
		insn,
		c6x_register(c6x_side_of(word), word.source2),
		c6x_immediate(i64(word.source1), decimal = true),
		c6x_immediate(i64(bits(word, 12, 8)), decimal = true),
		c6x_register(c6x_side_of(word), word.destination),
	)
	return true
}

// The extended formats of .M, .D and .S (C64x+), bits 5:2 == 1100, by bits 11:10
@(private = "file")
decode_extended :: proc "contextless" (architecture: ^C6x_Architecture, insn: ^C6x_Instruction) -> bool {
	M_UNARY :: 3
	word := C6x_Word(insn.word)
	if !c6x_has(architecture, .Simd) {
		return false
	}
	op := bits(word, 9, 6)
	switch bits(word, 11, 10) {
	case 2:
		return !is_nonconditional(word) && decode_named_with(architecture, insn, .D, c6x_d_extended_rows[:], op)
	case 3:
		if is_nonconditional(word) {
			return decode_with(architecture, insn, .S, c6x_s_extended_nonconditional_rows[:], op)
		}
		return decode_with(architecture, insn, .S, c6x_s_extended_rows[:], op)
	}
	op = bits(word, 11, 6)
	if is_nonconditional(word) {
		return decode_with(architecture, insn, .M, c6x_m_complex_rows[:], op)
	}
	if op == M_UNARY {
		return decode_with(architecture, insn, .M, c6x_m_unary_rows[:], u32(word.source1))
	}
	return decode_with(architecture, insn, .M, c6x_m_extended_rows[:], op)
}

@(private = "file")
decode_d :: proc "contextless" (architecture: ^C6x_Architecture, insn: ^C6x_Instruction) -> bool {
	OP_MVK :: 0
	word := C6x_Word(insn.word)
	if is_nonconditional(word) {
		return false
	}
	op := bits(word, 12, 7)
	if op == OP_MVK && c6x_has(architecture, .Simd) {
		decode_short_move(insn, .D, word.source1)
		return true
	}
	return decode_named_with(architecture, insn, .D, c6x_d_rows[:], op)
}

// Control registers by crlo (SPRUFE8B Table 3-27). Two of them name a different
// register per direction.
@(private = "file")
control_register :: proc "contextless" (crlo: u8, direction: Control_Direction) -> cstring {
	switch crlo {
	case 0:
		return "amr"
	case 1:
		return "csr"
	case 2:
		return direction == .Read ? "ifr" : "isr"
	case 3:
		return "icr"
	case 4:
		return "ier"
	case 5:
		return "istp"
	case 6:
		return "irp"
	case 7:
		return "nrp"
	case 10:
		return "tscl"
	case 11:
		return "tsch"
	case 13:
		return "ilc"
	case 14:
		return "rilc"
	case 15:
		return "rep"
	case 16:
		return "pce1"
	case 17:
		return "dnum"
	case 18:
		return "fadcr"
	case 19:
		return "faucr"
	case 20:
		return "fmcr"
	case 21:
		return "ssr"
	case 22:
		return "gplya"
	case 23:
		return "gplyb"
	case 24:
		return "gfpgfr"
	case 25:
		return "dier"
	case 26:
		return "tsr"
	case 27:
		return "itsr"
	case 28:
		return "ntsr"
	case 29:
		return direction == .Read ? "efr" : "ecr"
	case 31:
		return "ierr"
	}
	return nil
}

@(private = "file")
CRLO_PCE1 :: 16

// Whether the CPU has the control register: the C62x set, the floating-point
// configuration registers of C67x and C674x, GFPGFR from C64x on and the rest from
// C64x+ on, which C64x shares a description with.
@(private = "file")
has_control_register :: proc "contextless" (architecture: ^C6x_Architecture, crlo: u8) -> bool {
	switch crlo {
	case 0 ..< 8, CRLO_PCE1:
		return true
	case 18, 19, 20:
		return c6x_has(architecture, .Fp)
	}
	return c6x_has(architecture, .Simd)
}

// MVC between a control register and a general one (.S2 only)
@(private = "file")
decode_control_move :: proc "contextless" (architecture: ^C6x_Architecture, insn: ^C6x_Instruction) -> bool {
	word := C6x_Word(insn.word)
	reads := bit(word, 6)
	crlo := reads ? word.source2 : word.destination
	// crhi is 00000, any 0xxxx for the registers at crlo 0-7 and 10000 for PCE1
	// (SPRUFE8B Table 3-27); the others reach emulation registers
	crhi := word.source1
	is_plain := crhi == 0 || (crlo < 8 && crhi < 16) || (crlo == CRLO_PCE1 && crhi == 16)
	if !is_plain || !has_control_register(architecture, crlo) || c6x_side_of(word) == .A {
		return false
	}
	name := control_register(crlo, reads ? .Read : .Write)
	if name == nil {
		return false
	}
	c6x_set_name(insn, .Mvc, OP_TYPE_MOV)
	if reads {
		c6x_set_unit(insn, .S, .B)
		c6x_set_operands(insn, c6x_control_register(name), c6x_register(.B, word.destination))
	} else {
		c6x_set_unit(insn, .S, .B, word.cross)
		c6x_set_operands(insn, c6x_register(word.cross ? .A : .B, word.source2), c6x_control_register(name))
	}
	return true
}

// B and BNOP to the address in a register (.S2 only)
@(private = "file")
decode_register_branch :: proc "contextless" (insn: ^C6x_Instruction) {
	word := C6x_Word(insn.word)
	c6x_set_unit(insn, .S, .B, word.cross)
	target := c6x_register(word.cross ? .A : .B, word.source2)
	// a dst field of 1 with bits 17:16 clear marks BNOP (SPRUFE8B Figure F-11), whose
	// src1 counts the NOPs; dis6x reads any other word as B
	if word.destination == 1 && word.source1 < 8 {
		c6x_set_name(insn, .Bnop, OP_TYPE_RJMP)
		c6x_set_operands(insn, target, c6x_immediate(i64(word.source1)))
	} else {
		c6x_set_name(insn, .B, OP_TYPE_RJMP)
		c6x_set_operands(insn, target)
	}
}

// .S with one or two sources, by bits 11:6
@(private = "file")
decode_s :: proc "contextless" (architecture: ^C6x_Architecture, insn: ^C6x_Instruction) -> bool {
	OP_BDEC :: 0x00 // and BPOS
	OP_B_INTERRUPT :: 0x03
	OP_BNOP :: 0x04
	OP_ADDKPC :: 0x05
	OP_B :: 0x0d
	OP_MVC_WRITE :: 0x0e
	OP_MVC_READ :: 0x0f
	OP_UNARY :: 0x3c
	CRLO_IRP :: 6
	CRLO_NRP :: 7
	word := C6x_Word(insn.word)
	op := bits(word, 11, 6)
	if is_nonconditional(word) {
		return decode_with(architecture, insn, .S, c6x_s_nonconditional_rows[:], op)
	}
	has_simd := c6x_has(architecture, .Simd)
	nop_cycles := i64(bits(word, 15, 13))
	destination := c6x_register(c6x_side_of(word), word.destination)
	switch op {
	case OP_UNARY:
		return decode_with(architecture, insn, .S, c6x_s_unary_rows[:], u32(word.source1))
	case OP_B:
		if c6x_side_of(word) == .A {
			return false
		}
		decode_register_branch(insn)
		return true
	case OP_B_INTERRUPT:
		if c6x_side_of(word) == .A || word.cross || (word.source2 != CRLO_IRP && word.source2 != CRLO_NRP) {
			return false
		}
		c6x_set_name(insn, .B, OP_TYPE_RJMP)
		c6x_set_unit(insn, .S, .B)
		c6x_set_operands(insn, c6x_control_register(control_register(word.source2, .Read)))
		return true
	case OP_MVC_WRITE, OP_MVC_READ:
		return decode_control_move(architecture, insn)
	case OP_BNOP:
		if word.cross {
			return false
		}
		if has_simd {
			c6x_set_name(insn, .Bnop, OP_TYPE_JMP)
			c6x_set_unit(insn, .S, c6x_side_of(word))
			// Half-word scaled inside a compact packet so that the branch can reach
			// 16-bit code, word scaled elsewhere. The plain B stays word scaled in a
			// compact packet; dis6x scales only this one.
			target := c6x_sign_extend(bits(word, 27, 16), 12) * (insn.compact_packet ? 2 : 4)
			c6x_set_operands(insn, c6x_displacement(target), c6x_immediate(nop_cycles))
			return true
		}
	case OP_ADDKPC:
		if word.cross {
			return false
		}
		if has_simd {
			c6x_set_name(insn, .Addkpc, OP_TYPE_ADD)
			c6x_set_unit(insn, .S, c6x_side_of(word))
			address := c6x_displacement(c6x_sign_extend(bits(word, 22, 16), 7) * 4)
			c6x_set_operands(insn, address, destination, c6x_immediate(nop_cycles, decimal = true))
			return true
		}
	case OP_BDEC:
		if has_simd {
			// branches while the register is not negative; BDEC decrements it too
			c6x_set_name(insn, word.cross ? .Bdec : .Bpos, OP_TYPE_CJMP)
			c6x_set_unit(insn, .S, c6x_side_of(word))
			target := c6x_displacement(c6x_sign_extend(bits(word, 22, 13), 10) * 4)
			c6x_set_operands(insn, target, destination)
			return true
		}
	}
	is_odd := word.source1 & 1 != 0
	if is_odd && decode_with(architecture, insn, .S, c6x_s_long_rows[:], op) {
		return true
	}
	row := find_row(architecture, c6x_s_rows[:], op)
	// RCPDP and RSQRDP are unary; dis6x reads another form, or none, into an odd src1
	if row == nil || (is_odd && (row.id == .Rcpdp || row.id == .Rsqrdp)) {
		return false
	}
	decode_row(insn, .S, row)
	rename_idiom(insn)
	return true
}

// B with a displacement of 21 bits. With the nonconditional predicate it is CALLP
// (C64x+), which leaves the return address in A3 or B3.
@(private = "file")
decode_branch :: proc "contextless" (architecture: ^C6x_Architecture, insn: ^C6x_Instruction) -> bool {
	word := C6x_Word(insn.word)
	c6x_set_unit(insn, .S, c6x_side_of(word))
	target := c6x_displacement(c6x_sign_extend(bits(word, 27, 7), 21) * 4)
	if is_nonconditional(word) {
		c6x_set_name(insn, .Callp, OP_TYPE_CALL)
		c6x_set_operands(insn, target, c6x_register(c6x_side_of(word), 3))
		return c6x_has(architecture, .Simd)
	}
	c6x_set_name(insn, .B, OP_TYPE_JMP)
	c6x_set_operands(insn, target)
	return true
}

// ADDK, MVK and MVKH: a constant of 16 bits
@(private = "file")
decode_long_constant :: proc "contextless" (insn: ^C6x_Instruction, id: C6x_Instruction_Id) -> bool {
	word := C6x_Word(insn.word)
	if is_nonconditional(word) {
		return false
	}
	field := bits(word, 22, 7)
	c6x_set_name(insn, id, id == .Addk ? OP_TYPE_ADD : OP_TYPE_MOV)
	c6x_set_unit(insn, .S, c6x_side_of(word))
	value := id == .Mvkh ? i64(field) : c6x_sign_extend(field, 16)
	c6x_set_operands(insn, c6x_immediate(value), c6x_register(c6x_side_of(word), word.destination))
	return true
}

// Decode an instruction of a functional unit, or fail if the word is reserved.
c6x_decode_unit :: proc "contextless" (architecture: ^C6x_Architecture, insn: ^C6x_Instruction) -> bool {
	word := C6x_Word(insn.word)
	switch bits(word, 3, 2) {
	case 1:
		return decode_load_store(architecture, insn)
	case 3:
		return decode_long_offset(architecture, insn)
	}
	if bits(word, 4, 2) == 0b110 {
		return decode_l(architecture, insn)
	}
	switch bits(word, 5, 2) {
	case 0b0010:
		return decode_field(insn)
	case 0b1000:
		return decode_s(architecture, insn)
	case 0b1010:
		return decode_long_constant(insn, bit(word, 6) ? .Mvkh : .Mvk)
	case 0b1100:
		return decode_extended(architecture, insn)
	}
	switch bits(word, 6, 2) {
	case 0b00000:
		op := bits(word, 11, 7)
		if is_nonconditional(word) {
			return decode_with(architecture, insn, .M, c6x_m_wide_rows[:], op)
		}
		return decode_with(architecture, insn, .M, c6x_m_rows[:], op)
	case 0b00100:
		return decode_branch(architecture, insn)
	case 0b10000:
		return decode_d(architecture, insn)
	case 0b10100:
		return decode_long_constant(insn, .Addk)
	}
	return false
}

@(private = "file")
Extra_Operand :: enum {
	None,
	Interval, // the iteration interval of a loop, minus one
	Stage_Cycle, // where the epilog of a loop lets the code after it start
	Units, // the units which SPMASK masks
}

// Decode the formats without a functional unit: NOP and IDLE, the loop buffer, and
// the control of interrupts and exceptions. They spend on opcode the bits every other
// format spends on the predicate, and all bits which they do not use must be zero.
c6x_decode_without_unit :: proc "contextless" (architecture: ^C6x_Architecture, insn: ^C6x_Instruction) -> bool {
	IDLE_COUNT :: 16 // a delay of 16 cycles is no NOP, but IDLE
	word := C6x_Word(insn.word)
	word.parallel = false
	count := i64(bits(word, 16, 13)) + 1
	rest := word
	rest.source1 &= 0x10
	if u32(rest) == 0 {
		if count == IDLE_COUNT {
			c6x_set_name(insn, .Idle, OP_TYPE_NOP)
			return true
		}
		c6x_set_name(insn, .Nop, OP_TYPE_NOP)
		if count > 1 {
			c6x_set_operands(insn, c6x_immediate(count))
		}
		return true
	}
	if !c6x_has(architecture, .Simd) {
		return false
	}
	// SPRUFE8B Figure H-1; the 0001 at bits 31:28 is opcode, not a predicate
	if u32(rest) == 1 << 28 {
		switch bits(word, 16, 13) {
		case 0:
			c6x_set_name(insn, .Swe, OP_TYPE_SWI)
		case 1:
			c6x_set_name(insn, .Swenr, OP_TYPE_SWI)
		case 2:
			c6x_set_name(insn, .Dint, OP_TYPE_NULL)
		case 3:
			c6x_set_name(insn, .Rint, OP_TYPE_NULL)
		case 4:
			if !c6x_has(architecture, .C66x) {
				return false
			}
			c6x_set_name(insn, .Mfence, OP_TYPE_SYNC)
		case:
			return false
		}
		insn.creg = 0
		insn.z = false
		return true
	}
	id: C6x_Instruction_Id
	extra: Extra_Operand
	switch word.source1 {
	case 24:
		id, extra = .Spmask, .Units
	case 25:
		id, extra = .Spmaskr, .Units
	case 26:
		id, extra = .Spkernel, .Stage_Cycle
	case 27:
		id, extra = .Spkernelr, .None
	case 28:
		id, extra = .Sploop, .Interval
	case 29:
		id, extra = .Sploopd, .Interval
	case 31:
		id, extra = .Sploopw, .Interval
	case:
		return false
	}
	rest = word
	rest.source1 = 0
	operand: C6x_Operand
	switch extra {
	case .Interval:
		// the only ones with a predicate, where creg 0 with z set is reserved
		if is_nonconditional(word) {
			return false
		}
		operand = c6x_immediate(i64(word.destination) + 1)
		rest.destination = 0
		rest.predicate = 0
		rest.negated = false
	case .Stage_Cycle:
		operand = c6x_immediate(i64(bits(word, 27, 22)))
		rest = C6x_Word(u32(rest) &~ (0x3f << 22))
	case .Units:
		operand = c6x_unit_mask(u8(bits(word, 25, 18)))
		rest = C6x_Word(u32(rest) &~ (0xff << 18))
	case .None:
	}
	if u32(rest) != 0 {
		return false
	}
	c6x_set_name(insn, id, OP_TYPE_NULL)
	if extra != .None {
		c6x_set_operands(insn, operand)
	}
	return true
}
