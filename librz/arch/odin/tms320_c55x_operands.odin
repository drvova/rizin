// SPDX-FileCopyrightText: 2014 Ilya V. Matveychikov <i.matveychikov@milabs.ru>
// SPDX-FileCopyrightText: 2014 montekki <fedor.sakharov@gmail.com>
// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The extractors for the operands of the C55x. `lo`, `width` and `param` are the
// members of the slot in the instruction table, their meaning is stated where it
// is not the position, the size and nothing.
package rz_arch

// How a register appears in an operand, for `param`.
C55x_Register_Option :: enum u8 {
	// Not shown if it is the operand before
	Elided,
	// dbl()
	Double,
	// The bits 31 to 16
	High,
	// The count of a shift of the operand before
	Shift_Count,
	// uns()
	Unsigned,
}
C55x_Register_Options :: bit_set[C55x_Register_Option;u8]
C55X_REGISTER_ELIDED :: 1 << u8(C55x_Register_Option.Elided)
C55X_REGISTER_DOUBLE :: 1 << u8(C55x_Register_Option.Double)
C55X_REGISTER_HIGH :: 1 << u8(C55x_Register_Option.High)
C55X_REGISTER_SHIFT_COUNT :: 1 << u8(C55x_Register_Option.Shift_Count)
C55X_REGISTER_UNSIGNED :: 1 << u8(C55x_Register_Option.Unsigned)

// How a memory operand is used, for `param`.
C55x_Memory_Option :: enum u8 {
	// << #16
	High,
	// << Tx with the number of the register in the bits 2 and 3
	Shift_By_Register,
	// rnd() if the bit 6 is set
	Round,
	// uns()
	Unsigned,
	// uns() if the bit 0 is set
	Unsigned_Bit,
	// dbl()
	Double,
	// dual()
	Dual,
}
C55x_Memory_Options :: bit_set[C55x_Memory_Option;u8]
C55X_MEMORY_HIGH :: 1 << u8(C55x_Memory_Option.High)
C55X_MEMORY_SHIFT_BY_REGISTER :: 1 << u8(C55x_Memory_Option.Shift_By_Register)
C55X_MEMORY_ROUND :: 1 << u8(C55x_Memory_Option.Round)
C55X_MEMORY_UNSIGNED :: 1 << u8(C55x_Memory_Option.Unsigned)
C55X_MEMORY_UNSIGNED_BIT :: 1 << u8(C55x_Memory_Option.Unsigned_Bit)
C55X_MEMORY_DOUBLE :: 1 << u8(C55x_Memory_Option.Double)
C55X_MEMORY_DUAL :: 1 << u8(C55x_Memory_Option.Dual)

// The fields that select a register for the control of the processor, for
// `param` of c55x_x_control. They have different orders.
C55x_Control_Field :: enum u8 {
	Move_Source,
	Move_Destination,
	Constant_16,
	Constant_12,
	Load_A,
	Load_B,
}

@(private = "file")
T0 :: C55_Register{cls = .T, num = 0}
@(private = "file")
T1 :: C55_Register{cls = .T, num = 1}
@(private = "file")
STACK_POINTER :: C55_Register{cls = .Sp}
@(private = "file")
COEFFICIENT_POINTER :: C55_Register{cls = .Cdp}

@(private = "file")
Mode :: struct {
	mode:  C55_Address_Mode,
	index: C55_Register,
}

// The modes of Smem. Mode 8 does not use the register, see set_memory().
@(rodata, private = "file")
SINGLE_MODES := [16]Mode {
	0 = {mode = .Indirect},
	1 = {mode = .Postinc},
	2 = {mode = .Postdec},
	3 = {.Postadd, T0},
	4 = {.Postsub, T0},
	5 = {.Idxreg, T0},
	6 = {mode = .Const_Idx},
	7 = {mode = .Const_Idx_Pre},
	8 = {},
	9 = {.Postadd, T1},
	10 = {.Postsub, T1},
	11 = {.Idxreg, T1},
	12 = {mode = .Preinc},
	13 = {mode = .Predec},
	14 = {.Bitrev, T0},
	15 = {.Bitrev_Sub, T0},
}

// The modes of Xmem and Ymem
@(rodata, private = "file")
DUAL_MODES := [8]Mode{{mode = .Indirect}, {mode = .Postinc}, {mode = .Postdec}, {.Postadd, T0}, {.Postadd, T1}, {.Postsub, T0}, {.Postsub, T1}, {.Idxreg, T0}}

// The modes of Cmem
@(rodata, private = "file")
COEFFICIENT_MODES := [4]Mode{{mode = .Indirect}, {mode = .Postinc}, {mode = .Postdec}, {.Postadd, T0}}

// None of the fields can select CARRY, so that this is a reserved value.
@(private = "file")
RESERVED :: C55x_Special.Carry

@(rodata, private = "file")
CONTROL_REGISTERS := [C55x_Control_Field][16]C55x_Special {
	.Move_Source = #partial {8 = .Sp, 9 = .Ssp, 10 = .Cdp, 12 = .Brc0, 13 = .Brc1, 14 = .Rptc},
	.Move_Destination = #partial {8 = .Sp, 9 = .Ssp, 10 = .Cdp, 12 = .Csr, 13 = .Brc1, 14 = .Brc0},
	.Constant_16 = #partial {0 = .Dp, 1 = .Ssp, 2 = .Cdp, 3 = .Bsa01, 4 = .Bsa23, 5 = .Bsa45, 6 = .Bsa67, 7 = .Bsac, 8 = .Sp},
	.Constant_12 = #partial {0 = .Dph, 3 = .Pdp, 4 = .Bk03, 5 = .Bk47, 6 = .Bkc, 8 = .Csr, 9 = .Brc0, 10 = .Brc1},
	.Load_A = #partial {
		0 = .Dp,
		1 = .Cdp,
		2 = .Bsa01,
		3 = .Bsa23,
		4 = .Bsa45,
		5 = .Bsa67,
		6 = .Bsac,
		7 = .Sp,
		8 = .Ssp,
		9 = .Bk03,
		10 = .Bk47,
		11 = .Bkc,
		12 = .Dph,
		15 = .Pdp,
	},
	.Load_B = #partial {0 = .Csr, 1 = .Brc0, 2 = .Brc1, 3 = .Trn0, 4 = .Trn1},
}

@(rodata, private = "file")
RELATIONS := [4]C55_Relation{.Eq, .Lt, .Ge, .Ne}

// ACx, Tx or ARx
@(private = "file")
general_register :: proc "contextless" (number: u8) -> C55_Register {
	switch number {
	case 0 ..< 4:
		return {cls = .Ac, num = number}
	case 4 ..< 8:
		return {cls = .T, num = number - 4}
	}
	return {cls = .Ar, num = number - 8}
}

// The accumulators and temporary registers are the same as in the other field.
@(private = "file")
address_register :: proc "contextless" (number: u8) -> C55_Register {
	return {cls = .Xar, num = number - 8} if number >= 8 else general_register(number)
}

@(private = "file")
extended_register :: proc "contextless" (number: u8) -> C55_Register {
	switch number {
	case 0 ..< 4:
		return {cls = .Ac, num = number}
	case 4 ..< 8:
		return {cls = .Special, num = u8(C55x_Special.Xsp) + number - 4}
	}
	return {cls = .Xar, num = number - 8}
}

@(private = "file")
set_register :: proc "contextless" (family: ^C55_Family, out: ^C55_Operand, register: C55_Register, options: C55x_Register_Options) {
	register := register
	if .High in options {
		register.sub = .Hi
	}
	c55_set_register(family, out, register)
	out.elide_if_eq_prev = .Elided in options
	out.dbl = .Double in options
	out.shl_join = .Shift_Count in options
	out.uns = .Unsigned in options
}

// `param` has the options of the register.
c55x_x_general :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	set_register(family, out, general_register(c55_field(bits, definition)), transmute(C55x_Register_Options)definition.param)
}

c55x_x_address :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	c55_set_register(family, out, address_register(c55_field(bits, definition)))
}

c55x_x_extended :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	c55_set_register(family, out, extended_register(c55_field(bits, definition)))
}

// `param` has the options of the register.
c55x_x_accumulator :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	set_register(family, out, {cls = .Ac, num = c55_field(bits, definition)}, transmute(C55x_Register_Options)definition.param)
}

// `param` has the options of the register.
c55x_x_temporary :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	set_register(family, out, {cls = .T, num = c55_field(bits, definition)}, transmute(C55x_Register_Options)definition.param)
}

// Two fields of the same size select the same register. `param` is the position
// of the other one.
@(private = "file")
is_repeated :: proc "contextless" (bits: u64, definition: ^C55_Operand_Definition) -> bool {
	other := definition^
	other.lo = definition.param
	return c55_field(bits, definition) == c55_field(bits, &other)
}

// The accumulator is only an operand if it is another one than the accumulator
// at the position `param`.
c55x_x_other_accumulator :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	if !is_repeated(bits, definition) {
		c55_set_register(family, out, {cls = .Ac, num = c55_field(bits, definition)})
	}
}

// The accumulator has to be another one than the accumulator at the position
// `param`, the same one is the code of a different operand.
c55x_x_distinct_accumulator :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	if is_repeated(bits, definition) {
		out.kind = .Invalid
		return
	}
	c55_set_register(family, out, {cls = .Ac, num = c55_field(bits, definition)})
}

// The register is only an operand if it is another one than the register at the
// position `param`.
c55x_x_other_general :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	if !is_repeated(bits, definition) {
		c55_set_register(family, out, general_register(c55_field(bits, definition)))
	}
}

c55x_x_stack_pointer :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	c55_set_register(family, out, STACK_POINTER)
}

// `param` is the first C55x_Special that the field selects.
c55x_x_special :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	c55_set_register(family, out, {cls = .Special, num = definition.param + c55_field(bits, definition)})
}

// `param` is the C55x_Control_Field.
c55x_x_control :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	special := CONTROL_REGISTERS[C55x_Control_Field(definition.param)][c55_field(bits, definition)]
	if special == RESERVED {
		out.kind = .Invalid
		return
	}
	c55_set_register(family, out, {cls = .Special, num = u8(special)})
}

// The constant for the register which the four bits below it select. The bits
// that the register does not have are ignored.
c55x_x_control_constant :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	special := CONTROL_REGISTERS[.Constant_12][bits >> (definition.lo - 4) & 0xf]
	if special == RESERVED {
		out.kind = .Invalid
		return
	}
	info := c55_register_info(family, {cls = .Special, num = u8(special)})
	out.kind = .Imm
	out.width = min(definition.width, info.width if info != nil else 16)
	out.imm = bits >> definition.lo & (1 << out.width - 1)
}

c55x_x_status :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	number := c55_field(bits, definition)
	if number > 3 {
		out.kind = .Invalid
		return
	}
	c55_set_register(family, out, {cls = .St, num = number})
}

// The fixed register TC1 or TC2 with the number `param`
c55x_x_test_register :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	c55_set_register(family, out, {cls = .Tc, num = definition.param})
}

@(private = "file")
Pair :: struct {
	first, second: C55_Register,
}

@(rodata, private = "file")
SWAPS := [16]Pair {
	0 = {{cls = .Ac, num = 0}, {cls = .Ac, num = 2}},
	1 = {{cls = .Ac, num = 1}, {cls = .Ac, num = 3}},
	2 = {},
	3 = {},
	4 = {{cls = .T, num = 0}, {cls = .T, num = 2}},
	5 = {{cls = .T, num = 1}, {cls = .T, num = 3}},
	6 = {},
	7 = {},
	8 = {{cls = .Ar, num = 0}, {cls = .Ar, num = 2}},
	9 = {{cls = .Ar, num = 1}, {cls = .Ar, num = 3}},
	10 = {},
	11 = {},
	12 = {{cls = .Ar, num = 4}, {cls = .T, num = 0}},
	13 = {{cls = .Ar, num = 5}, {cls = .T, num = 1}},
	14 = {{cls = .Ar, num = 6}, {cls = .T, num = 2}},
	15 = {{cls = .Ar, num = 7}, {cls = .T, num = 3}},
}

// One register of an exchange, `param` is 1 for the second. Bit 4 selects pairs
// of registers and bit 5 groups of four, which start with an even register.
c55x_x_swapped :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	selector := c55_field(bits, definition)
	pairs := c55_bit(bits, 4)
	groups := c55_bit(bits, 5)
	swap := SWAPS[selector]
	valid := swap.first.cls != .None
	switch {
	case pairs && groups && selector == 8:
		// swap ar0, ar1
		swap = {{cls = .Ar, num = 0}, {cls = .Ar, num = 1}}
	case groups:
		valid &&= selector == 12
	case pairs:
		valid &&= selector & 1 == 0
	}
	if !valid {
		out.kind = .Invalid
		return
	}
	c55_set_register(family, out, swap.second if definition.param != 0 else swap.first)
}

// The four bits at the end are the count of a shift to the left.
c55x_x_shifted_constant :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	c55_x_imm(family, bits, definition, out)
	out.sh_left = true
	out.shamt = i8(bits & 0xf)
	out.shamt_hex = true
}

// A shift by one bit to the left if the bit has the value `param`, else to the
// right
c55x_x_single_shift :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	out.kind = .Imm
	out.imm = 1 if u8(c55_bit(bits, definition.lo)) == definition.param else max(u64)
	out.width = 6
	out.imm_signed = true
	out.hash_dec = true
}

// The distance of a branch is never negative here.
c55x_x_near_target :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	out.kind = .Imm
	out.imm = u64(c55_field(bits, definition))
	out.width = definition.width
	out.reltarget = true
	out.reltarget_unsigned = true
}

// The address of the bit is not decoded.
c55x_x_bit_address :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	out.kind = .Imm
	out.raw = "Baddr"
}

// A register compared with zero or a status bit
c55x_x_condition :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	field := c55_field(bits, definition)
	if relation := field >> 4; relation <= u8(C55_Relation.Ge) {
		out.kind = .Cond
		out.reg = general_register(field & 0xf)
		out.relop = C55_Relation(relation)
		return
	}
	flag := field - 0x60
	switch flag {
	case 7, 12 ..= 15, 23:
		out.kind = .Invalid
	case:
		c55_set_flag_operand(out, flag)
	}
}

// A register compared with a constant of eight bits
c55x_x_constant_condition :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	field := bits >> definition.lo
	if c55_bit(field, 8) {
		out.kind = .Invalid
		return
	}
	out.kind = .Cond
	out.reg = general_register(u8(field >> 12 & 0xf))
	out.relop = RELATIONS[field >> 10 & 3]
	out.imm = field & 0xff
	out.width = 8
	out.cmp_imm = true
}

// Two registers compared with each other
c55x_x_register_condition :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	out.kind = .Cond
	out.cmp_to_reg = true
	out.relop = RELATIONS[bits >> 10 & 3]
	out.reg = general_register(u8(bits >> 12 & 0xf))
	out.index = general_register(u8(bits >> 4 & 0xf))
}

@(private = "file")
set_mode :: proc "contextless" (out: ^C55_Operand, mode: Mode) {
	out.amode = mode.mode
	out.index = mode.index
}

// Smem or Lmem: a register with its mode, or an offset of the stack pointer if
// the lowest bit is not set.
@(private = "file")
set_memory :: proc "contextless" (out: ^C55_Operand, code: u8) {
	out.kind = .Mem
	out.access = 16
	if code & 1 == 0 {
		out.amode = .Indexed
		out.reg = STACK_POINTER
		out.disp = i32(code >> 1)
		return
	}
	register := code >> 5
	mode := code >> 1 & 0xf
	out.reg = {cls = .Ar, num = register}
	if mode != 8 {
		set_mode(out, SINGLE_MODES[mode])
		return
	}
	switch register {
	case 0, 2:
		out.amode = .Abs16
	case 1:
		out.amode = .Absolute
		out.abs_addr = C55_ABSOLUTE_EXTENSION
	case:
		out.reg = COEFFICIENT_POINTER
		switch register {
		case 4:
			out.amode = .Postinc
		case 5:
			out.amode = .Postdec
		case 6:
			out.amode = .Const_Idx
		case 7:
			out.amode = .Const_Idx_Pre
		case:
			out.amode = .Indirect
		}
	}
}

// `param` has the C55x_Memory_Options.
c55x_x_memory :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	options := transmute(C55x_Memory_Options)definition.param
	set_memory(out, u8(bits >> definition.lo))
	if .High in options {
		out.sh_left = true
		out.shamt = 16
	}
	if .Shift_By_Register in options {
		out.sh_mem_reg = {cls = .T, num = u8(bits >> 2 & 3)}
		out.sh_mem_reg_set = true
	}
	out.mem_round = .Round in options && c55_bit(bits, 6)
	out.uns = .Unsigned in options || .Unsigned_Bit in options && c55_bit(bits, 0)
	out.dbl = .Double in options
	out.dual_wrap = .Dual in options
	if out.dbl || out.dual_wrap {
		out.access = 32
	}
}

// high_byte() if `param` is 1, low_byte() if it is 2
c55x_x_byte :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	set_memory(out, u8(bits >> definition.lo))
	out.byte_sel = definition.param
	out.uns = c55_bit(bits, 0)
}

// Xmem or Ymem: three bits for the register and three for the mode
@(private = "file")
set_dual_memory :: proc "contextless" (out: ^C55_Operand, code: u8, is_unsigned: bool) {
	out.kind = .Mem
	out.access = 16
	out.uns = is_unsigned
	out.reg = {cls = .Ar, num = code >> 3 & 7}
	set_mode(out, DUAL_MODES[code & 7])
}

// `param` is the position of the bit for uns(), zero if there is none.
c55x_x_dual_memory :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	set_dual_memory(out, c55_field(bits, definition), definition.param != 0 && c55_bit(bits, definition.param))
}

c55x_x_double_dual_memory :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	set_dual_memory(out, c55_field(bits, definition), false)
	out.dbl = true
	out.access = 32
}

// Cmem, which is always addressed with CDP
@(private = "file")
set_coefficient :: proc "contextless" (out: ^C55_Operand, mode: u8, is_unsigned: bool) {
	out.kind = .Mem
	out.access = 16
	out.uns = is_unsigned
	out.reg = COEFFICIENT_POINTER
	set_mode(out, COEFFICIENT_MODES[mode])
}

// uns() if `param` is not zero
c55x_x_coefficient :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	set_coefficient(out, c55_field(bits, definition), definition.param != 0)
}

// The operands of two multiplications with a common Cmem. If the first one is
// only `amar Xmem`, the operands 1 and 2 stay empty.
c55x_fill_dual :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Instruction_Definition, out: ^C55_Instruction) -> bool {
	xmem := u8(bits >> 18 & 0x3f)
	ymem := u8(bits >> 12 & 0x3f)
	coefficient := u8(bits >> 8 & 3)
	first_accumulator := C55_Register{cls = .Ac, num = u8(bits >> 2 & 3)}
	second_accumulator := C55_Register{cls = .Ac, num = u8(bits >> 4 & 3)}
	first_unsigned := c55_bit(bits, 7)
	second_unsigned := c55_bit(bits, 6)
	out.dual = true
	out.lop2 = definition.lop2
	out.amar1 = definition.amar1
	out.shift1 = definition.shift1
	out.shift2 = definition.shift2
	out.round = c55_bit(bits, 0)
	out.m40 = c55_bit(bits, 1)
	if definition.amar1 {
		// The fields of the first multiplication are the ones of the second.
		second_accumulator = first_accumulator
		second_unsigned = first_unsigned
		first_unsigned = false
	} else {
		set_coefficient(&out.ops[1], coefficient, first_unsigned)
		c55_set_register(family, &out.ops[2], first_accumulator)
	}
	set_dual_memory(&out.ops[0], xmem, first_unsigned)
	set_dual_memory(&out.ops[3], ymem, second_unsigned)
	set_coefficient(&out.ops[4], coefficient, second_unsigned)
	c55_set_register(family, &out.ops[5], second_accumulator)
	out.n_ops = 6
	return true
}
