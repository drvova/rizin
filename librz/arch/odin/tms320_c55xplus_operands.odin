// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The extractors for the operands of the C55x+. `lo`, `width` and `param` are
// the members of the slot in the instruction table, their meaning is stated
// where it is not the position, the size and nothing.
package rz_arch

// How a memory operand is used, for `param`.
C55xplus_Memory_Option :: enum u8 {
	// All modes with an index are *ARn(#K16).
	Constant_Index,
	// uns()
	Unsigned,
	// dbl()
	Double,
	// byte()
	Byte,
	// << Tx with the register in the seven lowest bits
	Shift_By_Register,
	// rnd() if the bit 5 of the mode is set
	Round,
}
C55xplus_Memory_Options :: bit_set[C55xplus_Memory_Option;u8]
C55XPLUS_MEMORY_CONSTANT_INDEX :: 1 << u8(C55xplus_Memory_Option.Constant_Index)
C55XPLUS_MEMORY_UNSIGNED :: 1 << u8(C55xplus_Memory_Option.Unsigned)
C55XPLUS_MEMORY_DOUBLE :: 1 << u8(C55xplus_Memory_Option.Double)
C55XPLUS_MEMORY_BYTE :: 1 << u8(C55xplus_Memory_Option.Byte)
C55XPLUS_MEMORY_SHIFT_BY_REGISTER :: 1 << u8(C55xplus_Memory_Option.Shift_By_Register)
C55XPLUS_MEMORY_ROUND :: 1 << u8(C55xplus_Memory_Option.Round)

@(rodata, private = "file")
RELATIONS := [4]C55_Relation{.Eq, .Ne, .Lt, .Ge}

@(private = "file")
set_register :: proc "contextless" (family: ^C55_Family, out: ^C55_Operand, number: u8) {
	c55_set_register(family, out, c55xplus_register(number))
}

// `param` is the number of the first register that the field selects.
c55xplus_x_register :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	set_register(family, out, definition.param + c55_field(bits, definition))
}

// The two highest bits of the number are at the position `param`.
c55xplus_x_split_register :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	high := u8(bits >> definition.param & 3)
	set_register(family, out, high << definition.width | c55_field(bits, definition))
}

// Bit 6 of the number is the bit at the position `param`.
c55xplus_x_half_register :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	set_register(family, out, u8(c55_bit(bits, definition.param)) << 6 | c55_field(bits, definition))
}

// The register of a load of a byte. There are only 16 auxiliary registers.
c55xplus_x_byte_register :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	number := u8(bits & 3) << 5 | c55_field(bits, definition)
	set_register(family, out, number & 0x2f if number & 0x60 == C55XPLUS_AR else number)
}

// Only the numbers up to `param` are valid.
c55xplus_x_limited_register :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	number := c55_field(bits, definition)
	if number > definition.param {
		out.kind = .Invalid
		return
	}
	set_register(family, out, number)
}

// A half of an accumulator. The field has eight bits, of which the upper two are
// zero.
c55xplus_x_accumulator_half :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	number := c55_field(bits, definition)
	if number >= 64 {
		out.kind = .Invalid
		return
	}
	set_register(family, out, C55XPLUS_AC_HIGH + number)
}

// ARn or Tn
c55xplus_x_address_register :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	number := c55_field(bits, definition)
	if number >= 20 {
		out.kind = .Invalid
		return
	}
	set_register(family, out, C55XPLUS_AR + number)
}

// Any register but an accumulator
c55xplus_x_other_register :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	set_register(family, out, c55_field(bits, definition))
	if out.reg.cls == .None || out.reg.cls == .Ac {
		out.kind = .Invalid
	}
}

// A register for the stack. The wide ones move two words.
c55xplus_x_stacked_register :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	number := c55_field(bits, definition)
	set_register(family, out, number)
	switch number {
	case 0 ..< 32, C55XPLUS_XAR ..< 160:
		out.dbl = true
	}
}

// ACx or XARx for the stack
c55xplus_x_stacked_pair :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	number := c55_field(bits, definition)
	if number >= 48 {
		out.kind = .Invalid
		return
	}
	set_register(family, out, number if number < 32 else C55XPLUS_XAR + number - 32)
}

c55xplus_x_wide_register :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	register := c55xplus_wide_register(c55_field(bits, definition))
	if register.cls == .None {
		out.kind = .Invalid
		return
	}
	c55_set_register(family, out, register)
}

// The operands of `mov src, dst`. The highest bit of the destination selects the
// wide registers for both. Else this bit of the source shifts it by 16.
c55xplus_x_move_source :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	source := c55_field(bits, definition)
	if c55_bit(bits, 15) {
		c55_set_register(family, out, c55xplus_wide_register(source))
		return
	}
	set_register(family, out, source & 0x7f)
	if source >= 0x80 {
		out.sh_left = true
		out.shamt = 16
	}
}

c55xplus_x_move_destination :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	number := c55_field(bits, definition)
	c55_set_register(family, out, c55xplus_wide_register(number) if number >= 0x80 else c55xplus_register(number))
}

// The second factor, uns() if the bit 7 is set
c55xplus_x_factor :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	set_register(family, out, c55_field(bits, definition))
	out.uns = c55_bit(bits, 7)
}

// The transition registers are not in their order.
c55xplus_x_transition :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	c55_set_register(family, out, {cls = .Trn, num = c55_field(bits, definition) ~ 6})
}

// A named bit of ST0. Its position is the number of the register minus
// C55XPLUS_ST0_BITS.
c55xplus_x_status_bit :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	c55_set_register(family, out, {cls = .Special, num = C55XPLUS_ST0_BITS + c55_field(bits, definition)})
}

@(private = "file")
Swap :: struct {
	selector:      u8,
	first, second: u8,
}

@(rodata, private = "file")
SWAPS := [?]Swap {
	{0x01, 0, 2},
	{0x02, 1, 3},
	{0x04, C55XPLUS_AR + 0, C55XPLUS_AR + 1},
	{0x05, C55XPLUS_AR + 0, C55XPLUS_AR + 2},
	{0x06, C55XPLUS_AR + 1, C55XPLUS_AR + 3},
	{0x09, C55XPLUS_T + 0, C55XPLUS_T + 2},
	{0x0a, C55XPLUS_T + 1, C55XPLUS_T + 3},
	{0x15, C55XPLUS_AR + 4, C55XPLUS_T + 0},
	{0x16, C55XPLUS_AR + 5, C55XPLUS_T + 1},
	{0x19, C55XPLUS_AR + 6, C55XPLUS_T + 2},
	{0x1a, C55XPLUS_AR + 7, C55XPLUS_T + 3},
}

// One register of an exchange, `param` is 1 for the second. The exchanges of
// several registers are not supported.
c55xplus_x_swapped :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	selector := c55_field(bits, definition)
	for swap in SWAPS {
		if swap.selector == selector {
			set_register(family, out, swap.second if definition.param != 0 else swap.first)
			return
		}
	}
	out.kind = .Invalid
}

// The start of a loop has the distance to its end, which is shown as an address.
c55xplus_x_label :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	c55_x_imm(family, bits, definition, out)
	out.width = 24
	out.addr = true
}

// The count of the shift is split into the bits 30 to 29 and 22 to 21.
c55xplus_x_shifted_constant :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	c55_x_imm(family, bits, definition, out)
	out.sh_left = true
	out.shamt = i8(bits >> 29 & 3 << 2 | bits >> 21 & 3)
	out.shamt_hex = true
}

// A shift by one bit, to the right if the bit is set
c55xplus_x_single_shift :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	out.kind = .Imm
	out.imm = max(u64) if c55_bit(bits, definition.lo) else 1
	out.width = 16
	out.hash_dec = true
}

c55xplus_x_bit_number :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	c55_x_constant(family, bits, definition, out)
	out.is_bit = true
}

@(private = "file")
set_qualifier :: proc "contextless" (out: ^C55_Operand, text: cstring, present: bool) {
	if present {
		out.kind = .Imm
		out.raw = text
		out.qual_join = true
	}
}

// The qualifiers of a branch to a register
c55xplus_x_local :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	set_qualifier(out, "local()", c55_bit(bits, definition.lo))
}

c55xplus_x_far :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	set_qualifier(out, "far()", c55_bit(bits, definition.lo))
}

// The registers of a condition with a comparison with zero. The class of the
// reserved numbers is None.
@(private = "file")
condition_register :: proc "contextless" (number: u8) -> C55_Register {
	switch number {
	case 0 ..< 8:
		return {cls = .Ac, num = number}
	case 8 ..< 12:
		return {cls = .T, num = number - 8}
	case 16 ..< 24:
		return {cls = .Ar, num = number - 16}
	case 24 ..< 32:
		return {cls = .Ac, num = number - 24, sub = .Lo}
	}
	return {}
}

// A register compared with zero or a status bit
c55xplus_x_condition :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	code := u8(bits >> definition.lo)
	if code >= 0xe0 {
		c55_set_flag_operand(out, code - 0xe0)
		return
	}
	out.kind = .Cond
	out.reg = condition_register(code & 0x1f)
	switch code >> 5 {
	case 0:
		out.relop = .Eq
	case 1:
		out.relop = .Ne
	case 2:
		out.relop = .Lt
	case 3:
		out.relop = .Ge
	case 4:
		out.relop = .Gt
	case 5:
		out.relop = .Le
	case 6:
		out.reg = {cls = .Xar, num = code & 0xf}
		out.relop = .Ne if c55_bit(u64(code), 4) else .Eq
	}
}

// The relation in the highest bits of the two bytes of a comparison
@(private = "file")
split_relation :: proc "contextless" (field: u64) -> C55_Relation {
	return RELATIONS[u8(c55_bit(field, 15)) << 1 | u8(c55_bit(field, 7))]
}

// Two registers compared with each other, for a branch
c55xplus_x_branch_comparison :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	field := bits >> definition.lo
	out.kind = .Cond
	out.cmp_to_reg = true
	out.relop = split_relation(field)
	out.reg = c55xplus_register(u8(field >> 8 & 0x7f))
	out.index = c55xplus_register(u8(field & 0x7f))
}

// A register compared with a constant of eight bits, of which the highest one
// is `param`.
c55xplus_x_branch_constant :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	field := bits >> definition.lo
	out.kind = .Cond
	out.relop = split_relation(field)
	out.reg = c55xplus_register(u8(field >> 8 & 0x7f))
	out.imm = field & 0x7f | u64(definition.param)
	out.cmp_imm = true
}

// Two registers compared with each other, for a status bit
c55xplus_x_comparison :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	out.kind = .Cond
	out.cmp_to_reg = true
	out.relop = RELATIONS[bits >> 2 & 3]
	out.reg = c55xplus_register(u8(bits >> 16 & 0x7f))
	out.index = c55xplus_register(u8(bits >> 8 & 0x7f))
}

// Two bytes are a memory operand: `address` has the register in the lower bits
// and a number for the mode or an offset in the upper ones, bit 7 and 6 of `mode`
// select the group of modes. The other bits of `mode` belong to the instruction.
@(private = "file")
set_memory :: proc "contextless" (out: ^C55_Operand, address, mode: u8) {
	selector := address >> 4
	out.kind = .Mem
	out.access = 16
	out.reg = {cls = .Ar, num = address & 0xf}
	switch mode >> 6 {
	case 0:
		index := C55_Register{cls = .T, num = selector >> 3 << 1 | selector & 1}
		switch selector >> 1 & 3 {
		case 0:
			switch selector {
			case 0:
				out.amode = .Postdec
			case 1:
				out.amode = .Postinc
			case 8:
				out.amode = .Predec
			case:
				out.amode = .Preinc
			}
			return
		case 1:
			out.amode = .Idxreg
		case 2:
			out.amode = .Postsub
		case 3:
			out.amode = .Postadd
		}
		out.index = index
	case 1:
		switch selector {
		case 0:
			out.amode = .Bitrev_Sub
			out.index = {cls = .T, num = 0}
		case 1:
			out.amode = .Bitrev
			out.index = {cls = .T, num = 0}
		case 2, 3:
			out.amode = .Idxscale
			out.index = {cls = .T, num = selector - 2}
		case 7:
			out.amode = .Xar15
		case 8:
			out.amode = .Const_Idx
		case 9:
			out.amode = .Const_Idx_Pre
		case 14:
			out.amode = .Absolute
			out.abs_addr = C55_ABSOLUTE_EXTENSION
			out.reg.cls = .None
		case:
			out.kind = .Invalid
		}
	case 2:
		out.amode = .Indirect if selector == 0 else .Indexed
		out.disp = i32(selector)
	case 3:
		out.disp = i32(address & 0x7f)
		if address >= 0x80 {
			out.amode = .Indexed
			out.reg = {cls = .Sp}
		} else {
			out.amode = .Direct
		}
	}
}

// `lo` is the position of the second byte, `param` has the
// C55xplus_Memory_Options. `width` is the position of the bit for uns(), zero if
// there is none.
c55xplus_x_memory :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	options := transmute(C55xplus_Memory_Options)definition.param
	address := u8(bits >> definition.lo >> 8)
	mode := u8(bits >> definition.lo)
	if .Constant_Index in options && mode >> 6 == 1 && address != 0xe0 {
		out.kind = .Mem
		out.amode = .Const_Idx
		out.reg = {cls = .Ar, num = address & 0xf}
	} else {
		set_memory(out, address, mode)
	}
	if out.kind == .Invalid {
		return
	}
	out.access = 16
	out.uns = .Unsigned in options || definition.width != 0 && c55_bit(bits, definition.width)
	if .Double in options {
		out.access = 32
		out.dbl = true
	}
	if .Byte in options {
		out.access = 8
		out.byte_sel = 3
	}
	if .Shift_By_Register in options {
		out.sh_mem_reg = c55xplus_register(u8(bits & 0x7f))
		out.sh_mem_reg_set = true
	}
	out.mem_round = .Round in options && c55_bit(u64(mode), 5)
}

// dbl() if the bit at the position `width` is set
c55xplus_x_sized_memory :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	set_memory(out, u8(bits >> definition.lo >> 8), u8(bits >> definition.lo))
	if out.kind == .Mem && c55_bit(bits, definition.width) {
		out.access = 32
		out.dbl = true
	}
}

// A word, or 32 bits if the bit 21 is set. The text does not show the size.
c55xplus_x_constant_target :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	set_memory(out, u8(bits >> definition.lo >> 8), u8(bits >> definition.lo))
	if c55_bit(bits, 21) {
		out.access = 32
	}
}

// A load of a byte. The lowest byte of the instruction decides whether it is
// extended with zeros.
c55xplus_x_byte_source :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	c55xplus_x_memory(family, bits, definition, out)
	if out.kind == .Mem {
		out.uns = bits >> 5 & 7 == 7
	}
}

// Memory compared with a constant of 16 bits. The mode has the relation and the
// size of the access.
c55xplus_x_memory_condition :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	c55xplus_x_sized_memory(family, bits, definition, out)
	if out.kind == .Invalid {
		return
	}
	out.kind = .Cond
	out.cmp_mem = true
	out.cmp_imm = true
	out.relop = RELATIONS[bits >> definition.lo & 3]
	out.imm = bits & 0xffff
	out.width = 16
}

// dual() if the bit 5 is set
c55xplus_x_dual_memory :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	c55xplus_x_memory(family, bits, definition, out)
	if out.kind == .Mem {
		out.dual_wrap = c55_bit(bits, 5)
	}
}

// Memory which is shifted by a constant. The bit 6 selects 32 bits.
c55xplus_x_shifted_memory :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	c55xplus_x_memory(family, bits, definition, out)
	if out.kind == .Invalid {
		return
	}
	if c55_bit(bits, 6) {
		out.access = 32
	}
	out.sh_left = true
	out.shamt = i8(bits & 0x3f)
	out.shamt_hex = true
}

// The accumulator that a store shifts by a register. The size of the store in
// the bits 9 and 8 selects the half that is written.
c55xplus_x_shifted_accumulator :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	set_register(family, out, c55_field(bits, definition))
	out.sh_by_reg = true
	out.index = c55xplus_register(u8(bits & 0x7f))
	out.wrap_round = c55_bit(bits, 21)
	out.wrap_uns = c55_bit(bits, 13)
	switch bits >> 8 & 3 {
	case 0:
		out.wrap_half = 1
	case 2:
		out.wrap_half = 2
	}
}

// The number of a bit in memory. At an absolute address it has four bits.
c55xplus_x_memory_bit :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	memory: C55_Operand
	set_memory(&memory, u8(bits >> 16), u8(bits >> 8))
	out.kind = .Imm
	out.imm = bits & (0xf if memory.amode == .Absolute else 0x1f)
	out.width = 16
}

@(private = "file")
copied_register :: proc "contextless" (bits: u64) -> C55_Register {
	return c55xplus_register(u8(bits >> 16 & 3 << 6 | bits & 0x3f))
}

// The memory has the size of the register that is loaded.
c55xplus_x_copied_memory :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	c55xplus_x_memory(family, bits, definition, out)
	info := c55_register_info(family, copied_register(bits))
	if out.kind == .Mem && info != nil && info.width > 16 {
		out.access = 32
		out.dbl = true
	}
}

// The lowest 24 bits are the address, dbl() if `param` is not zero.
c55xplus_x_absolute :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	out.kind = .Mem
	out.amode = .Absolute
	out.abs_addr = bits & 0xffffff
	out.dbl = definition.param != 0
	out.access = 32 if out.dbl else 16
}

// Only the copy of 32 bits to XARx is supported.
c55xplus_x_copied_absolute :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	if bits >> 28 & 0xf != 8 {
		out.kind = .Invalid
		return
	}
	c55xplus_x_absolute(family, bits, definition, out)
}

// The address for `amar Smem, xar`: only *sp(#k) and *ARn(#K16)
c55xplus_x_address :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	address := u8(bits >> 8)
	mode := u8(bits)
	switch {
	case mode >> 6 == 3 && address >= 0x80, mode >> 4 == 4 && address >> 4 == 8:
		set_memory(out, address, mode)
		out.access = 0
	case:
		out.kind = .Invalid
	}
}

@(private = "file")
T0 :: C55_Register{cls = .T, num = 0}
@(private = "file")
T1 :: C55_Register{cls = .T, num = 1}

@(private = "file")
Pointer_Mode :: struct {
	mode:  C55_Address_Mode,
	index: C55_Register,
}

@(rodata, private = "file")
POINTER_MODES := [8]Pointer_Mode {
	{mode = .Postdec},
	{mode = .Postinc},
	{.Idxreg, T0},
	{mode = .Indirect},
	{.Postsub, T0},
	{.Postsub, T1},
	{.Postadd, T0},
	{.Postadd, T1},
}

// Xmem, Ymem or Cmem: four bits for the register and three for the mode.
// `param` is the position of the bit for uns(), zero if there is none.
c55xplus_x_pointer :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	code := c55_field(bits, definition)
	mode := POINTER_MODES[code >> 4]
	out.kind = .Mem
	out.access = 16
	out.reg = {cls = .Ar, num = code & 0xf}
	out.uns = definition.param != 0 && c55_bit(bits, definition.param)
	out.amode = mode.mode
	out.index = mode.index
}

// The operands of a move from memory to memory, both byte() if the bit 10 is set
c55xplus_x_moved_memory :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	c55xplus_x_memory(family, bits, definition, out)
	if out.kind == .Mem && c55_bit(bits, 10) {
		out.byte_sel = 3
	}
}

c55xplus_x_moved_pointer :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	c55xplus_x_pointer(family, bits, definition, out)
	if c55_bit(bits, 10) {
		out.byte_sel = 3
	}
}

// A register at its address in memory
c55xplus_x_mapped_register :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	out.kind = .Mem
	out.amode = .Mmr
	out.access = 16
	out.reg = c55xplus_register(c55_field(bits, definition))
}

// The lowest byte has more variants, which are not supported.
c55xplus_x_stacked_mapped_register :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	if bits & 0xf7 != 0 {
		out.kind = .Invalid
		return
	}
	c55xplus_x_mapped_register(family, bits, definition, out)
}
