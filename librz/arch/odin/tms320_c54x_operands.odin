// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The operands of the TMS320C54x: the extractors which the instruction table names.
package rz_arch

// Words which stand for a register or a field of one.
C54x_Keyword :: enum u8 {
	Ts, // the lower six bits of T as a signed shift count
	Asm, // the field of ST1 with a signed shift count
	Dp,
	Arp,
}

// The second operation of a store which is executed in parallel with another one.
C54x_Parallel :: enum u8 {
	Add,
	Sub,
	Mpy,
	Ld,
	Mac,
	Macr,
	Mas,
	Masr,
}

// The registers without a class of their own.
C54x_Special :: enum u8 {
	Brc,
	Rsa,
	Rea,
	Imr,
	Ifr,
	// The parts of the accumulators
	Al,
	Ah,
	Ag,
	Bl,
	Bh,
	Bg,
	Xpc,
}

@(rodata)
C54X_KEYWORDS := [C54x_Keyword]cstring {
	.Ts  = "ts",
	.Asm = "asm",
	.Dp  = "dp",
	.Arp = "arp",
}

@(rodata)
C54X_PARALLELS := [C54x_Parallel]cstring {
	.Add  = "add",
	.Sub  = "sub",
	.Mpy  = "mpy",
	.Ld   = "ld",
	.Mac  = "mac",
	.Macr = "macr",
	.Mas  = "mas",
	.Masr = "masr",
}

// The registers at the start of the data memory (SPRU131, memory-mapped registers)
@(rodata, private = "file")
MAPPED_REGISTERS := [0x20]C55_Register {
	0x00 = {cls = .Special, num = u8(C54x_Special.Imr)},
	0x01 = {cls = .Special, num = u8(C54x_Special.Ifr)},
	0x06 = {cls = .St, num = 0},
	0x07 = {cls = .St, num = 1},
	0x08 = {cls = .Special, num = u8(C54x_Special.Al)},
	0x09 = {cls = .Special, num = u8(C54x_Special.Ah)},
	0x0a = {cls = .Special, num = u8(C54x_Special.Ag)},
	0x0b = {cls = .Special, num = u8(C54x_Special.Bl)},
	0x0c = {cls = .Special, num = u8(C54x_Special.Bh)},
	0x0d = {cls = .Special, num = u8(C54x_Special.Bg)},
	0x0e = {cls = .T},
	0x0f = {cls = .Trn},
	0x10 = {cls = .Ar, num = 0},
	0x11 = {cls = .Ar, num = 1},
	0x12 = {cls = .Ar, num = 2},
	0x13 = {cls = .Ar, num = 3},
	0x14 = {cls = .Ar, num = 4},
	0x15 = {cls = .Ar, num = 5},
	0x16 = {cls = .Ar, num = 6},
	0x17 = {cls = .Ar, num = 7},
	0x18 = {cls = .Sp},
	0x19 = {cls = .Bk},
	0x1a = {cls = .Special, num = u8(C54x_Special.Brc)},
	0x1b = {cls = .Special, num = u8(C54x_Special.Rsa)},
	0x1c = {cls = .Special, num = u8(C54x_Special.Rea)},
	0x1d = {cls = .St, num = 2},
	0x1e = {cls = .Special, num = u8(C54x_Special.Xpc)},
}

@(private = "file")
Memory_Mode :: struct {
	mode:     C55_Address_Mode,
	circular: bool,
}

// The modes of an indirect operand (SPRU131, table 5-4). The last four have a
// constant in the next word of the code.
@(rodata, private = "file")
MEMORY_MODES := [16]Memory_Mode {
	{.Indirect, false},
	{.Postdec, false},
	{.Postinc, false},
	{.Preinc, false},
	{.Bitrev_Sub, false},
	{.Postsub, false},
	{.Postadd, false},
	{.Bitrev, false},
	{.Postdec, true},
	{.Postsub, true},
	{.Postinc, true},
	{.Postadd, true},
	{.Const_Idx, false},
	{.Const_Idx_Pre, false},
	{.Const_Idx_Pre, true},
	{.Abs16, false},
}

// The modes of an operand of an instruction with two memory operands
@(rodata, private = "file")
DUAL_MEMORY_MODES := [4]Memory_Mode{{.Indirect, false}, {.Postdec, false}, {.Postinc, false}, {.Postadd, true}}

// The texts of a signed number with five bits
@(rodata, private = "file")
DECIMALS := [32]cstring {
	"0",
	"1",
	"2",
	"3",
	"4",
	"5",
	"6",
	"7",
	"8",
	"9",
	"10",
	"11",
	"12",
	"13",
	"14",
	"15",
	"-16",
	"-15",
	"-14",
	"-13",
	"-12",
	"-11",
	"-10",
	"-9",
	"-8",
	"-7",
	"-6",
	"-5",
	"-4",
	"-3",
	"-2",
	"-1",
}

@(rodata, private = "file")
ACCUMULATOR_CONDITIONS := [16]cstring {
	0x0 = "",
	0x1 = "",
	0x2 = "ageq",
	0x3 = "alt",
	0x4 = "aneq",
	0x5 = "aeq",
	0x6 = "agt",
	0x7 = "aleq",
	0x8 = "",
	0x9 = "",
	0xa = "bgeq",
	0xb = "blt",
	0xc = "bneq",
	0xd = "beq",
	0xe = "bgt",
	0xf = "bleq",
}

// The combinations of the conditions of TC, C and BIO. Each of them is absent, negated
// or asserted.
@(rodata, private = "file")
COMBINED_CONDITIONS := [3][3][3]cstring {
	{{"", "", ""}, {"", "nc, nbio", "nc, bio"}, {"", "c, nbio", "c, bio"}},
	{{"", "ntc, nbio", "ntc, bio"}, {"ntc, nc", "ntc, nc, nbio", "ntc, nc, bio"}, {"ntc, c", "ntc, c, nbio", "ntc, c, bio"}},
	{{"", "tc, nbio", "tc, bio"}, {"tc, nc", "tc, nc, nbio", "tc, nc, bio"}, {"tc, c", "tc, c, nbio", "tc, c, bio"}},
}

// The bits of ST0 and ST1 that SSBX and RSBX can name
@(rodata, private = "file")
STATUS_BITS := [2][16]cstring {
	0 = {0 ..= 8 = "", 9 = "ovb", 10 = "ova", 11 = "c", 12 = "tc", 13 ..= 15 = ""},
	1 = {
		0 ..= 4 = "",
		5 = "cmpt",
		6 = "frct",
		7 = "c16",
		8 = "sxm",
		9 = "ovm",
		10 = "",
		11 = "intm",
		12 = "hm",
		13 = "xf",
		14 = "cpl",
		15 = "braf",
	},
}

@(private = "file")
field :: proc "contextless" (bits: u64, definition: ^C55_Operand_Definition) -> u64 {
	return bits >> definition.lo & (1 << definition.width - 1)
}

// A constant with a name, or without one if the name is empty.
@(private = "file")
set_named :: proc "contextless" (out: ^C55_Operand, name: cstring, value: u64) {
	out.kind = .Imm
	out.imm = value
	out.raw = name if ([^]u8)(name)[0] != 0 else nil
}

@(private = "file")
set_accumulator :: proc "contextless" (out: ^C55_Operand, number: u64) {
	out.kind = .Reg
	out.reg = {
		cls = .Ac,
		num = u8(number),
	}
	out.width = 40
}

@(private = "file")
set_memory :: proc "contextless" (out: ^C55_Operand, mode: Memory_Mode, register: u8) {
	out.kind = .Mem
	out.access = 16
	out.amode = mode.mode
	out.circular = mode.circular
	out.reg = {
		cls = .Ar,
		num = register,
	}
}

// Fill in the operand Smem: an offset of seven bits, or a mode and a register.
@(private = "file")
set_single_memory :: proc "contextless" (out: ^C55_Operand, code: u8) {
	if code & 0x80 == 0 {
		out.kind = .Mem
		out.access = 16
		out.amode = .Direct
		out.disp = i32(code)
		return
	}
	set_memory(out, MEMORY_MODES[code >> 3 & 0xf], code & 7)
	// The index is always AR0.
	out.index.cls = .Ar
	if out.amode == .Abs16 {
		out.reg.cls = .None
	}
}

c54x_x_accumulator :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	set_accumulator(out, field(bits, definition))
}

// The destination, which is not printed if it is the source in front of it.
c54x_x_destination :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	set_accumulator(out, field(bits, definition))
	out.elide_if_eq_prev = true
}

// The destination if it differs from the source, whose bit is `param`.
c54x_x_other_destination :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	if number := field(bits, definition); number != bits >> definition.param & 1 {
		set_accumulator(out, number)
	}
}

// The only register of the class `param`.
c54x_x_register :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	out.kind = .Reg
	out.reg.cls = C55_Register_Class(definition.param)
}

c54x_x_auxiliary :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	out.kind = .Reg
	out.reg = {
		cls = .Ar,
		num = u8(field(bits, definition)),
	}
	out.width = 16
}

// AR0 to AR7 or SP
c54x_x_pointer :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	number := u8(field(bits, definition))
	out.kind = .Reg
	out.reg = {
		cls = .Ar,
		num = number & 7,
	}
	if number == 8 {
		out.reg = {
			cls = .Sp,
		}
	}
}

c54x_x_memory :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	set_single_memory(out, u8(field(bits, definition)))
}

// Xmem or Ymem, which use AR2 to AR5
c54x_x_dual_memory :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	code := u8(field(bits, definition))
	set_memory(out, DUAL_MEMORY_MODES[code >> 2 & 3], 2 + code & 3)
	if out.amode == .Postadd {
		out.index.cls = .Ar
	}
}

// Xmem of the second operation
c54x_x_parallel_memory :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	c54x_x_dual_memory(family, bits, definition, out)
	out.space_join = true
}

// A memory-mapped register. The modes with a constant are not allowed, they never
// take another word of the code.
c54x_x_mapped_register :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	code := u8(field(bits, definition))
	if code & 0x80 != 0 {
		set_single_memory(out, code if code & 0x60 != 0x60 else code & 0x87)
		return
	}
	if int(code) < len(MAPPED_REGISTERS) && MAPPED_REGISTERS[code].cls != .None {
		out.kind = .Reg
		out.reg = MAPPED_REGISTERS[code]
		return
	}
	out.kind = .Mem
	out.amode = .Mmr
	out.abs_addr = u64(code)
}

c54x_x_constant :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	out.kind = .Imm
	out.imm = field(bits, definition)
	out.width = 16
}

c54x_x_signed_constant :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	unused := 64 - definition.width
	c54x_x_constant(family, bits, definition, out)
	out.imm = u64(i64(out.imm << unused) >> unused)
	out.imm_signed = true
	out.hash_dec = true
}

// A constant with up to four bits as a decimal number
c54x_x_decimal :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	value := field(bits, definition)
	set_named(out, DECIMALS[value & 0xf], value)
}

// The address of data or, in MVPD, of code which is read
c54x_x_data_address :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	out.kind = .Imm
	out.imm = field(bits, definition)
	out.addr = true
}

// The word address of a branch, a call or the end of a loop
c54x_x_target :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	c54x_x_data_address(family, bits, definition, out)
	out.abs_target = true
}

@(private = "file")
set_shift :: proc "contextless" (out: ^C55_Operand, count: i8, name: cstring) {
	out.kind = .Imm
	out.raw = name
	out.is_shift = true
	out.shamt = abs(count)
	out.sh_left = count >= 0
}

// A shift count with four bits, or a signed one with five bits
c54x_x_shift :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	code := field(bits, definition)
	set_shift(out, i8(code) if code < 16 else i8(code) - 32, DECIMALS[code & 0x1f])
}

// A shift count which is not printed if it is zero
c54x_x_optional_shift :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	if field(bits, definition) != 0 {
		c54x_x_shift(family, bits, definition, out)
	}
}

c54x_x_shift_by_16 :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	set_shift(out, 16, "16")
}

// The condition of a store
c54x_x_accumulator_condition :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	code := field(bits, definition)
	set_named(out, ACCUMULATOR_CONDITIONS[code & 0xf], code)
}

// The condition of a branch, a call, a return or XC (SPRU172, appendix A)
c54x_x_condition :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	code := field(bits, definition)
	name: cstring = ""
	switch code {
	case 0x40 ..= 0x4f:
		name = ACCUMULATOR_CONDITIONS[code & 0xf]
	case 0x00:
		name = "unc"
	case 0x02:
		name = "nbio"
	case 0x03:
		name = "bio"
	case 0x08:
		name = "nc"
	case 0x0c:
		name = "c"
	case 0x20:
		name = "ntc"
	case 0x30:
		name = "tc"
	case 0x60:
		name = "anov"
	case 0x68:
		name = "bnov"
	case 0x70:
		name = "aov"
	case 0x78:
		name = "bov"
	case:
		// Zero and one mean that there is no such condition.
		if code < 0x40 {
			name = COMBINED_CONDITIONS[max(code >> 4, 1) - 1][max(code >> 2 & 3, 1) - 1][max(code & 3, 1) - 1]
		}
	}
	set_named(out, name, code)
}

c54x_x_status_bit :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	bit := bits & 0xf
	name := STATUS_BITS[bits >> 9 & 1][bit]
	set_named(out, name, bit if ([^]u8)(name)[0] == 0 else 0)
}

c54x_x_idle_mode :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	switch code := field(bits, definition); code {
	case 0:
		set_named(out, "1", 0)
	case 1:
		set_named(out, "3", 0)
	case 2:
		set_named(out, "2", 0)
	case:
		set_named(out, "", code)
	}
}

// The number of words that XC executes under its condition
c54x_x_word_count :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	set_named(out, "2" if field(bits, definition) != 0 else "1", 0)
}

c54x_x_keyword :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	set_named(out, C54X_KEYWORDS[C54x_Keyword(definition.param)], 0)
}

// The name of the second operation. The bit, if there is one, selects the rounding
// variant which follows `param`.
c54x_x_parallel :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	operation := C54x_Parallel(definition.param + u8(field(bits, definition)))
	set_named(out, C54X_PARALLELS[operation], 0)
	out.qual_join = true
}
