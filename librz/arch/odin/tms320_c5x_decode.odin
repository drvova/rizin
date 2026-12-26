// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The decoder of the TMS320C5x. It has the assembly language of the C2x, but another
// encoding: the high byte of the first word selects the instruction, 0xbe and 0xbf
// have more of them in the low byte. An instruction that both know has the number of
// the C2x.
package rz_arch

// How the operands are encoded.
@(private = "file")
Form :: enum u8 {
	Undefined,
	None,
	Memory,
	Memory_Shift, // the count is in the lower four bits of the high byte
	Memory_Store_Shift, // the count is in the lower three bits of the high byte
	Memory_High, // the count is 16
	Memory_Long, // and a constant in the second word
	Status_Memory, // the lowest bit of the high byte is the number of the register
	Bit_Memory, // the bit code is in the lower four bits of the high byte
	Auxiliary_Memory,
	Auxiliary_Constant,
	Constant_8,
	Constant_9,
	Constant_13, // signed
	Long,
	Long_Signed,
	Long_High, // shifted by 16
	Loop_End, // the address in the second word
	Interrupt,
	Control_Bit,
	Branch, // to the second word, with a modification of the auxiliary register
	Conditional_Branch, // to the second word
	Conditional_Return,
	Execute, // one or two words under a condition
	Extended, // see the low byte
	Extended_Constant,
}

@(private = "file")
Encoding :: struct {
	form: Form,
	id:   u16,
}

@(rodata, private = "file")
ENCODINGS := #partial [256]Encoding {
	0x00 ..= 0x07 = {.Auxiliary_Memory, u16(C2x_Id.Lar)},
	0x08          = {.Memory, u16(C5x_Id.Lamm)},
	0x09          = {.Memory_Long, u16(C5x_Id.Smmr)},
	0x0a          = {.Memory, u16(C2x_Id.Subc)},
	0x0b          = {.Memory, u16(C2x_Id.Rpt)},
	0x0c          = {.Memory_Long, u16(C2x_Id.Out)},
	0x0d          = {.Memory, u16(C2x_Id.Ldp)},
	0x0e ..= 0x0f = {.Status_Memory, u16(C5x_Id.Lst)},
	0x10 ..= 0x1f = {.Memory_Shift, u16(C5x_Id.Lacc)},
	0x20 ..= 0x2f = {.Memory_Shift, u16(C2x_Id.Add)},
	0x30 ..= 0x3f = {.Memory_Shift, u16(C2x_Id.Sub)},
	0x40 ..= 0x4f = {.Bit_Memory, u16(C2x_Id.Bit)},
	0x50          = {.Memory, u16(C2x_Id.Mpya)},
	0x51          = {.Memory, u16(C2x_Id.Mpys)},
	0x52          = {.Memory, u16(C2x_Id.Sqra)},
	0x53          = {.Memory, u16(C2x_Id.Sqrs)},
	0x54          = {.Memory, u16(C2x_Id.Mpy)},
	0x55          = {.Memory, u16(C2x_Id.Mpyu)},
	0x57          = {.Memory, u16(C5x_Id.Bldp)},
	0x58          = {.Memory, u16(C5x_Id.Xpl)},
	0x59          = {.Memory, u16(C5x_Id.Opl)},
	0x5a          = {.Memory, u16(C5x_Id.Apl)},
	0x5b          = {.Memory, u16(C5x_Id.Cpl)},
	0x5c          = {.Memory_Long, u16(C5x_Id.Xpl)},
	0x5d          = {.Memory_Long, u16(C5x_Id.Opl)},
	0x5e          = {.Memory_Long, u16(C5x_Id.Apl)},
	0x5f          = {.Memory_Long, u16(C5x_Id.Cpl)},
	0x60          = {.Memory, u16(C2x_Id.Addc)},
	0x61          = {.Memory_High, u16(C2x_Id.Add)},
	0x62          = {.Memory, u16(C2x_Id.Adds)},
	0x63          = {.Memory, u16(C2x_Id.Addt)},
	0x64          = {.Memory, u16(C2x_Id.Subb)},
	0x65          = {.Memory_High, u16(C2x_Id.Sub)},
	0x66          = {.Memory, u16(C2x_Id.Subs)},
	0x67          = {.Memory, u16(C2x_Id.Subt)},
	0x68          = {.Memory, u16(C2x_Id.Zalr)},
	0x69          = {.Memory, u16(C5x_Id.Lacl)},
	0x6a          = {.Memory_High, u16(C5x_Id.Lacc)},
	0x6b          = {.Memory, u16(C2x_Id.Lact)},
	0x6c          = {.Memory, u16(C2x_Id.Xor)},
	0x6d          = {.Memory, u16(C2x_Id.Or)},
	0x6e          = {.Memory, u16(C2x_Id.And)},
	0x6f          = {.Memory, u16(C2x_Id.Bitt)},
	0x70          = {.Memory, u16(C2x_Id.Lta)},
	0x71          = {.Memory, u16(C2x_Id.Ltp)},
	0x72          = {.Memory, u16(C2x_Id.Ltd)},
	0x73          = {.Memory, u16(C2x_Id.Lt)},
	0x74          = {.Memory, u16(C2x_Id.Lts)},
	0x75          = {.Memory, u16(C2x_Id.Lph)},
	0x76          = {.Memory, u16(C2x_Id.Pshd)},
	0x77          = {.Memory, u16(C2x_Id.Dmov)},
	0x78          = {.Constant_8, u16(C2x_Id.Adrk)},
	0x79          = {.Branch, u16(C2x_Id.B)},
	0x7a          = {.Branch, u16(C2x_Id.Call)},
	0x7b          = {.Branch, u16(C2x_Id.Banz)},
	0x7c          = {.Constant_8, u16(C2x_Id.Sbrk)},
	0x7d          = {.Branch, u16(C5x_Id.Bd)},
	0x7e          = {.Branch, u16(C5x_Id.Calld)},
	0x7f          = {.Branch, u16(C5x_Id.Banzd)},
	0x80 ..= 0x87 = {.Auxiliary_Memory, u16(C2x_Id.Sar)},
	0x88          = {.Memory, u16(C5x_Id.Samm)},
	0x89          = {.Memory_Long, u16(C5x_Id.Lmmr)},
	0x8a          = {.Memory, u16(C2x_Id.Popd)},
	0x8b          = {.Memory, u16(C2x_Id.Mar)},
	0x8c          = {.Memory, u16(C2x_Id.Spl)},
	0x8d          = {.Memory, u16(C2x_Id.Sph)},
	0x8e ..= 0x8f = {.Status_Memory, u16(C5x_Id.Sst)},
	0x90 ..= 0x97 = {.Memory_Store_Shift, u16(C2x_Id.Sacl)},
	0x98 ..= 0x9f = {.Memory_Store_Shift, u16(C2x_Id.Sach)},
	0xa0          = {.Memory, u16(C2x_Id.Norm)},
	0xa2          = {.Memory_Long, u16(C2x_Id.Mac)},
	0xa3          = {.Memory_Long, u16(C2x_Id.Macd)},
	0xa4          = {.Memory, u16(C5x_Id.Blpd)},
	0xa5          = {.Memory_Long, u16(C5x_Id.Blpd)},
	0xa6          = {.Memory, u16(C2x_Id.Tblr)},
	0xa7          = {.Memory, u16(C2x_Id.Tblw)},
	0xa8 ..= 0xa9 = {.Memory_Long, u16(C5x_Id.Bldd)},
	0xaa          = {.Memory, u16(C5x_Id.Mads)},
	0xab          = {.Memory, u16(C5x_Id.Madd)},
	0xac ..= 0xad = {.Memory, u16(C5x_Id.Bldd)},
	0xae          = {.Memory_Long, u16(C5x_Id.Splk)},
	0xaf          = {.Memory_Long, u16(C2x_Id.In)},
	0xb0 ..= 0xb7 = {.Auxiliary_Constant, u16(C2x_Id.Lark)},
	0xb8          = {.Constant_8, u16(C2x_Id.Addk)},
	0xb9          = {.Constant_8, u16(C5x_Id.Lacl)},
	0xba          = {.Constant_8, u16(C2x_Id.Subk)},
	0xbb          = {.Constant_8, u16(C2x_Id.Rptk)},
	0xbc ..= 0xbd = {.Constant_9, u16(C2x_Id.Ldpk)},
	0xbe          = {.Extended, 0},
	0xbf          = {.Extended_Constant, 0},
	0xc0 ..= 0xdf = {.Constant_13, u16(C2x_Id.Mpy)},
	0xe0 ..= 0xe3 = {.Conditional_Branch, u16(C5x_Id.Bcnd)},
	0xe4 ..= 0xe7 = {.Execute, u16(C5x_Id.Xc)},
	0xe8 ..= 0xeb = {.Conditional_Branch, u16(C5x_Id.Cc)},
	0xec ..= 0xef = {.Conditional_Return, u16(C5x_Id.Retc)},
	0xf0 ..= 0xf3 = {.Conditional_Branch, u16(C5x_Id.Bcndd)},
	0xf4 ..= 0xf7 = {.Execute, u16(C5x_Id.Xc)},
	0xf8 ..= 0xfb = {.Conditional_Branch, u16(C5x_Id.Ccd)},
	0xfc ..= 0xff = {.Conditional_Return, u16(C5x_Id.Retcd)},
}

// The low byte of 0xbe
@(rodata, private = "file")
EXTENDED_ENCODINGS := #partial [256]Encoding {
	0x00          = {.None, u16(C2x_Id.Abs)},
	0x01          = {.None, u16(C2x_Id.Cmpl)},
	0x02          = {.None, u16(C2x_Id.Neg)},
	0x03          = {.None, u16(C2x_Id.Pac)},
	0x04          = {.None, u16(C2x_Id.Apac)},
	0x05          = {.None, u16(C2x_Id.Spac)},
	0x09          = {.None, u16(C2x_Id.Sfl)},
	0x0a          = {.None, u16(C2x_Id.Sfr)},
	0x0c          = {.None, u16(C2x_Id.Rol)},
	0x0d          = {.None, u16(C2x_Id.Ror)},
	0x10          = {.None, u16(C5x_Id.Addb)},
	0x11          = {.None, u16(C5x_Id.Adcb)},
	0x12          = {.None, u16(C5x_Id.Andb)},
	0x13          = {.None, u16(C5x_Id.Orb)},
	0x14          = {.None, u16(C5x_Id.Rolb)},
	0x15          = {.None, u16(C5x_Id.Rorb)},
	0x16          = {.None, u16(C5x_Id.Sflb)},
	0x17          = {.None, u16(C5x_Id.Sfrb)},
	0x18          = {.None, u16(C5x_Id.Sbb)},
	0x19          = {.None, u16(C5x_Id.Sbbb)},
	0x1a          = {.None, u16(C5x_Id.Xorb)},
	0x1b          = {.None, u16(C5x_Id.Crgt)},
	0x1c          = {.None, u16(C5x_Id.Crlt)},
	0x1d          = {.None, u16(C5x_Id.Exar)},
	0x1e          = {.None, u16(C5x_Id.Sacb)},
	0x1f          = {.None, u16(C5x_Id.Lacb)},
	0x20          = {.None, u16(C2x_Id.Bacc)},
	0x21          = {.None, u16(C5x_Id.Baccd)},
	0x22          = {.None, u16(C2x_Id.Idle)},
	0x23          = {.None, u16(C5x_Id.Idle2)},
	0x30          = {.None, u16(C2x_Id.Cala)},
	0x32          = {.None, u16(C2x_Id.Pop)},
	0x38          = {.None, u16(C5x_Id.Reti)},
	0x3a          = {.None, u16(C5x_Id.Rete)},
	0x3c          = {.None, u16(C2x_Id.Push)},
	0x3d          = {.None, u16(C5x_Id.Calad)},
	0x40 ..= 0x4f = {.Control_Bit, u16(C5x_Id.Clrc)},
	0x51          = {.None, u16(C2x_Id.Trap)},
	0x52          = {.None, u16(C5x_Id.Nmi)},
	0x58          = {.None, u16(C5x_Id.Zpr)},
	0x59          = {.None, u16(C5x_Id.Zap)},
	0x5a          = {.None, u16(C5x_Id.Sath)},
	0x5b          = {.None, u16(C5x_Id.Satl)},
	0x60 ..= 0x7f = {.Interrupt, u16(C5x_Id.Intr)},
	0x80          = {.Long_Signed, u16(C2x_Id.Mpy)},
	0x81          = {.Long_High, u16(C2x_Id.Andk)},
	0x82          = {.Long_High, u16(C2x_Id.Ork)},
	0x83          = {.Long_High, u16(C2x_Id.Xork)},
	0xc4          = {.Long, u16(C2x_Id.Rpt)},
	0xc5          = {.Long, u16(C5x_Id.Rptz)},
	0xc6          = {.Loop_End, u16(C5x_Id.Rptb)},
}

// The control bits of SETC and CLRC
@(rodata, private = "file")
CONTROL_BITS := [8]cstring{"intm", "ovm", "cnf", "sxm", "hold", "tc", "xf", "carry"}

// The parts of a condition: the sign of the accumulator, the carry with the overflow,
// and TC with the pin BIO
@(rodata, private = "file")
SIGN_CONDITIONS := [16]cstring{"", "gt", "neq", "gt", "", "lt", "neq", "lt", "", "gt", "eq", "geq", "", "lt", "eq", "leq"}
@(rodata, private = "file")
CARRY_CONDITIONS := [16]cstring{"", "nc", "nov", "nc nov", "", "c", "nov", "c nov", "", "nc", "ov", "nc ov", "", "c", "ov", "c ov"}
@(rodata, private = "file")
TEST_CONDITIONS := [4]cstring{"bio", "tc", "ntc", ""}

@(private = "file")
add_operand :: proc "contextless" (out: ^C55_Instruction) -> ^C55_Operand {
	out.n_ops += 1
	return &out.ops[out.n_ops - 1]
}

// The text of a condition or a control bit, which is not decoded any further.
@(private = "file")
add_text :: proc "contextless" (out: ^C55_Instruction, text: cstring) {
	if ([^]u8)(text)[0] != 0 {
		add_operand(out).raw = text
	}
}

@(private = "file")
add_constant :: proc "contextless" (out: ^C55_Instruction, value: u16, width: u8, is_signed := false) {
	c2x_set_constant(add_operand(out), u64(value), width, is_signed)
}

@(private = "file")
add_memory :: proc "contextless" (out: ^C55_Instruction, code: u8) {
	c2x_set_memory(add_operand(out), code)
}

// The next value of ARP, if the instruction loads it.
@(private = "file")
add_next :: proc "contextless" (out: ^C55_Instruction, code: u8) {
	if code & 0x88 == 0x88 {
		c2x_set_next(add_operand(out), code)
	}
}

@(private = "file")
add_branch_target :: proc "contextless" (out: ^C55_Instruction, address: u16) {
	c2x_set_target(add_operand(out), address)
	out.has_branch = true
	out.branch_target = u64(address)
}

// The low nibble selects which parts of the sign, the carry and the overflow count,
// the next one has their values.
@(private = "file")
add_condition :: proc "contextless" (out: ^C55_Instruction, code: u16) {
	mask, value := code & 0xf, code >> 4 & 0xf
	add_text(out, SIGN_CONDITIONS[value & 0xc | mask >> 2])
	add_text(out, CARRY_CONDITIONS[value << 2 & 0xc | mask & 3])
	add_text(out, TEST_CONDITIONS[code >> 8 & 3])
}

// Fill in the operands. Returns the size in bytes, or zero for an unknown code.
@(private = "file")
fill :: proc "contextless" (out: ^C55_Instruction, encoding: Encoding, code, second: u16) -> u8 {
	out.id = encoding.id
	high, low := u8(code >> 8), u8(code)
	switch encoding.form {
	case .Undefined:
		return 0
	case .None:
	case .Memory:
		add_memory(out, low)
		add_next(out, low)
	case .Memory_Shift, .Memory_Store_Shift, .Memory_High:
		count := u16(high & 0xf)
		#partial switch encoding.form {
		case .Memory_Store_Shift:
			count = u16(high & 7)
		case .Memory_High:
			count = 16
		}
		add_memory(out, low)
		add_constant(out, count, 16)
		add_next(out, low)
	case .Memory_Long:
		add_memory(out, low)
		add_next(out, low)
		add_constant(out, second, 16)
		return 4
	case .Status_Memory, .Bit_Memory:
		add_constant(out, u16(high & 1 if encoding.form == .Status_Memory else high & 0xf), 8)
		add_memory(out, low)
		add_next(out, low)
	case .Auxiliary_Memory:
		c2x_set_auxiliary(add_operand(out), high & 7)
		add_memory(out, low)
		add_next(out, low)
	case .Auxiliary_Constant:
		c2x_set_auxiliary(add_operand(out), high & 7)
		add_constant(out, u16(low), 8)
	case .Constant_8:
		add_constant(out, u16(low), 8)
	case .Constant_9:
		add_constant(out, code & 0x1ff, 16)
	case .Constant_13:
		add_constant(out, code & 0x1fff, 13, true)
	case .Long, .Long_Signed:
		add_constant(out, second, 16, encoding.form == .Long_Signed)
		return 4
	case .Long_High:
		add_constant(out, second, 16)
		add_constant(out, 16, 16)
		return 4
	case .Loop_End:
		c2x_set_target(add_operand(out), second)
		return 4
	case .Interrupt:
		add_constant(out, code & 0x1f, 8)
	case .Control_Bit:
		if code & 1 != 0 {
			out.id = u16(C5x_Id.Setc)
		}
		add_text(out, CONTROL_BITS[code >> 1 & 7])
	case .Branch:
		add_branch_target(out, second)
		add_memory(out, low | 0x80)
		add_next(out, low | 0x80)
		return 4
	case .Conditional_Branch:
		add_branch_target(out, second)
		add_condition(out, code)
		return 4
	case .Conditional_Return:
		add_condition(out, code)
	case .Execute:
		add_constant(out, code >> 12 & 1 + 1, 8)
		add_condition(out, code)
	case .Extended:
		return fill(out, EXTENDED_ENCODINGS[low], code, second)
	case .Extended_Constant:
		return fill_extended_constant(out, code, second)
	}
	return 2
}

// 0xbf: bits 4 to 7 select the instruction, the others are a small constant or the
// shift count of the constant in the second word.
@(private = "file")
fill_extended_constant :: proc "contextless" (out: ^C55_Instruction, code, second: u16) -> u8 {
	small := code & 0xf
	id: C2x_Id
	switch code >> 4 & 0xf {
	case 0x0:
		if small >= 8 {
			out.id = u16(C2x_Id.Lar)
			c2x_set_auxiliary(add_operand(out), u8(small & 7))
			add_constant(out, second, 16)
			return 4
		}
		out.id = u16(C2x_Id.Spm)
		add_constant(out, small & 3, 8)
		return 2
	case 0x4:
		out.id = u16(C2x_Id.Cmpr)
		add_constant(out, small & 3, 8)
		return 2
	case 0xe:
		out.id = u16(C5x_Id.Bsar)
		add_constant(out, small + 1, 8)
		return 2
	case 0x8:
		id = .Lalk
	case 0x9:
		id = .Adlk
	case 0xa:
		id = .Sblk
	case 0xb:
		id = .Andk
	case 0xc:
		id = .Ork
	case 0xd:
		id = .Xork
	case:
		return 0
	}
	out.id = u16(id)
	add_constant(out, second, 16)
	if small != 0 {
		add_constant(out, small, 16)
	}
	return 4
}

// Decode the instruction at the start of the code, which consists of big endian
// words. What `out` contains is undefined if this fails.
c5x_decode :: proc "contextless" (code: []u8, out: ^C55_Instruction) -> bool {
	if len(code) < 2 {
		return false
	}
	out^ = {
		arch = .C5x,
	}
	first := u16(code[0]) << 8 | u16(code[1])
	second := u16(code[2]) << 8 | u16(code[3]) if len(code) >= 4 else 0
	encoding := ENCODINGS[code[0]]
	switch first {
	case 0x8b00:
		encoding = {.None, u16(C2x_Id.Nop)}
	case 0xef00:
		encoding = {.None, u16(C2x_Id.Ret)}
	case 0xff00:
		encoding = {.None, u16(C5x_Id.Retd)}
	}
	out.size = fill(out, encoding, first, second)
	return out.size != 0 && int(out.size) <= len(code)
}
