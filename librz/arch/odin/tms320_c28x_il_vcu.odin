// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the VCU and VCU-II of the TMS320C28x (SPRUHS1C chapters 3 to 5).
package rz_arch

import il "rz:il/odin"

// The fields of VSTATUS, which is one register in the IL. The bits 13 to 0 of the
// VCU-II are the ones of the first VCU (SPRUHS1C figure 5-3).
@(private = "file")
Field :: enum u8 {
	Shift_Right,
	Shift_Left,
	Saturate,
	Round,
	Overflow_Real,
	Overflow_Imaginary,
	Cpack,
	Opack,
	Gf_Polynomial,
	Gf_Order,
	K,
	Dive,
	Crc_Flip,
}

@(private = "file")
Field_Layout :: struct {
	low, width: u8,
}

@(rodata, private = "file")
FIELDS := [Field]Field_Layout {
	.Shift_Right        = {0, 5},
	.Shift_Left         = {5, 5},
	.Saturate           = {10, 1},
	.Round              = {11, 1},
	.Overflow_Real      = {12, 1},
	.Overflow_Imaginary = {13, 1},
	.Cpack              = {14, 1},
	.Opack              = {15, 1},
	.Gf_Polynomial      = {16, 8},
	.Gf_Order           = {24, 3},
	.K                  = {27, 3},
	.Dive               = {30, 1},
	.Crc_Flip           = {31, 1},
}

@(rodata, private = "file")
VR_NAMES := [9]cstring{"vr0", "vr1", "vr2", "vr3", "vr4", "vr5", "vr6", "vr7", "vr8"}

@(rodata, private = "file")
VSM_NAMES := [64]cstring {
	"vsm0", "vsm1", "vsm2", "vsm3", "vsm4", "vsm5", "vsm6", "vsm7",
	"vsm8", "vsm9", "vsm10", "vsm11", "vsm12", "vsm13", "vsm14", "vsm15",
	"vsm16", "vsm17", "vsm18", "vsm19", "vsm20", "vsm21", "vsm22", "vsm23",
	"vsm24", "vsm25", "vsm26", "vsm27", "vsm28", "vsm29", "vsm30", "vsm31",
	"vsm32", "vsm33", "vsm34", "vsm35", "vsm36", "vsm37", "vsm38", "vsm39",
	"vsm40", "vsm41", "vsm42", "vsm43", "vsm44", "vsm45", "vsm46", "vsm47",
	"vsm48", "vsm49", "vsm50", "vsm51", "vsm52", "vsm53", "vsm54", "vsm55",
	"vsm56", "vsm57", "vsm58", "vsm59", "vsm60", "vsm61", "vsm62", "vsm63",
}

@(private = "file")
set_field :: proc "contextless" (field: Field, value: ^il.Pure) -> ^il.Effect {
	layout := FIELDS[field]
	mask := (u64(1) << layout.width - 1) << layout.low
	kept := il_logand(il_varg("vstatus"), il_un(32, ~mask & 0xffffffff))
	placed := il_shiftl0(il_unsigned(32, value), il_un(8, u64(layout.low)))
	return il_setg("vstatus", il_logor(kept, il_logand(placed, il_un(32, mask))))
}

// Whether a field of one bit is set.
@(private = "file")
test_field :: proc "contextless" (field: Field) -> ^il.Pure {
	return il_non_zero(il_logand(il_varg("vstatus"), il_un(32, 1 << FIELDS[field].low)))
}

@(private = "file")
set_field_to_operand :: proc "contextless" (instruction: ^C28x_Instruction, field: Field) -> ^il.Effect {
	value := &instruction.ops[0]
	if instruction.nops != 1 || value.kind != .Imm {
		return nil
	}
	return set_field(field, il_un(8, u64(value.imm) & 0xff))
}

@(private = "file")
vr_name :: proc "contextless" (register: C28x_Register) -> cstring {
	#partial switch register {
	case .Vr0 ..= .Vr8:
		return VR_NAMES[int(register) - int(C28x_Register.Vr0)]
	}
	return nil
}

@(private = "file")
vr_operand :: proc "contextless" (operand: ^C28x_Operand) -> cstring {
	return vr_name(operand.reg) if operand.kind == .Reg else nil
}

// The name of a register of the VCU with 32 bits, or nil.
@(private = "file")
vcu_register :: proc "contextless" (register: C28x_Register) -> cstring {
	#partial switch register {
	case .Vt0:
		return "vt0"
	case .Vt1:
		return "vt1"
	case .Vstatus:
		return "vstatus"
	case .Vcrc:
		return "vcrc"
	case .Vcrcpoly:
		return "vcrcpoly"
	case .Vcrcsize:
		return "vcrcsize"
	}
	return vr_name(register)
}

// The value of a register, of a half of VRa, or of a pair of state metrics, whose
// odd one is the high half. nil for another operand.
@(private = "file")
read_vcu :: proc "contextless" (operand: ^C28x_Operand) -> ^il.Pure {
	#partial switch operand.kind {
	case .Vsmpair:
		pair := int(operand.imm & 31) * 2
		return il_append(il_varg(VSM_NAMES[pair + 1]), il_varg(VSM_NAMES[pair]))
	case .Reg_Low, .Reg_High:
		name := vr_name(operand.reg)
		if name == nil {
			return nil
		}
		value := il_varg(name)
		return il_unsigned(16, il_shiftr0(value, il_un(8, 16)) if operand.kind == .Reg_High else value)
	case .Reg:
		name := vcu_register(operand.reg)
		return il_varg(name) if name != nil else nil
	}
	return nil
}

// Sets such an operand and keeps the other half of VRa. For another operand it is
// nil and the value is freed.
@(private = "file")
write_vcu :: proc "contextless" (operand: ^C28x_Operand, value: ^il.Pure) -> ^il.Effect {
	#partial switch operand.kind {
	case .Vsmpair:
		pair := int(operand.imm & 31) * 2
		high := il_unsigned(16, il_shiftr0(value, il_un(8, 16)))
		return il_seq(
			il_setg(VSM_NAMES[pair + 1], high),
			il_setg(VSM_NAMES[pair], il_unsigned(16, il_dup(value))),
		)
	case .Reg_Low, .Reg_High:
		name := vr_name(operand.reg)
		if name == nil {
			break
		}
		half := il_unsigned(32, value)
		if operand.kind == .Reg_High {
			low := il_logand(il_varg(name), il_un(32, 0xffff))
			return il_setg(name, il_logor(low, il_shiftl0(half, il_un(8, 16))))
		}
		return il_setg(name, il_logor(il_logand(il_varg(name), il_un(32, 0xffff0000)), half))
	case .Reg:
		if name := vcu_register(operand.reg); name != nil {
			return il_setg(name, value)
		}
	}
	il.rz_il_op_pure_free(value)
	return nil
}

// DSIZE is at the bits 2 to 0 of VCRCSIZE and PSIZE at 20 to 16 (SPRUHS1C table 5-8).
@(private = "file")
set_crc_size :: proc "contextless" (is_polynomial: bool, value: ^il.Pure) -> ^il.Effect {
	low: u64 = 16 if is_polynomial else 0
	mask: u64 = 0x1f0000 if is_polynomial else 0x7
	field := il_logand(il_shiftl0(il_unsigned(32, value), il_un(8, low)), il_un(32, mask))
	kept := il_logand(il_varg("vcrcsize"), il_un(32, ~mask & 0xffffffff))
	return il_setg("vcrcsize", il_logor(kept, field))
}

// VCLEAR, VTCLEAR and VCLEARALL. The latter clears VR0 to VR8, VT0 and VT1 as its
// description says; the comment of an example also names VSM0 to VSM63.
@(private = "file")
lift_clear :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	if instruction.id == .Vclear {
		name := vr_operand(&instruction.ops[0]) if instruction.nops == 1 else nil
		return il_setg(name, il_un(32, 0)) if name != nil else nil
	}
	effect := il_seq(il_setg("vt0", il_un(32, 0)), il_setg("vt1", il_un(32, 0)))
	if instruction.id == .Vclearall {
		for name in VR_NAMES {
			effect = il_seq(effect, il_setg(name, il_un(32, 0)))
		}
	}
	return effect
}

// The address of a constant data address, which the decoder has scaled to bytes.
@(private = "file")
data_address :: proc "contextless" (operand: ^C28x_Operand, bits: u32) -> ^il.Pure {
	return c28x_access_address(bits, il_un(32, u64(operand.imm) / C28X_WORD_BYTES))
}

// The source of a move which is not in the memory of a location.
@(private = "file")
read_move_source :: proc "contextless" (operand: ^C28x_Operand, bits: u32) -> ^il.Pure {
	#partial switch operand.kind {
	case .Dma:
		return il_loadw(bits, data_address(operand, bits))
	case .Mem:
		name := c28x_register32(operand)
		return il_varg(name) if name != nil else nil
	}
	return read_vcu(operand)
}

// VMOV16 to VCRCDSIZE and VCRCPSIZE sets their fields, as its pseudocode says, and
// not the halves which its title names.
@(private = "file")
write_move_target :: proc "contextless" (operand: ^C28x_Operand, bits: u32, value: ^il.Pure) -> ^il.Effect {
	switch {
	case c28x_is_register(operand, .Vcrcpsize):
		return set_crc_size(true, value)
	case c28x_is_register(operand, .Vcrcdsize):
		return set_crc_size(false, value)
	case operand.kind == .Dma:
		return il_storew(data_address(operand, bits), value)
	case operand.kind == .Mem:
		if name := c28x_register32(operand); name != nil {
			return il_setg(name, value)
		}
		il.rz_il_op_pure_free(value)
		return nil
	}
	return write_vcu(operand, value)
}

// VMOV32 and VMOV16. The width is the one of the mnemonic, for any width with which
// the row prints its location. A load of ACC from a data address sets N and Z, like
// MOV32, which has the same opcode.
@(private = "file")
lift_move :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target, source := &instruction.ops[0], &instruction.ops[1]
	if instruction.nops != 2 {
		return nil
	}
	is_wide := instruction.id == .Vmov32
	bits: u32 = 32 if is_wide else 16
	if !c28x_is_memory(target) && c28x_is_memory(source) {
		write := write_move_target(target, bits, il_varl("mv"))
		if write == nil {
			return nil
		}
		return c28x_access_as(source, is_wide, il_seq(il_setl("mv", c28x_load(bits)), write))
	}
	value := read_move_source(source, bits)
	if value == nil {
		return nil
	}
	if c28x_is_memory(target) {
		return c28x_access_as(target, is_wide, c28x_store(bits, value))
	}
	write := write_move_target(target, bits, value)
	if write == nil || source.kind != .Dma || target.reg != .Acc {
		return write
	}
	return il_seq(write, c28x_set_nz_of("acc"))
}

// VMOVZI, VMOVXI and VMOVIX load the low half and clear the high one, load the low
// half, and load the high half.
@(private = "file")
lift_move_constant :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target, source := &instruction.ops[0], &instruction.ops[1]
	if instruction.nops != 2 || source.kind != .Imm {
		return nil
	}
	constant := u64(source.imm) & 0xffff
	if instruction.id == .Vmovzi {
		return write_vcu(target, il_un(32, constant))
	}
	old := read_vcu(target)
	if old == nil {
		return nil
	}
	if instruction.id == .Vmovxi {
		return write_vcu(target, il_logor(il_logand(old, il_un(32, 0xffff0000)), il_un(32, constant)))
	}
	return write_vcu(target, il_logor(il_logand(old, il_un(32, 0xffff)), il_un(32, constant << 16)))
}

// VMOVD32 loads VRa and copies the value two words upwards, as its pseudocode says.
// Its text has the other direction.
@(private = "file")
lift_move_delay :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	source := &instruction.ops[1]
	if instruction.nops != 2 || !c28x_is_memory(source) {
		return nil
	}
	write := write_vcu(&instruction.ops[0], il_varl("mv"))
	if write == nil {
		return nil
	}
	body := il_seq(il_setl("mv", c28x_load(32)), write, il_storew(c28x_address_above(2, 32), il_varl("mv")))
	return c28x_access_as(source, true, body)
}

@(private = "file")
lift_swap :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	left, right := vr_operand(&instruction.ops[0]), vr_operand(&instruction.ops[1])
	if instruction.nops != 2 || left == nil || right == nil {
		return nil
	}
	return il_seq(il_setl("sa", il_varg(left)), il_setg(left, il_varg(right)), il_setg(right, il_varl("sa")))
}

@(private = "file")
lift_xor_move :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target, source := vr_operand(&instruction.ops[0]), &instruction.ops[1]
	if instruction.nops != 2 || target == nil || !c28x_is_memory(source) {
		return nil
	}
	return c28x_access_as(source, true, il_setg(target, il_logxor(il_varg(target), c28x_load(32))))
}

@(private = "file")
lift_set_crc_size :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	polynomial, data := &instruction.ops[0], &instruction.ops[1]
	if instruction.nops != 2 || polynomial.kind != .Immdec || data.kind != .Immcolon {
		return nil
	}
	return il_seq(
		set_crc_size(true, il_un(8, u64(polynomial.imm) & 0x1f)),
		set_crc_size(false, il_un(8, u64(data.imm) & 0x7)),
	)
}

// The low byte of a local with its bits in reverse order.
@(private = "file")
reverse8 :: proc "contextless" (local: cstring) -> ^il.Pure {
	result := il_un(32, 0)
	for i in u64(0) ..< 8 {
		bit := il_logand(il_shiftr0(il_varl(local), il_un(8, i)), il_un(32, 1))
		result = il_logor(result, il_shiftl0(bit, il_un(8, 7 - i)))
	}
	return result
}

// Reads the word "cb" and sets "cd" to its low or high byte, which CRCMSGFLIP
// reverses if the instruction works on whole bytes.
@(private = "file")
load_crc_byte :: proc "contextless" (is_high, is_whole: bool) -> ^il.Effect {
	byte := il_shiftr0(il_varl("cb"), il_un(8, 8)) if is_high else il_varl("cb")
	load := il_setl("cb", il_unsigned(32, c28x_load(16)))
	select := il_setl("cd", il_logand(byte, il_un(32, 0xff)))
	if !is_whole {
		return il_seq(load, select)
	}
	return il_seq(load, select, il_setl("cd", il_ite(test_field(.Crc_Flip), reverse8("cd"), il_varl("cd"))))
}

// The bits of VCRC outside of the CRC stay as they are.
@(private = "file")
set_crc :: proc "contextless" (other_bits: ^il.Pure) -> ^il.Effect {
	return il_setg("vcrc", il_logor(il_logand(il_varg("vcrc"), other_bits), il_varl("cr")))
}

// The instructions for a CRC with a fixed polynomial. They take the most significant
// bit of a byte first and keep the CRC in VCRC from bit 0 on. The tables of TI's
// linker are these CRCs from zero over the low byte of each word and then the high one.
@(private = "file")
lift_crc :: proc "contextless" (instruction: ^C28x_Instruction, width: u64, polynomial: u64, is_high: bool) -> ^il.Effect {
	source := &instruction.ops[0]
	if instruction.nops != 1 || !c28x_is_memory(source) {
		return nil
	}
	mask := u64(1) << width - 1
	seed := il_logand(il_varg("vcrc"), il_un(32, mask))
	body := il_seq(load_crc_byte(is_high, true), il_setl("cr", il_logxor(seed, il_shiftl0(il_varl("cd"), il_un(8, width - 8)))))
	for _ in 0 ..< 8 {
		shifted := il_logand(il_shiftl0(il_varl("cr"), il_un(8, 1)), il_un(32, mask))
		is_top_set := il_non_zero(il_logand(il_varl("cr"), il_un(32, 1 << (width - 1))))
		next := il_ite(is_top_set, il_logxor(shifted, il_un(32, polynomial)), il_dup(shifted))
		body = il_seq(body, il_setl("cr", next))
	}
	body = il_seq(body, set_crc(il_un(32, ~mask & 0xffffffff)))
	return c28x_access_as(source, false, body)
}

// VCRCL and VCRCH: the CRC of DSIZE + 1 bits of a byte, right justified, with the
// polynomial of PSIZE + 1 bits in VCRCPOLY (SPRUHS1C tables 4-3 and 4-4). The locals
// are "gd" for the number of data bits, "gw" for the ones of the CRC, "gm" for its
// mask and "gp" for the polynomial.
@(private = "file")
lift_general_crc :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	source := &instruction.ops[0]
	if instruction.nops != 1 || !c28x_is_memory(source) {
		return nil
	}
	data_bits := il_add(il_logand(il_varg("vcrcsize"), il_un(32, 7)), il_un(32, 1))
	size := il_logand(il_shiftr0(il_varg("vcrcsize"), il_un(8, 16)), il_un(32, 0x1f))
	sizes := il_seq(
		il_setl("gd", data_bits),
		il_setl("gw", il_add(size, il_un(32, 1))),
		il_setl("gm", il_unsigned(32, il_sub(il_shiftl0(il_un(64, 1), il_varl("gw")), il_un(64, 1)))),
		il_setl("gp", il_logand(il_varg("vcrcpoly"), il_varl("gm"))),
	)
	// CRCMSGFLIP reverses only the bits of the data, which are at the top of the
	// reversed byte.
	flipped := il_shiftr0(reverse8("cd"), il_sub(il_un(32, 8), il_varl("gd")))
	data_mask := il_sub(il_shiftl0(il_un(32, 1), il_varl("gd")), il_un(32, 1))
	body := il_seq(
		sizes,
		load_crc_byte(instruction.id == .Vcrch, false),
		il_setl("cd", il_logand(il_ite(test_field(.Crc_Flip), flipped, il_varl("cd")), data_mask)),
		il_setl("cr", il_logand(il_varg("vcrc"), il_varl("gm"))),
	)
	for i in u64(0) ..< 8 {
		position := il_sub(il_sub(il_varl("gd"), il_un(32, 1)), il_un(32, i))
		bit := il_logand(il_shiftr0(il_varl("cd"), position), il_un(32, 1))
		top := il_logand(il_shiftr0(il_varl("cr"), il_sub(il_varl("gw"), il_un(32, 1))), il_un(32, 1))
		shifted := il_logand(il_shiftl0(il_varl("cr"), il_un(8, 1)), il_varl("gm"))
		next := il_ite(il_non_zero(il_logxor(bit, top)), il_logxor(shifted, il_varl("gp")), il_dup(shifted))
		has_bit := il_ult(il_un(32, i), il_varl("gd"))
		body = il_seq(body, il_setl("cr", il_ite(has_bit, next, il_varl("cr"))))
	}
	body = il_seq(body, set_crc(il_lognot(il_varl("gm"))))
	return c28x_access_as(source, false, body)
}

// VSWAPCRC swaps the low two bytes of VCRC.
@(private = "file")
lift_swap_crc :: proc "contextless" () -> ^il.Effect {
	low := il_shiftl0(il_logand(il_varg("vcrc"), il_un(32, 0xff)), il_un(8, 8))
	high := il_logand(il_shiftr0(il_varg("vcrc"), il_un(8, 8)), il_un(32, 0xff))
	kept := il_logand(il_varg("vcrc"), il_un(32, 0xffff0000))
	return il_setg("vcrc", il_logor(kept, il_logor(low, high)))
}

// The shifts of VRa by a constant. VASHL32 sets OVFR if the signed result overflows
// and saturates it only with SAT. VASHR32 with RND adds half of the last bit which it
// shifts out (SPRUHS1C section 5.6).
@(private = "file")
lift_shift :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target, count := vr_operand(&instruction.ops[0]), &instruction.ops[1]
	if instruction.nops != 2 || target == nil || count.kind != .Vshl && count.kind != .Vshr {
		return nil
	}
	n := u64(count.imm) & 31
	#partial switch instruction.id {
	case .Vlshl32:
		return il_setg(target, il_shiftl0(il_varg(target), il_un(8, n)))
	case .Vlshr32:
		return il_setg(target, il_shiftr0(il_varg(target), il_un(8, n)))
	case .Vashr32:
		half := il_un(64, 1 << (n - 1) if n != 0 else 0)
		rounded := il_shiftra(il_add(il_signed(64, il_varg(target)), half), il_un(8, n))
		truncated := il_shiftra(il_signed(64, il_varg(target)), il_un(8, n))
		return il_setg(target, il_ite(test_field(.Round), il_unsigned(32, rounded), il_unsigned(32, truncated)))
	}
	overflow := il_inv(il_eq(il_varl("sw"), il_signed(64, il_unsigned(32, il_varl("sw")))))
	limit := il_ite(il_msb(il_varg(target)), il_un(32, 0x80000000), il_un(32, 0x7fffffff))
	is_saturated := il_and(test_field(.Saturate), il_varl("so"))
	flag := il_ite(il_or(test_field(.Overflow_Real), il_varl("so")), il_un(8, 1), il_un(8, 0))
	return il_seq(
		il_setl("sw", il_shiftl0(il_signed(64, il_varg(target)), il_un(8, n))),
		il_setl("so", overflow),
		set_field(.Overflow_Real, flag),
		il_setg(target, il_ite(is_saturated, limit, il_unsigned(32, il_varl("sw")))),
	)
}

// VINC and VDEC VRaL, which wraps and changes no flag, alone or next to a parallel
// VMOV32 VRb,mem32.
@(private = "file")
lift_inc_dec :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target := &instruction.ops[0]
	is_parallel := instruction.nops == 4 && instruction.ops[1].kind == .Par
	if instruction.nops != 1 && !is_parallel || target.kind != .Reg_Low {
		return nil
	}
	old := read_vcu(target)
	if old == nil {
		return nil
	}
	add_or_sub := il_add if instruction.id == .Vinc else il_sub
	write := write_vcu(target, add_or_sub(old, il_un(16, 1)))
	if !is_parallel {
		return write
	}
	source := &instruction.ops[3]
	load := write_vcu(&instruction.ops[2], c28x_load(32)) if c28x_is_memory(source) else nil
	if load == nil {
		il.rz_il_op_effect_free(write)
		return nil
	}
	return c28x_access_as(source, true, il_seq(write, load))
}

@(private = "file")
Swap :: struct {
	mask, distance: u64,
}

@(rodata, private = "file")
SWAPS := [5]Swap{{0x55555555, 1}, {0x33333333, 2}, {0x0f0f0f0f, 4}, {0x00ff00ff, 8}, {0x0000ffff, 16}}

// VBITFLIP reverses the bits of VRa and VREVB its bytes: neighbouring groups of a
// growing size are swapped, from single bits or from bytes on.
@(private = "file")
lift_reverse :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target := vr_operand(&instruction.ops[0])
	if instruction.nops != 1 || target == nil {
		return nil
	}
	effect := il_setl("rv", il_varg(target))
	for swap in SWAPS {
		if instruction.id == .Vrevb && swap.distance < 8 {
			continue
		}
		low := il_shiftl0(il_logand(il_varl("rv"), il_un(32, swap.mask)), il_un(8, swap.distance))
		high := il_logand(il_shiftr0(il_varl("rv"), il_un(8, swap.distance)), il_un(32, swap.mask))
		effect = il_seq(effect, il_setl("rv", il_logor(low, high)))
	}
	return il_seq(effect, il_setg(target, il_varl("rv")))
}

// The effect of an instruction of the VCU, or nil if it has none yet.
c28x_lift_vcu :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	#partial switch instruction.id {
	case .Vsetshl:
		return set_field_to_operand(instruction, .Shift_Left)
	case .Vsetshr:
		return set_field_to_operand(instruction, .Shift_Right)
	case .Vsetk:
		return set_field_to_operand(instruction, .K)
	case .Vsaton, .Vsatoff:
		return set_field(.Saturate, il_un(8, u64(instruction.id == .Vsaton)))
	case .Vrndon, .Vrndoff:
		return set_field(.Round, il_un(8, u64(instruction.id == .Vrndon)))
	case .A_Vclrovfi:
		// The page of the VCU-II says "real", the one of the first VCU and the
		// description of VSTATUS name the imaginary flag.
		return set_field(.Overflow_Imaginary, il_un(8, 0))
	case .A_Vclrovfr:
		return set_field(.Overflow_Real, il_un(8, 0))
	case .Vsetcpack, .Vclrcpack:
		return set_field(.Cpack, il_un(8, u64(instruction.id == .Vsetcpack)))
	case .Vsetopack, .Vclropack:
		return set_field(.Opack, il_un(8, u64(instruction.id == .Vsetopack)))
	case .Vsetcrcmsgflip, .Vclrcrcmsgflip:
		return set_field(.Crc_Flip, il_un(8, u64(instruction.id == .Vsetcrcmsgflip)))
	case .Vclrdive:
		return set_field(.Dive, il_un(8, 0))
	case .Vclear, .Vclearall, .Vtclear:
		return lift_clear(instruction)
	case .Vcrcclr:
		return il_setg("vcrc", il_un(32, 0))
	case .Vnop:
		return il_nop()
	case .Vmov32, .Vmov16:
		return lift_move(instruction)
	case .Vmovzi, .Vmovxi, .Vmovix:
		return lift_move_constant(instruction)
	case .Vmovd32:
		return lift_move_delay(instruction)
	case .Vswap32:
		return lift_swap(instruction)
	case .Vxormov32:
		return lift_xor_move(instruction)
	case .Vsetcrcsize:
		return lift_set_crc_size(instruction)
	case .Vcrc8l_1, .Vcrc8h_1:
		return lift_crc(instruction, 8, 0x07, instruction.id == .Vcrc8h_1)
	case .Vcrc16p1l_1, .Vcrc16p1h_1:
		return lift_crc(instruction, 16, 0x8005, instruction.id == .Vcrc16p1h_1)
	case .Vcrc16p2l_1, .Vcrc16p2h_1:
		return lift_crc(instruction, 16, 0x1021, instruction.id == .Vcrc16p2h_1)
	case .Vcrc24l_1, .Vcrc24h_1:
		return lift_crc(instruction, 24, 0x5d6dcb, instruction.id == .Vcrc24h_1)
	case .Vcrc32l_1, .Vcrc32h_1:
		return lift_crc(instruction, 32, 0x04c11db7, instruction.id == .Vcrc32h_1)
	case .Vcrc32p2l_1, .Vcrc32p2h_1:
		// The pages in SPRUHS1C repeat the first polynomial. This one is from TI's
		// note SPRACR3 and gives the tables CRC32_C of TI's linker.
		return lift_crc(instruction, 32, 0x1edc6f41, instruction.id == .Vcrc32p2h_1)
	case .Vcrcl, .Vcrch:
		return lift_general_crc(instruction)
	case .Vswapcrc:
		return lift_swap_crc()
	case .Vlshl32, .Vlshr32, .Vashl32, .Vashr32:
		return lift_shift(instruction)
	case .Vinc, .Vdec:
		return lift_inc_dec(instruction)
	case .Vbitflip, .Vrevb:
		return lift_reverse(instruction)
	}
	return nil
}
