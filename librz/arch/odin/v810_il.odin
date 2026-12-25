// SPDX-FileCopyrightText: 2024 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the V810.
package rz_arch

import il "rz:il/odin"
import util "rz:util/odin"

@(private = "file")
SYSTEM_REGISTERS :: 32

@(private = "file")
LINK_REGISTER :: 31

// Holds the remainder of a division and the upper half of a product.
@(private = "file")
SECOND_RESULT :: 30

// The general registers, the system registers, and nil as the end of the list.
@(rodata, private = "file")
REGISTERS := [65]cstring {
	0x00 = "r0",
	0x01 = "r1",
	0x02 = "r2",
	0x03 = "r3",
	0x04 = "r4",
	0x05 = "r5",
	0x06 = "r6",
	0x07 = "r7",
	0x08 = "r8",
	0x09 = "r9",
	0x0a = "r10",
	0x0b = "r11",
	0x0c = "r12",
	0x0d = "r13",
	0x0e = "r14",
	0x0f = "r15",
	0x10 = "r16",
	0x11 = "r17",
	0x12 = "r18",
	0x13 = "r19",
	0x14 = "r20",
	0x15 = "r21",
	0x16 = "r22",
	0x17 = "r23",
	0x18 = "r24",
	0x19 = "r25",
	0x1a = "r26",
	0x1b = "r27",
	0x1c = "r28",
	0x1d = "r29",
	0x1e = "r30",
	0x1f = "r31",
	0x20 = "EIPC",
	0x21 = "EIPSW",
	0x22 = "FEPC",
	0x23 = "FEPSW",
	0x24 = "ECR",
	0x25 = "PSW",
	0x26 = "PIR",
	0x27 = "TKCW",
	0x28 = "Reserved_8",
	0x29 = "Reserved_9",
	0x2a = "Reserved_10",
	0x2b = "Reserved_11",
	0x2c = "Reserved_12",
	0x2d = "Reserved_13",
	0x2e = "Reserved_14",
	0x2f = "Reserved_15",
	0x30 = "Reserved_16",
	0x31 = "Reserved_17",
	0x32 = "Reserved_18",
	0x33 = "Reserved_19",
	0x34 = "Reserved_20",
	0x35 = "Reserved_21",
	0x36 = "Reserved_22",
	0x37 = "Reserved_23",
	0x38 = "CHCW",
	0x39 = "ADTRE",
	0x3a = "Reserved_26",
	0x3b = "Reserved_27",
	0x3c = "Reserved_28",
	0x3d = "Reserved_29",
	0x3e = "Reserved_30",
	0x3f = "Reserved_31",
}

// The bits of the PSW which are used here.
@(private = "file")
Status_Flag :: enum u32 {
	Zero            = 0,
	Sign            = 1,
	Overflow        = 2,
	Carry           = 3,
	Zero_Division   = 7,
	Reserved_Number = 9,
	NMI_Pending     = 15,
}

@(private = "file")
Flag_Value :: struct {
	flag:  Status_Flag,
	value: ^il.Pure,
}

v810_il_config :: proc "c" (analysis: ^Analysis) -> ^Analysis_IL_Config {
	if !util.precondition(analysis != nil) {
		return nil
	}
	config := rz_analysis_il_config_new(32, false, 32)
	config.reg_bindings = raw_data(REGISTERS[:])
	return config
}

@(private = "file")
general :: #force_inline proc "contextless" (index: u8) -> cstring {
	return REGISTERS[index & 0x1f]
}

@(private = "file")
system :: #force_inline proc "contextless" (index: u8) -> cstring {
	return REGISTERS[SYSTEM_REGISTERS + index & 0x1f]
}

@(private = "file")
value1 :: proc "contextless" (instruction: ^V810_Instruction) -> ^il.Pure {
	return il_varg(general(instruction.reg1))
}

@(private = "file")
value2 :: proc "contextless" (instruction: ^V810_Instruction) -> ^il.Pure {
	return il_varg(general(instruction.reg2))
}

@(private = "file")
float1 :: proc "contextless" (instruction: ^V810_Instruction) -> ^il.Pure {
	return il_floatv32(value1(instruction))
}

@(private = "file")
float2 :: proc "contextless" (instruction: ^V810_Instruction) -> ^il.Pure {
	return il_floatv32(value2(instruction))
}

@(private = "file")
set2 :: proc "contextless" (instruction: ^V810_Instruction, value: ^il.Pure) -> ^il.Effect {
	return il_setg(general(instruction.reg2), value)
}

@(private = "file")
signed_half :: proc "contextless" (instruction: ^V810_Instruction) -> ^il.Pure {
	return il_s32(i64(i16(instruction.half)))
}

@(private = "file")
unsigned_half :: proc "contextless" (instruction: ^V810_Instruction) -> ^il.Pure {
	return il_u32(u64(instruction.half))
}

@(private = "file")
result :: #force_inline proc "contextless" () -> ^il.Pure {
	return il_varl("result")
}

@(private = "file")
flag_is_set :: proc "contextless" (flag: Status_Flag) -> ^il.Pure {
	bit := il_let(
		"_v_parent",
		il_varg("PSW"),
		il_logand(il_shiftr0(il_varlp("_v_parent"), il_u32(u64(flag))), il_u32(1)),
	)
	return il_let("_v_part", bit, il_non_zero(il_varlp("_v_part")))
}

// Set only the given flags of the PSW, which keeps its other bits.
@(private = "file")
set_flags :: proc "contextless" (values: ..Flag_Value) -> ^il.Effect {
	mask: u32
	bits: ^il.Pure
	for item in values {
		mask |= 1 << u32(item.flag)
		bit := il_shiftl0(il_bool_to_bv(item.value, 32), il_u32(u64(item.flag)))
		bits = il_logor(bits, bit) if bits != nil else bit
	}
	return il_setg("PSW", il_logor(il_logand(il_varg("PSW"), il_u32(u64(~mask))), bits))
}

// The second operand, which is the subtrahend, divisor or distance.
@(private = "file")
source :: proc "contextless" (instruction: ^V810_Instruction) -> ^il.Pure {
	#partial switch instruction.opcode {
	case .Add_Immediate, .Cmp_Immediate:
		return il_s32(i64(v810_sign_extend(u32(instruction.reg1), 5)))
	case .Addi:
		return signed_half(instruction)
	case .Shl, .Shr, .Sar:
		return il_logand(value1(instruction), il_u32(0x1f))
	case .Shl_Immediate, .Shr_Immediate, .Sar_Immediate:
		return il_u32(u64(instruction.reg1))
	case .Caxi:
		return il_varl("_tmp")
	}
	return value1(instruction)
}

// The last bit which a shift moves out, if it moves one, is the bit at the
// given distance to the right.
@(private = "file")
shifted_out :: proc "contextless" (instruction: ^V810_Instruction, distance: ^il.Pure) -> ^il.Pure {
	return il_and(il_non_zero(source(instruction)), il_lsb(il_shiftr0(value2(instruction), distance)))
}

// Infinities and not-numbers are no valid operands.
@(private = "file")
is_reserved :: proc "contextless" (value: ^il.Pure) -> ^il.Pure {
	return il_let("_x", value, il_or(il_is_fnan(il_varlp("_x")), il_is_finf(il_varlp("_x"))))
}

// FRO and FZD stay set until the program clears them.
@(private = "file")
update_float_flags :: proc "contextless" (instruction: ^V810_Instruction) -> ^il.Effect {
	carry := Flag_Value{.Carry, il_flt(result(), il_f32(0))}
	overflow := Flag_Value{.Overflow, il_false()}
	sign := Flag_Value{.Sign, il_flt(result(), il_f32(0))}
	zero := Flag_Value{.Zero, il_is_fzero(result())}
	if instruction.extension == .Word_To_Float {
		return set_flags(carry, overflow, sign, zero)
	}
	has_reserved := il_or(is_reserved(float1(instruction)), is_reserved(float2(instruction)))
	reserved := Flag_Value{.Reserved_Number, il_or(flag_is_set(.Reserved_Number), has_reserved)}
	if instruction.extension == .Divf {
		is_number := il_inv(il_or(il_is_fzero(float2(instruction)), is_reserved(float2(instruction))))
		is_division_by_zero := il_and(il_is_fzero(float1(instruction)), is_number)
		return set_flags(carry, overflow, sign, zero, reserved, {.Zero_Division, il_or(flag_is_set(.Zero_Division), is_division_by_zero)})
	}
	return set_flags(carry, overflow, sign, zero, reserved)
}

// Set the flags of the instruction. This has to happen before the operands are
// overwritten, and after the local variable "result" was set.
@(private = "file")
update_flags :: proc "contextless" (instruction: ^V810_Instruction) -> ^il.Effect {
	#partial switch instruction.opcode {
	case .Andi:
		return set_flags({.Overflow, il_false()}, {.Sign, il_false()}, {.Zero, il_is_zero(result())})
	case .Div:
		return set_flags(
			{.Overflow, il_and(il_eq(value2(instruction), il_u32(0x80000000)), il_eq(value1(instruction), il_u32(0xffffffff)))},
			{.Sign, il_msb(result())},
			{.Zero, il_is_zero(result())},
		)
	case .Mul, .Mulu:
		extended := il_unsigned(32, result())
		extended = il_signed(64, extended) if instruction.opcode == .Mul else il_unsigned(64, extended)
		return set_flags(
			{.Overflow, il_ne(result(), extended)},
			{.Sign, il_msb(il_unsigned(32, result()))},
			{.Zero, il_is_zero(il_unsigned(32, result()))},
		)
	case .Cmp, .Cmp_Immediate, .Sub, .Caxi:
		signs := il_logand(
			il_logxor(value2(instruction), source(instruction)),
			il_logxor(value2(instruction), result()),
		)
		return set_flags(
			{.Carry, il_ult(value2(instruction), source(instruction))},
			{.Overflow, il_msb(signs)},
			{.Sign, il_msb(result())},
			{.Zero, il_is_zero(result())},
		)
	case .Add, .Add_Immediate, .Addi:
		augend := general(instruction.reg1 if instruction.opcode == .Addi else instruction.reg2)
		signs := il_logand(
			il_logxor(il_varg(augend), result()),
			il_logxor(source(instruction), result()),
		)
		return set_flags(
			{.Carry, il_ult(result(), il_varg(augend))},
			{.Overflow, il_msb(signs)},
			{.Sign, il_msb(result())},
			{.Zero, il_is_zero(result())},
		)
	case .Sar, .Sar_Immediate, .Shr, .Shr_Immediate:
		return set_flags(
			{.Carry, shifted_out(instruction, il_sub(source(instruction), il_u32(1)))},
			{.Overflow, il_false()},
			{.Sign, il_msb(result())},
			{.Zero, il_is_zero(result())},
		)
	case .Shl, .Shl_Immediate:
		return set_flags(
			{.Carry, shifted_out(instruction, il_sub(il_u32(32), source(instruction)))},
			{.Overflow, il_false()},
			{.Sign, il_msb(result())},
			{.Zero, il_is_zero(result())},
		)
	case .Extended:
		return set_flags(
			{.Overflow, il_false()},
			{.Sign, il_msb(result())},
			{.Zero, il_is_zero(result())},
			{.Reserved_Number, il_or(flag_is_set(.Reserved_Number), is_reserved(float1(instruction)))},
		)
	}
	return set_flags({.Overflow, il_false()}, {.Sign, il_msb(result())}, {.Zero, il_is_zero(result())})
}

@(private = "file")
lift_operation :: proc "contextless" (instruction: ^V810_Instruction, value: ^il.Pure) -> ^il.Effect {
	return il_seq(il_setl("result", value), update_flags(instruction), set2(instruction, result()))
}

@(private = "file")
lift_float :: proc "contextless" (instruction: ^V810_Instruction, value: ^il.Pure) -> ^il.Effect {
	return il_seq(il_setl("result", value), update_float_flags(instruction), set2(instruction, il_f2bv(result())))
}

@(private = "file")
lift_division :: proc "contextless" (instruction: ^V810_Instruction, quotient: ^il.Pure) -> ^il.Effect {
	return il_seq(
		il_setl("result", quotient),
		// il_smod() has the sign of the divisor, but this one the sign of the dividend
		il_setl("_remainder", il_sub(value2(instruction), il_mul(result(), value1(instruction)))),
		update_flags(instruction),
		// If the register is r30, it holds the quotient
		il_setg(general(SECOND_RESULT), il_varl("_remainder")),
		set2(instruction, result()),
	)
}

@(private = "file")
lift_multiplication :: proc "contextless" (instruction: ^V810_Instruction, product: ^il.Pure) -> ^il.Effect {
	return il_seq(
		il_setl("result", product),
		update_flags(instruction),
		// If the register is r30, it holds the lower half
		il_setg(general(SECOND_RESULT), il_unsigned(32, il_shiftr0(result(), il_u32(32)))),
		set2(instruction, il_unsigned(32, result())),
	)
}

// Set the address of a value with the given number of bits. It is aligned,
// because the lowest bits are ignored.
@(private = "file")
set_address :: proc "contextless" (instruction: ^V810_Instruction, bits: u32) -> ^il.Effect {
	address := il_add(value1(instruction), signed_half(instruction))
	if bits > 8 {
		address = il_logand(address, il_u32(u64(~(bits / 8 - 1))))
	}
	return il_setl("_adr", address)
}

@(private = "file")
lift_load :: proc "contextless" (instruction: ^V810_Instruction, bits: u32, is_signed: bool) -> ^il.Effect {
	value := il_loadw(bits, il_varl("_adr"))
	if bits < 32 {
		value = il_unsigned(32, value)
		if is_signed {
			value = il_let("_v", value, il_sextract32(il_varlp("_v"), il_u32(0), il_u32(u64(bits))))
		}
	}
	return il_seq(set_address(instruction, bits), set2(instruction, value))
}

@(private = "file")
lift_store :: proc "contextless" (instruction: ^V810_Instruction, bits: u32) -> ^il.Effect {
	value := value2(instruction)
	if bits < 32 {
		value = il_unsigned(bits, value)
	}
	return il_seq(set_address(instruction, bits), il_storew(il_varl("_adr"), value))
}

@(private = "file")
lift_return :: proc "contextless" () -> ^il.Effect {
	return il_seq(
		il_setl("_pc", il_ite(flag_is_set(.NMI_Pending), il_varg("FEPC"), il_varg("EIPC"))),
		il_setg("PSW", il_ite(flag_is_set(.NMI_Pending), il_varg("FEPSW"), il_varg("EIPSW"))),
		il_jmp(il_varl("_pc")),
	)
}

// Compare the register with the memory, and exchange them if they are equal.
@(private = "file")
lift_exchange :: proc "contextless" (instruction: ^V810_Instruction) -> ^il.Effect {
	return il_seq(
		set_address(instruction, 32),
		il_setl("_tmp", il_loadw(32, il_varl("_adr"))),
		il_setl("result", il_sub(value2(instruction), il_varl("_tmp"))),
		update_flags(instruction),
		il_branch(
			il_is_zero(result()),
			il_seq(
				il_storew(il_varl("_adr"), il_varg(general(SECOND_RESULT))),
				set2(instruction, il_varl("_tmp")),
			),
			il_seq(il_storew(il_varl("_adr"), il_varl("_tmp")), set2(instruction, il_varl("_tmp"))),
		),
	)
}

@(private = "file")
is_less :: proc "contextless" () -> ^il.Pure {
	return il_xor(flag_is_set(.Sign), flag_is_set(.Overflow))
}

@(private = "file")
lift_condition :: proc "contextless" (condition: V810_Condition) -> ^il.Pure {
	switch condition {
	case .Overflow:
		return flag_is_set(.Overflow)
	case .No_Overflow:
		return il_inv(flag_is_set(.Overflow))
	case .Lower:
		return flag_is_set(.Carry)
	case .Not_Lower:
		return il_inv(flag_is_set(.Carry))
	case .Equal:
		return flag_is_set(.Zero)
	case .Not_Equal:
		return il_inv(flag_is_set(.Zero))
	case .Not_Higher:
		return il_or(flag_is_set(.Carry), flag_is_set(.Zero))
	case .Higher:
		return il_inv(il_or(flag_is_set(.Carry), flag_is_set(.Zero)))
	case .Negative:
		return flag_is_set(.Sign)
	case .Positive:
		return il_inv(flag_is_set(.Sign))
	case .Less:
		return is_less()
	case .Greater_Same:
		return il_inv(is_less())
	case .Less_Equal:
		return il_or(is_less(), flag_is_set(.Zero))
	case .Greater:
		return il_inv(il_or(is_less(), flag_is_set(.Zero)))
	case .Always:
		return il_true()
	case .Never:
	}
	return il_false()
}

@(private = "file")
lift_jump :: proc "contextless" (instruction: ^V810_Instruction, pc: u32) -> ^il.Effect {
	return il_seq(
		il_setl("_pc", il_add(il_u32(u64(pc)), il_s32(i64(instruction.displacement)))),
		il_jmp(il_varl("_pc")),
	)
}

@(private = "file")
lift_extended :: proc "contextless" (instruction: ^V810_Instruction) -> ^il.Effect {
	switch instruction.extension {
	case .Cmpf:
		difference := il_fsub(.Nearest_Even, float2(instruction), float1(instruction))
		return il_seq(il_setl("result", difference), update_float_flags(instruction))
	case .Word_To_Float:
		return lift_float(instruction, il_sint2f(.Binary32, .Nearest_Even, value1(instruction)))
	case .Float_To_Word:
		return lift_operation(instruction, il_f2sint(32, .Nearest_Even, float1(instruction)))
	case .Truncate:
		return lift_operation(instruction, il_f2sint(32, .To_Zero, float1(instruction)))
	case .Addf:
		return lift_float(instruction, il_fadd(.Nearest_Even, float2(instruction), float1(instruction)))
	case .Subf:
		return lift_float(instruction, il_fsub(.Nearest_Even, float2(instruction), float1(instruction)))
	case .Mulf:
		return lift_float(instruction, il_fmul(.Nearest_Even, float2(instruction), float1(instruction)))
	case .Divf:
		return lift_float(instruction, il_fdiv(.Nearest_Even, float2(instruction), float1(instruction)))
	case .Xb, .Xh, .Rev, .Mpyhw:
	}
	return il_nop()
}

// nil for the bit string instructions, whose lifting is not supported.
v810_lift :: proc "contextless" (instruction: ^V810_Instruction, pc: u32) -> ^il.Effect {
	#partial switch instruction.opcode {
	case .Mov:
		return set2(instruction, value1(instruction))
	case .Mov_Immediate:
		return set2(instruction, il_s32(i64(v810_sign_extend(u32(instruction.reg1), 5))))
	case .Movhi:
		return set2(instruction, il_add(value1(instruction), il_shiftl0(unsigned_half(instruction), il_u32(16))))
	case .Movea:
		return set2(instruction, il_add(value1(instruction), signed_half(instruction)))
	case .Load_System_Register:
		return il_setg(system(instruction.reg1), value2(instruction))
	case .Read_System_Register:
		return set2(instruction, il_varg(system(instruction.reg1)))
	case .Not:
		return lift_operation(instruction, il_lognot(value1(instruction)))
	case .Div:
		return lift_division(instruction, il_sdiv(value2(instruction), value1(instruction)))
	case .Divu:
		return lift_division(instruction, il_div(value2(instruction), value1(instruction)))
	case .Mul:
		return lift_multiplication(instruction, il_mul(il_signed(64, value2(instruction)), il_signed(64, value1(instruction))))
	case .Mulu:
		return lift_multiplication(instruction, il_mul(il_unsigned(64, value2(instruction)), il_unsigned(64, value1(instruction))))
	case .Or:
		return lift_operation(instruction, il_logor(value2(instruction), value1(instruction)))
	case .Ori:
		return lift_operation(instruction, il_logor(value1(instruction), unsigned_half(instruction)))
	case .Xor:
		return lift_operation(instruction, il_logxor(value2(instruction), value1(instruction)))
	case .Xori:
		return lift_operation(instruction, il_logxor(value1(instruction), unsigned_half(instruction)))
	case .And:
		return lift_operation(instruction, il_logand(value2(instruction), value1(instruction)))
	case .Andi:
		return lift_operation(instruction, il_logand(value1(instruction), unsigned_half(instruction)))
	case .Cmp, .Cmp_Immediate:
		return il_seq(il_setl("result", il_sub(value2(instruction), source(instruction))), update_flags(instruction))
	case .Sub:
		return lift_operation(instruction, il_sub(value2(instruction), source(instruction)))
	case .Add, .Add_Immediate:
		return lift_operation(instruction, il_add(value2(instruction), source(instruction)))
	case .Addi:
		return lift_operation(instruction, il_add(value1(instruction), source(instruction)))
	case .Shr, .Shr_Immediate:
		return lift_operation(instruction, il_shiftr0(value2(instruction), source(instruction)))
	case .Sar, .Sar_Immediate:
		return lift_operation(instruction, il_shiftra(value2(instruction), source(instruction)))
	case .Shl, .Shl_Immediate:
		return lift_operation(instruction, il_shiftl0(value2(instruction), source(instruction)))
	case .Setf:
		return set2(instruction, il_bool_to_bv(lift_condition(V810_Condition(instruction.reg1 & 0xf)), 32))
	case .Load_Byte:
		return lift_load(instruction, 8, true)
	case .Load_Half:
		return lift_load(instruction, 16, true)
	case .Load_Word, .In_Word:
		return lift_load(instruction, 32, false)
	case .In_Byte:
		return lift_load(instruction, 8, false)
	case .In_Half:
		return lift_load(instruction, 16, false)
	case .Store_Byte, .Out_Byte:
		return lift_store(instruction, 8)
	case .Store_Half, .Out_Half:
		return lift_store(instruction, 16)
	case .Store_Word, .Out_Word:
		return lift_store(instruction, 32)
	case .Halt, .Trap, .Cli, .Sei:
		return il_nop()
	case .Reti:
		return lift_return()
	case .Jmp:
		return il_jmp(il_logand(value1(instruction), il_u32(0xfffffffe)))
	case .Jal:
		link := il_setg(general(LINK_REGISTER), il_add(il_u32(u64(pc)), il_u32(4)))
		return il_seq(link, lift_jump(instruction, pc))
	case .Jr:
		return lift_jump(instruction, pc)
	case .Branch:
		return il_branch(lift_condition(instruction.condition), lift_jump(instruction, pc), il_nop())
	case .Caxi:
		return lift_exchange(instruction)
	case .Extended:
		return lift_extended(instruction)
	}
	return nil
}
