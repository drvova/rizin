// SPDX-FileCopyrightText: 2026 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

// The IL of the base ISAs RV32I and RV64I, of the extension M, and of the
// control and status registers.
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"
import util "rz:util/odin"

RISCV_INTEGER_REGISTERS :: 32

// The IL variables: x0 to x31, f0 to f31, and fcsr, up to nil. x0 is always 0
// and therefore no variable.
@(rodata)
RISCV_REGISTERS := [2 * RISCV_INTEGER_REGISTERS + 2]cstring {
	0  = "zero",
	1  = "ra",
	2  = "sp",
	3  = "gp",
	4  = "tp",
	5  = "t0",
	6  = "t1",
	7  = "t2",
	8  = "s0",
	9  = "s1",
	10 = "a0",
	11 = "a1",
	12 = "a2",
	13 = "a3",
	14 = "a4",
	15 = "a5",
	16 = "a6",
	17 = "a7",
	18 = "s2",
	19 = "s3",
	20 = "s4",
	21 = "s5",
	22 = "s6",
	23 = "s7",
	24 = "s8",
	25 = "s9",
	26 = "s10",
	27 = "s11",
	28 = "t3",
	29 = "t4",
	30 = "t5",
	31 = "t6",
	32 = "ft0",
	33 = "ft1",
	34 = "ft2",
	35 = "ft3",
	36 = "ft4",
	37 = "ft5",
	38 = "ft6",
	39 = "ft7",
	40 = "fs0",
	41 = "fs1",
	42 = "fa0",
	43 = "fa1",
	44 = "fa2",
	45 = "fa3",
	46 = "fa4",
	47 = "fa5",
	48 = "fa6",
	49 = "fa7",
	50 = "fs2",
	51 = "fs3",
	52 = "fs4",
	53 = "fs5",
	54 = "fs6",
	55 = "fs7",
	56 = "fs8",
	57 = "fs9",
	58 = "fs10",
	59 = "fs11",
	60 = "ft8",
	61 = "ft9",
	62 = "ft10",
	63 = "ft11",
	64 = "fcsr",
}

// What the lifters know about an instruction.
Riscv_Lifter :: struct {
	id:            u32,
	operands:      []cs.cs_riscv_op,
	rounding_mode: cs.riscv_rounding_mode,
	// Size of the integer registers in bits
	bits:          u32,
	address:       u64,
	// The address of the following instruction
	next:          u64,
}

@(private = "file")
Operation :: enum {
	Add,
	Subtract,
	And,
	Or,
	Xor,
	Is_Less,
	Is_Less_Unsigned,
	Shift_Left,
	Shift_Right,
	Shift_Right_Arithmetic,
	Multiply,
	Multiply_High,
	Multiply_High_Signed_Unsigned,
	Multiply_High_Unsigned,
	Divide,
	Divide_Unsigned,
	Remainder,
	Remainder_Unsigned,
}

@(private = "file")
integer_register_name :: proc "contextless" (register: u32) -> cstring {
	index := i32(register) - cs.RISCV_REG_X0
	if index < 0 || index >= RISCV_INTEGER_REGISTERS {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid RISC-V integer register index %d, returning empty str\n", index)
		return ""
	}
	return RISCV_REGISTERS[index]
}

riscv_read_register :: proc "contextless" (lifter: ^Riscv_Lifter, register: u32) -> ^il.Pure {
	return il_un(lifter.bits, 0) if register == cs.RISCV_REG_X0 else il_varg(integer_register_name(register))
}

// Takes the ownership of value.
riscv_write_register :: proc "contextless" (register: u32, value: ^il.Pure) -> ^il.Effect {
	if register == cs.RISCV_REG_X0 {
		il.rz_il_op_pure_free(value)
		return il_empty()
	}
	return il_setg(integer_register_name(register), value)
}

// The value of a register or an immediate.
@(private = "file")
read_operand :: proc "contextless" (lifter: ^Riscv_Lifter, index: int) -> ^il.Pure {
	operand := &lifter.operands[index]
	return riscv_read_register(lifter, operand.reg) if operand.type == cs.RISCV_OP_REG else il_sn(lifter.bits, operand.imm)
}

@(private = "file")
memory_address :: proc "contextless" (lifter: ^Riscv_Lifter) -> ^il.Pure {
	memory := lifter.operands[1].mem
	return il_add(riscv_read_register(lifter, memory.base), il_sn(lifter.bits, memory.disp))
}

@(private = "file")
truncate32 :: #force_inline proc "contextless" (value: ^il.Pure) -> ^il.Pure {
	return il_cast(32, il_false(), value)
}

// The upper half of a product. The factors are extended to the full size of it.
@(private = "file")
product_high :: proc "contextless" (bits: u32, a, b: ^il.Pure) -> ^il.Pure {
	return il_cast(bits, il_false(), il_shiftr0(il_mul(a, b), il_un(8, u64(bits))))
}

// All bits of the quotient are set if the divisor is 0.
@(private = "file")
quotient :: proc "contextless" (bits: u32, divisor, quotient: ^il.Pure) -> ^il.Pure {
	return il_ite(il_is_zero(il_dup(divisor)), il_un(bits, max(u64)), quotient)
}

// a and b have the size bits.
@(private = "file")
compute :: proc "contextless" (operation: Operation, bits: u32, a, b: ^il.Pure) -> ^il.Pure {
	switch operation {
	case .Add:
		return il_add(a, b)
	case .Subtract:
		return il_sub(a, b)
	case .And:
		return il_logand(a, b)
	case .Or:
		return il_logor(a, b)
	case .Xor:
		return il_logxor(a, b)
	case .Is_Less:
		return il_bool_to_bv(il_slt(a, b), bits)
	case .Is_Less_Unsigned:
		return il_bool_to_bv(il_ult(a, b), bits)
	case .Shift_Left:
		return il_shiftl0(a, b)
	case .Shift_Right:
		return il_shiftr0(a, b)
	case .Shift_Right_Arithmetic:
		return il_shiftra(a, b)
	case .Multiply:
		return il_mul(a, b)
	case .Multiply_High:
		return product_high(bits, il_signed(2 * bits, a), il_signed(2 * bits, b))
	case .Multiply_High_Signed_Unsigned:
		return product_high(bits, il_signed(2 * bits, a), il_unsigned(2 * bits, b))
	case .Multiply_High_Unsigned:
		return product_high(bits, il_unsigned(2 * bits, a), il_unsigned(2 * bits, b))
	case .Divide:
		return quotient(bits, b, il_sdiv(a, b))
	case .Divide_Unsigned:
		return quotient(bits, b, il_div(a, b))
	case .Remainder:
		// It has the sign of the dividend, but the one of il_smod the sign of
		// the divisor. It is the dividend if the divisor is 0.
		return il_sub(a, il_mul(il_sdiv(il_dup(a), il_dup(b)), b))
	case .Remainder_Unsigned:
		return il_mod(a, b)
	}
	return nil
}

// rd = rs1 op rs2 or rd = rs1 op immediate. The operations on words compute with
// 32 bits and extend the sign of the result.
@(private = "file")
lift_computation :: proc "contextless" (lifter: ^Riscv_Lifter, operation: Operation, is_word := false) -> ^il.Effect {
	operands := lifter.operands
	has_register := riscv_operands_are(operands, cs.RISCV_OP_REG, cs.RISCV_OP_REG, cs.RISCV_OP_REG)
	if !has_register && !riscv_operands_are(operands, cs.RISCV_OP_REG, cs.RISCV_OP_REG, cs.RISCV_OP_IMM) {
		return nil
	}
	if is_word && lifter.bits != 64 {
		return nil
	}
	bits := 32 if is_word else lifter.bits
	a := read_operand(lifter, 1)
	b := read_operand(lifter, 2) if has_register || !is_word else il_sn(32, operands[2].imm)
	if is_word {
		a = truncate32(a)
		b = truncate32(b) if has_register else b
	}
	#partial switch operation {
	case .Shift_Left, .Shift_Right, .Shift_Right_Arithmetic:
		if has_register {
			b = il_logand(b, il_un(bits, u64(bits) - 1))
		}
	}
	result := compute(operation, bits, a, b)
	return riscv_write_register(operands[0].reg, il_signed(lifter.bits, result) if is_word else result)
}

// The immediate of lui and auipc is the upper part of 32 bits.
@(private = "file")
upper_immediate :: proc "contextless" (lifter: ^Riscv_Lifter) -> ^il.Pure {
	immediate := il_sn(lifter.bits, lifter.operands[1].imm)
	if lifter.bits == 32 {
		return il_shiftl0(immediate, il_un(32, 12))
	}
	return il_signed(lifter.bits, il_shiftl0(truncate32(immediate), il_un(32, 12)))
}

@(private = "file")
lift_load :: proc "contextless" (lifter: ^Riscv_Lifter, bits: u32, is_signed: bool) -> ^il.Effect {
	if !riscv_operands_are(lifter.operands, cs.RISCV_OP_REG, cs.RISCV_OP_MEM) {
		return nil
	}
	value := il_loadw(bits, memory_address(lifter))
	if !is_signed {
		value = il_unsigned(lifter.bits, value)
	} else if bits < lifter.bits {
		value = riscv_extend_loaded(lifter, bits, value)
	}
	return riscv_write_register(lifter.operands[0].reg, value)
}

// Extends the sign of a value from memory. The value has a name because
// il_signed duplicates its operand, which would read the memory twice.
riscv_extend_loaded :: proc "contextless" (lifter: ^Riscv_Lifter, bits: u32, value: ^il.Pure) -> ^il.Pure {
	name: cstring = "_v8" if bits == 8 else "_v16" if bits == 16 else "_v32"
	return il_let(name, value, il_signed(lifter.bits, il_varlp(name)))
}

@(private = "file")
lift_store :: proc "contextless" (lifter: ^Riscv_Lifter, bits: u32) -> ^il.Effect {
	if !riscv_operands_are(lifter.operands, cs.RISCV_OP_REG, cs.RISCV_OP_MEM) {
		return nil
	}
	value := riscv_read_register(lifter, lifter.operands[0].reg)
	if bits < lifter.bits {
		value = il_cast(bits, il_false(), value)
	}
	return il_storew(memory_address(lifter), value)
}

// Jumps to operand 2 if compare is true for the registers in the operands 0 and 1.
@(private = "file")
lift_branch :: proc "contextless" (
	lifter: ^Riscv_Lifter,
	compare: proc "c" (a, b: ^il.Pure) -> ^il.Pure,
) -> ^il.Effect {
	if !riscv_operands_are(lifter.operands, cs.RISCV_OP_REG, cs.RISCV_OP_REG, cs.RISCV_OP_IMM) {
		return nil
	}
	condition := compare(read_operand(lifter, 0), read_operand(lifter, 1))
	return il_branch(condition, il_jmp(read_operand(lifter, 2)), il_jmp(il_un(lifter.bits, lifter.next)))
}

@(private = "file")
lift_jump_register :: proc "contextless" (lifter: ^Riscv_Lifter) -> ^il.Effect {
	if !riscv_operands_are(lifter.operands, cs.RISCV_OP_REG, cs.RISCV_OP_REG, cs.RISCV_OP_IMM) {
		return nil
	}
	target := il_add(read_operand(lifter, 1), read_operand(lifter, 2))
	return il_seq(
		il_setl("jalr_target", il_logand(target, il_un(lifter.bits, max(u64) - 1))),
		riscv_write_register(lifter.operands[0].reg, il_un(lifter.bits, lifter.next)),
		il_jmp(il_varl("jalr_target")),
	)
}

// Lifts the instructions with a destination register and one immediate.
@(private = "file")
lift_immediate :: proc "contextless" (lifter: ^Riscv_Lifter) -> ^il.Effect {
	if !riscv_operands_are(lifter.operands, cs.RISCV_OP_REG, cs.RISCV_OP_IMM) {
		return nil
	}
	destination := lifter.operands[0].reg
	switch lifter.id {
	case cs.RISCV_INS_AUIPC:
		return riscv_write_register(destination, il_add(il_un(lifter.bits, lifter.address), upper_immediate(lifter)))
	case cs.RISCV_INS_LUI, cs.RISCV_INS_C_LUI:
		return riscv_write_register(destination, upper_immediate(lifter))
	}
	return il_seq(
		riscv_write_register(destination, il_un(lifter.bits, lifter.next)),
		il_jmp(read_operand(lifter, 1)),
	)
}

// The fields of fcsr are registers of their own, too.
@(private = "file")
Status_Field :: struct {
	mask:  u32,
	shift: u32,
}

@(private = "file")
find_status_field :: proc "contextless" (number: u16) -> (field: Status_Field, ok: bool) {
	switch number {
	case cs.RISCV_SYSREG_FFLAGS:
		return {0x1f, 0}, true
	case cs.RISCV_SYSREG_FRM:
		return {0xe0, 5}, true
	case cs.RISCV_SYSREG_FCSR:
		return {0xff, 0}, true
	}
	return
}

@(private = "file")
read_status :: proc "contextless" (field: Status_Field) -> ^il.Pure {
	value := il_varg("fcsr")
	if field.mask == 0xff {
		return value
	}
	value = il_logand(value, il_un(32, u64(field.mask)))
	return il_shiftr0(value, il_un(32, u64(field.shift))) if field.shift != 0 else value
}

@(private = "file")
write_status :: proc "contextless" (field: Status_Field, register: ^il.Pure) -> ^il.Effect {
	value := truncate32(register)
	if field.shift != 0 {
		value = il_shiftl0(value, il_un(32, u64(field.shift)))
	}
	value = il_logand(value, il_un(32, u64(field.mask)))
	if field.mask != 0xff {
		value = il_logor(il_logand(il_varg("fcsr"), il_un(32, u64(~field.mask))), value)
	}
	return il_setg("fcsr", value)
}

@(private = "file")
Status_Operation :: enum {
	Write,
	Set,
	Clear,
}

// Only fcsr and its fields have an IL. Reading and writing them has no other
// effects, so both happens even if the operands are x0 or 0.
@(private = "file")
lift_status :: proc "contextless" (lifter: ^Riscv_Lifter, operation: Status_Operation) -> ^il.Effect {
	operands := lifter.operands
	has_register := riscv_operands_are(operands, cs.RISCV_OP_REG, cs.RISCV_OP_CSR, cs.RISCV_OP_REG)
	if !has_register && !riscv_operands_are(operands, cs.RISCV_OP_REG, cs.RISCV_OP_CSR, cs.RISCV_OP_IMM) {
		return nil
	}
	field, ok := find_status_field(operands[1].csr)
	if !ok {
		return nil
	}
	value := read_operand(lifter, 2) if has_register else il_un(lifter.bits, u64(operands[2].imm) & 0x1f)
	switch operation {
	case .Write:
	case .Set:
		value = il_logor(il_varl("_old"), value)
	case .Clear:
		value = il_logand(il_varl("_old"), il_lognot(value))
	}
	return il_seq(
		il_setl("_old", il_cast(lifter.bits, il_false(), read_status(field))),
		write_status(field, value),
		riscv_write_register(operands[0].reg, il_varl("_old")),
	)
}

// nil if the instruction is none of this file.
@(private = "file")
lift_integer :: proc "contextless" (lifter: ^Riscv_Lifter) -> ^il.Effect {
	operands := lifter.operands
	switch lifter.id {
	case cs.RISCV_INS_ADDI,
	     cs.RISCV_INS_ADD,
	     cs.RISCV_INS_C_ADDI,
	     cs.RISCV_INS_C_ADDI16SP,
	     cs.RISCV_INS_C_ADDI4SPN,
	     cs.RISCV_INS_C_ADD:
		return lift_computation(lifter, .Add)
	case cs.RISCV_INS_SUB, cs.RISCV_INS_C_SUB:
		return lift_computation(lifter, .Subtract)
	case cs.RISCV_INS_ANDI, cs.RISCV_INS_AND, cs.RISCV_INS_C_ANDI, cs.RISCV_INS_C_AND:
		return lift_computation(lifter, .And)
	case cs.RISCV_INS_ORI, cs.RISCV_INS_OR, cs.RISCV_INS_C_OR:
		return lift_computation(lifter, .Or)
	case cs.RISCV_INS_XORI, cs.RISCV_INS_XOR, cs.RISCV_INS_C_XOR:
		return lift_computation(lifter, .Xor)
	case cs.RISCV_INS_SLTI, cs.RISCV_INS_SLT:
		return lift_computation(lifter, .Is_Less)
	case cs.RISCV_INS_SLTIU, cs.RISCV_INS_SLTU:
		return lift_computation(lifter, .Is_Less_Unsigned)
	case cs.RISCV_INS_C_SLLI:
		// Capstone has no other id for the hint c.slli with x0
		if len(operands) == 2 &&
		   riscv_operands_are(operands, cs.RISCV_OP_REG, cs.RISCV_OP_IMM) &&
		   operands[0].reg == cs.RISCV_REG_X0 {
			return il_nop()
		}
		return lift_computation(lifter, .Shift_Left)
	case cs.RISCV_INS_SLLI, cs.RISCV_INS_SLL:
		return lift_computation(lifter, .Shift_Left)
	case cs.RISCV_INS_SRLI, cs.RISCV_INS_SRL, cs.RISCV_INS_C_SRLI:
		return lift_computation(lifter, .Shift_Right)
	case cs.RISCV_INS_SRAI, cs.RISCV_INS_SRA, cs.RISCV_INS_C_SRAI:
		return lift_computation(lifter, .Shift_Right_Arithmetic)
	case cs.RISCV_INS_MUL:
		return lift_computation(lifter, .Multiply)
	case cs.RISCV_INS_MULH:
		return lift_computation(lifter, .Multiply_High)
	case cs.RISCV_INS_MULHSU:
		return lift_computation(lifter, .Multiply_High_Signed_Unsigned)
	case cs.RISCV_INS_MULHU:
		return lift_computation(lifter, .Multiply_High_Unsigned)
	case cs.RISCV_INS_DIV:
		return lift_computation(lifter, .Divide)
	case cs.RISCV_INS_DIVU:
		return lift_computation(lifter, .Divide_Unsigned)
	case cs.RISCV_INS_REM:
		return lift_computation(lifter, .Remainder)
	case cs.RISCV_INS_REMU:
		return lift_computation(lifter, .Remainder_Unsigned)

	case cs.RISCV_INS_ADDIW, cs.RISCV_INS_ADDW, cs.RISCV_INS_C_ADDIW, cs.RISCV_INS_C_ADDW:
		return lift_computation(lifter, .Add, is_word = true)
	case cs.RISCV_INS_SUBW, cs.RISCV_INS_C_SUBW:
		return lift_computation(lifter, .Subtract, is_word = true)
	case cs.RISCV_INS_SLLIW, cs.RISCV_INS_SLLW:
		return lift_computation(lifter, .Shift_Left, is_word = true)
	case cs.RISCV_INS_SRLIW, cs.RISCV_INS_SRLW:
		return lift_computation(lifter, .Shift_Right, is_word = true)
	case cs.RISCV_INS_SRAIW, cs.RISCV_INS_SRAW:
		return lift_computation(lifter, .Shift_Right_Arithmetic, is_word = true)
	case cs.RISCV_INS_MULW:
		return lift_computation(lifter, .Multiply, is_word = true)
	case cs.RISCV_INS_DIVW:
		return lift_computation(lifter, .Divide, is_word = true)
	case cs.RISCV_INS_DIVUW:
		return lift_computation(lifter, .Divide_Unsigned, is_word = true)
	case cs.RISCV_INS_REMW:
		return lift_computation(lifter, .Remainder, is_word = true)
	case cs.RISCV_INS_REMUW:
		return lift_computation(lifter, .Remainder_Unsigned, is_word = true)

	case cs.RISCV_INS_C_MV:
		if riscv_operands_are(operands, cs.RISCV_OP_REG, cs.RISCV_OP_REG) {
			return riscv_write_register(operands[0].reg, read_operand(lifter, 1))
		}
	case cs.RISCV_INS_C_LI:
		if riscv_operands_are(operands, cs.RISCV_OP_REG, cs.RISCV_OP_REG, cs.RISCV_OP_IMM) {
			return riscv_write_register(operands[0].reg, read_operand(lifter, 2))
		}

	case cs.RISCV_INS_LB:
		return lift_load(lifter, 8, is_signed = true)
	case cs.RISCV_INS_LH:
		return lift_load(lifter, 16, is_signed = true)
	case cs.RISCV_INS_LW, cs.RISCV_INS_C_LW, cs.RISCV_INS_C_LWSP:
		return lift_load(lifter, 32, is_signed = true)
	case cs.RISCV_INS_LD, cs.RISCV_INS_C_LD, cs.RISCV_INS_C_LDSP:
		return lift_load(lifter, 64, is_signed = true)
	case cs.RISCV_INS_LBU:
		return lift_load(lifter, 8, is_signed = false)
	case cs.RISCV_INS_LHU:
		return lift_load(lifter, 16, is_signed = false)
	case cs.RISCV_INS_LWU:
		return lift_load(lifter, 32, is_signed = false)
	case cs.RISCV_INS_SB:
		return lift_store(lifter, 8)
	case cs.RISCV_INS_SH:
		return lift_store(lifter, 16)
	case cs.RISCV_INS_SW, cs.RISCV_INS_C_SW, cs.RISCV_INS_C_SWSP:
		return lift_store(lifter, 32)
	case cs.RISCV_INS_SD, cs.RISCV_INS_C_SD, cs.RISCV_INS_C_SDSP:
		return lift_store(lifter, 64)

	case cs.RISCV_INS_BEQ, cs.RISCV_INS_C_BEQZ:
		return lift_branch(lifter, il_eq)
	case cs.RISCV_INS_BNE, cs.RISCV_INS_C_BNEZ:
		return lift_branch(lifter, il_ne)
	case cs.RISCV_INS_BLT:
		return lift_branch(lifter, il_slt)
	case cs.RISCV_INS_BGE:
		return lift_branch(lifter, il_sge)
	case cs.RISCV_INS_BLTU:
		return lift_branch(lifter, il_ult)
	case cs.RISCV_INS_BGEU:
		return lift_branch(lifter, il_uge)
	case cs.RISCV_INS_JALR, cs.RISCV_INS_C_JR, cs.RISCV_INS_C_JALR:
		return lift_jump_register(lifter)
	case cs.RISCV_INS_JAL,
	     cs.RISCV_INS_C_J,
	     cs.RISCV_INS_C_JAL,
	     cs.RISCV_INS_LUI,
	     cs.RISCV_INS_C_LUI,
	     cs.RISCV_INS_AUIPC:
		return lift_immediate(lifter)

	case cs.RISCV_INS_C_NOP, cs.RISCV_INS_FENCE, cs.RISCV_INS_FENCE_I:
		return il_nop()
	case cs.RISCV_INS_ECALL:
		return il_goto("ecall")
	case cs.RISCV_INS_EBREAK, cs.RISCV_INS_C_EBREAK:
		return il_goto("ebreak")
	case cs.RISCV_INS_CSRRW, cs.RISCV_INS_CSRRWI:
		return lift_status(lifter, .Write)
	case cs.RISCV_INS_CSRRS, cs.RISCV_INS_CSRRSI:
		return lift_status(lifter, .Set)
	case cs.RISCV_INS_CSRRC, cs.RISCV_INS_CSRRCI:
		return lift_status(lifter, .Clear)
	}
	return nil
}

// Returns nil for the instructions without IL.
riscv_lift :: proc "contextless" (analysis: ^Analysis, instruction: ^cs.cs_insn, address: u64) -> ^il.Effect {
	lifter := Riscv_Lifter {
		id       = instruction.id,
		operands = riscv_operands(instruction),
		bits     = u32(analysis.bits),
		address  = address,
		next     = address + u64(instruction.size),
	}
	if instruction.detail != nil {
		lifter.rounding_mode = instruction.detail.riscv.rounding_mode
	}
	if effect := lift_integer(&lifter); effect != nil {
		return effect
	}
	if effect := riscv_lift_atomic(&lifter); effect != nil {
		return effect
	}
	return riscv_lift_float(&lifter)
}

@(private = "file")
ignore_ecall :: proc "c" (vm: ^il.Vm, op: ^il.Effect) {
	util.rz_log(#procedure, #file, #line, .Warn, nil, "RISC-V ecall syscall: ignored")
}

@(private = "file")
ignore_ebreak :: proc "c" (vm: ^il.Vm, op: ^il.Effect) {
	util.rz_log(#procedure, #file, #line, .Warn, nil, "RISC-V ebreak syscall: ignored")
}

riscv_il_config :: proc "c" (analysis: ^Analysis) -> ^Analysis_IL_Config {
	if !util.precondition(analysis != nil) {
		return nil
	}
	bits := u32(analysis.bits)
	config := rz_analysis_il_config_new(bits, rz_analysis_is_big_endian_set(analysis), bits)
	config.reg_bindings = raw_data(RISCV_REGISTERS[1:])
	ecall := il.rz_il_effect_label_new("ecall", .Syscall)
	ecall.target.hook = rawptr(ignore_ecall)
	rz_analysis_il_config_add_label(config, ecall)
	ebreak := il.rz_il_effect_label_new("ebreak", .Syscall)
	ebreak.target.hook = rawptr(ignore_ebreak)
	rz_analysis_il_config_add_label(config, ebreak)
	return config
}
