// SPDX-FileCopyrightText: 2023 Dhruv Maroo <dhruvmaru007@gmail.com>
// SPDX-FileCopyrightText: 2024-2025 tushar3q34 <tushar3q34@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file il_ops.c
 *
 * Contains the IL implementations for x86 instructions.
 *
 * References:
 *  - https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html
 */

#include "common.h"
#include "x86_il.h"
#include <rz_il/rz_il_opbuilder_begin.h>

/**
 * ======== INSTRUCTION DOCUMENTATION FORMAT ========
 *
 * Instruction mnemonic
 * Description
 * | Opcode | 64-bit | Compat/Leg mode
 */

/**
 * \brief Invalid instruction
 */
IL_LIFTER(invalid) {
	return NULL;
}

/**
 * \brief Unimplemented instruction
 */
IL_LIFTER(unimpl) {
	return EMPTY();
}

/**
 * \brief Second operand in the width of the first one, with the sign extension of an immediate
 */
static RzILOpPure *x86_il_get_source(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis) {
	if (ins->operands[1].type == X86_OP_IMM) {
		return SN(ins->operands[0].size * BITS_PER_BYTE, imm_value(ins->operands[1], pc));
	}
	return x86_il_get_op(1);
}

/**
 * \brief Zero extend \p val of \p size bytes to the bitness
 */
static RzILOpPure *x86_il_extend_to_address(RZ_OWN RzILOpPure *val, ut32 size, RzAnalysis *analysis) {
	return size * BITS_PER_BYTE == analysis->bits ? val : UNSIGNED(analysis->bits, val);
}

/**
 * \brief Whether \p ins is one of the string instructions. SSE2 has instructions with the same mnemonics.
 */
static bool x86_il_is_string_instruction(const X86ILIns *ins) {
	return ins->structure->meta.category == ZYDIS_CATEGORY_STRINGOP;
}

/**
 * \brief Target of a branch with a relative operand
 */
static RzILOpPure *x86_il_get_relative_target(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis) {
	ut64 target = imm_value(ins->operands[0], pc);
	if (analysis->bits != 64 && ins->structure->operand_width == 16) {
		target &= 0xffff;
	}
	return UN(analysis->bits, target);
}

/**
 * \brief Push \p val with the width of \p size bytes
 */
static RzILOpEffect *x86_il_push_value(RZ_OWN RzILOpPure *val, ut32 size, ut64 pc, RzAnalysis *analysis) {
	RzILOpEffect *final_stack = SETL("final", SUB(x86_il_get_reg(X86_REG_RSP), UN(analysis->bits, size)));
	RzILOpPure *address = x86_il_add_segment_base(VARL("final"), X86_REG_SS, analysis->bits, pc);
	return SEQ3(final_stack, STOREW(address, UNSIGNED(size * BITS_PER_BYTE, val)), x86_il_set_reg(X86_REG_RSP, VARL("final")));
}

/**
 * \brief Continue at the address in the local variables _selector and _offset
 *
 * The program counter is a linear address, so in real mode it includes the base of the segment.
 */
static RzILOpEffect *x86_il_far_jump(RzAnalysis *analysis) {
	RzILOpPure *target = VARL("_offset");
	if (analysis->bits == 16) {
		target = ADD(target, SHIFTL0(VARL("_selector"), U8(4)));
	}
	return SEQ2(x86_il_set_reg(X86_REG_CS, VARL("_selector")), JMP(target));
}

/**
 * \brief Jump or call to a different code segment, whose address is an operand or in the memory
 */
static RzILOpEffect *x86_il_far_branch(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, bool is_call) {
	const X86Op *op = &ins->operands[0];
	ut32 width = ins->structure->operand_width;
	RzILOpPure *offset, *selector;
	if (op->type == X86_OP_PTR) {
		offset = UN(width, op->ptr.offset);
		selector = UN(16, op->ptr.segment);
	} else {
		offset = LOADW(width, x86_il_get_memaddr(op->mem));
		selector = LOADW(16, ADD(x86_il_get_memaddr(op->mem), UN(analysis->bits, width / BITS_PER_BYTE)));
	}
	RzILOpEffect *ret = SEQ2(SETL("_offset", UNSIGNED(analysis->bits, offset)), SETL("_selector", selector));
	if (is_call) {
		ret = SEQ3(ret,
			x86_il_push_value(x86_il_get_reg(X86_REG_CS), width / BITS_PER_BYTE, pc, analysis),
			x86_il_push_value(UN(analysis->bits, pc), width / BITS_PER_BYTE, pc, analysis));
	}
	return SEQ2(ret, x86_il_far_jump(analysis));
}

/**
 * \brief Advance the address registers of a string instruction with elements of \p size bits,
 * and repeat the instruction if it has a REP prefix.
 *
 * Like the CPU, a repeated instruction handles one element and jumps to itself.
 *
 * \param once effect for one element
 * \param compares whether REPE and REPNE depend on ZF
 */
static RzILOpEffect *x86_il_finish_string(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, ut8 size, RZ_OWN RzILOpEffect *once, bool compares) {
	const ut8 width = ins->structure->address_width;
	const bool stores = !compares && ins->operands[0].type == X86_OP_MEM;
	RzILOpEffect *clear = NOP();
	RzILOpEffect *increment = NULL;
	RzILOpEffect *decrement = NULL;
	for (size_t i = 0; i < 2; i++) {
		/* The source is the first operand of a comparison and the second one of MOVS */
		const X86Op *op = &ins->operands[compares ? i : 1 - i];
		if (op->type != X86_OP_MEM) {
			continue;
		}
		X86Reg reg = op->mem.base;
		RzILOpEffect *inc = x86_il_set_reg(reg, ADD(x86_il_get_reg(reg), UN(width, size / BITS_PER_BYTE)));
		RzILOpEffect *dec = x86_il_set_reg(reg, SUB(x86_il_get_reg(reg), UN(width, size / BITS_PER_BYTE)));
		increment = increment ? SEQ2(increment, inc) : inc;
		decrement = decrement ? SEQ2(decrement, dec) : dec;
		if (width == 32 && analysis->bits == 64 && stores) {
			clear = SEQ2(clear, x86_il_set_reg(reg, x86_il_get_reg(reg)));
		}
	}
	RzILOpEffect *ret = SEQ2(once, BRANCH(VARG(EFLAGS(DF)), decrement, increment));

	if (!(ins->structure->attributes & (ZYDIS_ATTRIB_HAS_REP | ZYDIS_ATTRIB_HAS_REPE | ZYDIS_ATTRIB_HAS_REPNE))) {
		rz_il_op_effect_free(clear);
		return ret;
	}
	X86Reg count = width == 64 ? X86_REG_RCX : width == 32 ? X86_REG_ECX
							       : X86_REG_CX;
	if (width == 32 && analysis->bits == 64) {
		/* If the count is 0, the upper halves of RCX and of the addresses of MOVS and STOS are cleared */
		clear = SEQ2(clear, x86_il_set_reg(count, x86_il_get_reg(count)));
	}
	RzILOpBool *again = NON_ZERO(x86_il_get_reg(count));
	if (compares) {
		bool until_equal = ins->structure->attributes & ZYDIS_ATTRIB_HAS_REPNE;
		again = AND(again, until_equal ? INV(VARG(EFLAGS(ZF))) : VARG(EFLAGS(ZF)));
	}
	return BRANCH(IS_ZERO(x86_il_get_reg(count)), clear,
		SEQ3(ret,
			x86_il_set_reg(count, SUB(x86_il_get_reg(count), UN(width, 1))),
			BRANCH(again, JMP(UN(analysis->bits, pc - ins->ins_size)), NOP())));
}

/* 8086/8088/80186/80286/80386/80486 instructions*/

/**
 * AAA
 * ASCII adjust AL after addition
 * 37 | Invalid | Valid
 */
IL_LIFTER(aaa) {
	RzILOpPure *low_al = LOGAND(x86_il_get_reg(X86_REG_AL), U8(0x0f));
	RzILOpPure *al_ovf = UGT(low_al, U8(9));
	RzILOpPure *cond = OR(al_ovf, VARG(EFLAGS(AF)));

	RzILOpEffect *set_ax = x86_il_set_reg(X86_REG_AX, ADD(x86_il_get_reg(X86_REG_AX), U16(0x106)));
	RzILOpEffect *set_af = SETG(EFLAGS(AF), IL_TRUE);
	RzILOpEffect *set_cf = SETG(EFLAGS(CF), IL_TRUE);
	RzILOpEffect *true_cond = SEQ3(set_ax, set_af, set_cf);

	set_af = SETG(EFLAGS(AF), IL_FALSE);
	set_cf = SETG(EFLAGS(CF), IL_FALSE);
	RzILOpEffect *false_cond = SEQ2(set_af, set_cf);

	RzILOpEffect *final_cond = BRANCH(cond, true_cond, false_cond);
	RzILOpEffect *set_al = x86_il_set_reg(X86_REG_AL, LOGAND(x86_il_get_reg(X86_REG_AL), U8(0x0f)));

	return SEQ2(final_cond, set_al);
}

/**
 * AAD  imm8
 * Adjust AX before division to number base imm8
 * D5 ib | Invalid | Valid
 */
IL_LIFTER(aad) {

	RzILOpEffect *temp_al = SETL("temp_al", x86_il_get_reg(X86_REG_AL));
	RzILOpEffect *temp_ah = SETL("temp_ah", x86_il_get_reg(X86_REG_AH));

	RzILOpPure *imm;
	if (ins->structure->operand_count_visible == 0) {
		// Use base 10 if none specified
		imm = SN(8, 0x0a);
	} else {
		imm = x86_il_get_op(0);
	}

	RzILOpPure *adjusted = ADD(VARL("temp_al"), MUL(VARL("temp_ah"), imm));
	adjusted = LOGAND(adjusted, U8(0xff));
	RzILOpEffect *adjusted_set = SETL("adjusted", adjusted);

	RzILOpEffect *set_flags = x86_il_set_result_flags(VARL("adjusted"));

	return SEQ6(temp_al, temp_ah, adjusted_set, x86_il_set_reg(X86_REG_AL, VARL("adjusted")), x86_il_set_reg(X86_REG_AH, U8(0)), set_flags);
}

/**
 * AAM  imm8
 * Adjust AX after multiply to number base imm8
 * D4 ib | Invalid | Valid
 */
IL_LIFTER(aam) {

	RzILOpEffect *temp_al = SETL("temp_al", x86_il_get_reg(X86_REG_AL));

	RzILOpPure *imm;
	if (ins->structure->operand_count_visible == 0) {
		imm = SN(8, 0xa);
	} else {
		imm = x86_il_get_op(0);
	}

	RzILOpEffect *ah = x86_il_set_reg(X86_REG_AH, DIV(VARL("temp_al"), imm));
	RzILOpEffect *adjusted = SETL("adjusted", MOD(VARL("temp_al"), DUP(imm)));
	RzILOpEffect *al = x86_il_set_reg(X86_REG_AL, VARL("adjusted"));
	RzILOpEffect *set_flags = x86_il_set_result_flags(VARL("adjusted"));

	return SEQ5(temp_al, ah, adjusted, al, set_flags);
}

/**
 * AAS
 * ASCII adjust AL after subtraction
 * 3F | Invalid | Valid
 */
IL_LIFTER(aas) {

	RzILOpPure *low_al = LOGAND(x86_il_get_reg(X86_REG_AL), U8(0x0f));
	RzILOpPure *al_ovf = UGT(low_al, U8(9));
	RzILOpPure *cond = OR(al_ovf, VARG(EFLAGS(AF)));

	RzILOpEffect *set_ax = x86_il_set_reg(X86_REG_AX, SUB(x86_il_get_reg(X86_REG_AX), U16(0x6)));
	RzILOpEffect *set_ah = x86_il_set_reg(X86_REG_AH, SUB(x86_il_get_reg(X86_REG_AH), U8(0x1)));
	RzILOpEffect *set_af = SETG(EFLAGS(AF), IL_TRUE);
	RzILOpEffect *set_cf = SETG(EFLAGS(CF), IL_TRUE);
	RzILOpEffect *true_cond = SEQ4(set_ax, set_ah, set_af, set_cf);

	set_af = SETG(EFLAGS(AF), IL_FALSE);
	set_cf = SETG(EFLAGS(CF), IL_FALSE);
	RzILOpEffect *false_cond = SEQ2(set_af, set_cf);

	RzILOpEffect *final_cond = BRANCH(cond, true_cond, false_cond);
	RzILOpEffect *set_al = x86_il_set_reg(X86_REG_AL, LOGAND(x86_il_get_reg(X86_REG_AL), U8(0x0f)));

	return SEQ2(final_cond, set_al);
}

/**
 * ADC  dest, src
 * (ADC family of instructions)
 * Add with carry
 * dest = dest + src + CF
 * Possible encodings:
 *  - I
 *  - MI
 *  - MR
 *  - RM
 */
IL_LIFTER(adc) {
	RzILOpEffect *set_op1 = SETL("_op1", x86_il_get_op(0));
	RzILOpPure *op2 = x86_il_get_source(ins, pc, analysis);
	RzILOpEffect *set_op2 = SETL("_op2", op2);
	RzILOpPure *cf = VARG(EFLAGS(CF));

	RzILOpEffect *sum = SETL("sum", ADD(ADD(VARL("_op1"), VARL("_op2")), BOOL_TO_BV(cf, ins->operands[0].size * BITS_PER_BYTE)));
	RzILOpEffect *set_dest = x86_il_set_op(0, VARL("sum"));
	RzILOpEffect *set_res_flags = x86_il_set_result_flags(VARL("sum"));
	RzILOpEffect *set_arith_flags = x86_il_set_arithmetic_flags(VARL("sum"), VARL("_op1"), VARL("_op2"), true);

	return SEQ6(set_op1, set_op2, sum, set_dest, set_res_flags, set_arith_flags);
}

/**
 * ADD  dest, src
 * (ADD family of instructions)
 * Add
 * dest = dest + src
 * Possible encodings:
 *  - I
 *  - MI
 *  - MR
 *  - RM
 */
IL_LIFTER(add) {
	RzILOpEffect *op1 = SETL("op1", x86_il_get_op(0));
	RzILOpEffect *op2 = SETL("op2", x86_il_get_op(1));
	RzILOpEffect *sum = SETL("sum", ADD(VARL("op1"), VARL("op2")));

	RzILOpEffect *set_dest = x86_il_set_op(0, VARL("sum"));
	RzILOpEffect *set_res_flags = x86_il_set_result_flags(VARL("sum"));
	RzILOpEffect *set_arith_flags = x86_il_set_arithmetic_flags(VARL("sum"), VARL("op1"), VARL("op2"), true);

	return SEQ6(op1, op2, sum, set_dest, set_res_flags, set_arith_flags);
}

/**
 * AND  dest, src
 * (AND family of instructions)
 * Logical and
 * dest = dest & src
 * Possible encodings:
 *  - I
 *  - MI
 *  - MR
 *  - RM
 */
IL_LIFTER(and) {
	RzILOpPure *op1 = x86_il_get_op(0);
	RzILOpPure *op2 = x86_il_get_source(ins, pc, analysis);

	RzILOpEffect *and = SETL("and_", LOGAND(op1, op2));

	RzILOpEffect *set_dest = x86_il_set_op(0, VARL("and_"));
	RzILOpEffect *clear_of = SETG(EFLAGS(OF), IL_FALSE);
	RzILOpEffect *clear_cf = SETG(EFLAGS(CF), IL_FALSE);
	RzILOpEffect *set_res_flags = x86_il_set_result_flags(VARL("and_"));

	return SEQ5(and, set_dest, clear_of, clear_cf, set_res_flags);
}

/**
 * BSF
 * Bit scan forward
 * Encoding: RM
 */
IL_LIFTER(bsf) {
	RzILOpPure *src = x86_il_get_op(1);

	RzILOpEffect *set_zf = SETG(EFLAGS(ZF), IL_FALSE);

	uint8_t op_size = ins->operands[0].size * BITS_PER_BYTE;
	RzILOpEffect *tmp_var = SETL("tmpvar", UN(op_size, 0));

	RzILOpEffect *calc = REPEAT(INV(LSB(SHIFTR0(src, VARL("tmpvar")))), SETL("tmpvar", ADD(VARL("tmpvar"), UN(op_size, 1))));

	RzILOpEffect *calc_res = SEQ3(set_zf, tmp_var, calc);
	RzILOpPure *res = VARL("tmpvar");

	return BRANCH(IS_ZERO(DUP(src)), SETG(EFLAGS(ZF), IL_TRUE), SEQ2(calc_res, x86_il_set_op(0, res)));
}

/**
 * CBW
 * Convert byte to word
 * 98 | Valid | Valid
 */
IL_LIFTER(cbw) {
	return x86_il_set_reg(X86_REG_AX, SIGNED(16, x86_il_get_reg(X86_REG_AL)));
}

/**
 * CLC
 * Clear carry flag
 * F8 | Valid | Valid
 */
IL_LIFTER(clc) {
	return SETG(EFLAGS(CF), IL_FALSE);
}

/**
 * CLD
 * Clear direction flag
 * FC | Valid | Valid
 */
IL_LIFTER(cld) {
	return SETG(EFLAGS(DF), IL_FALSE);
}

/**
 * CLI
 * Clear interrupt flag
 * FA | Valid | Valid
 */
IL_LIFTER(cli) {
	return SETG(EFLAGS(IF), IL_FALSE);
}

/**
 * CMC
 * Complement carry flag
 * F5 | Valid | Valid
 */
IL_LIFTER(cmc) {
	return SETG(EFLAGS(CF), INV(VARG(EFLAGS(CF))));
}

/**
 * CMP
 * (CMP family of instructions)
 * Compare two operands
 * Possible encodings:
 *  - I
 *  - MI
 *  - MR
 *  - RM
 */
IL_LIFTER(cmp) {
	RzILOpEffect *op1 = SETL("op1", x86_il_get_op(0));

	RzILOpPure *second = x86_il_get_op(1);
	RzILOpEffect *op2 = SETL("op2", second);

	RzILOpEffect *sub = SETL("sub", SUB(VARL("op1"), VARL("op2")));
	RzILOpEffect *arith = x86_il_set_arithmetic_flags(VARL("sub"), VARL("op1"), VARL("op2"), false);
	RzILOpEffect *res = x86_il_set_result_flags(VARL("sub"));

	return SEQ5(op1, op2, sub, arith, res);
}

static RzILOpEffect *x86_il_cmp_helper(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, ut8 size) {
	RzILOpEffect *src1 = SETL("_src1", x86_il_get_op(0));
	RzILOpEffect *src2 = SETL("_src2", x86_il_get_op(1));
	RzILOpEffect *temp = SETL("_temp", SUB(VARL("_src1"), VARL("_src2")));
	RzILOpEffect *arith_flags = x86_il_set_arithmetic_flags(VARL("_temp"), VARL("_src1"), VARL("_src2"), false);
	RzILOpEffect *res_flags = x86_il_set_result_flags(VARL("_temp"));
	return x86_il_finish_string(ins, pc, analysis, size, SEQ5(src1, src2, temp, arith_flags, res_flags), true);
}

RzILOpPure *get_cmov_cond(X86InsMnem ins) {
	switch (ins) {
	case X86_INS_CMOVNBE:
		/* Same as CMOVNBE */
		/* CF = 0 and ZF = 0 */
		return AND(INV(VARG(EFLAGS(CF))), INV(VARG(EFLAGS(ZF))));
	case X86_INS_CMOVNB:
		/* Same as CMOVNB, CMOVNC */
		/* CF = 0 */
		return INV(VARG(EFLAGS(CF)));
	case X86_INS_CMOVB:
		/* Same as CMOVC, CMOVNAE */
		/* CF = 1 */
		return VARG(EFLAGS(CF));
	case X86_INS_CMOVBE:
		/* Same as CMOVNA */
		/* CF = 1 or ZF = 1*/
		return OR(VARG(EFLAGS(CF)), VARG(EFLAGS(ZF)));
	case X86_INS_CMOVZ:
		/* Same as CMOVZ */
		/* ZF = 1 */
		return VARG(EFLAGS(ZF));
	case X86_INS_CMOVNLE:
		/* Same as CMOVNLE */
		/* ZF = 0 and SF = OF */
		return AND(INV(VARG(EFLAGS(ZF))), INV(XOR(VARG(EFLAGS(SF)), VARG(EFLAGS(OF)))));
	case X86_INS_CMOVNL:
		/* Same CMOVNL */
		/* SF = OF */
		return INV(XOR(VARG(EFLAGS(SF)), VARG(EFLAGS(OF))));
	case X86_INS_CMOVL:
		/* SF != OF */
		return XOR(VARG(EFLAGS(SF)), VARG(EFLAGS(OF)));
	case X86_INS_CMOVLE:
		/* Same as CMOVNG */
		/* ZF = 1 or SF != OF */
		return OR(VARG(EFLAGS(ZF)), XOR(VARG(EFLAGS(SF)), VARG(EFLAGS(OF))));
	case X86_INS_CMOVNZ:
		/* Same as CMOVNZ */
		/* ZF = 0 */
		return INV(VARG(EFLAGS(ZF)));
	case X86_INS_CMOVNO:
		/* OF = 0 */
		return INV(VARG(EFLAGS(OF)));
	case X86_INS_CMOVNP:
		/* Same as CMOVPO */
		/* PF = 0 */
		return INV(VARG(EFLAGS(PF)));
	case X86_INS_CMOVNS:
		/* SF = 0 */
		return INV(VARG(EFLAGS(SF)));
	case X86_INS_CMOVO:
		/* OF = 1 */
		return VARG(EFLAGS(OF));
	case X86_INS_CMOVP:
		/* Same as CMOVPE */
		/* PF = 1 */
		return VARG(EFLAGS(PF));
	case X86_INS_CMOVS:
		/* SF = 1 */
		return VARG(EFLAGS(SF));
	default:
		rz_warn_if_reached();
	}

	return NULL;
}

/**
 * CMOVcc
 * (Conditional move family of instructions)
 * Conditional move (based on flags)
 * Encoding: RM
 */
IL_LIFTER(cmov) {
	RzILOpPure *cond = get_cmov_cond(ins->mnem);

	/* The upper half of a 64 bit register is cleared even if nothing is moved */
	RzILOpEffect *keep = analysis->bits == 64 && ins->operands[0].size == 4 ? x86_il_set_op(0, x86_il_get_op(0)) : NOP();
	return BRANCH(cond, x86_il_set_op(0, x86_il_get_op(1)), keep);
}

/**
 * CMPSB
 * Compare byte
 * A6 | Valid | Valid
 */
IL_LIFTER(cmpsb) {
	return x86_il_cmp_helper(ins, pc, analysis, 8);
}

/**
 * CMPSW
 * Compare word
 * A7 | Valid | Valid
 */
IL_LIFTER(cmpsw) {
	return x86_il_cmp_helper(ins, pc, analysis, 16);
}

/**
 * CMPSD
 * Compare dword
 * ZO
 */
IL_LIFTER(cmpsd) {
	if (!x86_il_is_string_instruction(ins)) {
		return x86_il_unimpl(ins, pc, analysis, ctx);
	}
	return x86_il_cmp_helper(ins, pc, analysis, 32);
}

/**
 * CMPSQ
 * Compare quadword
 * ZO
 */
IL_LIFTER(cmpsq) {
	return x86_il_cmp_helper(ins, pc, analysis, 64);
}

/**
 * DAA
 * Decimal adjust AL after addition
 * 27 | Invalid | Valid
 */
IL_LIFTER(daa) {

	RzILOpEffect *old_al = SETL("old_al", x86_il_get_reg(X86_REG_AL));
	RzILOpEffect *old_cf = SETL("old_cf", VARG(EFLAGS(CF)));

	RzILOpEffect *set_cf = SETL(EFLAGS(CF), IL_FALSE);

	RzILOpBool *cond = UGT(LOGAND(x86_il_get_reg(X86_REG_AL), UN(8, 0xf)), UN(8, 9));
	cond = OR(cond, VARG(EFLAGS(AF)));

	RzILOpEffect *set_al = SETL("_al", x86_il_get_reg(X86_REG_AL));
	RzILOpEffect *sum = SETL("_sum", ADD(VARL("_al"), UN(8, 6)));
	RzILOpEffect *true_cond = SEQ3(set_al, sum, x86_il_set_reg(X86_REG_AL, VARL("_sum")));
	RzILOpPure *new_cf = OR(VARL("old_cf"), x86_il_is_sub_borrow(VARL("_sum"), VARL("_al"), UN(8, 6)));

	RzILOpEffect *ret = SEQ4(old_al, old_cf, set_cf, BRANCH(cond, SEQ3(true_cond, SETG(EFLAGS(CF), new_cf), SETG(EFLAGS(AF), IL_TRUE)), SETG(EFLAGS(AF), IL_FALSE)));

	cond = OR(UGT(VARL("old_al"), UN(8, 0x99)), VARL("old_cf"));

	set_al = SETL("_al", x86_il_get_reg(X86_REG_AL));
	sum = SETL("_sum", ADD(VARL("_al"), UN(8, 0x60)));
	true_cond = SEQ3(set_al, sum, x86_il_set_reg(X86_REG_AL, VARL("_sum")));

	ret = SEQ3(ret, BRANCH(cond, SEQ2(true_cond, SETG(EFLAGS(CF), IL_TRUE)), SETG(EFLAGS(CF), IL_FALSE)), x86_il_set_result_flags(x86_il_get_reg(X86_REG_AL)));

	return ret;
}

/**
 * DAS
 * Decimal adjust AL after subtraction
 * 2F | Invalid | Valid
 */
IL_LIFTER(das) {

	RzILOpEffect *old_al = SETL("old_al", x86_il_get_reg(X86_REG_AL));
	RzILOpEffect *old_cf = SETL("old_cf", VARG(EFLAGS(CF)));

	RzILOpEffect *set_cf = SETL(EFLAGS(CF), IL_FALSE);

	RzILOpBool *cond = UGT(LOGAND(x86_il_get_reg(X86_REG_AL), UN(8, 0xf)), UN(8, 9));
	cond = OR(cond, VARG(EFLAGS(AF)));

	RzILOpEffect *set_al = SETL("_al", x86_il_get_reg(X86_REG_AL));
	RzILOpEffect *sum = SETL("_sum", SUB(VARL("_al"), UN(8, 6)));
	RzILOpEffect *true_cond = SEQ3(set_al, sum, x86_il_set_reg(X86_REG_AL, VARL("_sum")));
	RzILOpPure *new_cf = OR(VARL("old_cf"), x86_il_is_sub_borrow(VARL("_sum"), VARL("_al"), UN(8, 6)));

	RzILOpEffect *ret = SEQ4(old_al, old_cf, set_cf, BRANCH(cond, SEQ3(true_cond, SETG(EFLAGS(CF), new_cf), SETG(EFLAGS(AF), IL_TRUE)), SETG(EFLAGS(AF), IL_FALSE)));

	cond = OR(UGT(VARL("old_al"), UN(8, 0x99)), VARL("old_cf"));

	set_al = SETL("_al", x86_il_get_reg(X86_REG_AL));
	sum = SETL("_sum", SUB(VARL("_al"), UN(8, 0x60)));
	true_cond = SEQ3(set_al, sum, x86_il_set_reg(X86_REG_AL, VARL("_sum")));

	ret = SEQ3(ret, BRANCH(cond, SEQ2(true_cond, SETG(EFLAGS(CF), IL_TRUE)), NOP()), x86_il_set_result_flags(x86_il_get_reg(X86_REG_AL)));

	return ret;
}

/**
 * DEC
 * Decrement by 1
 * Operand can be a memory address or a register
 */
IL_LIFTER(dec) {
	RzILOpEffect *op = SETL("_op", x86_il_get_op(0));
	RzILOpEffect *dec = SETL("_dec", SUB(VARL("_op"), UN(ins->operands[0].size * BITS_PER_BYTE, 1)));

	RzILOpEffect *set_result = x86_il_set_op(0, VARL("_dec"));
	RzILOpEffect *res_flags = x86_il_set_result_flags(VARL("_dec"));

	RzILOpEffect *arith_flags = x86_il_set_arithmetic_flags_except_cf(VARL("_dec"), VARL("_op"), UN(ins->operands[0].size * BITS_PER_BYTE, 1), false);

	return SEQ5(op, dec, set_result, res_flags, arith_flags);
}

/**
 * \brief Divide the double width value in AX, DX:AX, EDX:EAX or RDX:RAX by the operand
 *
 * The CPU raises an exception if the divisor is zero or the quotient does not fit, which is a no-op here.
 */
static RzILOpEffect *x86_il_divide(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, bool is_signed) {
	X86Reg low, high;
	switch (ins->operands[0].size) {
	case 1:
		low = X86_REG_AL;
		high = X86_REG_AH;
		break;
	case 2:
		low = X86_REG_AX;
		high = X86_REG_DX;
		break;
	case 4:
		low = X86_REG_EAX;
		high = X86_REG_EDX;
		break;
	case 8:
		low = X86_REG_RAX;
		high = X86_REG_RDX;
		break;
	default:
		RZ_LOG_ERROR("RzIL: x86: DIV: Invalid operand size\n");
		return NULL;
	}
	const ut32 width = ins->operands[0].size * BITS_PER_BYTE;

	/* The divisor and the dividend need to have the same width */
	RzILOpPure *op = x86_il_get_op(0);
	RzILOpEffect *src = SETL("_src", is_signed ? SIGNED(width * 2, op) : UNSIGNED(width * 2, op));
	RzILOpEffect *dividend = SETL("_dividend", APPEND(x86_il_get_reg(high), x86_il_get_reg(low)));

	RzILOpEffect *quotient;
	RzILOpBool *fits;
	RzILOpPure *remainder;
	if (is_signed) {
		quotient = SETL("_quotient", SDIV(VARL("_dividend"), VARL("_src")));
		fits = EQ(SIGNED(width * 2, UNSIGNED(width, VARL("_quotient"))), VARL("_quotient"));
		/* The remainder has the sign of the dividend, unlike the one of SMOD */
		remainder = SUB(VARL("_dividend"), MUL(VARL("_quotient"), VARL("_src")));
	} else {
		quotient = SETL("_quotient", DIV(VARL("_dividend"), VARL("_src")));
		fits = EQ(UNSIGNED(width * 2, UNSIGNED(width, VARL("_quotient"))), VARL("_quotient"));
		remainder = MOD(VARL("_dividend"), VARL("_src"));
	}
	RzILOpEffect *set_remainder = x86_il_set_reg(high, UNSIGNED(width, remainder));
	RzILOpEffect *set_quotient = x86_il_set_reg(low, UNSIGNED(width, VARL("_quotient")));

	return SEQ2(src, BRANCH(IS_ZERO(VARL("_src")), NOP(), SEQ3(dividend, quotient, BRANCH(fits, SEQ2(set_quotient, set_remainder), NOP()))));
}

/**
 * DIV
 * Unsigned division
 * One operand (memory address), used as the divisor
 */
IL_LIFTER(div) {
	return x86_il_divide(ins, pc, analysis, false);
}

/**
 * ESC
 * Escape to coprocessor instruction set
 * To be used with floating-point unit
 * Not necessary to implement for binary analysis
 */

/**
 * HLT
 * Enter HALT state
 */
IL_LIFTER(hlt) {
	/* It just jumps to an empty goto label "halt" */
	return GOTO("halt");
}

void label_halt(RzILVM *vm, RzILOpEffect *op) {
	// empty "halt" label
	return;
}

/**
 * IDIV
 * Signed division
 * One operand (memory address), used as the divisor
 */
IL_LIFTER(idiv) {
	return x86_il_divide(ins, pc, analysis, true);
}

/**
 * IMUL
 * Signed multiply
 * Three different operand number:
 *  - One operand (Encoding: M)
 *  - Two operands (Encoding: RM)
 *  - Three operands (Encoding: RMI)
 */
IL_LIFTER(imul) {
	switch (ins->structure->operand_count_visible) {
	case 1: {
		switch (ins->operands[0].size) {
		case 1: {
			RzILOpEffect *tmp_xp = SETL("_tmp_xp", MUL(SIGNED(16, x86_il_get_reg(X86_REG_AL)), SIGNED(16, x86_il_get_op(0))));
			RzILOpEffect *set_ax = x86_il_set_reg(X86_REG_AX, VARL("_tmp_xp"));

			/* Check if the result fits in a byte */
			RzILOpPure *cond = EQ(SIGNED(16, UNSIGNED(8, VARL("_tmp_xp"))), VARL("_tmp_xp"));
			RzILOpEffect *true_branch = SEQ2(SETG(EFLAGS(CF), IL_FALSE), SETG(EFLAGS(OF), IL_FALSE));
			RzILOpEffect *false_branch = SEQ2(SETG(EFLAGS(CF), IL_TRUE), SETG(EFLAGS(OF), IL_TRUE));

			return SEQ3(tmp_xp, set_ax, BRANCH(cond, true_branch, false_branch));
		}
		case 2: {
			RzILOpEffect *tmp_xp = SETL("_tmp_xp", MUL(SIGNED(32, x86_il_get_reg(X86_REG_AX)), SIGNED(32, x86_il_get_op(0))));
			RzILOpEffect *set_ax = x86_il_set_reg(X86_REG_AX, UNSIGNED(16, VARL("_tmp_xp")));
			RzILOpEffect *set_dx = x86_il_set_reg(X86_REG_DX, UNSIGNED(16, SHIFTR0(VARL("_tmp_xp"), UN(8, 16))));

			/* Check if the result fits in a word */
			RzILOpPure *cond = EQ(SIGNED(32, UNSIGNED(16, VARL("_tmp_xp"))), VARL("_tmp_xp"));
			RzILOpEffect *true_branch = SEQ2(SETG(EFLAGS(CF), IL_FALSE), SETG(EFLAGS(OF), IL_FALSE));
			RzILOpEffect *false_branch = SEQ2(SETG(EFLAGS(CF), IL_TRUE), SETG(EFLAGS(OF), IL_TRUE));

			return SEQ4(tmp_xp, set_ax, set_dx, BRANCH(cond, true_branch, false_branch));
		}
		case 4: {
			RzILOpEffect *tmp_xp = SETL("_tmp_xp", MUL(SIGNED(64, x86_il_get_reg(X86_REG_EAX)), SIGNED(64, x86_il_get_op(0))));
			RzILOpEffect *set_eax = x86_il_set_reg(X86_REG_EAX, UNSIGNED(32, VARL("_tmp_xp")));
			RzILOpEffect *set_edx = x86_il_set_reg(X86_REG_EDX, UNSIGNED(32, SHIFTR0(VARL("_tmp_xp"), UN(8, 32))));

			/* Check if the result fits in a doubleword */
			RzILOpPure *cond = EQ(SIGNED(64, UNSIGNED(32, VARL("_tmp_xp"))), VARL("_tmp_xp"));
			RzILOpEffect *true_branch = SEQ2(SETG(EFLAGS(CF), IL_FALSE), SETG(EFLAGS(OF), IL_FALSE));
			RzILOpEffect *false_branch = SEQ2(SETG(EFLAGS(CF), IL_TRUE), SETG(EFLAGS(OF), IL_TRUE));

			return SEQ4(tmp_xp, set_eax, set_edx, BRANCH(cond, true_branch, false_branch));
		}
		case 8: {
			RzILOpEffect *tmp_xp = SETL("_tmp_xp", MUL(SIGNED(128, x86_il_get_reg(X86_REG_RAX)), SIGNED(128, x86_il_get_op(0))));
			RzILOpEffect *set_rax = x86_il_set_reg(X86_REG_RAX, UNSIGNED(64, VARL("_tmp_xp")));
			RzILOpEffect *set_rdx = x86_il_set_reg(X86_REG_RDX, UNSIGNED(64, SHIFTR0(VARL("_tmp_xp"), UN(8, 64))));

			/* Check if the result fits in a quadword */
			RzILOpPure *cond = EQ(SIGNED(128, UNSIGNED(64, VARL("_tmp_xp"))), VARL("_tmp_xp"));
			RzILOpEffect *true_branch = SEQ2(SETG(EFLAGS(CF), IL_FALSE), SETG(EFLAGS(OF), IL_FALSE));
			RzILOpEffect *false_branch = SEQ2(SETG(EFLAGS(CF), IL_TRUE), SETG(EFLAGS(OF), IL_TRUE));

			return SEQ4(tmp_xp, set_rax, set_rdx, BRANCH(cond, true_branch, false_branch));
		}
		default:
			RZ_LOG_ERROR("RzIL: x86: IMUL: Invalid operand size\n");
			return NULL;
		}
	}
	case 2: {
		RzILOpEffect *dest = SETL("_dest", x86_il_get_op(0));
		RzILOpEffect *tmp_xp = SETL("_tmp_xp", MUL(SIGNED(ins->operands[0].size * 2 * BITS_PER_BYTE, VARL("_dest")), SIGNED(ins->operands[0].size * 2 * BITS_PER_BYTE, x86_il_get_op(1))));
		RzILOpEffect *set_dest = SETL("_dest", UNSIGNED(ins->operands[0].size * BITS_PER_BYTE, VARL("_tmp_xp")));
		RzILOpEffect *set_operand = x86_il_set_op(0, VARL("_dest"));

		/* Check if the result fits in the destination */
		RzILOpPure *cond = EQ(SIGNED(ins->operands[0].size * 2 * BITS_PER_BYTE, VARL("_dest")), VARL("_tmp_xp"));
		RzILOpEffect *true_branch = SEQ2(SETG(EFLAGS(CF), IL_FALSE), SETG(EFLAGS(OF), IL_FALSE));
		RzILOpEffect *false_branch = SEQ2(SETG(EFLAGS(CF), IL_TRUE), SETG(EFLAGS(OF), IL_TRUE));

		return SEQ5(dest, tmp_xp, set_dest, set_operand, BRANCH(cond, true_branch, false_branch));
	}
	case 3: {
		RzILOpEffect *tmp_xp = SETL("_tmp_xp", MUL(SIGNED(ins->operands[1].size * 2 * BITS_PER_BYTE, x86_il_get_op(1)), SIGNED(ins->operands[1].size * 2 * BITS_PER_BYTE, x86_il_get_op(2))));
		RzILOpEffect *set_dest = SETL("_dest", UNSIGNED(ins->operands[0].size * BITS_PER_BYTE, VARL("_tmp_xp")));
		RzILOpEffect *set_operand = x86_il_set_op(0, VARL("_dest"));

		/* Check if the result fits in the destination */
		RzILOpPure *cond = EQ(SIGNED(ins->operands[0].size * 2 * BITS_PER_BYTE, VARL("_dest")), VARL("_tmp_xp"));
		RzILOpEffect *true_branch = SEQ2(SETG(EFLAGS(CF), IL_FALSE), SETG(EFLAGS(OF), IL_FALSE));
		RzILOpEffect *false_branch = SEQ2(SETG(EFLAGS(CF), IL_TRUE), SETG(EFLAGS(OF), IL_TRUE));

		return SEQ4(tmp_xp, set_dest, set_operand, BRANCH(cond, true_branch, false_branch));
	}
	default:
		RZ_LOG_ERROR("RzIL: x86: IMUL: Invalid operand count\n");
		return NULL;
	}

	return NULL;
}

/**
 * IN
 * Input from port
 * Encodings: I, ZO
 */
IL_LIFTER(in) {
	/* It just jumps to an empty goto label "port" */
	return GOTO("port");
}

void label_port(RzILVM *vm, RzILOpEffect *op) {
	// empty "port" label
	return;
}

/**
 * INC
 * Increment by 1
 * Encodings: M, O
 */
IL_LIFTER(inc) {
	RzILOpEffect *op = SETL("_op", x86_il_get_op(0));
	RzILOpEffect *result = SETL("_result", ADD(VARL("_op"), UN(ins->operands[0].size * BITS_PER_BYTE, 1)));
	RzILOpEffect *set_result = x86_il_set_op(0, VARL("_result"));

	RzILOpEffect *arith_flags = x86_il_set_arithmetic_flags_except_cf(VARL("_result"), VARL("_op"), UN(ins->operands[0].size * BITS_PER_BYTE, 1), true);
	RzILOpEffect *res_flags = x86_il_set_result_flags(VARL("_result"));

	return SEQ5(op, result, set_result, arith_flags, res_flags);
}

/**
 * INT
 * Call to interrupt procedure
 * Encodings: I, ZO
 */
IL_LIFTER(int) {
	/* For now, it just jumps to an empty goto label "int" */
	return GOTO("int");
}

void label_int(RzILVM *vm, RzILOpEffect *op) {
	// empty "int" label
	return;
}

/**
 * INTO
 * Call to interrupt if overflow flag set
 */
IL_LIFTER(into) {
	return BRANCH(VARG(EFLAGS(OF)), GOTO("int"), NOP());
}

// TODO: Implement IRET
/**
 * IRET
 * Return from interrupt
 */

#define JUMP_IL() \
	return BRANCH(cond, JMP(x86_il_get_relative_target(ins, pc, analysis)), NOP())

/**
 * JA
 * Jump if above (CF = 0 and ZF = 0)
 * Encoding: D
 */
IL_LIFTER(ja) {
	RzILOpBool *cond = AND(INV(VARG(EFLAGS(CF))), INV(VARG(EFLAGS(ZF))));
	JUMP_IL();
}

/**
 * JAE
 * Jump if above or equal (CF = 0)
 * Encoding: D
 */
IL_LIFTER(jae) {
	RzILOpBool *cond = INV(VARG(EFLAGS(CF)));
	JUMP_IL();
}

/**
 * JB
 * Jump if below (CF = 1)
 * Encoding: D
 */
IL_LIFTER(jb) {
	RzILOpBool *cond = VARG(EFLAGS(CF));
	JUMP_IL();
}

/**
 * JBE
 * Jump if below or equal (CF = 1 or ZF = 1)
 * Encoding: D
 */
IL_LIFTER(jbe) {
	RzILOpBool *cond = OR(VARG(EFLAGS(CF)), VARG(EFLAGS(ZF)));
	JUMP_IL();
}

/**
 * JCXZ
 * Jump if CX register is zero (CX = 0)
 * Encoding: D
 */
IL_LIFTER(jcxz) {
	RzILOpBool *cond = IS_ZERO(x86_il_get_reg(X86_REG_CX));
	JUMP_IL();
}

/**
 * JECXZ
 * Jump if ECX register is zero (ECX = 0)
 * Encoding: D
 */
IL_LIFTER(jecxz) {
	RzILOpBool *cond = IS_ZERO(x86_il_get_reg(X86_REG_ECX));
	JUMP_IL();
}

/**
 * JRCXZ
 * Jump if RCX register is zero (RCX = 0)
 * Encoding: D
 */
IL_LIFTER(jrcxz) {
	RzILOpBool *cond = IS_ZERO(x86_il_get_reg(X86_REG_RCX));
	JUMP_IL();
}

/**
 * JE
 * Jump if equal (ZF = 1)
 * Encoding: D
 */
IL_LIFTER(je) {
	RzILOpBool *cond = VARG(EFLAGS(ZF));
	JUMP_IL();
}

/**
 * JG
 * Jump if greater (ZF = 0 and SF = OF)
 * Encoding: D
 */
IL_LIFTER(jg) {
	RzILOpBool *cond = AND(INV(VARG(EFLAGS(ZF))), INV(XOR(VARG(EFLAGS(SF)), VARG(EFLAGS(OF)))));
	JUMP_IL();
}

/**
 * JGE
 * Jump if greater or equal (SF = OF)
 * Encoding: D
 */
IL_LIFTER(jge) {
	RzILOpBool *cond = INV(XOR(VARG(EFLAGS(SF)), VARG(EFLAGS(OF))));
	JUMP_IL();
}

/**
 * JL
 * Jump if less or equal (SF != OF)
 * Encoding: D
 */
IL_LIFTER(jl) {
	RzILOpBool *cond = XOR(VARG(EFLAGS(SF)), VARG(EFLAGS(OF)));
	JUMP_IL();
}

/**
 * JLE
 * Jump if less or equal (ZF = 1 or SF != OF)
 * Encoding: D
 */
IL_LIFTER(jle) {
	RzILOpBool *cond = OR(VARG(EFLAGS(ZF)), XOR(VARG(EFLAGS(SF)), VARG(EFLAGS(OF))));
	JUMP_IL();
}

/**
 * JNE
 * Jump if not equal (ZF = 0)
 * Encoding: D
 */
IL_LIFTER(jne) {
	RzILOpBool *cond = INV(VARG(EFLAGS(ZF)));
	JUMP_IL();
}

/**
 * JNO
 * Jump if not overflow (OF = 0)
 * Encoding: D
 */
IL_LIFTER(jno) {
	RzILOpBool *cond = INV(VARG(EFLAGS(OF)));
	JUMP_IL();
}

/**
 * JNP
 * Jump if not parity (PF = 0)
 * Encoding: D
 */
IL_LIFTER(jnp) {
	RzILOpBool *cond = INV(VARG(EFLAGS(PF)));
	JUMP_IL();
}

/**
 * JNS
 * Jump if not sign (SF = 0)
 * Encoding: D
 */
IL_LIFTER(jns) {
	RzILOpBool *cond = INV(VARG(EFLAGS(SF)));
	JUMP_IL();
}

/**
 * JO
 * Jump if overflow (OF = 1)
 * Encoding: D
 */
IL_LIFTER(jo) {
	RzILOpBool *cond = VARG(EFLAGS(OF));
	JUMP_IL();
}

/**
 * JP
 * Jump if parity (PF = 1)
 * Encoding: D
 */
IL_LIFTER(jp) {
	RzILOpBool *cond = VARG(EFLAGS(PF));
	JUMP_IL();
}

/**
 * JS
 * Jump if sign (SF = 1)
 * Encoding: D
 */
IL_LIFTER(js) {
	RzILOpBool *cond = VARG(EFLAGS(SF));
	JUMP_IL();
}

#undef JUMP_IL

/**
 * JMP
 * Jump
 * Relative jump or absolute jump decided by the encoding of the operands
 * Possible encodings:
 *  - S (Segment + absolute address)
 *  - D (Offset/Displacement)
 *  - M
 */
IL_LIFTER(jmp) {
	if (ins->structure->meta.branch_type == ZYDIS_BRANCH_TYPE_FAR) {
		return x86_il_far_branch(ins, pc, analysis, false);
	}
	if (ins->operands[0].type == X86_OP_IMM) {
		return JMP(x86_il_get_relative_target(ins, pc, analysis));
	}
	return JMP(x86_il_extend_to_address(x86_il_get_op(0), ins->operands[0].size, analysis));
}

/**
 * LAHF
 * Load status flags in the AH register
 * No operands
 */
IL_LIFTER(lahf) {
	return x86_il_set_reg(X86_REG_AH, x86_il_get_flags(8));
}

/**
 * \brief Load a far pointer: the offset to the first operand and the selector behind it to \p segment
 */
static RzILOpEffect *x86_il_load_far_pointer(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, X86Reg segment) {
	const ut8 size = ins->operands[0].size;
	RzILOpPure *selector_address = ADD(x86_il_get_memaddr(ins->operands[1].mem), UN(analysis->bits, size));
	return SEQ3(
		SETL("_selector", LOADW(16, selector_address)),
		x86_il_set_op(0, LOADW(size * BITS_PER_BYTE, x86_il_get_memaddr(ins->operands[1].mem))),
		x86_il_set_reg(segment, VARL("_selector")));
}

/**
 * LDS
 * Load pointer using DS
 * Encoding: RM
 */
IL_LIFTER(lds) {
	return x86_il_load_far_pointer(ins, pc, analysis, X86_REG_DS);
}

/**
 * LEA
 * Load effective address
 * Encoding: RM
 * Cast the M to R in an unsigned cast
 */
IL_LIFTER(lea) {
	return x86_il_set_op(0, UNSIGNED(ins->operands[0].size * BITS_PER_BYTE, x86_il_get_memaddr_segment(ins->operands[1].mem, X86_REG_NONE)));
}

/**
 * LES
 * Load pointer using ES
 * Encoding: RM
 */
IL_LIFTER(les) {
	return x86_il_load_far_pointer(ins, pc, analysis, X86_REG_ES);
}

static RzILOpEffect *x86_il_lods_helper(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, ut8 size) {
	return x86_il_finish_string(ins, pc, analysis, size, x86_il_set_op(0, x86_il_get_op(1)), false);
}

/**
 * LODSB
 * Load string byte
 * No operands
 */
IL_LIFTER(lodsb) {
	return x86_il_lods_helper(ins, pc, analysis, 8);
}

/**
 * LODSW
 * Load string word
 * No operands
 */
IL_LIFTER(lodsw) {
	return x86_il_lods_helper(ins, pc, analysis, 16);
}

/**
 * LODSD
 * Load string dword
 * No operands
 */
IL_LIFTER(lodsd) {
	return x86_il_lods_helper(ins, pc, analysis, 32);
}

/**
 * LODSQ
 * Load string quadword
 * No operands
 */
IL_LIFTER(lodsq) {
	return x86_il_lods_helper(ins, pc, analysis, 64);
}

/**
 * \brief Decrement the counter of the address size, and jump if it is not zero and \p cond holds
 *
 * \param cond further condition or NULL
 */
static RzILOpEffect *x86_il_loop_helper(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, RZ_OWN RZ_NULLABLE RzILOpBool *cond) {
	const ut8 width = ins->structure->address_width;
	X86Reg count = width == 64 ? X86_REG_RCX : width == 32 ? X86_REG_ECX
							       : X86_REG_CX;
	RzILOpEffect *decrement = x86_il_set_reg(count, SUB(x86_il_get_reg(count), UN(width, 1)));
	RzILOpBool *again = NON_ZERO(x86_il_get_reg(count));
	if (cond) {
		again = AND(again, cond);
	}
	return SEQ2(decrement, BRANCH(again, JMP(x86_il_get_relative_target(ins, pc, analysis)), NOP()));
}

/**
 * LOOP
 * Loop the following instruction
 * Encoding: D
 * Decrement count ; jump if count != 0
 */
IL_LIFTER(loop) {
	return x86_il_loop_helper(ins, pc, analysis, NULL);
}

/**
 * LOOPE
 * Loop the following instruction
 * Encoding: D
 * Decrement count ; jump if count != 0 and ZF = 1
 */
IL_LIFTER(loope) {
	return x86_il_loop_helper(ins, pc, analysis, VARG(EFLAGS(ZF)));
}

/**
 * LOOPNE
 * Loop the following instruction
 * Encoding: D
 * Decrement count ; jump if count != 0 and ZF = 0
 */
IL_LIFTER(loopne) {
	return x86_il_loop_helper(ins, pc, analysis, INV(VARG(EFLAGS(ZF))));
}

/**
 * MOV
 * Move
 * Encodings:
 *  - MR
 *  - RM
 *  - FD
 *  - TD
 *  - OI
 *  - MI
 */
IL_LIFTER(mov) {
	RzILOpPure *source = x86_il_get_op(1);
	if (ins->operands[0].size != ins->operands[1].size) {
		/* The operand which is not a segment register can be wider */
		source = UNSIGNED(ins->operands[0].size * BITS_PER_BYTE, source);
	}
	return x86_il_set_op(0, source);
}

static RzILOpEffect *x86_il_movs_helper(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, ut8 size) {
	return x86_il_finish_string(ins, pc, analysis, size, x86_il_set_op(0, x86_il_get_op(1)), false);
}

/**
 * MOVSB
 * Move string byte
 * No operands
 */
IL_LIFTER(movsb) {
	return x86_il_movs_helper(ins, pc, analysis, 8);
}

/**
 * MOVSW
 * Move string word
 * No operands
 */
IL_LIFTER(movsw) {
	return x86_il_movs_helper(ins, pc, analysis, 16);
}

/**
 * \brief Move the lowest \p size bits between vector registers and the memory
 *
 * A load clears the upper bits of the register, a move between registers does not change them.
 */
static RzILOpEffect *x86_il_move_scalar(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, ut32 size) {
	if (ins->operands[0].type == X86_OP_MEM) {
		return x86_il_set_op(0, UNSIGNED(size, x86_il_get_op(1)));
	}
	if (ins->operands[1].type == X86_OP_MEM) {
		return x86_il_set_op(0, UNSIGNED(128, x86_il_get_op(1)));
	}
	RzILOpPure *upper = SHIFTL0(SHIFTR0(x86_il_get_op(0), U8(size)), U8(size));
	return x86_il_set_op(0, LOGOR(upper, UNSIGNED(128, UNSIGNED(size, x86_il_get_op(1)))));
}

/**
 * MOVSD
 * Move string dword
 * No operands
 *
 * Move a double, see x86_il_move_scalar()
 * Encoding: RM, MR
 */
IL_LIFTER(movsd) {
	if (!x86_il_is_string_instruction(ins)) {
		return x86_il_move_scalar(ins, pc, analysis, 64);
	}
	return x86_il_movs_helper(ins, pc, analysis, 32);
}

/**
 * MOVSQ
 * Move string quadword
 * No operands
 */
IL_LIFTER(movsq) {
	return x86_il_movs_helper(ins, pc, analysis, 64);
}

/**
 * MOVSX, MOVSXD
 * Move with sign extension
 *
 * Encoding: RM
 */
IL_LIFTER(movsx) {
	return x86_il_set_op(0, SIGNED(ins->operands[0].size * BITS_PER_BYTE, x86_il_get_op(1)));
}

/**
 * MOVZX
 * Move with zero extension
 * Encoding: RM
 */
IL_LIFTER(movzx) {
	return x86_il_set_op(0, UNSIGNED(ins->operands[0].size * BITS_PER_BYTE, x86_il_get_op(1)));
}

/**
 * MUL
 * Unsigned multiply
 * Encoding: M
 */
IL_LIFTER(mul) {
	RzILOpPure *op = UNSIGNED(ins->operands[0].size * BITS_PER_BYTE * 2, x86_il_get_op(0));
	RzILOpEffect *true_cond = SEQ2(SETG(EFLAGS(OF), IL_FALSE), SETG(EFLAGS(CF), IL_FALSE));
	RzILOpEffect *false_cond = SEQ2(SETG(EFLAGS(OF), IL_TRUE), SETG(EFLAGS(CF), IL_TRUE));

	switch (ins->operands[0].size) {
	case 1: {
		RzILOpEffect *set = SETL("_mul", MUL(UNSIGNED(16, x86_il_get_reg(X86_REG_AL)), op));
		RzILOpEffect *ax = x86_il_set_reg(X86_REG_AX, VARL("_mul"));
		RzILOpEffect *flags = BRANCH(IS_ZERO(SHIFTR0(VARL("_mul"), U8(8))), true_cond, false_cond);

		return SEQ3(set, ax, flags);
	}
	case 2: {
		RzILOpEffect *set = SETL("_mul", MUL(UNSIGNED(32, x86_il_get_reg(X86_REG_AX)), op));
		RzILOpEffect *dx = x86_il_set_reg(X86_REG_DX, UNSIGNED(16, SHIFTR0(VARL("_mul"), U8(16))));
		RzILOpEffect *ax = x86_il_set_reg(X86_REG_AX, UNSIGNED(16, VARL("_mul")));
		RzILOpEffect *flags = BRANCH(IS_ZERO(SHIFTR0(VARL("_mul"), U8(16))), true_cond, false_cond);

		return SEQ4(set, dx, ax, flags);
	}
	case 4: {
		RzILOpEffect *set = SETL("_mul", MUL(UNSIGNED(64, x86_il_get_reg(X86_REG_EAX)), op));
		RzILOpEffect *edx = x86_il_set_reg(X86_REG_EDX, UNSIGNED(32, SHIFTR0(VARL("_mul"), U8(32))));
		RzILOpEffect *eax = x86_il_set_reg(X86_REG_EAX, UNSIGNED(32, VARL("_mul")));
		RzILOpEffect *flags = BRANCH(IS_ZERO(SHIFTR0(VARL("_mul"), U8(32))), true_cond, false_cond);

		return SEQ4(set, edx, eax, flags);
	}
	case 8: {
		RzILOpEffect *set = SETL("_mul", MUL(UNSIGNED(128, x86_il_get_reg(X86_REG_RAX)), op));
		RzILOpEffect *rdx = x86_il_set_reg(X86_REG_RDX, UNSIGNED(64, SHIFTR0(VARL("_mul"), U8(64))));
		RzILOpEffect *rax = x86_il_set_reg(X86_REG_RAX, UNSIGNED(64, VARL("_mul")));
		RzILOpEffect *flags = BRANCH(IS_ZERO(SHIFTR0(VARL("_mul"), U8(64))), true_cond, false_cond);

		return SEQ4(set, rdx, rax, flags);
	}
	}

	rz_warn_if_reached();
	rz_il_op_pure_free(op);
	rz_il_op_effect_free(true_cond);
	rz_il_op_effect_free(false_cond);
	return NULL;
}

/**
 * NEG
 * Two's complement negation
 * Encoding: M
 */
IL_LIFTER(neg) {
	RzILOpEffect *op = SETL("_op", x86_il_get_op(0));
	RzILOpEffect *neg = SETL("_neg", NEG(VARL("_op")));
	RzILOpEffect *set_dest = x86_il_set_op(0, VARL("_neg"));
	RzILOpEffect *set_res_flags = x86_il_set_result_flags(VARL("_neg"));
	RzILOpEffect *set_arith_flags = x86_il_set_arithmetic_flags(VARL("_neg"), UN(ins->operands[0].size * BITS_PER_BYTE, 0), VARL("_op"), false);

	return SEQ5(op, neg, set_dest, set_res_flags, set_arith_flags);
}

/**
 * NOP
 * No operation
 * Encoding:
 *  - ZO (zero operands)
 *  - M (multi-byte nop)
 */
IL_LIFTER(nop) {
	return NOP();
}

/**
 * NOT
 * One's complement negation
 * Encoding: M
 */
IL_LIFTER(not) {
	return x86_il_set_op(0, LOGNOT(x86_il_get_op(0)));
}

/**
 * OR
 * Logical inclusive or
 * Encoding:
 *  - I
 *  - MI
 *  - MR
 *  - RM
 */
IL_LIFTER(or) {
	RzILOpPure *op1 = x86_il_get_op(0);
	RzILOpPure *op2 = x86_il_get_source(ins, pc, analysis);

	RzILOpEffect * or = SETL("_or", LOGOR(op1, op2));

	RzILOpEffect *set_dest = x86_il_set_op(0, VARL("_or"));
	RzILOpEffect *clear_of = SETG(EFLAGS(OF), IL_FALSE);
	RzILOpEffect *clear_cf = SETG(EFLAGS(CF), IL_FALSE);
	RzILOpEffect *set_res_flags = x86_il_set_result_flags(VARL("_or"));

	return SEQ5(or, set_dest, clear_of, clear_cf, set_res_flags);
}

/**
 * OUT
 * Output to port
 * Encodings: I, ZO
 */
IL_LIFTER(out) {
	/* It just jumps to an empty goto label "port" */
	return GOTO("port");
}

typedef struct pop_helper_t {
	RzILOpPure *val;
	RzILOpEffect *eff;
} PopHelper;

PopHelper x86_pop_helper_bits(unsigned int op_size, unsigned int bitness, ut64 pc) {
	X86Mem stack_mem;
	/* The correct register will automatically be chosen if we use RSP */
	stack_mem.base = X86_REG_RSP;
	stack_mem.disp.value = 0;
	stack_mem.index = X86_REG_NONE;
	stack_mem.scale = 1;
	stack_mem.segment = X86_REG_SS;

	PopHelper ret;

	ret.val = LOADW(op_size * BITS_PER_BYTE, x86_il_get_memaddr_bits(stack_mem, bitness, bitness, pc));
	ret.eff = x86_il_set_reg_bits(X86_REG_RSP, ADD(x86_il_get_reg_bits(X86_REG_RSP, bitness, pc), UN(bitness, op_size)), bitness);

	return ret;
}

#define x86_pop_helper(op_size) x86_pop_helper_bits(op_size, analysis->bits, pc)

/**
 * POP
 * Pop a value from the stack
 * Encoding:
 *  - M
 *  - O
 *  - ZO
 */
IL_LIFTER(pop) {
	const ut32 size = ins->structure->operand_width / BITS_PER_BYTE;
	PopHelper pop = x86_pop_helper(size);
	RzILOpPure *val = VARL("_val");
	if (ins->operands[0].size < size) {
		/* A selector in a larger slot */
		val = UNSIGNED(ins->operands[0].size * BITS_PER_BYTE, val);
	}
	/* The stack pointer is incremented before it is used as the destination or for its address */
	return SEQ3(SETL("_val", pop.val), pop.eff, x86_il_set_op(0, val));
}

/**
 * POPF
 * Pop stack into FLAGS register (16 bits)
 * Encoding: ZO
 */
IL_LIFTER(popf) {
	/* This is not _completely_ accurate, but it is good enough for our purposes */
	PopHelper pop = x86_pop_helper(2 /* BYTES */);
	return SEQ2(x86_il_set_flags(pop.val, 16), pop.eff);
}

/**
 * POPFD
 * Pop stack into EFLAGS register (32 bits)
 * Encoding: ZO
 */
IL_LIFTER(popfd) {
	/* Functionally the same as POPF IL */
	PopHelper pop = x86_pop_helper(4 /* BYTES */);
	return SEQ2(x86_il_set_flags(pop.val, 32), pop.eff);
}

/**
 * POPFQ
 * Pop stack into RFLAGS register (64 bits)
 * Encoding: ZO
 */
IL_LIFTER(popfq) {
	/* Functionally the same as POPF IL */
	PopHelper pop = x86_pop_helper(8 /* BYTES */);
	return SEQ2(x86_il_set_flags(pop.val, 64), pop.eff);
}

#define x86_push_helper(val, op_size) x86_il_push_value(val, op_size, pc, analysis)

/**
 * CALL
 * Perform a function call
 * Encoding: D, M
 */
IL_LIFTER(call) {
	/* Task switches, gates, exceptions and the shadow stack are not implemented */
	if (ins->structure->meta.branch_type == ZYDIS_BRANCH_TYPE_FAR) {
		return x86_il_far_branch(ins, pc, analysis, true);
	}
	RzILOpEffect *push_pc = x86_push_helper(UN(analysis->bits, pc), ins->structure->operand_width / BITS_PER_BYTE);
	if (ins->operands[0].type == X86_OP_IMM) {
		return SEQ2(push_pc, JMP(x86_il_get_relative_target(ins, pc, analysis)));
	}
	/* The target can depend on the stack pointer */
	return SEQ3(SETL("_target", x86_il_extend_to_address(x86_il_get_op(0), ins->operands[0].size, analysis)), push_pc, JMP(VARL("_target")));
}

/**
 * PUSH
 * Push value on the stack
 * Encoding:
 *  - M
 *  - O
 *  - I
 *  - ZO
 */
IL_LIFTER(push) {
	const ut32 width = ins->structure->operand_width;
	RzILOpPure *val = ins->operands[0].type == X86_OP_IMM ? SN(width, imm_value(ins->operands[0], pc)) : x86_il_get_op(0);
	return x86_push_helper(val, width / BITS_PER_BYTE);
}

/**
 * PUSHF
 * Push FLAGS register onto the stack (16 bits)
 * Encoding: ZO
 */
IL_LIFTER(pushf) {
	return x86_push_helper(x86_il_get_flags(16), 2);
}

/**
 * PUSHFD
 * Push EFLAGS register onto the stack (32 bits)
 * Encoding: ZO
 */
IL_LIFTER(pushfd) {
	return x86_push_helper(x86_il_get_flags(32), 4);
}

/**
 * PUSHFQ
 * Push RFLAGS register onto the stack (64 bits)
 * Encoding: ZO
 */
IL_LIFTER(pushfq) {
	return x86_push_helper(x86_il_get_flags(64), 8);
}

/**
 * PUSHA, PUSHAD
 * Push all general-purpose registers
 * Encoding: ZO
 */
IL_LIFTER(pusha) {
	static const X86Reg regs16[] = { X86_REG_AX, X86_REG_CX, X86_REG_DX, X86_REG_BX, X86_REG_SP, X86_REG_BP, X86_REG_SI, X86_REG_DI };
	static const X86Reg regs32[] = { X86_REG_EAX, X86_REG_ECX, X86_REG_EDX, X86_REG_EBX, X86_REG_ESP, X86_REG_EBP, X86_REG_ESI, X86_REG_EDI };
	const ut32 size = ins->structure->operand_width / BITS_PER_BYTE;
	const X86Reg *regs = size == 4 ? regs32 : regs16;

	RzILOpEffect *push = SETL("_sp", x86_il_get_reg(regs[4]));
	for (size_t i = 0; i < 8; i++) {
		push = SEQ2(push, x86_push_helper(i == 4 ? VARL("_sp") : x86_il_get_reg(regs[i]), size));
	}
	return push;
}

/**
 * POPA, POPAD
 * Pop all general-purpose registers except for the stack pointer, whose value on the stack is ignored
 * Encoding: ZO
 */
IL_LIFTER(popa) {
	static const X86Reg regs16[] = { X86_REG_DI, X86_REG_SI, X86_REG_BP, X86_REG_NONE, X86_REG_BX, X86_REG_DX, X86_REG_CX, X86_REG_AX };
	static const X86Reg regs32[] = { X86_REG_EDI, X86_REG_ESI, X86_REG_EBP, X86_REG_NONE, X86_REG_EBX, X86_REG_EDX, X86_REG_ECX, X86_REG_EAX };
	const ut32 size = ins->structure->operand_width / BITS_PER_BYTE;
	const X86Reg *regs = size == 4 ? regs32 : regs16;

	RzILOpEffect *ret = NULL;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(regs16); i++) {
		PopHelper pop = x86_pop_helper(size);
		RzILOpEffect *set = pop.eff;
		if (regs[i] == X86_REG_NONE) {
			rz_il_op_pure_free(pop.val);
		} else {
			set = SEQ2(x86_il_set_reg(regs[i], pop.val), pop.eff);
		}
		ret = ret ? SEQ2(ret, set) : set;
	}
	return ret;
}

/**
 * IRET, IRETD, IRETQ
 * Return from an interrupt
 * Encoding: ZO
 *
 * The stack pointer and its segment are on the stack too in 64 bit mode, and in protected mode if the
 * privilege level changes. The nested tasks (NT) and the virtual 8086 mode (VM) are not implemented.
 */
IL_LIFTER(iret) {
	const ut32 size = ins->structure->operand_width / BITS_PER_BYTE;
	PopHelper offset = x86_pop_helper(size);
	PopHelper selector = x86_pop_helper(size);
	PopHelper flags = x86_pop_helper(size);
	RzILOpEffect *ret = SEQ6(
		SETL("_offset", x86_il_extend_to_address(offset.val, size, analysis)), offset.eff,
		SETL("_selector", UNSIGNED(16, selector.val)), selector.eff,
		SETL("_new_flags", flags.val), flags.eff);

	if (analysis->bits != 16) {
		PopHelper sp = x86_pop_helper(size);
		PopHelper ss = x86_pop_helper(size);
		RzILOpEffect *set_stack = SEQ5(
			SETL("_sp", x86_il_extend_to_address(sp.val, size, analysis)), sp.eff,
			SETL("_ss", UNSIGNED(16, ss.val)),
			x86_il_set_reg(X86_REG_RSP, VARL("_sp")),
			x86_il_set_reg(X86_REG_SS, VARL("_ss")));
		rz_il_op_effect_free(ss.eff);
		if (analysis->bits == 32) {
			/* The privilege level is in the lowest two bits of the selector. CS is never 0 in this mode,
			 * so the current level is not known then and assumed to stay the same. */
			RzILOpPure *new_level = LOGAND(VARL("_selector"), UN(16, 3));
			RzILOpPure *level = LOGAND(x86_il_get_reg(X86_REG_CS), UN(16, 3));
			RzILOpBool *is_outer = AND(NON_ZERO(x86_il_get_reg(X86_REG_CS)), UGT(new_level, level));
			set_stack = BRANCH(is_outer, set_stack, NOP());
		}
		ret = SEQ2(ret, set_stack);
	}
	return SEQ3(ret, x86_il_set_flags(VARL("_new_flags"), size * BITS_PER_BYTE), x86_il_far_jump(analysis));
}

/**
 * \brief Rotation of the first operand, if \p with_carry together with CF
 *
 * Nothing but the clearing of the upper half of a 64 bit register happens if the masked distance is 0.
 */
static RzILOpEffect *x86_il_rotate(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, bool left, bool with_carry) {
	const ut32 size = ins->operands[0].size * BITS_PER_BYTE;
	const ut32 rotated_size = with_carry ? size + 1 : size;

	RzILOpEffect *pre_dest = SETL("_pre_dest", x86_il_get_op(0));
	RzILOpEffect *shift = SETL("_shift", LOGAND(x86_il_get_op(1), U8(size == 64 ? 0x3f : 0x1f)));
	RzILOpPure *value = VARL("_pre_dest");
	if (with_carry) {
		value = APPEND(BOOL_TO_BV(VARG(EFLAGS(CF)), 1), value);
	}
	RzILOpEffect *set_value = SETL("_value", value);
	RzILOpEffect *distance = SETL("_distance", MOD(VARL("_shift"), U8(rotated_size)));
	RzILOpPure *there = VARL("_distance");
	RzILOpPure *back = SUB(U8(rotated_size), VARL("_distance"));
	RzILOpEffect *rotated = SETL("_rotated",
		left ? LOGOR(SHIFTL0(VARL("_value"), there), SHIFTR0(VARL("_value"), back))
		     : LOGOR(SHIFTR0(VARL("_value"), there), SHIFTL0(VARL("_value"), back)));
	RzILOpEffect *result = SETL("_dest", UNSIGNED(size, VARL("_rotated")));

	/* CF is the highest bit of the rotated value with carry, else the last bit which was rotated */
	RzILOpBool *cf = left && !with_carry ? LSB(VARL("_rotated")) : MSB(VARL("_rotated"));
	/* OF is only defined for a distance of 1: whether the sign changed. */
	RzILOpBool *of = XOR(MSB(VARL("_pre_dest")), MSB(VARL("_dest")));
	RzILOpEffect *flags = BRANCH(IS_ZERO(VARL("_shift")), NOP(), SEQ2(SETG(EFLAGS(CF), cf), SETG(EFLAGS(OF), of)));

	return SEQ8(pre_dest, shift, set_value, distance, rotated, result, flags, x86_il_set_op(0, VARL("_dest")));
}

/**
 * RCL
 * Rotate left, with carry
 * Encoding: MI, M1, MC
 */
IL_LIFTER(rcl) {
	return x86_il_rotate(ins, pc, analysis, true, true);
}

/**
 * RCR
 * Rotate right, with carry
 * Encoding: MI, M1, MC
 */
IL_LIFTER(rcr) {
	return x86_il_rotate(ins, pc, analysis, false, true);
}

/**
 * ROL
 * Rotate left
 * Encoding: MI, M1, MC
 */
IL_LIFTER(rol) {
	return x86_il_rotate(ins, pc, analysis, true, false);
}

/**
 * ROR
 * Rotate right
 * Encoding: MI, M1, MC
 */
IL_LIFTER(ror) {
	return x86_il_rotate(ins, pc, analysis, false, false);
}

/**
 * RET
 * Return (near pointer)
 * Encoding: ZO, I
 * Most modern x86-32 and x86-64 programs use this return instruction
 */
IL_LIFTER(ret) {
	const ut32 size = ins->structure->operand_width / BITS_PER_BYTE;
	const bool is_far = ins->structure->meta.branch_type == ZYDIS_BRANCH_TYPE_FAR;
	PopHelper ph = x86_pop_helper(size);

	RzILOpEffect *ret = SEQ2(SETL(is_far ? "_offset" : "tgt", x86_il_extend_to_address(ph.val, size, analysis)), ph.eff);
	if (is_far) {
		PopHelper selector = x86_pop_helper(size);
		ret = SEQ3(ret, SETL("_selector", UNSIGNED(16, selector.val)), selector.eff);
	}

	if (ins->structure->operand_count_visible == 1) {
		/* Immediate operand (Encoding: I)
		 * Reduce RSP by that many bytes. */
		ret = SEQ2(ret, x86_il_set_reg(X86_REG_RSP, ADD(x86_il_get_reg(X86_REG_RSP), UN(analysis->bits, imm_value(ins->operands[0], pc)))));
	}

	if (is_far) {
		return SEQ2(ret, x86_il_far_jump(analysis));
	}
	return SEQ2(ret, JMP(VARL("tgt")));
}

/**
 * RETF
 * Return far pointer
 * Encoding: ZO, I
 * Rarely found in modern programs
 */

/**
 * RETFQ
 * Return far pointer (size: qword)
 * Encoding: ZO, I
 * Rarely found in modern programs
 */

/**
 * SAHF
 * Store AH into FLAGS
 * Encoding: ZO
 */
IL_LIFTER(sahf) {
	return x86_il_set_flags(x86_il_get_reg(X86_REG_AH), 8);
}

/**
 * \brief Finish a shift, which computed the local variables _shifted and _dest
 *
 * No flag changes if the distance _shift is 0, but the upper half of a 64 bit register is cleared.
 *
 * \param cf last bit which was shifted out
 * \param of only defined for a distance of 1
 */
static RzILOpEffect *x86_il_finish_shift(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, RZ_OWN RzILOpEffect *shifted, RZ_OWN RzILOpEffect *result, RZ_OWN RzILOpBool *cf, RZ_OWN RzILOpBool *of) {
	const ut8 mask = ins->operands[0].size == 8 ? 0x3f : 0x1f;
	RzILOpEffect *pre_dest = SETL("_pre_dest", x86_il_get_op(0));
	RzILOpEffect *shift = SETL("_shift", LOGAND(x86_il_get_op(1), U8(mask)));
	RzILOpEffect *flags = SEQ3(SETG(EFLAGS(CF), cf), SETG(EFLAGS(OF), of), x86_il_set_result_flags(VARL("_dest")));

	return SEQ6(pre_dest, shift, shifted, result, BRANCH(IS_ZERO(VARL("_shift")), NOP(), flags), x86_il_set_op(0, VARL("_dest")));
}

/**
 * SAR
 * Shift arithmetically right (signed shift right)
 * Encoding: M1, MC, MI
 */
IL_LIFTER(sar) {
	RzILOpEffect *shifted = SETL("_shifted",
		SHIFTR(MSB(VARL("_pre_dest")), APPEND(VARL("_pre_dest"), UN(1, 0)), VARL("_shift")));
	RzILOpEffect *result = SETL("_dest", UNSIGNED(ins->operands[0].size * BITS_PER_BYTE, SHIFTR0(VARL("_shifted"), U8(1))));

	return x86_il_finish_shift(ins, pc, analysis, shifted, result, LSB(VARL("_shifted")), IL_FALSE);
}

/**
 * SHL
 * Shift left (unsigned shift left)
 * Encoding: M1, MC, MI
 * (Functionally the same as SAL)
 */
IL_LIFTER(shl) {
	const ut32 size = ins->operands[0].size * BITS_PER_BYTE;
	RzILOpEffect *shifted = SETL("_shifted", SHIFTL0(UNSIGNED(size + 1, VARL("_pre_dest")), VARL("_shift")));
	RzILOpEffect *result = SETL("_dest", UNSIGNED(size, VARL("_shifted")));

	return x86_il_finish_shift(ins, pc, analysis, shifted, result, MSB(VARL("_shifted")), XOR(MSB(VARL("_shifted")), MSB(VARL("_dest"))));
}

/**
 * SHR
 * Shift right (unsigned shift left)
 * Encoding: M1, MC, MI
 */
IL_LIFTER(shr) {
	RzILOpEffect *shifted = SETL("_shifted", SHIFTR0(APPEND(VARL("_pre_dest"), UN(1, 0)), VARL("_shift")));
	RzILOpEffect *result = SETL("_dest", UNSIGNED(ins->operands[0].size * BITS_PER_BYTE, SHIFTR0(VARL("_shifted"), U8(1))));

	return x86_il_finish_shift(ins, pc, analysis, shifted, result, LSB(VARL("_shifted")), MSB(VARL("_pre_dest")));
}

/**
 * SBB
 * Subtraction with borrow
 * DEST = DEST - (SRC + CF)
 * Encoding: I, MI, MR, RM
 */
IL_LIFTER(sbb) {
	RzILOpEffect *set_op1 = SETL("_op1", x86_il_get_op(0));
	RzILOpPure *op2 = x86_il_get_source(ins, pc, analysis);
	RzILOpEffect *set_op2 = SETL("_op2", op2);
	RzILOpPure *cf = VARG(EFLAGS(CF));

	RzILOpEffect *diff = SETL("_diff", SUB(SUB(VARL("_op1"), VARL("_op2")), BOOL_TO_BV(cf, ins->operands[0].size * BITS_PER_BYTE)));
	RzILOpEffect *set_dest = x86_il_set_op(0, VARL("_diff"));
	RzILOpEffect *set_res_flags = x86_il_set_result_flags(VARL("_diff"));
	RzILOpEffect *set_arith_flags = x86_il_set_arithmetic_flags(VARL("_diff"), VARL("_op1"), VARL("_op2"), false);

	return SEQ6(set_op1, set_op2, diff, set_dest, set_res_flags, set_arith_flags);
}

static RzILOpEffect *x86_il_scas_helper(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, ut8 size) {
	RzILOpEffect *reg = SETL("_reg", x86_il_get_op(0));
	RzILOpEffect *src = SETL("_src", x86_il_get_op(1));
	RzILOpEffect *temp = SETL("_temp", SUB(VARL("_reg"), VARL("_src")));
	RzILOpEffect *arith_flags = x86_il_set_arithmetic_flags(VARL("_temp"), VARL("_reg"), VARL("_src"), false);
	RzILOpEffect *res_flags = x86_il_set_result_flags(VARL("_temp"));
	return x86_il_finish_string(ins, pc, analysis, size, SEQ5(reg, src, temp, arith_flags, res_flags), true);
}

/**
 * SCASB
 * Compare byte string
 * ZO
 */
IL_LIFTER(scasb) {
	return x86_il_scas_helper(ins, pc, analysis, 8);
}

/**
 * SCASW
 * Compare word string
 * ZO
 */
IL_LIFTER(scasw) {
	return x86_il_scas_helper(ins, pc, analysis, 16);
}

/**
 * SCASD
 * Compare dword string
 * ZO
 */
IL_LIFTER(scasd) {
	return x86_il_scas_helper(ins, pc, analysis, 32);
}

/**
 * SCASQ
 * Compare quadword string (only for x86-64)
 * ZO
 */
IL_LIFTER(scasq) {
	return x86_il_scas_helper(ins, pc, analysis, 64);
}

/**
 * STAC
 * Set AC flag
 * ZO
 */
IL_LIFTER(stac) {
	return SETG(EFLAGS(AC), IL_TRUE);
}

/**
 * STC
 * Set carry flag (CF)
 * ZO
 */
IL_LIFTER(stc) {
	return SETG(EFLAGS(CF), IL_TRUE);
}

/**
 * STD
 * Set direction flag (DF)
 * ZO
 */
IL_LIFTER(std) {
	return SETG(EFLAGS(DF), IL_TRUE);
}

/**
 * STI
 * Set interrupt flag (IF)
 * ZO
 */
IL_LIFTER(sti) {
	return SETG(EFLAGS(IF), IL_TRUE);
}

static RzILOpEffect *x86_il_stos_helper(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, ut8 size) {
	return x86_il_finish_string(ins, pc, analysis, size, x86_il_set_op(0, x86_il_get_op(1)), false);
}

/**
 * STOSB
 * Store byte in a string
 * ZO
 */
IL_LIFTER(stosb) {
	return x86_il_stos_helper(ins, pc, analysis, 8);
}

/**
 * STOSW
 * Store word in a string
 * ZO
 */
IL_LIFTER(stosw) {

	return x86_il_stos_helper(ins, pc, analysis, 16);
}

/**
 * STOSD
 * Store dword in a string
 * ZO
 */
IL_LIFTER(stosd) {
	return x86_il_stos_helper(ins, pc, analysis, 32);
}

/**
 * STOSQ
 * Store quadword in a string
 * ZO
 */
IL_LIFTER(stosq) {
	return x86_il_stos_helper(ins, pc, analysis, 64);
}

/**
 * SUB
 * (SUB family of instructions)
 * Possible encodings:
 *  - I
 *  - MI
 *  - MR
 *  - RM
 */
IL_LIFTER(sub) {
	RzILOpEffect *op1 = SETL("op1", x86_il_get_op(0));
	RzILOpEffect *op2 = SETL("op2", x86_il_get_op(1));
	RzILOpEffect *sub = SETL("sub", SUB(VARL("op1"), VARL("op2")));

	RzILOpEffect *set_dest = x86_il_set_op(0, VARL("sub"));
	RzILOpEffect *set_res_flags = x86_il_set_result_flags(VARL("sub"));
	RzILOpEffect *set_arith_flags = x86_il_set_arithmetic_flags(VARL("sub"), VARL("op1"), VARL("op2"), false);

	return SEQ6(op1, op2, sub, set_dest, set_res_flags, set_arith_flags);
}

/**
 * TEST
 * Logical compare (AND)
 * Encoding: I, MI, MR
 */
IL_LIFTER(test) {
	RzILOpEffect *res_flags = x86_il_set_result_flags(LOGAND(x86_il_get_op(0), x86_il_get_op(1)));
	RzILOpEffect *arith_flags = SEQ2(SETG(EFLAGS(CF), IL_FALSE), SETG(EFLAGS(OF), IL_FALSE));

	return SEQ2(res_flags, arith_flags);
}

/**
 * WAIT
 * Wait until not busy
 * ZO
 */
IL_LIFTER(fwait) {
	/* NOP seems to be a reasonable implementation */
	return NOP();
}

/**
 * XCHG
 * Exchange data
 * Encoding: O, MR, RM
 */
IL_LIFTER(xchg) {
	RzILOpEffect *temp = SETL("_temp", x86_il_get_op(0));
	RzILOpEffect *xchg = x86_il_set_op(0, x86_il_get_op(1));
	RzILOpEffect *set_src = x86_il_set_op(1, VARL("_temp"));

	return SEQ3(temp, xchg, set_src);
}

/**
 * XLATB
 * Table look-up translation
 * Encoding: ZO
 */
IL_LIFTER(xlat) {
	const ut8 width = ins->structure->address_width;
	X86Mem mem = {
		.segment = X86_REG_DS,
		.base = width == 64 ? X86_REG_RBX : width == 32 ? X86_REG_EBX
								: X86_REG_BX,
		.index = X86_REG_AL,
		.scale = 1
	};
	for (size_t i = 0; i < ins->structure->operand_count; i++) {
		if (ins->operands[i].type == X86_OP_MEM) {
			mem.segment = ins->operands[i].mem.segment;
		}
	}
	return x86_il_set_reg(X86_REG_AL, LOADW(8, x86_il_get_memaddr(mem)));
}

/**
 * XOR
 * Logical exclusive OR
 * Encodings: I, MI, MR, RM
 */
IL_LIFTER(xor) {
	RzILOpPure *op1 = x86_il_get_op(0);
	RzILOpPure *op2 = x86_il_get_op(1);
	RzILOpEffect * xor = SETL("_xor", LOGXOR(op1, op2));

	RzILOpEffect *set_dest = x86_il_set_op(0, VARL("_xor"));
	RzILOpEffect *clear_of = SETG(EFLAGS(OF), IL_FALSE);
	RzILOpEffect *clear_cf = SETG(EFLAGS(CF), IL_FALSE);
	RzILOpEffect *set_res_flags = x86_il_set_result_flags(VARL("_xor"));

	return SEQ5(xor, set_dest, clear_of, clear_cf, set_res_flags);
}

/**
 * BOUND
 * Check array index against bounds
 * Encoding: RM
 */
IL_LIFTER(bound) {
	const ut8 size = ins->operands[0].size;
	RzILOpEffect *index = SETL("_index", x86_il_get_op(0));
	RzILOpEffect *lower = SETL("_lower", LOADW(size * BITS_PER_BYTE, x86_il_get_memaddr(ins->operands[1].mem)));
	RzILOpEffect *upper = SETL("_upper", LOADW(size * BITS_PER_BYTE, ADD(x86_il_get_memaddr(ins->operands[1].mem), UN(analysis->bits, size))));
	RzILOpBool *cond = OR(SLT(VARL("_index"), VARL("_lower")), SGT(VARL("_index"), VARL("_upper")));

	/* Interrupt if out of bounds, NOP otherwise */
	return SEQ4(index, lower, upper, BRANCH(cond, GOTO("int"), NOP()));
}

/**
 * \brief The frame pointer in the operand size of \p ins
 */
static X86Reg x86_il_frame_register(const X86ILIns *ins) {
	switch (ins->structure->operand_width) {
	case 16:
		return X86_REG_BP;
	case 32:
		return X86_REG_EBP;
	default:
		return X86_REG_RBP;
	}
}

/**
 * ENTER
 * Make a stack frame for procedure parameters
 * Encoding: II
 */
IL_LIFTER(enter) {
	/* The registers are always resolved to the ones of the bitness */
	const ut32 size = ins->structure->operand_width / BITS_PER_BYTE;
	const X86Reg bp = x86_il_frame_register(ins);
	const ut32 bits = analysis->bits;

	RzILOpEffect *alloc_size = SETL("_alloc_sz", UN(bits, ins->operands[0].imm.value.u & 0xffff));
	RzILOpEffect *nesting_level = SETL("_nest_lvl", U8(ins->operands[1].imm.value.u % 32));

	RzILOpEffect *push = x86_push_helper(x86_il_get_reg(bp), size);
	RzILOpEffect *frame_temp = SETL("_frame_tmp", x86_il_get_reg(X86_REG_RSP));

	RzILOpPure *pointer = x86_il_add_segment_base(x86_il_get_reg(X86_REG_RBP), X86_REG_SS, bits, pc);
	RzILOpEffect *loop_body = SEQ3(
		x86_il_set_reg(X86_REG_RBP, SUB(x86_il_get_reg(X86_REG_RBP), UN(bits, size))),
		x86_push_helper(LOADW(size * BITS_PER_BYTE, pointer), size),
		SETL("_itr", ADD(VARL("_itr"), U8(1))));
	RzILOpEffect *loop = SEQ2(SETL("_itr", U8(1)), REPEAT(ULT(VARL("_itr"), VARL("_nest_lvl")), loop_body));
	RzILOpEffect *nested = SEQ2(loop, x86_push_helper(VARL("_frame_tmp"), size));

	RzILOpEffect *set_bp = x86_il_set_reg(bp, UNSIGNED(size * BITS_PER_BYTE, VARL("_frame_tmp")));
	RzILOpEffect *set_sp = x86_il_set_reg(X86_REG_RSP, SUB(x86_il_get_reg(X86_REG_RSP), VARL("_alloc_sz")));

	return SEQ7(alloc_size, nesting_level, push, frame_temp, BRANCH(IS_ZERO(VARL("_nest_lvl")), NOP(), nested), set_bp, set_sp);
}

/**
 * LEAVE
 * High level procedure exit
 * Encoding: ZO
 */
IL_LIFTER(leave) {
	RzILOpEffect *set_sp = x86_il_set_reg(X86_REG_RSP, x86_il_get_reg(X86_REG_RBP));
	PopHelper pop = x86_pop_helper(ins->structure->operand_width / BITS_PER_BYTE);
	RzILOpEffect *set_bp = SETL("_bp", pop.val);

	return SEQ4(set_sp, set_bp, pop.eff, x86_il_set_reg(x86_il_frame_register(ins), VARL("_bp")));
}

#include <rz_il/rz_il_opbuilder_end.h>
