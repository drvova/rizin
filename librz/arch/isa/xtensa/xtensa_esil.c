// SPDX-FileCopyrightText: 2016-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2024 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <xtensa/xtensa.h>
#include <capstone/xtensa.h>

#define CM     ","
#define opcode (ctx->insn->id)

static void esil_push_signed_imm(RzStrBuf *esil, st32 imm) {
	if (imm >= 0) {
		rz_strbuf_appendf(esil, "0x%x" CM, imm);
	} else {
		rz_strbuf_appendf(
			esil,
			"0x%x" CM
			"0x0" CM
			"-" CM,
			-imm);
	}
}

static void esil_sign_extend(RzStrBuf *esil, ut8 bit) {
	// check sign bit, and, if needed, apply or mask

	ut32 bit_mask = 1 << bit;
	ut32 extend_mask = 0xFFFFFFFF << bit;

	rz_strbuf_appendf(
		esil,
		"DUP" CM
		"0x%x" CM
		"&" CM
		"0" CM
		"==,$z,!" CM
		"?{" CM
		"0x%x" CM
		"|" CM
		"}" CM,
		bit_mask,
		extend_mask);
}

static void esil_load_imm(XtensaContext *ctx, RzAnalysisOp *op) {
	ut8 sign_extend_bit;

	// example: l32i a2, a1, 0x10
	//          0x10,a1,+, // address on stack
	//          [x], // read data
	//          a2, // push data reg
	//			= // assign to data reg

	ut8 data_size = 1;
	sign_extend_bit = 0;
	switch (opcode) {
	case XTENSA_INS_L32I: // l32i
	case XTENSA_INS_L32I_N: // l32i.n
		data_size = 4;
		break;
	case XTENSA_INS_L16SI: // l16si
		sign_extend_bit = 15;
		data_size = 2;
		break;
	case XTENSA_INS_L16UI: // l16ui
		data_size = 2;
		break;
	}

	rz_strbuf_appendf(
		&op->esil,
		"0x%x" CM
		"%s" CM
		"+" CM
		"[%d]" CM,
		// offset
		MEM(1)->disp,
		// address
		cs_reg_name(ctx->handle, MEM(1)->base),
		// size
		data_size);

	if (sign_extend_bit != 0) {
		esil_sign_extend(&op->esil, sign_extend_bit);
	}

	rz_strbuf_appendf(
		&op->esil,
		"%s" CM
		"=",
		// data
		REGN(0));
}

static void esil_load_relative(XtensaContext *ctx, RzAnalysisOp *op) {
	// example: l32r a2, 0x10
	//          0x10,$$,3,+ // l32r address + 3 on stack
	//          0xFFFFFFFC,&, // clear 2 lsb
	//          -, // subtract offset
	//          [4], // read data
	//          a2, // push data reg
	//          = // assign to data reg

	rz_strbuf_appendf(
		&op->esil,
		"0x%x" CM
		"[4]" CM
		"%s" CM
		"=",
		// offset
		L32R(1),
		// data
		REGN(0));
}

static void esil_add_imm(XtensaContext *ctx, RzAnalysisOp *op) {
	// example: addi a3, a4, 0x01
	//          a4,0x01,+,a3,=

	rz_strbuf_appendf(&op->esil, "%s" CM, REGN(1));
	esil_push_signed_imm(&op->esil, IMM(2));
	rz_strbuf_appendf(
		&op->esil,
		"+" CM
		"%s" CM
		"=",
		REGN(0));
}

static void esil_store_imm(XtensaContext *ctx, RzAnalysisOp *op) { // example: s32i a2, a1, 0x10
	//          a2, // push data
	//          0x10,a1,+, // address on stack
	//          =[x] // write data

	ut8 data_size =
		opcode == XTENSA_INS_S32I || opcode == XTENSA_INS_S32I_N ? 4 // s32i, s32i.n
		: opcode == XTENSA_INS_S16I                              ? 2 // s16i
									 : 1; // opcode == 101 ? 1 : 1; // s8i

	rz_strbuf_appendf(
		&op->esil,
		"%s" CM
		"%s" CM
		"0x%x" CM
		"+" CM
		"=[%d]",
		// data
		REGN(0),
		// address
		cs_reg_name(ctx->handle, MEM(1)->base),
		// offset
		MEM(1)->disp,
		// size
		data_size);
}

/**
 * \brief s32c1i stores only if the memory contains scompare1; the register gets the old value in any case
 */
static void esil_compare_and_swap(XtensaContext *ctx, RzAnalysisOp *op) {
	const char *base = cs_reg_name(ctx->handle, MEM(1)->base);
	rz_strbuf_appendf(
		&op->esil,
		"0x%x" CM "%s" CM "+" CM "[4]" CM
		"DUP" CM "scompare1" CM "==,$z" CM
		"?{" CM
		"%s" CM "0x%x" CM "%s" CM "+" CM "=[4]" CM
		"}" CM
		"%s" CM "=",
		MEM(1)->disp, base,
		REGN(0), MEM(1)->disp, base,
		REGN(0));
}

static void esil_move_imm(XtensaContext *ctx, RzAnalysisOp *op) {
	esil_push_signed_imm(&op->esil, IMM(1));
	rz_strbuf_appendf(
		&op->esil,
		"%s" CM
		"=",
		REGN(0));
}

static void esil_move(XtensaContext *ctx, RzAnalysisOp *op) {
	rz_strbuf_appendf(
		&op->esil,
		"%s" CM
		"%s" CM
		"=",
		REGN(1),
		REGN(0));
}

static void esil_move_conditional(XtensaContext *ctx, RzAnalysisOp *op) {
	const char *compare_op = "";

	switch (opcode) {
	case XTENSA_INS_MOVEQZ: /* moveqz */
		compare_op = "==,$z";
		break;
	case XTENSA_INS_MOVNEZ: /* movnez */
		compare_op = "==,$z,!";
		break;
	case XTENSA_INS_MOVLTZ: /* movltz */
		compare_op = "<";
		break;
	case XTENSA_INS_MOVGEZ: /* movgez */
		compare_op = ">=";
		break;
	}

	// example: moveqz a3, a4, a5
	//          0,
	//          a5,
	//          ==,
	//          ?{,
	//            a4,
	//            a3,
	//            =,
	//          }

	rz_strbuf_appendf(
		&op->esil,
		"0" CM
		"%s" CM
		"%s" CM
		"?{" CM
		"%s" CM
		"%s" CM
		"=" CM
		"}",
		REGN(2),
		compare_op,
		REGN(1),
		REGN(0));
}

static ut8 add_sub_shift(XtensaContext *ctx) {
	ut8 shift = 0;
	switch (opcode) {
	case XTENSA_INS_ADDX2:
	case XTENSA_INS_SUBX2:
		shift = 1;
		break;
	case XTENSA_INS_ADDX4:
	case XTENSA_INS_SUBX4:
		shift = 2;
		break;
	case XTENSA_INS_ADDX8:
	case XTENSA_INS_SUBX8:
		shift = 3;
		break;
	default:
		shift = 0;
		break;
	}
	return shift;
}

static bool add_sub_is_add(XtensaContext *ctx) {
	return opcode == XTENSA_INS_ADD ||
		opcode == XTENSA_INS_ADD_N ||
		opcode == XTENSA_INS_ADDX2 ||
		opcode == XTENSA_INS_ADDX4 ||
		opcode == XTENSA_INS_ADDX8;
}

static void esil_add_sub(XtensaContext *ctx, RzAnalysisOp *op) {
	rz_strbuf_appendf(
		&op->esil,
		"%s" CM
		"%d" CM
		"%s" CM
		"<<" CM
		"%s" CM
		"%s" CM
		"=",
		REGN(2),
		add_sub_shift(ctx),
		REGN(1),
		(add_sub_is_add(ctx) ? "+" : "-"),
		REGN(0));
}

static void esil_branch_compare_imm(XtensaContext *ctx, RzAnalysisOp *op) {
	// Comparisons with a register have its size and are signed.
	// The unsigned ones use the sum, which is a number with 64 bits.
	const char *compare_op = "";
	bool is_unsigned = false;

	switch (opcode) {
	case XTENSA_INS_BEQI: /* beqi */
		compare_op = "==,$z";
		break;
	case XTENSA_INS_BNEI: /* bnei */
		compare_op = "==,$z,!";
		break;
	case XTENSA_INS_BGEUI: /* bgeui */
		is_unsigned = true;
		// fallthrough
	case XTENSA_INS_BGEI: /* bgei */
		compare_op = ">=";
		break;
	case XTENSA_INS_BLTUI: /* bltui */
		is_unsigned = true;
		// fallthrough
	case XTENSA_INS_BLTI: /* blti */
		compare_op = "<";
		break;
	}

	// example: beqi a4, 4, offset
	//            0x4, // push imm operand
	//            a4, // push data reg
	//            ==,
	//            ?{,
	//              offset,
	//              pc,
	//              +=,
	//            }

	rz_strbuf_appendf(
		&op->esil,
		"0x%x" CM
		"%s%s" CM
		"%s" CM
		"?{" CM,
		IMM(1),
		REGN(0),
		is_unsigned ? ",0,+" : "",
		compare_op);

	// ISA defines branch target as offset + 4,
	// but at the time of ESIL evaluation
	// PC will be already incremented by 3
	esil_push_signed_imm(&op->esil, IMM(2) - INSN_SIZE);

	rz_strbuf_appendf(&op->esil, "pc" CM "+=" CM "}");
}

static void esil_branch_compare(XtensaContext *ctx, RzAnalysisOp *op) {
	const char *compare_op = "";
	// Converts an operand to a number with 64 bits: the signed comparison of these is that of unsigned registers
	const char *widen = "";
	switch (opcode) {
	case XTENSA_INS_BEQ: /* beq */
		compare_op = "==,$z";
		break;
	case XTENSA_INS_BNE: /* bne */
		compare_op = "==,$z,!";
		break;
	case XTENSA_INS_BGEU: /* bgeu */
		widen = ",0,+";
		// fallthrough
	case XTENSA_INS_BGE: /* bge */
		compare_op = ">=";
		break;
	case XTENSA_INS_BLTU: /* bltu */
		widen = ",0,+";
		// fallthrough
	case XTENSA_INS_BLT: /* blt */
		compare_op = "<";
		break;
	}
	// example: beq a4, a3, offset
	//            a3, // push op1
	//            a4, // push op2
	//            ==,
	//            ?{,
	//              offset,
	//              pc,
	//              +=,
	//            }

	rz_strbuf_appendf(
		&op->esil,
		"%s%s" CM
		"%s%s" CM
		"%s" CM
		"?{" CM,
		REGN(1),
		widen,
		REGN(0),
		widen,
		compare_op);

	esil_push_signed_imm(&op->esil, IMM(2) - INSN_SIZE);

	rz_strbuf_append(&op->esil, "pc" CM "+=" CM "}");
}

static void esil_branch_compare_single(XtensaContext *ctx, RzAnalysisOp *op) {
	const char *compare_op = "";

	switch (opcode) {
	case XTENSA_INS_BEQZ: /* beqz */
		//	case 28: /* beqz.n */
		compare_op = "==,$z";
		break;
	case XTENSA_INS_BNEZ: /* bnez */
		//	case 29: /* bnez.n */
		compare_op = "==,$z,!";
		break;
	case XTENSA_INS_BGEZ: /* bgez */
		compare_op = ">=";
		break;
	case XTENSA_INS_BLTZ: /* bltz */
		compare_op = "<";
		break;
	}

	// example: beqz a4, 0, offset
	//            0,  // push 0
	//            a4, // push op
	//            ==,
	//            ?{,
	//              offset,
	//              pc,
	//              +=,
	//            }

	rz_strbuf_appendf(
		&op->esil,
		"0" CM
		"%s" CM
		"%s" CM
		"?{" CM,
		REGN(0),
		compare_op);

	esil_push_signed_imm(&op->esil, IMM(1) - INSN_SIZE);

	rz_strbuf_append(&op->esil, "pc" CM "+=" CM "}");
}

static void esil_branch_check_mask(XtensaContext *ctx, RzAnalysisOp *op) {
	const char *compare_op = "";
	const char *compare_val = "0";

	switch (opcode) {
	case XTENSA_INS_BNALL: /* bnall */
	case XTENSA_INS_BANY: /* bany */
		compare_op = "==,$z,!";
		break;
	case XTENSA_INS_BALL: /* ball */
	case XTENSA_INS_BNONE: /* bnone */
		compare_op = "==,$z";
		break;
	}

	switch (opcode) {
	case XTENSA_INS_BNALL: /* bnall */
	case XTENSA_INS_BALL: /* ball */
		compare_val = REGN(1);
		break;
	}

	// example: bnall a4, a3, offset
	//            a4, // push op1
	//            a3, // push op2
	//            &,
	//            a3,
	//            ==,!,
	//            ?{,
	//              offset,
	//              pc,
	//              +=,
	//            }

	rz_strbuf_appendf(
		&op->esil,
		"%s" CM
		"%s" CM
		"&" CM
		"%s" CM
		"%s" CM
		"?{" CM,
		REGN(0),
		REGN(1),
		compare_val,
		compare_op);

	esil_push_signed_imm(&op->esil, IMM(2) - INSN_SIZE);

	rz_strbuf_append(&op->esil, "pc" CM "+=" CM "}");
}

static void esil_bitwise_op(XtensaContext *ctx, RzAnalysisOp *op) {
	char bop;
	switch (opcode) {
	case XTENSA_INS_AND: /* and */
		bop = '&';
		break;
	case XTENSA_INS_OR: /* or */
		bop = '|';
		break;
	case XTENSA_INS_XOR: /* xor */
		bop = '^';
		break;
	default:
		bop = '=';
		break;
	}

	rz_strbuf_appendf(
		&op->esil,
		"%s" CM
		"%s" CM
		"%c" CM
		"%s" CM
		"=",
		REGN(1),
		REGN(2),
		bop,
		REGN(0));
}

static void esil_branch_check_bit_imm(XtensaContext *ctx, RzAnalysisOp *op) {
	const char *cmp_op = opcode == XTENSA_INS_BBCI ? "==,$z" : "==,$z,!";

	// example: bbsi a4, 2, offset
	//          a4,
	//          mask,
	//          &,
	//          0,
	//          ==,
	//          ?{,
	//            offset,
	//            pc,
	//            +=,
	//          }

	rz_strbuf_appendf(
		&op->esil,
		"%s" CM
		"0x%x" CM
		"&" CM
		"0" CM
		"%s" CM
		"?{" CM,
		REGN(0),
		1U << IMM(1),
		cmp_op);

	esil_push_signed_imm(&op->esil, IMM(2) - INSN_SIZE);

	rz_strbuf_appendf(
		&op->esil,
		"pc" CM
		"+=" CM
		"}");
}

static void esil_branch_check_bit(XtensaContext *ctx, RzAnalysisOp *op) {
	const char *cmp_op = opcode == XTENSA_INS_BBC ? "==,$z" : "==,$z,!";

	// example: bbc a4, a2, offset
	//          31, // the lower 5 bits are the number of the bit
	//          a2,
	//          &,
	//          1,
	//          <<,
	//          a4,
	//          &
	//          0
	//          ==,
	//          ?{,
	//            offset,
	//            pc,
	//            +=,
	//          }

	rz_strbuf_appendf(
		&op->esil,
		"31" CM
		"%s" CM
		"&" CM
		"1" CM
		"<<" CM
		"%s" CM
		"&" CM
		"0" CM
		"%s" CM
		"?{" CM,
		REGN(1),
		REGN(0),
		cmp_op);

	esil_push_signed_imm(&op->esil, IMM(2) - INSN_SIZE);

	rz_strbuf_appendf(
		&op->esil,
		"pc" CM
		"+=" CM
		"}");
}

static void esil_abs_neg(XtensaContext *ctx, RzAnalysisOp *op) {
	const char *dst = REGN(0);
	const char *src = REGN(1);

	if (opcode == XTENSA_INS_NEG) {
		rz_strbuf_appendf(&op->esil, "%s" CM "0" CM "-" CM "%s" CM "=", src, dst);
		return;
	}
	rz_strbuf_appendf(
		&op->esil,
		"0" CM "%s" CM "<" CM
		"?{" CM
		"%s" CM "0" CM "-" CM
		"}{" CM
		"%s" CM
		"}" CM
		"%s" CM "=",
		src, src, src, dst);
}

static void esil_call(XtensaContext *ctx, RzAnalysisOp *op) {
	if (opcode == XTENSA_INS_CALL0) {
		rz_strbuf_append(
			&op->esil,
			"pc" CM
			"a0" CM
			"=" CM);
		// The target is a multiple of 4
		rz_strbuf_appendf(&op->esil, "0x%x" CM "pc" CM "=", (ut32)(ctx->insn->address + IMM(0)) & ~0x3);
		return;
	}

	esil_push_signed_imm(&op->esil, IMM(0) - INSN_SIZE);

	rz_strbuf_append(&op->esil, "pc" CM "+=");
}

static void esil_callx(XtensaContext *ctx, RzAnalysisOp *op) {
	bool callx = opcode == XTENSA_INS_CALLX0;
	rz_strbuf_appendf(
		&op->esil,
		"%s" CM "0" CM "+" CM,
		REGN(0));

	if (callx) {
		rz_strbuf_append(
			&op->esil,
			"pc" CM
			"a0" CM
			"=" CM);
	}

	rz_strbuf_append(&op->esil, "pc" CM "=");
}

static void esil_set_shift_amount(XtensaContext *ctx, RzAnalysisOp *op) {
	// sar is the number of bits by which a right shift moves the 64 bits of a register pair,
	// so a left shift by n is one to the right by 32 - n
	rz_strbuf_appendf(
		&op->esil,
		"31" CM
		"%s" CM
		"&" CM
		"%s"
		"sar" CM
		"=",
		REGN(0),
		opcode == XTENSA_INS_SSL ? "32,-," : "");
}

static void esil_set_shift_amount_imm(XtensaContext *ctx, RzAnalysisOp *op) {
	rz_strbuf_appendf(
		&op->esil,
		"0x%x" CM
		"sar" CM
		"=",
		IMM(0));
}

static void esil_shift_logic_imm(XtensaContext *ctx, RzAnalysisOp *op) {
	const char *shift_op = "";

	// srli
	if (opcode == XTENSA_INS_SRLI) {
		shift_op = ">>";
	} else {
		shift_op = "<<";
	}

	rz_strbuf_appendf(
		&op->esil,
		"0x%x" CM
		"%s" CM
		"%s" CM
		"%s" CM
		"=",
		IMM(2),
		REGN(1),
		shift_op,
		REGN(0));
}

static void esil_shift_logic_sar(XtensaContext *ctx, RzAnalysisOp *op) {
	// sll uses the register as the upper half of the 64 bits which are shifted to the right
	rz_strbuf_appendf(
		&op->esil,
		"sar" CM
		"%s"
		"%s" CM
		"%s"
		">>" CM
		"%s" CM
		"=",
		opcode == XTENSA_INS_SLL ? "32," : "",
		REGN(1),
		opcode == XTENSA_INS_SLL ? "<<," : "",
		REGN(0));
}

static void esil_extract_unsigned(XtensaContext *ctx, RzAnalysisOp *op) {
	rz_strbuf_appendf(
		&op->esil,
		"0x%x" CM
		"%s" CM
		">>" CM
		"0x%x" CM
		"&" CM
		"%s" CM
		"=",
		IMM(2),
		REGN(1),
		(1 << IMM(3)) - 1,
		REGN(0));
}

void xtensa_analyze_op_esil(XtensaContext *ctx, RzAnalysisOp *op) {
	switch (opcode) {
	case XTENSA_INS_ADD_N: /* add.n */
	case XTENSA_INS_ADD: /* add */
	case XTENSA_INS_ADDX2: /* addx2 */
	case XTENSA_INS_ADDX4: /* addx4 */
	case XTENSA_INS_ADDX8: /* addx8 */
	case XTENSA_INS_SUB: /* sub */
	case XTENSA_INS_SUBX2: /* subx2 */
	case XTENSA_INS_SUBX4: /* subx4 */
	case XTENSA_INS_SUBX8: /* subx8 */
		esil_add_sub(ctx, op);
		break;
	case XTENSA_INS_MOV_N:
		esil_move(ctx, op);
		break;
	case XTENSA_INS_MOVI: /* movi */
	case XTENSA_INS_MOVI_N:
		esil_move_imm(ctx, op);
		break;
	case XTENSA_INS_EXCW:
	case XTENSA_INS_NOP: /* nop.n */
		rz_strbuf_setf(&op->esil, "%s", "");
		break;
	case XTENSA_INS_S32C1I:
		esil_compare_and_swap(ctx, op);
		break;
	case XTENSA_INS_S32I_N:
	case XTENSA_INS_S32I: /* s32i */
	case XTENSA_INS_S16I: /* s16i */
	case XTENSA_INS_S8I: /* s8i */
		esil_store_imm(ctx, op);
		break;
	case XTENSA_INS_ADDI_N:
	case XTENSA_INS_ADDI: /* addi */
		esil_add_imm(ctx, op);
		break;
	case XTENSA_INS_RET: /* ret */
	case XTENSA_INS_RET_N:
		rz_strbuf_setf(&op->esil, "a0,pc,=");
		break;
	case XTENSA_INS_L16UI: /* l16ui */
	case XTENSA_INS_L16SI: /* l16si */
	case XTENSA_INS_L32I: /* l32i */
	case XTENSA_INS_L32I_N:
	case XTENSA_INS_L8UI: /* l8ui */
		esil_load_imm(ctx, op);
		break;
	// TODO: s32r
	// l32r is different because it is relative to LITBASE
	// which also may or may not be present
	case XTENSA_INS_L32R: /* l32r */
		esil_load_relative(ctx, op);
		break;
	case XTENSA_INS_ADDMI: /* addmi */
		break;
	case XTENSA_INS_AND: /* and */
	case XTENSA_INS_OR: /* or */
	case XTENSA_INS_XOR: /* xor */
		esil_bitwise_op(ctx, op);
		break;
	case XTENSA_INS_BEQI: /* beqi */
	case XTENSA_INS_BNEI: /* bnei */
	case XTENSA_INS_BGEI: /* bgei */
	case XTENSA_INS_BLTI: /* blti */
	case XTENSA_INS_BGEUI: /* bgeui */
	case XTENSA_INS_BLTUI: /* bltui */
		esil_branch_compare_imm(ctx, op);
		break;
	case XTENSA_INS_BBCI: /* bbci */
	case XTENSA_INS_BBSI: /* bbsi */
		esil_branch_check_bit_imm(ctx, op);
		break;
	case XTENSA_INS_BEQ: /* beq */
	case XTENSA_INS_BNE: /* bne */
	case XTENSA_INS_BGE: /* bge */
	case XTENSA_INS_BLT: /* blt */
	case XTENSA_INS_BGEU: /* bgeu */
	case XTENSA_INS_BLTU: /* bltu */
		esil_branch_compare(ctx, op);
		break;
	case XTENSA_INS_BANY: /* bany */
	case XTENSA_INS_BNONE: /* bnone */
	case XTENSA_INS_BALL: /* ball */
	case XTENSA_INS_BNALL: /* bnall */
		esil_branch_check_mask(ctx, op);
		break;
	case XTENSA_INS_BBC: /* bbc */
	case XTENSA_INS_BBS: /* bbs */
		esil_branch_check_bit(ctx, op);
		break;
	case XTENSA_INS_BEQZ: /* beqz */
	case XTENSA_INS_BNEZ: /* bnez */
		//	case 28: /* beqz.n */
		//	case 29: /* bnez.n */
	case XTENSA_INS_BGEZ: /* bgez */
	case XTENSA_INS_BLTZ: /* bltz */
		esil_branch_compare_single(ctx, op);
		break;
	case XTENSA_INS_EXTUI: /* extui */
		esil_extract_unsigned(ctx, op);
		break;
	case XTENSA_INS_ILL: /* ill */
		rz_strbuf_setf(&op->esil, "%s", "");
		break;
		// TODO: windowed calls?
	case XTENSA_INS_CALL4:
		break;
	case XTENSA_INS_CALL0:
	case XTENSA_INS_J: /* j */
		esil_call(ctx, op);
		break;
	case XTENSA_INS_JX:
	case XTENSA_INS_CALLX0: /* callx0 */
		esil_callx(ctx, op);
		break;
	case XTENSA_INS_MOVEQZ: /* moveqz */
	case XTENSA_INS_MOVNEZ: /* movnez */
	case XTENSA_INS_MOVLTZ: /* movltz */
	case XTENSA_INS_MOVGEZ: /* movgez */
		esil_move_conditional(ctx, op);
		break;
	case XTENSA_INS_ABS: /* abs */
	case XTENSA_INS_NEG: /* neg */
		esil_abs_neg(ctx, op);
		break;
	case XTENSA_INS_SSR: /* ssr */
	case XTENSA_INS_SSL: /* ssl */
		esil_set_shift_amount(ctx, op);
		break;
	case XTENSA_INS_SLLI: /* slli */
	case XTENSA_INS_SRLI: /* srli */
		esil_shift_logic_imm(ctx, op);
		break;
	case XTENSA_INS_SSAI: /* ssai */
		esil_set_shift_amount_imm(ctx, op);
		break;
	case XTENSA_INS_SLL: /* sll */
	case XTENSA_INS_SRL: /* srl */
		esil_shift_logic_sar(ctx, op);
		break;
	}
}