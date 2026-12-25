// SPDX-FileCopyrightText: 2012-2015 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2012-2015 Fedor Sakharov <fedor.sakharov@gmail.com>
// SPDX-FileCopyrightText: 2012-2015 Bhootravi <ravi2809@gmail.com>
// SPDX-FileCopyrightText: 2025 Billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <h8300/h8300_disas.h>

#define emit(...) rz_strbuf_appendf(&op->esil, __VA_ARGS__)

#define OPERAND_MAXLEN 16

static int operand_bits(const H8300Instruction *cmd) {
	switch (cmd->ops[cmd->ops_count - 1].typ) {
	case H8300_OP_R8: return 8;
	case H8300_OP_R32: return 32;
	default: return 16;
	}
}

static void operand(char *str, const H8300Operand *op) {
	if (op->typ == H8300_OP_IMM) {
		snprintf(str, OPERAND_MAXLEN, "0x%x", op->imm);
	} else {
		snprintf(str, OPERAND_MAXLEN, "%s", h8300_get_register_name(op->reg));
	}
}

/* N and Z of the last result. This and the other flags must be read before the next operation. */
static void set_nz(RzAnalysisOp *op, int bits) {
	emit(",%d,$s,N,:=,$z,Z,:=", bits - 1);
}

static void set_logic_flags(RzAnalysisOp *op, int bits) {
	set_nz(op, bits);
	emit(",0,V,:=");
}

static void set_add_flags(RzAnalysisOp *op, int bits) {
	emit(",%d,$c,H,:=,%d,$o,V,:=,%d,$c,C,:=", bits - 5, bits - 1, bits - 1);
	set_nz(op, bits);
}

static void set_sub_flags(RzAnalysisOp *op, int bits) {
	emit(",%d,$b,H,:=,%d,$b,%d,$b,^,V,:=,%d,$b,C,:=", bits - 4, bits, bits - 1, bits);
	set_nz(op, bits);
}

/* The operand and the carry are up to 0x100 together. $c, $b and $o would not see that carry,
 * so H and V are calculated from the operands: bit 8 of the signed result is its real sign,
 * which differs from N after an overflow. Z is only cleared. */
static void extended_arithmetic(RzAnalysisOp *op, const char *src, const char *dst, bool subtract) {
	const char *sign = subtract ? "-" : "+";
	emit("4,C,0xf,%s,&,+,0xf,%s,&,%s,>>,1,&,H,:=", src, dst, sign);
	emit(",8,C,8,%s,~,+,8,%s,~,%s,>>,1,&,V,:=", src, dst, sign);
	emit(",C,%s,+,%s,%s=,8,$s,C,:=,7,$s,N,:=,$z,Z,&=,N,V,^=", src, dst, sign);
}

static const char *branch_condition(H8300InsnId id) {
	switch (id) {
	case H8300_INSN_BHI: return "C,Z,|,!";
	case H8300_INSN_BLS: return "C,Z,|";
	case H8300_INSN_BCC: return "C,!";
	case H8300_INSN_BCS: return "C";
	case H8300_INSN_BNE: return "Z,!";
	case H8300_INSN_BEQ: return "Z";
	case H8300_INSN_BVC: return "V,!";
	case H8300_INSN_BVS: return "V";
	case H8300_INSN_BPL: return "N,!";
	case H8300_INSN_BMI: return "N";
	case H8300_INSN_BGE: return "N,V,^,!";
	case H8300_INSN_BLT: return "N,V,^";
	case H8300_INSN_BGT: return "N,V,^,Z,|,!";
	case H8300_INSN_BLE: return "N,V,^,Z,|";
	default: return NULL;
	}
}

/* Combine C with a bit. The inverted instructions use the complement of the bit. */
static void bit_to_carry(RzAnalysisOp *op, const char *bit, const char *dst, bool invert, const char *assign) {
	emit("%s,%s,>>,1,&,%sC,%s", bit, dst, invert ? "1,^," : "", assign);
}

/**
 * Set the ESIL of the instructions without a memory operand which are 2 bytes long.
 * It stays empty for the other ones and for those which are not supported.
 */
void h8300_analyze_op_esil(RzAnalysisOp *op, const H8300Instruction *cmd) {
	rz_return_if_fail(op && cmd);
	if (cmd->size != 2) {
		return;
	}
	char src[OPERAND_MAXLEN] = { 0 };
	char dst[OPERAND_MAXLEN] = { 0 };
	int bits = 0;
	if (cmd->ops_count > 0) {
		operand(src, &cmd->ops[0]);
		operand(dst, &cmd->ops[cmd->ops_count - 1]);
		bits = operand_bits(cmd);
	}
	switch (cmd->id) {
	case H8300_INSN_NOP:
	case H8300_INSN_BRN:
		emit(",");
		break;
	case H8300_INSN_ADD_B:
	case H8300_INSN_ADD_W:
	case H8300_INSN_ADD_L:
		emit("%s,%s,+=", src, dst);
		set_add_flags(op, bits);
		break;
	case H8300_INSN_SUB_B:
	case H8300_INSN_SUB_W:
	case H8300_INSN_SUB_L:
		emit("%s,%s,-=", src, dst);
		set_sub_flags(op, bits);
		break;
	case H8300_INSN_CMP_B:
	case H8300_INSN_CMP_W:
		emit("%s,%s,==", src, dst);
		set_sub_flags(op, bits);
		break;
	case H8300_INSN_ADDX:
		extended_arithmetic(op, src, dst, false);
		break;
	case H8300_INSN_SUBX:
		extended_arithmetic(op, src, dst, true);
		break;
	case H8300_INSN_NEG_B:
		emit("%s,0,==", dst);
		set_sub_flags(op, bits);
		emit(",%s,0,-,%s,:=", dst, dst);
		break;
	case H8300_INSN_ADDS:
		emit("%s,%s,+=", src, dst);
		break;
	case H8300_INSN_SUBS:
		emit("%s,%s,-=", src, dst);
		break;
	case H8300_INSN_INC_B:
	case H8300_INSN_INC_W:
	case H8300_INSN_INC_L:
		emit("%s,%s,+=,%d,$o,V,:=", cmd->ops_count > 1 ? src : "1", dst, bits - 1);
		set_nz(op, bits);
		break;
	case H8300_INSN_DEC_B:
	case H8300_INSN_DEC_W:
	case H8300_INSN_DEC_L:
		emit("%s,%s,-=,%d,$b,%d,$b,^,V,:=", cmd->ops_count > 1 ? src : "1", dst, bits, bits - 1);
		set_nz(op, bits);
		break;
	case H8300_INSN_OR_B:
		emit("%s,%s,|=", src, dst);
		set_logic_flags(op, bits);
		break;
	case H8300_INSN_XOR_B:
		emit("%s,%s,^=", src, dst);
		set_logic_flags(op, bits);
		break;
	case H8300_INSN_AND_B:
		emit("%s,%s,&=", src, dst);
		set_logic_flags(op, bits);
		break;
	case H8300_INSN_NOT_B:
		emit("0xff,%s,^=", dst);
		set_logic_flags(op, bits);
		break;
	case H8300_INSN_MOV_B:
	case H8300_INSN_MOV_W:
		if (cmd->fmt == H8300_INSN_FORMAT_R8R8 || cmd->fmt == H8300_INSN_FORMAT_R16R16) {
			emit("%s,%s,=", src, dst);
			set_logic_flags(op, bits);
		}
		break;
	case H8300_INSN_MULXU_B:
		emit("0xff,%s,&,%s,*,%s,=", dst, src, dst);
		break;
	case H8300_INSN_STC_B:
		emit("ccr,%s,=", dst);
		break;
	case H8300_INSN_LDC_B:
		emit("%s,ccr,=", src);
		break;
	case H8300_INSN_ORC:
		emit("%s,ccr,|=", src);
		break;
	case H8300_INSN_XORC:
		emit("%s,ccr,^=", src);
		break;
	case H8300_INSN_ANDC:
		emit("%s,ccr,&=", src);
		break;
	case H8300_INSN_BSET:
	case H8300_INSN_BNOT:
	case H8300_INSN_BCLR:
	case H8300_INSN_BTST: {
		char bit[OPERAND_MAXLEN + 8];
		if (cmd->ops[0].typ == H8300_OP_IMM) {
			snprintf(bit, sizeof(bit), "%s", src);
		} else {
			snprintf(bit, sizeof(bit), "7,%s,&", src);
		}
		if (cmd->id == H8300_INSN_BSET) {
			emit("%s,1,<<,%s,|=", bit, dst);
		} else if (cmd->id == H8300_INSN_BNOT) {
			emit("%s,1,<<,%s,^=", bit, dst);
		} else if (cmd->id == H8300_INSN_BCLR) {
			emit("%s,1,<<,0xff,^,%s,&=", bit, dst);
		} else {
			emit("%s,%s,>>,1,&,!,Z,:=", bit, dst);
		}
		break;
	}
	case H8300_INSN_BST:
	case H8300_INSN_BIST:
		emit("%s,%sC%s,<<,%s,1,<<,0xff,^,%s,&,|,%s,=", src,
			cmd->id == H8300_INSN_BIST ? "1," : "", cmd->id == H8300_INSN_BIST ? ",^" : "", src, dst, dst);
		break;
	case H8300_INSN_BOR:
	case H8300_INSN_BIOR:
		bit_to_carry(op, src, dst, cmd->id == H8300_INSN_BIOR, "|=");
		break;
	case H8300_INSN_BXOR:
	case H8300_INSN_BIXOR:
		bit_to_carry(op, src, dst, cmd->id == H8300_INSN_BIXOR, "^=");
		break;
	case H8300_INSN_BAND:
	case H8300_INSN_BIAND:
		bit_to_carry(op, src, dst, cmd->id == H8300_INSN_BIAND, "&=");
		break;
	case H8300_INSN_BLD:
	case H8300_INSN_BILD:
		bit_to_carry(op, src, dst, cmd->id == H8300_INSN_BILD, ":=");
		break;
	default: {
		if (cmd->id < H8300_INSN_BRA || cmd->id > H8300_INSN_BLE) {
			break;
		}
		const ut32 target = (ut32)(cmd->pc + cmd->size + cmd->ops[0].disp) & (cmd->cpu_type == CPU_H8300H ? 0xffffff : 0xffff);
		const char *condition = branch_condition(cmd->id);
		if (condition) {
			emit("%s,?{,0x%x,pc,=,}", condition, target);
		} else {
			emit("0x%x,pc,=", target);
		}
	}
	}
}
