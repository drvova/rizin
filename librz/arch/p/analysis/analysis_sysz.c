// SPDX-FileCopyrightText: 2014-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include <rz_lib.h>

#if CC_SUPPORTS_W_ENUM_COMPARE
#pragma GCC diagnostic ignored "-Wenum-compare"
#endif

#ifdef CC_SUPPORTS_W_ENUM_CONVERION
#pragma GCC diagnostic ignored "-Wenum-conversion"
#endif

#define CAPSTONE_SYSTEMZ_COMPAT_HEADER
#include <capstone/capstone.h>
#include <capstone/systemz.h>
// instruction set: http://www.tachyonsoft.com/inst390m.htm

#define INSOP(n) insn->detail->sysz.operands[n]

static RzStructuredData *sysz_opex(csh handle, cs_insn *insn) {
	if (!insn->detail) {
		return NULL;
	}

	RzStructuredData *root = rz_structured_data_new_map();
	if (!root) {
		return NULL;
	}

	RzStructuredData *opex = rz_structured_data_map_add_map(root, "opex");
	if (!opex) {
		rz_structured_data_free(root);
		return NULL;
	}

	RzStructuredData *operands = rz_structured_data_map_add_array(opex, "operands");
	cs_sysz *x = &insn->detail->sysz;
	for (st32 i = 0; i < x->op_count; i++) {
		cs_sysz_op *op = x->operands + i;
		RzStructuredData *operand = rz_structured_data_array_add_map(operands);
		switch (op->type) {
		case SYSZ_OP_REG:
			rz_structured_data_map_add_string(operand, "type", "reg");
			rz_structured_data_map_add_string(operand, "value", cs_reg_name(handle, op->reg));
			break;
		case SYSZ_OP_IMM:
			rz_structured_data_map_add_string(operand, "type", "imm");
			rz_structured_data_map_add_signed(operand, "value", op->imm);
			break;
		case SYSZ_OP_MEM:
			rz_structured_data_map_add_string(operand, "type", "mem");
			if (op->mem.base != SYSZ_REG_INVALID) {
				rz_structured_data_map_add_string(operand, "base", cs_reg_name(handle, op->mem.base));
			}
			rz_structured_data_map_add_signed(operand, "disp", op->mem.disp);
			break;
		default:
			rz_structured_data_map_add_string(operand, "type", "invalid");
			break;
		}
	}

	return root;
}

/// The operand with the target of a branch, which is always the last one, or NULL
static const cs_sysz_op *sysz_target_op(const cs_insn *insn) {
	const cs_sysz *x = insn->detail ? &insn->detail->sysz : NULL;
	return x && x->op_count ? &x->operands[x->op_count - 1] : NULL;
}

/// Set the type and the target of a relative branch.
static void sysz_set_branch(RzAnalysisOp *op, const cs_insn *insn, ut32 type) {
	const cs_sysz_op *target = sysz_target_op(insn);
	op->type = type;
	if (target && target->type == SYSZ_OP_IMM) {
		op->jump = target->imm;
	}
	if (type != RZ_ANALYSIS_OP_TYPE_JMP) {
		op->fail = insn->address + insn->size;
	}
}

/**
 * \brief Set the type of a branch whose first operand is a mask of the values
 * of the condition code for which it is taken.
 */
static void sysz_set_masked_branch(RzAnalysisOp *op, const cs_insn *insn) {
	st64 mask = insn->detail && insn->detail->sysz.op_count > 1 ? INSOP(0).imm : 0;
	if (!mask) {
		op->type = RZ_ANALYSIS_OP_TYPE_NOP;
	} else {
		sysz_set_branch(op, insn, mask == 15 ? RZ_ANALYSIS_OP_TYPE_JMP : RZ_ANALYSIS_OP_TYPE_CJMP);
	}
}

/**
 * \brief Set the type of a branch to the address in a register.
 *
 * Register 0 stands for no branch. Capstone reports it as an immediate.
 */
static void sysz_set_register_branch(RzAnalysisOp *op, const cs_insn *insn, ut32 type, ut32 type_without_branch) {
	const cs_sysz_op *target = sysz_target_op(insn);
	if (!target || target->type != SYSZ_OP_REG) {
		op->type = type_without_branch;
		return;
	}
	op->type = type;
	if (type != RZ_ANALYSIS_OP_TYPE_RJMP) {
		op->fail = insn->address + insn->size;
	}
}

// Capstone 6 renamed the long jumps, and its compatibility header lacks the old names.
#if CS_NEXT_VERSION < 6
#define SYSZ_LONG_JUMP(condition) SYSZ_INS_JG##condition
#else
#define SYSZ_LONG_JUMP(condition) SYSTEMZ_INS_J_G_L_##condition
#define SYSZ_INS_JG               SYSTEMZ_INS_J_G_LU_
#endif

static void sysz_set_type(RzAnalysisOp *op, const cs_insn *insn) {
	switch (insn->id) {
	case SYSZ_INS_BRASL:
	case SYSZ_INS_BRAS:
		sysz_set_branch(op, insn, RZ_ANALYSIS_OP_TYPE_CALL);
		break;
	case SYSZ_INS_BASR:
		// without a branch, it loads the address of the next instruction
		sysz_set_register_branch(op, insn, RZ_ANALYSIS_OP_TYPE_RCALL, RZ_ANALYSIS_OP_TYPE_LEA);
		break;
	case SYSZ_INS_BR:
		sysz_set_register_branch(op, insn, RZ_ANALYSIS_OP_TYPE_RJMP, RZ_ANALYSIS_OP_TYPE_NOP);
		break;
	case SYSZ_INS_BER:
	case SYSZ_INS_BHR:
	case SYSZ_INS_BHER:
	case SYSZ_INS_BLR:
	case SYSZ_INS_BLER:
	case SYSZ_INS_BLHR:
	case SYSZ_INS_BNER:
	case SYSZ_INS_BNHR:
	case SYSZ_INS_BNHER:
	case SYSZ_INS_BNLR:
	case SYSZ_INS_BNLER:
	case SYSZ_INS_BNLHR:
	case SYSZ_INS_BNOR:
	case SYSZ_INS_BOR:
		sysz_set_register_branch(op, insn, RZ_ANALYSIS_OP_TYPE_UCJMP, RZ_ANALYSIS_OP_TYPE_NOP);
		break;
	case SYSZ_INS_BRC:
	case SYSZ_INS_BRCL:
		sysz_set_masked_branch(op, insn);
		break;
	case SYSZ_INS_BRCT:
	case SYSZ_INS_BRCTG:
	case SYSZ_INS_JNE:
	case SYSZ_INS_JNHE:
	case SYSZ_INS_JNH:
	case SYSZ_INS_JNL:
	case SYSZ_INS_JE:
	case SYSZ_INS_JHE:
	case SYSZ_INS_JH:
	case SYSZ_INS_JLE:
	case SYSZ_INS_JLH:
	case SYSZ_INS_JL:
	case SYSZ_INS_JNLE:
	case SYSZ_INS_JNLH:
	case SYSZ_INS_JNO:
	case SYSZ_INS_JO:
	case SYSZ_LONG_JUMP(E):
	case SYSZ_LONG_JUMP(HE):
	case SYSZ_LONG_JUMP(H):
	case SYSZ_LONG_JUMP(LE):
	case SYSZ_LONG_JUMP(LH):
	case SYSZ_LONG_JUMP(L):
	case SYSZ_LONG_JUMP(NE):
	case SYSZ_LONG_JUMP(NHE):
	case SYSZ_LONG_JUMP(NH):
	case SYSZ_LONG_JUMP(NLE):
	case SYSZ_LONG_JUMP(NLH):
	case SYSZ_LONG_JUMP(NL):
	case SYSZ_LONG_JUMP(NO):
	case SYSZ_LONG_JUMP(O):
		sysz_set_branch(op, insn, RZ_ANALYSIS_OP_TYPE_CJMP);
		break;
	case SYSZ_INS_J:
	case SYSZ_INS_JG:
		sysz_set_branch(op, insn, RZ_ANALYSIS_OP_TYPE_JMP);
		break;
	default:
		break;
	}
}

#undef SYSZ_LONG_JUMP

static int analyze_op(RzAnalysis *a, RzAnalysisOp *op, ut64 addr, const ut8 *buf, int len, RzAnalysisOpMask mask) {
	csh handle;
	if (cs_open(CS_ARCH_SYSZ, CS_MODE_BIG_ENDIAN, &handle) != CS_ERR_OK) {
		return op->size;
	}
	cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);
	cs_insn *insn = NULL;
	size_t n = cs_disasm(handle, buf, len, addr, 1, &insn);
	if (n < 1) {
		op->type = RZ_ANALYSIS_OP_TYPE_ILL;
	} else {
		if (mask & RZ_ANALYSIS_OP_MASK_OPEX) {
			op->opex = sysz_opex(handle, insn);
		}
		op->size = insn->size;
		sysz_set_type(op, insn);
	}
	cs_free(insn, n);
	cs_close(&handle);
	return op->size;
}

static char *get_reg_profile(RzAnalysis *analysis) {
	if (analysis->bits == 64) {
		// linux/arch/s390/include/uapi/asm/ptrace.h: struct s390_regs { psw_t psw; unsigned long gprs[16]; unsigned int acrs[16]; unsigned long orig_gpr2; }
		const char *p =
			"=PC	pswa\n"
			"=SP	r15\n"
			"=A0	r2\n"
			"gpr	pswm	.64	0	0\n" // psw.mask
			"gpr	pswa	.64	8	0\n" // psw.addr = PC
			"gpr	r0	.64	16	0\n"
			"gpr	r1	.64	24	0\n"
			"gpr	r2	.64	32	0\n"
			"gpr	r3	.64	40	0\n"
			"gpr	r4	.64	48	0\n"
			"gpr	r5	.64	56	0\n"
			"gpr	r6	.64	64	0\n"
			"gpr	r7	.64	72	0\n"
			"gpr	r8	.64	80	0\n"
			"gpr	r9	.64	88	0\n"
			"gpr	r10	.64	96	0\n"
			"gpr	r11	.64	104	0\n"
			"gpr	r12	.64	112	0\n"
			"gpr	r13	.64	120	0\n"
			"gpr	r14	.64	128	0\n"
			"gpr	r15	.64	136	0\n"
			"gpr	acr0	.32	144	0\n"
			"gpr	acr1	.32	148	0\n"
			"gpr	acr2	.32	152	0\n"
			"gpr	acr3	.32	156	0\n"
			"gpr	acr4	.32	160	0\n"
			"gpr	acr5	.32	164	0\n"
			"gpr	acr6	.32	168	0\n"
			"gpr	acr7	.32	172	0\n"
			"gpr	acr8	.32	176	0\n"
			"gpr	acr9	.32	180	0\n"
			"gpr	acr10	.32	184	0\n"
			"gpr	acr11	.32	188	0\n"
			"gpr	acr12	.32	192	0\n"
			"gpr	acr13	.32	196	0\n"
			"gpr	acr14	.32	200	0\n"
			"gpr	acr15	.32	204	0\n"
			"gpr	orig_r2	.64	208	0\n";
		return rz_str_dup(p);
	}
	// linux/arch/s390/kernel/compat_linux.h: s390_compat_regs { psw_compat_t psw; u32 gprs[16]; u32 acrs[16]; u32 orig_gpr2; }
	const char *p =
		"=PC	pswa\n"
		"=SP	r15\n"
		"=A0	r2\n"
		"gpr	pswm	.32	0	0\n" // psw.mask
		"gpr	pswa	.32	4	0\n" // psw.addr = PC
		"gpr	r0	.32	8	0\n"
		"gpr	r1	.32	12	0\n"
		"gpr	r2	.32	16	0\n"
		"gpr	r3	.32	20	0\n"
		"gpr	r4	.32	24	0\n"
		"gpr	r5	.32	28	0\n"
		"gpr	r6	.32	32	0\n"
		"gpr	r7	.32	36	0\n"
		"gpr	r8	.32	40	0\n"
		"gpr	r9	.32	44	0\n"
		"gpr	r10	.32	48	0\n"
		"gpr	r11	.32	52	0\n"
		"gpr	r12	.32	56	0\n"
		"gpr	r13	.32	60	0\n"
		"gpr	r14	.32	64	0\n"
		"gpr	r15	.32	68	0\n"
		"gpr	acr0	.32	72	0\n"
		"gpr	acr1	.32	76	0\n"
		"gpr	acr2	.32	80	0\n"
		"gpr	acr3	.32	84	0\n"
		"gpr	acr4	.32	88	0\n"
		"gpr	acr5	.32	92	0\n"
		"gpr	acr6	.32	96	0\n"
		"gpr	acr7	.32	100	0\n"
		"gpr	acr8	.32	104	0\n"
		"gpr	acr9	.32	108	0\n"
		"gpr	acr10	.32	112	0\n"
		"gpr	acr11	.32	116	0\n"
		"gpr	acr12	.32	120	0\n"
		"gpr	acr13	.32	124	0\n"
		"gpr	acr14	.32	128	0\n"
		"gpr	acr15	.32	132	0\n"
		"gpr	orig_r2	.32	136	0\n";
	return rz_str_dup(p);
}

static int archinfo(RzAnalysis *a, RzAnalysisInfoType query) {
	switch (query) {
	case RZ_ANALYSIS_ARCHINFO_MIN_OP_SIZE:
		return 2;
	case RZ_ANALYSIS_ARCHINFO_MAX_OP_SIZE:
		return 6;
	case RZ_ANALYSIS_ARCHINFO_TEXT_ALIGN:
		/* fall-thru */
	case RZ_ANALYSIS_ARCHINFO_DATA_ALIGN:
		return 2;
	case RZ_ANALYSIS_ARCHINFO_CAN_USE_POINTERS:
		return true;
	default:
		return -1;
	}
}

RzAnalysisPlugin rz_analysis_plugin_sysz = {
	.name = "sysz",
	.desc = "Capstone SystemZ microanalysis",
	.esil = false,
	.license = "BSD",
	.arch = "sysz",
	.bits = 32 | 64,
	.op = &analyze_op,
	.archinfo = archinfo,
	.get_reg_profile = &get_reg_profile,
};
