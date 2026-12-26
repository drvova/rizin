// SPDX-FileCopyrightText: 2014-2015 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_asm.h>
#include <rz_lib.h>
#include <cris/cris_context.h>

#define CRIS_ADDRESS_MASK 0xffffffff

typedef struct {
	const char *prefix; ///< Start of the mnemonic.
	ut32 type;
} CrisOpType;

// The first match counts. Instructions which are not here only change flags or are for the system.
static const CrisOpType cris_op_types[] = {
	{ "abs", RZ_ANALYSIS_OP_TYPE_ABS },
	{ "add", RZ_ANALYSIS_OP_TYPE_ADD },
	{ "and", RZ_ANALYSIS_OP_TYPE_AND },
	{ "asr", RZ_ANALYSIS_OP_TYPE_SAR },
	{ "bdap", RZ_ANALYSIS_OP_TYPE_LEA },
	{ "biap", RZ_ANALYSIS_OP_TYPE_LEA },
	{ "break", RZ_ANALYSIS_OP_TYPE_SWI },
	{ "btst", RZ_ANALYSIS_OP_TYPE_ACMP },
	{ "clearf", RZ_ANALYSIS_OP_TYPE_UNK },
	{ "clear", RZ_ANALYSIS_OP_TYPE_MOV },
	{ "cmp", RZ_ANALYSIS_OP_TYPE_CMP },
	{ "dip", RZ_ANALYSIS_OP_TYPE_LEA },
	{ "div", RZ_ANALYSIS_OP_TYPE_DIV },
	{ "dstep", RZ_ANALYSIS_OP_TYPE_DIV },
	{ "lapc", RZ_ANALYSIS_OP_TYPE_LEA },
	{ "lsl", RZ_ANALYSIS_OP_TYPE_SHL },
	{ "lsr", RZ_ANALYSIS_OP_TYPE_SHR },
	{ "lz", RZ_ANALYSIS_OP_TYPE_BCNT },
	{ "mov", RZ_ANALYSIS_OP_TYPE_MOV },
	{ "mstep", RZ_ANALYSIS_OP_TYPE_MUL },
	{ "mul", RZ_ANALYSIS_OP_TYPE_MUL },
	{ "neg", RZ_ANALYSIS_OP_TYPE_SUB },
	{ "nop", RZ_ANALYSIS_OP_TYPE_NOP },
	{ "not", RZ_ANALYSIS_OP_TYPE_NOT },
	{ "or", RZ_ANALYSIS_OP_TYPE_OR },
	{ "pop", RZ_ANALYSIS_OP_TYPE_POP },
	{ "push", RZ_ANALYSIS_OP_TYPE_PUSH },
	{ "ret", RZ_ANALYSIS_OP_TYPE_RET },
	{ "sub", RZ_ANALYSIS_OP_TYPE_SUB },
	{ "swap", RZ_ANALYSIS_OP_TYPE_REV },
	{ "test", RZ_ANALYSIS_OP_TYPE_ACMP },
	{ "xor", RZ_ANALYSIS_OP_TYPE_XOR },
};

static ut32 op_type(const struct cris_opcode *opcode) {
	if (opcode->op == cris_scc_op) {
		return RZ_ANALYSIS_OP_TYPE_CMOV;
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cris_op_types); i++) {
		if (rz_str_startswith(opcode->name, cris_op_types[i].prefix)) {
			return cris_op_types[i].type;
		}
	}
	return RZ_ANALYSIS_OP_TYPE_UNK;
}

static void set_target(RzAnalysisOp *op, ut64 addr, ut32 type, ut64 target) {
	op->type = type;
	op->jump = target & CRIS_ADDRESS_MASK;
	if (type != RZ_ANALYSIS_OP_TYPE_JMP) {
		op->fail = (addr + op->size) & CRIS_ADDRESS_MASK;
	}
}

/**
 * \brief The branches with an offset in the instruction or in the word after it.
 *
 * CRISv32 counts from the branch, the versions before it from the next instruction.
 */
static void analyze_branch(RzAnalysisOp *op, ut64 addr, const struct cris_insn *insn, enum cris_disass_family family) {
	st32 offset;
	if (insn->opcode->op == cris_sixteen_bit_offset_branch_op) {
		offset = (st16)rz_read_le16(insn->bytes + 2);
	} else {
		offset = (st32)(insn->insn & 0xfe) - (insn->insn & 1 ? 0x100 : 0);
	}
	if (family != cris_dis_v32) {
		offset += insn->size;
	}
	const ut32 condition = insn->insn >> 12;
	set_target(op, addr, condition == CC_A ? RZ_ANALYSIS_OP_TYPE_JMP : RZ_ANALYSIS_OP_TYPE_CJMP, addr + (st64)offset);
}

/**
 * \brief The jumps and calls to an address in the instruction, a register or an address in memory.
 */
static void analyze_jump(RzAnalysisOp *op, ut64 addr, const struct cris_insn *insn) {
	const struct cris_opcode *opcode = insn->opcode;
	const bool is_call = strcmp(opcode->name, "ba") && !rz_str_startswith(opcode->name, "jump") && strcmp(opcode->name, "jmpu");
	const bool has_immediate = !insn->prefix && insn->size == 6;
	if (!has_immediate) {
		op->type = is_call ? RZ_ANALYSIS_OP_TYPE_UCALL : RZ_ANALYSIS_OP_TYPE_UJMP;
		if (is_call) {
			op->fail = (addr + op->size) & CRIS_ADDRESS_MASK;
		}
		return;
	}
	const bool is_relative = opcode->args[0] == 'n';
	const ut64 target = rz_read_le32(insn->bytes + 2) + (is_relative ? addr : 0);
	set_target(op, addr, is_call ? RZ_ANALYSIS_OP_TYPE_CALL : RZ_ANALYSIS_OP_TYPE_JMP, target);
}

static int analyze_op(RzAnalysis *a, RzAnalysisOp *op, ut64 addr, const ut8 *buf, int len, RzAnalysisOpMask mask) {
	const enum cris_disass_family family = cris_family(a->cpu);
	struct cris_insn insn;
	if (!cris_decode(a->plugin_data, family, buf, len, &insn)) {
		return -1;
	}
	op->size = insn.size;
	if (!insn.opcode) {
		op->type = RZ_ANALYSIS_OP_TYPE_ILL;
		return op->size;
	}
	if (!insn.insn) {
		// A branch to the next instruction, it is much more likely that there is no code.
		op->type = RZ_ANALYSIS_OP_TYPE_TRAP;
		return op->size;
	}
	switch (insn.opcode->op) {
	case cris_eight_bit_offset_branch_op:
	case cris_sixteen_bit_offset_branch_op:
		analyze_branch(op, addr, &insn, family);
		break;
	case cris_none_reg_mode_jump_op:
	case cris_reg_mode_jump_op:
		analyze_jump(op, addr, &insn);
		break;
	default:
		op->type = op_type(insn.opcode);
		break;
	}
	if (rz_str_startswith(insn.opcode->name, "lapc")) {
		// lapcq has the offset in words in the lowest bits
		const ut64 offset = insn.size == 6 ? rz_read_le32(insn.bytes + 2) : (insn.insn & 0xf) * 2;
		op->ptr = (addr + offset) & CRIS_ADDRESS_MASK;
	}
	return op->size;
}

static char *get_reg_profile(RzAnalysis *analysis) {
	const char *p =
		"=PC	pc\n"
		"=SP	r14\n" // XXX
		"=BP	srp\n" // XXX
		"=A0	r0\n"
		"=A1	r1\n"
		"=A2	r2\n"
		"=A3	r3\n"
		"gpr	sp	.32	56	0\n" // r14
		"gpr	acr	.32	60	0\n" // r15
		"gpr	pc	.32	64	0\n" // r16 // out of context
		"gpr	srp	.32	68	0\n" // like rbp on x86 // out of context
		// GPR
		"gpr	r0	.32	0	0\n"
		"gpr	r1	.32	4	0\n"
		"gpr	r2	.32	8	0\n"
		"gpr	r3	.32	12	0\n"
		"gpr	r4	.32	16	0\n"
		"gpr	r5	.32	20	0\n"
		"gpr	r6	.32	24	0\n"
		"gpr	r7	.32	28	0\n"
		"gpr	r8	.32	32	0\n"
		"gpr	r9	.32	36	0\n"
		"gpr	r10	.32	40	0\n"
		"gpr	r11	.32	44	0\n"
		"gpr	r12	.32	48	0\n"
		"gpr	r13	.32	52	0\n"

		// STACK POINTER
		"gpr	r14	.32	56	0\n"
		"gpr	r15	.32	60	0\n"
		// ADD P REGISTERS
		;
	return rz_str_dup(p);
}

static bool cris_analysis_init(void **user) {
	struct cris_opcode_tables *tables = RZ_NEW0(struct cris_opcode_tables);
	rz_return_val_if_fail(tables, false);
	*user = tables;
	return true;
}

static bool cris_analysis_fini(void *user) {
	if (user) {
		cris_opcode_tables_fini(user);
		free(user);
	}
	return true;
}

RzAnalysisPlugin rz_analysis_plugin_cris_gnu = {
	.name = "cris",
	.desc = "Axis Communications 32-bit embedded processor",
	.license = "LGPL3",
	.esil = false,
	.arch = "cris",
	.get_reg_profile = get_reg_profile,
	.bits = 32,
	.init = cris_analysis_init,
	.fini = cris_analysis_fini,
	.op = &analyze_op,
};
