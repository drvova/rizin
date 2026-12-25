// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include <rz_debug.h>
#include <rz_io.h>
#include "minunit.h"

/* Encodings and effects follow the H8/300 Programming Manual and H8/300H
 * Software Manual. h8300h selects the existing advanced-mode register model. */
static RzAnalysis *h8300_analysis(const char *cpu) {
	rz_return_val_if_fail(cpu, NULL);
	RzAnalysis *analysis = rz_analysis_new(NULL);
	if (!analysis) {
		return NULL;
	}
	if (!rz_analysis_use(analysis, "h8300") || !rz_analysis_set_bits(analysis, 16)) {
		rz_analysis_free(analysis);
		return NULL;
	}
	rz_analysis_set_cpu(analysis, cpu);
	return analysis;
}

static bool decode(RzAnalysis *analysis, RzAnalysisOp *op, const char *hex, ut64 addr, RzAnalysisOpMask mask) {
	rz_return_val_if_fail(analysis && op && hex, false);
	ut8 bytes[16];
	int size = rz_hex_str2bin(hex, bytes);
	return size > 0 && rz_analysis_op(analysis, op, addr, bytes, size, mask) == size;
}

static bool reg_is(const RzAnalysisValue *value, const char *name, RzAnalysisValueAccess access) {
	rz_return_val_if_fail(name, false);
	return value && value->type == RZ_ANALYSIS_VAL_REG && value->reg &&
		!strcmp(value->reg->name, name) && value->access == access;
}

static const RzAnalysisValue *find_access(const RzAnalysisOp *op, RzAnalysisValueType type, const char *reg) {
	rz_return_val_if_fail(op, NULL);
	RzListIter *iter;
	RzAnalysisValue *value;
	rz_list_foreach (op->access, iter, value) {
		if (value->type == type && ((!reg && !value->reg) || (reg && value->reg && !strcmp(value->reg->name, reg)))) {
			return value;
		}
	}
	return NULL;
}

static bool test_h8300_stack(void) {
	static const struct {
		const char *cpu;
		const char *hex;
		st64 stackptr;
	} cases[] = {
		{ "h8300", "6df3", 2 }, /* push.w r3 */
		{ "h8300", "6d73", -2 }, /* pop.w r3 */
		{ "h8300", "1b97", 4 }, /* subs #4,r7 */
		{ "h8300", "0b87", -2 }, /* adds #2,r7 */
		{ "h8300", "6cf4", 1 }, /* mov.b r4h,@-r7 */
		{ "h8300", "6c74", -1 }, /* mov.b @r7+,r4h */
		{ "h8300", "5470", -2 },
		{ "h8300", "5670", -4 },
		{ "h8300l", "6df3", 2 },
		{ "h8300l", "6d73", -2 },
		{ "h8300l", "1b97", 4 },
		{ "h8300l", "5470", -2 },
		{ "h8300l", "5670", -4 },
		{ "h8300h", "01006df6", 4 }, /* push.l er6 */
		{ "h8300h", "01006d76", -4 }, /* pop.l er6 */
		{ "h8300h", "6df3", 2 },
		{ "h8300h", "6d73", -2 },
		{ "h8300h", "7a3700000008", 8 }, /* sub.l #8,er7 */
		{ "h8300h", "7a1700000008", -8 }, /* add.l #8,er7 */
		{ "h8300h", "7a17fffffff8", 8 }, /* add.l #-8,er7 */
		{ "h8300h", "1b97", 4 },
		{ "h8300h", "0b87", -2 },
		{ "h8300h", "1bf7", 2 }, /* dec.l #2,er7 */
		{ "h8300h", "0b77", -1 }, /* inc.l #1,er7 */
		{ "h8300h", "6cf4", 1 },
		{ "h8300h", "6c74", -1 },
		{ "h8300h", "01006df2", 4 },
		{ "h8300h", "01406df0", 2 }, /* stc.w ccr,@-er7 */
		{ "h8300h", "01406d70", -2 }, /* ldc.w @er7+,ccr */
		{ "h8300h", "5470", -4 },
		{ "h8300h", "5670", -4 },
	};
	const RzAnalysisOpMask masks[] = {
		RZ_ANALYSIS_OP_MASK_BASIC,
		RZ_ANALYSIS_OP_MASK_VAL,
		RZ_ANALYSIS_OP_MASK_OPEX,
		RZ_ANALYSIS_OP_MASK_ALL,
	};
	RzAnalysis *analysis = h8300_analysis("h8300");
	mu_assert_notnull(analysis, "analysis");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		rz_analysis_set_cpu(analysis, cases[i].cpu);
		for (size_t j = 0; j < RZ_ARRAY_SIZE(masks); j++) {
			RzAnalysisOp op;
			mu_assert_true(decode(analysis, &op, cases[i].hex, 0x100, masks[j]), cases[i].hex);
			mu_assert_eq(op.stackop, RZ_ANALYSIS_STACK_INC, cases[i].hex);
			mu_assert_eq(op.stackptr, cases[i].stackptr, cases[i].hex);
			mu_assert_eq(rz_analysis_op_apply_sp_effect(&op, -16), -16 - cases[i].stackptr, "SP tracker uses signed stackptr");
			if (op.type == RZ_ANALYSIS_OP_TYPE_PUSH || op.type == RZ_ANALYSIS_OP_TYPE_POP) {
				mu_assert_eq(op.direction, op.type == RZ_ANALYSIS_OP_TYPE_PUSH ? RZ_ANALYSIS_OP_DIR_WRITE : RZ_ANALYSIS_OP_DIR_READ, "stack memory direction");
				mu_assert_eq(op.refptr, RZ_ABS(cases[i].stackptr), "stack memory width");
				if (masks[j] & RZ_ANALYSIS_OP_MASK_VAL) {
					mu_assert_true(reg_is(find_access(&op, RZ_ANALYSIS_VAL_REG, "ccr"), "ccr", RZ_ANALYSIS_ACC_R | RZ_ANALYSIS_ACC_W), "PUSH and POP update condition codes");
				}
			}
			if (!(masks[j] & RZ_ANALYSIS_OP_MASK_VAL)) {
				mu_assert_null(op.access, "access is opt-in");
				mu_assert_null(op.dst, "VAL is opt-in");
			}
			if (!(masks[j] & RZ_ANALYSIS_OP_MASK_OPEX)) {
				mu_assert_null(op.opex, "OPEX is opt-in");
			}
			rz_analysis_op_fini(&op);
		}
	}
	rz_analysis_free(analysis);
	mu_end;
}

static bool test_h8300_unknown_sp(void) {
	RzAnalysis *analysis = h8300_analysis("h8300h");
	mu_assert_notnull(analysis, "analysis");
	const char *encodings[] = {
		"7a3600000008", /* sub.l #8,er6: not SP */
		"79370008", /* sub.w #8,r7: only part of ER7 */
		"0b57", /* inc.w #1,r7: only part of ER7 */
		"1a97", /* sub.l er1,er7: dynamic */
		"0ff7", /* mov.l er7,er7 */
		"0fe7", /* mov.l er6,er7: not a stack reset */
		"7a0700000800", /* mov.l #0x800,er7 */
		"01006d77", /* pop.l er7 overwrites SP */
		"6d77", /* pop.w r7 overwrites part of SP */
		"01006d17", /* mov.l @er1+,er7 */
		"6c7f", /* mov.b @er7+,r7l overwrites part of SP */
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(encodings); i++) {
		RzAnalysisOp op;
		mu_assert_true(decode(analysis, &op, encodings[i], 0x100, RZ_ANALYSIS_OP_MASK_VAL), encodings[i]);
		mu_assert_eq(op.stackop, RZ_ANALYSIS_STACK_NULL, "no invented constant SP effect");
		mu_assert_eq(op.stackptr, 0, "no invented stack delta");
		rz_analysis_op_fini(&op);
	}
	rz_analysis_free(analysis);
	mu_end;
}

static bool test_h8300_control_flow(void) {
	RzAnalysis *analysis = h8300_analysis("h8300h");
	mu_assert_notnull(analysis, "analysis");
	const RzTypeCond conditions[] = {
		RZ_TYPE_COND_AL,
		RZ_TYPE_COND_NV,
		RZ_TYPE_COND_HI,
		RZ_TYPE_COND_LS,
		RZ_TYPE_COND_HS,
		RZ_TYPE_COND_LO,
		RZ_TYPE_COND_NE,
		RZ_TYPE_COND_EQ,
		RZ_TYPE_COND_VC,
		RZ_TYPE_COND_VS,
		RZ_TYPE_COND_PL,
		RZ_TYPE_COND_MI,
		RZ_TYPE_COND_GE,
		RZ_TYPE_COND_LT,
		RZ_TYPE_COND_GT,
		RZ_TYPE_COND_LE,
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(conditions); i++) {
		ut8 bytes[] = { 0x40 + i, 0xfc };
		RzAnalysisOp op;
		mu_assert_eq(rz_analysis_op(analysis, &op, 0x100, bytes, sizeof(bytes), RZ_ANALYSIS_OP_MASK_VAL), 2, "branch size");
		mu_assert_eq(op.cond, conditions[i], "branch condition");
		/* Normalize enum signedness before mu_assert_eq widens both operands. */
		const ut32 expected_type = i == 0 ? RZ_ANALYSIS_OP_TYPE_JMP : i == 1 ? RZ_ANALYSIS_OP_TYPE_NOP
										     : RZ_ANALYSIS_OP_TYPE_CJMP;
		mu_assert_eq(op.type, expected_type, "branch type");
		mu_assert_eq(op.jump, i == 1 ? UT64_MAX : 0xfe, "branch target");
		mu_assert_eq(op.fail, i < 2 ? UT64_MAX : 0x102, "conditional fallthrough only");
		mu_assert_eq(op.eob, i != 1, "BRN does not end block");
		mu_assert_null(op.dst, "branch target is not written");
		mu_assert_eq(op.src[0]->type, RZ_ANALYSIS_VAL_IMM, "PC-relative target is not a memory load");
		mu_assert_eq(op.src[0]->imm, 0xfe, "PC-relative operand includes instruction size");
		rz_analysis_op_fini(&op);
	}
	const char *calls[] = { "5516", "5e801234", "5d40", "5f40", "5c00fffc" };
	RzStackAddr sp = -12;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(calls); i++) {
		RzAnalysisOp op;
		mu_assert_true(decode(analysis, &op, calls[i], 0x100, RZ_ANALYSIS_OP_MASK_VAL), "call");
		mu_assert_eq(op.fail, 0x100 + op.size, "call continuation");
		mu_assert_false(op.eob, "call is not noreturn");
		mu_assert_eq(op.stackop, RZ_ANALYSIS_STACK_NOP, "call has balanced net effect");
		sp = rz_analysis_op_apply_sp_effect(&op, sp);
		mu_assert_eq(sp, -12, "successive calls do not accumulate");
		const RzAnalysisValue *push = find_access(&op, RZ_ANALYSIS_VAL_MEM, "er7");
		mu_assert_notnull(push, "actual return address push is described");
		mu_assert_eq(push->access, RZ_ANALYSIS_ACC_W, "return address write");
		mu_assert_eq(push->memref, 4, "advanced mode return address slot");
		mu_assert_eq(push->delta, -4, "return address location");
		mu_assert_null(op.dst, "call target is not a destination");
		if (i == 1) {
			mu_assert_eq(op.jump, 0x801234, "absolute call preserves high address byte");
		} else if (i == 2) {
			mu_assert_true(reg_is(op.src[0], "er4", RZ_ANALYSIS_ACC_R), "register-indirect target is not dereferenced");
		} else if (i == 3) {
			mu_assert_eq(op.ptr, 0x40, "memory-indirect pointer slot");
			mu_assert_eq(op.refptr, 4, "pointer slot size differs from address width");
			mu_assert_eq(op.src[0]->base, 0x40, "MI8 address is not memref");
			mu_assert_eq(op.src[0]->memref, 4, "MI8 memory width");
		} else if (i == 4) {
			mu_assert_eq(op.jump, 0x100, "long BSR target includes instruction size");
		}
		rz_analysis_op_fini(&op);
	}
	RzAnalysisOp op;
	mu_assert_true(decode(analysis, &op, "5aab9234", 0x100, RZ_ANALYSIS_OP_MASK_VAL), "jmp absolute");
	mu_assert_eq(op.fail, UT64_MAX, "JMP has no fallthrough");
	mu_assert_eq(op.jump, 0xab9234, "JMP preserves all 24 target bits");
	mu_assert_true(op.eob, "JMP ends block");
	mu_assert_eq(op.src[0]->type, RZ_ANALYSIS_VAL_IMM, "absolute jump is not a data reference");
	mu_assert_eq(op.src[0]->imm, 0xab9234, "absolute operand matches jump target");
	rz_analysis_op_fini(&op);
	mu_assert_true(decode(analysis, &op, "5a009234", 0x100, RZ_ANALYSIS_OP_MASK_VAL), "low absolute JMP");
	mu_assert_eq(op.jump, 0x9234, "absolute jump address is not sign extended");
	rz_analysis_op_fini(&op);
	rz_analysis_set_cpu(analysis, "h8300");
	mu_assert_true(decode(analysis, &op, "5e009234", 0x100, RZ_ANALYSIS_OP_MASK_ALL), "base CPU absolute call");
	mu_assert_eq(op.jump, 0x9234, "base CPU unsigned target");
	mu_assert_streq(op.mnemonic, "jsr @0x9234", "disassembly matches target");
	rz_analysis_op_fini(&op);
	mu_assert_true(decode(analysis, &op, "4002", 0xfffe, RZ_ANALYSIS_OP_MASK_BASIC), "wrapping branch");
	mu_assert_eq(op.jump, 2, "16-bit branch wraps");
	rz_analysis_op_fini(&op);
	rz_analysis_free(analysis);
	mu_end;
}

static bool test_h8300_values(void) {
	RzAnalysis *analysis = h8300_analysis("h8300h");
	mu_assert_notnull(analysis, "analysis");
	RzAnalysisOp op;
	mu_assert_true(decode(analysis, &op, "1d12", 0x100, RZ_ANALYSIS_OP_MASK_VAL), "cmp.w r1,r2");
	mu_assert_true(reg_is(op.src[0], "r1", RZ_ANALYSIS_ACC_R), "CMP reads first register");
	mu_assert_true(reg_is(op.src[1], "r2", RZ_ANALYSIS_ACC_R), "CMP reads second register");
	mu_assert_null(op.dst, "CMP has no data destination");
	mu_assert_streq(op.reg, "r2", "compared register");
	rz_analysis_op_fini(&op);
	mu_assert_true(decode(analysis, &op, "7a1700000008", 0x100, RZ_ANALYSIS_OP_MASK_VAL), "add.l #8,er7");
	mu_assert_eq(op.val, 8, "scalar immediate");
	mu_assert_eq(op.src[0]->imm, 8, "source immediate");
	mu_assert_true(reg_is(op.dst, "er7", RZ_ANALYSIS_ACC_R | RZ_ANALYSIS_ACC_W), "two-address arithmetic reads and writes destination");
	const RzAnalysisValue *access = find_access(&op, RZ_ANALYSIS_VAL_REG, "er7");
	mu_assert_notnull(access, "ER7 access");
	mu_assert_neq((ut64)access, (ut64)op.dst, "access list owns separate values");
	rz_analysis_op_fini(&op);
	mu_assert_true(decode(analysis, &op, "6e369494", 0x100, RZ_ANALYSIS_OP_MASK_VAL), "mov.b @(-27500,er3),r6h");
	mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_LOAD, "memory MOV is load");
	mu_assert_eq(op.direction, RZ_ANALYSIS_OP_DIR_READ, "read direction");
	mu_assert_eq(op.refptr, 1, "byte load width");
	mu_assert_eq(op.ptrsize, 1, "byte pointer size");
	mu_assert_eq(op.src[0]->delta, -27500, "signed displacement");
	mu_assert_eq((st64)op.disp, -27500, "scalar displacement");
	mu_assert_streq(op.ireg, "er3", "address register");
	mu_assert_eq(op.ptr, UT64_MAX, "dynamic address is not guessed");
	mu_assert_true(reg_is(op.dst, "r6h", RZ_ANALYSIS_ACC_W), "load destination");
	rz_analysis_op_fini(&op);
	mu_assert_true(decode(analysis, &op, "01006b018111", 0x100, RZ_ANALYSIS_OP_MASK_VAL), "mov.l @0xff8111,er1");
	mu_assert_eq(op.ptr, 0xff8111, "absolute address");
	mu_assert_eq(op.src[0]->base, 0xff8111, "absolute value base");
	mu_assert_eq(op.src[0]->absolute, true, "absolute is a boolean");
	mu_assert_eq(op.src[0]->memref, 4, "longword memory access");
	rz_analysis_op_fini(&op);
	mu_assert_true(decode(analysis, &op, "7f997140", 0x100, RZ_ANALYSIS_OP_MASK_VAL), "bnot #4,@0xffff99");
	mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_XOR, "bit inversion type");
	mu_assert_eq(op.direction, RZ_ANALYSIS_OP_DIR_READ | RZ_ANALYSIS_OP_DIR_WRITE, "bit RMW direction");
	mu_assert_eq(op.dst->access, RZ_ANALYSIS_ACC_R | RZ_ANALYSIS_ACC_W, "bit RMW destination");
	mu_assert_null(find_access(&op, RZ_ANALYSIS_VAL_REG, "ccr"), "BNOT preserves CCR");
	rz_analysis_op_fini(&op);
	mu_assert_true(decode(analysis, &op, "7e017310", 0x100, RZ_ANALYSIS_OP_MASK_VAL), "btst #1,@0xffff01");
	mu_assert_null(op.dst, "BTST has no data destination");
	mu_assert_eq(op.src[1]->access, RZ_ANALYSIS_ACC_R, "BTST memory read");
	mu_assert_eq(op.direction, RZ_ANALYSIS_OP_DIR_READ, "BTST does not write memory");
	rz_analysis_op_fini(&op);
	mu_assert_true(decode(analysis, &op, "01c05212", 0x100, RZ_ANALYSIS_OP_MASK_VAL), "mulxs.w r1,er2");
	mu_assert_true(op.sign, "signed multiplication");
	mu_assert_true(reg_is(op.dst, "er2", RZ_ANALYSIS_ACC_R | RZ_ANALYSIS_ACC_W), "widening multiplication destination");
	rz_analysis_op_fini(&op);
	mu_assert_true(decode(analysis, &op, "17b1", 0x100, RZ_ANALYSIS_OP_MASK_BASIC), "neg.l er1");
	mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_SUB, "negation is arithmetic");
	rz_analysis_op_fini(&op);
	mu_assert_true(decode(analysis, &op, "6acb3322", 0x100, RZ_ANALYSIS_OP_MASK_VAL), "movtpe r3l,@0x3322");
	mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_STORE, "peripheral write");
	mu_assert_eq(op.mmios_count, 1, "peripheral address count");
	mu_assert_eq(op.mmios[0], 0x3322, "peripheral MMIO address");
	mu_assert_eq(op.ptr, 0x3322, "peripheral address");
	mu_assert_eq(op.dst->base, 0x3322, "peripheral destination address");
	rz_analysis_op_fini(&op);
	rz_analysis_set_cpu(analysis, "h8300");
	mu_assert_true(decode(analysis, &op, "2588", 0x100, RZ_ANALYSIS_OP_MASK_VAL), "base CPU short absolute address");
	mu_assert_eq(op.ptr, 0xff88, "base CPU has 16-bit addresses");
	mu_assert_eq(op.src[0]->base, 0xff88, "base CPU value address");
	rz_analysis_op_fini(&op);
	rz_analysis_free(analysis);
	mu_end;
}

static bool test_h8300_opex_and_implicit(void) {
	RzAnalysis *analysis = h8300_analysis("h8300h");
	mu_assert_notnull(analysis, "analysis");
	RzAnalysisOp op;
	mu_assert_true(decode(analysis, &op, "01006d92", 0x100, RZ_ANALYSIS_OP_MASK_OPEX | RZ_ANALYSIS_OP_MASK_VAL), "mov.l er2,@-er1");
	mu_assert_notnull(op.opex, "OPEX exists");
	char *json = rz_structured_data_to_json(op.opex);
	mu_assert_notnull(json, "OPEX JSON");
	mu_assert_true(rz_json_string_eq(json,
			       "{\"opex\":{\"operands\":[{\"access\":\"r\",\"type\":\"reg\",\"value\":\"er2\"},"
			       "{\"access\":\"w\",\"type\":\"mem\",\"size\":4,\"base\":\"er1\",\"disp\":-4,\"address_mode\":\"predecrement\"}]}}"),
		"typed operands and predecrement location");
	free(json);
	mu_assert_true(reg_is(find_access(&op, RZ_ANALYSIS_VAL_REG, "er1"), "er1", RZ_ANALYSIS_ACC_R | RZ_ANALYSIS_ACC_W), "predecrement updates base register");
	mu_assert_eq(op.dst->delta, -4, "predecrement access uses updated base");
	rz_analysis_op_fini(&op);
	mu_assert_true(decode(analysis, &op, "7140", 0x100, RZ_ANALYSIS_OP_MASK_OPEX), "bnot #4,r0h");
	json = rz_structured_data_to_json(op.opex);
	mu_assert_notnull(json, "read-write OPEX JSON");
	mu_assert_true(rz_json_string_eq(json,
			       "{\"opex\":{\"operands\":[{\"access\":\"r\",\"type\":\"imm\",\"value\":4},"
			       "{\"access\":\"rw\",\"type\":\"reg\",\"value\":\"r0h\"}]}}"),
		"OPEX keeps compact read and read-write access strings");
	free(json);
	rz_analysis_op_fini(&op);
	mu_assert_true(decode(analysis, &op, "01006d12", 0x100, RZ_ANALYSIS_OP_MASK_VAL), "mov.l @er1+,er2");
	mu_assert_eq(op.src[0]->delta, 0, "postincrement accesses old base");
	mu_assert_true(reg_is(find_access(&op, RZ_ANALYSIS_VAL_REG, "er1"), "er1", RZ_ANALYSIS_ACC_R | RZ_ANALYSIS_ACC_W), "postincrement updates base register");
	rz_analysis_op_fini(&op);
	mu_assert_true(decode(analysis, &op, "7bd4598f", 0x100, RZ_ANALYSIS_OP_MASK_VAL), "eepmov.w");
	mu_assert_true(reg_is(find_access(&op, RZ_ANALYSIS_VAL_REG, "r4"), "r4", RZ_ANALYSIS_ACC_R | RZ_ANALYSIS_ACC_W), "EEPMOV count");
	const RzAnalysisValue *src = find_access(&op, RZ_ANALYSIS_VAL_MEM, "er5");
	const RzAnalysisValue *dst = find_access(&op, RZ_ANALYSIS_VAL_MEM, "er6");
	mu_assert_notnull(src, "EEPMOV source");
	mu_assert_notnull(dst, "EEPMOV destination");
	mu_assert_eq(src->memref, 1, "EEPMOV.W copies bytes, with a word count");
	mu_assert_eq(dst->access, RZ_ANALYSIS_ACC_W, "EEPMOV memory write");
	rz_analysis_op_fini(&op);
	mu_assert_streq(rz_reg_get_name(rz_analysis_get_reg(analysis), RZ_REG_NAME_BP), "er6", "H8300H BP role");
	mu_assert_eq(rz_analysis_archinfo(analysis, RZ_ANALYSIS_ARCHINFO_MAX_OP_SIZE), 10, "maximum decoded instruction size");
	mu_assert_true(decode(analysis, &op, "010078106b2200111111", 0x100, RZ_ANALYSIS_OP_MASK_VAL), "ten-byte MOV");
	mu_assert_eq(op.refptr, 4, "long instruction memory width");
	mu_assert_eq(op.src[0]->delta, 0x111111, "24-bit displacement");
	rz_analysis_op_fini(&op);
	rz_analysis_free(analysis);
	mu_end;
}

static bool test_h8300_invalid(void) {
	RzAnalysis *analysis = h8300_analysis("h8300h");
	mu_assert_notnull(analysis, "analysis");
	const ut8 bytes[] = { 0x01, 0x00, 0x78, 0x10, 0x6b, 0x22, 0x00, 0x11, 0x11, 0x11 };
	for (size_t size = 1; size < sizeof(bytes); size++) {
		RzAnalysisOp op;
		int ret = rz_analysis_op(analysis, &op, 0x100, bytes, size, RZ_ANALYSIS_OP_MASK_ALL);
		mu_assert_true(ret < 1, "truncated instruction is rejected");
		mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_ILL, "invalid instruction type");
		mu_assert_null(op.access, "no partial operand accesses");
		mu_assert_null(op.opex, "no partial OPEX");
		rz_analysis_op_fini(&op);
	}
	const ut8 four_byte_ops[][4] = {
		{ 0x5a, 0xab, 0x92, 0x34 },
		{ 0x5e, 0xab, 0x92, 0x34 },
		{ 0x6e, 0x36, 0x94, 0x94 },
		{ 0x79, 0x00, 0x12, 0x34 },
		{ 0x6b, 0x00, 0x12, 0x34 },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(four_byte_ops); i++) {
		for (size_t size = 2; size < 4; size++) {
			/* Exact-sized allocations also detect overreads under memory checkers. */
			ut8 *truncated = malloc(size);
			mu_assert_notnull(truncated, "truncated input");
			memcpy(truncated, four_byte_ops[i], size);
			RzAnalysisOp op;
			mu_assert_true(rz_analysis_op(analysis, &op, 0x100, truncated, size, RZ_ANALYSIS_OP_MASK_ALL) < 1, "four-byte opcode requires all four bytes");
			mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_ILL, "truncated opcode is invalid");
			rz_analysis_op_fini(&op);
			free(truncated);
		}
	}
	RzAnalysisOp op;
	const ut8 invalid[] = { 0xff, 0xff };
	/* 0xffff is a valid byte-immediate MOV; use an undefined 0x01 prefix. */
	const ut8 undefined[] = { 0x01, 0xff };
	mu_assert_eq(rz_analysis_op(analysis, &op, 0x100, invalid, sizeof(invalid), RZ_ANALYSIS_OP_MASK_BASIC), 2, "valid all-ones instruction");
	rz_analysis_op_fini(&op);
	mu_assert_true(rz_analysis_op(analysis, &op, 0x100, undefined, sizeof(undefined), RZ_ANALYSIS_OP_MASK_ALL) < 1, "undefined encoding");
	mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_ILL, "undefined type");
	rz_analysis_op_fini(&op);
	rz_analysis_free(analysis);
	mu_end;
}

static bool test_h8300_decoded_rendering(void) {
	static const struct {
		const char *hex;
		const char *text;
	} cases[] = {
		{ "6912", "r2 = (short)[er1]" },
		{ "6992", "(short)[er1] = r2" },
		{ "3088", "(char)[0xffff88] = r0h" },
		{ "5d40", "er4()" },
		{ "5940", "goto er4" },
		{ "5f40", "(word)[0x40]()" },
	};
	RzAnalysis *analysis = h8300_analysis("h8300h");
	mu_assert_notnull(analysis, "analysis");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		RzAnalysisOp op;
		mu_assert_true(decode(analysis, &op, cases[i].hex, 0x100, RZ_ANALYSIS_OP_MASK_VAL), cases[i].hex);
		mu_assert_streq_free(rz_analysis_op_to_string(analysis, &op), cases[i].text, "decoded rendering retains operands");
		if (op.type == RZ_ANALYSIS_OP_TYPE_IRCALL || op.type == RZ_ANALYSIS_OP_TYPE_IRJMP) {
			/* Other plugins still put the indirect target in dst. */
			op.dst = op.src[0];
			op.src[0] = NULL;
			mu_assert_streq_free(rz_analysis_op_to_string(analysis, &op), cases[i].text, "legacy target representation still renders");
		}
		rz_analysis_op_fini(&op);
	}
	rz_analysis_free(analysis);
	mu_end;
}

static bool test_h8300_trace_memory_writes(void) {
	static const struct {
		const char *hex;
		const char *reg;
		ut64 address;
	} cases[] = {
		{ "3088", NULL, 0xffff88 }, /* mov.b r0h,@0xffff88 */
		{ "6ee20010", "er6", 0xffff80 }, /* mov.b r2h,@(16,er6) */
		{ "6ce2", "er6", 0xffff6f }, /* mov.b r2h,@-er6 */
	};
	RzAnalysis *analysis = h8300_analysis("h8300h");
	mu_assert_notnull(analysis, "analysis");
	RzIO *io = rz_io_new();
	mu_assert_notnull(io, "IO");
	io->va = true;
	mu_assert_notnull(rz_io_open_at(io, "malloc://32", RZ_PERM_RWX, 0, 0, NULL), "code mapping");
	mu_assert_notnull(rz_io_open_at(io, "malloc://256", RZ_PERM_RW, 0, 0xffff00, NULL), "data mapping");
	/* No live target is required: register values and memory are supplied here. */
	RzDebug dbg = { .analysis = analysis, .reg = rz_reg_new(), .session = rz_debug_session_new() };
	mu_assert_notnull(dbg.reg, "debug registers");
	mu_assert_notnull(dbg.session, "debug session");
	mu_assert_true(rz_reg_set_profile_string(dbg.reg, rz_analysis_get_reg(analysis)->reg_profile_str), "debug register profile");
	rz_io_bind(io, &dbg.iob);
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		ut8 code[16];
		int size = rz_hex_str2bin(cases[i].hex, code);
		mu_assert_true(size > 0, "instruction encoding");
		mu_assert_true(rz_io_write_at(io, 0, code, size), "instruction bytes");
		mu_assert_true(rz_reg_setv(dbg.reg, "er6", 0xffff70), "base register");
		mu_assert_true(rz_debug_trace_ins_before(&dbg), "trace before store");
		const RzAnalysisValue *write = find_access(dbg.cur_op, RZ_ANALYSIS_VAL_MEM, cases[i].reg);
		mu_assert_notnull(write, "memory write access");
		mu_assert_eq(write->base, cases[i].address, "resolved write destination");
		ut8 byte = 0xa0 + i;
		mu_assert_true(rz_io_write_at(io, cases[i].address, &byte, 1), "simulate store");
		mu_assert_true(rz_debug_trace_ins_after(&dbg), "trace after store");
		RzVector *changes = ht_up_find(dbg.session->memory, cases[i].address, NULL);
		mu_assert_notnull(changes, "session records the actual destination");
		mu_assert_eq(rz_vector_len(changes), 1, "one byte change recorded");
		RzDebugChangeMem *change = rz_vector_index_ptr(changes, 0);
		mu_assert_eq(change->data, byte, "session records the stored byte");
		mu_assert_null(ht_up_find(dbg.session->memory, 0, NULL), "no spurious write at address zero");
	}
	rz_debug_session_free(dbg.session);
	rz_reg_free(dbg.reg);
	rz_io_free(io);
	rz_analysis_free(analysis);
	mu_end;
}

/* Set or check registers and memory: "r1=0x12 @0x100=a1b2". Memory is given as bytes. */
static bool machine_state(RzAnalysis *analysis, RzIO *io, const char *state, bool check) {
	RzReg *reg = rz_analysis_get_reg(analysis);
	bool ok = true;
	RzList *items = rz_str_split_duplist(state, " ", true);
	RzListIter *iter;
	char *name;
	rz_list_foreach (items, iter, name) {
		char *value = strchr(name, '=');
		if (!value) {
			continue;
		}
		*value++ = '\0';
		if (*name == '@') {
			ut64 address = rz_num_math(NULL, name + 1);
			ut8 bytes[16], actual[16];
			int size = rz_hex_str2bin(value, bytes);
			if (!check) {
				ok &= rz_io_write_at(io, address, bytes, size);
			} else if (!rz_io_read_at_mapped(io, address, actual, size) || memcmp(bytes, actual, size)) {
				char *hex = rz_hex_bin2strdup(actual, size);
				eprintf("%s is %s\n", name, hex);
				free(hex);
				ok = false;
			}
		} else if (!check) {
			ok &= rz_reg_setv(reg, name, rz_num_math(NULL, value));
		} else if (rz_reg_getv(reg, name) != rz_num_math(NULL, value)) {
			eprintf("%s is 0x%" PFMT64x "\n", name, rz_reg_getv(reg, name));
			ok = false;
		}
	}
	rz_list_free(items);
	return ok;
}

typedef struct {
	const char *cpu;
	const char *hex;
	const char *before;
	const char *after;
} Execution;

#define EXECUTION_PC 0x100

static bool execute(const Execution *e, bool esil) {
	ut8 code[16];
	int size = rz_hex_str2bin(e->hex, code);
	RzAnalysis *analysis = h8300_analysis(e->cpu);
	RzIO *io = rz_io_new();
	mu_assert_true(size > 0 && analysis && io, "setup");
	rz_analysis_set_big_endian(analysis, true);
	io->va = true;
	mu_assert_notnull(rz_io_open_at(io, "malloc://0x10000", RZ_PERM_RWX, 0, 0, NULL), "low memory");
	mu_assert_notnull(rz_io_open_at(io, "malloc://0x10000", RZ_PERM_RWX, 0, 0xff0000, NULL), "high memory");
	rz_io_bind(io, rz_analysis_get_io_bind(analysis));
	mu_assert_true(rz_io_write_at(io, EXECUTION_PC, code, size), "code");
	RzReg *reg = rz_analysis_get_reg(analysis);
	/* This sets the registers to their initial state. */
	mu_assert_true(rz_analysis_il_vm_setup(analysis), "IL VM");
	mu_assert_true(machine_state(analysis, io, e->before, false), e->before);
	RzAnalysisOp op;
	mu_assert_true(decode(analysis, &op, e->hex, EXECUTION_PC, RZ_ANALYSIS_OP_MASK_ESIL | RZ_ANALYSIS_OP_MASK_IL), e->hex);
	if (esil) {
		RzEsilConfig config;
		rz_esil_config_init(&config);
		RzAnalysisEsil *vm = rz_analysis_esil_new(&config);
		mu_assert_notnull(vm, "ESIL VM");
		rz_analysis_esil_setup(vm, analysis, NULL);
		rz_reg_setv(reg, "pc", EXECUTION_PC + size);
		mu_assert_true(rz_analysis_esil_parse(vm, rz_strbuf_get(&op.esil)), rz_strbuf_get(&op.esil));
		mu_assert_eq(vm->stackptr, 0, "nothing is left on the stack");
		rz_analysis_esil_stack_free(vm);
		rz_analysis_esil_free(vm);
	} else {
		rz_reg_setv(reg, "pc", EXECUTION_PC);
		RzAnalysisILVM *vm = rz_analysis_get_il_vm(analysis);
		mu_assert_notnull(op.il_op, e->hex);
		rz_analysis_il_vm_sync_from_reg(vm, reg);
		mu_assert_true(rz_il_vm_step(vm->vm, op.il_op, EXECUTION_PC + size), e->hex);
		rz_analysis_il_vm_sync_to_reg(vm, reg);
	}
	rz_analysis_op_fini(&op);
	mu_assert_true(machine_state(analysis, io, e->after, true), e->hex);
	rz_analysis_free(analysis);
	rz_io_free(io);
	return MU_PASSED;
}

/* ccr: I=0x80 H=0x20 N=8 Z=4 V=2 C=1 */
static bool test_h8300_execute_alu(void) {
	const Execution cases[] = {
		{ "h8300", "8101", "r1=0xff00 ccr=0", "r1=0 ccr=0x25" }, /* add.b #1,r1h: 0xff + 1 */
		{ "h8300", "0801", "r0=0x7f00 r1=0x0100 ccr=0", "r1=0x8000 ccr=0x2a" }, /* add.b r0h,r1h */
		{ "h8300", "0901", "r0=0xffff r1=1 ccr=0", "r1=0 ccr=0x25" }, /* add.w r0,r1 */
		{ "h8300h", "0a81", "er0=0xffffffff er1=1 ccr=0", "er1=0 ccr=0x25" }, /* add.l er0,er1 */
		{ "h8300", "9100", "r1=0xff00 ccr=1", "r1=0 ccr=0x21" }, /* addx: Z stays cleared */
		{ "h8300", "9100", "r1=0xff00 ccr=5", "r1=0 ccr=0x25" }, /* addx: Z stays set */
		{ "h8300", "91ff", "r1=0x8000 ccr=1", "r1=0x8000 ccr=0x29" }, /* addx: source and carry are 0x100 */
		{ "h8300", "b100", "r1=0x0100 ccr=5", "r1=0 ccr=4" }, /* subx subtracts the carry */
		{ "h8300", "b1ff", "r1=0 ccr=1", "r1=0 ccr=0x21" }, /* subx: source and carry are 0x100 */
		{ "h8300", "1801", "r0=0x8000 r1=0x0100 ccr=0", "r1=0x8100 ccr=0x0b" }, /* sub.b r0h,r1h */
		{ "h8300", "1901", "r0=1 r1=0x8000 ccr=0", "r1=0x7fff ccr=0x22" }, /* sub.w r0,r1 */
		{ "h8300h", "1a81", "er0=2 er1=1 ccr=0", "er1=0xffffffff ccr=0x29" }, /* sub.l er0,er1 */
		{ "h8300", "a101", "r1=0x1000 ccr=0", "r1=0x1000 ccr=0x20" }, /* cmp.b #1,r1h */
		{ "h8300", "1d01", "r0=0x8000 r1=0x7fff ccr=0", "r1=0x7fff ccr=0x0b" }, /* cmp.w r0,r1 */
		{ "h8300", "1781", "r1=0x01ff ccr=0", "r1=0xffff ccr=0x29" }, /* neg.b r1h */
		{ "h8300", "1781", "r1=0x8000 ccr=0", "r1=0x8000 ccr=0x0b" },
		{ "h8300", "1701", "r1=0xf0ff ccr=3", "r1=0x0fff ccr=1" }, /* not.b r1h */
		{ "h8300", "0a01", "r1=0x7f00 ccr=1", "r1=0x8000 ccr=0x0b" }, /* inc.b r1h */
		{ "h8300h", "0b51", "er1=0x7ffe ccr=0", "er1=0x7fff ccr=0" }, /* inc.w #1,r1 */
		{ "h8300h", "0bd1", "er1=0x7ffe ccr=0", "er1=0x8000 ccr=0x0a" }, /* inc.w #2,r1 */
		{ "h8300h", "0b71", "er1=0x7ffffffe ccr=0", "er1=0x7fffffff ccr=0" }, /* inc.l #1,er1 */
		{ "h8300h", "1b51", "er1=0x8001 ccr=0", "er1=0x8000 ccr=8" }, /* dec.w #1,r1 */
		{ "h8300h", "1bd1", "er1=0x8001 ccr=0", "er1=0x7fff ccr=2" }, /* dec.w #2,r1 */
		{ "h8300h", "1bf1", "er1=0xfffffffe ccr=0", "er1=0xfffffffc ccr=8" }, /* dec.l #2,er1 */
		{ "h8300", "0b91", "r1=0xfffe ccr=0", "r1=2 ccr=0" }, /* adds #4,r1 */
		{ "h8300h", "1b91", "er1=0x10002 ccr=0", "er1=0xfffe ccr=0" }, /* subs #4,er1 */
		{ "h8300", "e10f", "r1=0xf0ff ccr=0xff", "r1=0x00ff ccr=0xf5" }, /* and.b #0xf,r1h */
		{ "h8300", "0c10", "r1=0x8000 r0=0 ccr=6", "r0=0x8000 ccr=8" }, /* mov.b r1h,r0h */
		{ "h8300h", "5098", "er0=0x00ff0000 er1=0xff", "er0=0xfe010000" }, /* mulxu.b r1l,e0 */
		{ "h8300", "7231", "r1=0xffff ccr=0", "r1=0xf7ff ccr=0" }, /* bclr #3,r1h */
		{ "h8300", "6201", "r0=0x0900 r1=0xffff", "r1=0xfdff" }, /* bclr r0h,r1h: only 3 bits of the number */
		{ "h8300", "7331", "r1=0x0800 ccr=4", "ccr=0" }, /* btst #3,r1h */
		{ "h8300", "7331", "r1=0xf7ff ccr=0", "ccr=4" },
		{ "h8300", "6301", "r0=0x0b00 r1=0x0800 ccr=4", "ccr=0" }, /* btst r0h,r1h */
		{ "h8300", "6731", "r1=0xff00 ccr=0", "r1=0xf700" }, /* bst #3,r1h */
		{ "h8300", "67b1", "r1=0xff00 ccr=1", "r1=0xf700" }, /* bist #3,r1h */
		{ "h8300", "77b1", "r1=0xf700 ccr=0", "ccr=1" }, /* bild #3,r1h */
		{ "h8300", "75b1", "r1=0xf700 ccr=1", "ccr=0" }, /* bixor #3,r1h */
		{ "h8300", "47fe", "ccr=4", "pc=0x100" }, /* beq .-2 */
		{ "h8300", "47fe", "ccr=0", "pc=0x102" },
		{ "h8300", "4a10", "ccr=4", "pc=0x112" }, /* bpl .+16 */
		{ "h8300", "4b10", "ccr=8", "pc=0x112" }, /* bmi .+16 */
		{ "h8300h", "4080", "", "pc=0x82" }, /* bra .-128 */
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		mu_assert_true(execute(&cases[i], false) == MU_PASSED, cases[i].hex);
		mu_assert_true(execute(&cases[i], true) == MU_PASSED, cases[i].hex);
	}
	mu_end;
}

static bool test_h8300_execute_il(void) {
	const Execution cases[] = {
		{ "h8300h", "5940", "er4=0x12002000", "pc=0x002000" }, /* jmp @er4 */
		{ "h8300", "5940", "r4=0x2000", "pc=0x2000" },
		{ "h8300h", "5d40", "er4=0x2000 er7=0x1000", "pc=0x2000 er7=0xffc @0xffc=00000102" }, /* jsr @er4 */
		{ "h8300h", "5d70", "er7=0x1000", "pc=0x1000 er7=0xffc @0xffc=00000102" }, /* jsr @er7 */
		{ "h8300", "5d40", "r4=0x2000 r7=0x1000", "pc=0x2000 r7=0xffe @0xffe=0102" },
		{ "h8300h", "5516", "er7=0x1000", "pc=0x118 er7=0xffc @0xffc=00000102" }, /* bsr .+22 */
		{ "h8300h", "5c00fffc", "er7=0x1000", "pc=0x100 er7=0xffc @0xffc=00000104" }, /* bsr .-4 */
		{ "h8300", "5516", "r7=0x1000", "pc=0x118 r7=0xffe @0xffe=0102" },
		{ "h8300", "5e002000", "r7=0x1000", "pc=0x2000 r7=0xffe @0xffe=0104" }, /* jsr @0x2000 */
		{ "h8300h", "5b40", "@0x40=ff002000", "pc=0x2000" }, /* jmp @@0x40 */
		{ "h8300", "5b40", "@0x40=20001234", "pc=0x2000" },
		{ "h8300h", "5470", "er7=0xffc @0xffc=ff002000", "pc=0x2000 er7=0x1000" }, /* rts */
		{ "h8300", "5470", "r7=0xffe @0xffe=20001234", "pc=0x2000 r7=0x1000" },
		{ "h8300h", "5670", "er7=0xffc @0xffc=85002000", "pc=0x2000 er7=0x1000 ccr=0x85" }, /* rte */
		{ "h8300", "5670", "r7=0xffc @0xffc=85002000", "pc=0x2000 r7=0x1000 ccr=0x85" },
		{ "h8300h", "5710", "er7=0x1000 ccr=5 @0x24=00002000", "pc=0x2000 er7=0xffc ccr=0x85 @0xffc=05000102" }, /* trapa #1 */
		{ "h8300", "5710", "r7=0x1000 ccr=5 @0x12=2000", "pc=0x2000 r7=0xffc ccr=0x85 @0xffc=05050102" },
		{ "h8300h", "01c05012", "er1=0xfe00 er2=0x00fd ccr=7", "er2=6 ccr=3" }, /* mulxs.b r1h,r2: -2 * -3 */
		{ "h8300h", "01c05212", "er1=0xfffe er2=3 ccr=0", "er2=0xfffffffa ccr=8" }, /* mulxs.w r1,er2 */
		{ "h8300h", "01d05112", "er1=0xfe00 er2=7 ccr=0", "er2=0x1fd ccr=8" }, /* divxs.b r1h,r2: 7 / -2 */
		{ "h8300h", "01d05312", "er1=2 er2=0xfffffff9 ccr=0", "er2=0xfffffffd ccr=8" }, /* divxs.w r1,er2: -7 / 2 */
		{ "h8300h", "5280", "er0=0x00030005", "er0=15" }, /* mulxu.w e0,er0 */
		{ "h8300", "6811", "r1=0x2001 @0x2001=80 @0x8001=01 ccr=0", "r1=0x8001 ccr=8" }, /* mov.b @r1,r1h */
		{ "h8300", "2888", "@0xff88=5a", "r0=0x005a" }, /* mov.b @0xff88,r0l */
		{ "h8300h", "2888", "@0xffff88=5a", "r0=0x005a" },
		{ "h8300h", "7bd4598f", "er4=3 er5=0x2000 er6=0x3000 @0x2000=01020304 @0x3000=ffffffff", "er4=0 er5=0x2003 er6=0x3003 @0x3000=010203ff" }, /* eepmov.w */
		{ "h8300h", "17d0", "er0=0x0080 ccr=0", "er0=0xff80 ccr=8" }, /* exts.w r0 */
		{ "h8300h", "17f0", "er0=0x00018000 ccr=0", "er0=0xffff8000 ccr=8" }, /* exts.l er0 */
		{ "h8300h", "01406990", "er1=0x2000 ccr=0x85", "@0x2000=85" }, /* stc.w ccr,@er1 */
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		mu_assert_true(execute(&cases[i], false) == MU_PASSED, cases[i].hex);
	}
	mu_end;
}

static bool test_h8300_extended_registers(void) {
	RzAnalysis *analysis = h8300_analysis("h8300h");
	mu_assert_notnull(analysis, "analysis");
	rz_analysis_set_big_endian(analysis, true);
	RzReg *reg = rz_analysis_get_reg(analysis);
	mu_assert_true(rz_reg_setv(reg, "er1", 0x11223344), "er1");
	mu_assert_eq(rz_reg_getv(reg, "e1"), 0x1122, "E1 is the upper half of ER1");
	mu_assert_eq(rz_reg_getv(reg, "r1"), 0x3344, "R1 is the lower half of ER1");
	mu_assert_eq(rz_reg_getv(reg, "r1h"), 0x33, "R1H");
	mu_assert_eq(rz_reg_getv(reg, "r1l"), 0x44, "R1L");
	RzAnalysisOp op;
	/* The other CPUs have neither E0 to E7 nor ER0 to ER7. */
	const char *encodings[] = { "1d4c", "5201", "69b8", "6fb90010" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(encodings); i++) {
		rz_analysis_set_cpu(analysis, "h8300h");
		mu_assert_true(decode(analysis, &op, encodings[i], 0x100, RZ_ANALYSIS_OP_MASK_ALL), encodings[i]);
		rz_analysis_op_fini(&op);
		rz_analysis_set_cpu(analysis, "h8300");
		mu_assert_false(decode(analysis, &op, encodings[i], 0x100, RZ_ANALYSIS_OP_MASK_ALL), encodings[i]);
		mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_ILL, encodings[i]);
		mu_assert_null(op.il_op, encodings[i]);
		rz_analysis_op_fini(&op);
	}
	rz_analysis_free(analysis);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_h8300_stack);
	mu_run_test(test_h8300_unknown_sp);
	mu_run_test(test_h8300_control_flow);
	mu_run_test(test_h8300_values);
	mu_run_test(test_h8300_opex_and_implicit);
	mu_run_test(test_h8300_invalid);
	mu_run_test(test_h8300_decoded_rendering);
	mu_run_test(test_h8300_trace_memory_writes);
	mu_run_test(test_h8300_execute_alu);
	mu_run_test(test_h8300_execute_il);
	mu_run_test(test_h8300_extended_registers);
	return tests_passed != tests_run;
}

mu_main(all_tests)
