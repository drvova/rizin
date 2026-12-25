// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include "minunit.h"

static RzAnalysis *rsp_analysis(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	rz_analysis_use(analysis, "rsp");
	rz_analysis_set_bits(analysis, 32);
	rz_analysis_set_reg_profile(analysis);
	rz_analysis_set_big_endian(analysis, true);
	return analysis;
}

static bool test_rsp_branch_writes_pc(void) {
	static const ut8 code[][4] = {
		{ 0x08, 0x00, 0x00, 0x10 }, // j
		{ 0x0c, 0x00, 0x00, 0x10 }, // jal
		{ 0x03, 0xe0, 0x00, 0x08 }, // jr ra
		{ 0x10, 0x85, 0x00, 0x04 }, // beq a0, a1
		{ 0x04, 0x80, 0x00, 0x04 }, // bltz a0
		{ 0x04, 0x91, 0x00, 0x04 }, // bgezal a0
	};
	RzAnalysis *analysis = rsp_analysis();
	for (size_t i = 0; i < RZ_ARRAY_SIZE(code); i++) {
		RzAnalysisOp op;
		int size = rz_analysis_op(analysis, &op, 0, code[i], sizeof(code[i]), RZ_ANALYSIS_OP_MASK_VAL);
		mu_assert_eq(size, 4, "size");
		mu_assert_notnull(op.dst, "destination");
		mu_assert_notnull(op.dst->reg, "register of the destination");
		mu_assert_streq(op.dst->reg->name, "pc", "name of the register");
		rz_analysis_op_fini(&op);
	}
	rz_analysis_free(analysis);
	mu_end;
}

// The operands which are not a part of the result are released: run it with ASAN.
static bool test_rsp_unused_operands(void) {
	static const ut8 mfc2[] = { 0x48, 0x04, 0x08, 0x00 };
	static const ut8 vmulf[] = { 0x4a, 0x03, 0x10, 0x40 };
	RzAnalysis *analysis = rsp_analysis();
	RzAnalysisOp op;
	mu_assert_eq(rz_analysis_op(analysis, &op, 0, mfc2, sizeof(mfc2), RZ_ANALYSIS_OP_MASK_VAL), 4, "size");
	mu_assert_streq(op.dst->reg->name, "a0", "destination");
	mu_assert_null(op.src[0], "source");
	rz_analysis_op_fini(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0, vmulf, sizeof(vmulf), RZ_ANALYSIS_OP_MASK_VAL), 4, "size");
	mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_MUL, "type");
	mu_assert_null(op.dst, "destination");
	rz_analysis_op_fini(&op);
	rz_analysis_free(analysis);
	mu_end;
}

static bool all_tests(void) {
	mu_run_test(test_rsp_branch_writes_pc);
	mu_run_test(test_rsp_unused_operands);
	return tests_passed != tests_run;
}

mu_main(all_tests)
