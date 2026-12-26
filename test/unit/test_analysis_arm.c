// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include "minunit.h"

static bool analyze(RzAnalysis *analysis, RzAnalysisOp *op, int bits, ut32 opcode) {
	ut8 buf[4];
	rz_write_le32(buf, opcode);
	rz_analysis_set_bits(analysis, bits);
	rz_analysis_set_reg_profile(analysis);
	rz_analysis_op_init(op);
	return rz_analysis_op(analysis, op, 0x100, buf, sizeof(buf), RZ_ANALYSIS_OP_MASK_ALL) == 4;
}

static bool test_arm64_register_values(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_true(rz_analysis_use(analysis, "arm"), "plugin");
	RzAnalysisOp op;

	mu_assert_true(analyze(analysis, &op, 64, 0x110007e1), "add w1, wsp, 1");
	mu_assert_streq(op.dst->reg->name, "x1", "w1 is a part of x1");
	mu_assert_streq(op.src[0]->reg->name, "sp", "wsp is a part of sp");
	rz_analysis_op_fini(&op);

	mu_assert_true(analyze(analysis, &op, 64, 0x3900013f), "strb wzr, [x9]");
	mu_assert_streq(op.src[0]->reg->name, "xzr", "wzr is a part of xzr");
	rz_analysis_op_fini(&op);

	rz_analysis_free(analysis);
	mu_end;
}

static bool test_arm_pair_operands(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_true(rz_analysis_use(analysis, "arm"), "plugin");
	RzAnalysisOp op;

	mu_assert_true(analyze(analysis, &op, 32, 0xe1cda0d8), "ldrd sl, fp, [sp, 8]");
	mu_assert_streq(op.ireg, "sp", "base of the memory, not the second register");
	mu_assert_eq(op.disp, 8, "displacement");
	mu_assert_eq(op.stackop, RZ_ANALYSIS_STACK_NULL, "the frame is not accessed by fp");
	rz_analysis_op_fini(&op);

	mu_assert_true(analyze(analysis, &op, 32, 0xe14b00d8), "ldrd r0, r1, [fp, -8]");
	mu_assert_eq(op.stackop, RZ_ANALYSIS_STACK_GET, "the frame is accessed by fp");
	mu_assert_eq(op.ptr, 8, "offset in the frame");
	rz_analysis_op_fini(&op);

	mu_assert_true(analyze(analysis, &op, 64, 0xa94077f3), "ldp x19, x29, [sp]");
	mu_assert_eq(op.stackop, RZ_ANALYSIS_STACK_NULL, "the frame is not accessed by x29");
	mu_assert_eq(op.ptr, UT64_MAX, "no address");
	rz_analysis_op_fini(&op);

	rz_analysis_free(analysis);
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_arm64_register_values);
	mu_run_test(test_arm_pair_operands);
	return tests_passed != tests_run;
}

mu_main(all_tests)
