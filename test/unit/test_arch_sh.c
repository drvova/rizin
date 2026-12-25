// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include <rz_asm.h>
#include "minunit.h"

static bool test_sh_literal_of_mov_w(void) {
	static const ut8 code[] = { 0x91, 0x04 }; // mov.w @(0x008,pc), r1
	RzAnalysis *analysis = rz_analysis_new(NULL);
	rz_analysis_use(analysis, "sh");
	rz_analysis_set_bits(analysis, 32);
	rz_analysis_set_reg_profile(analysis);
	rz_analysis_set_big_endian(analysis, true);
	RzAnalysisOp op;
	mu_assert_eq(rz_analysis_op(analysis, &op, 0x1002, code, sizeof(code), RZ_ANALYSIS_OP_MASK_VAL), 2, "size");
	mu_assert_notnull(op.src[0], "source");
	mu_assert_eq(op.src[0]->type, RZ_ANALYSIS_VAL_MEM, "type");
	mu_assert_eq(op.src[0]->memref, 2, "size of the memory");
	mu_assert_eq(op.src[0]->base + op.src[0]->delta, 0x100e, "address");
	rz_analysis_op_fini(&op);
	rz_analysis_free(analysis);
	mu_end;
}

// The one byte is not readable as an instruction: run it with ASAN.
static bool test_sh_truncated(void) {
	RzAsm *a = rz_asm_new();
	rz_asm_use(a, "sh");
	rz_asm_set_bits(a, 32);
	ut8 *code = calloc(1, 1);
	RzAsmOp op;
	rz_asm_op_init(&op);
	mu_assert_true(rz_asm_disassemble(a, &op, code, 1) < 1, "one byte is no instruction");
	rz_asm_op_fini(&op);
	free(code);
	rz_asm_free(a);
	mu_end;
}

static bool all_tests(void) {
	mu_run_test(test_sh_literal_of_mov_w);
	mu_run_test(test_sh_truncated);
	return tests_passed != tests_run;
}

mu_main(all_tests)
