// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include <rz_type.h>
#include "minunit.h"

#define CONSTANTS 0x1800 /* of the function at 0x1000 */

static RzAnalysis *new_analysis(const char *cpu) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	if (!analysis || !rz_analysis_use(analysis, "luac")) {
		rz_analysis_free(analysis);
		return NULL;
	}
	rz_analysis_set_bits(analysis, 32);
	rz_analysis_set_cpu(analysis, cpu);
	RzTypeDB *typedb = rz_analysis_get_type_db(analysis);
	rz_type_db_format_set(typedb, "LuaConstant", "bX type value");
	rz_type_db_format_set(typedb, "LuaUpvalue", "bbbz instack idx kind nam");
	rz_type_db_format_set(typedb, "LuaLocalVar", "ziIIq name len start end off");
	return analysis;
}

static bool check_operand(RzAnalysis *analysis, ut32 instruction, int index, const char *reg, st64 imm, int memref) {
	ut8 bytes[4];
	rz_write_le32(bytes, instruction);
	RzAnalysisOp op;
	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0x1000, bytes, sizeof(bytes), RZ_ANALYSIS_OP_MASK_BASIC), 4, "size");
	const RzAnalysisValue *value = op.src[index];
	mu_assert_notnull(value, "operand");
	mu_assert_streq(value->reg ? value->reg->name : "none", reg, "register");
	mu_assert_eq(value->imm, imm, "number");
	mu_assert_eq(value->memref, memref, "memref");
	rz_analysis_op_fini(&op);
	return true;
}

/* There is no bin object, so the comments have no text of the constants. */
static bool test_constant_operands(void) {
	static const char *cpus[] = { "5.4", "5.5" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cpus); i++) {
		RzAnalysis *analysis = new_analysis(cpus[i]);
		mu_assert_notnull(analysis, "analysis");
		static const struct {
			ut32 instruction; ///< with 1 as the operand C
			int index;
		} instructions[] = {
			{ 0x0102000f, 0 }, /* settabup */
			{ 0x01020010, 1 }, /* settable */
			{ 0x01020011, 0 }, /* seti */
			{ 0x01020012, 0 }, /* setfield */
			{ 0x01020014, 1 }, /* self */
		};
		for (size_t j = 0; j < RZ_ARRAY_SIZE(instructions); j++) {
			const ut32 instruction = instructions[j].instruction;
			const ut32 k = 1U << 15;
			mu_assert_true(check_operand(analysis, instruction, instructions[j].index, "r1", 0, 0), "register operand");
			mu_assert_true(check_operand(analysis, instruction | k, instructions[j].index, "none", CONSTANTS + 2 * 32, 1), "constant operand");
		}
		mu_assert_true(check_operand(analysis, 0x0001003c, 1, "none", 1, 0), "eqk");
		rz_analysis_free(analysis);
	}
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_constant_operands);
	return tests_passed != tests_run;
}

mu_main(all_tests)
