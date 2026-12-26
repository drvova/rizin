// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include <rz_parse.h>
#include "minunit.h"

/* The accesses are those of the Intel SDM, volume 2: the operands of the
 * instructions, and the registers and the memory which "Operation" changes. */

static RzAnalysis *x86_analysis(int bits) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	if (!analysis) {
		return NULL;
	}
	if (!rz_analysis_use(analysis, "x86") || !rz_analysis_set_bits(analysis, bits)) {
		rz_analysis_free(analysis);
		return NULL;
	}
	return analysis;
}

static bool decode(RzAnalysis *analysis, RzAnalysisOp *op, const char *hex, ut64 addr) {
	rz_return_val_if_fail(analysis && op && hex, false);
	ut8 bytes[16];
	int size = rz_hex_str2bin(hex, bytes);
	return size > 0 && rz_analysis_op(analysis, op, addr, bytes, size, RZ_ANALYSIS_OP_MASK_VAL | RZ_ANALYSIS_OP_MASK_OPEX) == size;
}

static bool test_x86_access_registers(void) {
	static const struct {
		int bits;
		const char *hex;
		const char *read; ///< registers which are read, in the order of their operands
		const char *written;
	} cases[] = {
		{ 64, "4801d8", "rax,rbx", "rip,rax,rflags" }, /* add rax, rbx */
		{ 64, "50", "rax,rsp", "rip,rsp" }, /* push rax */
		{ 64, "58", "rsp", "rip,rax,rsp" }, /* pop rax */
		{ 64, "48f7e1", "rcx,rax", "rip,rax,rdx,rflags" }, /* mul rcx */
		{ 64, "a4", "rdi,rsi,rflags", "rip,rdi,rsi" }, /* movsb */
		{ 64, "480f44c1", "rcx,rflags", "rip,rax" }, /* cmovz rax, rcx */
		{ 64, "9c", "rsp,rflags", "rip,rsp" }, /* pushfq */
		{ 32, "01d8", "eax,ebx", "eip,eax,eflags" }, /* add eax, ebx */
		{ 32, "e800000000", "esp", "eip,esp" }, /* call 5 */
		{ 16, "01d8", "ax,bx", "ip,ax,flags" }, /* add ax, bx */
		{ 16, "50", "ax,sp", "ip,sp" }, /* push ax */
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		RzAnalysis *analysis = x86_analysis(cases[i].bits);
		mu_assert_notnull(analysis, "analysis");
		RzAnalysisOp op = { 0 };
		mu_assert_true(decode(analysis, &op, cases[i].hex, 0), cases[i].hex);
		RzStrBuf read, written;
		rz_strbuf_init(&read);
		rz_strbuf_init(&written);
		RzListIter *iter;
		RzAnalysisValue *value;
		rz_list_foreach (op.access, iter, value) {
			if (value->type != RZ_ANALYSIS_VAL_REG) {
				continue;
			}
			mu_assert_notnull(value->reg, cases[i].hex);
			if (value->access & RZ_ANALYSIS_ACC_R) {
				rz_strbuf_appendf(&read, "%s%s", rz_strbuf_is_empty(&read) ? "" : ",", value->reg->name);
			}
			if (value->access & RZ_ANALYSIS_ACC_W) {
				rz_strbuf_appendf(&written, "%s%s", rz_strbuf_is_empty(&written) ? "" : ",", value->reg->name);
			}
		}
		mu_assert_streq(rz_strbuf_get(&read), cases[i].read, cases[i].hex);
		mu_assert_streq(rz_strbuf_get(&written), cases[i].written, cases[i].hex);
		rz_strbuf_fini(&read);
		rz_strbuf_fini(&written);
		rz_analysis_op_fini(&op);
		rz_analysis_free(analysis);
	}
	mu_end;
}

static bool test_x86_access_memory(void) {
	static const struct {
		int bits;
		const char *hex;
		RzAnalysisValueAccess access;
		const char *base;
		const char *segment;
		st64 delta;
		int size;
	} cases[] = {
		{ 64, "890424", RZ_ANALYSIS_ACC_W, "rsp", NULL, 0, 4 }, /* mov dword [rsp], eax */
		{ 64, "830001", RZ_ANALYSIS_ACC_R | RZ_ANALYSIS_ACC_W, "rax", NULL, 0, 4 }, /* add dword [rax], 1 */
		{ 64, "8b0510000000", RZ_ANALYSIS_ACC_R, "rip", NULL, 0x16, 4 }, /* mov eax, dword [rip+0x10] */
		{ 64, "890510000000", RZ_ANALYSIS_ACC_W, "rip", NULL, 0x16, 4 }, /* mov dword [rip+0x10], eax */
		{ 64, "0fb108", RZ_ANALYSIS_ACC_R | RZ_ANALYSIS_ACC_W, "rax", NULL, 0, 4 }, /* cmpxchg dword [rax], ecx */
		{ 64, "50", RZ_ANALYSIS_ACC_W, "rsp", NULL, -8, 8 }, /* push rax */
		{ 64, "6650", RZ_ANALYSIS_ACC_W, "rsp", NULL, -2, 2 }, /* push ax */
		{ 64, "9c", RZ_ANALYSIS_ACC_W, "rsp", NULL, -8, 8 }, /* pushfq */
		{ 64, "e800000000", RZ_ANALYSIS_ACC_W, "rsp", NULL, -8, 8 }, /* call 5 */
		{ 64, "58", RZ_ANALYSIS_ACC_R, "rsp", NULL, 0, 8 }, /* pop rax */
		{ 64, "64890424", RZ_ANALYSIS_ACC_W, "rsp", "fs_base", 0, 4 }, /* mov dword fs:[rsp], eax */
		{ 32, "60", RZ_ANALYSIS_ACC_W, "esp", NULL, -32, 32 }, /* pushad */
		{ 32, "e800000000", RZ_ANALYSIS_ACC_W, "esp", NULL, -4, 4 }, /* call 5 */
		{ 16, "50", RZ_ANALYSIS_ACC_W, "sp", NULL, -2, 2 }, /* push ax */
		{ 16, "e80000", RZ_ANALYSIS_ACC_W, "sp", NULL, -2, 2 }, /* call 3 */
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		RzAnalysis *analysis = x86_analysis(cases[i].bits);
		mu_assert_notnull(analysis, "analysis");
		RzAnalysisOp op = { 0 };
		mu_assert_true(decode(analysis, &op, cases[i].hex, 0), cases[i].hex);
		size_t count = 0;
		RzListIter *iter;
		RzAnalysisValue *value;
		rz_list_foreach (op.access, iter, value) {
			if (value->type != RZ_ANALYSIS_VAL_MEM) {
				continue;
			}
			count++;
			mu_assert_eq(value->access, cases[i].access, cases[i].hex);
			mu_assert_notnull(value->reg, cases[i].hex);
			mu_assert_streq(value->reg->name, cases[i].base, cases[i].hex);
			mu_assert_streq(value->seg ? value->seg->name : NULL, cases[i].segment, cases[i].hex);
			mu_assert_eq(value->delta, cases[i].delta, cases[i].hex);
			mu_assert_eq(value->memref, cases[i].size, cases[i].hex);
		}
		mu_assert_eq(count, 1, cases[i].hex);
		rz_analysis_op_fini(&op);
		rz_analysis_free(analysis);
	}
	mu_end;
}

static bool test_x86_far_target(void) {
	static const struct {
		int bits;
		const char *hex;
		int type;
		ut64 target;
	} cases[] = {
		{ 16, "ea34120080", RZ_ANALYSIS_OP_TYPE_JMP, 0x81234 }, /* jmp far 0x8000:0x1234 */
		{ 16, "9a34120080", RZ_ANALYSIS_OP_TYPE_UCALL, 0x81234 }, /* call far 0x8000:0x1234 */
		{ 32, "ea785634123300", RZ_ANALYSIS_OP_TYPE_JMP, 0x12345678 }, /* jmp far 0x33:0x12345678 */
		{ 32, "9a785634123300", RZ_ANALYSIS_OP_TYPE_UCALL, 0x12345678 }, /* call far 0x33:0x12345678 */
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		RzAnalysis *analysis = x86_analysis(cases[i].bits);
		mu_assert_notnull(analysis, "analysis");
		rz_analysis_set_segment_granularity(analysis, 4);
		RzAnalysisOp op = { 0 };
		mu_assert_true(decode(analysis, &op, cases[i].hex, 0x100), cases[i].hex);
		mu_assert_eq(op.type, cases[i].type, cases[i].hex);
		mu_assert_eq(op.jump, cases[i].target, cases[i].hex);
		rz_analysis_op_fini(&op);
		rz_analysis_free(analysis);
	}
	mu_end;
}

/* Only an immediate is a value, and the address of a memory operand does not depend on it. */
static bool test_x86_pointer_and_value(void) {
	static const struct {
		const char *hex;
		ut64 pointer;
		ut64 value;
	} cases[] = {
		{ "890500000000", 0x1006, UT64_MAX }, /* mov dword [rip], eax */
		{ "890510000000", 0x1016, UT64_MAX }, /* mov dword [rip+0x10], eax */
		{ "c1e803", UT64_MAX, 3 }, /* shr eax, 3 */
		{ "d3e8", UT64_MAX, UT64_MAX }, /* shr eax, cl */
		{ "f30f5808", UT64_MAX, UT64_MAX }, /* addss xmm1, dword [rax] */
	};
	RzAnalysis *analysis = x86_analysis(64);
	mu_assert_notnull(analysis, "analysis");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		RzAnalysisOp op = { 0 };
		mu_assert_true(decode(analysis, &op, cases[i].hex, 0x1000), cases[i].hex);
		mu_assert_eq(op.ptr, cases[i].pointer, cases[i].hex);
		mu_assert_eq(op.val, cases[i].value, cases[i].hex);
		rz_analysis_op_fini(&op);
	}
	rz_analysis_free(analysis);
	mu_end;
}

static bool test_x86_pseudo(void) {
	static const struct {
		const char *text;
		const char *pseudo;
	} cases[] = {
		{ "jz 0x12", "if (!var) goto 0x12" },
		{ "jnz 0x12", "if (var) goto 0x12" },
		{ "jnl 0x12", "if (var >= 0) goto 0x12" },
		{ "jnle 0x12", "if (var > 0) goto 0x12" },
		{ "jnbe 0x12", "if (((unsigned) var) > 0) goto 0x12" },
		{ "setz cl", "cl = e" },
		{ "setnz cl", "cl = ne" },
		{ "cmovz ecx, edx", "if (!var) ecx = edx" },
		{ "fiadd word [ecx]", "st0 = st0 + word [ecx]" },
		{ "fimul word [ecx]", "st0 = st0 * word [ecx]" },
		{ "fidiv word [ecx]", "st0 = st0 / word [ecx]" },
		{ "fsub dword [ecx]", "st0 = st0 - dword [ecx]" },
		{ "fmul st1, st0", "st1 = st1 * st0" },
		{ "imul ecx, edx, 5", "ecx = edx * 5" },
		{ "mul ecx", "eax = eax * ecx" },
		{ "mul dl", "al = al * dl" },
		{ "mul dx", "ax = ax * dx" },
		{ "mul sil", "al = al * sil" },
		{ "mul r8d", "eax = eax * r8d" },
		{ "mul r9", "rax = rax * r9" },
		{ "mul byte [rcx]", "al = al * byte [rcx]" },
	};
	RzParse *parse = rz_parse_new();
	mu_assert_notnull(parse, "parse");
	mu_assert_true(rz_parse_use(parse, "x86.pseudo"), "x86.pseudo");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		char *pseudo = rz_parse_pseudocode(parse, cases[i].text);
		mu_assert_streq_free(pseudo, cases[i].pseudo, cases[i].text);
	}
	rz_parse_free(parse);
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_x86_access_registers);
	mu_run_test(test_x86_access_memory);
	mu_run_test(test_x86_far_target);
	mu_run_test(test_x86_pointer_and_value);
	mu_run_test(test_x86_pseudo);
	return tests_passed != tests_run;
}

mu_main(all_tests)
