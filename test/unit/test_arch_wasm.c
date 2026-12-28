// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include <rz_asm.h>
#include <rz_io.h>
#include <rz_parse.h>
#include "analysis_private.h"
#include "minunit.h"

static int disassemble(RzAsm *a, const ut8 *code, int size, char *text, size_t text_size) {
	// A copy with the exact size, so that reads beyond it are found by ASAN and valgrind.
	ut8 *copy = rz_mem_dup(code, size);
	RzAsmOp op;
	rz_asm_op_init(&op);
	int result = rz_asm_disassemble(a, &op, copy, size);
	rz_str_ncpy(text, rz_strbuf_get(&op.buf_asm), text_size);
	rz_asm_op_fini(&op);
	free(copy);
	return result;
}

static bool test_wasm_truncated(void) {
	static const struct {
		const char *text;
		ut8 code[20];
		int size;
	} instructions[] = {
		{ "i64.eq", { 0x51 }, 1 },
		{ "i64.extend32_s", { 0xc4 }, 1 },
		{ "table.get 128", { 0x25, 0x80, 0x01 }, 3 },
		{ "i64.trunc_sat_f64_u", { 0xfc, 0x07 }, 2 },
		{ "data.drop 128", { 0xfc, 0x09, 0x80, 0x01 }, 4 },
		{ "memory.init 0 128", { 0xfc, 0x08, 0x80, 0x01, 0x00 }, 5 },
		{ "table.copy 1 128", { 0xfc, 0x0e, 0x01, 0x80, 0x01 }, 5 },
		{ "atomic.fence", { 0xfe, 0x03, 0x00 }, 3 },
		{ "get_local 5", { 0x20, 0x05 }, 2 },
		{ "call 128", { 0x10, 0x80, 0x01 }, 3 },
		{ "call_indirect 1 0", { 0x11, 0x01, 0x00 }, 3 },
		{ "i32.load 2 128", { 0x28, 0x02, 0x80, 0x01 }, 4 },
		{ "f32.const 1.000000", { 0x43, 0x00, 0x00, 0x80, 0x3f }, 5 },
		{ "f64.const 1.000000", { 0x44, 0, 0, 0, 0, 0, 0, 0xf0, 0x3f }, 9 },
		{ "brtable 1 2 3", { 0x0e, 0x01, 0x02, 0x03 }, 4 },
		{ "i32.atomic.load8_u 0 4", { 0xfe, 0x12, 0x00, 0x04 }, 4 },
		{ "i64.atomic.rmw.cmpxchg 3 4", { 0xfe, 0x49, 0x03, 0x04 }, 4 },
		{ "v128.const 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f",
			{ 0xfd, 0x0c, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 }, 18 },
		{ "i8x16.extract_lane_s 3", { 0xfd, 0x15, 0x03 }, 3 },
		{ "v128.load o:4 a:2^3", { 0xfd, 0x00, 0x03, 0x04 }, 4 },
		{ "v128.store8_lane o:128 a:2^0 7", { 0xfd, 0x58, 0x00, 0x80, 0x01, 0x07 }, 6 },
		{ "i32x4.relaxed_dot_i8x16_i7x16_add_s", { 0xfd, 0x93, 0x02 }, 3 },
	};
	RzAsm *a = rz_asm_new();
	mu_assert_notnull(a, "asm");
	mu_assert_true(rz_asm_use(a, "wasm"), "wasm");
	char text[128];
	for (size_t i = 0; i < RZ_ARRAY_SIZE(instructions); i++) {
		int size = disassemble(a, instructions[i].code, instructions[i].size, text, sizeof(text));
		mu_assert_streq(text, instructions[i].text, "complete instruction");
		mu_assert_eq(size, instructions[i].size, "size of the complete instruction");
		for (int length = 1; length < instructions[i].size; length++) {
			disassemble(a, instructions[i].code, length, text, sizeof(text));
			mu_assert_streq(text, "invalid", "truncated instruction");
		}
	}
	rz_asm_free(a);
	mu_end;
}

static bool test_wasm_assemble(void) {
	RzAsm *a = rz_asm_new();
	mu_assert_notnull(a, "asm");
	mu_assert_true(rz_asm_use(a, "wasm"), "wasm");
	RzAsmOp op;
	rz_asm_op_init(&op);
	mu_assert_eq(rz_asm_assemble(a, &op, "i32.add"), 1, "size");
	size_t length = 0;
	const ut8 *bytes = rz_strbuf_getbin(&op.buf, &length);
	mu_assert_eq(length, 1, "length of the bytes");
	mu_assert_eq(bytes[0], 0x6a, "opcode");
	rz_asm_op_fini(&op);
	rz_asm_free(a);
	mu_end;
}

static bool test_wasm_without_core(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "analysis");
	mu_assert_true(rz_analysis_use(analysis, "wasm"), "wasm");
	static const ut8 call[] = { 0x10, 0x01 };
	RzAnalysisOp op;
	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0, call, sizeof(call), RZ_ANALYSIS_OP_MASK_BASIC), 2, "size of call");
	mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_CALL, "type of call");
	mu_assert_eq(op.jump, UT64_MAX, "the function is unknown without core");
	mu_assert_eq(op.fail, 2, "address after the call");
	rz_analysis_op_fini(&op);

	static const ut8 branch[] = { 0x0d, 0x00, 0x0b };
	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0x10, branch, sizeof(branch), RZ_ANALYSIS_OP_MASK_BASIC), 2, "size of br_if");
	mu_assert_eq(op.jump, UT64_MAX, "the end of the block is unknown without IO");
	rz_analysis_op_fini(&op);

	RzParse *parse = rz_parse_new();
	mu_assert_notnull(parse, "parse");
	mu_assert_true(rz_parse_use(parse, "wasm.pseudo"), "wasm.pseudo");
	parse->analb.analysis = analysis;
	char data[] = "call 1";
	char text[32] = { 0 };
	mu_assert_false(parse->cur->subvar(parse, NULL, NULL, data, text, sizeof(text)), "the name is unknown without core");
	rz_parse_free(parse);
	rz_analysis_free(analysis);
	mu_end;
}

static char *functions(void *core, const char *format, ...) {
	return rz_str_dup("0x00000040\n");
}

static void console(void *core) {
}

static bool test_wasm_targets(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "analysis");
	mu_assert_true(rz_analysis_use(analysis, "wasm"), "wasm");
	RzIO *io = rz_io_new();
	mu_assert_notnull(io, "io");
	rz_io_bind(io, &analysis->iob);
	mu_assert_notnull(rz_io_open_at(io, "malloc://64", RZ_PERM_RW, 0644, 0, NULL), "memory");
	analysis->coreb.cmdstrf = functions;
	analysis->coreb.consPush = console;
	analysis->coreb.consPop = console;

	static const ut8 call[] = { 0x10, 0x01 };
	RzAnalysisOp op;
	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0x20, call, sizeof(call), RZ_ANALYSIS_OP_MASK_BASIC), 2, "size of call");
	mu_assert_eq(op.jump, 0x40, "function of a call at the end of the input");
	rz_analysis_op_fini(&op);

	static const ut8 branch[] = { 0x0c, 0x00, 0x01, 0x41, 0x05, 0x0b };
	mu_assert_true(rz_io_write_at(io, 0, branch, sizeof(branch)), "write");
	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0, branch, sizeof(branch), RZ_ANALYSIS_OP_MASK_BASIC), 2, "size of br");
	mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_JMP, "type of br");
	mu_assert_eq(op.jump, 5, "end of the block");
	rz_analysis_op_fini(&op);
	rz_analysis_free(analysis);
	rz_io_free(io);
	mu_end;
}

static bool all_tests(void) {
	mu_run_test(test_wasm_truncated);
	mu_run_test(test_wasm_assemble);
	mu_run_test(test_wasm_without_core);
	mu_run_test(test_wasm_targets);
	return tests_passed != tests_run;
}

mu_main(all_tests)
