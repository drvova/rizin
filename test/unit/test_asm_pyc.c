// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include <rz_asm.h>
#include <rz_bin.h>
#include <rz_io.h>
#include "minunit.h"

#define CODE_START 0x2a

/**
 * A file of Python 3.12 which loads (), ((1, 2), ("x", (3,))), {4: 5} and
 * slice("start", "stop", None), and uses COMPARE_OP with 0x00 ... 0x50 and 0xf0.
 * Each COMPARE_OP has a CACHE behind it.
 */
static const ut8 python_312[] = {
	0xcb, 0x0d, 0x0d, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x63, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x73, 0x24, 0x00, 0x00, 0x00, 0x64, 0x00, 0x64, 0x01, 0x64, 0x02,
	0x64, 0x03, 0x6b, 0x00, 0x00, 0x00, 0x6b, 0x10, 0x00, 0x00, 0x6b, 0x20,
	0x00, 0x00, 0x6b, 0x30, 0x00, 0x00, 0x6b, 0x40, 0x00, 0x00, 0x6b, 0x50,
	0x00, 0x00, 0x6b, 0xf0, 0x00, 0x00, 0x28, 0x04, 0x00, 0x00, 0x00, 0x28,
	0x00, 0x00, 0x00, 0x00, 0x28, 0x02, 0x00, 0x00, 0x00, 0x28, 0x02, 0x00,
	0x00, 0x00, 0x69, 0x01, 0x00, 0x00, 0x00, 0x69, 0x02, 0x00, 0x00, 0x00,
	0x28, 0x02, 0x00, 0x00, 0x00, 0x75, 0x01, 0x00, 0x00, 0x00, 0x78, 0x28,
	0x01, 0x00, 0x00, 0x00, 0x69, 0x03, 0x00, 0x00, 0x00, 0x7b, 0x69, 0x04,
	0x00, 0x00, 0x00, 0x69, 0x05, 0x00, 0x00, 0x00, 0x30, 0x3a, 0x75, 0x05,
	0x00, 0x00, 0x00, 0x73, 0x74, 0x61, 0x72, 0x74, 0x75, 0x04, 0x00, 0x00,
	0x00, 0x73, 0x74, 0x6f, 0x70, 0x4e, 0x28, 0x03, 0x00, 0x00, 0x00, 0x75,
	0x01, 0x00, 0x00, 0x00, 0x78, 0x75, 0x01, 0x00, 0x00, 0x00, 0x79, 0x75,
	0x01, 0x00, 0x00, 0x00, 0x7a, 0x28, 0x00, 0x00, 0x00, 0x00, 0x73, 0x00,
	0x00, 0x00, 0x00, 0x75, 0x04, 0x00, 0x00, 0x00, 0x74, 0x2e, 0x70, 0x79,
	0x75, 0x08, 0x00, 0x00, 0x00, 0x3c, 0x6d, 0x6f, 0x64, 0x75, 0x6c, 0x65,
	0x3e, 0x75, 0x08, 0x00, 0x00, 0x00, 0x3c, 0x6d, 0x6f, 0x64, 0x75, 0x6c,
	0x65, 0x3e, 0x01, 0x00, 0x00, 0x00, 0x73, 0x00, 0x00, 0x00, 0x00, 0x73,
	0x00, 0x00, 0x00, 0x00
};

static const char *const expected[] = {
	"LOAD_CONST            ()",
	"LOAD_CONST            ((1,2),(x,(3)))",
	"LOAD_CONST            (4,5)",
	"LOAD_CONST            (start,stop,None)",
	"COMPARE_OP            <",
	"CACHE",
	"COMPARE_OP            <=",
	"CACHE",
	"COMPARE_OP            ==",
	"CACHE",
	"COMPARE_OP            !=",
	"CACHE",
	"COMPARE_OP            >",
	"CACHE",
	"COMPARE_OP            >=",
	"CACHE",
	"COMPARE_OP",
};

static bool test_asm_pyc_arguments(void) {
	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	RzBuffer *buf = rz_buf_new_with_bytes(python_312, sizeof(python_312));
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.pluginname = "pyc";
	opt.filename = "test";
	mu_assert_notnull(rz_bin_open_buf(bin, buf, &opt), "open the file");
	rz_buf_free(buf);

	RzAsm *rz_asm = rz_asm_new();
	rz_bin_bind(bin, (RzBinBind *)rz_asm_get_bin_bind(rz_asm));
	mu_assert_true(rz_asm_use(rz_asm, "pyc"), "use the plugin");
	rz_asm_set_bits(rz_asm, 8);
	rz_asm_set_cpu(rz_asm, "v3.12.0");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(expected); i++) {
		const ut64 pc = CODE_START + 2 * i;
		rz_asm_set_pc(rz_asm, pc);
		// a copy on the heap, so that reads behind the instruction are found
		ut8 *code = rz_mem_dup(python_312 + pc, 2);
		RzAsmOp op = { 0 };
		mu_assert_eq(rz_asm_disassemble(rz_asm, &op, code, 2), 2, "size of the instruction");
		mu_assert_streq(rz_asm_op_get_asm(&op), expected[i], "text of the instruction");
		rz_asm_op_fini(&op);
		if (rz_str_startswith(expected[i], "LOAD") || rz_str_startswith(expected[i], "COMPARE")) {
			ut8 *opcode = rz_mem_dup(code, 1);
			mu_assert_true(rz_asm_disassemble(rz_asm, &op, opcode, 1) < 2, "instruction without its argument");
			rz_asm_op_fini(&op);
			free(opcode);
		}
		free(code);
	}
	rz_asm_free(rz_asm);
	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

#define CODE_SIZE 0x1000
#define PC        (CODE_START + 0x40)

static void add_string(RzBuffer *buf, const char *text, size_t size) {
	ut8 head[5] = { 's' };
	rz_write_le32(head + 1, size);
	rz_buf_append_bytes(buf, head, sizeof(head));
	rz_buf_append_bytes(buf, (const ut8 *)text, size);
}

static void add_tuple(RzBuffer *buf, const char *const *names, size_t count) {
	const ut8 head[2] = { ')', count };
	rz_buf_append_bytes(buf, head, sizeof(head));
	for (size_t i = 0; i < count; i++) {
		add_string(buf, names[i], strlen(names[i]));
	}
}

/**
 * \brief Opens a file with the code object of a function, whose code is empty
 *
 * Python 3.12 has one list of all variables, 3.8 has one for each kind.
 * The version of the instructions is the CPU, it does not depend on the file.
 */
static RzBin *open_function(bool is_312) {
	static const char *const consts[] = { "k0", "k1" };
	static const char *const names[] = { "n0", "n1", "n2" };
	static const char *const locals[] = { "v0", "v1", "v2", "c0", "f0", "f1" };
	static const char code[CODE_SIZE] = { 0 };
	const ut8 zero[24] = { 0 };
	RzBuffer *buf = rz_buf_new_empty(0);
	rz_buf_append_bytes(buf, (const ut8 *)(is_312 ? "\xcb\x0d\x0d\x0a" : "\x55\x0d\x0d\x0a"), 4);
	rz_buf_append_bytes(buf, zero, 12);
	rz_buf_append_bytes(buf, (const ut8 *)"c", 1);
	rz_buf_append_bytes(buf, zero, is_312 ? 20 : 24);
	add_string(buf, code, sizeof(code));
	add_tuple(buf, consts, RZ_ARRAY_SIZE(consts));
	add_tuple(buf, names, RZ_ARRAY_SIZE(names));
	if (is_312) {
		add_tuple(buf, locals, RZ_ARRAY_SIZE(locals));
		add_string(buf, "\x20\x60\x20\x40\x80\x80", RZ_ARRAY_SIZE(locals));
	} else {
		add_tuple(buf, locals, 3);
		add_tuple(buf, locals + 4, 2);
		add_tuple(buf, locals + 3, 1);
	}
	add_string(buf, "t.py", 4);
	add_string(buf, "f", 1);
	if (is_312) {
		add_string(buf, "f", 1);
	}
	rz_buf_append_bytes(buf, zero, 4);
	add_string(buf, "", 0);
	if (is_312) {
		add_string(buf, "", 0);
	}

	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.pluginname = "pyc";
	opt.filename = "test";
	RzBinFile *file = rz_bin_open_buf(bin, buf, &opt);
	rz_buf_free(buf);
	mu_assert_notnull(file, "open the file");
	return bin;
}

static void close_function(RzBin *bin) {
	RzIO *io = bin->iob.io;
	rz_bin_free(bin);
	rz_io_free(io);
}

typedef struct {
	const char *cpu;
	ut8 code[2];
	const char *text;
	ut32 type;
	ut64 jump; ///< relative to PC, 0 if there is none
	ut64 fail;
} Instruction;

#define UNK  RZ_ANALYSIS_OP_TYPE_UNK
#define ILL  RZ_ANALYSIS_OP_TYPE_ILL
#define CJMP RZ_ANALYSIS_OP_TYPE_CJMP
#define JMP  RZ_ANALYSIS_OP_TYPE_JMP

/// Function with separate lists of the variables, before Python 3.11
static const Instruction instructions_38[] = {
	{ "v3.8.0", { 136, 0 }, "LOAD_DEREF            c0", UNK },
	{ "v3.8.0", { 136, 1 }, "LOAD_DEREF            f0", UNK },
	{ "v3.8.0", { 136, 2 }, "LOAD_DEREF            f1", UNK },
	{ "v3.8.0", { 136, 3 }, "LOAD_DEREF            3", UNK },
	{ "v3.8.0", { 132, 0 }, "MAKE_FUNCTION", UNK },
	{ "v3.8.0", { 132, 8 }, "MAKE_FUNCTION         closure", UNK },
	{ "v3.8.0", { 132, 5 }, "MAKE_FUNCTION         default, annotation", UNK },
	{ "v3.8.0", { 155, 2 }, "FORMAT_VALUE          !r", UNK },
	{ "v3.8.0", { 155, 6 }, "FORMAT_VALUE          !r", UNK },
	{ "v3.8.0", { 158, 2 }, "BUILD_TUPLE_UNPACK_WITH_CALL 2", RZ_ANALYSIS_OP_TYPE_NEW },
	{ "v3.9.0", { 158, 2 }, "<158>", ILL },
	{ "v3.9.0a4", { 82, 0 }, "LIST_TO_TUPLE", UNK },
	{ "v3.9.1rc1", { 162, 1 }, "LIST_EXTEND", UNK },
	// absolute targets count from the start of the code, which is at 0x2e in this file
	{ "v3.9.2rc1", { 121, 2 }, "JUMP_IF_NOT_EXC_MATCH 2", CJMP, -0x3a, 2 },
	{ "v3.10.0b1", { 121, 2 }, "JUMP_IF_NOT_EXC_MATCH 2", CJMP, -0x38, 2 },
	{ "v3.10.0", { 34, 0 }, "COPY_DICT_WITHOUT_KEYS", UNK },
	{ "v3.10.0", { 99, 2 }, "ROT_N", UNK },
	{ "v3.10.0", { 129, 0 }, "GEN_START", UNK },
};

/// Function with one list of the variables, since Python 3.11
static const Instruction instructions_312[] = {
	{ "v3.11.0", { 116, 2 }, "LOAD_GLOBAL           n1", UNK },
	{ "v3.11.0", { 116, 5 }, "LOAD_GLOBAL           n2", UNK },
	{ "v3.11.0", { 106, 1 }, "LOAD_ATTR             n1", UNK },
	{ "v3.11.0", { 135, 1 }, "MAKE_CELL             v1", RZ_ANALYSIS_OP_TYPE_NEW },
	{ "v3.11.0", { 136, 3 }, "LOAD_CLOSURE          c0", UNK },
	{ "v3.11.0", { 137, 4 }, "LOAD_DEREF            f0", UNK },
	{ "v3.11.0", { 138, 5 }, "STORE_DEREF           f1", UNK },
	{ "v3.11.0", { 139, 6 }, "DELETE_DEREF          6", UNK },
	{ "v3.11.0", { 124, 4 }, "LOAD_FAST             f0", UNK },
	{ "v3.11.0", { 131, 0 }, "GET_AWAITABLE", UNK },
	{ "v3.11.0", { 86, 0 }, "YIELD_VALUE", UNK },
	{ "v3.11.0", { 172, 1 }, "KW_NAMES              'k1'", UNK },
	{ "v3.11.0", { 123, 3 }, "SEND                  3", CJMP, 8, 2 },
	{ "v3.11.0", { 176, 3 }, "POP_JUMP_BACKWARD_IF_TRUE 3", CJMP, -4, 2 },
	{ "v3.12.0", { 3, 0 }, "INTERPRETER_EXIT", UNK },
	{ "v3.12.0", { 6, 0 }, "<6>", ILL },
	{ "v3.12.0", { 106, 5 }, "LOAD_ATTR             n2", UNK },
	{ "v3.12.0", { 141, 5 }, "LOAD_SUPER_ATTR       n1", UNK },
	{ "v3.12.0", { 114, 3 }, "POP_JUMP_IF_FALSE     3", CJMP, 8, 2 },
	{ "v3.12.0", { 123, 3 }, "SEND                  3", CJMP, 10, 2 },
	{ "v3.12.0", { 93, 3 }, "FOR_ITER              3", CJMP, 2, 10 },
	{ "v3.12.0", { 140, 3 }, "JUMP_BACKWARD         3", JMP, -4, 2 },
	{ "v3.12.0", { 121, 1 }, "RETURN_CONST          'k1'", RZ_ANALYSIS_OP_TYPE_RET },
	{ "v3.12.0", { 143, 2 }, "LOAD_FAST_AND_CLEAR   v2", UNK },
	{ "v3.12.0", { 150, 1 }, "YIELD_VALUE           1", UNK },
	{ "v3.12.0", { 173, 3 }, "CALL_INTRINSIC_1      3", RZ_ANALYSIS_OP_TYPE_UCALL },
	{ "v3.12.0", { 175, 1 }, "LOAD_FROM_DICT_OR_GLOBALS n1", UNK },
	{ "v3.12.0", { 176, 4 }, "LOAD_FROM_DICT_OR_DEREF f0", UNK },
	{ "v3.13.0", { 26, 0 }, "MAKE_FUNCTION", UNK },
	{ "v3.13.0", { 58, 0x48 }, "COMPARE_OP            ==", RZ_ANALYSIS_OP_TYPE_CMP },
	{ "v3.13.0", { 72, 3 }, "FOR_ITER              3", CJMP, 2, 10 },
	{ "v3.13.0", { 77, 3 }, "JUMP_BACKWARD         3", JMP, -2, 2 },
	{ "v3.13.0", { 78, 3 }, "JUMP_BACKWARD_NO_INTERRUPT 3", JMP, -4, 2 },
	{ "v3.13.0", { 88, 0x12 }, "LOAD_FAST_LOAD_FAST   v1, v2", UNK },
	{ "v3.13.0", { 97, 3 }, "POP_JUMP_IF_FALSE     3", CJMP, 10, 2 },
	{ "v3.13.0", { 103, 0 }, "RETURN_CONST          'k0'", RZ_ANALYSIS_OP_TYPE_RET },
	{ "v3.13.0", { 111, 0x04 }, "STORE_FAST_LOAD_FAST  v0, f0", UNK },
	{ "v3.14.0", { 71, 1 }, "GET_AWAITABLE", UNK },
	{ "v3.14.0", { 81, 0 }, "LOAD_COMMON_CONSTANT", UNK },
	{ "v3.14.0", { 97, 3 }, "MAKE_CELL             c0", RZ_ANALYSIS_OP_TYPE_NEW },
	{ "v3.14.0", { 100, 3 }, "POP_JUMP_IF_FALSE     3", CJMP, 10, 2 },
	{ "v3.14.0", { 106, 3 }, "SEND                  3", CJMP, 10, 2 },
	{ "v3.14.0", { 237, 3 }, "INSTRUMENTED_FOR_ITER 3", CJMP, 2, 10 },
	{ "v3.14.0", { 242, 3 }, "INSTRUMENTED_POP_JUMP_IF_FALSE 3", CJMP, 10, 2 },
	{ "v3.14.0", { 253, 3 }, "INSTRUMENTED_JUMP_BACKWARD 3", JMP, -2, 2 },
};

static bool check_instructions(bool is_312, const Instruction *instructions, size_t count) {
	RzBin *bin = open_function(is_312);
	RzAsm *rz_asm = rz_asm_new();
	rz_bin_bind(bin, (RzBinBind *)rz_asm_get_bin_bind(rz_asm));
	mu_assert_true(rz_asm_use(rz_asm, "pyc"), "use the disassembler");
	rz_asm_set_bits(rz_asm, 8);
	rz_asm_set_pc(rz_asm, PC);
	RzAnalysis *analysis = rz_analysis_new(NULL);
	rz_bin_bind(bin, rz_analysis_get_bin_bind(analysis));
	mu_assert_true(rz_analysis_use(analysis, "pyc"), "use the analysis");
	rz_analysis_set_bits(analysis, 8);
	for (size_t i = 0; i < count; i++) {
		const Instruction *x = &instructions[i];
		rz_asm_set_cpu(rz_asm, x->cpu);
		RzAsmOp op = { 0 };
		mu_assert_eq(rz_asm_disassemble(rz_asm, &op, x->code, 2), 2, x->text);
		mu_assert_streq(rz_asm_op_get_asm(&op), x->text, x->cpu);
		rz_asm_op_fini(&op);

		rz_analysis_set_cpu(analysis, x->cpu);
		RzAnalysisOp aop = { 0 };
		rz_analysis_op_init(&aop);
		mu_assert_eq(rz_analysis_op(analysis, &aop, PC, x->code, 2, RZ_ANALYSIS_OP_MASK_BASIC), 2, x->text);
		mu_assert_eq(aop.type, x->type, x->text);
		if (x->jump) {
			mu_assert_eq(aop.jump, PC + x->jump, x->text);
			mu_assert_eq(aop.fail, PC + x->fail, x->text);
		}
		mu_assert_eq(aop.eob, x->type == RZ_ANALYSIS_OP_TYPE_RET, x->text);
		rz_analysis_op_fini(&aop);
	}
	rz_analysis_free(analysis);
	rz_asm_free(rz_asm);
	close_function(bin);
	mu_end;
}

static bool test_pyc_instructions(void) {
	return check_instructions(false, instructions_38, RZ_ARRAY_SIZE(instructions_38));
}

static bool test_pyc_instructions_localsplus(void) {
	return check_instructions(true, instructions_312, RZ_ARRAY_SIZE(instructions_312));
}

/// The instructions of old versions have 1 or 3 bytes
static bool test_pyc_instructions_16_bits(void) {
	static const struct {
		const char *cpu;
		ut8 code;
		const char *text;
		int size;
		ut32 type;
	} old[] = {
		{ "1.0.1", 84, "LOAD_GLOBALS", 1, UNK },
		{ "1.0.1", 85, "EXEC_STMT", 1, UNK },
		{ "1.4", 109, "ACCESS_MODE", 3, UNK }, // there is no name with the index 3
		{ "1.5a1", 109, "<109>", 3, ILL },
		{ "1.5a1", 114, "FOR_LOOP              3", 3, CJMP },
		{ "2.7a2+", 18, "<18>", 1, ILL },
		{ "2.7a2+", 103, "BUILD_LIST            3", 3, RZ_ANALYSIS_OP_TYPE_NEW },
		{ "3.0a5+", 146, "<146>", 3, ILL },
		{ "3.1a0", 144, "<144>", 3, ILL },
		{ "3.2a2+", 0, "STOP_CODE", 1, RZ_ANALYSIS_OP_TYPE_TRAP },
	};
	const ut8 arg[2] = { 3, 0 };
	RzBin *bin = open_function(false);
	RzAsm *rz_asm = rz_asm_new();
	rz_bin_bind(bin, (RzBinBind *)rz_asm_get_bin_bind(rz_asm));
	mu_assert_true(rz_asm_use(rz_asm, "pyc"), "use the disassembler");
	rz_asm_set_bits(rz_asm, 16);
	rz_asm_set_pc(rz_asm, PC);
	RzAnalysis *analysis = rz_analysis_new(NULL);
	rz_bin_bind(bin, rz_analysis_get_bin_bind(analysis));
	mu_assert_true(rz_analysis_use(analysis, "pyc"), "use the analysis");
	rz_analysis_set_bits(analysis, 16);
	for (size_t i = 0; i < RZ_ARRAY_SIZE(old); i++) {
		const ut8 code[3] = { old[i].code, arg[0], arg[1] };
		rz_asm_set_cpu(rz_asm, old[i].cpu);
		RzAsmOp op = { 0 };
		mu_assert_eq(rz_asm_disassemble(rz_asm, &op, code, 3), old[i].size, old[i].text);
		mu_assert_streq(rz_asm_op_get_asm(&op), old[i].text, old[i].cpu);
		rz_asm_op_fini(&op);

		rz_analysis_set_cpu(analysis, old[i].cpu);
		RzAnalysisOp aop = { 0 };
		rz_analysis_op_init(&aop);
		mu_assert_eq(rz_analysis_op(analysis, &aop, PC, code, 3, RZ_ANALYSIS_OP_MASK_BASIC), old[i].size, old[i].text);
		mu_assert_eq(aop.type, old[i].type, old[i].text);
		if (code[0] == 103) {
			mu_assert_eq(aop.stackptr, -2, "BUILD_LIST replaces its items by the list");
		}
		if (aop.type == CJMP) {
			mu_assert_eq(aop.jump, PC + 3, "FOR_LOOP continues with the loop");
			mu_assert_eq(aop.fail, PC + 6, "FOR_LOOP leaves the loop");
		}
		rz_analysis_op_fini(&aop);
	}

	// the size of the instructions changes together with the bits, the version is the same
	const ut8 nop[1] = { 9 };
	RzAsmOp op = { 0 };
	mu_assert_eq(rz_asm_disassemble(rz_asm, &op, nop, 1), 1, "16 bits, without an argument");
	rz_asm_op_fini(&op);
	rz_asm_set_bits(rz_asm, 8);
	const ut8 load[2] = { 100, 1 };
	mu_assert_eq(rz_asm_disassemble(rz_asm, &op, load, 2), 2, "8 bits, with an argument");
	mu_assert_streq(rz_asm_op_get_asm(&op), "LOAD_CONST            'k1'", "8 bits, with an argument");
	rz_asm_op_fini(&op);
	mu_assert_true(rz_asm_disassemble(rz_asm, &op, nop, 1) < 2, "cut off instruction");
	rz_asm_op_fini(&op);

	rz_analysis_free(analysis);
	rz_asm_free(rz_asm);
	close_function(bin);
	mu_end;
}

#define FUNCTION_START 0x2e ///< of the code in the file of open_function(false)

static size_t bytes_read;
static ut8 long_code[CODE_SIZE];

static bool read_long_code(RzIO *io, ut64 addr, ut8 *buf, size_t len) {
	mu_assert_true(addr >= FUNCTION_START && addr + len <= FUNCTION_START + sizeof(long_code), "read inside of the code");
	memcpy(buf, long_code + addr - FUNCTION_START, len);
	bytes_read += len;
	return true;
}

/// EXTENDED_ARG is only a prefix if it is an instruction itself, and not in the argument of another one
static bool test_pyc_extended_arg_16_bits(void) {
	const ut8 jump[3] = { 110, 2, 0 };
	RzBin *bin = open_function(false);
	bin->iob.read_at = read_long_code;
	RzAsm *rz_asm = rz_asm_new();
	rz_bin_bind(bin, (RzBinBind *)rz_asm_get_bin_bind(rz_asm));
	mu_assert_true(rz_asm_use(rz_asm, "pyc"), "use the disassembler");
	rz_asm_set_bits(rz_asm, 16);
	rz_asm_set_cpu(rz_asm, "2.7a2+");

	// the arguments are no instructions with an argument, so that the start of the prefix is found nearby
	for (size_t i = 0; i < sizeof(long_code); i++) {
		long_code[i] = i % 3 ? i % 3 == 1 : 0x91;
	}
	bytes_read = 0;
	rz_asm_set_pc(rz_asm, FUNCTION_START + 0xc00);
	RzAsmOp op = { 0 };
	mu_assert_eq(rz_asm_disassemble(rz_asm, &op, jump, 3), 3, "size behind a prefix");
	mu_assert_streq(rz_asm_op_get_asm(&op), "JUMP_FORWARD          65538", "text behind a prefix");
	rz_asm_op_fini(&op);
	mu_assert_true(bytes_read < 0x200, "do not read the code from the start for each instruction");

	// here only the start of the code tells which bytes are instructions
	memset(long_code, 0x91, sizeof(long_code));
	long_code[0] = 9; // NOP
	static const char *const expected_text[] = {
		"JUMP_FORWARD          2",
		"JUMP_FORWARD          2442199042",
		"JUMP_FORWARD          2",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(expected_text); i++) {
		rz_asm_set_pc(rz_asm, FUNCTION_START + 0xc00 + i);
		mu_assert_eq(rz_asm_disassemble(rz_asm, &op, jump, 3), 3, "size between ambiguous bytes");
		mu_assert_streq(rz_asm_op_get_asm(&op), expected_text[i], "text between ambiguous bytes");
		rz_asm_op_fini(&op);
	}
	rz_asm_free(rz_asm);
	close_function(bin);
	mu_end;
}

/// The analysis can be used without a file
static bool test_pyc_analysis_without_file(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_true(rz_analysis_use(analysis, "pyc"), "use the analysis");
	rz_analysis_set_bits(analysis, 8);
	rz_analysis_set_cpu(analysis, "v3.12.0");
	const ut8 code[2] = { 9, 0 };
	RzAnalysisOp op = { 0 };
	rz_analysis_op_init(&op);
	mu_assert_true(rz_analysis_op(analysis, &op, PC, code, 2, RZ_ANALYSIS_OP_MASK_BASIC) <= 0, "no function");
	rz_analysis_op_fini(&op);
	rz_analysis_free(analysis);
	mu_end;
}

static bool all_tests(void) {
	mu_run_test(test_asm_pyc_arguments);
	mu_run_test(test_pyc_instructions);
	mu_run_test(test_pyc_instructions_localsplus);
	mu_run_test(test_pyc_instructions_16_bits);
	mu_run_test(test_pyc_extended_arg_16_bits);
	mu_run_test(test_pyc_analysis_without_file);
	return tests_passed != tests_run;
}

mu_main(all_tests)
