// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include <rz_cons.h>
#include <rz_io.h>
#include "minunit.h"

/* An architecture with registers of all widths, which decodes every
 * instruction to 64 bytes. */

static char *esil_reg_profile(RzAnalysis *analysis) {
	return rz_str_dup(
		"=PC	pc\n"
		"=SP	sp\n"
		"=BP	bp\n"
		"gpr	pc	.64	0	0\n"
		"gpr	sp	.64	8	0\n"
		"gpr	bp	.64	16	0\n"
		"gpr	r64	.64	24	0\n"
		"gpr	r32	.32	32	0\n"
		"gpr	r16	.16	40	0\n"
		"gpr	r8	.8	48	0\n"
		"gpr	r24	.24	56	0\n"
		"gpr	flag	.1	.512	0\n"
		"fpu	q0	.128	72	16\n"
		"fpu	q0l	.64	72	0\n"
		"fpu	q0h	.64	80	0\n"
		"fpu	w128	.128	88	0\n");
}

static char *esil_reg_profile_no_pc(RzAnalysis *analysis) {
	return rz_str_dup("gpr	r64	.64	0	0\n");
}

static int esil_wide_op(RzAnalysis *analysis, RzAnalysisOp *op, ut64 addr, const ut8 *data, int len, RzAnalysisOpMask mask) {
	op->size = 64;
	op->mnemonic = rz_str_dup("wide");
	op->il_op = rz_il_op_new_nop();
	return op->size;
}

static RzAnalysisILConfig *esil_il_config(RzAnalysis *analysis) {
	return rz_analysis_il_config_new(64, false, 64);
}

static RzAnalysisPlugin esil_plugin = {
	.name = "test_esil",
	.arch = "test_esil",
	.op = esil_wide_op,
	.get_reg_profile = esil_reg_profile,
	.il_config = esil_il_config,
};

static RzAnalysisPlugin esil_plugin_no_pc = {
	.name = "test_esil_no_pc",
	.arch = "test_esil_no_pc",
	.get_reg_profile = esil_reg_profile_no_pc,
};

typedef struct {
	RzAnalysis *analysis;
	RzReg *reg;
	RzIO *io;
	RzEsilConfig config;
	RzAnalysisEsil *esil;
} EsilTest;

static void esil_test_init(EsilTest *t, RzAnalysisPlugin *plugin) {
	memset(t, 0, sizeof(*t));
	t->analysis = rz_analysis_new(NULL);
	rz_analysis_plugin_add(t->analysis, plugin);
	rz_analysis_use(t->analysis, plugin->name);
	rz_analysis_set_bits(t->analysis, 64);
	t->reg = rz_analysis_get_reg(t->analysis);
	t->io = rz_io_new();
	rz_io_open_at(t->io, "malloc://0x1000", RZ_PERM_RWX, 0644, 0, NULL);
	rz_io_bind(t->io, rz_analysis_get_io_bind(t->analysis));
	rz_esil_config_init(&t->config);
	t->config.stack_addr = 0x800;
	t->config.stack_size = 0x100;
}

static void esil_test_setup(EsilTest *t) {
	t->esil = rz_analysis_esil_new(&t->config);
	rz_analysis_esil_setup(t->esil, t->analysis, NULL);
}

static void esil_test_new(EsilTest *t) {
	esil_test_init(t, &esil_plugin);
	esil_test_setup(t);
}

static void esil_test_fini(EsilTest *t) {
	rz_analysis_esil_free(t->esil);
	rz_analysis_free(t->analysis);
	rz_io_free(t->io);
}

/* Evaluates the expression and pops the only number which it leaves. */
static ut64 esil_eval(EsilTest *t, const char *expression) {
	ut64 value = 0;
	bool parsed = rz_analysis_esil_parse(t->esil, expression);
	char *top = rz_analysis_esil_pop(t->esil);
	if (!parsed || !top || t->esil->stackptr) {
		printf("%s: parsed %d, top %s, depth %d\n", expression, parsed, top ? top : "none", t->esil->stackptr);
		value = 0xbadbadbad;
	} else {
		rz_analysis_esil_get_parm(t->esil, top, &value);
	}
	free(top);
	rz_analysis_esil_stack_free(t->esil);
	return value;
}

static ut64 esil_shift(EsilTest *t, const char *expression, const char *reg, ut64 value) {
	rz_reg_setv(t->reg, reg, value);
	rz_analysis_esil_parse(t->esil, expression);
	rz_analysis_esil_stack_free(t->esil);
	return rz_reg_getv(t->reg, reg);
}

static bool test_esil_sign_extension(void) {
	EsilTest t;
	esil_test_new(&t);
	mu_assert_eq(esil_eval(&t, "8,0x81,~"), 0xffffffffffffff81, "8 bits");
	mu_assert_eq(esil_eval(&t, "64,0x8000000000000001,~"), 0x8000000000000001, "64 bits");
	mu_assert_eq(esil_eval(&t, "65,0x8000000000000001,~"), 0x8000000000000001, "more than 64 bits");
	mu_assert_eq(esil_eval(&t, "0,0x81,~"), 0, "no bits");
	esil_test_fini(&t);
	mu_end;
}

static bool test_esil_carry_of_first_bit(void) {
	EsilTest t;
	esil_test_new(&t);
	rz_reg_setv(t.reg, "r32", 1);
	mu_assert_eq(esil_eval(&t, "1,r32,+=,0,$c"), 1, "1 + 1 has a carry from bit 0");
	rz_reg_setv(t.reg, "r32", 2);
	mu_assert_eq(esil_eval(&t, "1,r32,-=,1,$b"), 1, "2 - 1 has a borrow from bit 1");
	rz_reg_setv(t.reg, "r32", 1);
	mu_assert_eq(esil_eval(&t, "1,r32,+=,1,$o"), 1, "carries of the bits 0 and 1 differ");
	esil_test_fini(&t);
	mu_end;
}

static bool test_esil_arithmetic_shift(void) {
	EsilTest t;
	esil_test_new(&t);
	mu_assert_eq(esil_shift(&t, "4,r64,>>>>=", "r64", 0x8000000000000000), 0xf800000000000000, "64 bits");
	mu_assert_eq(esil_shift(&t, "0,r64,>>>>=", "r64", 0x8000000000000000), 0x8000000000000000, "64 bits by 0");
	mu_assert_eq(esil_shift(&t, "1,r32,>>>>=", "r32", 0xfffffffd), 0xfffffffe, "32 bits are rounded down");
	mu_assert_eq(esil_shift(&t, "4,r16,>>>>=", "r16", 0x8000), 0xf800, "16 bits");
	mu_assert_eq(esil_shift(&t, "4,r8,>>>>=", "r8", 0x80), 0xf8, "8 bits");
	mu_assert_eq(esil_shift(&t, "8,r24,>>>>=", "r24", 0x800000), 0xff8000, "24 bits");
	mu_assert_eq(esil_shift(&t, "4,r16,>>>>=", "r16", 0x7000), 0x700, "positive value");

	mu_assert_eq(esil_shift(&t, "4,r64,>>>>,r64,=", "r64", 0x8000000000000000), 0xf800000000000000, "64 bits");
	mu_assert_eq(esil_shift(&t, "0,r64,>>>>,r64,=", "r64", 0x8000000000000000), 0x8000000000000000, "64 bits by 0");
	mu_assert_eq(esil_shift(&t, "1,r32,>>>>,r32,=", "r32", 0xfffffffd), 0xfffffffe, "32 bits");
	mu_assert_eq(esil_shift(&t, "4,r16,>>>>,r16,=", "r16", 0x8000), 0xf800, "16 bits");
	mu_assert_eq(esil_shift(&t, "4,r8,>>>>,r8,=", "r8", 0x80), 0xf8, "8 bits");
	mu_assert_eq(esil_shift(&t, "8,r24,>>>>,r24,=", "r24", 0x800000), 0xff8000, "24 bits");

	/* A shift by all bits or more leaves only the sign. */
	mu_assert_eq(esil_shift(&t, "20,r16,>>>>,r16,=", "r16", 0x7fff), 0, "positive value, 16 bits by 20");
	mu_assert_eq(esil_shift(&t, "20,r16,>>>>,r16,=", "r16", 0x8000), 0xffff, "negative value, 16 bits by 20");
	mu_assert_eq(esil_shift(&t, "8,r8,>>>>,r8,=", "r8", 0x7f), 0, "positive value, 8 bits by 8");

	/* The value for the flags has 64 bits. */
	rz_reg_setv(t.reg, "r32", 0x80000000);
	mu_assert_eq(esil_eval(&t, "4,r32,>>>>=,63,$s"), 1, "sign of 32 bits");

	/* A number has no size on an architecture with less than 32 bits. */
	rz_analysis_set_bits(t.analysis, 8);
	mu_assert_eq(esil_eval(&t, "1,0x1280,>>>>"), 0x940, "number");
	esil_test_fini(&t);
	mu_end;
}

static bool test_esil_rotate(void) {
	EsilTest t;
	esil_test_new(&t);
	mu_assert_eq(esil_shift(&t, "8,r24,>>>,r24,=", "r24", 0x123456), 0x561234, "right, 24 bits");
	mu_assert_eq(esil_shift(&t, "8,r24,<<<,r24,=", "r24", 0x123456), 0x345612, "left, 24 bits");
	mu_assert_eq(esil_shift(&t, "4,r32,>>>,r32,=", "r32", 0x12345678), 0x81234567, "right, 32 bits");
	/* Only the lower half of a wider register is known. */
	rz_reg_setv(t.reg, "w128", 0x1234);
	mu_assert_eq(esil_eval(&t, "4,w128,>>>"), 0x4000000000000123, "right, 128 bits");
	mu_assert_eq(esil_eval(&t, "4,w128,<<<"), 0x12340, "left, 128 bits");
	esil_test_fini(&t);
	mu_end;
}

static bool test_esil_memory_width(void) {
	EsilTest t;
	esil_test_new(&t);
	ut8 bytes[16];
	for (size_t i = 0; i < sizeof(bytes); i++) {
		bytes[i] = i + 1;
	}
	rz_io_write_at(t.io, 0x100, bytes, sizeof(bytes));
	mu_assert_eq(esil_eval(&t, "0x100,[3]"), 0x030201, "3 bytes");
	rz_reg_setv(t.reg, "q0l", 0);
	rz_reg_setv(t.reg, "q0h", 0);
	mu_assert_true(rz_analysis_esil_parse(t.esil, "0x100,[16],q0,="), "16 bytes");
	mu_assert_eq(rz_reg_getv(t.reg, "q0h"), 0x100f0e0d0c0b0a09, "upper half");
	mu_assert_eq(rz_reg_getv(t.reg, "q0l"), 0x0807060504030201, "lower half");
	mu_assert_true(rz_analysis_esil_parse(t.esil, "0x100,[16]"), "16 bytes");
	char *half = rz_analysis_esil_pop(t.esil);
	mu_assert_streq_free(half, "0x100f0e0d0c0b0a09", "upper half");
	half = rz_analysis_esil_pop(t.esil);
	mu_assert_streq_free(half, "0x807060504030201", "lower half");

	rz_analysis_set_big_endian(t.analysis, true);
	mu_assert_eq(esil_eval(&t, "0x100,[3]"), 0x010203, "3 bytes, big endian");
	/* `$b` compares the previous value with the new one */
	mu_assert_eq(esil_eval(&t, "0x01020303,0x100,=[4],32,$b"), 0, "3 < 4, big endian");
	mu_assert_eq(esil_eval(&t, "5,0x100,=[1],8,$b"), 1, "1 < 5, big endian");
	mu_assert_eq(esil_eval(&t, "4,0x100,=[1],8,$c"), 1, "4 < 5, big endian");
	esil_test_fini(&t);
	mu_end;
}

static bool test_esil_packed_register(void) {
	EsilTest t;
	esil_test_new(&t);
	ut8 bytes[16], copy[16];
	for (size_t i = 0; i < sizeof(bytes); i++) {
		bytes[i] = i + 1;
	}
	for (int big_endian = 0; big_endian < 2; big_endian++) {
		rz_analysis_set_big_endian(t.analysis, big_endian);
		rz_io_write_at(t.io, 0x100, bytes, sizeof(bytes));
		mu_assert_true(rz_analysis_esil_parse(t.esil, "0x100,[16],q0,="), "load");
		mu_assert_eq(rz_reg_getv(t.reg, "q0l"), big_endian ? 0x090a0b0c0d0e0f10 : 0x0807060504030201, "lower half");
		mu_assert_eq(rz_reg_getv(t.reg, "q0h"), big_endian ? 0x0102030405060708 : 0x100f0e0d0c0b0a09, "upper half");
		mu_assert_true(rz_analysis_esil_parse(t.esil, "q0,0x120,=[16]"), "store");
		rz_io_read_at_mapped(t.io, 0x120, copy, sizeof(copy));
		mu_assert_memeq(copy, bytes, sizeof(bytes), "stored register");
		mu_assert_true(rz_analysis_esil_parse(t.esil, "0x100,[16],0x140,=[16]"), "copy");
		rz_io_read_at_mapped(t.io, 0x140, copy, sizeof(copy));
		mu_assert_memeq(copy, bytes, sizeof(bytes), "copied memory");
		mu_assert_eq(t.esil->stackptr, 0, "both halves are popped");
	}
	rz_analysis_set_big_endian(t.analysis, false);
	rz_reg_setv(t.reg, "q0l", 1);
	rz_reg_setv(t.reg, "q0h", 2);
	mu_assert_true(rz_analysis_esil_parse(t.esil, "q0,q0,="), "move");
	mu_assert_eq(rz_reg_getv(t.reg, "q0l"), 1, "lower half stays");
	mu_assert_eq(rz_reg_getv(t.reg, "q0h"), 2, "upper half stays");
	rz_reg_setv(t.reg, "r32", 0x12345678);
	mu_assert_true(rz_analysis_esil_parse(t.esil, "r32,q0,="), "narrow register");
	mu_assert_eq(rz_reg_getv(t.reg, "q0l"), 0x12345678, "zero extended register");
	mu_assert_eq(rz_reg_getv(t.reg, "q0h"), 0, "zero extended register");
	rz_reg_setv(t.reg, "q0h", 1);
	mu_assert_true(rz_analysis_esil_parse(t.esil, "5,q0,="), "single number");
	mu_assert_eq(rz_reg_getv(t.reg, "q0l"), 5, "zero extended number");
	mu_assert_eq(rz_reg_getv(t.reg, "q0h"), 0, "zero extended number");
	esil_test_fini(&t);
	mu_end;
}

static bool test_esil_memory_operators(void) {
	EsilTest t;
	esil_test_new(&t);
	const ut8 bytes[] = { 0x17, 0, 0, 0x80 };
	rz_io_write_at(t.io, 0x100, bytes, sizeof(bytes));
	mu_assert_true(rz_analysis_esil_parse(t.esil, "5,0x100,%=[1]"), "modulo");
	mu_assert_eq(t.esil->stackptr, 0, "the result is only in memory");
	mu_assert_eq(esil_eval(&t, "0x100,[1]"), 3, "0x17 % 5");
	mu_assert_true(rz_analysis_esil_parse(t.esil, "64,0x100,>>=[4]"), "shift");
	mu_assert_eq(esil_eval(&t, "0x100,[4]"), 0, "shifted by all bits");
	esil_test_fini(&t);
	mu_end;
}

static bool test_esil_poke_some(void) {
	EsilTest t;
	esil_test_new(&t);
	rz_reg_setv(t.reg, "r32", 0x04030201);
	rz_reg_setv(t.reg, "r16", 0x0605);
	/* The first of the values is the last one which was pushed. */
	mu_assert_eq(esil_eval(&t, "r16,r32,2,0x100,=[*],0x100,[8]"), 0x060504030201, "following words are evaluated");
	/* There is no way to get all bits of a wide register. */
	mu_assert_false(rz_analysis_esil_parse(t.esil, "w128,1,0x100,=[*]"), "wide register");
	rz_analysis_esil_stack_free(t.esil);
	mu_assert_eq(esil_eval(&t, "0x100,[8]"), 0x060504030201, "nothing is written");
	mu_assert_false(rz_analysis_esil_parse(t.esil, "1,1,unknown,=[*]"), "invalid address");
	esil_test_fini(&t);
	mu_end;
}

static bool test_esil_peek_some(void) {
	EsilTest t;
	esil_test_new(&t);
	mu_assert_eq(esil_shift(&t, "0x1122334455667788,0x100,=[8],r32,r24,2,0x100,[*]", "r32", 1), 0x11223344, "last register");
	mu_assert_eq(rz_reg_getv(t.reg, "r24"), 0x667788, "first register");
	/* There is no map */
	mu_assert_eq(esil_shift(&t, "r32,r24,2,0x100000,[*]", "r32", 1), 0, "last register without memory");
	mu_assert_eq(rz_reg_getv(t.reg, "r24"), 0, "first register without memory");
	mu_assert_eq(t.esil->trap, RZ_ANALYSIS_TRAP_READ_ERR, "trap");
	esil_test_fini(&t);
	mu_end;
}

static bool test_esil_long_word(void) {
	EsilTest t;
	esil_test_new(&t);
	char expression[128] = { 0 };
	memset(expression, '1', sizeof(expression) - 1);
	mu_assert_false(rz_analysis_esil_parse(t.esil, expression), "too long word");
	ut64 num;
	mu_assert_false(rz_analysis_esil_get_parm(NULL, "r64", &num), "no instance");
	esil_test_fini(&t);
	mu_end;
}

static bool test_esil_read_only(void) {
	EsilTest t;
	esil_test_init(&t, &esil_plugin);
	t.config.romem = true;
	esil_test_setup(&t);
	mu_assert_eq(esil_eval(&t, "7,0x100,=[1],0x100,[1]"), 0, "nothing is written");
	rz_analysis_esil_mem_ro(t.esil, false);
	mu_assert_eq(esil_eval(&t, "7,0x100,=[1],0x100,[1]"), 7, "writable");
	esil_test_fini(&t);

	esil_test_init(&t, &esil_plugin);
	t.config.romem = true;
	t.config.stats = true;
	esil_test_setup(&t);
	mu_assert_eq(esil_eval(&t, "7,0x100,=[1],0x100,[1]"), 0, "nothing is written with stats");
	mu_assert_notnull(strstr(sdb_const_get(t.esil->stats, "ops.list"), "=[1]"), "stats");
	esil_test_fini(&t);
	mu_end;
}

static bool test_esil_stats_disabled(void) {
	EsilTest t;
	esil_test_init(&t, &esil_plugin);
	t.config.stats = true;
	esil_test_setup(&t);
	mu_assert_true(rz_analysis_esil_parse(t.esil, "r64,r32,="), "with stats");
	mu_assert_streq(sdb_const_get(t.esil->stats, "reg.write"), "r32", "stats");
	rz_analysis_esil_stats(t.esil, false);
	mu_assert_true(rz_analysis_esil_parse(t.esil, "0x100,[1],r64,=,r64,r32,=,1,0x100,=[1]"), "without stats");
	mu_assert_null(t.esil->stats, "no stats");
	esil_test_fini(&t);
	mu_end;
}

static int esil_device_accesses;

static bool esil_device_cmd(RzAnalysisEsil *esil, const char *command, ut64 a1, ut64 a2) {
	esil_device_accesses += !strcmp(command, "device");
	return true;
}

static bool test_esil_device_memory(void) {
	EsilTest t;
	esil_test_init(&t, &esil_plugin);
	t.config.mdev_range = rz_str_dup("0x100");
	t.config.cmd_mdev = rz_str_dup("device");
	esil_test_setup(&t);
	t.esil->cmd = esil_device_cmd;
	esil_device_accesses = 0;
	ut8 buf[4] = { 0 };
	mu_assert_eq(rz_analysis_esil_mem_read(t.esil, 0x100, buf, sizeof(buf)), sizeof(buf), "handled read");
	mu_assert_eq(rz_analysis_esil_mem_write(t.esil, 0x100, buf, sizeof(buf)), sizeof(buf), "handled write");
	mu_assert_eq(esil_device_accesses, 2, "accesses");
	mu_assert_eq(t.esil->trap, RZ_ANALYSIS_TRAP_NONE, "no trap");
	esil_test_fini(&t);
	rz_esil_config_fini(&t.config);
	mu_end;
}

static int esil_core_cmds;

static int esil_core_cmd(void *core, const char *command) {
	esil_core_cmds += !strcmp(command, "command");
	return 0;
}

static bool test_esil_core_command(void) {
	EsilTest t;
	esil_test_new(&t);
	esil_core_cmds = 0;
	rz_analysis_get_core_bind(t.analysis)->cmd = esil_core_cmd;
	rz_analysis_esil_parse(t.esil, "#!command");
	mu_assert_eq(esil_core_cmds, 1, "command is executed");
	esil_test_fini(&t);
	mu_end;
}

static bool test_esil_sources(void) {
	EsilTest t;
	esil_test_new(&t);
	rz_analysis_esil_sources_fini(t.esil);
	mu_assert_null(t.esil->sources, "no dangling storage");
	rz_analysis_esil_sources_init(t.esil);
	mu_assert_notnull(t.esil->sources, "new storage");
	esil_test_fini(&t);
	mu_end;
}

static bool test_esil_trace_restore(void) {
	EsilTest t;
	esil_test_new(&t);
	rz_analysis_esil_trace_restore(t.esil, 0);
	mu_assert_null(t.esil->trace, "nothing to restore");
	rz_analysis_esil_trace_op(t.esil, 0x10, "0x1234,r64,=,7,0x900,=[1]");
	rz_analysis_esil_trace_op(t.esil, 0x14, "0x5678,r64,=,8,0x810,=[1]");
	mu_assert_eq(t.esil->trace->idx, 2, "two instructions");
	mu_assert_eq(rz_reg_getv(t.reg, "r64"), 0x5678, "after both");
	rz_analysis_esil_trace_restore(t.esil, 1);
	mu_assert_eq(rz_reg_getv(t.reg, "r64"), 0x1234, "after the first one");
	mu_assert_eq(esil_eval(&t, "0x810,[1]"), 0, "initial stack");
	rz_analysis_esil_trace_restore(t.esil, 2);
	mu_assert_eq(rz_reg_getv(t.reg, "r64"), 0x5678, "after both");

	/* The arenas of the new profile are bigger than the saved ones. */
	char *profile = rz_str_newf("=PC	pc\ngpr	pc	.64	0	0\ngpr	r64	.64	24	0\ngpr	last	.64	8192	0\n");
	rz_reg_set_profile_string(t.reg, profile);
	free(profile);
	rz_reg_setv(t.reg, "last", 0x99);
	rz_analysis_esil_trace_restore(t.esil, 1);
	mu_assert_eq(rz_reg_getv(t.reg, "r64"), 0x1234, "after the first one");
	mu_assert_eq(rz_reg_getv(t.reg, "last"), 0x99, "not in the trace");
	esil_test_fini(&t);
	mu_end;
}

static bool test_esil_trace_without_pc(void) {
	EsilTest t;
	esil_test_init(&t, &esil_plugin_no_pc);
	esil_test_setup(&t);
	rz_analysis_esil_trace_op(t.esil, 0x10, "0x1234,r64,=");
	mu_assert_false(t.esil->esilinterstate->callbacks_set, "not tracing");
	mu_assert_eq(rz_pvector_len(t.esil->trace->instructions), 0, "no instruction without index");
	esil_test_fini(&t);
	mu_end;
}

static bool esil_read_at(RzAnalysis *analysis, ut64 addr, ut8 *buf, int len) {
	memset(buf, 0xab, len);
	return true;
}

static bool esil_step_once(RzAnalysisILVM *vm, void *user) {
	int *steps = user;
	return (*steps)-- > 0;
}

static bool test_analysis_il_wide_instruction(void) {
	EsilTest t;
	esil_test_new(&t);
	rz_analysis_get_callbacks(t.analysis)->read_at = esil_read_at;
	RzCons *cons = rz_cons_new();
	cons->context->noflush = true;
	RzAnalysisILVM *vm = rz_analysis_il_vm_new(t.analysis, NULL);
	mu_assert_notnull(vm, "VM");
	int steps = 1;
	RzAnalysisILStepResult result = rz_analysis_il_vm_step_while_with_events(t.analysis, vm, NULL, cons, esil_step_once, &steps);
	mu_assert_eq(result, RZ_ANALYSIS_IL_STEP_RESULT_SUCCESS, "step");
	/* Only the first 32 bytes of an instruction are read. */
	char *expected = rz_str_newf("0x00000000 [%s] wide\n", "abababababababababababababababababababababababababababababababab");
	mu_assert_strcontains(rz_cons_get_buffer(cons), expected, "bytes of the instruction");
	free(expected);
	rz_analysis_il_vm_free(vm);
	rz_cons_free(cons);
	esil_test_fini(&t);
	mu_end;
}

static bool test_analysis_il_set_float(void) {
	EsilTest t;
	esil_test_init(&t, &esil_plugin);
	mu_assert_false(rz_analysis_il_vm_set_float(t.analysis, "f", 1.5), "no VM");
	mu_assert_true(rz_analysis_il_vm_setup(t.analysis), "VM");
	RzILVM *vm = rz_analysis_get_il_vm(t.analysis)->vm;
	rz_il_vm_create_global_var(vm, "f", rz_il_sort_pure_float(RZ_FLOAT_IEEE754_BIN_64));
	mu_assert_false(rz_analysis_il_vm_set_float(t.analysis, "r64", 1.5), "not a float");
	mu_assert_true(rz_analysis_il_vm_set_float(t.analysis, "f", 1.5), "float");
	RzILVal *value = rz_il_vm_get_var_value(vm, RZ_IL_VAR_KIND_GLOBAL, "f");
	mu_assert_eq(rz_bv_to_ut64(value->data.f->s), 0x3ff8000000000000, "bits of 1.5");
	rz_analysis_il_vm_cleanup(t.analysis);
	esil_test_fini(&t);
	mu_end;
}

/* The Game Boy plugin reads the cartridge header when it is set up, which needs an IO. */
static bool test_esil_gb_without_io(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_true(rz_analysis_use(analysis, "gb"), "gb");
	RzEsilConfig config;
	rz_esil_config_init(&config);
	RzAnalysisEsil *esil = rz_analysis_esil_new(&config);
	mu_assert_true(rz_analysis_esil_setup(esil, analysis, NULL), "setup");
	mu_assert_eq(rz_reg_getv(rz_analysis_get_reg(analysis), "sp"), 0xfffe, "initial sp");
	mu_assert_true(rz_analysis_esil_parse(esil, "0x9a,daa"), "daa");
	char *top = rz_analysis_esil_pop(esil);
	mu_assert_streq_free(top, "0x0", "decimal adjusted");
	mu_assert_eq(rz_reg_getv(rz_analysis_get_reg(analysis), "C"), 1, "carry");
	rz_analysis_esil_free(esil);
	rz_analysis_free(analysis);
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_esil_sign_extension);
	mu_run_test(test_esil_carry_of_first_bit);
	mu_run_test(test_esil_arithmetic_shift);
	mu_run_test(test_esil_rotate);
	mu_run_test(test_esil_memory_width);
	mu_run_test(test_esil_packed_register);
	mu_run_test(test_esil_memory_operators);
	mu_run_test(test_esil_poke_some);
	mu_run_test(test_esil_peek_some);
	mu_run_test(test_esil_long_word);
	mu_run_test(test_esil_read_only);
	mu_run_test(test_esil_stats_disabled);
	mu_run_test(test_esil_device_memory);
	mu_run_test(test_esil_core_command);
	mu_run_test(test_esil_sources);
	mu_run_test(test_esil_trace_restore);
	mu_run_test(test_esil_trace_without_pc);
	mu_run_test(test_esil_gb_without_io);
	mu_run_test(test_analysis_il_wide_instruction);
	mu_run_test(test_analysis_il_set_float);
	return tests_passed != tests_run;
}

mu_main(all_tests)
