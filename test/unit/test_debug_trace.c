// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_debug.h>
#include "minunit.h"

/**
 * An x86-64 debuggee without a process: the code is at address 0 and the
 * registers only exist in RzReg.
 */
typedef struct {
	RzIO *io;
	RzAnalysis *analysis;
	RzDebug dbg;
} Target;

static bool target_init(Target *target) {
	memset(target, 0, sizeof(*target));
	target->analysis = rz_analysis_new(NULL);
	target->io = rz_io_new();
	target->dbg.reg = rz_reg_new();
	target->dbg.num = rz_num_new(NULL, NULL, NULL);
	target->dbg.trace = rz_debug_trace_new();
	target->dbg.session = rz_debug_session_new();
	target->dbg.intr = rz_interrupt_new();
	target->dbg.analysis = target->analysis;
	target->io->va = true;
	if (!rz_analysis_use(target->analysis, "x86") || !rz_analysis_set_bits(target->analysis, 64)) {
		return false;
	}
	rz_analysis_set_reg_profile(target->analysis);
	// The debugger can't step, see esil_matches()
	rz_analysis_get_esil_config(target->analysis)->prestep = false;
	char *profile = rz_analysis_get_reg_profile(target->analysis);
	bool ret = profile && rz_reg_set_profile_string(target->dbg.reg, profile);
	free(profile);
	rz_io_bind(target->io, &target->dbg.iob);
	return ret && rz_io_open_at(target->io, "malloc://0x100", RZ_PERM_RWX, 0, 0, NULL);
}

static void target_fini(Target *target) {
	rz_debug_esil_watch_reset(&target->dbg);
	rz_debug_trace_free(target->dbg.trace);
	rz_debug_session_free(target->dbg.session);
	rz_analysis_op_free(target->dbg.cur_op);
	rz_interrupt_free(target->dbg.intr);
	rz_num_free(target->dbg.num);
	rz_reg_free(target->dbg.reg);
	rz_io_free(target->io);
	rz_analysis_free(target->analysis);
}

static void target_code(Target *target, const char *hex) {
	ut8 code[32];
	int size = rz_hex_str2bin(hex, code);
	rz_io_write_at(target->io, 0, code, size);
}

bool test_trace_memory_access(void) {
	static const struct {
		const char *hex;
		size_t changes;
	} cases[] = {
		{ "488903", 8 }, // mov qword [rbx], rax
		{ "488b03", 0 }, // mov rax, qword [rbx]
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		Target target;
		mu_assert_true(target_init(&target), "debuggee");
		target_code(&target, cases[i].hex);
		rz_reg_setv(target.dbg.reg, "rbx", 0x80);
		mu_assert_true(rz_debug_trace_ins_before(&target.dbg), "before the instruction");
		mu_assert_true(rz_debug_trace_ins_after(&target.dbg), "after the instruction");
		mu_assert_eq(ht_up_size(target.dbg.session->memory), cases[i].changes, "changed bytes");
		target_fini(&target);
	}
	mu_end;
}

bool test_trace_failed_step(void) {
	Target target;
	mu_assert_true(target_init(&target), "debuggee");
	target_code(&target, "488903");
	mu_assert_true(rz_debug_trace_ins_before(&target.dbg), "before a step which fails");
	mu_assert_true(rz_debug_trace_ins_before(&target.dbg), "before the next step");
	mu_assert_true(rz_debug_trace_ins_after(&target.dbg), "after the next step");
	mu_assert_false(rz_debug_trace_ins_after(&target.dbg), "no instruction");

	size_t changes = ht_up_size(target.dbg.session->memory);
	rz_reg_setv(target.dbg.reg, "rbx", 0x80);
	mu_assert_true(rz_debug_trace_ins_before(&target.dbg), "before a step which fails");
	rz_reg_setv(target.dbg.reg, "rip", 0x8000);
	mu_assert_false(rz_debug_trace_ins_before(&target.dbg), "unreadable instruction");
	mu_assert_false(rz_debug_trace_ins_after(&target.dbg), "unknown instruction");
	mu_assert_eq(ht_up_size(target.dbg.session->memory), changes, "no changes of the failed step");
	target_fini(&target);
	mu_end;
}

bool test_trace_points(void) {
	Target target;
	mu_assert_true(target_init(&target), "debuggee");
	RzDebug *dbg = &target.dbg;
	mu_assert_notnull(rz_debug_trace_add(dbg, 0x20, 4), "first");
	RzDebugTracepoint *point = rz_debug_trace_add(dbg, 0x10, 2);
	mu_assert_ptreq(rz_debug_trace_get(dbg, 0x10), point, "found by address");
	mu_assert_eq(point->count, 2, "count");
	RzList *infos = rz_debug_traces_info(dbg, 0);
	mu_assert_eq(rz_list_length(infos), 2, "infos");
	RzDbgListInfo *info = rz_list_get_n(infos, 0);
	mu_assert_eq(info->pitv.addr, 0x10, "sorted by address");
	mu_assert_streq(info->extra, "2", "count as text");
	rz_list_free(infos);
	mu_assert_eq(rz_debug_trace_tag(dbg, 2), 2, "tag");
	mu_assert_null(rz_debug_trace_get(dbg, 0x10), "other tag");
	rz_debug_trace_reset(dbg);
	mu_assert_eq(rz_list_length(dbg->trace->traces), 0, "no traces after the reset");
	mu_assert_notnull(rz_debug_trace_add(dbg, 0x10, 2), "usable after the reset");
	target_fini(&target);
	mu_end;
}

/**
 * Evaluates the instruction at address 0. The debugger has no plugin, so the
 * step after it fails unless a watchpoint matched.
 */
static bool esil_matches(Target *target) {
	return rz_debug_esil_stepi(&target->dbg);
}

bool test_esil_watch_register(void) {
	static const struct {
		const char *expr;
		bool match;
	} cases[] = {
		{ "rax", true },
		{ "rbx", false },
		{ "rax==5", true },
		{ "rax == 6", false },
		{ "rax==4", false },
		{ "rax>=5", true },
		{ "rax>=6", false },
		{ "rax<=5", true },
		{ "rax<=4", false },
		{ "rax>4", true },
		{ "rax<5", false },
		{ "rbx==5", false },
	};
	Target target;
	mu_assert_true(target_init(&target), "debuggee");
	target_code(&target, "48ffc0"); // inc rax
	rz_reg_setv(target.dbg.reg, "rax", 5);
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		rz_debug_esil_watch(&target.dbg, RZ_PERM_W, 'r', cases[i].expr);
		mu_assert_false(rz_debug_esil_watch_empty(&target.dbg), "watchpoint added");
		mu_assert_eq(esil_matches(&target), cases[i].match, cases[i].expr);
		rz_debug_esil_watch_reset(&target.dbg);
		mu_assert_true(rz_debug_esil_watch_empty(&target.dbg), "no watchpoints");
	}
	target_fini(&target);
	mu_end;
}

bool test_esil_watch_memory(void) {
	Target target;
	mu_assert_true(target_init(&target), "debuggee");
	target_code(&target, "488903"); // mov qword [rbx], rax
	rz_reg_setv(rz_analysis_get_reg(target.analysis), "rbx", 0x80);
	rz_debug_esil_watch(&target.dbg, RZ_PERM_W, 'm', "0x70..0x7f");
	mu_assert_false(esil_matches(&target), "other addresses");
	rz_debug_esil_watch(&target.dbg, RZ_PERM_W, 'm', "0x90..0x80");
	mu_assert_true(esil_matches(&target), "in the range");
	rz_debug_esil_watch_reset(&target.dbg);
	// The instruction reads the register before it writes the memory.
	rz_debug_esil_watch(&target.dbg, RZ_PERM_R, 'r', "rbx");
	rz_debug_esil_watch(&target.dbg, RZ_PERM_W, 'm', "0x70..0x7f");
	mu_assert_true(esil_matches(&target), "a later access must not hide the match");
	rz_debug_esil_watch_reset(&target.dbg);
	mu_assert_false(esil_matches(&target), "the match belongs to the last instruction");
	target_fini(&target);
	mu_end;
}

static int warnings;

static void count_warnings(const char *output, const char *function, const char *file, ut32 line, RzLogLevel level, const char *tag, const char *format, ...) {
	if (level == RZ_LOGLVL_WARN) {
		warnings++;
	}
}

bool test_esil_without_expression(void) {
	Target target;
	mu_assert_true(target_init(&target), "debuggee");
	target_code(&target, "0fae2b"); // xrstor [rbx], which has no ESIL
	warnings = 0;
	rz_log_add_callback(count_warnings);
	bool matched = esil_matches(&target);
	rz_log_del_callback(count_warnings);
	mu_assert_false(matched, "no watchpoint");
	mu_assert_eq(warnings, 0, "violated preconditions");
	target_fini(&target);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_trace_memory_access);
	mu_run_test(test_trace_failed_step);
	mu_run_test(test_trace_points);
	mu_run_test(test_esil_watch_register);
	mu_run_test(test_esil_watch_memory);
	mu_run_test(test_esil_without_expression);
	return tests_passed != tests_run;
}

mu_main(all_tests)
