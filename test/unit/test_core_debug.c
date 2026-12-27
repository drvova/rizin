// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/** \file
 * How the core prints the state of the debugger, with a plugin that has fixed maps, threads
 * and file descriptors, Pascal strings and lines of RzIL.
 */

#include <rz_core.h>
#include "minunit.h"

#define PID 100
#define TID 101

static RzList /*<RzDebugMap *>*/ *fake_maps(RzDebug *dbg) {
	RzList *maps = rz_list_newf((RzListFree)rz_debug_map_free);
	rz_list_append(maps, rz_debug_map_new("stack", 0x7ffff000, 0x80000000, RZ_PERM_RW, 0));
	rz_list_append(maps, rz_debug_map_new("high", 0x7fff80001000, 0x7fff80005000, RZ_PERM_R, 0));
	rz_list_append(maps, rz_debug_map_new("code", 0x40000000, 0x50000000, RZ_PERM_RX, 0));
	rz_list_append(maps, rz_debug_map_new("low", 0x10000000, 0x20000000, 0, 0));
	return maps;
}

static RzList /*<RzDebugPid *>*/ *fake_threads(RzDebug *dbg, int pid) {
	RzList *threads = rz_list_newf((RzListFree)rz_debug_pid_free);
	rz_list_append(threads, rz_debug_pid_new("main", PID, 0, 's', 0));
	rz_list_append(threads, rz_debug_pid_new("worker", TID, 0, 'r', 0));
	return threads;
}

static RzList /*<RzDebugDesc *>*/ *fake_descriptors(int pid) {
	RzList *descriptors = rz_list_newf((RzListFree)rz_debug_desc_free);
	RzDebugDesc *desc = rz_debug_desc_new(3, "/tmp/large", RZ_PERM_R, '-', 0);
	desc->off = 0x123456789;
	rz_list_append(descriptors, desc);
	return descriptors;
}

static bool fake_kill(RzDebug *dbg, int pid, int tid, int sig) {
	return true;
}

static int cleared_hardware_breakpoint = -1;

static int fake_drx(RzDebug *dbg, int n, ut64 addr, int size, int rwx, int g, int api_type) {
	cleared_hardware_breakpoint = n;
	return true;
}

static RzDebugInfo *fake_info(RzDebug *dbg, const char *arg) {
	RzDebugInfo *info = RZ_NEW0(RzDebugInfo);
	info->pid = PID;
	info->tid = TID;
	return info;
}

static RzDebugPlugin fake_plugin = {
	.name = "fake_debugger_name",
	.license = "LGPL3",
	.arch = "any",
	.bits = RZ_SYS_BITS_64,
	.info = fake_info,
	.kill = fake_kill,
	.map_get = fake_maps,
	.drx = fake_drx,
	.threads = fake_threads,
	.desc.list = fake_descriptors,
};

static RzCore *core_with_debugger(void) {
	RzCore *core = rz_core_new();
	if (!core) {
		return NULL;
	}
	rz_config_set_i(core->config, "scr.color", 0);
	rz_config_set_b(core->config, "scr.utf8", false);
	rz_debug_plugin_add(core->dbg, &fake_plugin);
	rz_debug_use(core->dbg, fake_plugin.name);
	core->dbg->pid = PID;
	core->dbg->tid = TID;
	return core;
}

static void free_core(RzCore *core) {
	core->dbg->pid = core->dbg->tid = -1;
	rz_debug_plugin_del(core->dbg, &fake_plugin);
	rz_core_free(core);
}

static bool test_plugin_with_long_name(void) {
	RzCore *core = core_with_debugger();
	mu_assert_notnull(core, "core");
	char *out = rz_core_cmd_str(core, "dll~fake");
	mu_assert_strcontains(out, "dbg  fake_debugger_name LGPL3\n", "no padding after a long name");
	free(out);
	free_core(core);
	mu_end;
}

static bool test_maps_as_bars(void) {
	RzCore *core = core_with_debugger();
	mu_assert_notnull(core, "core");
	core->dbg->bits = RZ_SYS_BITS_64;
	char *out = rz_core_cmd_str(core, "dm= @ 0x10000001");
	// The scale changes at the large gap. Before it, one character is more than all lower maps.
	mu_assert_streq(out,
		"map  256M * 0x0000000010000000 |#-----------------------------| 0x0000000020000000 --- low\n"
		"map  256M - 0x0000000040000000 |#-----------------------------| 0x0000000050000000 r-x code\n"
		"map    4K - 0x000000007ffff000 |#-----------------------------| 0x0000000080000000 rw- stack\n"
		"map   16K - 0x00007fff80001000 |##############################| 0x00007fff80005000 r-- high\n",
		"sorted by address, with bars in the scale of the maps");
	free(out);
	free_core(core);
	mu_end;
}

static bool test_current_thread(void) {
	RzCore *core = core_with_debugger();
	mu_assert_notnull(core, "core");
	char *out = rz_core_cmd_str(core, "dpT");
	mu_assert_streq(out, " - 100 s main\n * 101 r worker\n", "threads");
	free(out);
	out = rz_core_cmd_str(core, "dpTt~100,101");
	mu_assert_streq(out, "false   100 s      main\ntrue    101 r      worker\n", "the same thread is current in the table");
	free(out);
	out = rz_core_cmd_str(core, "dpTj");
	mu_assert_streq(out,
		"[{\"current\":false,\"pid\":100,\"status\":\"s\",\"path\":\"main\"},"
		"{\"current\":true,\"pid\":101,\"status\":\"r\",\"path\":\"worker\"}]\n",
		"threads as JSON");
	free(out);
	free_core(core);
	mu_end;
}

static bool test_descriptor_offset(void) {
	RzCore *core = core_with_debugger();
	mu_assert_notnull(core, "core");
	char *out = rz_core_cmd_str(core, "ddl");
	mu_assert_streq(out, "3 0x123456789 r-- - /tmp/large\n", "descriptors");
	free(out);
	out = rz_core_cmd_str(core, "ddlj");
	mu_assert_streq(out,
		"[{\"fd\":3,\"offset\":4886718345,\"perms\":\"r--\",\"type\":\"-\",\"path\":\"/tmp/large\"}]\n",
		"offset above 4 GiB in JSON");
	free(out);
	out = rz_core_cmd_str(core, "ddlt~large");
	mu_assert_strcontains(out, " 4886718345 ", "offset above 4 GiB in the table");
	free(out);
	free_core(core);
	mu_end;
}

static bool test_pascal_string_address(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://64", RZ_PERM_RW, 0);
	mu_assert_notnull(cf, "file");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "load");
	mu_assert_true(rz_core_write_string_at(core, 0x20, "\\x03xyzw"), "write");
	mu_assert_true(rz_core_meta_pascal_string_add(core, 0x20, RZ_STRING_ENC_UTF8, NULL), "add");
	mu_assert_streq(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, 0x21), "xyz", "string at the address, not at the seek");
	mu_assert_true(rz_core_meta_pascal_string_add(core, 0x20, RZ_STRING_ENC_UTF8, "name"), "add with a value");
	mu_assert_streq(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, 0x21), "name", "given value");
	rz_core_free(core);
	mu_end;
}

static bool test_il_lines_without_bytes(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	rz_config_set(core->config, "asm.arch", "arm");
	rz_config_set_i(core->config, "asm.bits", 32);
	RzCoreFile *cf = rz_core_file_open(core, "malloc://64", RZ_PERM_RW, 0);
	mu_assert_notnull(cf, "file");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "load");
	// mov r0, 1; mov r1, 2
	mu_assert_true(rz_core_write_hexpair(core, 0x20, "0100a0e30210a0e3") > 0, "write");
	ut8 buf[1] = { 0 };
	RzCoreILPrintOptions options = {
		.vec = rz_pvector_new((RzPVectorFree)rz_analysis_disasm_text_free),
	};
	mu_assert_eq(rz_core_il_print_rzil(core, 0x20, buf, 0, 2, &options), 2, "count of instructions");
	mu_assert_eq(rz_pvector_len(options.vec), 2, "count of lines");
	RzAnalysisDisasmText *line = rz_pvector_at(options.vec, 0);
	mu_assert_eq(line->offset, 0x20, "the first line is at the given address");
	mu_assert_streq(line->text, "0x20 (set r0 (bv 32 0x1))", "first instruction");
	line = rz_pvector_at(options.vec, 1);
	mu_assert_eq(line->offset, 0x24, "address of the second line");
	mu_assert_streq(line->text, "0x24 (set r1 (bv 32 0x2))", "second instruction");
	rz_pvector_free(options.vec);
	rz_core_free(core);
	mu_end;
}

static RzList /*<RzDebugMap *>*/ *other_maps(RzDebug *dbg) {
	RzList *maps = rz_list_newf((RzListFree)rz_debug_map_free);
	rz_list_append(maps, rz_debug_map_new("other", 0x40000000, 0x50000000, RZ_PERM_R, 0));
	return maps;
}

static bool test_current_map_is_up_to_date(void) {
	RzCore *core = core_with_debugger();
	mu_assert_notnull(core, "core");
	rz_debug_map_sync(core->dbg);
	fake_plugin.map_get = other_maps;
	bool ok = rz_core_cmd0(core, "dm. @ 0x40000000") == 0;
	fake_plugin.map_get = fake_maps;
	mu_assert_true(ok, "dm.");
	RzDebugMap *map = rz_list_first_val(core->dbg->maps);
	mu_assert_notnull(map, "map");
	mu_assert_streq(map->name, "other", "dm. reads the maps again");
	free_core(core);
	mu_end;
}

static bool test_clear_hardware_breakpoint(void) {
	RzCore *core = core_with_debugger();
	mu_assert_notnull(core, "core");
	rz_core_cmd0(core, "drx- 1");
	mu_assert_eq(cleared_hardware_breakpoint, 1, "one digit");
	rz_core_cmd0(core, "drx- 0x3");
	mu_assert_eq(cleared_hardware_breakpoint, 3, "hexadecimal");
	free_core(core);
	mu_end;
}

static RzRegisterType synced_type;

static bool record_sync(RzCore *core, RzRegisterType type, bool write) {
	synced_type = type;
	return true;
}

static bool test_register_sync_type(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	rz_core_cmd0(core, "e asm.arch=x86; e asm.bits=64");
	RzReg *reg = rz_analysis_get_reg(core->analysis);
	static const struct {
		const char *name;
		RzRegisterType type;
	} registers[] = { { "rax", RZ_REG_TYPE_GPR }, { "xmm0", RZ_REG_TYPE_XMM }, { "st0", RZ_REG_TYPE_FPU } };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(registers); i++) {
		synced_type = RZ_REG_TYPE_ANY;
		RzList *items = rz_core_reg_filter_items_sync(core, reg, record_sync, registers[i].name);
		mu_assert_notnull(items, "items");
		mu_assert_eq(rz_list_length(items), 1, "one register");
		mu_assert_eq(synced_type, registers[i].type, "type of the register is read");
		rz_list_free(items);
	}
	rz_core_free(core);
	mu_end;
}

static bool test_register_groups(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	rz_core_cmd0(core, "e asm.arch=x86; e asm.bits=64; ar rax=0x1234");
	char *out = rz_core_cmd_str(core, "ari rax");
	mu_assert_notnull(out, "output");
	mu_assert_notnull(strstr(out, "rax"), "the group has the register");
	free(out);
	rz_core_free(core);
	mu_end;
}

/// The lower 32 bits of the address of the breakpoint are 0
static bool test_info_in_breakpoint(void) {
	RzCore *core = core_with_debugger();
	mu_assert_notnull(core, "core");
	core->dbg->reason.bp_addr = 0x7f0000000000;
	char *out = rz_core_cmd_str(core, "di~inbp");
	mu_assert_streq_free(out, "inbp=true\n", "text");
	out = rz_core_cmd_str(core, "dij");
	mu_assert_notnull(out, "output");
	mu_assert_notnull(strstr(out, "\"inbp\":\"true\""), "json");
	free(out);
	free_core(core);
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_plugin_with_long_name);
	mu_run_test(test_maps_as_bars);
	mu_run_test(test_current_thread);
	mu_run_test(test_descriptor_offset);
	mu_run_test(test_pascal_string_address);
	mu_run_test(test_il_lines_without_bytes);
	mu_run_test(test_current_map_is_up_to_date);
	mu_run_test(test_clear_hardware_breakpoint);
	mu_run_test(test_register_sync_type);
	mu_run_test(test_register_groups);
	mu_run_test(test_info_in_breakpoint);
	return tests_passed != tests_run;
}

mu_main(all_tests)
