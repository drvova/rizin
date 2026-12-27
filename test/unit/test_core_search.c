// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_cmp.h>
#include <rz_gadget.h>
#include <rz_basefind.h>
#include "minunit.h"

static RzCore *core_with_code(const char *arch, int bits, ut64 addr, const char *hex) {
	RzCore *core = rz_core_new();
	if (!core) {
		return NULL;
	}
	ut8 code[128];
	int len = rz_hex_str2bin(hex, code);
	rz_io_open(core->io, "malloc://256", RZ_PERM_RWX, 0644);
	rz_io_write_at(core->io, addr, code, len);
	rz_config_set(core->config, "asm.arch", arch);
	rz_config_set_i(core->config, "asm.bits", bits);
	return core;
}

static bool hit_is(const RzList /*<RzCoreAsmHit *>*/ *hits, ut32 idx, ut64 addr, int len) {
	const RzCoreAsmHit *hit = rz_list_get_n(hits, idx);
	return hit && hit->addr == addr && hit->len == len;
}

bool test_cmp_print_lengths(void) {
	RzCore *core = core_with_code("x86", 32, 0, "01");
	mu_assert_notnull(core, "core");
	rz_cons_push(core->cons);

	ut8 zeros[UT8_MAX] = { 0 };
	RzCompareData *cmp = rz_core_cmp_mem_data(core, 0, zeros, sizeof(zeros));
	mu_assert_notnull(cmp, "comparison of 255 bytes");
	mu_assert_eq(rz_core_cmp_print(core, cmp, NULL), 1, "differences of 255 bytes");
	rz_core_cmp_free(cmp);

	cmp = rz_core_cmp_mem_data(core, 0, zeros, 0);
	mu_assert_notnull(cmp, "comparison of nothing");
	mu_assert_eq(rz_core_cmp_print(core, cmp, NULL), 0, "differences of nothing");
	rz_core_cmp_free(cmp);

	RzList *disasm = rz_core_cmp_disasm(core, 0, 1, 16);
	mu_assert_notnull(disasm, "comparison of instructions");
	mu_assert_eq(rz_core_cmp_print(core, rz_list_first_val(disasm), NULL), -1, "instructions are not bytes");
	rz_list_free(disasm);

	mu_assert_streq(rz_cons_get_buffer(core->cons),
		"0x00000000 (byte=01)   01 ' '  ->  00 ' '\n"
		"Compare 254/255 equal bytes (99%)\n"
		"Compare 0/0 equal bytes (100%)\n",
		"output");
	rz_cons_pop(core->cons);
	rz_core_free(core);
	mu_end;
}

bool test_cmpwatch_add_twice(void) {
	RzCore *core = core_with_code("x86", 32, 0, "01020304");
	mu_assert_notnull(core, "core");
	mu_assert_true(rz_core_cmpwatch_add(core, 0, 4, "p8"), "add");
	mu_assert_true(rz_core_cmpwatch_update(core, 0), "update");
	mu_assert_true(rz_core_cmpwatch_add(core, 0, 2, "px"), "replace");
	mu_assert_eq(rz_list_length(core->watchers), 1, "one watcher");
	const RzCoreCmpWatcher *watcher = rz_core_cmpwatch_get(core, 0);
	mu_assert_notnull(watcher, "watcher");
	mu_assert_eq(watcher->size, 2, "size");
	mu_assert_streq(watcher->cmd, "px", "command");
	mu_assert_null(watcher->odata, "no old data");
	mu_assert_false(rz_core_cmpwatch_revert(core, 0), "nothing to revert");
	mu_assert_true(rz_core_cmpwatch_del(core, UT64_MAX), "delete");
	mu_assert_null(rz_core_cmpwatch_get(core, 0), "deleted");
	rz_core_free(core);
	mu_end;
}

bool test_gadget_reg_info_find(void) {
	RzGadgetInfo *info = rz_core_gadget_info_new(0x1000);
	mu_assert_notnull(info, "gadget info");
	RzGadgetRegInfo reg = {
		.name = "rax",
		.is_mem_read = true,
		.init_val = 1,
		.new_val = 2,
		.bits = 64,
	};
	rz_list_append(info->dependencies, rz_core_gadget_reg_info_dup(&reg));

	RzPVector *found = rz_core_gadget_reg_info_find(info, "rbx");
	mu_assert_true(rz_pvector_empty(found), "unknown register");
	rz_pvector_free(found);
	found = rz_core_gadget_reg_info_find(info, "rax");
	mu_assert_eq(rz_pvector_len(found), 1, "known register");
	const RzGadgetRegInfo *copy = rz_pvector_at(found, 0);
	mu_assert_streq(copy->name, "rax", "name");
	mu_assert_true(copy->is_mem_read, "memory read");
	mu_assert_eq(copy->new_val, 2, "new value");
	mu_assert_eq(copy->bits, 64, "bits");
	// the result does not share anything with the gadget info
	rz_pvector_free(found);
	mu_assert_true(rz_core_gadget_reg_info_has_event(info, RZ_GADGET_EVENT_MEM_READ, "rax"), "dependency is still there");
	rz_core_gadget_info_free(info);
	mu_end;
}

static void count_interrupts(void *user) {
	(*(int *)user)++;
}

bool test_asm_strsearch(void) {
	RzCore *core = core_with_code("x86", 32, 0x10, "5051c3");
	mu_assert_notnull(core, "core");
	mu_assert_null(rz_core_asm_strsearch(core, ";", 0, 0x40, 0, 0, 0, 0), "nothing to search");
	mu_assert_null(rz_core_asm_strsearch(core, "push;(", 0, 0x40, 0, 1, 0, 0), "invalid expression");

	int count = 0;
	rz_interrupt_break_push(core->intr, count_interrupts, &count);
	rz_asm_set_pc(core->rasm, 0x1234);
	RzList *hits = rz_core_asm_strsearch(core, " push ecx;ret", 0, 0x40, 0, 0, 0, 0);
	mu_assert_notnull(hits, "hits");
	mu_assert_eq(rz_list_length(hits), 1, "one hit");
	mu_assert_true(hit_is(hits, 0, 0x11, 2), "hit");
	rz_list_free(hits);
	mu_assert_ptreq(core->intr->current_user, &count, "the handler of the caller is kept");
	rz_interrupt_break_pop(core->intr);
	rz_core_free(core);
	mu_end;
}

bool test_asm_back_disassemble(void) {
	// mov eax, [ebp-4]; mov ebx, eax; call 0x43 in front of 0x40
	RzCore *core = core_with_code("x86", 32, 0x36, "8b45fc89c3e800000000");
	mu_assert_notnull(core, "core");

	RzList *hits = rz_core_asm_back_disassemble_byte(core, 0x40, 6, 5, 4);
	mu_assert_notnull(hits, "hits of every address");
	mu_assert_eq(rz_list_length(hits), 6, "number of hits");
	mu_assert_true(hit_is(hits, 0, 0x3b, 5), "the call");
	mu_assert_true(hit_is(hits, 5, 0x40, 2), "the instruction at the address");
	rz_list_free(hits);

	hits = rz_core_asm_back_disassemble_byte(core, 0x40, 0, 5, 0);
	mu_assert_notnull(hits, "empty list");
	mu_assert_true(rz_list_empty(hits), "no bytes");
	rz_list_free(hits);

	hits = rz_core_asm_back_disassemble_instr(core, 0x40, 10, 5, 0);
	mu_assert_notnull(hits, "hits of instructions");
	const RzCoreAsmHit *last = NULL, *hit;
	RzListIter *iter;
	rz_list_foreach (hits, iter, hit) {
		mu_assert_true(hit->len > 0, "length");
		mu_assert_true(!last || last->addr < hit->addr, "sorted");
		last = hit;
	}
	mu_assert_notnull(last, "there are hits");
	mu_assert_true(last->addr == 0x3b && last->len == 5, "the call is the last hit");
	rz_list_free(hits);

	hits = rz_core_asm_back_disassemble_instr(core, 0x40, 3, 5, 8);
	mu_assert_notnull(hits, "empty list");
	mu_assert_true(rz_list_empty(hits), "there are only bytes behind the address");
	rz_list_free(hits);

	hits = rz_core_asm_bwdisassemble(core, 0x40, 2, 0x10);
	mu_assert_notnull(hits, "hits");
	mu_assert_eq(rz_list_length(hits), 2, "two instructions");
	mu_assert_true(hit_is(hits, 0, 0x39, 2) || hit_is(hits, 0, 0x3c, 2), "first instruction");
	rz_list_free(hits);
	rz_core_free(core);

	// ffffffff is not an instruction, so there are fewer instructions than requested
	core = core_with_code("arm", 32, 0, "ffffffffffffffffffffffff0000a0e1");
	mu_assert_notnull(core, "core");
	hits = rz_core_asm_bwdisassemble(core, 0x10, 3, 0x10);
	mu_assert_notnull(hits, "hits");
	ut64 end = 0;
	rz_list_foreach (hits, iter, hit) {
		mu_assert_true(hit->len > 0, "length");
		end = hit->addr + hit->len;
	}
	mu_assert_true(end <= 0x10, "no hit behind the address");
	rz_list_free(hits);
	rz_core_free(core);
	mu_end;
}

bool test_asm_bwdisassemble_pc(void) {
	RzCore *core = core_with_code("arm", 32, 0, "0000a0e10110a0e10220a0e10330a0e10440a0e1");
	mu_assert_notnull(core, "core");
	// the program counter, which another function has left, does not matter
	for (ut64 pc = 0; pc < 4; pc++) {
		rz_asm_set_pc(core->rasm, pc);
		RzList *hits = rz_core_asm_bwdisassemble(core, 0x10, 2, 0x10);
		mu_assert_eq(rz_list_length(hits), 2, "instructions before the address");
		mu_assert_true(hit_is(hits, 0, 0x8, 4), "first instruction");
		mu_assert_true(hit_is(hits, 1, 0xc, 4), "second instruction");
		rz_list_free(hits);
	}
	rz_core_free(core);
	mu_end;
}

bool test_graph_format_from_string(void) {
	mu_assert_eq(rz_core_graph_format_from_string(NULL), RZ_CORE_GRAPH_FORMAT_ASCII_ART, "NULL");
	mu_assert_eq(rz_core_graph_format_from_string(""), RZ_CORE_GRAPH_FORMAT_ASCII_ART, "empty");
	mu_assert_eq(rz_core_graph_format_from_string(" "), RZ_CORE_GRAPH_FORMAT_ASCII_ART, "space");
	mu_assert_eq(rz_core_graph_format_from_string("j"), RZ_CORE_GRAPH_FORMAT_JSON, "j");
	mu_assert_eq(rz_core_graph_format_from_string("J"), RZ_CORE_GRAPH_FORMAT_JSON_DISASM, "J");
	mu_assert_eq(rz_core_graph_format_from_string("sdb"), RZ_CORE_GRAPH_FORMAT_SDB, "sdb");
	mu_assert_eq(rz_core_graph_format_from_string("x"), RZ_CORE_GRAPH_FORMAT_UNK, "unknown");
	mu_end;
}

bool test_basefind_without_strings(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	mu_assert_notnull(rz_core_file_open(core, "malloc://256", RZ_PERM_RW, 0), "file");
	RzBaseFindOpt options = {
		.max_threads = 1,
		.pointer_size = 32,
		.end_address = 0x10000,
		.alignment = RZ_BASEFIND_BASE_ALIGNMENT,
		.min_score = 1,
		.min_string_len = 10,
	};
	mu_assert_null(rz_basefind(core, &options), "no strings");
	rz_core_free(core);
	mu_end;
}

#define NOPS_SIZE 0x400

static ut64 nops_offset;
static RzInterrupt *nops_intr;

static bool nops_check(RzIO *io, const char *pathname, bool many) {
	return rz_str_startswith(pathname, "nops://");
}

static ut64 nops_lseek(RzIO *io, RzIODesc *desc, ut64 offset, int whence) {
	nops_offset = whence == RZ_IO_SEEK_SET ? offset : (whence == RZ_IO_SEEK_CUR ? nops_offset : NOPS_SIZE) + offset;
	return nops_offset;
}

// Interrupts the search when it reads the second block
static int nops_read(RzIO *io, RzIODesc *desc, ut8 *buf, size_t len) {
	if (nops_offset >= NOPS_SIZE) {
		return 0;
	}
	if (nops_offset >= 0x100) {
		rz_interrupt_raise(nops_intr);
	}
	len = RZ_MIN(len, NOPS_SIZE - nops_offset);
	memset(buf, 0x90, len);
	nops_offset += len;
	return len;
}

static int nops_close(RzIODesc *desc) {
	return 0;
}

static RzIODesc *nops_open(RzIO *io, const char *pathname, int perm, int mode);

static RzIOPlugin nops_plugin = {
	.name = "nops",
	.desc = "Instructions which interrupt the search",
	.license = "LGPL3",
	.uris = "nops://",
	.check = nops_check,
	.open = nops_open,
	.lseek = nops_lseek,
	.read = nops_read,
	.close = nops_close,
};

static RzIODesc *nops_open(RzIO *io, const char *pathname, int perm, int mode) {
	return rz_io_desc_new(io, &nops_plugin, pathname, perm, NULL);
}

bool test_asm_search_interrupted(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	nops_intr = core->intr;
	mu_assert_true(rz_io_plugin_add(core->io, &nops_plugin), "plugin");
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set(core->config, "search.in", "io.maps");
	rz_config_set(core->config, "search.flags", "false");
	mu_assert_notnull(rz_io_open_at(core->io, "nops://", RZ_PERM_R, 0644, 0, NULL), "open");
	char *hits = rz_core_cmd_str(core, "/ad nop");
	mu_assert_streq_free(hits, "", "hits of the interrupted search");

	rz_config_set_i(core->config, "search.from", 0);
	rz_config_set_i(core->config, "search.to", 1);
	hits = rz_core_cmd_str(core, "/ad nop");
	mu_assert_streq_free(hits,
		"0x00000000   # 1: nop\n"
		"0x00000001   # 1: nop\n",
		"hits of the next search");
	rz_core_free(core);
	mu_end;
}

int all_tests() {
	mu_run_test(test_cmp_print_lengths);
	mu_run_test(test_cmpwatch_add_twice);
	mu_run_test(test_gadget_reg_info_find);
	mu_run_test(test_asm_strsearch);
	mu_run_test(test_asm_back_disassemble);
	mu_run_test(test_asm_bwdisassemble_pc);
	mu_run_test(test_graph_format_from_string);
	mu_run_test(test_basefind_without_strings);
	mu_run_test(test_asm_search_interrupted);
	return tests_run != tests_passed;
}

mu_main(all_tests)
