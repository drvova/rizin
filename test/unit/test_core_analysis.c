// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/** \file
 * The functions of the core which analyze, search and print through the analysis.
 */

#include <rz_core.h>
#include "analysis_private.h"
#include "../../librz/core/core_private.h"
#include "minunit.h"

// deprecated, no header declares it
RZ_API bool rz_core_arg_set(RzCore *core, const char *cc, int num, ut64 val);

static RzCore *core_new(const char *arch, int bits) {
	RzCore *core = rz_core_new();
	rz_config_set(core->config, "asm.arch", arch);
	rz_config_set_i(core->config, "asm.bits", bits);
	rz_config_set_i(core->config, "scr.color", 0);
	rz_config_set_b(core->config, "scr.interactive", false);
	rz_core_file_open(core, "malloc://0x2000", RZ_PERM_RWX, 0);
	rz_core_bin_load(core, NULL, 0);
	return core;
}

static RzAnalysisFunction *add_function(RzCore *core, const char *name, ut64 addr, ut64 size) {
	RzAnalysisFunction *f = rz_analysis_create_function(core->analysis, name, addr, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb = rz_analysis_create_block(core->analysis, addr, size);
	// 4 bytes for each instruction
	for (ut64 i = 0; i < size / 4; i++) {
		rz_analysis_block_set_op_offset(bb, i, i * 4);
		bb->ninstr++;
	}
	rz_analysis_function_add_block(f, bb);
	rz_analysis_block_unref(bb);
	return f;
}

static bool test_arg_get_width(void) {
	RzCore *core = core_new("x86", 32);
	ut8 stack[16];
	for (size_t i = 0; i < 4; i++) {
		rz_write_le32(stack + i * 4, 0x11111111 * (i + 1));
	}
	rz_io_write_at(core->io, 0x100, stack, sizeof(stack));
	rz_core_reg_set_by_role_or_name(core, "SP", 0x100);
	mu_assert_eq(rz_core_arg_get(core, "stdcall", 0), 0x22222222, "first argument of 32 bits");
	mu_assert_eq(rz_core_arg_get(core, "stdcall", 1), 0x33333333, "second argument of 32 bits");
	rz_config_set_i(core->config, "asm.bits", 64);
	rz_core_reg_set_by_role_or_name(core, "SP", 0x100);
	mu_assert_eq(rz_core_arg_get(core, "stdcall", 0), 0x4444444433333333, "first argument of 64 bits");
	rz_core_free(core);
	mu_end;
}

static bool test_arg_set_uses_convention(void) {
	RzCore *core = core_new("x86", 64);
	mu_assert_true(rz_core_arg_set(core, "ms", 0, 0x1234), "set");
	mu_assert_eq(rz_core_reg_getv_by_role_or_name(core, "rcx"), 0x1234, "register of the given convention");
	mu_assert_eq(rz_core_reg_getv_by_role_or_name(core, "rdi"), 0, "register of the default convention");
	mu_assert_true(rz_core_arg_set(core, NULL, 0, 0x4321), "set");
	mu_assert_eq(rz_core_reg_getv_by_role_or_name(core, "rdi"), 0x4321, "register of the system calls");
	rz_core_free(core);
	mu_end;
}

static bool test_print_func_args_small_block(void) {
	RzCore *core = core_new("x86", 64);
	// call 0x100
	rz_io_write_at(core->io, 0, (const ut8 *)"\xe8\xfb\x00\x00\x00", 5);
	rz_io_write_at(core->io, 0x800, (const ut8 *)"the quick brown fox jumps over the lazy dog again and again", 60);
	add_function(core, "sym.imp.puts", 0x100, 4);
	rz_core_block_size(core, 4);
	rz_core_reg_set_by_role_or_name(core, "PC", 0);
	rz_core_reg_set_by_role_or_name(core, "rdi", 0x800);
	rz_cons_reset(core->cons);
	rz_core_print_func_args(core);
	mu_assert_streq(rz_cons_get_buffer(core->cons),
		" arg [0] -  s : 0x00000800 --> \"the quick brown fox jumps over the lazy dog again ...\"\n" Color_RESET, "arguments");
	rz_cons_reset(core->cons);
	rz_core_free(core);
	mu_end;
}

static bool test_boundaries_adjacent(void) {
	RzCore *core = core_new("x86", 64);
	RzAnalysisFunction *f = add_function(core, "first", 0x100, 0x10);
	RzAnalysisBlock *bb = rz_analysis_create_block(core->analysis, 0x110, 0x20);
	rz_analysis_function_add_block(f, bb);
	rz_analysis_block_unref(bb);
	RzInterval all = { UT64_MAX, 0 };
	rz_core_seek(core, 0x110, true);
	RzList *list = rz_core_get_boundaries_current_function_bb(core, all);
	mu_assert_eq(rz_list_length(list), 1, "one block");
	RzIOMap *map = rz_list_first_val(list);
	mu_assert_eq(map->itv.addr, 0x110, "address of the second block");
	mu_assert_eq(map->itv.size, 0x20, "size of the second block");
	rz_list_free(list);

	core->bin->is_debugger = true;
	rz_list_free(core->dbg->maps);
	core->dbg->maps = rz_debug_map_list_new();
	rz_list_append(core->dbg->maps, rz_debug_map_new("a", 0x0, 0x110, RZ_PERM_RW, 0));
	rz_list_append(core->dbg->maps, rz_debug_map_new("b", 0x110, 0x200, RZ_PERM_RW, 0));
	list = rz_core_get_boundaries_debug_maps(core, all, 0, 0, true);
	mu_assert_eq(rz_list_length(list), 1, "one map");
	map = rz_list_first_val(list);
	mu_assert_eq(map->itv.addr, 0x110, "address of the second map");
	rz_list_free(list);
	core->bin->is_debugger = false;
	rz_core_free(core);
	mu_end;
}

static RzAnalysisBlock *add_block(RzAnalysisFunction *f, ut64 addr, ut64 size) {
	RzAnalysisBlock *bb = rz_analysis_create_block(f->analysis, addr, size);
	rz_analysis_function_add_block(f, bb);
	rz_analysis_block_unref(bb);
	return bb;
}

static RzCmdStateOutput *state_new(RzCore *core, RzOutputMode mode) {
	RzCmdStateOutput *state = RZ_NEW0(RzCmdStateOutput);
	rz_cmd_state_output_init(state, mode, core);
	rz_cons_reset(core->cons);
	return state;
}

static void state_free(RzCmdStateOutput *state) {
	rz_cmd_state_output_fini(state);
	free(state);
}

static bool test_known_string(void) {
	RzCore *core = rz_core_new();
	mu_assert_true(rz_core_file_open_load(core, "bins/elf/strenc-guess-utf32le", 0, RZ_PERM_R, false), "open");
	RzBinObject *o = rz_bin_cur_object(core->bin);
	const RzPVector *strings = rz_bin_object_get_strings(o);
	size_t wide = 0;
	void **it;
	rz_pvector_foreach (strings, it) {
		RzBinString *known = *it;
		char *text = NULL;
		size_t size = 0;
		RzStrEnc encoding = RZ_STRING_ENC_GUESS;
		mu_assert_true(rz_core_get_string_at(core, known->vaddr, &text, &size, &encoding, false), "found");
		mu_assert_streq_free(text, known->string, "whole text");
		mu_assert_eq(size, known->size, "size");
		wide += strlen(known->string) > known->length;
	}
	mu_assert_true(wide > 0, "strings with more bytes than characters");
	rz_core_free(core);
	mu_end;
}

static bool test_blocks_print(void) {
	RzCore *core = core_new("x86", 64);
	RzAnalysisFunction *f = add_function(core, "f", 0x100000100, 0x10);
	add_block(f, 0x10, 0x10);
	add_block(f, 0x200000200, 0x10);
	RzCmdStateOutput *state = state_new(core, RZ_OUTPUT_MODE_QUIET);
	rz_core_analysis_bbs_info_print(core, f, state);
	mu_assert_streq(rz_cons_get_buffer(core->cons), "0x00000010\n0x100000100\n0x200000200\n", "sorted by address");
	state_free(state);

	RzAnalysisBlock *alone = rz_analysis_create_block(core->analysis, 0x40, 0x10);
	state = state_new(core, RZ_OUTPUT_MODE_QUIET);
	rz_core_analysis_bb_info_print(core, alone, 0x40, state);
	mu_assert_streq(rz_cons_get_buffer(core->cons), "0x00000040\n", "block without function");
	state_free(state);
	rz_analysis_block_unref(alone);

	rz_cons_reset(core->cons);
	rz_core_analysis_bbs_asciiart(core, f);
	mu_assert_strcontains(rz_cons_get_buffer(core->cons), "0x200000200", "bars");
	rz_cons_reset(core->cons);
	rz_core_free(core);
	mu_end;
}

static bool test_autoname(void) {
	RzCore *core = core_new("x86", 64);
	RzAnalysisFunction *puts_user = add_function(core, "fcn.00000100", 0x100, 0x10);
	rz_flag_set(core->flags, "fcn.00000100", 0x100, 0x10);
	rz_flag_set(core->flags, "sym.imp.puts", 0x400, 1);
	rz_analysis_xrefs_set(core->analysis, 0x100, 0x400, RZ_ANALYSIS_XREF_TYPE_CALL);
	RzAnalysisFunction *tty_user = add_function(core, "fcn.00000200", 0x200, 0x10);
	rz_flag_set(core->flags, "fcn.00000200", 0x200, 0x10);
	rz_flag_set(core->flags, "loc.isatty", 0x500, 1);
	rz_analysis_xrefs_set(core->analysis, 0x200, 0x500, RZ_ANALYSIS_XREF_TYPE_CALL);
	rz_core_analysis_autoname_all_fcns(core);
	mu_assert_streq(puts_user->name, "sub.puts_100", "name after a call");
	mu_assert_ptreq(rz_analysis_get_function_byname(core->analysis, "sub.puts_100"), puts_user, "found by the new name");
	mu_assert_null(rz_analysis_get_function_byname(core->analysis, "fcn.00000100"), "not found by the old name");
	mu_assert_notnull(rz_flag_get(core->flags, "sub.puts_100"), "flag");
	mu_assert_streq(tty_user->name, "sub.setup_tty_200", "no name of a call");
	rz_core_free(core);
	mu_end;
}

static bool test_called_location_becomes_function(void) {
	RzCore *core = core_new("x86", 64);
	RzAnalysisFunction *f = add_function(core, "loc.target", 0x100, 0x10);
	f->type = RZ_ANALYSIS_FCN_TYPE_LOC;
	rz_core_analysis_fcn(core, 0x100, 0x300, RZ_ANALYSIS_XREF_TYPE_CALL, 10);
	mu_assert_streq(f->name, "fcn.target", "name");
	mu_assert_ptreq(rz_analysis_get_function_byname(core->analysis, "fcn.target"), f, "found by the new name");
	mu_assert_null(rz_analysis_get_function_byname(core->analysis, "loc.target"), "not found by the old name");
	rz_core_free(core);
	mu_end;
}

static bool test_graph_to_recursive_caller(void) {
	RzCore *core = core_new("x86", 64);
	add_function(core, "recursive", 0x100, 0x10);
	add_function(core, "other", 0x200, 0x10);
	add_function(core, "caller", 0x300, 0x10);
	rz_analysis_xrefs_set(core->analysis, 0x104, 0x100, RZ_ANALYSIS_XREF_TYPE_CALL);
	rz_analysis_xrefs_set(core->analysis, 0x108, 0x100, RZ_ANALYSIS_XREF_TYPE_CALL);
	rz_core_seek(core, 0x100, true);
	RzList *paths = rz_core_analysis_graph_to(core, 0x204, 1);
	mu_assert_eq(rz_list_length(paths), 0, "no path");
	rz_list_free(paths);

	rz_analysis_xrefs_set(core->analysis, 0x304, 0x100, RZ_ANALYSIS_XREF_TYPE_CALL);
	rz_analysis_xrefs_set(core->analysis, 0x308, 0x200, RZ_ANALYSIS_XREF_TYPE_CALL);
	paths = rz_core_analysis_graph_to(core, 0x204, 1);
	mu_assert_eq(rz_list_length(paths), 1, "path through the caller");
	RzList *path = rz_list_first_val(paths);
	mu_assert_eq(rz_list_length(path), 2, "blocks");
	mu_assert_eq(((RzAnalysisBlock *)rz_list_first_val(path))->addr, 0x300, "first block");
	mu_assert_eq(((RzAnalysisBlock *)rz_list_last_val(path))->addr, 0x200, "last block");
	mu_assert_eq(core->offset, 0x100, "offset");
	rz_list_free(path);
	rz_list_free(paths);
	rz_core_free(core);
	mu_end;
}

static bool test_paths_depth(void) {
	RzCore *core = core_new("x86", 64);
	// three diamonds: each of 0x100, 0x120 and 0x140 jumps over the next block
	RzAnalysisFunction *f = add_function(core, "f", 0x100, 0x10);
	for (ut64 addr = 0x110; addr <= 0x160; addr += 0x10) {
		add_block(f, addr, 0x10);
	}
	for (ut64 addr = 0x100; addr < 0x160; addr += 0x20) {
		RzAnalysisBlock *bb = rz_analysis_get_block_at(core->analysis, addr);
		bb->jump = addr + 0x20;
		bb->fail = addr + 0x10;
		rz_analysis_get_block_at(core->analysis, addr + 0x10)->jump = addr + 0x20;
	}
	const char *up_to_4 = "pdb @@= 0x00000100 0x00000120 0x00000140 0x00000160 \n";
	const char *up_to_5 = "pdb @@= 0x00000100 0x00000120 0x00000140 0x00000160 \n"
			      "pdb @@= 0x00000100 0x00000120 0x00000140 0x00000150 0x00000160 \n"
			      "pdb @@= 0x00000100 0x00000120 0x00000130 0x00000140 0x00000160 \n"
			      "pdb @@= 0x00000100 0x00000110 0x00000120 0x00000140 0x00000160 \n";
	rz_cons_reset(core->cons);
	rz_core_analysis_paths(core, 0x100, 0x160, false, 5, false);
	mu_assert_streq(rz_cons_get_buffer(core->cons), up_to_4, "less than 5 blocks");
	rz_cons_reset(core->cons);
	rz_core_analysis_paths(core, 0x100, 0x160, false, 6, false);
	mu_assert_streq(rz_cons_get_buffer(core->cons), up_to_5, "less than 6 blocks");
	rz_cons_reset(core->cons);
	rz_config_set_i(core->config, "search.maxhits", 1);
	rz_core_analysis_paths(core, 0x100, 0x160, false, 0, false);
	mu_assert_streq(rz_cons_get_buffer(core->cons), up_to_4, "one hit");
	rz_cons_reset(core->cons);
	rz_core_free(core);
	mu_end;
}

static bool test_merge(void) {
	RzCore *core = core_new("x86", 64);
	RzAnalysisFunction *f = add_function(core, "high", 0x200, 0x10);
	add_function(core, "low", 0x100, 0x10);
	rz_core_analysis_fcn_merge(core, 0x200, 0x100);
	mu_assert_eq(rz_analysis_function_list_size(core->analysis), 1, "one function");
	mu_assert_ptreq(rz_analysis_get_function_at(core->analysis, 0x100), f, "starts at the lower address");
	mu_assert_eq(rz_pvector_len(f->bbs), 2, "all blocks");
	rz_core_free(core);
	mu_end;
}

static bool test_cycles_of_endless_loop(void) {
	RzCore *core = core_new("x86", 64);
	// jne 0
	rz_io_write_at(core->io, 0, (const ut8 *)"\x75\xfe\x90\xc3", 4);
	RzList *hooks = rz_core_analysis_cycles(core, 5);
	mu_assert_true(rz_list_length(hooks) > 0, "hooks");
	RzListIter *it;
	RzAnalysisCycleHook *hook;
	rz_list_foreach (hooks, it, hook) {
		mu_assert_true(hook->cycles <= 5, "cycles");
	}
	rz_list_free(hooks);
	rz_core_free(core);
	mu_end;
}

static void count_value(RzCore *core, ut64 from, ut64 to, int vsize, void *user) {
	ut64 *found = user;
	*found = from;
}

static bool test_value_at_end_of_range(void) {
	RzCore *core = core_new("x86", 64);
	rz_io_write_at(core->io, 0x108, (const ut8 *)"\x00\x02\x00\x00\x00\x00\x00\x00", 8);
	core->search->align = 1;
	ut64 found = 0;
	RzInterval range = { 0x108, 8 };
	mu_assert_eq(rz_core_search_value_in_range(core, range, 0x100, 0x300, 8, count_value, &found), 1, "range of one value");
	mu_assert_eq(found, 0x108, "address");

	rz_io_write_at(core->io, 0x500, (const ut8 *)"the text", 9);
	rz_core_add_string_ref(core, 0, 0x500);
	mu_assert_notnull(rz_meta_get_at(core->analysis, 0x500, RZ_META_TYPE_STRING, NULL), "string without ESIL");
	rz_core_free(core);
	mu_end;
}

static bool test_everything_interrupted(void) {
	RzCore *core = core_new("x86", 64);
	rz_config_set_b(core->config, "analysis.calls", false);
	rz_flag_set(core->flags, "section.text", 0x100, 0x100);
	rz_core_seek(core, 0x123, true);
	char *backend = rz_str_dup(rz_config_get(core->config, "dbg.backend"));
	rz_interrupt_break_push(core->intr, NULL, NULL);
	rz_interrupt_set_breaked(core->intr, true);
	char *handler = rz_str_dup("native");
	mu_assert_false(rz_core_analysis_everything(core, false, handler), "interrupted");
	free(handler);
	rz_interrupt_break_pop(core->intr);
	mu_assert_false(rz_config_get_b(core->config, "analysis.calls"), "analysis.calls");
	mu_assert_streq_free(backend, rz_config_get(core->config, "dbg.backend"), "dbg.backend");
	mu_assert_eq(core->offset, 0x123, "offset");
	rz_core_free(core);
	mu_end;
}

static bool test_signature_returning_pointer(void) {
	RzCore *core = core_new("x86", 64);
	RzAnalysisFunction *f = add_function(core, "f", 0x100, 0x10);
	mu_assert_true(rz_core_analysis_function_set_signature(core, f, "char *foo(int a)"), "set");
	mu_assert_streq(f->name, "foo", "name");
	mu_assert_true(rz_core_analysis_function_set_signature(core, f, "int **  bar (int a)"), "set");
	mu_assert_streq(f->name, "bar", "name");
	rz_core_free(core);
	mu_end;
}

static bool test_continue_without_esil(void) {
	RzCore *core = core_new("x86", 64);
	// nop; syscall
	rz_io_write_at(core->io, 0, (const ut8 *)"\x90\x90\x0f\x05\xc3", 5);
	rz_core_block_read(core);
	mu_assert_true(rz_core_analysis_continue_until_syscall(core), "syscall");
	mu_assert_eq(rz_core_reg_getv_by_role_or_name(core, "PC"), 2, "at the syscall");
	rz_core_free(core);
	core = core_new("x86", 64);
	// nop; call 0x100
	rz_io_write_at(core->io, 0, (const ut8 *)"\x90\xe8\xfa\x00\x00\x00", 6);
	rz_core_block_read(core);
	mu_assert_true(rz_core_analysis_continue_until_call(core), "call");
	mu_assert_eq(rz_core_reg_getv_by_role_or_name(core, "PC"), 1, "at the call");
	rz_core_free(core);
	mu_end;
}

static bool test_coverage_up_to_end_of_map(void) {
	RzCore *core = core_new("x86", 64);
	add_function(core, "last", 0x1ff0, 0x10);
	mu_assert_eq(rz_core_analysis_coverage_count(core), 0x10, "size of the function");
	rz_core_free(core);
	mu_end;
}

static bool test_name_at_address(void) {
	RzCore *core = core_new("x86", 64);
	// call 0x100
	rz_io_write_at(core->io, 0x20, (const ut8 *)"\xe8\xdb\x00\x00\x00", 5);
	rz_flag_set(core->flags, "target", 0x100, 1);
	RzCoreAnalysisName *name = rz_core_analysis_name(core, 0x20);
	mu_assert_notnull(name, "name");
	mu_assert_eq(name->type, RZ_CORE_ANALYSIS_NAME_TYPE_FLAG, "type");
	mu_assert_streq(name->name, "target", "name");
	mu_assert_eq(name->offset, 0x100, "offset");
	rz_core_analysis_name_free(name);
	mu_assert_true(rz_core_analysis_rename(core, "renamed", 0x20), "rename");
	mu_assert_eq(rz_flag_get(core->flags, "renamed")->offset, 0x100, "renamed flag");
	rz_core_free(core);
	mu_end;
}

static bool test_source_line_without_lines(void) {
	RzCore *core = core_new("x86", 64);
	RzAnalysisFunction *f = add_function(core, "f", 0x100, 0x10);
	mu_assert_null(rz_analysis_function_sourceline_information(core, f), "no line");
	rz_core_free(core);
	mu_end;
}

static bool test_ops_size(void) {
	RzCore *core = core_new("x86", 64);
	ut8 nops[16];
	memset(nops, 0x90, sizeof(nops));
	mu_assert_eq(rz_core_analysis_ops_size(core, 0x100, nops, sizeof(nops), 16), 16, "all bytes");
	mu_assert_eq(rz_core_analysis_ops_size(core, 0x100, nops, sizeof(nops), 5), 5, "5 instructions");
	rz_core_free(core);
	mu_end;
}

/// The end of the buffer counts also if the addresses start again at 0 behind it.
static bool test_ops_size_at_end_of_addresses(void) {
	RzCore *core = core_new("mips", 32);
	ut8 *cut = calloc(1, 7);
	mu_assert_notnull(cut, "7 bytes");
	mu_assert_eq(rz_core_analysis_ops_size(core, UT64_MAX - 7, cut, 7, 16), 8, "cut instruction");
	free(cut);
	ut8 nops[32] = { 0 };
	mu_assert_eq(rz_core_analysis_ops_size(core, UT64_MAX - 7, nops, sizeof(nops), 5), 20, "over the end");
	rz_core_free(core);
	mu_end;
}

/// The iterator frees what the plugin allocated for an instruction it rejects.
static bool test_ops_until_invalid(void) {
	RzCore *core = core_new("x86", 64);
	mu_assert_true(rz_io_write_at(core->io, 0x100, (const ut8 *)"\x90\x06\x90", 3), "write");
	RzIterator iter = { 0 };
	mu_assert_true(rz_core_analysis_op_chunk_iter(core, 0x100, 3, 0, RZ_ANALYSIS_OP_MASK_DISASM, &iter), "iterator");
	RzAnalysisOp *op = rz_iterator_next(&iter);
	mu_assert_notnull(op, "nop");
	mu_assert_eq(op->size, 1, "size of nop");
	mu_assert_null(rz_iterator_next(&iter), "invalid instruction");
	rz_iterator_fini(&iter);
	rz_core_free(core);
	mu_end;
}

static bool test_value_pointers_keep_config(void) {
	RzCore *core = core_new("mips", 32);
	rz_config_set(core->config, "analysis.in", "io.map");
	rz_config_set_i(core->config, "search.align", 2);
	rz_core_analysis_value_pointers(core, RZ_OUTPUT_MODE_STANDARD);
	mu_assert_streq(rz_config_get(core->config, "analysis.in"), "io.map", "analysis.in");
	mu_assert_eq(rz_config_get_i(core->config, "search.align"), 2, "search.align");
	rz_core_free(core);
	mu_end;
}

static bool test_rom_with_nameless_section(void) {
	RzCore *core = core_new("x86", 64);
	RzPlatformTarget *target = rz_analysis_get_arch_target(core->analysis);
	target->profile->rom_address = 0x100;
	target->profile->rom_size = 0x200;
	RzBinObject o = { 0 };
	o.sections = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	rz_pvector_push(o.sections, RZ_NEW0(RzBinSection));
	mu_assert_true(rz_analysis_add_device_peripheral_map(&o, core->analysis), "added");
	mu_assert_eq(rz_pvector_len(o.sections), 2, "sections");
	mu_assert_false(rz_analysis_add_device_peripheral_map(&o, core->analysis), "added already");
	rz_pvector_free(o.sections);
	rz_core_free(core);
	mu_end;
}

static bool test_stats_from_offset(void) {
	RzCore *core = core_new("x86", 64);
	add_function(core, "f", 0x1010, 0x20);
	rz_meta_set(core->analysis, RZ_META_TYPE_COMMENT, 0x1040, 1, "last byte");
	RzCoreAnalysisStats *stats = rz_core_analysis_get_stats(core, 0x1000, 0x1040, 0x10);
	mu_assert_eq(rz_vector_len(&stats->blocks), 5, "blocks");
	for (size_t i = 0; i < 5; i++) {
		RzCoreAnalysisStatsItem *item = rz_vector_index_ptr(&stats->blocks, i);
		mu_assert_eq(item->in_functions, i == 1 || i == 2, "covered by the function");
		mu_assert_eq(item->perm, RZ_PERM_RWX, "permissions");
		mu_assert_eq(item->comments, i == 4, "comments");
	}
	rz_core_analysis_stats_free(stats);
	rz_core_free(core);
	mu_end;
}

static bool test_function_until_keeps_limits(void) {
	RzCore *core = core_new("x86", 64);
	rz_config_set(core->config, "analysis.limits", "false");
	rz_core_analysis_function_until(core, 0x10);
	mu_assert_streq(rz_config_get(core->config, "analysis.limits"), "false", "analysis.limits");
	mu_assert_eq(rz_config_get_i(core->config, "analysis.to"), UT64_MAX, "analysis.to");
	rz_core_free(core);
	mu_end;
}

/**
 * \brief Analyzes a function at 0x100 whose code calls printf at 0x1f8, with its format at 0x300
 */
static RzCore *core_with_printf(const char *code, size_t size, const char *format) {
	RzCore *core = rz_core_new();
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	rz_config_set(core->config, "asm.os", "linux");
	rz_core_file_open(core, "malloc://0x2000", RZ_PERM_RWX, 0);
	rz_core_bin_load(core, NULL, 0);
	rz_io_write_at(core->io, 0x100, (const ut8 *)code, size);
	rz_io_write_at(core->io, 0x1f8, (const ut8 *)"\xc3", 1);
	rz_io_write_at(core->io, 0x300, (const ut8 *)format, strlen(format) + 1);
	rz_flag_set(core->flags, "sym.imp.printf", 0x1f8, 1);
	rz_core_analysis_function_add(core, "sym.imp.printf", 0x1f8, false);
	rz_core_analysis_function_add(core, NULL, 0x100, false);
	rz_core_seek(core, 0x100, true);
	rz_core_analysis_esil_reinit(core);
	rz_core_analysis_esil_init_mem(core, NULL, UT64_MAX, UT32_MAX);
	return core;
}

static bool test_types_of_format(void) {
	// push rbp; mov rbp, rsp; sub rsp, 0x20; mov rdx, [rbp - 0x10]; mov esi, [rbp - 4]
	// lea rdi, [0x300]; mov eax, 0; call 0x1f8; leave; ret
	const char code[] = "\x55\x48\x89\xe5\x48\x83\xec\x20\x48\x8b\x55\xf0\x8b\x75\xfc"
			    "\x48\x8d\x3d\xea\x01\x00\x00\xb8\x00\x00\x00\x00\xe8\xd8\x00\x00\x00\xc9\xc3";
	const char *formats[] = { "%d %s", "%d %s\n", "100%%d %d%%%5s" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(formats); i++) {
		RzCore *core = core_with_printf(code, sizeof(code) - 1, formats[i]);
		mu_assert_true(rz_core_analysis_types_propagation(core), "propagated");
		RzAnalysisFunction *f = rz_analysis_get_function_at(core->analysis, 0x100);
		RzAnalysisVar *number = rz_analysis_function_get_stack_var_at(f, -0xc);
		RzAnalysisVar *text = rz_analysis_function_get_stack_var_at(f, -0x18);
		const RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
		mu_assert_streq_free(rz_type_as_string(typedb, number->type), "int", formats[i]);
		mu_assert_streq_free(rz_type_as_string(typedb, text->type), "const char *", formats[i]);
		rz_core_free(core);
	}
	mu_end;
}

static bool test_types_of_overlapping_variables(void) {
	// push rbp; mov rbp, rsp; lea rax, [0x300]; mov [rbp - 0x10], rax; pop rbp; ret
	const char code[] = "\x55\x48\x89\xe5\x48\x8d\x05\xf5\x01\x00\x00\x48\x89\x45\xf0\x5d\xc3";
	RzCore *core = core_with_printf(code, sizeof(code) - 1, "a string");
	rz_flag_space_set(core->flags, "strings");
	rz_flag_set(core->flags, "str.a_string", 0x300, 9);
	rz_flag_space_set(core->flags, NULL);
	RzAnalysisFunction *f = rz_analysis_get_function_at(core->analysis, 0x100);
	rz_analysis_function_delete_all_vars(f);
	RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	// both are used by the store, the second type covers the first variable
	const st64 offsets[] = { -0x14, -0x18 };
	const char *names[] = { "covered", "text" };
	for (size_t i = 0; i < 2; i++) {
		RzAnalysisVarStorage stor;
		rz_analysis_var_storage_init_stack(&stor, offsets[i]);
		RzType *type = rz_type_identifier_of_base_type_str(typedb, "int32_t");
		RzAnalysisVar *var = rz_analysis_function_set_var(f, &stor, type, 4, names[i]);
		rz_type_free(type);
		rz_analysis_var_set_access(var, "rbp", 0x10b, RZ_ANALYSIS_VAR_ACCESS_TYPE_WRITE, 0);
	}
	mu_assert_eq(rz_pvector_len(rz_analysis_function_get_vars_used_at(f, 0x10b)), 2, "used variables");
	mu_assert_true(rz_core_analysis_types_propagation(core), "propagated");
	mu_assert_null(rz_analysis_function_get_var_byname(f, "covered"), "covered variable");
	RzAnalysisVar *text = rz_analysis_function_get_var_byname(f, "text");
	mu_assert_notnull(text, "variable");
	mu_assert_streq_free(rz_type_as_string(typedb, text->type), "const char *", "type");
	rz_core_free(core);
	mu_end;
}

static bool test_types_without_program_counter(void) {
	RzCore *core = core_new("x86", 64);
	RzAnalysisFunction *f = add_function(core, "f", 0x100, 0x10);
	rz_core_analysis_esil_reinit(core);
	rz_reg_set_profile_string(rz_analysis_get_reg(core->analysis), "gpr eax .32 0 0\n");
	rz_interrupt_break_push(core->intr, NULL, NULL);
	size_t depth = rz_stack_size(core->intr->break_stack);
	rz_core_analysis_type_match(core, f, NULL);
	mu_assert_eq(rz_stack_size(core->intr->break_stack), depth, "handlers of interruptions");
	rz_interrupt_break_pop(core->intr);
	rz_core_free(core);
	mu_end;
}

// A command which prints instructions tells how many bytes it used
static bool test_print_instructions_size(void) {
	RzCore *core = core_new("x86", 64);
	ut8 code[] = { 0x90, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x06, 0xc3 };
	mu_assert_eq(rz_core_print_disasm_instructions_with_buf(core, 0, code, sizeof(code), 2), 6, "two instructions");
	mu_assert_eq(rz_core_print_disasm_instructions_with_buf(core, 0, code, sizeof(code), 0), 8, "the whole buffer");
	rz_core_free(core);
	mu_end;
}

static int count_writes(RzAnalysisEsil *esil, ut64 addr, const ut8 *buf, int len) {
	return 0;
}

static bool test_print_disasm_keeps_esil_hook(void) {
	RzCore *core = core_new("x86", 64);
	rz_core_cmd0(core, "aei");
	RzAnalysisEsil *esil = rz_analysis_get_esil(core->analysis);
	mu_assert_notnull(esil, "esil");
	esil->cb.hook_mem_write = count_writes;
	ut8 code[] = { 0x90, 0x90 };
	rz_core_print_disasm(core, 0, code, sizeof(code), 2, NULL, NULL);
	mu_assert_ptreq(esil->cb.hook_mem_write, count_writes, "hook of the caller");
	rz_core_free(core);
	mu_end;
}

// jmp $ with asm.strip=jmp prints nothing and never ends on its own
static bool test_emulated_disasm_interrupted(void) {
	RzCore *core = core_new("x86", 64);
	rz_core_cmd0(core, "aei");
	rz_io_write_at(core->io, 0, (const ut8 *)"\xeb\xfe", 2);
	rz_config_set(core->config, "asm.strip", "jmp");
	RzCmdStateOutput state;
	rz_cmd_state_output_init(&state, RZ_OUTPUT_MODE_STANDARD, core);
	rz_interrupt_break_push(core->intr, NULL, NULL);
	rz_interrupt_set_breaked(core->intr, true);
	mu_assert_eq(rz_core_disasm_pde(core, 4, &state), 0, "stops at once");
	rz_interrupt_break_pop(core->intr);
	rz_cmd_state_output_fini(&state);
	rz_core_free(core);
	mu_end;
}

// The texts of instructions are released in all modes, which a build with leak detection checks
static bool test_print_instructions_ownership(void) {
	RzCore *core = core_new("x86", 64);
	// mov dword [rax + rbx*8 + 0x12345678], 0x12345678
	ut8 code[] = { 0xc7, 0x84, 0xd8, 0x78, 0x56, 0x34, 0x12, 0x78, 0x56, 0x34, 0x12, 0x06 };
	const char *options[] = { "asm.instr", "asm.sub.names", "asm.imm.trim" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(options); i++) {
		rz_config_toggle(core->config, options[i]);
		mu_assert_eq(rz_core_disasm_pdi_with_buf(core, 0, code, 2, sizeof(code), 0), 0, "no error");
		mu_assert_eq(rz_core_print_disasm_instructions_with_buf(core, 0, code, sizeof(code), 2), sizeof(code), "all bytes");
	}
	rz_core_free(core);
	mu_end;
}

// The operand has 16 bytes, but only 8 can be a pointer to another flag
static bool test_print_disasm_wide_operand(void) {
	RzCore *core = core_new("arm", 64);
	rz_core_cmd0(core, "f aav.aav.0x100 @ 0x100");
	ut8 code[] = { 0x00, 0x08, 0x00, 0x9c }; // ldr q0, 0x100
	rz_core_print_disasm(core, 0, code, sizeof(code), 1, NULL, NULL);
	const char *text = rz_cons_get_buffer(core->cons);
	mu_assert_notnull(text, "text");
	mu_assert_notnull(strstr(text, "aav.aav.0x100"), "name of the operand");
	rz_core_free(core);
	mu_end;
}

static bool test_types_rename_with_owned_names(void) {
	RzCore *core = core_new("x86", 64);
	RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	char *error_msg = NULL;
	mu_assert_eq(rz_type_parse_string(typedb, "struct foo_type { int bar_type; }; struct foo_type user(int n);", &error_msg), 0, "parse");
	RzAnalysisFunction *f = add_function(core, "f", 0x100, 4);
	RzAnalysisFunction *g = add_function(core, "g", 0x200, 4);
	f->ret_type = rz_type_identifier_of_base_type_str(typedb, "foo_type");
	g->ret_type = rz_type_identifier_of_base_type_str(typedb, "foo_type");
	mu_assert_notnull(f->ret_type, "type");
	mu_assert_notnull(g->ret_type, "type");

	// The type which owns both names is freed
	RzBaseType *btype = rz_type_db_get_base_type(typedb, "foo_type");
	RzTypeStructMember *member = rz_vector_index_ptr(&btype->struct_data.members, 0);
	mu_assert_true(rz_core_types_rename(core, btype->name, member->name), "names of the type itself");
	mu_assert_streq(f->ret_type->identifier.name, "bar_type", "first function");
	mu_assert_streq(g->ret_type->identifier.name, "bar_type", "second function");

	// The name which the first function owns is replaced before the second one is renamed
	mu_assert_true(rz_core_types_rename(core, f->ret_type->identifier.name, "baz_type"), "name of a function");
	mu_assert_streq(f->ret_type->identifier.name, "baz_type", "first function");
	mu_assert_streq(g->ret_type->identifier.name, "baz_type", "second function");
	rz_core_free(core);
	mu_end;
}

int all_tests() {
	mu_run_test(test_arg_get_width);
	mu_run_test(test_arg_set_uses_convention);
	mu_run_test(test_print_func_args_small_block);
	mu_run_test(test_boundaries_adjacent);
	mu_run_test(test_known_string);
	mu_run_test(test_blocks_print);
	mu_run_test(test_autoname);
	mu_run_test(test_called_location_becomes_function);
	mu_run_test(test_graph_to_recursive_caller);
	mu_run_test(test_paths_depth);
	mu_run_test(test_merge);
	mu_run_test(test_cycles_of_endless_loop);
	mu_run_test(test_value_at_end_of_range);
	mu_run_test(test_everything_interrupted);
	mu_run_test(test_signature_returning_pointer);
	mu_run_test(test_continue_without_esil);
	mu_run_test(test_coverage_up_to_end_of_map);
	mu_run_test(test_name_at_address);
	mu_run_test(test_source_line_without_lines);
	mu_run_test(test_ops_size);
	mu_run_test(test_ops_size_at_end_of_addresses);
	mu_run_test(test_ops_until_invalid);
	mu_run_test(test_value_pointers_keep_config);
	mu_run_test(test_rom_with_nameless_section);
	mu_run_test(test_stats_from_offset);
	mu_run_test(test_function_until_keeps_limits);
	mu_run_test(test_types_of_format);
	mu_run_test(test_types_of_overlapping_variables);
	mu_run_test(test_types_without_program_counter);
	mu_run_test(test_print_instructions_size);
	mu_run_test(test_print_disasm_keeps_esil_hook);
	mu_run_test(test_emulated_disasm_interrupted);
	mu_run_test(test_print_instructions_ownership);
	mu_run_test(test_print_disasm_wide_operand);
	mu_run_test(test_types_rename_with_owned_names);
	return tests_passed != tests_run;
}

mu_main(all_tests)
