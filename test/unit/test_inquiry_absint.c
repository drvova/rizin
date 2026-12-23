// SPDX-FileCopyrightText: 2026 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include "../../librz/inquiry/absint/absint_priv.h"

#include "minunit.h"

typedef struct test_absint_t {
	RzAnalysis *analysis;
	RzIO *io;
	RzILCache *il_cache;
	RzAbsIntInstance *inst;
	/**
	 * Served for its address in place of what the cache lifts. Every other address then fails
	 * to lift, which leaves successors uninterpreted but still records the edges to them and their entry states.
	 */
	const RzILCacheBlock *handmade;
	RzAbsIntIOReadResult io_result; ///< what every read gives
} TestInterp;

static RzAbsIntIOReadResult io_read(RzAbsIntIOReadRequest *req, void *user) {
	TestInterp *interp = user;
	return interp->io_result;
}

static RzAbsIntLiftBlockResult lift_block(ut64 addr, const RzILCacheBlock **block_out, void *user) {
	TestInterp *interp = user;
	if (interp->handmade) {
		if (addr != interp->handmade->addr) {
			return RZ_ABSINT_LIFT_BLOCK_RESULT_FAILED;
		}
		*block_out = interp->handmade;
		return RZ_ABSINT_LIFT_BLOCK_RESULT_OK;
	}
	const RzILCacheBlock *block = rz_il_cache_lift_il_block(interp->il_cache, addr);
	if (block) {
		*block_out = block;
		return RZ_ABSINT_LIFT_BLOCK_RESULT_OK;
	}
	return RZ_ABSINT_LIFT_BLOCK_RESULT_FAILED;
}

static TestInterp *interp_new(const char *arch, int bits, ut64 baddr, const char *url) {
	// for debugging, uncomment:
	// eprintf("rz -a %s -b %d -m 0x%" PFMT64x " %s\n", arch, bits, baddr, url);
	TestInterp *interp = RZ_NEW0(TestInterp);
	interp->analysis = rz_analysis_new(NULL);
	rz_analysis_use(interp->analysis, arch);
	rz_analysis_set_bits(interp->analysis, bits);
	interp->io = rz_io_new();
	interp->io->va = 1;
	interp->io_result = RZ_ABSINT_IO_READ_RESULT_TOP; // most tests do not care about contents, just make the interpreter continue
	interp->il_cache = rz_il_cache_new(interp->analysis, interp->io, RZ_IL_CACHE_CONFIG_NOP_UNLIFTED);
	RzAbsIntConfig config = {
		.val_domain = rz_absint_builtin_value_domain(RZ_ABSINT_VALUE_DOMAIN_CONST),
		.cb_user = interp,
		.io_read = io_read,
		.lift_block = lift_block
	};
	interp->inst = rz_absint_instance_new(interp->analysis, &config);
	RzIODesc *desc = rz_io_open_at(interp->io, url, RZ_PERM_RX, 0644, baddr, NULL);
	if (!desc) {
		mu_perror("load code");
		return NULL;
	}
	return interp;
}

static void interp_free(TestInterp *interp) {
	rz_absint_instance_free(interp->inst);
	rz_il_cache_free(interp->il_cache);
	rz_io_free(interp->io);
	rz_analysis_free(interp->analysis);
	free(interp);
}

static size_t do_extract_blocks(RzAbsIntResult *res, RzAbsIntBlock *blocks[], size_t count) {
	size_t r = 0;
	RzIntervalTreeIter it;
	RzAbsIntBlock *block;
	rz_interval_tree_foreach (&res->blocks, it, block) {
		if (r < count) {
			blocks[r] = block;
		}
		r++;
	}
	return r;
}

static ut64 block_start(RzAbsIntBlock *block) {
	return block->entry_state->pc;
}

static ut64 block_end(RzAbsIntBlock *block) {
	return block->node->end + 1;
}

#define STR_HELPER(x) #x
#define STR(x)        STR_HELPER(x)

/** Extract single result from interp as well as its blocks into local vars for easy assertion */
#define EXTRACT_RESULT(code, res, blocks_count) \
	mu_assert_eq(code, RZ_ABSINT_RESULT_OK, "result code"); \
	mu_assert_notnull(res, "result"); \
	RzAbsIntBlock *blocks[blocks_count] = { 0 }; \
	mu_assert_eq(do_extract_blocks(res, blocks, blocks_count), blocks_count, "blocks count")

#define ASSERT_BLOCK(i, start, end, is_fallthru, jump) \
	do { \
		mu_assert_eq(block_start(blocks[i]), start, "block " STR(i) " start"); \
		mu_assert_eq(block_end(blocks[i]), end, "block " STR(i) " end"); \
		mu_assert_eq(blocks[i]->is_fallthrough, (is_fallthru), "fallthrough"); \
		if ((jump) != UT64_MAX) { \
			mu_assert_eq(rz_vector_len(&blocks[i]->jump_targets), 1, "jump targets count"); \
			mu_assert_eq(*(ut64 *)rz_vector_index_ptr(&blocks[i]->jump_targets, 0), (jump), "jump"); \
		} else { \
			mu_assert_eq(rz_vector_len(&blocks[i]->jump_targets), 0, "jump targets count"); \
		} \
	} while (0)

#define ASSERT_XREF(i, from_v, to_v, type_v) \
	do { \
		RzAnalysisXRef *xref = rz_vector_index_ptr(&res->xrefs, i); \
		mu_assert_eq(xref->from, from_v, "xref " STR(i) " from"); \
		mu_assert_eq(xref->to, to_v, "xref " STR(i) " to"); \
		mu_assert_eq(xref->type, type_v, "xref " STR(i) " type"); \
	} while (0)

#define ASSERT_ANALYSIS_BLOCK(block, start, end, jumpv, failv) \
	do { \
		mu_assert_eq(((RzAnalysisBlock *)block)->addr, (start), "analysis block start"); \
		mu_assert_eq(((RzAnalysisBlock *)block)->size, (end) - (start), "analysis block size"); \
		mu_assert_eq(((RzAnalysisBlock *)block)->jump, jumpv, "analysis block jump"); \
		mu_assert_eq(((RzAnalysisBlock *)block)->fail, failv, "analysis block fail"); \
	} while (0)

static size_t blocks_count(RzAbsIntRunContext *ctx) {
	size_t r = 0;
	RzIntervalTreeIter it;
	RzAbsIntBlock *block;
	rz_interval_tree_foreach (&ctx->blocks, it, block) {
		r++;
	}
	return r;
}

typedef bool (*SingleEffectCheck)(RzAbsIntInstance *inst, RzAbsIntResult *res, void *user);

/**
 * Run the interpreter on a program consisting of a single instruction whose IL
 * is \p effect, then run \p check on the result.
 *
 * The globals are the AArch64 registers, all top when \p effect is evaluated.
 *
 * \return true iff the interpreter succeeded and \p check returned true
 */
static bool run_single_effect_check(RZ_OWN RzILOpEffect *effect, SingleEffectCheck check, void *user) {
	bool ret = false;
	TestInterp *interp = interp_new("arm", 64, 0, "hex://1f2003d5");
	if (!interp) {
		rz_il_op_effect_free(effect);
		return false;
	}
	RzILCacheInsnPkt pkt = { .effect = effect, .insn_pkt_size = 4 };
	RzILCacheBlock block = { .il_ops = rz_pvector_new(NULL), .size = 4, .addr = 0 };
	rz_pvector_push(block.il_ops, &pkt);
	interp->handmade = &block;

	RzAbsIntResult *res = NULL;
	if (rz_absint_run(interp->inst, 0, RZ_ABSINT_RESULT_DIMEN_BASE, &res) == RZ_ABSINT_RESULT_OK && res) {
		ret = check(interp->inst, res, user);
	}
	rz_absint_result_free(interp->inst, res);
	rz_pvector_free(block.il_ops);
	rz_il_op_effect_free(effect);
	interp_free(interp);
	return ret;
}

typedef struct {
	const char *name; ///< name of the global variable (register) to inspect
	bool top; ///< expect the variable to be top, value is ignored
	ut64 value; ///< expect the variable to be exactly this constant
} GlobalExpectation;

static bool check_global(RzAbsIntInstance *inst, RzAbsIntResult *res, void *user) {
	const GlobalExpectation *expect = user;
	// The state after the effect is the entry state of the block it falls through to.
	RzAbsIntBlock *entry = rz_interval_tree_at(&res->blocks, res->entry);
	RzAbsIntBlock *next = entry ? rz_interval_tree_at(&res->blocks, block_end(entry)) : NULL;
	if (!next) {
		return false;
	}
	RzAbsIntVal *val = ht_up_find(next->entry_state->globals, rz_il_var_name_hash(expect->name), NULL);
	if (!val) {
		return false;
	}
	if (expect->top) {
		return val_domain(inst)->is_top(val);
	}
	RzBitVector bv;
	rz_bv_init(&bv, 64);
	bool ret = val_domain(inst)->to_concrete_const(val, &bv) && rz_bv_len(&bv) <= 64 && rz_bv_to_ut64(&bv) == expect->value;
	rz_bv_fini(&bv);
	return ret;
}

/**
 * Evaluate \p effect and check that the global variable \p name is exactly the constant \p value afterwards.
 * \p effect must fall through, i.e. not jump.
 */
static bool single_effect_sets_global(RZ_OWN RzILOpEffect *effect, const char *name, ut64 value) {
	return run_single_effect_check(effect, check_global, &(GlobalExpectation){ .name = name, .value = value });
}

/**
 * Evaluate \p effect and check that the global variable \p name is top afterwards.
 * \p effect must fall through, i.e. not jump.
 */
static bool single_effect_sets_global_top(RZ_OWN RzILOpEffect *effect, const char *name) {
	return run_single_effect_check(effect, check_global, &(GlobalExpectation){ .name = name, .top = true });
}

bool check_jump_target(RzAbsIntInstance *inst, RzAbsIntResult *res, void *user) {
	ut64 target = *(ut64 *)user;
	RzAbsIntBlock *entry = rz_interval_tree_at(&res->blocks, res->entry);
	return entry && !entry->is_fallthrough && rz_vector_len(&entry->jump_targets) == 1 &&
		*(ut64 *)rz_vector_index_ptr(&entry->jump_targets, 0) == target;
}

/**
 * Evaluate \p effect and check that the only control flow edge recorded for it is a jump to \p target.
 */
bool single_effect_jumps_to(RZ_OWN RzILOpEffect *effect, ut64 target) {
	return run_single_effect_check(effect, check_jump_target, &target);
}

bool test_absint_block_resolve_bounds_single(void) {
	TestInterp *interp = interp_new("arm", 64, 0x10000, "hex://" // clang-format off
		"000080d2"  // 0x00  mov   x0, 0
					// ---
		"200080d2"  // 0x04  mov   x0, 1 <- entry
		"400080d2"  // 0x08  mov   x0, 2
		"600080d2"  // 0x0c  mov   x0, 3
		"800080d2"  // 0x10  mov   x0, 4
		"a00080d2"  // 0x14  mov   x0, 5
		"c0035fd6"  // 0x18  ret
					// ---
		// clang-format on
	);

	RzAbsIntRunContext ctx;
	mu_assert_true(rz_absint_run_context_init(&ctx, interp->inst), "init run context");

	RzAbsIntState *as = rz_absint_state_new(interp->inst);
	rz_absint_state_set_pc_const(as, 0x10008);
	rz_absint_run_push(&ctx, as, false);
	rz_absint_state_free(interp->inst, as);

	mu_assert_eq(blocks_count(&ctx), 1, "blocks count");
	RzAbsIntBlock *block = rz_absint_block_at(&ctx, 0x10008);
	mu_assert_notnull(block, "block");

	const RzILCacheBlock *il_block = rz_il_cache_lift_il_block(interp->il_cache, 0x10008);
	rz_absint_block_resolve_bounds(&ctx, block, il_block);
	mu_assert_true(block->bounds_resolved, "bounds resolved");
	mu_assert_eq(rz_absint_block_get_start(block), 0x10008, "block start");
	mu_assert_eq(rz_absint_block_get_end(block), 0x1001b, "block end");
	mu_assert_eq(rz_vector_len(&block->insn_offsets), 4, "insn count");
	mu_assert_eq(*(ut32 *)rz_vector_index_ptr(&block->insn_offsets, 0), 0x04, "insn offset");
	mu_assert_eq(*(ut32 *)rz_vector_index_ptr(&block->insn_offsets, 1), 0x08, "insn offset");
	mu_assert_eq(*(ut32 *)rz_vector_index_ptr(&block->insn_offsets, 2), 0x0c, "insn offset");
	mu_assert_eq(*(ut32 *)rz_vector_index_ptr(&block->insn_offsets, 3), 0x10, "insn offset");

	rz_absint_run_context_fini(&ctx);
	interp_free(interp);
	mu_end;
}

bool test_absint_block_resolve_bounds_prepend(bool single_op_existing_block, bool single_op_prepend) {
	// single_op_existing_block and single_op_prepend are for testing for potential bugs in insn offset handling

	TestInterp *interp = interp_new("arm", 64, 0x10000, "hex://" // clang-format off
		            // --- blocks for single_op_existing_block == false
		"000080d2"  // 0x00  mov   x0, 0 <- prepended block
		"200080d2"  // 0x04  mov   x0, 1 <- alternative entry if single_op_prepend
					// ---
		"400080d2"  // 0x08  mov   x0, 2 <- existing block
		"600080d2"  // 0x0c  mov   x0, 3
		"800080d2"  // 0x10  mov   x0, 4
		"a00080d2"  // 0x14  mov   x0, 5
		"c0035fd6"  // 0x18  ret
					// ---

		//             --- blocks for single_op_existing_block == true
		//             0x10  mov   x0, 4 <- prepended block
		//             0x14  mov   x0, 5 <- alternative entry if single_op_prepend
		//             ---
		//             0x18  ret         <- existing block
		//             ---
		// clang-format on
	);

	RzAbsIntRunContext ctx;
	mu_assert_true(rz_absint_run_context_init(&ctx, interp->inst), "init run context");

	ut64 existing_block_start = single_op_existing_block ? 0x10018 : 0x10008;
	ut64 prepended_block_start = existing_block_start - (single_op_prepend ? 4 : 8);

	RzAbsIntState *as = rz_absint_state_new(interp->inst);
	rz_absint_state_set_pc_const(as, existing_block_start);
	rz_absint_run_push(&ctx, as, false);
	rz_absint_state_free(interp->inst, as);

	as = rz_absint_state_new(interp->inst);
	rz_absint_state_set_pc_const(as, prepended_block_start);
	rz_absint_run_push(&ctx, as, false);
	rz_absint_state_free(interp->inst, as);

	mu_assert_eq(blocks_count(&ctx), 2, "blocks count");
	RzAbsIntBlock *block = rz_absint_block_at(&ctx, prepended_block_start);
	mu_assert_notnull(block, "block");

	const RzILCacheBlock *il_block = rz_il_cache_lift_il_block(interp->il_cache, prepended_block_start);
	rz_absint_block_resolve_bounds(&ctx, block, il_block);

	mu_assert_true(block->bounds_resolved, "bounds resolved");
	mu_assert_eq(rz_absint_block_get_start(block), prepended_block_start, "block start");
	mu_assert_eq(rz_absint_block_get_end(block), existing_block_start - 1, "block end");
	mu_assert_eq(rz_vector_len(&block->insn_offsets), single_op_prepend ? 0 : 1, "insn count");
	if (!single_op_prepend) {
		mu_assert_eq(*(ut32 *)rz_vector_index_ptr(&block->insn_offsets, 0), 0x04, "insn offset");
	}

	rz_absint_run_context_fini(&ctx);
	interp_free(interp);
	mu_end;
}

bool test_absint_block_resolve_bounds_split(bool single_op_existing_block, bool single_op_split) {
	// single_op_existing_block and single_op_prepend are for testing for potential bugs in insn offset handling

	TestInterp *interp = interp_new("arm", 64, 0x10000, "hex://" // clang-format off
		            // --- blocks for single_op_split == false
		"000080d2"  // 0x00  mov   x0, 0 <- existing block
		"200080d2"  // 0x04  mov   x0, 1 <- alternative entry if single_op_existing_block
					// ---
		"400080d2"  // 0x08  mov   x0, 2 <- splitting block
		"c0035fd6"  // 0x0c  ret
					// ---

		//             --- blocks for single_op_split == false
		//             0x00  mov   x0, 0
		//             0x04  mov   x0, 1 <- existing block
		//             0x08  mov   x0, 2 <- alternative entry if single_op_existing_block
		//             ---
		//             0x0c  ret         <- splitting block
		//             ---
		// clang-format on
	);

	RzAbsIntRunContext ctx;
	mu_assert_true(rz_absint_run_context_init(&ctx, interp->inst), "init run context");

	ut64 splitting_block_start = single_op_split ? 0x1000c : 0x10008;
	ut64 existing_block_start = splitting_block_start - (single_op_existing_block ? 4 : 8);

	RzAbsIntState *as = rz_absint_state_new(interp->inst);
	rz_absint_state_set_pc_const(as, existing_block_start);
	rz_absint_run_push(&ctx, as, false);
	rz_absint_state_free(interp->inst, as);
	RzAbsIntBlock *existing_block = rz_absint_block_at(&ctx, existing_block_start);
	mu_assert_notnull(existing_block, "block");

	const RzILCacheBlock *il_block = rz_il_cache_lift_il_block(interp->il_cache, existing_block_start);
	rz_absint_block_resolve_bounds(&ctx, existing_block, il_block);
	mu_assert_true(existing_block->bounds_resolved, "bounds resolved");
	mu_assert_eq(rz_absint_block_get_start(existing_block), existing_block_start, "block start");
	mu_assert_eq(rz_absint_block_get_end(existing_block), splitting_block_start + (single_op_split ? 3 : 7), "block end");
	size_t off_count_expect = (single_op_existing_block ? 0 : 1) + (single_op_split ? 1 : 2);
	mu_assert_eq(rz_vector_len(&existing_block->insn_offsets), off_count_expect, "insn count");
	for (size_t i = 0; i < off_count_expect; i++) {
		mu_assert_eq(*(ut32 *)rz_vector_index_ptr(&existing_block->insn_offsets, i), 4 + 4 * i, "insn offset");
	}
	existing_block->is_fallthrough = false;
	ut64 target = 0x12345;
	rz_vector_push(&existing_block->jump_targets, &target);

	as = rz_absint_state_new(interp->inst);
	rz_absint_state_set_pc_const(as, splitting_block_start);
	rz_absint_run_push(&ctx, as, false);
	rz_absint_state_free(interp->inst, as);

	mu_assert_eq(blocks_count(&ctx), 2, "blocks count");
	RzAbsIntBlock *splitting_block = rz_absint_block_at(&ctx, splitting_block_start);
	mu_assert_notnull(splitting_block, "block");

	il_block = rz_il_cache_lift_il_block(interp->il_cache, splitting_block_start);
	rz_absint_block_resolve_bounds(&ctx, splitting_block, il_block);

	mu_assert_true(splitting_block->bounds_resolved, "bounds resolved");
	mu_assert_eq(rz_absint_block_get_start(splitting_block), splitting_block_start, "block start");
	mu_assert_eq(rz_absint_block_get_end(splitting_block), splitting_block_start + (single_op_split ? 3 : 7), "block end");
	mu_assert_eq(rz_vector_len(&splitting_block->insn_offsets), single_op_split ? 0 : 1, "insn count");
	if (!single_op_split) {
		mu_assert_eq(*(ut32 *)rz_vector_index_ptr(&splitting_block->insn_offsets, 0), 0x04, "insn offset");
	}

	// existing has been modified to go only until the splitting block
	mu_assert_true(existing_block->bounds_resolved, "bounds resolved");
	mu_assert_eq(rz_absint_block_get_start(existing_block), existing_block_start, "block start");
	mu_assert_eq(rz_absint_block_get_end(existing_block), splitting_block_start - 1, "block end");
	mu_assert_eq(rz_vector_len(&existing_block->insn_offsets), single_op_existing_block ? 0 : 1, "insn count");
	if (!single_op_existing_block) {
		mu_assert_eq(*(ut32 *)rz_vector_index_ptr(&existing_block->insn_offsets, 0), 0x04, "insn offset");
	}
	mu_assert_true(existing_block->is_fallthrough, "existing fallthrough");
	mu_assert_eq(rz_vector_len(&existing_block->jump_targets), 0, "existing jump targets");

	rz_absint_run_context_fini(&ctx);
	interp_free(interp);
	mu_end;
}

bool test_absint_cfg_single_block(void) {
	TestInterp *interp = interp_new("arm", 64, 0x10000, "hex://" // clang-format off
		"600880d2"  // 0x00  mov   x0, 0x43
		"c0035fd6"  // 0x04  ret
		// clang-format on
	);
	mu_assert_notnull(interp, "init");
	RzAbsIntResult *res;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_BASE, &res);

	EXTRACT_RESULT(code, res, 1);
	mu_assert_eq(res->entry, 0x10000, "result entry");
	ASSERT_BLOCK(0, 0x10000, 0x10008, false, UT64_MAX);

	rz_absint_result_apply_to_analysis(res, interp->analysis, NULL);
	rz_absint_result_free(interp->inst, res);
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(interp->analysis, 0x10000);
	mu_assert_notnull(fcn, "analysis function");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 1, "analysis block count");
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 0), 0x10000, 0x10008, UT64_MAX, UT64_MAX);

	interp_free(interp);
	mu_end;
}

bool test_absint_cfg_direct_jmp(void) {
	TestInterp *interp = interp_new("arm", 64, 0x10000, "hex://" // clang-format off
		"600880d2"  // 0x00  mov   x0, 0x43
		"03000014"  // 0x04  b     0x10      ---
		"1f2003d5"  // 0x08  nop                |
		"1f2003d5"  // 0x0c  nop                |
		"400880d2"  // 0x10  mov   x0, 0x42  <--
		"c0035fd6"  // 0x14  ret
		// clang-format on
	);
	mu_assert_notnull(interp, "init");
	RzAbsIntResult *res;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_BASE, &res);

	EXTRACT_RESULT(code, res, 2);
	mu_assert_eq(res->entry, 0x10000, "result entry");
	ASSERT_BLOCK(0, 0x10000, 0x10008, false, 0x10010);
	ASSERT_BLOCK(1, 0x10010, 0x10018, false, UT64_MAX);

	rz_absint_result_apply_to_analysis(res, interp->analysis, NULL);
	rz_absint_result_free(interp->inst, res);
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(interp->analysis, 0x10000);
	mu_assert_notnull(fcn, "analysis function");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 2, "analysis block count");
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 0), 0x10000, 0x10008, 0x10010, UT64_MAX);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 1), 0x10010, 0x10018, UT64_MAX, UT64_MAX);

	interp_free(interp);
	mu_end;
}

bool test_absint_cfg_branch(void) {
	TestInterp *interp = interp_new("arm", 64, 0x10000, "hex://" // clang-format off
		"600880d2"  // 0x00  mov   x0, 0x43
		"69000054"  // 0x04  b.ls  0x10      ---
		"1f2003d5"  // 0x08  nop                |
		"c0035fd6"  // 0x0c  ret                |
		"400880d2"  // 0x10  mov   x0, 0x42  <--
		"c0035fd6"  // 0x14  ret
		// clang-format on
	);
	mu_assert_notnull(interp, "init");
	RzAbsIntResult *res;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_BASE, &res);

	EXTRACT_RESULT(code, res, 3);
	mu_assert_eq(res->entry, 0x10000, "result entry");
	ASSERT_BLOCK(0, 0x10000, 0x10008, true, 0x10010);
	ASSERT_BLOCK(1, 0x10008, 0x10010, false, UT64_MAX);
	ASSERT_BLOCK(2, 0x10010, 0x10018, false, UT64_MAX);

	rz_absint_result_apply_to_analysis(res, interp->analysis, NULL);
	rz_absint_result_free(interp->inst, res);
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(interp->analysis, 0x10000);
	mu_assert_notnull(fcn, "analysis function");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 3, "analysis block count");
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 0), 0x10000, 0x10008, 0x10010, 0x10008);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 1), 0x10008, 0x10010, UT64_MAX, UT64_MAX);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 2), 0x10010, 0x10018, UT64_MAX, UT64_MAX);

	interp_free(interp);
	mu_end;
}

bool test_absint_cfg_branch_join(void) {
	TestInterp *interp = interp_new("arm", 64, 0x10000, "hex://" // clang-format off
		"1f8c04f1"  // 0x00  cmp   x0, 0x123
		"69000054"  // 0x04  b.ls  0x10      ---
					//                          |
		"600880d2"  // 0x08  mov   x0, 0x43     |
		"02000014"  // 0x0c  b     0x14      -- | --
					//                          |   |
		"400880d2"  // 0x10  mov   x0, 0x42  <--    |
					//                              |
		"c0035fd6"  // 0x14  ret             <------
		// clang-format on
	);
	mu_assert_notnull(interp, "init");
	RzAbsIntResult *res;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_BASE, &res);

	EXTRACT_RESULT(code, res, 4);
	mu_assert_eq(res->entry, 0x10000, "result entry");
	ASSERT_BLOCK(0, 0x10000, 0x10008, true, 0x10010);
	ASSERT_BLOCK(1, 0x10008, 0x10010, false, 0x10014);
	ASSERT_BLOCK(2, 0x10010, 0x10014, true, UT64_MAX);
	ASSERT_BLOCK(3, 0x10014, 0x10018, false, UT64_MAX);

	rz_absint_result_apply_to_analysis(res, interp->analysis, NULL);
	rz_absint_result_free(interp->inst, res);
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(interp->analysis, 0x10000);
	mu_assert_notnull(fcn, "analysis function");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 4, "analysis block count");
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 0), 0x10000, 0x10008, 0x10010, 0x10008);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 1), 0x10008, 0x10010, 0x10014, UT64_MAX);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 2), 0x10010, 0x10014, 0x10014, UT64_MAX);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 3), 0x10014, 0x10018, UT64_MAX, UT64_MAX);

	interp_free(interp);
	mu_end;
}

bool test_absint_cfg_multi_entry_fallthrough_jmp(bool swap) {
	// This is about a sequence of instructions that ends with some control flow instruction,
	// but has two entrypoints into it, where one entrypoint falls through into the other.
	// The swapping of the branches is there because potential bugs in the interpreter may
	// depend on the order of block addresses added.
	TestInterp *interp = interp_new("arm", 64, 0x10000, // clang-format off
		!swap ? "hex://"
			"a9000054"  // 0x00  b.ls  0x14      ------
			"02000014"  // 0x04  b     0xc       ---   |
			"1f2003d5"  // 0x08  nop                |  |
			"400880d2"  // 0x0c  mov   x0, 0x42  <--   |
			"1f2003d5"  // 0x10  nop                   |
			"610880d2"  // 0x14  mov   x1, 0x43  <-----
			"c0035fd6"  // 0x18  ret
		: "hex://"
			"69000054"  // 0x00  b.ls  0xc       ---
			"04000014"  // 0x04  b     0x14      -- | --
			"1f2003d5"  // 0x08  nop                |   |
			"400880d2"  // 0x0c  mov   x0, 0x42  <--    |
			"1f2003d5"  // 0x10  nop                    |
			"610880d2"  // 0x14  mov   x1, 0x43  <------
			"c0035fd6"  // 0x18  ret
		// clang-format on
	);
	mu_assert_notnull(interp, "init");
	RzAbsIntResult *res;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_BASE, &res);

	EXTRACT_RESULT(code, res, 4);
	mu_assert_eq(res->entry, 0x10000, "result entry");
	ASSERT_BLOCK(0, 0x10000, 0x10004, true, !swap ? 0x10014 : 0x1000c);
	ASSERT_BLOCK(1, 0x10004, 0x10008, false, !swap ? 0x1000c : 0x10014);
	ASSERT_BLOCK(2, 0x1000c, 0x10014, true, UT64_MAX);
	ASSERT_BLOCK(3, 0x10014, 0x1001c, false, UT64_MAX);

	rz_absint_result_apply_to_analysis(res, interp->analysis, NULL);
	rz_absint_result_free(interp->inst, res);
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(interp->analysis, 0x10000);
	mu_assert_notnull(fcn, "analysis function");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 4, "analysis block count");
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 0), 0x10000, 0x10004, !swap ? 0x10014 : 0x1000c, 0x10004);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 1), 0x10004, 0x10008, !swap ? 0x1000c : 0x10014, UT64_MAX);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 2), 0x1000c, 0x10014, 0x10014, UT64_MAX);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 3), 0x10014, 0x1001c, UT64_MAX, UT64_MAX);

	interp_free(interp);
	mu_end;
}

bool test_absint_cfg_multi_entry_fallthrough_jmp_before() {
	TestInterp *interp = interp_new("arm", 64, 0x10000, "hex://" // clang-format off
		"400880d2"  // 0x00  mov   x0, 0x42   <--
		"1f8c04f1"  // 0x04  cmp   x0, 0x123     |
		"c9ffff54"  // 0x08  b.ls  0          ---
		"c0035fd6"  // 0x0c  ret
		// clang-format on
	);
	mu_assert_notnull(interp, "init");
	RzAbsIntResult *res;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10008, RZ_ABSINT_RESULT_DIMEN_BASE, &res);

	EXTRACT_RESULT(code, res, 3);
	mu_assert_eq(res->entry, 0x10008, "result entry");
	ASSERT_BLOCK(0, 0x10000, 0x10008, true, UT64_MAX);
	ASSERT_BLOCK(1, 0x10008, 0x1000c, true, 0x10000);
	ASSERT_BLOCK(2, 0x1000c, 0x10010, false, UT64_MAX);

	rz_absint_result_apply_to_analysis(res, interp->analysis, NULL);
	rz_absint_result_free(interp->inst, res);
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(interp->analysis, 0x10008);
	mu_assert_notnull(fcn, "analysis function");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 3, "analysis block count");
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 0), 0x10000, 0x10008, 0x10008, UT64_MAX);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 1), 0x10008, 0x1000c, 0x10000, 0x1000c);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 2), 0x1000c, 0x10010, UT64_MAX, UT64_MAX);

	interp_free(interp);
	mu_end;
}

bool test_absint_cfg_multi_entry_fallthrough_jmp_inside_self() {
	TestInterp *interp = interp_new("arm", 64, 0x10000, "hex://" // clang-format off
		"600080d2"  // 0x00  mov   x0, 3
		"000400d1"  // 0x04  sub   x0, x0, 1 <--
		"e1ffff54"  // 0x08  b.ne  4         ---
		"c0035fd6"  // 0x0c  ret
		// clang-format on
	);
	mu_assert_notnull(interp, "init");
	RzAbsIntResult *res;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_BASE, &res);

	EXTRACT_RESULT(code, res, 3);
	mu_assert_eq(res->entry, 0x10000, "result entry");
	ASSERT_BLOCK(0, 0x10000, 0x10004, true, UT64_MAX);
	ASSERT_BLOCK(1, 0x10004, 0x1000c, true, 0X10004);
	ASSERT_BLOCK(2, 0x1000c, 0x10010, false, UT64_MAX);

	rz_absint_result_apply_to_analysis(res, interp->analysis, NULL);
	rz_absint_result_free(interp->inst, res);
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(interp->analysis, 0x10000);
	mu_assert_notnull(fcn, "analysis function");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 3, "analysis block count");
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 0), 0x10000, 0x10004, 0x10004, UT64_MAX);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 1), 0x10004, 0x1000c, 0x10004, 0x1000c);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 2), 0x1000c, 0x10010, UT64_MAX, UT64_MAX);

	interp_free(interp);
	mu_end;
}

bool test_absint_cfg_multi_entry_fallthrough_jmp_inside_other() {
	TestInterp *interp = interp_new("arm", 64, 0x10000, "hex://" // clang-format off
		"600080d2"  // 0x00  mov   x0, 3
		"000400d1"  // 0x04  sub   x0, x0, 1 <--------
		"02000014"  // 0x08  b     0x10      ---      |
		"1f2003d5"  // 0x0c  nop                |     |
		"a1ffff54"  // 0x10  b.ne  4         <--   ---
		"c0035fd6"  // 0x14  ret
		// clang-format on
	);
	mu_assert_notnull(interp, "init");
	RzAbsIntResult *res;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_BASE, &res);

	EXTRACT_RESULT(code, res, 4);
	mu_assert_eq(res->entry, 0x10000, "result entry");
	ASSERT_BLOCK(0, 0x10000, 0x10004, true, UT64_MAX);
	ASSERT_BLOCK(1, 0x10004, 0x1000c, false, 0x10010);
	ASSERT_BLOCK(2, 0x10010, 0x10014, true, 0x10004);
	ASSERT_BLOCK(3, 0x10014, 0x10018, false, UT64_MAX);

	rz_absint_result_apply_to_analysis(res, interp->analysis, NULL);
	rz_absint_result_free(interp->inst, res);
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(interp->analysis, 0x10000);
	mu_assert_notnull(fcn, "analysis function");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 4, "analysis block count");
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 0), 0x10000, 0x10004, 0x10004, UT64_MAX);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 1), 0x10004, 0x1000c, 0x10010, UT64_MAX);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 2), 0x10010, 0x10014, 0x10004, 0x10014);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 3), 0x10014, 0x10018, UT64_MAX, UT64_MAX);

	interp_free(interp);
	mu_end;
}

bool test_absint_cfg_call_link_register(void) {
	TestInterp *interp = interp_new("arm", 64, 0x10000, "hex://" // clang-format off
		"600880d2"  // 0x00  mov   x0, 0x43
		"ff430094"  // 0x04  bl    0x11000
		"c0035fd6"  // 0x08  ret
		// clang-format on
	);
	mu_assert_notnull(interp, "init");
	RzAbsIntResult *res;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_BASE, &res);

	EXTRACT_RESULT(code, res, 2);
	mu_assert_eq(res->entry, 0x10000, "result entry");
	ASSERT_BLOCK(0, 0x10000, 0x10008, true, UT64_MAX);
	ASSERT_BLOCK(1, 0x10008, 0x1000c, false, UT64_MAX);

	rz_absint_result_apply_to_analysis(res, interp->analysis, NULL);
	rz_absint_result_free(interp->inst, res);
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(interp->analysis, 0x10000);
	mu_assert_notnull(fcn, "analysis function");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 1, "analysis block count");
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 0), 0x10000, 0x1000c, UT64_MAX, UT64_MAX);

	interp_free(interp);
	mu_end;
}

bool test_absint_cfg_call_multi_insn(void) {
	TestInterp *interp = interp_new("arm", 32, 0x10000, "hex://" // clang-format off
		// this pattern is common on ARMv4 to perform an indirect call
		"110aa0e3"  // 0x00  mov   r0, 0xff000
		"0fe0a0e1"  // 0x04  mov   lr, pc
		"00f0a0e1"  // 0x08  mov   pc, r0
		"1eff2fe1"  // 0x0c  bx    lr
		// clang-format on
	);
	mu_assert_notnull(interp, "init");
	RzAbsIntResult *res;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_BASE, &res);

	EXTRACT_RESULT(code, res, 2);
	mu_assert_eq(res->entry, 0x10000, "result entry");
	ASSERT_BLOCK(0, 0x10000, 0x1000c, true, UT64_MAX);
	ASSERT_BLOCK(1, 0x1000c, 0x10010, false, UT64_MAX);

	rz_absint_result_apply_to_analysis(res, interp->analysis, NULL);
	rz_absint_result_free(interp->inst, res);
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(interp->analysis, 0x10000);
	mu_assert_notnull(fcn, "analysis function");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 1, "analysis block count");
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 0), 0x10000, 0x10010, UT64_MAX, UT64_MAX);

	interp_free(interp);
	mu_end;
}

bool test_absint_cfg_call_ret_in_memory(void) {
	TestInterp *interp = interp_new("x86", 64, 0x10000, "hex://" // clang-format off
		"89c1"            // 0x00  mov   ecx, eax
		"ff14cde0000008"  // 0x02  call  qword [rcx*8+0x80000e0]
		"c3"              // 0x09  ret
		// clang-format on
	);
	mu_assert_notnull(interp, "init");
	RzAbsIntResult *res;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_BASE, &res);

	EXTRACT_RESULT(code, res, 2);
	mu_assert_eq(res->entry, 0x10000, "result entry");
	ASSERT_BLOCK(0, 0x10000, 0x10009, true, UT64_MAX);
	ASSERT_BLOCK(1, 0x10009, 0x1000a, false, UT64_MAX);

	rz_absint_result_apply_to_analysis(res, interp->analysis, NULL);
	rz_absint_result_free(interp->inst, res);
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(interp->analysis, 0x10000);
	mu_assert_notnull(fcn, "analysis function");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 1, "analysis block count");
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 0), 0x10000, 0x1000a, UT64_MAX, UT64_MAX);

	interp_free(interp);
	mu_end;
}

bool test_absint_cfg_merge_multiple_consecutive(void) {
	// multiple consecutive interp blocks should be merged, but only until the next in-edge
	// or until there is another non-fallthrough out-edge.
	TestInterp *interp = interp_new("arm", 64, 0x10000, "hex://" // clang-format off
		"01010054"  // 0x00  b.ne  0x20     -----
		"200080d2"  // 0x04  mov   x0, 0x1       |
		"fe030094"  // 0x08  bl    0x11000       |
		"400080d2"  // 0x0c  mov   x0, 0x2       |
		"fc070094"  // 0x10  bl    0x11000       |
		"600080d2"  // 0x14  mov   x0, 0x3       |
		"40000054"  // 0x18  b.eq  0x20     ---  |
		"800080d2"  // 0x1c  mov   x0, 4       | |
		"c0035fd6"  // 0x20  ret            <-- -
		// clang-format on
	);
	mu_assert_notnull(interp, "init");
	RzAbsIntResult *res;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_BASE, &res);

	EXTRACT_RESULT(code, res, 6);
	mu_assert_eq(res->entry, 0x10000, "result entry");
	ASSERT_BLOCK(0, 0x10000, 0x10004, true, 0x10020);
	ASSERT_BLOCK(1, 0x10004, 0x1000c, true, UT64_MAX);
	ASSERT_BLOCK(2, 0x1000c, 0x10014, true, UT64_MAX);
	ASSERT_BLOCK(3, 0x10014, 0x1001c, true, 0x10020);
	ASSERT_BLOCK(4, 0x1001c, 0x10020, true, UT64_MAX);
	ASSERT_BLOCK(5, 0x10020, 0x10024, false, UT64_MAX);

	// Insert an unaligned block that should not be merged with when applying to analysis
	RzAbsIntState *as = rz_absint_state_new(interp->inst);
	as->pc_state = RZ_ABSINT_PC_CONST;
	as->pc = 0x10006;
	RzAbsIntBlock *b = rz_absint_block_create(interp->inst, &res->blocks, as);
	rz_absint_state_free(interp->inst, as);
	rz_interval_tree_resize(&res->blocks, b->node, 0x10006, 0x10009);
	b->bounds_resolved = true;
	b->uninterpreted = false;

	rz_absint_result_apply_to_analysis(res, interp->analysis, NULL);
	rz_absint_result_free(interp->inst, res);
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(interp->analysis, 0x10000);
	mu_assert_notnull(fcn, "analysis function");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 5, "analysis block count");
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 0), 0x10000, 0x10004, 0x10020, 0x10004);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 1), 0x10004, 0x1001c, 0x10020, 0x1001c);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 2), 0x10006, 0x1000a, UT64_MAX, UT64_MAX);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 3), 0x1001c, 0x10020, 0x10020, UT64_MAX);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 4), 0x10020, 0x10024, UT64_MAX, UT64_MAX);

	interp_free(interp);
	mu_end;
}

static int xref_cmp(const void *a, const void *b, void *user) {
	const RzAnalysisXRef *ax = a;
	const RzAnalysisXRef *bx = b;
	return (st64)ax->from - (st64)bx->from; // addrs in our tests are small enough that this is fine
}

bool test_absint_xrefs(void) {
	TestInterp *interp = interp_new("arm", 64, 0x10000, "hex://" // clang-format off
		"600880d2"  // 0x00  mov   x0, 0x43
		"a9000054"  // 0x04  b.ls  0x18      ------
		"81000090"  // 0x08  adrp  x1, 0x20000     |
		"230440f9"  // 0x0c  ldr   x3, [x1, 8]     |
		"200800f9"  // 0x10  str   x0, [x1, 0x10]  |
		"fb030094"  // 0x14  bl    0x1000          |
		"400880d2"  // 0x18  mov   x0, 0x42  <-----
		"c0035fd6"  // 0x1c  ret
		// clang-format on
	);
	mu_assert_notnull(interp, "init");
	RzIODesc *data_desc = rz_io_open_at(interp->io, "malloc://0x100", RZ_PERM_RW, 0644, 0x20000, NULL);
	mu_assert_notnull(data_desc, "load data");
	RzAbsIntResult *res;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_XREFS, &res);

	EXTRACT_RESULT(code, res, 3);
	mu_assert_eq(res->entry, 0x10000, "result entry");
	ASSERT_BLOCK(0, 0x10000, 0x10008, true, 0x10018);
	ASSERT_BLOCK(1, 0x10008, 0x10018, true, UT64_MAX);
	ASSERT_BLOCK(2, 0x10018, 0x10020, false, UT64_MAX);

	mu_assert_eq(rz_vector_len(&res->xrefs), 4, "xrefs count");
	rz_vector_sort(&res->xrefs, xref_cmp, false, NULL);
	ASSERT_XREF(0, 0x10004, 0x10018, RZ_ANALYSIS_XREF_TYPE_CODE);
	ASSERT_XREF(1, 0x1000c, 0x20008, RZ_ANALYSIS_XREF_TYPE_MEM_READ);
	ASSERT_XREF(2, 0x10010, 0x20010, RZ_ANALYSIS_XREF_TYPE_MEM_WRITE);
	ASSERT_XREF(3, 0x10014, 0x11000, RZ_ANALYSIS_XREF_TYPE_CALL);

	rz_absint_result_apply_to_analysis(res, interp->analysis, NULL);
	rz_absint_result_free(interp->inst, res);
	RzList *l = rz_analysis_xrefs_get_from(interp->analysis, 0x1000c);
	mu_assert_eq(rz_list_length(l), 1, "analysis xref");
	RzAnalysisXRef *x = rz_list_first_val(l);
	mu_assert_eq(x->from, 0x1000c, "analysis xref from");
	mu_assert_eq(x->to, 0x20008, "analysis xref to");
	mu_assert_eq(x->type, RZ_ANALYSIS_XREF_TYPE_MEM_READ, "analysis xref type");
	rz_list_free(l);

	interp_free(interp);
	mu_end;
}

#include <rz_il/rz_il_opbuilder_begin.h>

static void handmade_pkt_free(void *p) {
	RzILCacheInsnPkt *pkt = p;
	if (pkt) {
		rz_il_op_effect_free(pkt->effect);
		free(pkt);
	}
}

static bool handmade_push(RzPVector /*<RzILCacheInsnPkt *>*/ *ops, RzILOpEffect *effect) {
	RzILCacheInsnPkt *pkt = RZ_NEW0(RzILCacheInsnPkt);
	if (!pkt || !effect) {
		rz_il_op_effect_free(effect);
		free(pkt);
		return false;
	}
	pkt->effect = effect;
	pkt->insn_pkt_size = 4;
	rz_pvector_push(ops, pkt);
	return true;
}

/**
 * A repeat whose condition is unknown may run any number of times, so every
 * register its body writes is top after it, wherever in the body the write is:
 * on its own, under a branch, in a repeat of its own or in a blk. Stores through
 * such registers give no xref then, while one through a register the body
 * leaves alone does.
 */
bool test_absint_repeat_unknown(void) {
	TestInterp *interp = interp_new("arm", 64, 0x10000, "hex://" // clang-format off
		"1f2003d5"  // 0x00  nop, each standing in for the IL below
		"1f2003d5"  // 0x04
		"1f2003d5"  // 0x08
		"1f2003d5"  // 0x0c
		// clang-format on
	);
	mu_assert_notnull(interp, "init");
	RzIODesc *data_desc = rz_io_open_at(interp->io, "malloc://0x10000", RZ_PERM_RW, 0644, 0x20000, NULL);
	mu_assert_notnull(data_desc, "load data");

	RzPVector *ops = rz_pvector_new(handmade_pkt_free);
	mu_assert_notnull(ops, "ops");
	// 0x00: every register holds an address
	mu_assert_true(handmade_push(ops, SEQ5(SETG("x0", U64(0x21000)), SETG("x1", U64(0x22000)), SETG("x2", U64(0x23000)), SETG("x3", U64(0x24000)), SETG("x4", U64(0x25000)))), "op 0");
	// 0x04: the loop writes x0, x2, x3 and x4, stores through x5 and counts x6,
	// which is unknown, down
	RzILOpEffect *body = SEQ6(
		SETG("x0", ADD(VARG("x0"), U64(8))),
		BRANCH(IS_ZERO(VARG("x7")), SETG("x2", ADD(VARG("x2"), U64(8))), NOP()),
		REPEAT(IS_ZERO(VARG("x7")), SETG("x3", ADD(VARG("x3"), U64(8)))),
		rz_il_op_new_blk("l", SETG("x4", ADD(VARG("x4"), U64(8))), NOP()),
		STOREW(VARG("x5"), VARG("x6")),
		SETG("x6", SUB(VARG("x6"), U64(1))));
	mu_assert_true(handmade_push(ops, REPEAT(NON_ZERO(VARG("x6")), body)), "op 1");
	// 0x08: a store through each
	mu_assert_true(handmade_push(ops, SEQ5(STOREW(VARG("x0"), U64(0)), STOREW(VARG("x1"), U64(0)), STOREW(VARG("x2"), U64(0)), STOREW(VARG("x3"), U64(0)), STOREW(VARG("x4"), U64(0)))), "op 2");
	// 0x0c: return
	mu_assert_true(handmade_push(ops, JMP(VARG("x30"))), "op 3");
	RzILCacheBlock block = { .il_ops = ops, .size = 16, .addr = 0x10000 };
	interp->handmade = &block;

	RzAbsIntResult *res;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_XREFS, &res);
	EXTRACT_RESULT(code, res, 1);
	mu_assert_eq(res->entry, 0x10000, "result entry");
	ASSERT_BLOCK(0, 0x10000, 0x10010, false, UT64_MAX);
	mu_assert_eq(rz_vector_len(&res->xrefs), 1, "xrefs count");
	ASSERT_XREF(0, 0x10008, 0x22000, RZ_ANALYSIS_XREF_TYPE_MEM_WRITE);

	rz_absint_result_free(interp->inst, res);
	interp->handmade = NULL;
	rz_pvector_free(ops);
	interp_free(interp);
	mu_end;
}

/**
 * A repeat whose condition is known runs its body until the condition is
 * false, which may be at once. One whose condition stays true is given up on
 * after a while, and what its body writes is top then.
 */
bool test_absint_repeat_known(void) {
	TestInterp *interp = interp_new("arm", 64, 0x10000, "hex://" // clang-format off
		"1f2003d5"  // 0x00  nop, each standing in for the IL below
		"1f2003d5"  // 0x04
		"1f2003d5"  // 0x08
		"1f2003d5"  // 0x0c
		"1f2003d5"  // 0x10
		"1f2003d5"  // 0x14
		// clang-format on
	);
	mu_assert_notnull(interp, "init");
	RzIODesc *data_desc = rz_io_open_at(interp->io, "malloc://0x10000", RZ_PERM_RW, 0644, 0x20000, NULL);
	mu_assert_notnull(data_desc, "load data");

	RzPVector *ops = rz_pvector_new(handmade_pkt_free);
	mu_assert_notnull(ops, "ops");
	// 0x00: addresses in x0, x1 and x3, a count of 3 in x6
	mu_assert_true(handmade_push(ops, SEQ4(SETG("x0", U64(0x21000)), SETG("x1", U64(0x22000)), SETG("x3", U64(0x24000)), SETG("x6", U64(3)))), "op 0");
	// 0x04: three runs, each storing through x0 once it has moved on
	mu_assert_true(handmade_push(ops, REPEAT(NON_ZERO(VARG("x6")), SEQ3(SETG("x0", ADD(VARG("x0"), U64(8))), STOREW(VARG("x0"), VARG("x6")), SETG("x6", SUB(VARG("x6"), U64(1)))))), "op 1");
	// 0x08: no run
	mu_assert_true(handmade_push(ops, REPEAT(IS_ZERO(VARG("x1")), SETG("x1", ADD(VARG("x1"), U64(8))))), "op 2");
	// 0x0c: runs for ever
	mu_assert_true(handmade_push(ops, REPEAT(IL_TRUE, SETG("x3", ADD(VARG("x3"), U64(8))))), "op 3");
	// 0x10: a store through each
	mu_assert_true(handmade_push(ops, SEQ3(STOREW(VARG("x0"), U64(0)), STOREW(VARG("x1"), U64(0)), STOREW(VARG("x3"), U64(0)))), "op 4");
	// 0x14: return
	mu_assert_true(handmade_push(ops, JMP(VARG("x30"))), "op 5");
	RzILCacheBlock block = { .il_ops = ops, .size = 24, .addr = 0x10000 };
	interp->handmade = &block;

	RzAbsIntResult *res;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_XREFS, &res);
	EXTRACT_RESULT(code, res, 1);
	mu_assert_eq(res->entry, 0x10000, "result entry");
	ASSERT_BLOCK(0, 0x10000, 0x10018, false, UT64_MAX);
	mu_assert_eq(rz_vector_len(&res->xrefs), 5, "xrefs count");
	ASSERT_XREF(0, 0x10004, 0x21008, RZ_ANALYSIS_XREF_TYPE_MEM_WRITE);
	ASSERT_XREF(1, 0x10004, 0x21010, RZ_ANALYSIS_XREF_TYPE_MEM_WRITE);
	ASSERT_XREF(2, 0x10004, 0x21018, RZ_ANALYSIS_XREF_TYPE_MEM_WRITE);
	ASSERT_XREF(3, 0x10010, 0x21018, RZ_ANALYSIS_XREF_TYPE_MEM_WRITE);
	ASSERT_XREF(4, 0x10010, 0x22000, RZ_ANALYSIS_XREF_TYPE_MEM_WRITE);

	rz_absint_result_free(interp->inst, res);
	interp->handmade = NULL;
	rz_pvector_free(ops);
	interp_free(interp);
	mu_end;
}

#include <rz_il/rz_il_opbuilder_end.h>

static size_t live_values; ///< number of allocated values of the counting value domain

static RzAbsIntVal *counting_new_top(void) {
	live_values++;
	return rz_absint_builtin_value_domain(RZ_ABSINT_VALUE_DOMAIN_CONST)->val_new_top();
}

static void counting_free(RzAbsIntVal *val) {
	if (val) {
		live_values--;
	}
	rz_absint_builtin_value_domain(RZ_ABSINT_VALUE_DOMAIN_CONST)->val_free(val);
}

/**
 * Run \p effect with reads that give \p io_result. No value may be left after it, whatever the result is.
 */
static bool single_effect_frees_values(RZ_OWN RzILOpEffect *effect, RzAbsIntIOReadResult io_result, RzAbsIntResultCode code_expect) {
	TestInterp *interp = interp_new("arm", 64, 0, "hex://1f2003d5");
	if (!interp) {
		rz_il_op_effect_free(effect);
		return false;
	}
	RzAbsIntValueDomain domain = *interp->inst->config.val_domain;
	domain.val_new_top = counting_new_top;
	domain.val_free = counting_free;
	interp->inst->config.val_domain = &domain;
	interp->io_result = io_result;
	RzILCacheInsnPkt pkt = { .effect = effect, .insn_pkt_size = 4 };
	RzILCacheBlock block = { .il_ops = rz_pvector_new(NULL), .size = 4, .addr = 0 };
	rz_pvector_push(block.il_ops, &pkt);
	interp->handmade = &block;

	live_values = 0;
	RzAbsIntResult *res = NULL;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0, RZ_ABSINT_RESULT_DIMEN_XREFS, &res);
	rz_absint_result_free(interp->inst, res);
	rz_pvector_free(block.il_ops);
	rz_il_op_effect_free(effect);
	interp_free(interp);
	return code == code_expect && !live_values;
}

#include <rz_il/rz_il_opbuilder_begin.h>

/**
 * The state of a branch arm that can't be evaluated completely is released
 */
bool test_absint_branch_arm_break(void) {
	RzILOpEffect *eff = BRANCH(IS_ZERO(VARG("x0")), SETG("x1", LOADW(64, U64(0x100))), NOP());
	mu_assert_true(single_effect_frees_values(eff, RZ_ABSINT_IO_READ_RESULT_BREAK, RZ_ABSINT_RESULT_BREAK), "break in the true arm");
	eff = BRANCH(IS_ZERO(VARG("x0")), NOP(), SETG("x1", LOADW(64, U64(0x100))));
	mu_assert_true(single_effect_frees_values(eff, RZ_ABSINT_IO_READ_RESULT_BREAK, RZ_ABSINT_RESULT_BREAK), "break in the false arm");
	eff = BRANCH(IS_ZERO(VARG("x0")), BRANCH(IS_ZERO(VARG("x1")), SETG("x1", LOADW(64, U64(0x100))), NOP()), NOP());
	mu_assert_true(single_effect_frees_values(eff, RZ_ABSINT_IO_READ_RESULT_BREAK, RZ_ABSINT_RESULT_BREAK), "break in a nested arm");
	eff = BRANCH(IS_ZERO(VARG("x0")), SETG("x1", LOADW(64, U64(0x100))), NOP());
	mu_assert_true(single_effect_frees_values(eff, RZ_ABSINT_IO_READ_RESULT_TOP, RZ_ABSINT_RESULT_OK), "no break");
	mu_end;
}

/**
 * Loads of more than 64 bits use heap memory, which leaked and is only visible to a leak checker
 */
bool test_absint_load_wide(void) {
	RzILOpEffect *eff = SETG("x1", LOADW(128, U64(0x100)));
	mu_assert_true(single_effect_frees_values(eff, RZ_ABSINT_IO_READ_RESULT_OK, RZ_ABSINT_RESULT_OK), "known contents");
	eff = SETG("x1", LOADW(128, U64(0x100)));
	mu_assert_true(single_effect_frees_values(eff, RZ_ABSINT_IO_READ_RESULT_TOP, RZ_ABSINT_RESULT_OK), "unknown contents");
	eff = SETG("x1", LOADW(128, U64(0x100)));
	mu_assert_true(single_effect_frees_values(eff, RZ_ABSINT_IO_READ_RESULT_BREAK, RZ_ABSINT_RESULT_BREAK), "break");
	mu_end;
}

#include <rz_il/rz_il_opbuilder_end.h>

/**
 * The lifter of sh gives a branch whose true arm is the fallthrough for bf.
 * This is no explicit jump target either.
 */
bool test_absint_cfg_branch_fallthrough_first(void) {
	TestInterp *interp = interp_new("sh", 32, 0x10000, "hex://" // clang-format off
		"018b"  // 0x00  bf    0x6       ---
		"01e0"  // 0x02  mov   1, r0        |
		"02e0"  // 0x04  mov   2, r0        |
		"0b00"  // 0x06  rts             <--
		"0900"  // 0x08  nop
		// clang-format on
	);
	mu_assert_notnull(interp, "init");
	RzAbsIntResult *res;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_BASE, &res);

	EXTRACT_RESULT(code, res, 3);
	ASSERT_BLOCK(0, 0x10000, 0x10002, true, 0x10006);
	ASSERT_BLOCK(1, 0x10002, 0x10006, true, UT64_MAX);
	ASSERT_BLOCK(2, 0x10006, 0x1000a, false, UT64_MAX);

	rz_absint_result_apply_to_analysis(res, interp->analysis, NULL);
	rz_absint_result_free(interp->inst, res);
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(interp->analysis, 0x10000);
	mu_assert_notnull(fcn, "analysis function");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 3, "analysis block count");
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 0), 0x10000, 0x10002, 0x10006, 0x10002);

	interp_free(interp);
	mu_end;
}

/**
 * Jumps into a block of more than 64 KiB. Only one to the start of an instruction splits it.
 */
bool test_absint_cfg_long_block(void) {
	const ut64 insns_count = 0x10010 / 5;
	const ut64 end = 0x10000 + insns_count * 5;
	const struct {
		ut64 target;
		bool splits;
	} cases[] = {
		{ 0x20009, true }, // instruction 13109
		{ 0x2000a, false } // 0xa, the distance modulo 0x10000, is instruction 2
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		ut64 target = cases[i].target;
		RzStrBuf sb;
		rz_strbuf_init(&sb);
		rz_strbuf_append(&sb, "hex://");
		for (ut64 j = 0; j < insns_count; j++) {
			rz_strbuf_append(&sb, "b801000000"); // mov eax, 1
		}
		ut32 distance = target - (end + 6);
		rz_strbuf_appendf(&sb, "0f84%02x%02x%02x%02x", distance & 0xff, (distance >> 8) & 0xff, (distance >> 16) & 0xff, distance >> 24); // je target
		rz_strbuf_append(&sb, "c3"); // ret
		TestInterp *interp = interp_new("x86", 64, 0x10000, rz_strbuf_get(&sb));
		rz_strbuf_fini(&sb);
		mu_assert_notnull(interp, "init");
		RzAbsIntResult *res;
		RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_BASE, &res);
		EXTRACT_RESULT(code, res, 3);
		if (cases[i].splits) {
			ASSERT_BLOCK(0, 0x10000, target, true, UT64_MAX);
		} else {
			ASSERT_BLOCK(0, 0x10000, end + 6, true, target);
		}
		ASSERT_BLOCK(1, target, end + 6, true, target);
		ASSERT_BLOCK(2, end + 6, end + 7, false, UT64_MAX);
		rz_absint_result_free(interp->inst, res);
		interp_free(interp);
	}
	mu_end;
}

/**
 * The function owns its blocks, so they are gone when it is deleted
 */
bool test_absint_apply_block_ownership(void) {
	TestInterp *interp = interp_new("arm", 64, 0x10000, "hex://1f2003d5c0035fd6"); // nop; ret
	mu_assert_notnull(interp, "init");
	RzAbsIntResult *res;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_BASE, &res);
	EXTRACT_RESULT(code, res, 1);
	ASSERT_BLOCK(0, 0x10000, 0x10008, false, UT64_MAX);
	mu_assert_true(rz_absint_result_apply_to_analysis(res, interp->analysis, NULL), "apply");
	mu_assert_notnull(rz_analysis_get_block_at(interp->analysis, 0x10000), "analysis block");
	rz_analysis_function_delete(rz_analysis_get_function_at(interp->analysis, 0x10000));
	mu_assert_null(rz_analysis_get_block_at(interp->analysis, 0x10000), "block deleted with the function");
	rz_absint_result_free(interp->inst, res);
	interp_free(interp);
	mu_end;
}

#define MOCK_JMP 0x01

/** One byte per instruction, MOCK_JMP is a jump with two delay slots, everything else a nop */
static int mock_analysis_op(RzAnalysis *analysis, RzAnalysisOp *op, ut64 addr, const ut8 *data, int len, RzAnalysisOpMask mask) {
	op->size = 1;
	if (data[0] == MOCK_JMP) {
		op->delay = 2;
		op->il_op = rz_il_op_new_jmp(rz_il_op_new_bitv_from_ut64(32, 0));
	} else {
		op->il_op = rz_il_op_new_nop();
	}
	return op->size;
}

static RzAnalysisPlugin mock_analysis_plugin = {
	.name = "mock",
	.arch = "mock",
	.bits = 32,
	.op = mock_analysis_op
};

/**
 * The first \p n delay slots of the jump are mapped. The IL of the slots leaked
 * if one was missing, which is only visible to a leak checker.
 */
bool test_il_cache_delay_slots(size_t n) {
	const char *urls[] = { "hex://0001", "hex://000100", "hex://00010000" };
	RzAnalysis *analysis = rz_analysis_new(NULL);
	rz_analysis_plugin_add(analysis, &mock_analysis_plugin);
	mu_assert_true(rz_analysis_use(analysis, "mock"), "use plugin");
	RzIO *io = rz_io_new();
	io->va = 1;
	mu_assert_notnull(rz_io_open_at(io, urls[n], RZ_PERM_RX, 0644, 0x1000, NULL), "load code");
	RzILCache *cache = rz_il_cache_new(analysis, io, RZ_IL_CACHE_CONFIG_DEFAULT);
	const RzILCacheBlock *block = rz_il_cache_lift_il_block(cache, 0x1000);
	if (n < 2) {
		mu_assert_null(block, "delay slot missing");
	} else {
		mu_assert_notnull(block, "block");
		mu_assert_eq(block->size, 4, "size");
		char *str = rz_il_cache_block_str(block);
		mu_assert_streq_free(str, "[0x1000, 0x1004)\n(sz = 0x1) nop\n(sz = 0x3) (seq nop nop (jmp (bv 32 0x0)))\n", "delay slots before the jump");
	}
	rz_il_cache_free(cache);
	rz_io_free(io);
	rz_analysis_free(analysis);
	mu_end;
}

static bool failing_io_check(RzIO *io, const char *path, bool many) {
	return rz_str_startswith(path, "failing://");
}

static RzIOPlugin failing_io_plugin;
static ut64 failing_io_offset;

static RzIODesc *failing_io_open(RzIO *io, const char *path, int perm, int mode) {
	return rz_io_desc_new(io, &failing_io_plugin, path, perm, NULL);
}

/** Fails for the first bytes and gives jumps after them */
static int failing_io_read(RzIO *io, RzIODesc *desc, ut8 *buf, size_t len) {
	if (failing_io_offset < 0x10) {
		return -1;
	}
	memset(buf, MOCK_JMP, len);
	return (int)len;
}

static ut64 failing_io_lseek(RzIO *io, RzIODesc *desc, ut64 offset, int whence) {
	switch (whence) {
	case RZ_IO_SEEK_SET:
		failing_io_offset = offset;
		break;
	case RZ_IO_SEEK_CUR:
		failing_io_offset += offset;
		break;
	default:
		failing_io_offset = 0x100 + offset;
		break;
	}
	return failing_io_offset;
}

static RzIOPlugin failing_io_plugin = {
	.name = "failing",
	.uris = "failing://",
	.check = failing_io_check,
	.open = failing_io_open,
	.read = failing_io_read,
	.lseek = failing_io_lseek
};

/** Nothing must be lifted from memory which can't be read */
bool test_il_cache_read_error(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	rz_analysis_plugin_add(analysis, &mock_analysis_plugin);
	mu_assert_true(rz_analysis_use(analysis, "mock"), "use plugin");
	RzIO *io = rz_io_new();
	io->va = 1;
	mu_assert_true(rz_io_plugin_add(io, &failing_io_plugin), "add io plugin");
	mu_assert_notnull(rz_io_open_at(io, "failing://", RZ_PERM_RX, 0644, 0, NULL), "open");
	ut8 buf[4];
	mu_assert_eq(rz_io_nread_at(io, 0, buf, sizeof(buf)), -1, "read fails");
	RzILCache *cache = rz_il_cache_new(analysis, io, RZ_IL_CACHE_CONFIG_DEFAULT);
	mu_assert_null(rz_il_cache_lift_il_block(cache, 0), "no block");
	mu_assert_notnull(rz_il_cache_lift_il_block(cache, 0x10), "readable");
	rz_il_cache_free(cache);
	rz_io_free(io);
	rz_analysis_free(analysis);
	mu_end;
}

static char *interrupting_choose_fcn_name(ut64 addr, void *user) {
	rz_sys_usleep(1000); // lets other threads finish as well
	rz_interrupt_raise(user);
	return NULL;
}

/**
 * Results that nobody took yet when the driver is interrupted leaked, which is only visible to a leak checker
 */
bool test_absint_driver_interrupted(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	rz_analysis_use(analysis, "arm");
	rz_analysis_set_bits(analysis, 64);
	RzIO *io = rz_io_new();
	io->va = 1;
	mu_assert_notnull(rz_io_open_at(io, "hex://c0035fd6c0035fd6c0035fd6c0035fd6c0035fd6c0035fd6c0035fd6c0035fd6", RZ_PERM_RX, 0644, 0x10000, NULL), "load code");
	RzSetU *entry_points = rz_set_u_new();
	for (ut64 addr = 0x10000; addr < 0x10020; addr += 4) {
		rz_set_u_add(entry_points, addr);
	}
	RzInterrupt *intr = rz_interrupt_new();
	RzAbsIntDriverConfig config = {
		.intr = intr,
		.analysis = analysis,
		.io = io,
		.fcn_entry_points = entry_points,
		.dimens = RZ_ABSINT_RESULT_DIMEN_XREFS,
		.n_threads = 8,
		.choose_fcn_name = interrupting_choose_fcn_name,
		.choose_fcn_name_priv_data = intr
	};
	mu_assert_false(rz_absint_driver_run(&config), "interrupted");
	mu_assert_eq(rz_list_length(rz_analysis_function_list(analysis)), 1, "only the first result is applied");
	rz_interrupt_free(intr);
	rz_set_u_free(entry_points);
	rz_analysis_free(analysis);
	rz_io_free(io);
	mu_end;
}

bool test_absint_comments(void) {
	TestInterp *interp = interp_new("arm", 64, 0x10000, "hex://" // clang-format off
		"600880d2"  // 0x00  mov   x0, 0x43
		"a9000054"  // 0x04  b.ls  0x18      ------
		"81000090"  // 0x08  adrp  x1, 0x20000     |
		"230440f9"  // 0x0c  ldr   x3, [x1, 8]     |
		"200800f9"  // 0x10  str   x0, [x1, 0x10]  |
		"fb030094"  // 0x14  bl    0x1000          |
		"400880d2"  // 0x18  mov   x0, 0x42  <-----
		"c0035fd6"  // 0x1c  ret
		// clang-format on
	);
	mu_assert_notnull(interp, "init");
	RzIODesc *data_desc = rz_io_open_at(interp->io, "malloc://0x100", RZ_PERM_RW, 0644, 0x20000, NULL);
	mu_assert_notnull(data_desc, "load data");
	RzAbsIntResult *res;
	RzAbsIntResultCode code = rz_absint_run(interp->inst, 0x10000, RZ_ABSINT_RESULT_DIMEN_COMMENTS, &res);

	EXTRACT_RESULT(code, res, 3);
	mu_assert_eq(res->entry, 0x10000, "result entry");
	ASSERT_BLOCK(0, 0x10000, 0x10008, true, 0x10018);
	ASSERT_BLOCK(1, 0x10008, 0x10018, true, UT64_MAX);
	ASSERT_BLOCK(2, 0x10018, 0x10020, false, UT64_MAX);

	mu_assert_eq(ht_up_size(res->comments), 8, "comments count");
	mu_assert_streq(ht_up_find(res->comments, 0x10000, NULL), "⊤; <-", "comment");
	mu_assert_streq(ht_up_find(res->comments, 0x10004, NULL), "x0 = 0x43; ->", "comment");
	mu_assert_streq(ht_up_find(res->comments, 0x10008, NULL), "x0 = 0x43; <-", "comment");
	mu_assert_streq(ht_up_find(res->comments, 0x1000c, NULL), "x1 = 0x20000, x0 = 0x43", "comment");

	// contents from here could become different when mem is implemented
	mu_assert_streq(ht_up_find(res->comments, 0x10010, NULL), "x1 = 0x20000, x0 = 0x43", "comment");
	mu_assert_streq(ht_up_find(res->comments, 0x10014, NULL), "x1 = 0x20000, x0 = 0x43; ->", "comment");
	mu_assert_streq(ht_up_find(res->comments, 0x10018, NULL), "⊤; <-", "comment");
	mu_assert_streq(ht_up_find(res->comments, 0x10010, NULL), "x1 = 0x20000, x0 = 0x43", "comment");
	mu_assert_streq(ht_up_find(res->comments, 0x1001c, NULL), "x0 = 0x42; ->", "comment");

	rz_absint_result_apply_to_analysis(res, interp->analysis, NULL);
	rz_absint_result_free(interp->inst, res);

	const char *acmt = rz_meta_get_string(interp->analysis, RZ_META_TYPE_COMMENT, 0x10008);
	mu_assert_streq(acmt, "x0 = 0x43; <-", "analysis comment");

	interp_free(interp);
	mu_end;
}

bool test_absint_driver(size_t n_threads) {
	RzCons *cons = rz_cons_new(); // TODOe: we need this?
	RzAnalysis *analysis = rz_analysis_new(NULL);
	rz_analysis_use(analysis, "arm");
	rz_analysis_set_bits(analysis, 64);
	RzIO *io = rz_io_new();
	io->va = 1;
	RzIODesc *desc = rz_io_open_at(io, "hex://" // clang-format off
		"1f8c04f1"  // 0x00  cmp   x0, 0x123
		"69000054"  // 0x04  b.ls  0x10      ---
					//                          |
		"600880d2"  // 0x08  mov   x0, 0x43     |
		"02000014"  // 0x0c  b     0x14      -- | --
					//                          |   |
		"400880d2"  // 0x10  mov   x0, 0x42  <--    |
					//                              |
		"c0035fd6",  // 0x14  ret
		// clang-format on
		RZ_PERM_RX, 0644, 0x10000, NULL);
	mu_assert_notnull(desc, "load code");

	RzSetU *entry_points = rz_set_u_new();
	rz_set_u_add(entry_points, 0x10000);
	RzAbsIntDriverConfig config = {
		.intr = cons->intr, // TODOe: maybe change the intr and use analysis->intr?? and set intr for others aswell??
		.analysis = analysis,
		.io = io,
		.fcn_entry_points = entry_points,
		.dimens = RZ_ABSINT_RESULT_DIMEN_XREFS | RZ_ABSINT_RESULT_DIMEN_COMMENTS,
		.trace_opts = RZ_ABSINT_TRACE_NONE,
		.n_threads = n_threads
	};
	rz_absint_driver_run(&config);
	rz_set_u_free(entry_points);

	RzAnalysisFunction *fcn = rz_analysis_get_function_at(analysis, 0x10000);
	mu_assert_notnull(fcn, "analysis function");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 4, "analysis block count");
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 0), 0x10000, 0x10008, 0x10010, 0x10008);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 1), 0x10008, 0x10010, 0x10014, UT64_MAX);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 2), 0x10010, 0x10014, 0x10014, UT64_MAX);
	ASSERT_ANALYSIS_BLOCK(rz_pvector_at(fcn->bbs, 3), 0x10014, 0x10018, UT64_MAX, UT64_MAX);
	mu_assert_streq(rz_meta_get_string(analysis, RZ_META_TYPE_COMMENT, 0x1000c), "x0 = 0x43; ->", "applied comment");

	rz_analysis_free(analysis);
	rz_io_free(io);
	rz_cons_free(cons);
	mu_end;
}

#include <rz_il/rz_il_opbuilder_begin.h>

/**
 * With an unknown condition, both arms are evaluated and joined.
 * Identical arms join to the same constant:
 *   x1 := (ite (is_zero x0) 0x10 0x10)   ==> x1 = 0x10
 */
bool test_absint_ite_top_cond_identical_arms(void) {
	RzILOpEffect *eff = SETG("x1", ITE(IS_ZERO(VARG("x0")), U64(0x10), U64(0x10)));
	mu_assert_true(single_effect_sets_global(eff, "x1", 0x10), "identical arms join to their common constant");
	mu_end;
}

/**
 * Arms that differ syntactically but evaluate to the same constant also join to it:
 *   x1 := (ite (is_zero x0) 0x10 (0x8 + 0x8))   ==> x1 = 0x10
 */
bool test_absint_ite_top_cond_equal_valued_arms(void) {
	RzILOpEffect *eff = SETG("x1", ITE(IS_ZERO(VARG("x0")), U64(0x10), ADD(U64(0x8), U64(0x8))));
	mu_assert_true(single_effect_sets_global(eff, "x1", 0x10), "equal-valued arms join to their common constant");
	mu_end;
}

/**
 * Arms with different constants join to top:
 *   x1 := (ite (is_zero x0) 0x10 0x20)   ==> x1 = top
 */
bool test_absint_ite_top_cond_different_arms(void) {
	RzILOpEffect *eff = SETG("x1", ITE(IS_ZERO(VARG("x0")), U64(0x10), U64(0x20)));
	mu_assert_true(single_effect_sets_global_top(eff, "x1"), "different arms join to top");
	mu_end;
}

/**
 * A constant condition selects exactly one arm:
 *   x1 := (ite (is_zero 0) 0x10 0x20)   ==> x1 = 0x10
 */
bool test_absint_ite_const_cond(void) {
	RzILOpEffect *eff = SETG("x1", ITE(IS_ZERO(U64(0)), U64(0x10), U64(0x20)));
	mu_assert_true(single_effect_sets_global(eff, "x1", 0x10), "constant condition selects the true arm");
	mu_end;
}

/**
 * Nested LETs with distinct names do not interfere:
 *   x1 := (let a 1 (let b 2 (a + b)))   ==> x1 = 3
 */
bool test_absint_let_nested_distinct(void) {
	RzILOpEffect *eff = SETG("x1", LET("a", U64(1), LET("b", U64(2), ADD(VARLP("a"), VARLP("b")))));
	mu_assert_true(single_effect_sets_global(eff, "x1", 3), "nested LETs with distinct names");
	mu_end;
}

/**
 * An inner LET shadowing an outer one must not leak out of its body.
 * The outer variable is read after the inner LET was evaluated:
 *   x1 := (let a 1 ((let a 2 a) + a))   ==> x1 = 3
 */
bool test_absint_let_shadow_restored_after_body(void) {
	RzILOpEffect *eff = SETG("x1", LET("a", U64(1), ADD(LET("a", U64(2), VARLP("a")), VARLP("a"))));
	mu_assert_true(single_effect_sets_global(eff, "x1", 3), "outer binding is visible again after the shadowing LET");
	mu_end;
}

/**
 * Same, but the shadowing LET sits in the bound expression of another LET:
 *   x1 := (let a 1 (let b (let a 2 a) (a + b)))   ==> x1 = 3
 */
bool test_absint_let_shadow_in_bound_exp(void) {
	RzILOpEffect *eff = SETG("x1", LET("a", U64(1), LET("b", LET("a", U64(2), VARLP("a")), ADD(VARLP("a"), VARLP("b")))));
	mu_assert_true(single_effect_sets_global(eff, "x1", 3), "shadowing LET in a bound expression does not leak");
	mu_end;
}

/**
 * Three levels of the same name, each level reads its own binding after the deeper one is done:
 *   x1 := (let a 1 ((let a 2 ((let a 4 a) + a)) + a))   ==> x1 = 4 + 2 + 1 = 7
 */
bool test_absint_let_shadow_three_levels(void) {
	RzILOpEffect *eff = SETG("x1",
		LET("a", U64(1),
			ADD(LET("a", U64(2),
				    ADD(LET("a", U64(4), VARLP("a")), VARLP("a"))),
				VARLP("a"))));
	mu_assert_true(single_effect_sets_global(eff, "x1", 7), "every level sees its own binding again");
	mu_end;
}

/**
 * The shadowing LET binds a value of a different width, restoring must bring back the width too:
 *   x1 := (let a 0x1122334455667700 ((cast 64 false (let a 0xff:8 a)) + a))   ==> x1 = 0x11223344556677ff
 */
bool test_absint_let_shadow_different_width(void) {
	RzILOpEffect *eff = SETG("x1",
		LET("a", U64(0x1122334455667700ULL),
			ADD(UNSIGNED(64, LET("a", U8(0xff), VARLP("a"))), VARLP("a"))));
	mu_assert_true(single_effect_sets_global(eff, "x1", 0x11223344556677ffULL), "outer binding is restored with its width");
	mu_end;
}

/**
 * With an unknown condition both arms are evaluated one after the other.
 * A LET in the true arm must not be visible in the false arm.
 * Here a leak would make both arms 0x20 and wrongly yield a constant:
 *   x1 := (let a 0x10 (ite (is_zero x0) (let a 0x20 a) a))   ==> x1 = top (0x20 or 0x10)
 */
bool test_absint_let_ite_top_cond_no_leak_between_arms_top(void) {
	RzILOpEffect *eff = SETG("x1",
		LET("a", U64(0x10),
			ITE(IS_ZERO(VARG("x0")), LET("a", U64(0x20), VARLP("a")), VARLP("a"))));
	mu_assert_true(single_effect_sets_global_top(eff, "x1"), "arms differ, a leaked binding must not make them equal");
	mu_end;
}

/**
 * The other direction, a leak would make equal arms differ and lose the constant:
 *   x1 := (let a 0x10 (ite (is_zero x0) ((let a 0x20 a) - 0x10) a))   ==> x1 = 0x10
 */
bool test_absint_let_ite_top_cond_no_leak_between_arms_const(void) {
	RzILOpEffect *eff = SETG("x1",
		LET("a", U64(0x10),
			ITE(IS_ZERO(VARG("x0")), SUB(LET("a", U64(0x20), VARLP("a")), U64(0x10)), VARLP("a"))));
	mu_assert_true(single_effect_sets_global(eff, "x1", 0x10), "arms are equal, a leaked binding must not make them differ");
	mu_end;
}

/**
 * Independent LETs of the same name in both arms of an ITE with unknown condition:
 *   x1 := (ite (is_zero x0) (let a 0x10 a) (let a 0x8 (a + a)))   ==> x1 = 0x10
 *   x1 := (ite (is_zero x0) (let a 0x10 a) (let a 0x20 a))        ==> x1 = top
 */
bool test_absint_let_ite_top_cond_same_name_in_arms(void) {
	RzILOpEffect *eff = SETG("x1",
		ITE(IS_ZERO(VARG("x0")), LET("a", U64(0x10), VARLP("a")), LET("a", U64(0x8), ADD(VARLP("a"), VARLP("a")))));
	mu_assert_true(single_effect_sets_global(eff, "x1", 0x10), "equal-valued arms with their own LETs join to the constant");
	eff = SETG("x1",
		ITE(IS_ZERO(VARG("x0")), LET("a", U64(0x10), VARLP("a")), LET("a", U64(0x20), VARLP("a"))));
	mu_assert_true(single_effect_sets_global_top(eff, "x1"), "different-valued arms with their own LETs join to top");
	mu_end;
}

#include <rz_il/rz_il_opbuilder_end.h>

static char *collision_reg_profile(RzAnalysis *analysis) {
	return rz_str_dup("=PC	pc\n"
			  "gpr	r0	.32	0	0\n"
			  "gpr	pc	.32	4	0\n"
			  "gpr	r0	.32	8	0\n");
}

static RzAnalysisILConfig *collision_il_config(RzAnalysis *analysis) {
	return rz_analysis_il_config_new(32, false, 32);
}

/**
 * A register name that is bound twice makes the instance fail, and its copy must not leak
 */
bool test_absint_instance_register_collision(void) {
	RzAnalysisPlugin plugin = {
		.name = "collision",
		.arch = "collision",
		.bits = 32,
		.get_reg_profile = collision_reg_profile,
		.il_config = collision_il_config
	};
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_true(rz_analysis_plugin_add(analysis, &plugin), "add the plugin");
	mu_assert_true(rz_analysis_use(analysis, "collision"), "use the plugin");
	RzAbsIntConfig config = {
		.val_domain = rz_absint_builtin_value_domain(RZ_ABSINT_VALUE_DOMAIN_CONST),
		.io_read = io_read,
		.lift_block = lift_block
	};
	mu_assert_null(rz_absint_instance_new(analysis, &config), "instance");
	rz_analysis_free(analysis);
	mu_end;
}

/**
 * The Odin version mirrors these structures, see librz/inquiry/odin/abi.odin and types.odin
 */
bool test_inquiry_layout(void) {
	mu_assert_eq(RZ_IL_OP_PURE_MAX, 68, "number of pure ops");
	mu_assert_eq(RZ_IL_OP_EFFECT_MAX, 11, "number of effect ops");
	if (sizeof(size_t) != 8) {
		mu_ignore;
	}
	// rz_il
	mu_assert_eq(sizeof(RzILOpPure), 48, "size of RzILOpPure");
	mu_assert_eq(offsetof(RzILOpPure, op), 8, "offset of RzILOpPure.op");
	mu_assert_eq(offsetof(RzILOpPure, op.let.body), 32, "offset of RzILOpPure.op.let.body");
	mu_assert_eq(offsetof(RzILOpPure, op.var.kind), 24, "offset of RzILOpPure.op.var.kind");
	mu_assert_eq(offsetof(RzILOpPure, op.shift.x), 16, "offset of RzILOpPure.op.shift.x");
	mu_assert_eq(offsetof(RzILOpPure, op.cast.val), 24, "offset of RzILOpPure.op.cast.val");
	mu_assert_eq(offsetof(RzILOpPure, op.append.low), 16, "offset of RzILOpPure.op.append.low");
	mu_assert_eq(offsetof(RzILOpPure, op.load.key), 16, "offset of RzILOpPure.op.load.key");
	mu_assert_eq(offsetof(RzILOpPure, op.loadw.key), 16, "offset of RzILOpPure.op.loadw.key");
	mu_assert_eq(offsetof(RzILOpPure, op.loadw.n_bits), 24, "offset of RzILOpPure.op.loadw.n_bits");
	mu_assert_eq(sizeof(RzILOpEffect), 40, "size of RzILOpEffect");
	mu_assert_eq(offsetof(RzILOpEffect, op), 8, "offset of RzILOpEffect.op");
	mu_assert_eq(offsetof(RzILOpEffect, op.set.is_local), 24, "offset of RzILOpEffect.op.set.is_local");
	mu_assert_eq(offsetof(RzILOpEffect, op.set.x), 32, "offset of RzILOpEffect.op.set.x");
	mu_assert_eq(offsetof(RzILOpEffect, op.branch.false_eff), 24, "offset of RzILOpEffect.op.branch.false_eff");
	mu_assert_eq(offsetof(RzILOpEffect, op.repeat.data_eff), 16, "offset of RzILOpEffect.op.repeat.data_eff");
	mu_assert_eq(offsetof(RzILOpEffect, op.blk.ctrl_eff), 24, "offset of RzILOpEffect.op.blk.ctrl_eff");
	mu_assert_eq(offsetof(RzILOpEffect, op.store.value), 24, "offset of RzILOpEffect.op.store.value");
	mu_assert_eq(offsetof(RzILOpEffect, op.storew.value), 24, "offset of RzILOpEffect.op.storew.value");

	// rz_analysis and rz_io
	mu_assert_eq(offsetof(RzAnalysisPlugin, arch), 24, "offset of RzAnalysisPlugin.arch");
	mu_assert_eq(offsetof(RzAnalysisPlugin, bits), 48, "offset of RzAnalysisPlugin.bits");
	mu_assert_eq(offsetof(RzAnalysisPlugin, il_config), 128, "offset of RzAnalysisPlugin.il_config");
	mu_assert_eq(sizeof(RzAnalysisOp), 1008, "size of RzAnalysisOp");
	mu_assert_eq(offsetof(RzAnalysisOp, size), 36, "offset of RzAnalysisOp.size");
	mu_assert_eq(offsetof(RzAnalysisOp, delay), 64, "offset of RzAnalysisOp.delay");
	mu_assert_eq(offsetof(RzAnalysisOp, il_op), 808, "offset of RzAnalysisOp.il_op");
	mu_assert_eq(offsetof(RzAnalysisBlock, addr), 32, "offset of RzAnalysisBlock.addr");
	mu_assert_eq(offsetof(RzAnalysisBlock, jump), 48, "offset of RzAnalysisBlock.jump");
	mu_assert_eq(offsetof(RzAnalysisBlock, fail), 56, "offset of RzAnalysisBlock.fail");
	mu_assert_eq(sizeof(RzAnalysisXRef), 24, "size of RzAnalysisXRef");
	mu_assert_eq(offsetof(RzAnalysisXRef, type), 16, "offset of RzAnalysisXRef.type");
	mu_assert_eq(offsetof(RzAnalysisILConfig, big_endian), 4, "offset of RzAnalysisILConfig.big_endian");
	mu_assert_eq(sizeof(RzAnalysisILMem), 16, "size of RzAnalysisILMem");
	mu_assert_eq(offsetof(RzAnalysisILMem, base_buf), 8, "offset of RzAnalysisILMem.base_buf");
	mu_assert_eq(sizeof(RzILRegBindingItem), 16, "size of RzILRegBindingItem");
	mu_assert_eq(sizeof(RzILRegBinding), 16, "size of RzILRegBinding");
	mu_assert_eq(offsetof(RzILRegBinding, regs), 8, "offset of RzILRegBinding.regs");
	mu_assert_eq(sizeof(RzAnalysisILContext), 72, "size of RzAnalysisILContext");
	mu_assert_eq(offsetof(RzAnalysisILContext, reg_binding), 8, "offset of RzAnalysisILContext.reg_binding");
	mu_assert_eq(offsetof(RzAnalysisILContext, memory), 16, "offset of RzAnalysisILContext.memory");
	mu_assert_eq(offsetof(RzIOMap, perm), 4, "offset of RzIOMap.perm");

	// rz_inquiry
	mu_assert_eq(sizeof(RzAbsIntValueDomain), 128, "size of RzAbsIntValueDomain");
	mu_assert_eq(offsetof(RzAbsIntValueDomain, to_concrete_const), 64, "offset of RzAbsIntValueDomain.to_concrete_const");
	mu_assert_eq(offsetof(RzAbsIntValueDomain, eval_unop), 120, "offset of RzAbsIntValueDomain.eval_unop");
	mu_assert_eq(sizeof(RzAbsIntState), 40, "size of RzAbsIntState");
	mu_assert_eq(offsetof(RzAbsIntState, globals), 16, "offset of RzAbsIntState.globals");
	mu_assert_eq(sizeof(RzAbsIntBlock), 136, "size of RzAbsIntBlock");
	mu_assert_eq(offsetof(RzAbsIntBlock, insn_offsets), 16, "offset of RzAbsIntBlock.insn_offsets");
	mu_assert_eq(offsetof(RzAbsIntBlock, bounds_resolved), 72, "offset of RzAbsIntBlock.bounds_resolved");
	mu_assert_eq(offsetof(RzAbsIntBlock, is_fallthrough), 76, "offset of RzAbsIntBlock.is_fallthrough");
	mu_assert_eq(offsetof(RzAbsIntBlock, jump_targets), 80, "offset of RzAbsIntBlock.jump_targets");
	mu_assert_eq(sizeof(RzAbsIntIOReadRequest), 40, "size of RzAbsIntIOReadRequest");
	mu_assert_eq(offsetof(RzAbsIntIOReadRequest, addr), 16, "offset of RzAbsIntIOReadRequest.addr");
	mu_assert_eq(sizeof(RzAbsIntConfig), 40, "size of RzAbsIntConfig");
	mu_assert_eq(offsetof(RzAbsIntConfig, cb_user), 16, "offset of RzAbsIntConfig.cb_user");
	mu_assert_eq(sizeof(RzAbsIntInstance), 64, "size of RzAbsIntInstance");
	mu_assert_eq(offsetof(RzAbsIntInstance, il_ctx), 40, "offset of RzAbsIntInstance.il_ctx");
	mu_assert_eq(sizeof(RzAbsIntRunContext), 88, "size of RzAbsIntRunContext");
	mu_assert_eq(offsetof(RzAbsIntRunContext, blocks), 16, "offset of RzAbsIntRunContext.blocks");
	mu_assert_eq(offsetof(RzAbsIntRunContext, res), 40, "offset of RzAbsIntRunContext.res");
	mu_assert_eq(offsetof(RzAbsIntRunContext, astate), 64, "offset of RzAbsIntRunContext.astate");
	mu_assert_eq(sizeof(RzAbsIntResult), 88, "size of RzAbsIntResult");
	mu_assert_eq(offsetof(RzAbsIntResult, xrefs), 24, "offset of RzAbsIntResult.xrefs");
	mu_assert_eq(offsetof(RzAbsIntResult, comments), 80, "offset of RzAbsIntResult.comments");
	mu_assert_eq(sizeof(RzAbsIntDriverConfig), 64, "size of RzAbsIntDriverConfig");
	mu_assert_eq(offsetof(RzAbsIntDriverConfig, dimens), 32, "offset of RzAbsIntDriverConfig.dimens");
	mu_assert_eq(offsetof(RzAbsIntDriverConfig, n_threads), 40, "offset of RzAbsIntDriverConfig.n_threads");
	mu_assert_eq(sizeof(RzILCacheInsnPkt), 16, "size of RzILCacheInsnPkt");
	mu_assert_eq(sizeof(RzILCacheBlock), 24, "size of RzILCacheBlock");
	mu_end;
}

bool all_tests() {
	mu_run_test(test_inquiry_layout);
	mu_run_test(test_absint_instance_register_collision);
	mu_run_test(test_absint_block_resolve_bounds_single);
	mu_run_test(test_absint_block_resolve_bounds_prepend, false, false);
	mu_run_test(test_absint_block_resolve_bounds_prepend, false, true);
	mu_run_test(test_absint_block_resolve_bounds_prepend, true, false);
	mu_run_test(test_absint_block_resolve_bounds_prepend, true, true);
	mu_run_test(test_absint_block_resolve_bounds_split, false, false);
	mu_run_test(test_absint_block_resolve_bounds_split, false, true);
	mu_run_test(test_absint_block_resolve_bounds_split, true, false);
	mu_run_test(test_absint_block_resolve_bounds_split, true, true);
	mu_run_test(test_absint_cfg_single_block);
	mu_run_test(test_absint_cfg_direct_jmp);
	mu_run_test(test_absint_cfg_branch);
	mu_run_test(test_absint_cfg_branch_join);
	mu_run_test(test_absint_cfg_multi_entry_fallthrough_jmp, false);
	mu_run_test(test_absint_cfg_multi_entry_fallthrough_jmp, true);
	mu_run_test(test_absint_cfg_multi_entry_fallthrough_jmp_before);
	mu_run_test(test_absint_cfg_multi_entry_fallthrough_jmp_inside_self);
	mu_run_test(test_absint_cfg_multi_entry_fallthrough_jmp_inside_other);
	mu_run_test(test_absint_cfg_call_link_register);
	mu_run_test(test_absint_cfg_call_multi_insn);
	mu_run_test(test_absint_cfg_call_ret_in_memory);
	mu_run_test(test_absint_cfg_merge_multiple_consecutive);
	mu_run_test(test_absint_xrefs);
	mu_run_test(test_absint_repeat_unknown);
	mu_run_test(test_absint_repeat_known);
	mu_run_test(test_absint_comments);
	mu_run_test(test_absint_ite_top_cond_identical_arms);
	mu_run_test(test_absint_ite_top_cond_equal_valued_arms);
	mu_run_test(test_absint_ite_top_cond_different_arms);
	mu_run_test(test_absint_ite_const_cond);
	mu_run_test(test_absint_let_nested_distinct);
	mu_run_test(test_absint_let_shadow_restored_after_body);
	mu_run_test(test_absint_let_shadow_in_bound_exp);
	mu_run_test(test_absint_let_shadow_three_levels);
	mu_run_test(test_absint_let_shadow_different_width);
	mu_run_test(test_absint_let_ite_top_cond_no_leak_between_arms_top);
	mu_run_test(test_absint_let_ite_top_cond_no_leak_between_arms_const);
	mu_run_test(test_absint_let_ite_top_cond_same_name_in_arms);
	mu_run_test(test_absint_branch_arm_break);
	mu_run_test(test_absint_load_wide);
	mu_run_test(test_absint_cfg_branch_fallthrough_first);
	mu_run_test(test_absint_cfg_long_block);
	mu_run_test(test_absint_apply_block_ownership);
	mu_run_test(test_il_cache_delay_slots, 0);
	mu_run_test(test_il_cache_delay_slots, 1);
	mu_run_test(test_il_cache_delay_slots, 2);
	mu_run_test(test_il_cache_read_error);
	mu_run_test(test_absint_driver_interrupted);
	mu_run_test(test_absint_driver, 1);
	mu_run_test(test_absint_driver, 8);
	return tests_passed != tests_run;
}

mu_main(all_tests)
