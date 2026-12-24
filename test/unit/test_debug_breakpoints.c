// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bp.h>
#include <rz_util/rz_serialize.h>
#include "minunit.h"

#define MEMORY_ADDR 0x1000
#define MEMORY_SIZE 0x100

/**
 * The debuggee: a region of memory at MEMORY_ADDR and breakpoint instructions
 * with \p trap_size different bytes.
 */
typedef struct {
	ut8 memory[MEMORY_SIZE];
	size_t trap_size;
	int checked_perm;
	bool unreadable;
} Target;

static const ut8 trap_bytes[] = { 0xcc, 0xdd, 0xee, 0xff };

static bool target_contains(ut64 addr, size_t len) {
	return addr >= MEMORY_ADDR && addr - MEMORY_ADDR <= MEMORY_SIZE && len <= MEMORY_SIZE - (addr - MEMORY_ADDR);
}

static bool target_read(RzIO *io, ut64 addr, ut8 *buf, size_t len) {
	Target *target = (Target *)io;
	if (target->unreadable || !target_contains(addr, len)) {
		return false;
	}
	memcpy(buf, target->memory + (addr - MEMORY_ADDR), len);
	return true;
}

static bool target_write(RzIO *io, ut64 addr, const ut8 *buf, size_t len) {
	Target *target = (Target *)io;
	if (!target_contains(addr, len)) {
		return false;
	}
	memcpy(target->memory + (addr - MEMORY_ADDR), buf, len);
	return true;
}

static RzStrBuf *target_breakpoint(ut64 addr, void *user) {
	Target *target = user;
	RzStrBuf *bytes = rz_strbuf_new(NULL);
	rz_strbuf_setbin(bytes, trap_bytes, target->trap_size);
	return bytes;
}

static size_t target_breakpoint_size(ut64 addr, void *user) {
	return ((Target *)user)->trap_size;
}

static bool target_is_mapped(ut64 addr, int perm, void *user) {
	Target *target = user;
	target->checked_perm = perm;
	return target_contains(addr, 1);
}

static void target_init(Target *target, size_t trap_size) {
	memset(target, 0, sizeof(*target));
	target->trap_size = trap_size;
	for (size_t i = 0; i < MEMORY_SIZE; i++) {
		target->memory[i] = i;
	}
}

static RzBreakpoint *target_breakpoints(Target *target) {
	RzBreakpointContext ctx = {
		.user = target,
		.is_mapped = target_is_mapped,
		.get_sw_breakpoint_at = target_breakpoint,
		.get_sw_breakpoint_size_at = target_breakpoint_size,
	};
	RzBreakpoint *bp = rz_bp_new(&ctx);
	if (bp) {
		bp->iob.io = (RzIO *)target;
		bp->iob.read_at = target_read;
		bp->iob.write_at = target_write;
	}
	return bp;
}

bool test_bp_set_and_restore(void) {
	Target target;
	target_init(&target, 2);
	RzBreakpoint *bp = target_breakpoints(&target);
	mu_assert_notnull(bp, "breakpoints");
	RzBreakpointItem *item = rz_bp_add_sw(bp, 0x1010, 0, RZ_PERM_X);
	mu_assert_notnull(item, "breakpoint");
	mu_assert_eq(item->size, 2, "size of the instruction");
	mu_assert_null(rz_bp_add_sw(bp, 0x1011, 0, RZ_PERM_X), "covered by the first one");
	mu_assert_null(rz_bp_add_sw(bp, 0x1020, 1, RZ_PERM_X), "size differs from the instruction");
	mu_assert_null(rz_bp_add_sw(bp, 0x1020, ST32_MAX, RZ_PERM_X), "huge size");
	mu_assert_ptreq(rz_bp_get_ending_at(bp, 0x1012), item, "ending at");
	mu_assert_notnull(rz_bp_add_sw(bp, 0x100f, 0, RZ_PERM_X), "starts before the first one");
	ut8 expected[MEMORY_SIZE];
	memcpy(expected, target.memory, sizeof(expected));
	rz_bp_restore(bp, true);
	mu_assert_eq(target.memory[0x0f], 0xcc, "breakpoint set");
	rz_bp_restore(bp, false);
	mu_assert_memeq(target.memory, expected, sizeof(expected), "original bytes");
	rz_bp_free(bp);
	mu_end;
}

bool test_bp_end_of_address_space(void) {
	Target target;
	target_init(&target, 1);
	RzBreakpoint *bp = target_breakpoints(&target);
	RzBreakpointItem *item = rz_bp_add_hw(bp, UT64_MAX - 7, 8, RZ_PERM_X);
	mu_assert_notnull(item, "breakpoint in the last bytes");
	mu_assert_ptreq(rz_bp_get_in(bp, UT64_MAX - 7, 0), item, "first byte");
	mu_assert_ptreq(rz_bp_get_in(bp, UT64_MAX, 0), item, "last byte");
	mu_assert_null(rz_bp_get_in(bp, UT64_MAX - 8, 0), "before the first byte");
	mu_assert_null(rz_bp_get_in(bp, 0, 0), "address 0");
	mu_assert_null(rz_bp_add_hw(bp, UT64_MAX - 7, 8, RZ_PERM_X), "already set");
	rz_bp_free(bp);
	mu_end;
}

bool test_bp_index_and_count(void) {
	Target target;
	target_init(&target, 1);
	RzBreakpoint *bp = target_breakpoints(&target);
	for (int i = 0; i < 20; i++) {
		mu_assert_notnull(rz_bp_add_sw(bp, 0x1000 + i, 0, RZ_PERM_X), "breakpoint");
	}
	mu_assert_eq(bp->nbps, 20, "count");
	mu_assert_eq(rz_bp_get_index_at(bp, 0x1011), 17, "index");
	mu_assert_true(rz_bp_del(bp, 0x1003), "delete by address");
	mu_assert_eq(bp->nbps, 19, "count without the deleted one");
	mu_assert_null(rz_bp_get_index(bp, 3), "free index");
	mu_assert_false(rz_bp_del_index(bp, 3), "nothing to delete at a free index");
	mu_assert_true(rz_bp_del_index(bp, 4), "delete by index");
	mu_assert_false(rz_bp_del_index(bp, -1), "negative index");
	mu_assert_eq(bp->nbps, 18, "count without both");
	mu_assert_true(rz_bp_del_all(bp), "delete all");
	mu_assert_eq(bp->nbps, 0, "no breakpoints left");
	mu_assert_false(rz_bp_del_all(bp), "nothing left to delete");
	rz_bp_free(bp);
	mu_end;
}

bool test_bp_in_maps(void) {
	Target target;
	target_init(&target, 1);
	RzBreakpoint *bp = target_breakpoints(&target);
	bp->bpinmaps = true;
	target.checked_perm = -1;
	mu_assert_notnull(rz_bp_add_sw(bp, 0x1010, 0, RZ_PERM_X), "breakpoint");
	mu_assert_eq(target.checked_perm, RZ_PERM_X, "the permissions of the breakpoint are checked");
	rz_bp_free(bp);
	mu_end;
}

bool test_bp_traptrace(void) {
	Target target;
	target_init(&target, 2);
	RzBreakpoint *bp = target_breakpoints(&target);
	ut8 expected[MEMORY_SIZE];
	memcpy(expected, target.memory, sizeof(expected));

	mu_assert_false(rz_bp_traptrace_add(bp, 0, 0x10), "address 0");
	mu_assert_false(rz_bp_traptrace_add(bp, 0x1010, 0x1000), "negative size");
	mu_assert_true(rz_bp_traptrace_add(bp, 0x1000, 0x1080), "trap trace");
	mu_assert_eq(rz_list_length(bp->traces), 1, "one trace");
	RzBreakpointTrace *trace = rz_list_get_n(bp->traces, 0);
	mu_assert_eq(trace->length, 0x80, "length");
	mu_assert_true(trace->bitlen * 8 >= trace->length, "one bit for each address");

	rz_bp_traptrace_enable(bp, true);
	for (size_t i = 0; i < 0x80; i++) {
		mu_assert_eq(target.memory[i], trap_bytes[i % 2], "breakpoints in the whole range");
	}
	mu_assert_memeq(target.memory + 0x80, expected + 0x80, MEMORY_SIZE - 0x80, "after the range");

	mu_assert_eq(rz_bp_traptrace_next(bp, 0x1000), 0, "nothing hit");
	mu_assert_true(rz_bp_traptrace_at(bp, 0x1071, 4), "hit in the range");
	mu_assert_false(rz_bp_traptrace_at(bp, 0x107e, 4), "crosses the end");
	mu_assert_false(rz_bp_traptrace_at(bp, UT64_MAX, 1), "wraps around");
	mu_assert_eq(rz_bp_traptrace_next(bp, 0x1000), 0x1071, "next hit");
	mu_assert_eq(rz_bp_traptrace_next(bp, 0x1070), 0x1071, "next hit from the middle");
	mu_assert_eq(rz_bp_traptrace_next(bp, 0x1072), 0, "no more hits");
	rz_bp_traptrace_list(bp);
	rz_bp_traptrace_reset(bp, false);
	mu_assert_eq(rz_bp_traptrace_next(bp, 0x1000), 0, "hits were reset");

	mu_assert_false(rz_bp_traptrace_free_at(bp, 0x2000), "no trace there");
	mu_assert_true(rz_bp_traptrace_free_at(bp, 0x1004), "delete");
	mu_assert_eq(rz_list_length(bp->traces), 0, "no trace left");
	mu_assert_memeq(target.memory, expected, MEMORY_SIZE, "original bytes");

	mu_assert_true(rz_bp_traptrace_add(bp, 0x1000, 0x1010), "trap trace");
	rz_bp_traptrace_reset(bp, true);
	mu_assert_eq(rz_list_length(bp->traces), 0, "no trace after a hard reset");
	rz_bp_free(bp);
	mu_end;
}

bool test_bp_traptrace_unavailable(void) {
	Target target;
	target_init(&target, 1);
	RzBreakpoint *bp = target_breakpoints(&target);
	target.unreadable = true;
	mu_assert_false(rz_bp_traptrace_add(bp, 0x1000, 0x1010), "the original bytes are unknown");
	target.unreadable = false;
	target.trap_size = 0;
	mu_assert_false(rz_bp_traptrace_add(bp, 0x1000, 0x1010), "no breakpoint instruction");
	mu_assert_eq(rz_list_length(bp->traces), 0, "no traces");
	rz_bp_free(bp);
	mu_end;
}

/**
 * Loads \p json as the breakpoint at 0x1010.
 */
static bool load_item(RzBreakpoint *bp, const char *json) {
	Sdb *db = sdb_new0();
	sdb_set(db, "0x1010", json);
	RzSerializeResultInfo *res = rz_serialize_result_info_new();
	bool ret = rz_serialize_bp_load(db, bp, res);
	if (ret != rz_list_empty(res)) {
		mu_perror("message does not match the result");
	}
	rz_serialize_result_info_free(res);
	sdb_free(db);
	return ret;
}

bool test_bp_load_malformed(void) {
	Target target;
	target_init(&target, 1);
	RzBreakpoint *bp = target_breakpoints(&target);
	mu_assert_false(load_item(bp, "[1,2]"), "no object");
	mu_assert_false(load_item(bp, "\"text\""), "string");
	mu_assert_false(load_item(bp, "{"), "invalid json");
	mu_assert_false(load_item(bp, "{\"hw\":0,\"size\":2147483647}"), "huge size");
	mu_assert_true(load_item(bp, "{\"hw\":0,\"size\":1,\"pids\":[1,\"x\",[2,3],4,null]}"), "malformed pids");
	RzBreakpointItem *item = rz_bp_get_at(bp, 0x1010);
	mu_assert_notnull(item, "loaded breakpoint");
	const int pids[RZ_BP_MAXPIDS] = { 1, 0, 0, 4 };
	for (int i = 0; i < RZ_BP_MAXPIDS; i++) {
		mu_assert_eq(item->pids[i], pids[i], "only numbers are pids");
	}
	rz_bp_free(bp);
	mu_end;
}

bool test_bp_load_overlapping(void) {
	Target target;
	target_init(&target, 1);
	RzBreakpoint *bp = target_breakpoints(&target);
	// Each breakpoint covers all that were added before.
	const int count = 32;
	for (int i = count; i > 0; i--) {
		mu_assert_notnull(rz_bp_add_hw(bp, 0x1000 + i, count, RZ_PERM_X), "breakpoint");
	}
	Sdb *db = sdb_new0();
	rz_serialize_bp_save(db, bp);
	RzBreakpoint *loaded = target_breakpoints(&target);
	mu_assert_true(rz_serialize_bp_load(db, loaded, NULL), "saved breakpoints can be loaded");
	mu_assert_eq(rz_list_length(loaded->bps), count, "all breakpoints");
	for (int i = 1; i <= count; i++) {
		mu_assert_notnull(rz_bp_get_at(loaded, 0x1000 + i), "address");
	}
	// The same address twice
	sdb_set(db, "4097", "{\"hw\":1,\"size\":1,\"perm\":1}");
	mu_assert_false(rz_serialize_bp_load(db, loaded, NULL), "duplicate address");
	sdb_free(db);
	rz_bp_free(loaded);
	rz_bp_free(bp);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_bp_set_and_restore);
	mu_run_test(test_bp_end_of_address_space);
	mu_run_test(test_bp_index_and_count);
	mu_run_test(test_bp_in_maps);
	mu_run_test(test_bp_traptrace);
	mu_run_test(test_bp_traptrace_unavailable);
	mu_run_test(test_bp_load_malformed);
	mu_run_test(test_bp_load_overlapping);
	return tests_passed != tests_run;
}

mu_main(all_tests)
