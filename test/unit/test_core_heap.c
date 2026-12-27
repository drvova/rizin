// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_heap_glibc.h>
#include <rz_windows_heap.h>
#include "minunit.h"

// Not declared in a header
RZ_API RZ_OWN RzList /*<RzWindowsHeapEntry *>*/ *rz_heap_windows_blocks_list(RzCore *core);

#define ARENA 0x1000
#define HEAP  0x4000

static void write_words(RzCore *core, ut64 addr, const ut64 *words, size_t count) {
	ut8 buf[8];
	for (size_t i = 0; i < count; i++) {
		rz_write_le64(buf, words[i]);
		rz_io_write_at(core->io, addr + i * sizeof(buf), buf, sizeof(buf));
	}
}

static void write_word(RzCore *core, ut64 addr, ut64 word) {
	write_words(core, addr, &word, 1);
}

// A heap of glibc 2.31 with the chunks 0x4000 (in use), 0x4020 (in the fast bin 1),
// 0x4040 (in use), 0x4060 (in the unsorted bin), 0x4100 (in use) and the top 0x5000.
static RzCore *heap_core_new(void) {
	RzCore *core = rz_core_new();
	if (!core) {
		return NULL;
	}
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	rz_config_set(core->config, "dbg.glibc.version", "2.31");
	rz_config_set_i(core->config, "dbg.glibc.tcache", 0);
	rz_config_set_i(core->config, "dbg.glibc.fc_offset", 0);
	rz_core_cmd0(core, "o malloc://0x8000");
	rz_core_cmd0(core, "om 3 0x1000 0x1000 0x1000 rw- arena");
	rz_core_cmd0(core, "om 3 0x4000 0x2000 0x4000 rw- [heap]");

	write_word(core, ARENA + 0x10, 0x4020);
	write_word(core, ARENA + 0x60, 0x5000);
	write_word(core, ARENA + 0x70, 0x4060);
	write_word(core, ARENA + 0x78, 0x4060);
	write_word(core, ARENA + 0x870, ARENA);
	write_word(core, ARENA + 0x880, 1);
	write_word(core, ARENA + 0x888, 0x2000);

	write_word(core, HEAP + 0x08, 0x21);
	write_word(core, HEAP + 0x28, 0x21);
	write_word(core, HEAP + 0x48, 0x21);
	write_words(core, HEAP + 0x68, (const ut64[]){ 0xa1, ARENA + 0x60, ARENA + 0x60 }, 3);
	write_words(core, HEAP + 0x100, (const ut64[]){ 0xa0, 0xf00 }, 2);
	write_word(core, 0x5008, 0x1001);
	return core;
}

static bool test_heap_chunk(void) {
	RzCore *core = heap_core_new();
	mu_assert_notnull(core, "core");
	RzHeapChunkSimple *chunk = rz_heap_chunk(core, 0x4060);
	mu_assert_notnull(chunk, "chunk");
	mu_assert_eq(chunk->addr, 0x4060, "addr");
	mu_assert_eq(chunk->size, 0xa0, "size without the flags");
	mu_assert_true(chunk->prev_inuse, "prev_inuse");
	mu_assert_false(chunk->is_mmapped, "is_mmapped");
	mu_assert_false(chunk->non_main_arena, "non_main_arena");
	mu_assert_eq(chunk->fd, ARENA + 0x60, "fd");
	mu_assert_eq(chunk->bk, ARENA + 0x60, "bk");

	chunk->addr = 0x4200;
	chunk->prev_size = 0x11;
	chunk->size = 0x40;
	chunk->is_mmapped = true;
	chunk->non_main_arena = true;
	chunk->fd_nextsize = 0x22;
	chunk->bk_nextsize = 0x33;
	mu_assert_true(rz_heap_write_chunk(core, chunk), "write");
	free(chunk);

	RzHeapChunk *raw = rz_heap_get_chunk_at_addr(core, 0x4200);
	mu_assert_notnull(raw, "raw chunk");
	mu_assert_eq(raw->prev_size, 0x11, "raw prev_size");
	mu_assert_eq(raw->size, 0x47, "raw size has the flags");
	mu_assert_eq(raw->fd, ARENA + 0x60, "raw fd");
	mu_assert_eq(raw->bk, ARENA + 0x60, "raw bk");
	mu_assert_eq(raw->fd_nextsize, 0x22, "raw fd_nextsize");
	mu_assert_eq(raw->bk_nextsize, 0x33, "raw bk_nextsize");
	free(raw);
	rz_core_free(core);
	mu_end;
}

static bool test_heap_lists(void) {
	RzCore *core = heap_core_new();
	mu_assert_notnull(core, "core");
	ut64 m_arena = 0;
	mu_assert_true(rz_heap_resolve_main_arena(core, &m_arena), "resolve");
	mu_assert_eq(m_arena, ARENA, "address of the main arena");

	RzList *arenas = rz_heap_arenas_list(core);
	mu_assert_eq(rz_list_length(arenas), 1, "arenas");
	RzArenaListItem *arena = rz_list_get_n(arenas, 0);
	mu_assert_streq(arena->type, "Main", "type of the arena");
	mu_assert_eq(arena->addr, ARENA, "address of the arena");
	mu_assert_eq(arena->arena->top, 0x5000, "top");
	rz_list_free(arenas);

	const struct {
		ut64 addr, size;
		const char *status;
	} expected[] = {
		{ 0x4000, 0x20, "allocated" },
		{ 0x4020, 0x20, "free" },
		{ 0x4040, 0x20, "allocated" },
		{ 0x4060, 0xa0, "free" },
		{ 0x4100, 0xf00, "allocated" },
		{ 0x5000, 0x1000, "free (top)" },
	};
	RzList *chunks = rz_heap_chunks_list(core, ARENA);
	mu_assert_eq(rz_list_length(chunks), RZ_ARRAY_SIZE(expected), "chunks");
	size_t i = 0;
	RzListIter *it;
	RzHeapChunkListItem *chunk;
	rz_list_foreach (chunks, it, chunk) {
		mu_assert_eq(chunk->addr, expected[i].addr, "address of the chunk");
		mu_assert_eq(chunk->size, expected[i].size, "size of the chunk");
		mu_assert_streq(chunk->status, expected[i].status, "status of the chunk");
		i++;
	}
	rz_list_free(chunks);

	chunks = rz_heap_chunks_list(core, 0x3000);
	mu_assert_eq(rz_list_length(chunks), 0, "no chunks without an arena");
	rz_list_free(chunks);
	rz_core_free(core);
	mu_end;
}

static bool test_heap_bins(void) {
	RzCore *core = heap_core_new();
	mu_assert_notnull(core, "core");
	mu_assert_null(rz_heap_get_arena(core, 0x3000), "not an arena");
	MallocState *arena = rz_heap_get_arena(core, 0);
	mu_assert_notnull(arena, "main arena");

	RzHeapBin *bin = rz_heap_fastbin_content(core, arena, 0);
	mu_assert_notnull(bin, "fast bin");
	mu_assert_eq(bin->bin_num, 1, "number of the fast bin");
	mu_assert_eq(bin->size, 0x20, "size of the fast bin");
	mu_assert_eq(rz_list_length(bin->chunks), 1, "chunks of the fast bin");
	mu_assert_null(bin->message, "no message");
	rz_heap_bin_free(bin);

	bin = rz_heap_bin_content(core, arena, 0, ARENA);
	mu_assert_notnull(bin, "unsorted bin");
	mu_assert_streq(bin->type, "Unsorted", "type of the unsorted bin");
	mu_assert_eq(bin->addr, ARENA + 0x60, "head of the unsorted bin");
	mu_assert_eq(rz_list_length(bin->chunks), 1, "chunks of the unsorted bin");
	mu_assert_eq(((RzHeapChunkListItem *)rz_list_get_n(bin->chunks, 0))->addr, 0x4060, "chunk of the unsorted bin");
	mu_assert_null(bin->message, "no message");
	rz_heap_bin_free(bin);

	bin = rz_heap_bin_content(core, arena, RZ_GLIBC_NBINS - 2, ARENA);
	mu_assert_notnull(bin, "last bin");
	mu_assert_streq(bin->type, "Large", "type of the last bin");
	rz_heap_bin_free(bin);
	rz_heap_bin_free(NULL);

	mu_assert_null(rz_heap_bin_content(core, arena, -1, ARENA), "bin before the first one");
	mu_assert_null(rz_heap_bin_content(core, arena, RZ_GLIBC_NBINS - 1, ARENA), "bin behind the last one");
	mu_assert_null(rz_heap_fastbin_content(core, arena, -1), "fast bin before the first one");
	mu_assert_null(rz_heap_fastbin_content(core, arena, RZ_GLIBC_NFASTBINS), "fast bin behind the last one");
	mu_assert_null(rz_heap_tcache_content(core, ARENA), "no tcache");
	free(arena);
	rz_core_free(core);
	mu_end;
}

static bool test_glibc_version(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	char banner[] = "GNU C Library (GNU libc) stable release version 2.27.\nCopyright (C) 2018";
	mu_assert_eq((int)(rz_get_glibc_version(core, NULL, (ut8 *)banner) * 100 + 0.5), 227, "version of the banner");
	char other[] = "no version";
	mu_assert_eq((int)rz_get_glibc_version(core, NULL, (ut8 *)other), 0, "banner without a version");
	mu_assert_eq((int)(rz_get_glibc_version(core, "bins/elf/libc-2.31.so", NULL) * 100 + 0.5), 231, "version of the file");
	mu_assert_eq((int)rz_get_glibc_version(core, "bins/elf/simple_malloc_x86_64", NULL), 0, "file without a banner");
	mu_assert_eq((int)rz_get_glibc_version(core, "bins/elf/does-not-exist", NULL), 0, "missing file");
	rz_core_free(core);
	mu_end;
}

static bool test_windows_heap(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	rz_config_set(core->config, "dbg.windows.version", "1809");
	mu_assert_null(rz_heap_windows_blocks_list(core), "no heap");
	rz_core_cmd0(core, "o bins/heap/multithreadheap.exe.bin");
	rz_core_cmd0(core, "om 3 0x1f08dc50000 0x10000 0x0 rw- heap");
	RzList *blocks = rz_heap_windows_blocks_list(core);
	mu_assert_eq(rz_list_length(blocks), 113, "blocks");
	RzWindowsHeapEntry *block = rz_list_get_n(blocks, 0);
	mu_assert_eq(block->header_address, 0x1f08dc50740, "address of the first block");
	rz_list_free(blocks);
	rz_core_free(core);
	mu_end;
}

bool all_tests(void) {
	mu_run_test(test_heap_chunk);
	mu_run_test(test_heap_lists);
	mu_run_test(test_heap_bins);
	mu_run_test(test_glibc_version);
	mu_run_test(test_windows_heap);
	return tests_passed != tests_run;
}

mu_main(all_tests)
