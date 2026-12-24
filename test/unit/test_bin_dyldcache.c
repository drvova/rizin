// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include "../../librz/bin/format/mach0/dyldcache.h"
#include "minunit.h"
#include "macho_builder.h"

#define CACHE_BASE    0x180000000ULL
#define FILE_SIZE     0x8000
#define MAPPINGS      0x140
#define IMAGES        0x1a0
#define TEXTS         0x1e0
#define PATHS         0x240
#define SLIDE_INFO    0x400
#define ACCEL         0x500
#define LOCSYM        0x600
#define IMAGE         0x1000
#define IMAGE_SIZE    0x1000
#define N_IMAGES      2
#define DATA          0x4000
#define DATA_SIZE     0x3000
#define PAGE_SIZE     0x1000
#define DELTA_MASK    0x00ffff0000000000ULL
#define DELTA(bytes)  ((ut64)(bytes) / 4 << 40)
#define DELTA3(bytes) ((ut64)(bytes) / 8 << 51)

static void write_header(ut8 *raw, ut32 n_maps, ut64 code_signature) {
	memcpy(raw, "dyld_v1   arm64", 16);
	rz_write_le32(raw + 0x10, MAPPINGS);
	rz_write_le32(raw + 0x14, n_maps);
	rz_write_le32(raw + 0x18, IMAGES);
	rz_write_le32(raw + 0x1c, N_IMAGES);
	rz_write_le64(raw + 0x20, CACHE_BASE);
	rz_write_le64(raw + 0x28, code_signature);
}

static void write_map(ut8 *raw, ut32 index, ut64 address, ut64 size, ut64 offset, ut32 prot) {
	ut8 *map = raw + MAPPINGS + index * 32;
	rz_write_le64(map, address);
	rz_write_le64(map + 8, size);
	rz_write_le64(map + 16, offset);
	rz_write_le32(map + 24, prot);
	rz_write_le32(map + 28, prot);
}

static void write_image(ut8 *raw, ut32 index, const char *path) {
	const ut32 at = IMAGE + index * IMAGE_SIZE;
	ut8 *image = raw + IMAGES + index * 32;
	rz_write_le64(image, CACHE_BASE + at);
	rz_write_le32(image + 24, PATHS + index * 64);
	strcpy((char *)raw + PATHS + index * 64, path);

	MachoBuilder m = { .raw = raw, .bits = 64, .base = CACHE_BASE };
	macho_begin(&m, at, CPU_TYPE_ARM64, MH_DYLIB, 2, FILE_SIZE);
	macho_section(&m, "__TEXT", "__text", at + 0x800, 0x100);
	macho_section(&m, "__DATA", "__data", DATA + index * 0x100, 0x100);
}

// A cache with two images. Its data starts at `data`, which has no slide info.
static void init_cache(ut8 *raw, ut32 data) {
	memset(raw, 0, FILE_SIZE);
	write_header(raw, 2, 0);
	write_map(raw, 0, CACHE_BASE, DATA, 0, 5);
	write_map(raw, 1, CACHE_BASE + data, DATA_SIZE, data, 3);
	write_image(raw, 0, "/usr/lib/libobjc.A.dylib");
	write_image(raw, 1, "/System/Library/Foundation");
}

static void write_slide_v2(ut8 *raw, ut32 version, ut32 page_size, ut64 delta_mask, ut64 value_add, size_t n_pages, const ut16 *pages) {
	rz_write_le64(raw + 0x38, SLIDE_INFO);
	rz_write_le64(raw + 0x40, 0x100);
	ut8 *slide = raw + SLIDE_INFO;
	rz_write_le32(slide, version);
	rz_write_le32(slide + 4, page_size);
	rz_write_le32(slide + 8, 40);
	rz_write_le32(slide + 12, n_pages);
	rz_write_le32(slide + 16, 40 + n_pages * 2);
	rz_write_le32(slide + 20, 0);
	rz_write_le64(slide + 24, delta_mask);
	rz_write_le64(slide + 32, value_add);
	for (size_t i = 0; i < n_pages; i++) {
		rz_write_le16(slide + 40 + i * 2, pages[i]);
	}
}

static void write_slide_v3(ut8 *raw, ut64 auth_value_add, size_t n_pages, const ut16 *pages) {
	rz_write_le64(raw + 0x38, SLIDE_INFO);
	rz_write_le64(raw + 0x40, 0x100);
	ut8 *slide = raw + SLIDE_INFO;
	rz_write_le32(slide, 3);
	rz_write_le32(slide + 4, PAGE_SIZE);
	rz_write_le32(slide + 8, n_pages);
	rz_write_le64(slide + 16, auth_value_add);
	for (size_t i = 0; i < n_pages; i++) {
		rz_write_le16(slide + 24 + i * 2, pages[i]);
	}
}

static RzDyldCache *open_cache(const ut8 *raw, ut64 size) {
	RzBuffer *buf = rz_buf_new_with_bytes(raw, size);
	RzDyldCache *cache = rz_dyldcache_new_buf(buf);
	rz_buf_free(buf);
	return cache;
}

typedef struct {
	ut32 offset;
	ut64 expect;
} Pointer;

// Reads of any size and alignment must return a part of the same rebased data
static bool check_rebased(const ut8 *raw, ut32 data, const Pointer *pointers, size_t n_pointers) {
	RzDyldCache *cache = open_cache(raw, FILE_SIZE);
	mu_assert_notnull(cache, "cache");
	mu_assert_true(rz_dyldcache_needs_rebasing(cache), "needs rebasing");
	RzBuffer *buf = rz_dyldcache_new_rebasing_buf(cache);
	mu_assert_notnull(buf, "rebasing buffer");
	mu_assert_eq(rz_buf_size(buf), FILE_SIZE, "size");

	ut8 *expect = malloc(FILE_SIZE);
	memcpy(expect, raw, FILE_SIZE);
	for (size_t i = 0; i < n_pointers; i++) {
		rz_write_le64(expect + data + pointers[i].offset, pointers[i].expect);
		ut64 value = 0;
		mu_assert_true(rz_buf_read_le64_at(buf, data + pointers[i].offset, &value), "read pointer");
		mu_assert_eq(value, pointers[i].expect, "pointer");
	}
	ut8 *got = malloc(FILE_SIZE);
	const ut32 sizes[] = { 1, 7, 8, 24, 0x123, PAGE_SIZE, PAGE_SIZE + 9, 2 * PAGE_SIZE + 3 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(sizes); i++) {
		const ut32 step = sizes[i] < 0x100 ? 0x1f3 : 0x3d5;
		for (ut32 at = data; at + sizes[i] <= data + DATA_SIZE; at += step) {
			mu_assert_eq(rz_buf_read_at(buf, at, got, sizes[i]), sizes[i], "length");
			mu_assert_memeq(got, expect + at, sizes[i], "part of the data");
		}
	}
	free(got);
	free(expect);
	rz_buf_free(buf);
	rz_dyldcache_free(cache);
	return true;
}

static bool check_rebase_v2(ut32 version, ut32 data, ut32 page_size) {
	ut8 *raw = malloc(FILE_SIZE);
	init_cache(raw, data);
	const ut16 pages[] = { 0x10 / 4, DYLD_CACHE_SLIDE_PAGE_ATTR_NO_REBASE, 0 };
	write_slide_v2(raw, version, page_size, DELTA_MASK, 0x1000, RZ_ARRAY_SIZE(pages), pages);
	rz_write_le64(raw + data + 0x10, DELTA(0x20) | 0x180002000ULL);
	rz_write_le64(raw + data + 0x18, 0x1122334455667788ULL);
	rz_write_le64(raw + data + 0x30, DELTA(12)); // null stays null
	rz_write_le64(raw + data + 0x3c, 0x180000100ULL);
	rz_write_le64(raw + data + page_size + 0x10, 0x180002000ULL);
	rz_write_le64(raw + data + 2 * page_size, 0x180003000ULL);
	const Pointer pointers[] = {
		{ 0x10, 0x180003000ULL },
		{ 0x18, 0x1122334455667788ULL },
		{ 0x30, 0 },
		{ 0x3c, 0x180001100ULL },
		{ page_size + 0x10, 0x180002000ULL },
		{ 2 * page_size, 0x180004000ULL },
	};
	const bool ok = check_rebased(raw, data, pointers, RZ_ARRAY_SIZE(pointers));
	free(raw);
	return ok;
}

bool test_dyldcache_rebase_v2(void) {
	if (!check_rebase_v2(2, DATA, PAGE_SIZE) ||
		!check_rebase_v2(4, DATA, PAGE_SIZE) ||
		// pages which do not begin at a multiple of their size in the file
		!check_rebase_v2(2, DATA + 0x230, PAGE_SIZE) ||
		!check_rebase_v2(2, DATA, 0xc00)) {
		return false;
	}
	mu_end;
}

static bool check_rebase_v3(ut32 data) {
	ut8 *raw = malloc(FILE_SIZE);
	init_cache(raw, data);
	const ut16 pages[] = { 8, DYLD_CACHE_SLIDE_V3_PAGE_ATTR_NO_REBASE, 0xff8 };
	write_slide_v3(raw, CACHE_BASE, RZ_ARRAY_SIZE(pages), pages);
	rz_write_le64(raw + data + 8, DELTA3(16) | 0x180001000ULL);
	rz_write_le64(raw + data + 24, 1ULL << 63 | 0xabcdULL << 32 | 0x2000);
	rz_write_le64(raw + data + 2 * PAGE_SIZE + 0xff8, 0x180004000ULL);
	const Pointer pointers[] = {
		{ 8, 0x180001000ULL },
		{ 24, CACHE_BASE + 0x2000 },
		{ 2 * PAGE_SIZE + 0xff8, 0x180004000ULL },
	};
	const bool ok = check_rebased(raw, data, pointers, RZ_ARRAY_SIZE(pointers));
	free(raw);
	return ok;
}

bool test_dyldcache_rebase_v3(void) {
	if (!check_rebase_v3(DATA) || !check_rebase_v3(DATA + 0x108)) {
		return false;
	}
	mu_end;
}

bool test_dyldcache_rebase_before_data(void) {
	ut8 *raw = malloc(FILE_SIZE);
	init_cache(raw, DATA);
	const ut16 pages[] = { 0 };
	write_slide_v2(raw, 2, PAGE_SIZE, DELTA_MASK, 0x1000, 1, pages);
	rz_write_le64(raw + DATA, 0x180002000ULL);
	RzDyldCache *cache = open_cache(raw, FILE_SIZE);
	mu_assert_notnull(cache, "cache");
	RzBuffer *buf = rz_dyldcache_new_rebasing_buf(cache);
	ut8 got[0x20];
	mu_assert_eq(rz_buf_read_at(buf, DATA - 0x10, got, sizeof(got)), sizeof(got), "read");
	mu_assert_eq(rz_read_le64(got), 0, "before the data");
	mu_assert_eq(rz_read_le64(got + 0x10), 0x180003000ULL, "first pointer");
	rz_buf_free(buf);
	rz_dyldcache_free(cache);
	free(raw);
	mu_end;
}

bool test_dyldcache_slide_info_delta_mask(void) {
	ut8 *raw = malloc(FILE_SIZE);
	const ut16 pages[] = { 0 };
	// deltas count 4 bytes, so the lowest bits of a pointer cannot be a part of them
	const ut64 invalid[] = { 1, 2, 3, UT64_MAX };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(invalid); i++) {
		init_cache(raw, DATA);
		write_slide_v2(raw, 2, PAGE_SIZE, invalid[i], 0, 1, pages);
		RzDyldCache *cache = open_cache(raw, FILE_SIZE);
		mu_assert_notnull(cache, "cache");
		mu_assert_notnull(cache->rebase_infos, "slide infos");
		mu_assert_null(cache->rebase_infos->entries[0].info, "invalid mask");
		rz_dyldcache_free(cache);
	}
	free(raw);
	mu_end;
}

bool test_dyldcache_images_and_accel(void) {
	ut8 *raw = malloc(FILE_SIZE);
	init_cache(raw, DATA);
	rz_write_le64(raw + 0x78, CACHE_BASE + ACCEL);
	rz_write_le64(raw + 0x80, 0x100);
	rz_write_le32(raw + ACCEL, 5);
	rz_write_le32(raw + ACCEL + 8, 0x20);
	RzDyldCache *cache = open_cache(raw, FILE_SIZE);
	mu_assert_notnull(cache, "cache");
	mu_assert_eq(cache->n_hdr, 1, "headers");
	mu_assert_eq(cache->n_maps, 2, "maps");
	mu_assert_notnull(cache->accel, "accelerator info");
	mu_assert_eq(cache->accel->version, 5, "version");
	mu_assert_eq(cache->accel->imagesExtrasOffset, ACCEL + 0x20, "offsets are physical addresses");
	mu_assert_eq(rz_list_length(cache->bins), 2, "images");
	RzDyldBinImage *bin = rz_list_first_val(cache->bins);
	mu_assert_streq(bin->file, "lib/libobjc.A.dylib", "last two parts of the path");
	mu_assert_eq(bin->header_at, IMAGE, "header");
	mu_assert_eq(bin->va, CACHE_BASE + IMAGE, "address");
	bin = rz_list_last_val(cache->bins);
	mu_assert_streq(bin->file, "Library/Foundation", "last two parts of the path");
	ut32 offset = 0, left = 0;
	mu_assert_eq(rz_dyldcache_va2pa(cache, CACHE_BASE + DATA + 0x10, &offset, &left), DATA + 0x10, "va2pa");
	mu_assert_eq(offset, 0x10, "offset");
	mu_assert_eq(left, DATA_SIZE - 0x10, "left");
	mu_assert_eq(rz_dyldcache_va2pa(cache, CACHE_BASE + FILE_SIZE, NULL, NULL), 0, "not mapped");
	mu_assert_eq(rz_dyldcache_get_slide(cache), 0, "slide");
	mu_assert_false(rz_dyldcache_needs_rebasing(cache), "no slide info");
	mu_assert_streq(rz_dyldcache_get_platform_str(cache), "darwin", "platform");
	mu_assert_streq(rz_dyldcache_get_type_str(cache), "development", "type");
	rz_dyldcache_free(cache);
	free(raw);
	mu_end;
}

bool test_dyldcache_truncated_header(void) {
	// the header of a sub-cache ends inside its first optional member
	const ut32 at = FILE_SIZE - 0x9c;
	ut8 *raw = malloc(FILE_SIZE);
	init_cache(raw, DATA);
	rz_write_le64(raw + 0x28, at);
	memcpy(raw + at, "dyld_v1   arm64", 16);
	rz_write_le32(raw + at + 0x10, 0x200);
	rz_write_le32(raw + at + 0x98, 0x11223344);
	RzDyldCache *cache = open_cache(raw, FILE_SIZE);
	mu_assert_notnull(cache, "cache");
	mu_assert_eq(cache->n_hdr, 2, "headers");
	mu_assert_eq(cache->hdr[1].mappingOffset, 0x200 + at, "last header");
	mu_assert_eq(cache->hdr[1].patchInfoAddr, 0, "a truncated member is not set");
	mu_assert_eq(cache->hdr[1].patchInfoSize, 0, "missing member");
	rz_dyldcache_free(cache);
	free(raw);
	mu_end;
}

bool test_dyldcache_local_symbols(void) {
	ut8 *raw = malloc(FILE_SIZE);
	init_cache(raw, DATA);
	rz_write_le64(raw + 0x48, LOCSYM);
	rz_write_le64(raw + 0x50, 0x200);
	const ut32 nlists = 0x20, strings = 0x100, entries = 0x180;
	const ut32 info[] = { nlists, 4, strings, 0x20, entries, N_IMAGES };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(info); i++) {
		rz_write_le32(raw + LOCSYM + i * 4, info[i]);
	}
	strcpy((char *)raw + LOCSYM + strings + 1, "_local");
	const ut64 values[] = { 0x1800, 0x1810, 0x1810, 0x1820 };
	const ut32 names[] = { 1, 1, 1, 0x20 }; // the last one is outside of the strings
	for (size_t i = 0; i < RZ_ARRAY_SIZE(values); i++) {
		rz_write_le32(raw + LOCSYM + nlists + i * 16, names[i]);
		rz_write_le64(raw + LOCSYM + nlists + i * 16 + 8, CACHE_BASE + values[i]);
	}
	// first image: symbols 0 to 3, second image: symbols 3 and 4, which is too many
	rz_write_le32(raw + LOCSYM + entries + 8, 4);
	rz_write_le32(raw + LOCSYM + entries + 12 + 4, 3);
	rz_write_le32(raw + LOCSYM + entries + 12 + 8, 2);
	RzDyldCache *cache = open_cache(raw, FILE_SIZE);
	mu_assert_notnull(cache, "cache");
	mu_assert_notnull(cache->locsym, "local symbols");
	RzPVector *symbols = rz_pvector_new((RzPVectorFree)rz_bin_symbol_free);
	RzSetU *hash = rz_set_u_new();
	rz_set_u_add(hash, CACHE_BASE + 0x1800);
	rz_dyldcache_symbols_from_locsym(cache, rz_list_first_val(cache->bins), symbols, hash);
	rz_dyldcache_symbols_from_locsym(cache, rz_list_last_val(cache->bins), symbols, hash);
	mu_assert_eq(rz_pvector_len(symbols), 1, "without duplicates");
	RzBinSymbol *sym = rz_pvector_at(symbols, 0);
	mu_assert_streq(sym->name, "_local", "name");
	mu_assert_eq(sym->vaddr, CACHE_BASE + 0x1810, "vaddr");
	mu_assert_eq(sym->paddr, 0x1810, "paddr");
	rz_set_u_free(hash);
	rz_pvector_free(symbols);
	rz_dyldcache_free(cache);

	rz_write_le32(raw + LOCSYM + 16, FILE_SIZE - LOCSYM - 8);
	cache = open_cache(raw, FILE_SIZE);
	mu_assert_notnull(cache, "cache with truncated entries");
	mu_assert_null(cache->locsym, "truncated entries");
	rz_dyldcache_free(cache);
	free(raw);
	mu_end;
}

bool test_dyldcache_filter(void) {
	ut8 *raw = malloc(FILE_SIZE);
	init_cache(raw, DATA);
	rz_sys_setenv("RZ_DYLDCACHE_FILTER", "Foundation");
	RzDyldCache *cache = open_cache(raw, FILE_SIZE);
	rz_sys_setenv("RZ_DYLDCACHE_FILTER", NULL);
	mu_assert_notnull(cache, "cache");
	mu_assert_eq(rz_list_length(cache->bins), 2, "libobjc is always kept");
	rz_dyldcache_free(cache);

	rz_sys_setenv("RZ_DYLDCACHE_FILTER", "Nothing:Else");
	write_image(raw, 0, "/usr/lib/libother.dylib");
	cache = open_cache(raw, FILE_SIZE);
	rz_sys_setenv("RZ_DYLDCACHE_FILTER", NULL);
	mu_assert_null(cache, "no image is left");
	free(raw);
	mu_end;
}

static RzBinFile *open_plugin(RzBin *bin, const ut8 *raw) {
	RzBuffer *buf = rz_buf_new_with_bytes(raw, FILE_SIZE);
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = "dyldcache";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	rz_buf_free(buf);
	return bf;
}

bool test_dyldcache_plugin(void) {
	ut8 *raw = malloc(FILE_SIZE);
	init_cache(raw, DATA);
	// uuid, address, size and path of each image
	rz_write_le64(raw + 0x88, TEXTS);
	rz_write_le64(raw + 0x90, 1);
	raw[TEXTS] = 0xab;
	rz_write_le64(raw + TEXTS + 16, CACHE_BASE + IMAGE);
	rz_write_le32(raw + TEXTS + 24, IMAGE_SIZE);
	rz_write_le32(raw + TEXTS + 28, PATHS);
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_plugin(bin, raw);
	mu_assert_notnull(bf, "open");
	mu_assert_streq(bf->o->plugin->name, "dyldcache", "plugin");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 4, "sections of both images");
	RzBinSection *section = rz_pvector_at(bf->o->sections, 0);
	mu_assert_streq(section->name, "lib/libobjc.A.dylib.0.__TEXT.__text", "name");
	mu_assert_eq(section->paddr, IMAGE + 0x800, "paddr");
	RzStructuredData *structure = bf->o->plugin->bin_structure(bf);
	char *text = rz_structured_data_to_json(structure);
	mu_assert_notnull(text, "structure");
	mu_assert_notnull(strstr(text, "libobjc.A.dylib"), "image in the structure");
	free(text);
	rz_structured_data_free(structure);
	rz_bin_free(bin);

	// an image without sections
	MachoBuilder m = { .raw = raw, .bits = 64, .base = CACHE_BASE };
	memset(raw + IMAGE, 0, 0x800);
	macho_begin(&m, IMAGE, CPU_TYPE_ARM64, MH_DYLIB, 0, FILE_SIZE);
	macho_w32(&m, IMAGE + 32, 0); // not a segment
	bin = rz_bin_new();
	bf = open_plugin(bin, raw);
	mu_assert_notnull(bf, "open");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 2, "sections of the second image");
	rz_bin_free(bin);
	free(raw);
	mu_end;
}

bool test_dyldcache_images_text_overflow(void) {
	ut8 *raw = malloc(FILE_SIZE);
	init_cache(raw, DATA);
	rz_write_le64(raw + 0x88, TEXTS);
	rz_write_le64(raw + 0x90, 1ULL << 59); // the size of all text infos is 0 modulo 2^64
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_plugin(bin, raw);
	mu_assert_notnull(bf, "open");
	RzStructuredData *structure = bf->o->plugin->bin_structure(bf);
	char *text = rz_structured_data_to_json(structure);
	mu_assert_notnull(strstr(text, "\"images\":[]"), "no images");
	free(text);
	rz_structured_data_free(structure);
	rz_bin_free(bin);
	free(raw);
	mu_end;
}

bool test_dyldcache_incomplete_classlist(void) {
	ut8 *raw = malloc(FILE_SIZE);
	init_cache(raw, DATA);
	const ut32 at = IMAGE + 32 + 72 + 80;
	memcpy(raw + at, "__objc_classlist", 16);
	rz_write_le64(raw + at + 40, 12);
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_plugin(bin, raw);
	mu_assert_notnull(bf, "open");
	RzPVector *classes = bf->o->plugin->classes(bf);
	mu_assert_null(classes, "a pointer is incomplete");
	rz_bin_free(bin);
	free(raw);
	mu_end;
}

bool test_dyldcache_unreadable_classlist(void) {
	ut8 *raw = malloc(FILE_SIZE);
	init_cache(raw, DATA);
	// nothing can be read from the data if its pages have no size
	const ut16 pages[] = { 0 };
	write_slide_v2(raw, 2, 0, DELTA_MASK, 0, 1, pages);
	const ut32 at = IMAGE + 32 + 72 + 80;
	memcpy(raw + at, "__objc_classlist", 16);
	rz_write_le64(raw + at + 40, 16);
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_plugin(bin, raw);
	mu_assert_notnull(bf, "open");
	RzPVector *classes = bf->o->plugin->classes(bf);
	mu_assert_notnull(classes, "classes");
	mu_assert_eq(rz_pvector_len(classes), 0, "the section is skipped");
	rz_pvector_free(classes);
	rz_bin_free(bin);
	free(raw);
	mu_end;
}

bool test_dyldcache_objc_opt_info(void) {
	ut8 *raw = malloc(FILE_SIZE);
	init_cache(raw, DATA);
	write_image(raw, 1, "/usr/lib/libobjc.A.dylib");
	for (ut32 i = 0; i < N_IMAGES; i++) {
		// the second section of each image
		strncpy((char *)raw + IMAGE + i * IMAGE_SIZE + 32 + 72 + 80, "__objc_scoffs", 16);
		const ut32 at = DATA + i * 0x100;
		rz_write_le64(raw + at, 2);
		rz_write_le64(raw + at + 8, CACHE_BASE + i);
		rz_write_le64(raw + at + 16, CACHE_BASE + 0x100);
	}
	RzDyldCache *cache = open_cache(raw, FILE_SIZE);
	mu_assert_notnull(cache, "cache");
	objc_cache_opt_info *info = rz_dyldcache_get_objc_opt_info(NULL, cache);
	mu_assert_notnull(info, "info");
	mu_assert_eq(info->sel_string_base, CACHE_BASE + 1, "the last image is used");
	free(info);
	rz_dyldcache_free(cache);
	free(raw);
	mu_end;
}

#define check_offset(type, field, offset) mu_assert_eq(offsetof(type, field), offset, #type "." #field)

bool test_dyldcache_layout(void) {
	mu_assert_eq(sizeof(RzDyldCacheHeader), 0x1f8, "header");
	check_offset(RzDyldCacheHeader, dyldBaseAddress, 0x20);
	check_offset(RzDyldCacheHeader, uuid, 0x58);
	check_offset(RzDyldCacheHeader, accelerateInfoAddr, 0x78);
	check_offset(RzDyldCacheHeader, imagesTextOffset, 0x88);
	check_offset(RzDyldCacheHeader, platform, 0xd8);
	check_offset(RzDyldCacheHeader, sharedRegionStart, 0xe0);
	check_offset(RzDyldCacheHeader, mappingWithSlideOffset, 0x138);
	check_offset(RzDyldCacheHeader, programTrieSize, 0x168);
	check_offset(RzDyldCacheHeader, symbolFileUUID, 0x190);
	check_offset(RzDyldCacheHeader, cacheSubType, 0x1c0);
	check_offset(RzDyldCacheHeader, dynamicDataMaxSize, 0x1f0);
	RzDyldCacheHeader hdr = { 0 };
	hdr.formatVersion = 0x12;
	hdr.dylibsExpectedOnDisk = 1;
	hdr.locallyBuiltCache = 1;
	hdr.padding = 0xabcde;
	mu_assert_eq(rz_read_le32((ut8 *)&hdr + 0xdc), 0xabcde512, "bit fields");

	mu_assert_eq(sizeof(RzDyldRebaseInfo), 40, "rebase info");
	check_offset(RzDyldRebaseInfo, slide, 8);
	check_offset(RzDyldRebaseInfo, one_page_buf, 16);
	check_offset(RzDyldRebaseInfo, page_size, 24);
	check_offset(RzDyldRebaseInfo, start_of_data, 32);
	mu_assert_eq(sizeof(RzDyldRebaseInfosEntry), 24, "rebase infos entry");
	mu_assert_eq(sizeof(RzDyldRebaseInfos), 16, "rebase infos");
	mu_assert_eq(sizeof(RzDyldRebaseInfo3), 80, "rebase info 3");
	check_offset(RzDyldRebaseInfo3, delta_mask, 56);
	check_offset(RzDyldRebaseInfo3, auth_value_add, 72);
	mu_assert_eq(sizeof(RzDyldRebaseInfo2), 104, "rebase info 2");
	check_offset(RzDyldRebaseInfo2, page_extras, 56);
	check_offset(RzDyldRebaseInfo2, value_add, 96);
	mu_assert_eq(sizeof(RzDyldRebaseInfo1), 72, "rebase info 1");
	check_offset(RzDyldRebaseInfo1, entries, 56);
	check_offset(RzDyldRebaseInfo1, entries_size, 68);
	mu_assert_eq(sizeof(RzDyldLocSym), 40, "local symbols");
	mu_assert_eq(sizeof(RzDyldBinImage), 48, "image");
	check_offset(RzDyldBinImage, nlist_count, 44);
	mu_assert_eq(sizeof(RzDyldCache), 128, "cache");
	check_offset(RzDyldCache, hdr, 8);
	check_offset(RzDyldCache, symbols_off_base, 24);
	check_offset(RzDyldCache, n_hdr, 48);
	check_offset(RzDyldCache, maps, 56);
	check_offset(RzDyldCache, bins, 72);
	check_offset(RzDyldCache, rebase_infos, 88);
	check_offset(RzDyldCache, oi, 112);
	check_offset(RzDyldCache, unk_local_n, 124);
	mu_assert_eq(sizeof(cache_map_t), 32, "map");
	mu_assert_eq(sizeof(cache_img_t), 32, "image info");
	mu_assert_eq(sizeof(cache_text_info_t), 32, "text info");
	mu_assert_eq(sizeof(cache_slide1_t), 24, "slide info 1");
	mu_assert_eq(sizeof(cache_slide2_t), 40, "slide info 2");
	mu_assert_eq(sizeof(cache_slide3_t), 24, "slide info 3");
	mu_assert_eq(sizeof(cache_accel_t), 72, "accelerator info");
	mu_assert_eq(sizeof(cache_imgxtr_t), 32, "image extras");
	mu_assert_eq(sizeof(cache_locsym_info_t), 24, "local symbols info");
	mu_assert_eq(sizeof(cache_locsym_entry_t), 12, "local symbols entry");
	mu_assert_eq(sizeof(cache_locsym_entry_large_t), 16, "large local symbols entry");
	mu_assert_eq(sizeof(cache_mapping_slide), 56, "map with slide");
	mu_assert_eq(sizeof(objc_cache_opt_info), 8, "objc info");
	mu_end;
}

int all_tests() {
	mu_run_test(test_dyldcache_rebase_v2);
	mu_run_test(test_dyldcache_rebase_v3);
	mu_run_test(test_dyldcache_rebase_before_data);
	mu_run_test(test_dyldcache_slide_info_delta_mask);
	mu_run_test(test_dyldcache_images_and_accel);
	mu_run_test(test_dyldcache_truncated_header);
	mu_run_test(test_dyldcache_local_symbols);
	mu_run_test(test_dyldcache_filter);
	mu_run_test(test_dyldcache_plugin);
	mu_run_test(test_dyldcache_images_text_overflow);
	mu_run_test(test_dyldcache_incomplete_classlist);
	mu_run_test(test_dyldcache_unreadable_classlist);
	mu_run_test(test_dyldcache_objc_opt_info);
	mu_run_test(test_dyldcache_layout);
	return tests_passed != tests_run;
}

mu_main(all_tests)
