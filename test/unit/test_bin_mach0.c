// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <rz_endian.h>
#include <rz_bin.h>
#include "../../librz/bin/format/mach0/mach064.h"
#include "../../librz/bin/format/mach0/mach0_defines.h"
#include "../../librz/bin/format/mach0/fatmach0.h"
#include "../../librz/bin/format/mach0/dyldcache.h"
#include "../../librz/bin/format/mach0/kernelcache.h"
#include "minunit.h"

/*
 * In real dyld, the dyld_chained_ptr_* structs are parsed by simply
 * reinterpreting a 64bit value as the respective bitfield struct. This of
 * course only works on little endian hosts, but we want to be
 * endian-independent, so we define or own readers.
 * The tests below compare the output of our readers against the dyld-style
 * reinterpretation to make sure we are parsing correctly. For adding tests for
 * a new struct, simply add a TEST_READ_DEF(...) and
 * mu_run_test(test_dyld_chained_..._read); line.
 */

#if !RZ_SYS_ENDIAN

#define SAMPLES 10000

static ut64 rand_ut64() {
	ut64 r = 0;
	for (int i = 0; i < 8; i++) {
		r = (rand() % 0xff) | (r << 8);
	}
	return r;
}

static void memset_rand(ut8 *dst, size_t size) {
	for (size_t i = 0; i < size; i++) {
		dst[i] = (ut8)rand();
	}
}

#define TEST_READ_DEF(name, size) \
	bool test_##name##_read() { \
		RZ_STATIC_ASSERT(sizeof(struct name) == sizeof(ut##size)); \
		for (int i = 0; i < SAMPLES; i++) { \
			ut##size raw_val = rand_ut64(); /* this is the value we want to parse */ \
\
			/* Parse with our endian-independent function */ \
			struct name s; \
			/* some compilers incorrectly optimized the following without volatile */ \
			volatile ut##size *s_direct = (ut##size *)&s; \
			*s_direct = rand_ut64(); /* init with garbage */ \
			name##_read(&s, raw_val); \
\
			/* Compare our parsed value against a direct copy into the struct. */ \
			/* This only works on little endian hosts! */ \
			if (*s_direct != raw_val) { /* manual check to avoid rz_strf below */ \
				char message[128]; \
				snprintf(message, sizeof(message), #name "_read(0x%" PFMT64x ")", (ut64)raw_val); \
				mu_assert_eq(*s_direct, raw_val, message); \
			} \
		} \
		mu_end; \
	}

TEST_READ_DEF(dyld_chained_ptr_arm64e_rebase, 64)
TEST_READ_DEF(dyld_chained_ptr_arm64e_bind, 64)
TEST_READ_DEF(dyld_chained_ptr_arm64e_auth_rebase, 64)
TEST_READ_DEF(dyld_chained_ptr_arm64e_auth_bind, 64)
TEST_READ_DEF(dyld_chained_ptr_64_rebase, 64)
TEST_READ_DEF(dyld_chained_ptr_64_bind, 64)
TEST_READ_DEF(dyld_chained_ptr_arm64e_cache_rebase, 64)
TEST_READ_DEF(dyld_chained_ptr_arm64e_cache_auth_rebase, 64)
TEST_READ_DEF(dyld_chained_ptr_arm64e_bind24, 64)
TEST_READ_DEF(dyld_chained_ptr_arm64e_auth_bind24, 64)
TEST_READ_DEF(dyld_chained_ptr_32_rebase, 32)
TEST_READ_DEF(dyld_chained_ptr_32_bind, 32)

#define TEST_READ_BUF_DEF(name) \
	bool test_##name##_read() { \
		for (int i = 0; i < SAMPLES; i++) { \
			ut8 raw_val[sizeof(struct name)]; /* this is the value we want to parse */ \
			memset_rand(raw_val, sizeof(raw_val)); \
\
			/* Parse with our endian-independent function */ \
			struct name s; \
			memset_rand((ut8 *)&s, sizeof(s)); /* init with garbage */ \
			name##_read(&s, raw_val); \
\
			/* Compare our parsed value against a direct copy of the struct. */ \
			/* This only works on little endian hosts! */ \
			mu_assert_memeq((const ut8 *)&s, raw_val, sizeof(s), "read mismatch"); \
		} \
		mu_end; \
	}

TEST_READ_BUF_DEF(dyld_chained_import);
TEST_READ_BUF_DEF(dyld_chained_import_addend);
TEST_READ_BUF_DEF(dyld_chained_import_addend64);

#endif

static void init_synthetic_dyldcache_header(ut8 *raw, size_t total_size, ut64 slide_off, ut64 slide_size) {
	memset(raw, 0, total_size);
	memcpy(raw, "dyld_v1   arm64", 16);
	rz_write_le32(raw + 0x10, 0x100); // mappingOffset
	rz_write_le32(raw + 0x14, 2); // mappingCount
	rz_write_le32(raw + 0x18, 0x160); // imagesOffset
	rz_write_le32(raw + 0x1c, 1); // imagesCount
	rz_write_le64(raw + 0x20, 0x180000000ULL); // dyldBaseAddress
	rz_write_le64(raw + 0x28, (ut64)total_size); // codeSignatureOffset (stops multi-hdr loop)
	rz_write_le64(raw + 0x30, 0); // codeSignatureSize
	rz_write_le64(raw + 0x38, slide_off); // slideInfoOffset
	rz_write_le64(raw + 0x40, slide_size); // slideInfoSize

	// map[0]: header/text [0x0, 0x1000)
	rz_write_le64(raw + 0x100, 0x180000000ULL);
	rz_write_le64(raw + 0x108, 0x1000);
	rz_write_le64(raw + 0x110, 0);
	rz_write_le32(raw + 0x118, 5);
	rz_write_le32(raw + 0x11c, 5);

	// map[1]: data [0x1000, 0x2000)
	rz_write_le64(raw + 0x120, 0x180001000ULL);
	rz_write_le64(raw + 0x128, 0x1000);
	rz_write_le64(raw + 0x130, 0x1000);
	rz_write_le32(raw + 0x138, 3);
	rz_write_le32(raw + 0x13c, 3);

	// img[0] at 0x160 pointing to minimal MH_MAGIC_64 header at pa 0x400
	rz_write_le64(raw + 0x160, 0x180000400ULL); // address
	rz_write_le32(raw + 0x178, 0x180); // pathFileOffset
	memcpy(raw + 0x180, "/usr/lib/libtest.dylib", sizeof("/usr/lib/libtest.dylib"));
	rz_write_le32(raw + 0x400, MH_MAGIC_64);
}

static void write_slide_v1(ut8 *slide, ut32 toc_off, ut32 toc_cnt, ut32 ent_off, ut32 ent_cnt, ut32 ent_sz) {
	rz_write_le32(slide + 0, 1); // version
	rz_write_le32(slide + 4, toc_off);
	rz_write_le32(slide + 8, toc_cnt);
	rz_write_le32(slide + 12, ent_off);
	rz_write_le32(slide + 16, ent_cnt);
	rz_write_le32(slide + 20, ent_sz);
}

static void write_slide_v2(ut8 *slide, ut32 page_sz, ut32 ps_off, ut32 ps_cnt, ut32 pe_off, ut32 pe_cnt) {
	rz_write_le32(slide + 0, 2); // version
	rz_write_le32(slide + 4, page_sz);
	rz_write_le32(slide + 8, ps_off);
	rz_write_le32(slide + 12, ps_cnt);
	rz_write_le32(slide + 16, pe_off);
	rz_write_le32(slide + 20, pe_cnt);
	rz_write_le64(slide + 24, 0x00ffff0000000000ULL); // delta_mask
	rz_write_le64(slide + 32, 0x180000000ULL); // value_add
}

static void write_slide_v3(ut8 *slide, ut32 page_sz, ut32 ps_cnt, ut16 first_start) {
	rz_write_le32(slide + 0, 3); // version
	rz_write_le32(slide + 4, page_sz);
	rz_write_le32(slide + 8, ps_cnt);
	rz_write_le32(slide + 12, 0); // padding
	rz_write_le64(slide + 16, 0x180000000ULL); // auth_value_add
	rz_write_le16(slide + 24, first_start);
}

bool test_dyldcache_slide_info_bounds(void) {
	ut8 raw[0x1010];
	const ut64 slide_off = 0x200;
	const ut64 slide_sz = 0x100;

	// v2: overflowing page_starts_count * 2 rejected cleanly
	init_synthetic_dyldcache_header(raw, sizeof(raw), slide_off, slide_sz);
	write_slide_v2(raw + slide_off, 4096, 40, 0x80000001U, 40, 0);
	RzBuffer *buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "v2 bad page_starts buf");
	RzDyldCache *cache = rz_dyldcache_new_buf(buf);
	mu_assert_notnull(cache, "v2 bad page_starts cache");
	mu_assert_notnull(cache->rebase_infos, "rebase_infos container");
	mu_assert_null(cache->rebase_infos->entries[0].info, "v2 overflowing page_starts rejected");
	rz_dyldcache_free(cache);
	rz_buf_free(buf);

	// v2: overflowing page_extras_count * 2 rejected cleanly
	init_synthetic_dyldcache_header(raw, sizeof(raw), slide_off, slide_sz);
	write_slide_v2(raw + slide_off, 4096, 40, 1, 42, 0x80000001U);
	buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "v2 bad page_extras buf");
	cache = rz_dyldcache_new_buf(buf);
	mu_assert_notnull(cache, "v2 bad page_extras cache");
	mu_assert_null(cache->rebase_infos->entries[0].info, "v2 overflowing page_extras rejected");
	rz_dyldcache_free(cache);
	rz_buf_free(buf);

	// v2: valid with non-empty page_extras
	init_synthetic_dyldcache_header(raw, sizeof(raw), slide_off, slide_sz);
	write_slide_v2(raw + slide_off, 4096, 40, 1, 42, 1);
	rz_write_le16(raw + slide_off + 40, DYLD_CACHE_SLIDE_PAGE_ATTR_NO_REBASE);
	rz_write_le16(raw + slide_off + 42, DYLD_CACHE_SLIDE_PAGE_ATTR_END);
	buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "v2 valid extras buf");
	cache = rz_dyldcache_new_buf(buf);
	mu_assert_notnull(cache, "v2 valid extras cache");
	mu_assert_notnull(cache->rebase_infos->entries[0].info, "v2 valid extras info");
	mu_assert_eq(((RzDyldRebaseInfo2 *)cache->rebase_infos->entries[0].info)->page_extras_count, 1, "v2 page_extras_count");
	rz_dyldcache_free(cache);
	rz_buf_free(buf);

	// v1: overflowing toc_count * 2 rejected cleanly
	init_synthetic_dyldcache_header(raw, sizeof(raw), slide_off, slide_sz);
	write_slide_v1(raw + slide_off, 24, 0x80000001U, 24, 0, 128);
	buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "v1 bad toc buf");
	cache = rz_dyldcache_new_buf(buf);
	mu_assert_notnull(cache, "v1 bad toc cache");
	mu_assert_null(cache->rebase_infos->entries[0].info, "v1 overflowing toc_count rejected");
	rz_dyldcache_free(cache);
	rz_buf_free(buf);

	// v1: overflowing entries_count * entries_size rejected cleanly
	init_synthetic_dyldcache_header(raw, sizeof(raw), slide_off, slide_sz);
	write_slide_v1(raw + slide_off, 24, 1, 26, 0x02000001U, 128);
	buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "v1 bad entries buf");
	cache = rz_dyldcache_new_buf(buf);
	mu_assert_notnull(cache, "v1 bad entries cache");
	mu_assert_null(cache->rebase_infos->entries[0].info, "v1 overflowing entries_count rejected");
	rz_dyldcache_free(cache);
	rz_buf_free(buf);

	mu_end;
}

bool test_dyldcache_rebase_v1_v2_v3_bounds(void) {
	ut8 raw[0x2000];
	ut8 out[0x1000];
	const ut64 slide_off = 0x200;
	const ut64 slide_sz = 0x100;

	// v1: valid full-page rebase (also covers rem == 0 in buf_read) + OOB toc_entry
	init_synthetic_dyldcache_header(raw, sizeof(raw), slide_off, slide_sz);
	write_slide_v1(raw + slide_off, 24, 1, 26, 1, 128);
	rz_write_le16(raw + slide_off + 24, 0); // toc[0] = 0
	raw[slide_off + 26] = 0x01; // bit 0 set: rebase offset 0
	rz_write_le64(raw + 0x1000, 0x180000000ULL);
	RzBuffer *buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "v1 full buf");
	RzDyldCache *cache = rz_dyldcache_new_buf(buf);
	mu_assert_notnull(cache, "v1 full cache");
	RzDyldRebaseInfo1 *ri1 = (RzDyldRebaseInfo1 *)cache->rebase_infos->entries[0].info;
	mu_assert_notnull(ri1, "v1 rebase info");
	mu_assert_eq(ri1->entries_count, 1, "v1 entries_count stored");
	ri1->slide = 0x2000;
	RzBuffer *rbuf = rz_dyldcache_new_rebasing_buf(cache);
	mu_assert_notnull(rbuf, "v1 rebasing buf");
	mu_assert_eq(rz_buf_read_at(rbuf, 0x1000, out, 0x1000), 0x1000, "v1 full page read");
	mu_assert_eq(rz_read_le64(out), 0x180002000ULL, "v1 rebased pointer");

	// Out-of-range toc_entry must break cleanly without OOB read
	ri1->toc[0] = 5;
	mu_assert_eq(rz_buf_read_at(rbuf, 0x1000, out, 8), 8, "v1 oob toc read");
	mu_assert_eq(rz_read_le64(out), 0x180000000ULL, "v1 oob toc leaves data unchanged");
	rz_buf_free(rbuf);
	rz_dyldcache_free(cache);
	rz_buf_free(buf);

	// v1: truncated page (12B) hitting count - in_buf < 8 at offset 8
	init_synthetic_dyldcache_header(raw, 0x100c, slide_off, slide_sz);
	write_slide_v1(raw + slide_off, 24, 1, 26, 1, 128);
	rz_write_le16(raw + slide_off + 24, 0);
	raw[slide_off + 26] = 0x05; // bits 0 and 2 set (offsets 0 and 8)
	rz_write_le64(raw + 0x1000, 0x180000000ULL);
	rz_write_le32(raw + 0x1008, 0x11223344U);
	buf = rz_buf_new_with_bytes(raw, 0x100c);
	mu_assert_notnull(buf, "v1 12B buf");
	cache = rz_dyldcache_new_buf(buf);
	mu_assert_notnull(cache, "v1 12B cache");
	cache->rebase_infos->entries[0].info->slide = 0x1000;
	rbuf = rz_dyldcache_new_rebasing_buf(cache);
	mu_assert_notnull(rbuf, "v1 12B rebasing buf");
	mu_assert_eq(rz_buf_read_at(rbuf, 0x1000, out, 12), 12, "v1 12B read");
	mu_assert_eq(rz_read_le64(out), 0x180001000ULL, "v1 first qword rebased");
	mu_assert_eq(rz_read_le32(out + 8), 0x11223344U, "v1 trailing 4B untouched");
	rz_buf_free(rbuf);
	rz_dyldcache_free(cache);
	rz_buf_free(buf);

	// v1: truncated page (< 8B) hitting count < 8 guard
	init_synthetic_dyldcache_header(raw, 0x1004, slide_off, slide_sz);
	write_slide_v1(raw + slide_off, 24, 1, 26, 1, 128);
	rz_write_le16(raw + slide_off + 24, 0);
	raw[slide_off + 26] = 0x01;
	buf = rz_buf_new_with_bytes(raw, 0x1004);
	mu_assert_notnull(buf, "v1 4B buf");
	cache = rz_dyldcache_new_buf(buf);
	mu_assert_notnull(cache, "v1 4B cache");
	rbuf = rz_dyldcache_new_rebasing_buf(cache);
	mu_assert_notnull(rbuf, "v1 4B rebasing buf");
	mu_assert_eq(rz_buf_read_at(rbuf, 0x1000, out, 4), 4, "v1 4B short page read");
	rz_buf_free(rbuf);
	rz_dyldcache_free(cache);
	rz_buf_free(buf);

	// v1: empty toc (!rebase_info->toc) and empty entries (!rebase_info->entries) + short read fallback
	init_synthetic_dyldcache_header(raw, 0x1010, slide_off, slide_sz);
	write_slide_v1(raw + slide_off, 24, 0, 26, 1, 128);
	buf = rz_buf_new_with_bytes(raw, 0x1010);
	mu_assert_notnull(buf, "v1 null toc buf");
	cache = rz_dyldcache_new_buf(buf);
	mu_assert_notnull(cache, "v1 null toc cache");
	rbuf = rz_dyldcache_new_rebasing_buf(cache);
	mu_assert_notnull(rbuf, "v1 null toc rebasing buf");
	mu_assert_eq(rz_buf_read_at(rbuf, 0x1000, out, 8), 8, "v1 null toc read");
	// Read past EOF so internal_result < page_offset + len triggers fallback path
	mu_assert_eq(rz_buf_read_at(rbuf, 0x1008, out, 32), 8, "buf_read short fallback");
	rz_buf_free(rbuf);
	rz_dyldcache_free(cache);
	rz_buf_free(buf);

	init_synthetic_dyldcache_header(raw, 0x1010, slide_off, slide_sz);
	write_slide_v1(raw + slide_off, 24, 1, 26, 0, 128);
	buf = rz_buf_new_with_bytes(raw, 0x1010);
	mu_assert_notnull(buf, "v1 null entries buf");
	cache = rz_dyldcache_new_buf(buf);
	mu_assert_notnull(cache, "v1 null entries cache");
	rbuf = rz_dyldcache_new_rebasing_buf(cache);
	mu_assert_notnull(rbuf, "v1 null entries rebasing buf");
	mu_assert_eq(rz_buf_read_at(rbuf, 0x1000, out, 8), 8, "v1 null entries read");
	rz_buf_free(rbuf);
	rz_dyldcache_free(cache);
	rz_buf_free(buf);

	// v2: short page (< 8B) and truncated pointer (position > count - 8)
	init_synthetic_dyldcache_header(raw, 0x1004, slide_off, slide_sz);
	write_slide_v2(raw + slide_off, 4096, 40, 1, 42, 0);
	rz_write_le16(raw + slide_off + 40, 0);
	buf = rz_buf_new_with_bytes(raw, 0x1004);
	mu_assert_notnull(buf, "v2 4B buf");
	cache = rz_dyldcache_new_buf(buf);
	mu_assert_notnull(cache, "v2 4B cache");
	rbuf = rz_dyldcache_new_rebasing_buf(cache);
	mu_assert_notnull(rbuf, "v2 4B rebasing buf");
	mu_assert_eq(rz_buf_read_at(rbuf, 0x1000, out, 4), 4, "v2 4B short page read");
	rz_buf_free(rbuf);
	rz_dyldcache_free(cache);
	rz_buf_free(buf);

	init_synthetic_dyldcache_header(raw, 0x100c, slide_off, slide_sz);
	write_slide_v2(raw + slide_off, 4096, 40, 1, 42, 0);
	rz_write_le16(raw + slide_off + 40, 2); // first_rebase_off = 2 * 4 = 8 > 12 - 8
	buf = rz_buf_new_with_bytes(raw, 0x100c);
	mu_assert_notnull(buf, "v2 12B buf");
	cache = rz_dyldcache_new_buf(buf);
	mu_assert_notnull(cache, "v2 12B cache");
	rbuf = rz_dyldcache_new_rebasing_buf(cache);
	mu_assert_notnull(rbuf, "v2 12B rebasing buf");
	mu_assert_eq(rz_buf_read_at(rbuf, 0x1000, out, 12), 12, "v2 truncated pointer break");
	rz_buf_free(rbuf);
	rz_dyldcache_free(cache);
	rz_buf_free(buf);

	// v3: short page (< 8B) and truncated pointer (position > count - 8)
	init_synthetic_dyldcache_header(raw, 0x1004, slide_off, slide_sz);
	write_slide_v3(raw + slide_off, 4096, 1, 0);
	buf = rz_buf_new_with_bytes(raw, 0x1004);
	mu_assert_notnull(buf, "v3 4B buf");
	cache = rz_dyldcache_new_buf(buf);
	mu_assert_notnull(cache, "v3 4B cache");
	rbuf = rz_dyldcache_new_rebasing_buf(cache);
	mu_assert_notnull(rbuf, "v3 4B rebasing buf");
	mu_assert_eq(rz_buf_read_at(rbuf, 0x1000, out, 4), 4, "v3 4B short page read");
	rz_buf_free(rbuf);
	rz_dyldcache_free(cache);
	rz_buf_free(buf);

	init_synthetic_dyldcache_header(raw, 0x100c, slide_off, slide_sz);
	write_slide_v3(raw + slide_off, 4096, 1, 8); // first_rebase_off = 8 > 12 - 8
	buf = rz_buf_new_with_bytes(raw, 0x100c);
	mu_assert_notnull(buf, "v3 12B buf");
	cache = rz_dyldcache_new_buf(buf);
	mu_assert_notnull(cache, "v3 12B cache");
	rbuf = rz_dyldcache_new_rebasing_buf(cache);
	mu_assert_notnull(rbuf, "v3 12B rebasing buf");
	mu_assert_eq(rz_buf_read_at(rbuf, 0x1000, out, 12), 12, "v3 truncated pointer break");
	rz_buf_free(rbuf);
	rz_dyldcache_free(cache);
	rz_buf_free(buf);

	mu_end;
}

static size_t write_uleb128(ut8 *dst, ut64 val) {
	size_t n = 0;
	do {
		ut8 b = val & 0x7f;
		val >>= 7;
		if (val) {
			b |= 0x80;
		}
		dst[n++] = b;
	} while (val);
	return n;
}

static void init_minimal_mach0_64(ut8 *raw, size_t total_size, ut32 cputype, ut32 cpusubtype,
	ut32 bind_off, ut32 bind_size, ut32 export_off, ut32 export_size) {
	memset(raw, 0, total_size);
	// struct mach_header_64 (32 bytes)
	rz_write_le32(raw + 0x00, MH_MAGIC_64);
	rz_write_le32(raw + 0x04, cputype);
	rz_write_le32(raw + 0x08, cpusubtype);
	rz_write_le32(raw + 0x0c, MH_EXECUTE);
	rz_write_le32(raw + 0x10, 2); // ncmds
	rz_write_le32(raw + 0x14, 72 + 48); // sizeofcmds
	rz_write_le32(raw + 0x18, 0); // flags
	rz_write_le32(raw + 0x1c, 0); // reserved

	// LC_SEGMENT_64 at 0x20 (72 bytes)
	ut8 *seg = raw + 0x20;
	rz_write_le32(seg + 0x00, LC_SEGMENT_64);
	rz_write_le32(seg + 0x04, 72);
	memcpy(seg + 0x08, "__TEXT", 6);
	rz_write_le64(seg + 0x18, 0x100000000ULL); // vmaddr
	rz_write_le64(seg + 0x20, 0x1000); // vmsize
	rz_write_le64(seg + 0x28, 0); // fileoff
	rz_write_le64(seg + 0x30, total_size); // filesize
	rz_write_le32(seg + 0x38, 5); // maxprot
	rz_write_le32(seg + 0x3c, 5); // initprot
	rz_write_le32(seg + 0x40, 0); // nsects
	rz_write_le32(seg + 0x44, 0); // flags

	// LC_DYLD_INFO_ONLY at 0x68 (48 bytes)
	ut8 *dyld = raw + 0x68;
	rz_write_le32(dyld + 0x00, LC_DYLD_INFO_ONLY);
	rz_write_le32(dyld + 0x04, 48);
	rz_write_le32(dyld + 0x10, bind_off);
	rz_write_le32(dyld + 0x14, bind_size);
	rz_write_le32(dyld + 0x28, export_off);
	rz_write_le32(dyld + 0x2c, export_size);
}

bool test_mach0_threaded_apply_before_set_segment(void) {
	ut8 raw[0x200];
	const ut32 bind_off = 0x100;

	// Case 1: BIND_SUBOPCODE_THREADED_APPLY before any SET_SEGMENT (seg_idx == -1)
	const ut8 opcodes_neg_seg[] = {
		BIND_OPCODE_THREADED | BIND_SUBOPCODE_THREADED_APPLY,
		BIND_OPCODE_DONE,
	};
	init_minimal_mach0_64(raw, sizeof(raw), CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E,
		bind_off, sizeof(opcodes_neg_seg), 0, 0);
	memcpy(raw + bind_off, opcodes_neg_seg, sizeof(opcodes_neg_seg));

	RzBuffer *buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "threaded apply neg seg buf");
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = "mach0";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "threaded apply neg seg open");
	mu_assert_notnull(bf->o, "threaded apply neg seg bin obj");
	rz_bin_free(bin);
	rz_buf_free(buf);

	// Case 2: BIND_SUBOPCODE_THREADED_APPLY after valid SET_SEGMENT without table size (must not leak cf->starts[0])
	const ut8 opcodes_no_table[] = {
		BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB | 0,
		0x00,
		BIND_OPCODE_THREADED | BIND_SUBOPCODE_THREADED_APPLY,
		BIND_OPCODE_DONE,
	};
	init_minimal_mach0_64(raw, sizeof(raw), CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E,
		bind_off, sizeof(opcodes_no_table), 0, 0);
	memcpy(raw + bind_off, opcodes_no_table, sizeof(opcodes_no_table));

	buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "threaded apply no table buf");
	bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = "mach0";
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "threaded apply no table open");
	mu_assert_notnull(bf->o, "threaded apply no table bin obj");
	rz_bin_free(bin);
	rz_buf_free(buf);

	mu_end;
}

bool test_mach0_bind_uleb_times_wraparound(void) {
	ut8 raw[0x200];
	const ut32 bind_off = 0x100;

	// Case 1: skip + wordsize wraps ut64 to 0 (skip = UT64_MAX - 7, count = UT64_MAX)
	ut8 op1[64];
	size_t n1 = 0;
	op1[n1++] = BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB | 0;
	op1[n1++] = 0x00;
	op1[n1++] = BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM;
	op1[n1++] = '_';
	op1[n1++] = 'a';
	op1[n1++] = 0x00;
	op1[n1++] = BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB;
	n1 += write_uleb128(op1 + n1, UT64_MAX);
	n1 += write_uleb128(op1 + n1, UT64_MAX - 7);
	op1[n1++] = BIND_OPCODE_DONE;

	init_minimal_mach0_64(raw, sizeof(raw), CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL,
		bind_off, (ut32)n1, 0, 0);
	memcpy(raw + bind_off, op1, n1);

	RzBuffer *buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "wraparound case 1 buf");
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, 0, 0, 0, true);
	opt.filename = "mach0";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "wraparound case 1 open");
	mu_assert_notnull(bf->o, "wraparound case 1 obj");
	rz_bin_object_patch_relocs(bf, bf->o);
	rz_bin_free(bin);
	rz_buf_free(buf);

	// Case 2: skip + wordsize == UT64_MAX, seg_off + step wraps ut64
	ut8 op2[64];
	size_t n2 = 0;
	op2[n2++] = BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB | 0;
	op2[n2++] = 0x08;
	op2[n2++] = BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM;
	op2[n2++] = '_';
	op2[n2++] = 'b';
	op2[n2++] = 0x00;
	op2[n2++] = BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB;
	n2 += write_uleb128(op2 + n2, UT64_MAX);
	n2 += write_uleb128(op2 + n2, UT64_MAX - 8);
	op2[n2++] = BIND_OPCODE_DONE;

	init_minimal_mach0_64(raw, sizeof(raw), CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL,
		bind_off, (ut32)n2, 0, 0);
	memcpy(raw + bind_off, op2, n2);

	buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "wraparound case 2 buf");
	bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	rz_bin_options_init(&opt, 0, 0, 0, true);
	opt.filename = "mach0";
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "wraparound case 2 open");
	mu_assert_notnull(bf->o, "wraparound case 2 obj");
	rz_bin_object_patch_relocs(bf, bf->o);
	rz_bin_free(bin);
	rz_buf_free(buf);

	// Case 3: valid strided bind still emits expected relocs
	ut8 op3[32];
	size_t n3 = 0;
	op3[n3++] = BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB | 0;
	op3[n3++] = 0x10;
	op3[n3++] = BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM;
	op3[n3++] = '_';
	op3[n3++] = 'c';
	op3[n3++] = 0x00;
	op3[n3++] = BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB;
	op3[n3++] = 2; // count = 2
	op3[n3++] = 8; // skip = 8 (step = 16)
	op3[n3++] = BIND_OPCODE_DONE;

	init_minimal_mach0_64(raw, sizeof(raw), CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL,
		bind_off, (ut32)n3, 0, 0);
	memcpy(raw + bind_off, op3, n3);

	buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "valid strided bind buf");
	bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	rz_bin_options_init(&opt, 0, 0, 0, true);
	opt.filename = "mach0";
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "valid strided bind open");
	mu_assert_notnull(bf->o, "valid strided bind obj");
	RzBinRelocStorage *relocs = rz_bin_object_patch_relocs(bf, bf->o);
	mu_assert_notnull(relocs, "valid strided bind relocs");
	mu_assert_eq(relocs->relocs_count, 2, "valid strided bind count");
	rz_bin_free(bin);
	rz_buf_free(buf);

	mu_end;
}

bool test_dyldcache_multi_header_maps_bounds(void) {
	ut8 raw[0x800];
	memset(raw, 0, sizeof(raw));

	// Header 0 at 0x0: mappingOffset = 0, mappingCount = UT32_MAX, imagesCount = 1, slideInfo set
	memcpy(raw + 0x00, "dyld_v1   arm64", 16);
	rz_write_le32(raw + 0x10, 0); // mappingOffset = 0 (skipped)
	rz_write_le32(raw + 0x14, UT32_MAX); // mappingCount = 0xFFFFFFFF
	rz_write_le32(raw + 0x18, 0x160); // imagesOffset
	rz_write_le32(raw + 0x1c, 1); // imagesCount
	rz_write_le64(raw + 0x20, 0x180000000ULL);
	rz_write_le64(raw + 0x28, 0x400); // codeSignatureOffset -> header 1 at 0x400
	rz_write_le64(raw + 0x30, 0);
	rz_write_le64(raw + 0x38, 0x200); // slideInfoOffset (triggers get_rebase_infos legacy path)
	rz_write_le64(raw + 0x40, 0x40); // slideInfoSize

	// Header 0 img[0] at 0x160
	rz_write_le64(raw + 0x160, 0x180000200ULL);
	rz_write_le32(raw + 0x178, 0x180);
	memcpy(raw + 0x180, "/usr/lib/libhdr0.dylib", sizeof("/usr/lib/libhdr0.dylib"));

	// Header 1 at 0x400: valid single map + single image
	ut8 *h1 = raw + 0x400;
	memcpy(h1 + 0x00, "dyld_v1   arm64", 16);
	rz_write_le32(h1 + 0x10, 0x100); // mappingOffset -> 0x500
	rz_write_le32(h1 + 0x14, 1); // mappingCount = 1
	rz_write_le32(h1 + 0x18, 0x160); // imagesOffset -> 0x560
	rz_write_le32(h1 + 0x1c, 1); // imagesCount = 1
	rz_write_le64(h1 + 0x20, 0x180000000ULL);
	rz_write_le64(h1 + 0x28, 0x400); // codeSignatureOffset -> stops at 0x800
	rz_write_le64(h1 + 0x30, 0);

	// Header 1 map[0] at 0x500 covering [0x180000000, 0x180000400) -> fileOffset 0 (+0x400)
	rz_write_le64(h1 + 0x100, 0x180000000ULL);
	rz_write_le64(h1 + 0x108, 0x400);
	rz_write_le64(h1 + 0x110, 0);
	rz_write_le32(h1 + 0x118, 5);
	rz_write_le32(h1 + 0x11c, 5);

	// Header 1 img[0] at 0x560 pointing to MH_MAGIC_64 at 0x600
	rz_write_le64(h1 + 0x160, 0x180000200ULL);
	rz_write_le32(h1 + 0x178, 0x180);
	memcpy(h1 + 0x180, "/usr/lib/libhdr1.dylib", sizeof("/usr/lib/libhdr1.dylib"));
	rz_write_le32(h1 + 0x200, MH_MAGIC_64);

	RzBuffer *buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "multi-header dyldcache buf");
	RzDyldCache *cache = rz_dyldcache_new_buf(buf);
	mu_assert_notnull(cache, "multi-header dyldcache loaded");
	mu_assert_eq(cache->n_hdr, 2, "two headers parsed");
	mu_assert_eq(cache->n_maps, 1, "one valid map loaded");
	mu_assert_notnull(cache->maps_count, "maps_count allocated");
	mu_assert_eq(cache->maps_count[0], 0, "hdr 0 loaded 0 maps");
	mu_assert_eq(cache->maps_count[1], 1, "hdr 1 loaded 1 map");
	mu_assert_notnull(cache->bins, "bins populated from hdr 1");
	mu_assert_eq(rz_list_length(cache->bins), 1, "single valid bin image");
	mu_assert_null(cache->rebase_infos, "rebase_infos skipped when n_maps <= 1");
	rz_dyldcache_free(cache);
	rz_buf_free(buf);

	// Also test Header 0 with non-zero mappingOffset + huge mappingCount exceeding buffer size
	rz_write_le32(raw + 0x10, 0x100);
	rz_write_le32(raw + 0x14, 0x20000000U);
	buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "oob mappingCount dyldcache buf");
	cache = rz_dyldcache_new_buf(buf);
	mu_assert_notnull(cache, "oob mappingCount dyldcache loaded");
	mu_assert_eq(cache->n_maps, 1, "oob hdr 0 maps skipped without OOM");
	mu_assert_eq(cache->maps_count[0], 0, "hdr 0 oob maps count is 0");
	mu_assert_eq(cache->maps_count[1], 1, "hdr 1 valid maps count is 1");
	rz_dyldcache_free(cache);
	rz_buf_free(buf);

	mu_end;
}

bool test_mach0_walk_exports_bounds_and_dag(void) {
	// Case 1: export_size = UT32_MAX exceeding file size (must not attempt 4 GiB calloc)
	ut8 raw_oom[0x200];
	init_minimal_mach0_64(raw_oom, sizeof(raw_oom), CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL,
		0, 0, 0x100, UT32_MAX);
	RzBuffer *buf = rz_buf_new_with_bytes(raw_oom, sizeof(raw_oom));
	mu_assert_notnull(buf, "export oob buf");
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = "mach0";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "export oob open");
	mu_assert_notnull(bf->o, "export oob obj");
	const RzPVector /*<RzBinSymbol *>*/ *syms = rz_bin_object_get_symbols(bf->o);
	mu_assert_true(!syms || rz_pvector_empty(syms), "export oob yields no symbols");
	rz_bin_free(bin);
	rz_buf_free(buf);

	// Case 2: 64-node exponential DAG export trie (2^63 paths without cycles)
	enum { DAG_NODES = 64 };
	ut32 node_off[DAG_NODES];
	ut8 trie[1024];
	memset(trie, 0, sizeof(trie));
	// Compute fixed 10-byte slots for nodes 0..62 (2-byte ULEB128 offsets via padding / exact pass)
	// First pass: place node 63 (leaf) at offset 0? No, root MUST be at offset 0!
	// Place each internal node i (0..62) at offset i * 10, leaf 63 at 63 * 10 = 630.
	// Every target offset is in [10..630]; encode exact ULEB128 for each edge.
	for (ut32 i = 0; i < DAG_NODES; i++) {
		node_off[i] = i * 10;
	}
	for (ut32 i = 0; i < DAG_NODES - 1; i++) {
		ut8 *p = trie + node_off[i];
		*p++ = 0; // terminal len = 0
		*p++ = 2; // child_count = 2
		*p++ = 'a';
		*p++ = '\0';
		p += write_uleb128(p, node_off[i + 1]);
		*p++ = 'b';
		*p++ = '\0';
		p += write_uleb128(p, node_off[i + 1]);
	}
	// Leaf node 63: terminal symbol (len=2, flags=0, offset=0x10), child_count=0
	ut8 *leaf = trie + node_off[DAG_NODES - 1];
	leaf[0] = 2;
	leaf[1] = 0;
	leaf[2] = 0x10;
	leaf[3] = 0;
	const ut32 trie_size = node_off[DAG_NODES - 1] + 4;

	ut8 raw_dag[0x400];
	const ut32 export_off = 0x100;
	init_minimal_mach0_64(raw_dag, sizeof(raw_dag), CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL,
		0, 0, export_off, trie_size);
	memcpy(raw_dag + export_off, trie, trie_size);

	buf = rz_buf_new_with_bytes(raw_dag, sizeof(raw_dag));
	mu_assert_notnull(buf, "export dag buf");
	bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = "mach0";
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "export dag open");
	mu_assert_notnull(bf->o, "export dag obj");
	syms = rz_bin_object_get_symbols(bf->o);
	mu_assert_true(!syms || rz_pvector_len(syms) <= 2, "export dag aborted cleanly without hang");
	rz_bin_free(bin);
	rz_buf_free(buf);

	// Case 3: valid export trie with two symbols still parses cleanly
	const ut8 valid_trie[] = {
		// offset 0 (root): len=0, child_count=2, "_foo\0"->14, "_bar\0"->18
		0x00,
		0x02,
		'_',
		'f',
		'o',
		'o',
		0x00,
		14,
		'_',
		'b',
		'a',
		'r',
		0x00,
		18,
		// offset 14: terminal len=2, flags=0, off=0x20, child_count=0
		0x02,
		0x00,
		0x20,
		0x00,
		// offset 18: terminal len=2, flags=0, off=0x40, child_count=0
		0x02,
		0x00,
		0x40,
		0x00,
	};
	ut8 raw_valid[0x200];
	init_minimal_mach0_64(raw_valid, sizeof(raw_valid), CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL,
		0, 0, export_off, sizeof(valid_trie));
	memcpy(raw_valid + export_off, valid_trie, sizeof(valid_trie));

	buf = rz_buf_new_with_bytes(raw_valid, sizeof(raw_valid));
	mu_assert_notnull(buf, "valid export buf");
	bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = "mach0";
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "valid export open");
	mu_assert_notnull(bf->o, "valid export obj");
	syms = rz_bin_object_get_symbols(bf->o);
	mu_assert_notnull(syms, "valid export syms");
	mu_assert_eq(rz_pvector_len(syms), 2, "valid export count");
	rz_bin_free(bin);
	rz_buf_free(buf);

	mu_end;
}

bool test_mach0_relocs_far_apart(void) {
	// two binds 4 GiB apart: comparing them through an int difference made them equal
	ut8 raw[0x200];
	const ut32 bind_off = 0x100;
	ut8 ops[32];
	size_t n = 0;
	ops[n++] = BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB | 0;
	ops[n++] = 0x00;
	ops[n++] = BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM;
	ops[n++] = '_';
	ops[n++] = 'a';
	ops[n++] = 0x00;
	ops[n++] = BIND_OPCODE_DO_BIND; // at 0x100000000, then seg_off += 8
	ops[n++] = BIND_OPCODE_ADD_ADDR_ULEB;
	n += write_uleb128(ops + n, 0x100000000ULL - 8);
	ops[n++] = BIND_OPCODE_DO_BIND; // at 0x200000000
	ops[n++] = BIND_OPCODE_DONE;

	init_minimal_mach0_64(raw, sizeof(raw), CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL,
		bind_off, (ut32)n, 0, 0);
	rz_write_le64(raw + 0x20 + 0x20, 0x200000000ULL + 0x1000); // __TEXT vmsize
	memcpy(raw + bind_off, ops, n);

	RzBuffer *buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "far apart relocs buf");
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, 0, 0, 0, true);
	opt.filename = "mach0";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "far apart relocs open");
	mu_assert_notnull(bf->o, "far apart relocs obj");
	RzBinRelocStorage *relocs = rz_bin_object_patch_relocs(bf, bf->o);
	mu_assert_notnull(relocs, "far apart relocs");
	mu_assert_eq(relocs->relocs_count, 2, "both relocs are kept");
	rz_bin_free(bin);
	rz_buf_free(buf);
	mu_end;
}

bool test_xnu_kernelcache_detection_bad_cmdsize(void) {
	// ncmds = UT32_MAX with a zero cmdsize used to read the same command UT32_MAX times
	ut8 raw[0x100] = { 0 };
	rz_write_le32(raw + 0x00, MH_MAGIC_64);
	rz_write_le32(raw + 0x04, CPU_TYPE_ARM64);
	rz_write_le32(raw + 0x0c, MH_EXECUTE);
	rz_write_le32(raw + 0x10, UT32_MAX); // ncmds
	rz_write_le32(raw + 0x18, MH_PIE); // flags
	rz_write_le32(raw + 0x20, LC_UNIXTHREAD);
	rz_write_le32(raw + 0x24, 0); // cmdsize

	RzBuffer *buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "kernelcache detection buf");
	mu_assert_false(rz_xnu_kernelcache_buf_is_kernelcache(buf), "not a kernelcache");
	rz_buf_free(buf);
	mu_end;
}

typedef struct {
	RzBin *bin;
	RzBinFile *bf;
	RzBuffer *buf;
} OpenedBin;

// Opens the buffer as a file, relocs are patched like in rizin
static bool open_buffer(OpenedBin *o, RZ_OWN RzBuffer *buf) {
	o->bin = rz_bin_new();
	o->buf = buf;
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, 0, 0, 0, true);
	opt.filename = "mach0";
	o->bf = rz_bin_open_buf(o->bin, o->buf, &opt);
	return o->bf && o->bf->o;
}

static bool open_raw(OpenedBin *o, const ut8 *raw, size_t size) {
	return open_buffer(o, rz_buf_new_with_bytes(raw, size));
}

static void close_raw(OpenedBin *o) {
	rz_bin_free(o->bin);
	rz_buf_free(o->buf);
}

/**
 * Writes a segment command with one section, returns the address after it.
 * The names can use all 16 bytes, without a NUL byte after them.
 */
static ut8 *write_segment_64(ut8 *cmd, const char *segname, const char *sectname, ut64 vmaddr, ut64 vmsize, ut64 fileoff, ut32 prot) {
	rz_write_le32(cmd + 0x00, LC_SEGMENT_64);
	rz_write_le32(cmd + 0x04, 72 + 80);
	memcpy(cmd + 0x08, segname, RZ_MIN(strlen(segname), 16));
	rz_write_le64(cmd + 0x18, vmaddr);
	rz_write_le64(cmd + 0x20, vmsize);
	rz_write_le64(cmd + 0x28, fileoff);
	rz_write_le64(cmd + 0x30, vmsize);
	rz_write_le32(cmd + 0x38, prot); // maxprot
	rz_write_le32(cmd + 0x3c, prot); // initprot
	rz_write_le32(cmd + 0x40, 1); // nsects
	ut8 *sect = cmd + 72;
	memcpy(sect + 0x00, sectname, RZ_MIN(strlen(sectname), 16));
	memcpy(sect + 0x10, segname, RZ_MIN(strlen(segname), 16));
	rz_write_le64(sect + 0x20, vmaddr);
	rz_write_le64(sect + 0x28, RZ_MIN(vmsize, 0x10));
	rz_write_le32(sect + 0x30, fileoff);
	return sect + 80;
}

static void write_header_64(ut8 *raw, ut32 cputype, ut32 cpusubtype, ut32 ncmds, ut32 sizeofcmds) {
	rz_write_le32(raw + 0x00, MH_MAGIC_64);
	rz_write_le32(raw + 0x04, cputype);
	rz_write_le32(raw + 0x08, cpusubtype);
	rz_write_le32(raw + 0x0c, MH_EXECUTE);
	rz_write_le32(raw + 0x10, ncmds);
	rz_write_le32(raw + 0x14, sizeofcmds);
}

static const RzBinSection *section_at_index(OpenedBin *o, size_t index) {
	const RzPVector *sections = o->bf->o->sections;
	return sections && index < rz_pvector_len(sections) ? rz_pvector_at(sections, index) : NULL;
}

bool test_mach0_section_names_without_nul(void) {
	// the initial protection follows the name of the segment after vmaddr, which has no zero byte here
	ut8 raw[0x400] = { 0 };
	ut8 *end = write_segment_64(raw + 0x20, "__SEGMENT_16_CHR", "__section_16_chr", 0x1122334455667788ULL, 0x200, 0, 5);
	write_header_64(raw, CPU_TYPE_X86_64, 3, 1, end - raw - 0x20);
	OpenedBin o;
	mu_assert_true(open_raw(&o, raw, sizeof(raw)), "open");
	const RzBinSection *section = section_at_index(&o, 1);
	mu_assert_notnull(section, "section");
	mu_assert_streq(section->name, "0.__SEGMENT_16_CHR.__section_16_chr", "the name of the segment ends after 16 bytes");
	close_raw(&o);
	mu_end;
}

bool test_mach0_section_perm_at_end_of_address_space(void) {
	ut8 raw[0x400] = { 0 };
	ut8 *end = write_segment_64(raw + 0x20, "__TEXT", "__text", UT64_MAX - 0xfff, 0x1000, 0, 5);
	write_header_64(raw, CPU_TYPE_X86_64, 3, 1, end - raw - 0x20);
	OpenedBin o;
	mu_assert_true(open_raw(&o, raw, sizeof(raw)), "open");
	const RzBinSection *section = section_at_index(&o, 1);
	mu_assert_notnull(section, "section");
	mu_assert_eq(section->perm, RZ_PERM_RX, "permissions of the segment");
	close_raw(&o);

	// the 32 bit addresses wrap at 4 GiB
	ut8 raw32[0x400] = { 0 };
	rz_write_le32(raw32 + 0x00, MH_MAGIC);
	rz_write_le32(raw32 + 0x04, CPU_TYPE_X86);
	rz_write_le32(raw32 + 0x0c, MH_EXECUTE);
	rz_write_le32(raw32 + 0x10, 1);
	rz_write_le32(raw32 + 0x14, 56 + 68);
	ut8 *cmd = raw32 + 28;
	rz_write_le32(cmd + 0x00, LC_SEGMENT);
	rz_write_le32(cmd + 0x04, 56 + 68);
	memcpy(cmd + 0x08, "__TEXT", 6);
	rz_write_le32(cmd + 0x18, 0xfffff000); // vmaddr
	rz_write_le32(cmd + 0x1c, 0x1000); // vmsize
	rz_write_le32(cmd + 0x24, 0x400); // filesize
	rz_write_le32(cmd + 0x28, 5); // maxprot
	rz_write_le32(cmd + 0x2c, 5); // initprot
	rz_write_le32(cmd + 0x30, 1); // nsects
	memcpy(cmd + 56, "__text", 6);
	memcpy(cmd + 56 + 16, "__TEXT", 6);
	rz_write_le32(cmd + 56 + 0x20, 0xfffff100); // addr
	rz_write_le32(cmd + 56 + 0x24, 0x10); // size
	mu_assert_true(open_raw(&o, raw32, sizeof(raw32)), "open 32 bits");
	section = section_at_index(&o, 1);
	mu_assert_notnull(section, "section 32 bits");
	mu_assert_eq(section->perm, RZ_PERM_RX, "permissions of the segment, 32 bits");
	close_raw(&o);
	mu_end;
}

bool test_mach0_mode_of_arm_constructors(void) {
	// the pointer to a constructor tells ARM from Thumb code, whatever the mode of the entrypoint is
	for (ut32 thumb_entry = 0; thumb_entry < 2; thumb_entry++) {
		ut8 raw[0x400] = { 0 };
		rz_write_le32(raw + 0x00, MH_MAGIC);
		rz_write_le32(raw + 0x04, CPU_TYPE_ARM);
		rz_write_le32(raw + 0x08, CPU_SUBTYPE_ARM_V7);
		rz_write_le32(raw + 0x0c, MH_EXECUTE);
		rz_write_le32(raw + 0x10, 2);
		rz_write_le32(raw + 0x14, 56 + 68 + 84);
		ut8 *cmd = raw + 28;
		rz_write_le32(cmd + 0x00, LC_SEGMENT);
		rz_write_le32(cmd + 0x04, 56 + 68);
		memcpy(cmd + 0x08, "__DATA", 6);
		rz_write_le32(cmd + 0x18, 0x1000); // vmaddr
		rz_write_le32(cmd + 0x1c, 0x400); // vmsize
		rz_write_le32(cmd + 0x24, 0x400); // filesize
		rz_write_le32(cmd + 0x28, 7); // maxprot
		rz_write_le32(cmd + 0x2c, 7); // initprot
		rz_write_le32(cmd + 0x30, 1); // nsects
		memcpy(cmd + 56, "__mod_init_func", 15);
		memcpy(cmd + 56 + 16, "__DATA", 6);
		rz_write_le32(cmd + 56 + 0x20, 0x1300); // addr
		rz_write_le32(cmd + 56 + 0x24, 8); // size
		rz_write_le32(cmd + 56 + 0x28, 0x300); // offset
		cmd += 56 + 68;
		rz_write_le32(cmd + 0x00, LC_UNIXTHREAD);
		rz_write_le32(cmd + 0x04, 84);
		rz_write_le32(cmd + 0x08, 1); // ARM_THREAD_STATE
		rz_write_le32(cmd + 0x0c, 17); // number of registers
		rz_write_le32(cmd + 0x10 + 15 * 4, 0x1200 + thumb_entry); // pc
		rz_write_le32(raw + 0x300, 0x1210);
		rz_write_le32(raw + 0x304, 0x1221);

		OpenedBin o;
		mu_assert_true(open_raw(&o, raw, sizeof(raw)), "open");
		const RzPVector *entries = o.bf->o->entries;
		mu_assert_eq(rz_pvector_len(entries), 3, "entrypoint and constructors");
		const RzBinAddr *entry = rz_pvector_at(entries, 0);
		mu_assert_eq(entry->vaddr, 0x1200, "address of the entrypoint");
		mu_assert_eq(entry->bits, thumb_entry ? 16 : 32, "mode of the entrypoint");
		entry = rz_pvector_at(entries, 1);
		mu_assert_eq(entry->vaddr, 0x1210, "address of the ARM constructor");
		mu_assert_eq(entry->bits, 32, "mode of the ARM constructor");
		entry = rz_pvector_at(entries, 2);
		mu_assert_eq(entry->vaddr, 0x1220, "address of the Thumb constructor");
		mu_assert_eq(entry->paddr, 0x220, "offset of the Thumb constructor");
		mu_assert_eq(entry->bits, 16, "mode of the Thumb constructor");
		close_raw(&o);
	}
	mu_end;
}

bool test_mach0_ptr_auth_of_arm64e(void) {
	ut8 raw[0x400] = { 0 };
	// arm64e binaries for the user space have the ABI version in the capability bits
	const ut32 subtypes[] = { CPU_SUBTYPE_ARM64E, CPU_SUBTYPE_ARM64E | 0x80000000, 0 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(subtypes); i++) {
		memset(raw, 0, sizeof(raw));
		ut8 *end = write_segment_64(raw + 0x20, "__TEXT", "__text", 0x100000000ULL, 0x400, 0, 5);
		write_header_64(raw, CPU_TYPE_ARM64, subtypes[i], 1, end - raw - 0x20);
		OpenedBin o;
		mu_assert_true(open_raw(&o, raw, sizeof(raw)), "open");
		mu_assert_eq(o.bf->o->info->has_ptr_auth, i < 2, "pointer authentication");
		close_raw(&o);
	}
	mu_end;
}

bool test_mach0_symbol_after_import_without_stub(void) {
	// _data has no stub, so it is not in the symbols, _local is only in the symbol table
	ut8 raw[0x400] = { 0 };
	ut8 *cmd = write_segment_64(raw + 0x20, "__TEXT", "__text", 0x100000000ULL, 0x400, 0, 5);
	rz_write_le32(cmd + 0x00, LC_SYMTAB);
	rz_write_le32(cmd + 0x04, 24);
	rz_write_le32(cmd + 0x08, 0x300); // symoff
	rz_write_le32(cmd + 0x0c, 2); // nsyms
	rz_write_le32(cmd + 0x10, 0x380); // stroff
	rz_write_le32(cmd + 0x14, 0x20); // strsize
	cmd += 24;
	rz_write_le32(cmd + 0x00, LC_DYSYMTAB);
	rz_write_le32(cmd + 0x04, 80);
	rz_write_le32(cmd + 0x18, 1); // iundefsym
	rz_write_le32(cmd + 0x1c, 1); // nundefsym
	cmd += 80;
	write_header_64(raw, CPU_TYPE_X86_64, 3, 3, cmd - raw - 0x20);
	rz_write_le32(raw + 0x300, 1); // n_strx
	raw[0x304] = N_SECT;
	raw[0x305] = 1; // n_sect
	rz_write_le64(raw + 0x308, 0x100000200ULL);
	rz_write_le32(raw + 0x310, 8);
	raw[0x314] = N_EXT;
	memcpy(raw + 0x381, "_local\0_data", 12);

	OpenedBin o;
	mu_assert_true(open_raw(&o, raw, sizeof(raw)), "open");
	mu_assert_eq(rz_pvector_len(o.bf->o->symbols), 1, "one symbol");
	const RzBinSymbol *symbol = rz_pvector_at(o.bf->o->symbols, 0);
	mu_assert_streq(symbol->name, "_local", "name");
	mu_assert_false(symbol->is_imported, "defined in the file");
	close_raw(&o);
	mu_end;
}

/**
 * Writes the chained fixups for \p nsegs segments, the last one has pages of
 * \p page_size bytes with a chain from the beginning of each.
 */
static ut32 write_chained_fixups(ut8 *dst, ut32 nsegs, ut16 page_size, ut16 page_count) {
	const ut32 starts = 28, segment = 40;
	rz_write_le32(dst + 0x04, starts); // starts_offset
	rz_write_le32(dst + 0x14, DYLD_CHAINED_IMPORT); // imports_format
	rz_write_le32(dst + starts, nsegs);
	rz_write_le32(dst + starts + nsegs * 4, segment); // offset of the last one
	ut8 *info = dst + starts + segment;
	const ut32 size = 22 + page_count * 2;
	rz_write_le32(info + 0x00, size);
	rz_write_le16(info + 0x04, page_size);
	rz_write_le16(info + 0x06, DYLD_CHAINED_PTR_64_OFFSET);
	rz_write_le16(info + 0x14, page_count);
	return starts + segment + size;
}

bool test_mach0_chained_fixups_shared_chain(void) {
	// each of the 512 pages of 1 byte starts a chain through the rest of the file: only the pointers count
	const size_t size = 0x2000;
	ut8 *raw = calloc(1, size);
	mu_assert_notnull(raw, "alloc");
	ut8 *cmd = write_segment_64(raw + 0x20, "__TEXT", "__text", 0x100000000ULL, size, 0, 5);
	const ut32 fixups = 0x200;
	const ut32 fixups_size = write_chained_fixups(raw + fixups, 1, 1, 512);
	rz_write_le32(cmd + 0x00, LC_DYLD_CHAINED_FIXUPS);
	rz_write_le32(cmd + 0x04, 16);
	rz_write_le32(cmd + 0x08, fixups);
	rz_write_le32(cmd + 0x0c, fixups_size);
	write_header_64(raw, CPU_TYPE_ARM64, 0, 2, cmd + 16 - raw - 0x20);
	// next is 2, the distance is 8 bytes
	for (size_t at = 0x1000; at < size - 8; at += 8) {
		rz_write_le64(raw + at, 2ULL << 51);
	}
	ut8 *info = raw + fixups + 28 + 40;
	for (size_t i = 0; i < 512; i++) {
		rz_write_le16(info + 22 + i * 2, 0x1000 + (i % 8) * 8 - i);
	}
	OpenedBin o;
	mu_assert_true(open_raw(&o, raw, size), "open");
	struct MACH0_(obj_t) *obj = o.bf->o->bin_obj;
	mu_assert_eq(rz_vector_len(&obj->chained_fixups.fixups), (size - 0x1000) / 8, "each pointer is there once");
	close_raw(&o);
	free(raw);
	mu_end;
}

bool test_mach0_chained_fixup_address(void) {
	// the second segment is at 0x1000 in the file, but at 0x4000 from the base address
	const size_t size = 0x2000;
	ut8 *raw = calloc(1, size);
	mu_assert_notnull(raw, "alloc");
	ut8 *cmd = write_segment_64(raw + 0x20, "__TEXT", "__text", 0x100000000ULL, 0x1000, 0, 5);
	cmd = write_segment_64(cmd, "__DATA", "__data", 0x100004000ULL, 0x1000, 0x1000, 3);
	const ut32 fixups = 0x300;
	const ut32 fixups_size = write_chained_fixups(raw + fixups, 2, 0x1000, 1);
	rz_write_le32(cmd + 0x00, LC_DYLD_CHAINED_FIXUPS);
	rz_write_le32(cmd + 0x04, 16);
	rz_write_le32(cmd + 0x08, fixups);
	rz_write_le32(cmd + 0x0c, fixups_size);
	write_header_64(raw, CPU_TYPE_ARM64, 0, 3, cmd + 16 - raw - 0x20);
	rz_write_le64(raw + 0x1000, 0x123);

	OpenedBin o;
	mu_assert_true(open_raw(&o, raw, size), "open");
	RzBinRelocStorage *relocs = o.bf->o->relocs;
	mu_assert_notnull(relocs, "relocs");
	mu_assert_eq(relocs->relocs_count, 1, "one reloc");
	mu_assert_eq(relocs->relocs[0]->paddr, 0x1000, "paddr");
	mu_assert_eq(relocs->relocs[0]->vaddr, 0x100004000ULL, "address in the segment");
	close_raw(&o);
	free(raw);
	mu_end;
}

#define LIMITED_READ 32

typedef struct {
	RzBuffer *parent;
	ut64 offset;
} LimitedBuffer;

static bool limited_init(RzBuffer *b, const void *user) {
	LimitedBuffer *limited = RZ_NEW0(LimitedBuffer);
	if (!limited) {
		return false;
	}
	limited->parent = (RzBuffer *)user;
	b->priv = limited;
	return true;
}

static bool limited_fini(RzBuffer *b) {
	free(b->priv);
	return true;
}

static ut64 limited_size(RzBuffer *b) {
	const LimitedBuffer *limited = b->priv;
	return rz_buf_size(limited->parent);
}

static st64 limited_read(RzBuffer *b, ut8 *buf, ut64 len) {
	LimitedBuffer *limited = b->priv;
	st64 ret = rz_buf_read_at(limited->parent, limited->offset, buf, RZ_MIN(len, LIMITED_READ));
	limited->offset += RZ_MAX(ret, 0);
	return ret;
}

static st64 limited_seek(RzBuffer *b, st64 addr, int whence) {
	LimitedBuffer *limited = b->priv;
	limited->offset = rz_seek_offset(limited->offset, limited_size(b), addr, whence);
	return limited->offset;
}

// Returns at most LIMITED_READ bytes for each read
static const RzBufferMethods limited_methods = {
	.init = limited_init,
	.fini = limited_fini,
	.read = limited_read,
	.get_size = limited_size,
	.seek = limited_seek,
};

bool test_mach0_buffer_with_short_reads(void) {
	const ut32 nsyms = 5, nimports = 20, npages = 40, fixups = 0x400;
	ut8 raw[0x800] = { 0 };
	ut8 *cmd = write_segment_64(raw + 0x20, "__TEXT", "__text", 0x100000000ULL, sizeof(raw), 0, 5);
	rz_write_le32(cmd + 0x00, LC_SYMTAB);
	rz_write_le32(cmd + 0x04, 24);
	rz_write_le32(cmd + 0x08, 0x300); // symoff
	rz_write_le32(cmd + 0x0c, nsyms);
	rz_write_le32(cmd + 0x10, 0x380); // stroff
	rz_write_le32(cmd + 0x14, 8); // strsize
	cmd += 24;
	rz_write_le32(cmd + 0x00, LC_DYLD_CHAINED_FIXUPS);
	rz_write_le32(cmd + 0x04, 16);
	rz_write_le32(cmd + 0x08, fixups);
	const ut32 imports = write_chained_fixups(raw + fixups, 1, 0x1000, npages);
	rz_write_le32(cmd + 0x0c, imports + nimports * 4);
	write_header_64(raw, CPU_TYPE_ARM64, 0, 3, cmd + 16 - raw - 0x20);
	for (ut32 i = 0; i < nsyms; i++) {
		rz_write_le64(raw + 0x300 + i * 16 + 8, i + 1); // n_value
	}
	rz_write_le32(raw + fixups + 0x08, imports);
	rz_write_le32(raw + fixups + 0x10, nimports);
	for (ut32 i = 0; i < nimports; i++) {
		rz_write_le32(raw + fixups + imports + i * 4, i + 1); // lib_ordinal
	}
	rz_write_le16(raw + fixups + 28 + 40 + 22 + (npages - 1) * 2, DYLD_CHAINED_PTR_START_NONE);

	RzBuffer *parent = rz_buf_new_with_bytes(raw, sizeof(raw));
	OpenedBin o;
	mu_assert_true(open_buffer(&o, rz_buf_new_with_methods(&limited_methods, parent, RZ_BUFFER_CUSTOM)), "open");
	mu_assert_streq(o.bf->o->plugin->name, "mach064", "plugin");
	const struct MACH0_(obj_t) *obj = o.bf->o->bin_obj;
	mu_assert_notnull(obj->symtab, "symbol table");
	mu_assert_eq(obj->symtab[nsyms - 1].n_value, nsyms, "last symbol");
	mu_assert_eq(rz_vector_len(&obj->chained_fixups.imports), nimports, "imports");
	const struct dyld_chained_import *import = rz_vector_index_ptr(&obj->chained_fixups.imports, nimports - 1);
	mu_assert_eq(import->lib_ordinal, nimports, "library of the last import");
	const struct rz_dyld_chained_starts_in_segment *starts = obj->chained_fixups.starts[0];
	mu_assert_notnull(starts, "starts");
	mu_assert_eq(starts->page_count, npages, "pages");
	mu_assert_eq(starts->page_start[npages - 1], DYLD_CHAINED_PTR_START_NONE, "last page");
	close_raw(&o);
	rz_buf_free(parent);
	mu_end;
}

bool test_mach0_callbacks_without_object(void) {
	RzBin *bin = rz_bin_new();
	const char *names[] = { "mach0", "mach064" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(names); i++) {
		const RzBinPlugin *plugin = rz_bin_plugin_get(bin, names[i]);
		mu_assert_notnull(plugin, "plugin");
		RzBinFile bf = { 0 };
		mu_assert_null(plugin->symbols(NULL), "symbols of no file");
		mu_assert_null(plugin->symbols(&bf), "symbols without object");
		mu_assert_null(plugin->imports(NULL), "imports of no file");
		mu_assert_null(plugin->imports(&bf), "imports without object");
		mu_assert_null(plugin->relocs(&bf), "relocs without object");
		mu_assert_null(plugin->libs(&bf), "libs without object");
	}
	rz_bin_free(bin);
	mu_end;
}

bool test_mach0_create(void) {
	const ut8 code[] = { 0x90, 0xc3 };
	const ut8 data[] = "0123456789";
	RzBin *bin = rz_bin_new();
	RzBinArchOptions opt;
	rz_bin_arch_options_init(&opt, "x86", 64);
	mu_assert_null(rz_bin_create(bin, "mach0", code, sizeof(code), data, sizeof(data), &opt), "only 32 bits");

	RzBuffer *buf = rz_bin_create(bin, "mach064", code, sizeof(code), data, sizeof(data), &opt);
	mu_assert_notnull(buf, "create 64 bits");
	ut64 size = 0;
	// header, __PAGEZERO, __TEXT with a section and the command of the segment, then the size in the section
	mu_assert_true(rz_buf_read_le64_at(buf, 32 + 72 + 152 + 72 + 0x28, &size), "read size");
	mu_assert_eq(size, sizeof(data), "size of the data section");
	rz_buf_free(buf);

	rz_bin_arch_options_init(&opt, "x86", 32);
	buf = rz_bin_create(bin, "mach0", code, sizeof(code), data, sizeof(data), &opt);
	mu_assert_notnull(buf, "create 32 bits");
	rz_buf_free(buf);
	rz_bin_free(bin);
	mu_end;
}

bool test_fatmach0_slice_without_header(void) {
	// the slice is too small for a Mach-O header
	ut8 raw[0x400] = { 0 };
	rz_write_be32(raw + 0x00, FAT_MAGIC);
	rz_write_be32(raw + 0x04, 1);
	rz_write_be32(raw + 0x10, 0x300); // offset
	rz_write_be32(raw + 0x14, 8); // size
	rz_write_be32(raw + 0x300, MH_MAGIC);

	RzBin *bin = rz_bin_new();
	const RzBinXtrPlugin *plugin = rz_bin_xtrplugin_get(bin, "xtr.fatmach0");
	mu_assert_notnull(plugin, "plugin");
	RzBuffer *buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	const int references = buf->refctr;
	RzBinFile bf = { 0 };
	bin->cur = &bf;
	mu_assert_null(plugin->extract_from_buffer(bin, buf, 0), "no header");
	mu_assert_null(plugin->extract(bin, 0), "no header");
	plugin->free_xtr(bf.xtr_obj);
	mu_assert_eq(buf->refctr, references, "the slices do not keep the buffer");
	bin->cur = NULL;
	rz_buf_free(buf);
	rz_bin_free(bin);
	mu_end;
}

#define SEP64_HEADER 0x10f8
#define SEP64_KERNEL 0x2000
#define SEP64_INIT   0x2800
#define SEP64_APP    0x3000
#define SEP64_SIZE   0x3800

// Writes a Mach-O file with a text segment at 0 and a data segment at 0x400
static void write_sep64_binary(ut8 *raw) {
	write_header_64(raw, CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E, 2, 2 * 72);
	for (size_t i = 0; i < 2; i++) {
		ut8 *cmd = raw + 0x20 + i * 72;
		rz_write_le32(cmd + 0x00, LC_SEGMENT_64);
		rz_write_le32(cmd + 0x04, 72);
		memcpy(cmd + 0x08, i ? "__DATA" : "__TEXT", 6);
		rz_write_le64(cmd + 0x28, i * 0x400); // fileoff
		rz_write_le64(cmd + 0x30, 0x400); // filesize
	}
}

static void init_sep64(ut8 *raw) {
	memset(raw, 0, SEP64_SIZE);
	rz_write_le32(raw + 0x04, 0x10003fe2);
	rz_write_le32(raw + 0x08, 0xd518c002);
	rz_write_le32(raw + 512 * 4, 0x14000000);
	rz_write_le32(raw + 1023 * 4, 0x14000000);
	rz_write_le32(raw + 1028 * 4, 0x326e6f69);
	rz_write_le64(raw + 0x1014, SEP64_HEADER);
	ut8 *hdr = raw + SEP64_HEADER;
	rz_write_le64(hdr + 24, SEP64_KERNEL);
	rz_write_le64(hdr + 56, SEP64_SIZE);
	rz_write_le64(hdr + 88, SEP64_INIT);
	memcpy(hdr + 144, "SEPOS           ", 16);
	rz_write_le64(hdr + 192, 1); // n_apps
	ut8 *app = hdr + 200;
	rz_write_le64(app + 0, SEP64_APP);
	rz_write_le64(app + 16, SEP64_APP + 0x400);
	memcpy(app + 80, "application_name", 16);
	write_sep64_binary(raw + SEP64_KERNEL);
	write_sep64_binary(raw + SEP64_INIT);
	write_sep64_binary(raw + SEP64_APP);
}

static RzList /*<RzBinXtrData *>*/ *extract_sep64(const ut8 *raw) {
	RzBin *bin = rz_bin_new();
	const RzBinXtrPlugin *plugin = rz_bin_xtrplugin_get(bin, "xtr.sep64");
	if (!plugin) {
		return NULL;
	}
	RzBuffer *buf = rz_buf_new_with_bytes(raw, SEP64_SIZE);
	RzBinFile bf = { 0 };
	bin->cur = &bf;
	RzList *list = plugin->extractall_from_buffer(bin, buf);
	plugin->free_xtr(bf.xtr_obj);
	bin->cur = NULL;
	rz_buf_free(buf);
	rz_bin_free(bin);
	return list;
}

bool test_sep64_slices(void) {
	ut8 *raw = malloc(SEP64_SIZE);
	mu_assert_notnull(raw, "alloc");
	init_sep64(raw);
	const char *names[] = { "boot", "kernel", "SEPOS", "application_name" };
	const ut64 offsets[] = { 0, SEP64_KERNEL, SEP64_INIT, SEP64_APP };
	const ut64 sizes[] = { SEP64_KERNEL, 0x800, 0x800, 0x800 };
	RzList *list = extract_sep64(raw);
	mu_assert_eq(rz_list_length(list), 4, "number of slices");
	RzListIter *it;
	RzBinXtrData *data;
	size_t i = 0;
	rz_list_foreach (list, it, data) {
		mu_assert_streq(data->metadata->libname, names[i], "name");
		mu_assert_eq(data->offset, offsets[i], "offset");
		mu_assert_eq(data->size, sizes[i], "size");
		mu_assert_eq(data->file_count, 4, "count");
		i++;
	}
	rz_list_free(list);
	free(raw);
	mu_end;
}

bool test_sep64_malformed(void) {
	ut8 *raw = malloc(SEP64_SIZE);
	mu_assert_notnull(raw, "alloc");
	ut8 *hdr = raw + SEP64_HEADER;
	ut8 *app = hdr + 200;
	ut8 *binary = raw + SEP64_APP;

	// each of these makes only the slice of the application invalid
	const struct {
		const char *what;
		ut8 *dst;
		ut64 value;
	} cases[] = {
		{ "binary after the end", app, SEP64_SIZE + 1 },
		{ "binary at the end", app, SEP64_SIZE - 0x10 },
		{ "command of size 0", binary + 0x20, LC_SEGMENT_64 },
		{ "command longer than the commands", binary + 0x20, LC_SEGMENT_64 | 0x1000ULL << 32 },
		{ "more commands than there are", binary + 0x10, 0x10000 | 144ULL << 32 },
		{ "size of the data", binary + 0x20 + 72 + 0x30, UT64_MAX - 0x3ff },
		{ "end of the data", binary + 0x20 + 72 + 0x30, 0x100000 },
		{ "offset of the data", binary + 0x20 + 72 + 0x28, UT64_MAX - 0x3ff },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		init_sep64(raw);
		rz_write_le64(cases[i].dst, cases[i].value);
		RzList *list = extract_sep64(raw);
		mu_assert_eq(rz_list_length(list), 3, cases[i].what);
		rz_list_free(list);
	}

	init_sep64(raw);
	rz_write_le64(hdr + 192, 0x100000001ULL);
	mu_assert_null(extract_sep64(raw), "more applications than the file has");
	free(raw);
	mu_end;
}

#define FAT_SLICE 0x300

// Writes a fat file with one Mach-O file of a type
static void init_fatmach0(ut8 *raw, ut32 type) {
	memset(raw, 0, SEP64_SIZE);
	rz_write_be32(raw + 0x00, FAT_MAGIC);
	rz_write_be32(raw + 0x04, 1);
	rz_write_be32(raw + 0x10, FAT_SLICE); // offset
	rz_write_be32(raw + 0x14, SEP64_SIZE - FAT_SLICE); // size
	write_header_64(raw + FAT_SLICE, CPU_TYPE_ARM64, 0, 0, 0);
	rz_write_le32(raw + FAT_SLICE + 0x0c, type);
}

/** The slices belong to the opened buffer, not to the current file or its extractor. */
bool test_xtr_with_other_current_file(void) {
	RzBin *bin = rz_bin_new();
	ut8 *raw = malloc(SEP64_SIZE);
	mu_assert_notnull(raw, "alloc");
	const struct {
		const char *name;
		const char *plugin;
		ut32 type; ///< type of the Mach-O file, 0 for a SEP file
		ut64 kernel; ///< address of the kernel of the SEP file
	} files[] = {
		{ "fat 1", "xtr.fatmach0", MH_EXECUTE, 0 },
		{ "sep 1", "xtr.sep64", 0, SEP64_KERNEL },
		{ "fat 2", "xtr.fatmach0", MH_DYLIB, 0 },
		{ "sep 2", "xtr.sep64", 0, SEP64_INIT },
	};
	RzBinFile current = { 0 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(files); i++) {
		if (files[i].type) {
			init_fatmach0(raw, files[i].type);
		} else {
			init_sep64(raw);
			rz_write_le64(raw + SEP64_HEADER + 24, files[i].kernel);
		}
		RzBuffer *buf = rz_buf_new_with_bytes(raw, SEP64_SIZE);
		const int references = buf->refctr;
		// no current file for the first one, then always the same one
		bin->cur = i ? &current : NULL;
		const RzBinXtrPlugin *plugin = rz_bin_xtrplugin_get(bin, files[i].plugin);
		mu_assert_notnull(plugin, "plugin");
		mu_assert_true(plugin->check_buffer(buf), files[i].name);
		RzList *list = plugin->extractall_from_buffer(bin, buf);
		mu_assert_eq(rz_list_length(list), files[i].type ? 1 : 4, files[i].name);
		RzBinXtrData *data = rz_list_get_n(list, files[i].type ? 0 : 1);
		mu_assert_eq(data->offset, files[i].type ? FAT_SLICE : files[i].kernel, "offset");
		if (files[i].type) {
			mu_assert_streq(data->metadata->type, files[i].type == MH_DYLIB ? "Dynamically bound shared library" : "Executable file", "type");
		}
		RzBinXtrData *single = plugin->extract_from_buffer(bin, buf, files[i].type ? 0 : 1);
		mu_assert_notnull(single, "single slice");
		mu_assert_eq(single->offset, data->offset, "offset of the single slice");
		mu_assert_streq(single->metadata->type, data->metadata->type, "type of the single slice");
		rz_bin_xtrdata_free(single);
		rz_list_free(list);
		mu_assert_eq(buf->refctr, references, "references to the buffer");
		rz_buf_free(buf);
	}
	bin->cur = NULL;
	free(raw);
	rz_bin_free(bin);
	mu_end;
}

bool all_tests() {
	srand(time(0));
#if !RZ_SYS_ENDIAN
	mu_run_test(test_dyld_chained_ptr_arm64e_rebase_read);
	mu_run_test(test_dyld_chained_ptr_arm64e_bind_read);
	mu_run_test(test_dyld_chained_ptr_arm64e_auth_rebase_read);
	mu_run_test(test_dyld_chained_ptr_arm64e_auth_bind_read);
	mu_run_test(test_dyld_chained_ptr_64_rebase_read);
	mu_run_test(test_dyld_chained_ptr_64_bind_read);
	mu_run_test(test_dyld_chained_ptr_arm64e_cache_rebase_read);
	mu_run_test(test_dyld_chained_ptr_arm64e_cache_auth_rebase_read);
	mu_run_test(test_dyld_chained_ptr_arm64e_bind24_read);
	mu_run_test(test_dyld_chained_ptr_arm64e_auth_bind24_read);
	mu_run_test(test_dyld_chained_ptr_32_rebase_read);
	mu_run_test(test_dyld_chained_ptr_32_bind_read);
	mu_run_test(test_dyld_chained_import_read);
	mu_run_test(test_dyld_chained_import_addend_read);
	mu_run_test(test_dyld_chained_import_addend64_read);
#endif
	mu_run_test(test_dyldcache_slide_info_bounds);
	mu_run_test(test_dyldcache_rebase_v1_v2_v3_bounds);
	mu_run_test(test_mach0_threaded_apply_before_set_segment);
	mu_run_test(test_mach0_bind_uleb_times_wraparound);
	mu_run_test(test_dyldcache_multi_header_maps_bounds);
	mu_run_test(test_mach0_walk_exports_bounds_and_dag);
	mu_run_test(test_mach0_relocs_far_apart);
	mu_run_test(test_xnu_kernelcache_detection_bad_cmdsize);
	mu_run_test(test_mach0_section_names_without_nul);
	mu_run_test(test_mach0_section_perm_at_end_of_address_space);
	mu_run_test(test_mach0_mode_of_arm_constructors);
	mu_run_test(test_mach0_ptr_auth_of_arm64e);
	mu_run_test(test_mach0_symbol_after_import_without_stub);
	mu_run_test(test_mach0_chained_fixups_shared_chain);
	mu_run_test(test_mach0_chained_fixup_address);
	mu_run_test(test_mach0_buffer_with_short_reads);
	mu_run_test(test_mach0_callbacks_without_object);
	mu_run_test(test_mach0_create);
	mu_run_test(test_fatmach0_slice_without_header);
	mu_run_test(test_sep64_slices);
	mu_run_test(test_sep64_malformed);
	mu_run_test(test_xtr_with_other_current_file);
	return tests_passed != tests_run;
}

mu_main(all_tests)
