// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_search.h>
#include <rz_util.h>
#include <rz_crypto/rz_aes.h>
#include <rz_io.h>
#include "../../librz/search/search_internal.h"
#include "minunit.h"

#define SLOW_BUF_SIZE  0x40000
#define PATTERN_PERIOD 0x1000
#define SLOW_N_HITS    (SLOW_BUF_SIZE / PATTERN_PERIOD)
// makes the search last about 640 ms, much longer than the cancel check interval
#define SLOW_READ_USEC_PER_KIB 2500

typedef struct {
	ut64 offset;
} SlowBufCtx;

static bool slow_buf_init(RzBuffer *b, const void *user) {
	b->priv = (void *)user;
	return true;
}

static st64 slow_buf_seek(RzBuffer *b, st64 addr, int whence) {
	SlowBufCtx *ctx = b->priv;
	ctx->offset = rz_seek_offset(ctx->offset, SLOW_BUF_SIZE, addr, whence);
	return ctx->offset;
}

static ut64 slow_buf_get_size(RzBuffer *b) {
	return SLOW_BUF_SIZE;
}

static st64 slow_buf_read(RzBuffer *b, ut8 *buf, ut64 len) {
	SlowBufCtx *ctx = b->priv;
	ut64 size = ctx->offset < SLOW_BUF_SIZE ? RZ_MIN(len, SLOW_BUF_SIZE - ctx->offset) : 0;
	rz_sys_usleep(SLOW_READ_USEC_PER_KIB * (size / 1024));
	for (ut64 i = 0; i < size; i++) {
		buf[i] = (ctx->offset + i) % PATTERN_PERIOD ? 0 : 'R';
	}
	ctx->offset += size;
	return size;
}

static const RzBufferMethods slow_buf_methods = {
	.init = slow_buf_init,
	.read = slow_buf_read,
	.get_size = slow_buf_get_size,
	.seek = slow_buf_seek,
};

static RzList /*<RzSearchHit *>*/ *slow_search(RzInterrupt *intr) {
	SlowBufCtx buf_ctx = { 0 };
	RzBuffer *buf = rz_buf_new_with_methods(&slow_buf_methods, &buf_ctx, RZ_BUFFER_CUSTOM);
	RzSearchOpt *opt = rz_search_opt_new();
	RzSearchCollection *col = rz_search_collection_bytes();
	RzList *hits = NULL;
	if (buf && opt && col &&
		rz_search_opt_set_find_options(opt, rz_search_find_opt_new()) &&
		rz_search_opt_get_find_options(opt) &&
		rz_search_opt_set_max_threads(opt, 1) &&
		rz_search_opt_set_chunk_size(opt, 1) &&
		rz_search_opt_set_show_progress(opt, RZ_SEARCH_PROGRESS_DISABLED) &&
		rz_search_opt_set_interrupt(opt, intr) &&
		rz_search_collection_bytes_add(col, "R", (const ut8 *)"R", (const ut8 *)"\xff", 1)) {
		hits = rz_search_on_buffer(opt, col, buf, NULL);
	}
	rz_search_collection_free(col);
	rz_search_opt_free(opt);
	rz_buf_free(buf);
	return hits;
}

static bool test_search_not_interrupted(void) {
	RzInterrupt *intr = rz_interrupt_new();
	mu_assert_notnull(intr, "interrupt");
	RzList *hits = slow_search(intr);
	rz_interrupt_free(intr);
	mu_assert_notnull(hits, "search failed");
	size_t n_hits = rz_list_length(hits);
	rz_list_free(hits);
	mu_assert_eq(n_hits, SLOW_N_HITS, "hits");
	mu_end;
}

static bool test_search_interrupted(void) {
	RzInterrupt *intr = rz_interrupt_new();
	mu_assert_notnull(intr, "interrupt");
	rz_interrupt_raise(intr);
	RzList *hits = slow_search(intr);
	rz_interrupt_free(intr);
	mu_assert_notnull(hits, "search failed");
	size_t n_hits = rz_list_length(hits);
	rz_list_free(hits);
	mu_assert_true(n_hits < SLOW_N_HITS, "search stops when interrupted");
	mu_end;
}

static RzList /*<RzSearchHit *>*/ *run_crypto_search(const ut8 *data, size_t len, RzSearchCollectionCryptographicType type, bool overlap) {
	RzBuffer *buf = rz_buf_new_with_bytes(data, len);
	RzSearchOpt *opt = rz_search_opt_new();
	RzSearchFindOpt *fopt = rz_search_find_opt_new();
	RzSearchCollection *col = rz_search_collection_cryptographic();
	RzList /*<RzSearchHit *>*/ *hits = NULL;
	if (buf && opt && fopt && col &&
		rz_search_find_opt_set_overlap_match(fopt, overlap) &&
		rz_search_opt_set_find_options(opt, fopt) &&
		rz_search_opt_set_max_threads(opt, 1) &&
		rz_search_opt_set_show_progress(opt, RZ_SEARCH_PROGRESS_DISABLED) &&
		rz_search_collection_cryptographic_add(col, type) &&
		rz_search_opt_set_chunk_size(opt, rz_search_cryptographic_get_element_size(col))) {
		hits = rz_search_on_buffer(opt, col, buf, NULL);
	}
	rz_search_collection_free(col);
	rz_search_opt_free(opt);
	rz_buf_free(buf);
	return hits;
}

static bool test_search_crypto_constants_api(void) {
	RzSearchCollectionCryptographicType type = RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_ENUM_SIZE;
	mu_assert_true(rz_search_collection_cryptographic_name_to_type("constants", &type), "resolve constants");
	mu_assert_eq(type, RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_CONSTANTS, "constants enum value");

	RzSearchCollection *col = rz_search_collection_cryptographic();
	mu_assert_notnull(col, "alloc crypto collection");
	mu_assert_true(rz_search_collection_cryptographic_add(col, RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_AES_128), "add aes128");
	mu_assert_true(rz_search_collection_cryptographic_add(col, RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_AES_128), "duplicate add aes128");
	mu_assert_true(rz_search_collection_cryptographic_add(col, RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_CONSTANTS), "add constants");
	mu_assert_true(rz_search_collection_cryptographic_add(col, RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_CONSTANTS), "duplicate add constants");
	mu_assert_true(rz_search_collection_cryptographic_add(col, RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_ALL), "add all includes constants");
	rz_search_collection_free(col);

	// Buffer shorter than min_len returns 0 hits
	const ut8 tiny[2] = { 0x63, 0x7c };
	RzList /*<RzSearchHit *>*/ *hits = run_crypto_search(tiny, sizeof(tiny), RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_CONSTANTS, false);
	mu_assert_notnull(hits, "tiny buffer search");
	mu_assert_eq(rz_list_length(hits), 0, "tiny buffer has no hits");
	rz_list_free(hits);

	// Longest-match-first: 20-byte SHA-1 H0 wins over 16-byte MD5 H0;
	// 16-byte MD5 H0 followed by non-SHA1 bytes matches md5_h0_le.
	ut8 hash_buf[64] = { 0 };
	const ut8 sha1_iv[20] = {
		0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
		0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
		0xf0, 0xe1, 0xd2, 0xc3
	};
	memcpy(hash_buf, sha1_iv, sizeof(sha1_iv));
	memcpy(hash_buf + 32, sha1_iv, 16);
	hits = run_crypto_search(hash_buf, sizeof(hash_buf), RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_CONSTANTS, false);
	mu_assert_notnull(hits, "hash iv search");
	mu_assert_eq(rz_list_length(hits), 2, "two hash iv hits");
	RzSearchHit *h0 = rz_list_get_n(hits, 0);
	RzSearchHit *h1 = rz_list_get_n(hits, 1);
	mu_assert_eq(h0->address, 0, "sha1_h0 offset");
	mu_assert_eq(h0->size, 20, "sha1_h0 size");
	mu_assert_streq_free(rz_search_hit_detail_as_string(h0), "sha1_h0_le", "sha1_h0_le wins over md5_h0_le");
	mu_assert_eq(h1->address, 32, "md5_h0 offset");
	mu_assert_eq(h1->size, 16, "md5_h0 size");
	mu_assert_streq_free(rz_search_hit_detail_as_string(h1), "md5_h0_le", "md5_h0_le matches standalone");
	rz_list_free(hits);

	// MurmurHash3_x86_32 companion window: match when c2 within 256B, reject when alone or too far
	ut8 mmh_buf[320] = { 0 };
	const ut8 mmh_c1[4] = { 0x51, 0x2d, 0x9e, 0xcc };
	const ut8 mmh_c2[4] = { 0x93, 0x35, 0x87, 0x1b };
	// Lone c1 at 0x00 with c2 beyond 256-byte window at 0x110 -> no match
	memcpy(mmh_buf + 0x00, mmh_c1, 4);
	memcpy(mmh_buf + 0x110, mmh_c2, 4);
	// Trailing c1 at end of buffer (no room for companion) -> no match
	memcpy(mmh_buf + sizeof(mmh_buf) - 4, mmh_c1, 4);
	hits = run_crypto_search(mmh_buf, sizeof(mmh_buf), RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_CONSTANTS, false);
	mu_assert_notnull(hits, "murmur3 negative search");
	mu_assert_eq(rz_list_length(hits), 0, "lone/out-of-window murmur3 c1 rejected");
	rz_list_free(hits);

	// Place c2 within window (+20 bytes) and also test RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_ALL + overlap
	memcpy(mmh_buf + 0x14, mmh_c2, 4);
	hits = run_crypto_search(mmh_buf, sizeof(mmh_buf), RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_ALL, true);
	mu_assert_notnull(hits, "murmur3 positive ALL search");
	mu_assert_eq(rz_list_length(hits), 1, "paired murmur3_x86_32 matched");
	RzSearchHit *mh = rz_list_get_n(hits, 0);
	mu_assert_eq(mh->address, 0, "murmur3 hit offset");
	mu_assert_streq_free(rz_search_hit_detail_as_string(mh), "murmur3_x86_32_le", "murmur3_x86_32_le detail");
	rz_list_free(hits);

	// Paired malware constants (TEA/XTEA, RC5/RC6, FNV-1a 32-bit, inline ChaCha20) and BLAKE3 perm
	ut8 mal_buf[256] = { 0 };
	const ut8 tea_delta[4] = { 0xb9, 0x79, 0x37, 0x9e };
	const ut8 tea_sum[4] = { 0x20, 0x37, 0xef, 0xc6 };
	const ut8 rc5_p32[4] = { 0x63, 0x51, 0xe1, 0xb7 };
	const ut8 fnv_basis[4] = { 0xc5, 0x9d, 0x1c, 0x81 };
	const ut8 fnv_prime[4] = { 0x93, 0x01, 0x00, 0x01 };
	const ut8 blake3_perm[16] = { 2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8 };
	memcpy(mal_buf + 0x00, tea_delta, 4);
	memcpy(mal_buf + 0x10, tea_sum, 4);
	memcpy(mal_buf + 0x20, rc5_p32, 4);
	memcpy(mal_buf + 0x30, tea_delta, 4);
	memcpy(mal_buf + 0x40, fnv_basis, 4);
	memcpy(mal_buf + 0x50, fnv_prime, 4);
	memcpy(mal_buf + 0x60, "expa", 4);
	memcpy(mal_buf + 0x68, "nd 3", 4);
	memcpy(mal_buf + 0x80, blake3_perm, 16);
	hits = run_crypto_search(mal_buf, sizeof(mal_buf), RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_CONSTANTS, false);
	mu_assert_notnull(hits, "malware constants search");
	mu_assert_eq(rz_list_length(hits), 5, "five malware constant hits");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 0)), "tea_xtea_le", "tea_xtea_le");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 1)), "rc5_rc6_32_le", "rc5_rc6_32_le");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 2)), "fnv1a_32_le", "fnv1a_32_le");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 3)), "chacha20_sigma_inline", "chacha20_sigma_inline");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 4)), "blake3_msg_perm", "blake3_msg_perm");
	rz_list_free(hits);
	mu_end;
}

static bool test_search_crypto_constants_extended(void) {
	// 3GPP baseband, NIST LWC Ascon, Korean/Japanese ciphers, DES S1, and CRC-16 tables
	ut8 ext_buf[768] = { 0 };
	const ut8 zuc_s0[64] = {
		0x3e, 0x72, 0x5b, 0x47, 0xca, 0xe0, 0x00, 0x33,
		0x04, 0xd1, 0x54, 0x98, 0x09, 0xb9, 0x6d, 0xcb,
		0x7b, 0x1b, 0xf9, 0x32, 0xaf, 0x9d, 0x6a, 0xa5,
		0xb8, 0x2d, 0xfc, 0x1d, 0x08, 0x53, 0x03, 0x90,
		0x4d, 0x4e, 0x84, 0x99, 0xe4, 0xce, 0xd9, 0x91,
		0xdd, 0xb6, 0x85, 0x48, 0x8b, 0x29, 0x6e, 0xac,
		0xcd, 0xc1, 0xf8, 0x1e, 0x73, 0x43, 0x69, 0xc6,
		0xb5, 0xbd, 0xfd, 0x39, 0x63, 0x20, 0xd4, 0x38
	};
	const ut8 snow3g_sq[64] = {
		0x25, 0x24, 0x73, 0x67, 0xd7, 0xae, 0x5c, 0x30,
		0xa4, 0xee, 0x6e, 0xcb, 0x7d, 0xb5, 0x82, 0xdb,
		0xe4, 0x8e, 0x48, 0x49, 0x4f, 0x5d, 0x6a, 0x78,
		0x70, 0x88, 0xe8, 0x5f, 0x5e, 0x84, 0x65, 0xe2,
		0xd8, 0xe9, 0xcc, 0xed, 0x40, 0x2f, 0x11, 0x28,
		0x57, 0xd2, 0xac, 0xe3, 0x4a, 0x15, 0x1b, 0xb9,
		0xb2, 0x80, 0x85, 0xa6, 0x2e, 0x02, 0x47, 0x29,
		0x07, 0x4b, 0x0e, 0xc1, 0x51, 0xaa, 0x89, 0xd4
	};
	const ut8 kasumi_s7[64] = {
		0x36, 0x32, 0x3e, 0x38, 0x16, 0x22, 0x5e, 0x60,
		0x26, 0x06, 0x3f, 0x5d, 0x02, 0x12, 0x7b, 0x21,
		0x37, 0x71, 0x27, 0x72, 0x15, 0x43, 0x41, 0x0c,
		0x2f, 0x49, 0x2e, 0x1b, 0x19, 0x6f, 0x7c, 0x51,
		0x35, 0x09, 0x79, 0x4f, 0x34, 0x3c, 0x3a, 0x30,
		0x65, 0x7f, 0x28, 0x78, 0x68, 0x46, 0x47, 0x2b,
		0x14, 0x7a, 0x48, 0x3d, 0x17, 0x6d, 0x0d, 0x64,
		0x4d, 0x01, 0x10, 0x07, 0x52, 0x0a, 0x69, 0x62
	};
	const ut8 ascon_rc[12] = {
		0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87,
		0x78, 0x69, 0x5a, 0x4b
	};
	const ut8 lea_delta_le[32] = {
		0xdb, 0xe9, 0xef, 0xc3, 0x02, 0x6b, 0x62, 0x44,
		0x8a, 0x7c, 0xe2, 0x79, 0xec, 0x30, 0xdf, 0x78,
		0x9e, 0xa4, 0x5e, 0x71, 0x0a, 0xda, 0x85, 0xc7,
		0x2a, 0xf2, 0x4e, 0xe0, 0x57, 0x09, 0xc4, 0xe5
	};
	const ut8 aria_c2_be[16] = {
		0x6d, 0xb1, 0x4a, 0xcc, 0x9e, 0x21, 0xc8, 0x20,
		0xff, 0x28, 0xb1, 0xd5, 0xef, 0x5d, 0xe2, 0xb0
	};
	const ut8 des_s1[16] = {
		0x0e, 0x04, 0x0d, 0x01, 0x02, 0x0f, 0x0b, 0x08,
		0x03, 0x0a, 0x06, 0x0c, 0x05, 0x09, 0x00, 0x07
	};
	const ut8 crc16_xmodem_le[16] = {
		0x00, 0x00, 0x21, 0x10, 0x42, 0x20, 0x63, 0x30,
		0x84, 0x40, 0xa5, 0x50, 0xc6, 0x60, 0xe7, 0x70
	};
	const ut8 crc16_arc_le[16] = {
		0x00, 0x00, 0xc1, 0xc0, 0x81, 0xc1, 0x40, 0x01,
		0x01, 0xc3, 0xc0, 0x03, 0x80, 0x02, 0x41, 0xc2
	};
	memcpy(ext_buf + 0x000, zuc_s0, sizeof(zuc_s0));
	memcpy(ext_buf + 0x050, snow3g_sq, sizeof(snow3g_sq));
	memcpy(ext_buf + 0x0a0, kasumi_s7, sizeof(kasumi_s7));
	memcpy(ext_buf + 0x100, ascon_rc, sizeof(ascon_rc));
	memcpy(ext_buf + 0x120, lea_delta_le, sizeof(lea_delta_le));
	memcpy(ext_buf + 0x150, aria_c2_be, sizeof(aria_c2_be));
	memcpy(ext_buf + 0x170, des_s1, sizeof(des_s1));
	memcpy(ext_buf + 0x190, crc16_xmodem_le, sizeof(crc16_xmodem_le));
	memcpy(ext_buf + 0x1b0, crc16_arc_le, sizeof(crc16_arc_le));

	RzList /*<RzSearchHit *>*/ *hits = run_crypto_search(ext_buf, sizeof(ext_buf), RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_CONSTANTS, false);
	mu_assert_notnull(hits, "extended constants search");
	mu_assert_eq(rz_list_length(hits), 9, "nine extended constant hits");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 0)), "zuc_s0", "zuc_s0");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 1)), "snow3g_sq", "snow3g_sq");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 2)), "kasumi_s7", "kasumi_s7");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 3)), "ascon_rc", "ascon_rc");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 4)), "lea_delta_le", "lea_delta_le");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 5)), "aria_c2_be", "aria_c2_be");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 6)), "des_s1", "des_s1");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 7)), "crc16_ccitt_xmodem_le", "crc16_ccitt_xmodem_le");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 8)), "crc16_arc_le", "crc16_arc_le");
	rz_list_free(hits);

	// Companion-gated pairs: A5/1 (R1 + R3) and ML-DSA (q + QINV in either order)
	ut8 pair_buf[512] = { 0 };
	const ut8 a51_r1[4] = { 0x00, 0x20, 0x07, 0x00 };
	const ut8 a51_r3[4] = { 0x80, 0x00, 0x70, 0x00 };
	const ut8 mldsa_q[4] = { 0x01, 0xe0, 0x7f, 0x00 };
	const ut8 mldsa_qinv[4] = { 0x01, 0x20, 0x80, 0x03 };
	// Lone constants must be rejected
	memcpy(pair_buf + 0x00, a51_r1, 4);
	memcpy(pair_buf + 0x40, mldsa_q, 4);
	hits = run_crypto_search(pair_buf, sizeof(pair_buf), RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_CONSTANTS, false);
	mu_assert_notnull(hits, "lone pair constants search");
	mu_assert_eq(rz_list_length(hits), 0, "lone A5/1 R1 and ML-DSA q rejected");
	rz_list_free(hits);

	// Paired within window (test both q->qinv and qinv->q orders)
	memset(pair_buf, 0, sizeof(pair_buf));
	memcpy(pair_buf + 0x00, a51_r1, 4);
	memcpy(pair_buf + 0x10, a51_r3, 4);
	memcpy(pair_buf + 0x40, mldsa_q, 4);
	memcpy(pair_buf + 0x50, mldsa_qinv, 4);
	memcpy(pair_buf + 0x180, mldsa_qinv, 4);
	memcpy(pair_buf + 0x190, mldsa_q, 4);
	hits = run_crypto_search(pair_buf, sizeof(pair_buf), RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_CONSTANTS, false);
	mu_assert_notnull(hits, "paired A5/1 and ML-DSA search");
	mu_assert_eq(rz_list_length(hits), 3, "A5/1 and both ML-DSA orders matched");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 0)), "a51_taps_le", "a51_taps_le");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 1)), "mldsa_mont_le", "mldsa_mont_le q->qinv");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 2)), "mldsa_mont_le", "mldsa_mont_le qinv->q");
	rz_list_free(hits);

	// 16-bit DSP word-widened byte tables (LE & BE), while word-oriented tables are not widened
	ut8 dsp_buf[512] = { 0 };
	const ut8 aes_prefix[32] = {
		0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
		0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
		0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
		0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0
	};
	const ut8 bf_p_prefix[32] = {
		0x88, 0x6a, 0x3f, 0x24, 0xd3, 0x08, 0xa3, 0x85,
		0x2e, 0x8a, 0x19, 0x13, 0x44, 0x73, 0x70, 0x03,
		0x22, 0x38, 0x09, 0xa4, 0xd0, 0x31, 0x9f, 0x29,
		0x98, 0xfa, 0x2e, 0x08, 0x89, 0x6c, 0x4e, 0xec
	};
	for (size_t i = 0; i < 32; i++) {
		dsp_buf[0x20 + 2 * i] = aes_prefix[i]; // w16le
		dsp_buf[0x80 + 2 * i + 1] = aes_prefix[i]; // w16be
		dsp_buf[0x120 + 2 * i] = bf_p_prefix[i]; // 32-bit word table: must NOT match widened
	}
	for (size_t i = 0; i < sizeof(ascon_rc); i++) {
		dsp_buf[0x190 + 2 * i] = ascon_rc[i]; // w16le
	}
	hits = run_crypto_search(dsp_buf, sizeof(dsp_buf), RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_CONSTANTS, false);
	mu_assert_notnull(hits, "dsp widened constants search");
	mu_assert_eq(rz_list_length(hits), 3, "three widened DSP constant hits");
	RzSearchHit *w0 = rz_list_get_n(hits, 0);
	RzSearchHit *w1 = rz_list_get_n(hits, 1);
	RzSearchHit *w2 = rz_list_get_n(hits, 2);
	mu_assert_eq(w0->address, 0x20, "aes_sbox_w16le offset");
	mu_assert_eq(w0->size, 64, "aes_sbox_w16le size");
	mu_assert_streq_free(rz_search_hit_detail_as_string(w0), "aes_sbox_w16le", "aes_sbox_w16le");
	mu_assert_eq(w1->address, 0x80, "aes_sbox_w16be offset");
	mu_assert_eq(w1->size, 64, "aes_sbox_w16be size");
	mu_assert_streq_free(rz_search_hit_detail_as_string(w1), "aes_sbox_w16be", "aes_sbox_w16be");
	mu_assert_eq(w2->address, 0x190, "ascon_rc_w16le offset");
	mu_assert_eq(w2->size, 24, "ascon_rc_w16le size");
	mu_assert_streq_free(rz_search_hit_detail_as_string(w2), "ascon_rc_w16le", "ascon_rc_w16le");
	rz_list_free(hits);

	// Zero false positives on 64 KiB pseudo-random data
	ut8 *rand_buf = malloc(65536);
	mu_assert_notnull(rand_buf, "alloc rand_buf");
	ut32 seed = 0x12345678;
	for (size_t i = 0; i < 65536; i++) {
		seed = seed * 1664525u + 1013904223u;
		rand_buf[i] = (ut8)(seed >> 24);
	}
	hits = run_crypto_search(rand_buf, 65536, RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_CONSTANTS, false);
	mu_assert_notnull(hits, "random buffer search");
	mu_assert_eq(rz_list_length(hits), 0, "no false positives on 64 KiB random data");
	rz_list_free(hits);
	free(rand_buf);
	mu_end;
}

static bool test_search_regexp_keyword_str(void) {
	RzSearch *s = rz_search_new(RZ_SEARCH_REGEXP);
	mu_assert_notnull(s, "search");
	// Keywords made by rz_search_keyword_new_str() are used as regex patterns.
	RzSearchKeyword *kw = rz_search_keyword_new_str("l+o", NULL, NULL, 0);
	mu_assert_notnull(kw, "keyword");
	mu_assert_eq(kw->bin_keyword[kw->keyword_length], 0, "keyword is NUL-terminated");
	rz_search_kw_add(s, kw);
	const ut8 buf[] = "hello world";
	int hits = rz_search_regexp_update(s, 0, buf, sizeof(buf) - 1);
	mu_assert_eq(hits, 1, "one regexp hit");
	rz_search_free(s);
	mu_end;
}

static bool test_search_crypto_element_size(void) {
	RzSearchCollection *bcol = rz_search_collection_bytes();
	mu_assert_notnull(bcol, "alloc bytes collection");
	mu_assert_eq(rz_search_cryptographic_get_element_size(bcol), 0, "non-crypto collection returns 0");
	rz_search_collection_free(bcol);

	RzSearchCollection *col = rz_search_collection_cryptographic();
	mu_assert_notnull(col, "alloc crypto collection");
	mu_assert_eq(rz_search_cryptographic_get_element_size(col), 0, "empty crypto collection returns 0");
	rz_search_collection_free(col);

	static const struct {
		RzSearchCollectionCryptographicType type;
		ut64 expected;
	} cases[] = {
		{ RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_AES_128, 24 },
		{ RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_AES_192, 32 },
		{ RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_AES_256, 40 },
		{ RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_SM4_BE, 24 },
		{ RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_SM4_LE, 24 },
		{ RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_CONSTANTS, 256 },
		{ RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_ECC, 0x800 },
		{ RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_RSA, 0x4000 },
		{ RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_PKCS8_PRIVKEY, 0x4000 },
		{ RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_X509, 0x4000 },
		{ RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_ALL, 0x4000 },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		col = rz_search_collection_cryptographic();
		mu_assert_notnull(col, "alloc single crypto collection");
		mu_assert_true(rz_search_collection_cryptographic_add(col, cases[i].type), "add crypto method");
		mu_assert_eq(rz_search_cryptographic_get_element_size(col), cases[i].expected, "single method element size");
		rz_search_collection_free(col);
	}

	col = rz_search_collection_cryptographic();
	mu_assert_notnull(col, "alloc combined crypto collection");
	mu_assert_true(rz_search_collection_cryptographic_add(col, RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_AES_128), "add aes128");
	mu_assert_eq(rz_search_cryptographic_get_element_size(col), 24, "aes128 size");
	mu_assert_true(rz_search_collection_cryptographic_add(col, RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_AES_256), "add aes256");
	mu_assert_eq(rz_search_cryptographic_get_element_size(col), 40, "aes256 raises max size");
	mu_assert_true(rz_search_collection_cryptographic_add(col, RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_CONSTANTS), "add constants");
	mu_assert_eq(rz_search_cryptographic_get_element_size(col), 256, "constants raises max size");
	mu_assert_true(rz_search_collection_cryptographic_add(col, RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_ECC), "add ecc");
	mu_assert_eq(rz_search_cryptographic_get_element_size(col), 0x800, "ecc raises max size");
	mu_assert_true(rz_search_collection_cryptographic_add(col, RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_RSA), "add rsa");
	mu_assert_eq(rz_search_cryptographic_get_element_size(col), 0x4000, "rsa raises max size");
	mu_assert_true(rz_search_collection_cryptographic_add(col, RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_AES_192), "add aes192");
	mu_assert_eq(rz_search_cryptographic_get_element_size(col), 0x4000, "smaller method does not shrink max size");
	rz_search_collection_free(col);
	mu_end;
}

static bool test_search_crypto_chunk_boundary(void) {
	// AES-128 expanded key (FIPS-197 Appendix A.1) crossing 0x1000 and 0x2000 chunk boundaries
	const ut8 aes128_exp[24] = {
		0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
		0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
		0xa0, 0xfa, 0xfe, 0x17, 0x88, 0x54, 0x2c, 0xb1
	};
	ut8 *aes_buf = calloc(1, 0x3000);
	if (!aes_buf) {
		mu_fail("alloc aes_buf");
		return false;
	}
	memcpy(aes_buf + 0x0ff0, aes128_exp, sizeof(aes128_exp));
	memcpy(aes_buf + 0x1fff, aes128_exp, sizeof(aes128_exp));
	RzList /*<RzSearchHit *>*/ *hits = run_crypto_search(aes_buf, 0x3000, RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_AES_128, false);
	free(aes_buf);
	mu_assert_notnull(hits, "aes boundary search");
	mu_assert_eq(rz_list_length(hits), 2, "both boundary-crossing aes128 keys found");
	RzSearchHit *h0 = rz_list_get_n(hits, 0);
	RzSearchHit *h1 = rz_list_get_n(hits, 1);
	mu_assert_eq(h0->address, 0x0ff0, "aes128 hit crossing 0x1000");
	mu_assert_eq(h0->size, 16, "aes128 hit size");
	mu_assert_eq(h1->address, 0x1fff, "aes128 hit starting 1 byte before 0x2000");
	mu_assert_eq(h1->size, 16, "aes128 second hit size");
	rz_list_free(hits);

	// Constants crossing 0x4000 and 0x8000 chunk boundaries (chunk_size = 0x4000, element_size = 256)
	ut8 *const_buf = calloc(1, 0x9000);
	if (!const_buf) {
		mu_fail("alloc const_buf");
		return false;
	}
	const ut8 mmh_c1[4] = { 0x51, 0x2d, 0x9e, 0xcc };
	const ut8 mmh_c2[4] = { 0x93, 0x35, 0x87, 0x1b };
	const ut8 sha1_iv[20] = {
		0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
		0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
		0xf0, 0xe1, 0xd2, 0xc3
	};
	memcpy(const_buf + 0x3ff0, RZ_AES_SBOX, sizeof(RZ_AES_SBOX));
	memcpy(const_buf + 0x7ff0, mmh_c1, sizeof(mmh_c1));
	memcpy(const_buf + 0x8020, mmh_c2, sizeof(mmh_c2));
	// Inside chunk 1 overlap tail [0x8000, 0x80ff) and chunk 2 start -> must deduplicate to 1 hit
	memcpy(const_buf + 0x8040, sha1_iv, sizeof(sha1_iv));
	hits = run_crypto_search(const_buf, 0x9000, RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_CONSTANTS, false);
	free(const_buf);
	mu_assert_notnull(hits, "constants boundary search");
	mu_assert_eq(rz_list_length(hits), 3, "three constants hits without overlap duplicates");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 0))->address, 0x3ff0, "aes_sbox crossing 0x4000");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 0)), "aes_sbox", "aes_sbox detail");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 1))->address, 0x7ff0, "murmur3 companion crossing 0x8000");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 1)), "murmur3_x86_32_le", "murmur3 detail");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 2))->address, 0x8040, "sha1_h0 in overlap tail");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 2)), "sha1_h0_le", "sha1_h0_le detail");
	rz_list_free(hits);

	// RSA DER crossing 0x1000 and 0x100000 (chunk_size = 0x100000, element_size = 0x4000)
	const ut8 rsa_small_hdr[6] = { 0x30, 0x62, 0x02, 0x01, 0x00, 0x02 };
	const ut8 rsa_med_hdr[8] = { 0x30, 0x82, 0x01, 0x28, 0x02, 0x01, 0x00, 0x02 };
	ut8 *rsa_buf = calloc(1, 0x105000);
	if (!rsa_buf) {
		mu_fail("alloc rsa_buf");
		return false;
	}
	memcpy(rsa_buf + 0x0fe0, rsa_small_hdr, sizeof(rsa_small_hdr));
	memcpy(rsa_buf + 0x0fff80, rsa_med_hdr, sizeof(rsa_med_hdr));
	// Inside chunk 0 overlap tail [0x100000, 0x103fff) and chunk 1 start -> must deduplicate to 1 hit
	memcpy(rsa_buf + 0x100200, rsa_small_hdr, sizeof(rsa_small_hdr));
	hits = run_crypto_search(rsa_buf, 0x105000, RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_RSA, false);
	free(rsa_buf);
	mu_assert_notnull(hits, "rsa boundary search");
	mu_assert_eq(rz_list_length(hits), 3, "three rsa hits without overlap duplicates");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 0))->address, 0x0fe0, "small rsa crossing 0x1000");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 0))->size, 100, "small rsa size");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 1))->address, 0x0fff80, "rsa crossing 0x100000 chunk boundary");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 1))->size, 300, "med rsa size");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 2))->address, 0x100200, "rsa in overlap tail");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 2))->size, 100, "overlap tail rsa size");
	rz_list_free(hits);

	// Caller-configured larger element_size (e.g. search.chunk=0x6000) must not be shrunk
	const ut8 rsa_large_hdr[8] = { 0x30, 0x82, 0x4f, 0xfc, 0x02, 0x01, 0x00, 0x02 };
	ut8 *large_buf = calloc(1, 0x188000);
	if (!large_buf) {
		mu_fail("alloc large_buf");
		return false;
	}
	memcpy(large_buf + 0x17e000, rsa_large_hdr, sizeof(rsa_large_hdr));
	RzBuffer *buf = rz_buf_new_with_bytes(large_buf, 0x188000);
	free(large_buf);
	RzSearchOpt *opt = rz_search_opt_new();
	RzSearchFindOpt *fopt = rz_search_find_opt_new();
	RzSearchCollection *col = rz_search_collection_cryptographic();
	hits = NULL;
	if (buf && opt && fopt && col &&
		rz_search_opt_set_find_options(opt, fopt) &&
		rz_search_opt_set_max_threads(opt, 1) &&
		rz_search_opt_set_show_progress(opt, RZ_SEARCH_PROGRESS_DISABLED) &&
		rz_search_collection_cryptographic_add(col, RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_RSA) &&
		rz_search_opt_set_chunk_size(opt, 0x6000) &&
		rz_search_opt_set_chunk_size(opt, rz_search_cryptographic_get_element_size(col))) {
		hits = rz_search_on_buffer(opt, col, buf, NULL);
	}
	rz_search_collection_free(col);
	rz_search_opt_free(opt);
	rz_buf_free(buf);
	mu_assert_notnull(hits, "large rsa search with user search.chunk");
	mu_assert_eq(rz_list_length(hits), 1, "0x5000 rsa crossing 0x180000 boundary found");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 0))->address, 0x17e000, "large rsa offset");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 0))->size, 0x5000, "large rsa size");
	rz_list_free(hits);
	mu_end;
}

// See librz/search/odin/abi.odin.
static bool test_rz_search_layout(void) {
	mu_assert_eq(offsetof(RzSearchKeyword, keyword_length), 2 * sizeof(void *), "keyword_length");
	mu_assert_eq(offsetof(RzSearchKeyword, data), 2 * sizeof(void *) + 8, "data of keyword");
	mu_assert_eq(offsetof(RzSearchKeyword, count), 3 * sizeof(void *) + 8, "count");
	mu_assert_eq(offsetof(RzSearchKeyword, type), 3 * sizeof(void *) + 20, "type of keyword");
	mu_assert_eq(offsetof(RzSearchLegacyHit, addr), 8, "addr of legacy hit");
	mu_assert_eq(sizeof(RzSearchLegacyHit), 16, "size of RzSearchLegacyHit");
	mu_assert_eq(offsetof(RzSearch, string_max), 16, "string_max");
	mu_assert_eq(offsetof(RzSearchValueRange, width), sizeof(RzIntervalBoundedUt64), "width");
	mu_assert_eq(offsetof(RzSearchValueRange, big_endian), sizeof(RzIntervalBoundedUt64) + sizeof(void *), "big_endian");
	mu_assert_eq(offsetof(RzSearchHitDetail, string), 8, "string");
	mu_assert_eq(offsetof(RzSearchHitDetail, length), 16, "length of detail");
	mu_assert_eq(offsetof(RzSearchHit, address), 8, "address");
	mu_assert_eq(offsetof(RzSearchHit, size), 16, "size");
	mu_assert_eq(offsetof(RzSearchHit, detail), 16 + sizeof(void *), "detail");
	mu_assert_eq(offsetof(RzSearchInterval, n_hits), 16, "n_hits");
	mu_assert_eq(offsetof(RzSearchFindOpt, alignment), sizeof(void *), "alignment");
	mu_assert_eq(offsetof(RzSearchOpt, max_hits), sizeof(void *), "max_hits");
	mu_assert_eq(offsetof(RzSearchOpt, chunk_size), 2 * sizeof(void *), "chunk_size");
	mu_assert_eq(offsetof(RzSearchOpt, max_threads), 2 * sizeof(void *) + 16, "max_threads");
	mu_assert_eq(offsetof(RzSearchOpt, intr), 2 * sizeof(void *) + 24, "intr");
	mu_assert_eq(offsetof(RzSearchCollection, find), 2 * sizeof(void *), "find");
	mu_assert_eq(sizeof(RzSearchCollection), 5 * sizeof(void *), "size of RzSearchCollection");
	mu_assert_eq(sizeof(RzSearchBytesPattern), 5 * sizeof(void *), "size of RzSearchBytesPattern");
	mu_assert_eq(offsetof(RzIOMap, itv), 16, "itv of map");
	mu_assert_eq(offsetof(RzIOMap, name), 40, "name of map");
	mu_assert_eq(offsetof(RzIOMap, user), 40 + sizeof(void *), "user of map");
	if (sizeof(void *) == 8) {
		mu_assert_eq(offsetof(RzSearchKeyword, last), 48, "last");
		mu_assert_eq(sizeof(RzSearchKeyword), 56, "size of RzSearchKeyword");
		mu_assert_eq(offsetof(RzSearch, data), 24, "data of search");
		mu_assert_eq(offsetof(RzSearch, nhits), 48, "nhits");
		mu_assert_eq(offsetof(RzSearch, hits), 64, "hits");
		mu_assert_eq(offsetof(RzSearch, overlap), 80, "overlap");
		mu_assert_eq(offsetof(RzSearch, update), 96, "update");
		mu_assert_eq(offsetof(RzSearch, iob), 112, "iob");
		mu_assert_eq(offsetof(RzSearch, preludecnt), 112 + sizeof(RzIOBind), "preludecnt");
		mu_assert_eq(sizeof(RzSearch), 120 + sizeof(RzIOBind), "size of RzSearch");
		mu_assert_eq(sizeof(RzSearchValueRange), 40, "size of RzSearchValueRange");
		mu_assert_eq(sizeof(RzSearchHitDetail), 24, "size of RzSearchHitDetail");
		mu_assert_eq(sizeof(RzSearchHit), 32, "size of RzSearchHit");
		mu_assert_eq(sizeof(RzSearchInterval), 24, "size of RzSearchInterval");
		mu_assert_eq(sizeof(RzSearchFindOpt), 16, "size of RzSearchFindOpt");
		mu_assert_eq(sizeof(RzSearchOpt), 48, "size of RzSearchOpt");
		mu_assert_eq(sizeof(RzIOMap), 56, "size of RzIOMap");
	}
	mu_end;
}

static int append_hit(RzSearchKeyword *kw, void *user, ut64 where) {
	rz_strbuf_appendf(user, "%" PFMT64x ":%u ", where, kw->keyword_length);
	return 1;
}

static RzSearch *legacy_search(int mode, RzStrBuf *hits) {
	RzSearch *s = rz_search_new(mode);
	rz_strbuf_init(hits);
	rz_search_set_callback(s, append_hit, hits);
	return s;
}

// A keyword which is added after the first block needs more bytes of the previous block.
static bool test_search_longer_keyword_after_update(void) {
	const int modes[] = { RZ_SEARCH_KEYWORD, RZ_SEARCH_DELTAKEY };
	const ut8 blocks[] = "..ab....................."
			     "0123456789012345678901234567890123456789abcdefghij";
	const char *expected[] = { "2:2 41:2 19:44 ", "" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(modes); i++) {
		RzStrBuf hits;
		RzSearch *s = legacy_search(modes[i], &hits);
		rz_search_kw_add(s, rz_search_keyword_new_str("ab", NULL, NULL, 0));
		mu_assert_eq(rz_search_update(s, 0, blocks, 5), i == 0, "first block");
		rz_search_kw_add(s, rz_search_keyword_new_str("0123456789012345678901234567890123456789abcd", NULL, NULL, 0));
		mu_assert_eq(rz_search_update(s, 5, blocks + 5, 35), 0, "second block");
		rz_search_update(s, 40, blocks + 40, sizeof(blocks) - 41);
		mu_assert_streq(rz_strbuf_get(&hits), expected[i], "hits");
		rz_strbuf_fini(&hits);
		rz_search_free(s);
	}
	mu_end;
}

static bool test_search_adjacent_hits_of_blocks(void) {
	RzStrBuf hits;
	RzSearch *s = legacy_search(RZ_SEARCH_KEYWORD, &hits);
	rz_search_kw_add(s, rz_search_keyword_new_str("aa", NULL, NULL, 0));
	rz_search_update(s, 0x10, (const ut8 *)"aaa", 3);
	rz_search_update(s, 0x13, (const ut8 *)"aaa", 3);
	mu_assert_streq(rz_strbuf_get(&hits), "10:2 ", "no overlapping hit in the second block");
	rz_strbuf_fini(&hits);
	rz_search_free(s);
	mu_end;
}

// The end of the previous block, which is kept for the longest keyword, can have whole matches of a shorter one.
static bool test_search_overlap_in_previous_block(void) {
	const struct {
		int mode;
		const char *kw_short;
		const char *kw_long;
		const char *expected;
	} cases[] = {
		{ RZ_SEARCH_KEYWORD, "6161", "616161616162", "10:2 11:2 12:2 13:2 10:6 " },
		{ RZ_SEARCH_DELTAKEY, "0000", "0000000001", "10:2 11:2 12:2 10:5 " },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		RzStrBuf hits;
		RzSearch *s = legacy_search(cases[i].mode, &hits);
		s->overlap = true;
		s->contiguous = true;
		rz_search_kw_add(s, rz_search_keyword_new_hex(cases[i].kw_short, NULL, NULL));
		rz_search_kw_add(s, rz_search_keyword_new_hex(cases[i].kw_long, NULL, NULL));
		int n_hits = 0;
		for (int j = 0; j < 6; j++) {
			n_hits += rz_search_update(s, 0x10 + j, (const ut8 *)"aaaaab" + j, 1);
		}
		mu_assert_eq(n_hits, i == 0 ? 5 : 4, "number of hits");
		mu_assert_streq(rz_strbuf_get(&hits), cases[i].expected, "each hit once");
		rz_strbuf_fini(&hits);
		rz_search_free(s);
	}
	mu_end;
}

static bool test_search_block_before_last_hit(void) {
	RzStrBuf hits;
	RzSearch *s = legacy_search(RZ_SEARCH_KEYWORD, &hits);
	rz_search_kw_add(s, rz_search_keyword_new_str("a", NULL, NULL, 0));
	rz_search_update(s, 0xfffffffe, (const ut8 *)"a", 1);
	// not a constant, so that a read before the start is detected
	ut8 *block = (ut8 *)rz_str_dup("aaa");
	mu_assert_eq(rz_search_update(s, 0, block, 3), 0, "everything before the last hit is skipped");
	rz_search_begin(s);
	mu_assert_eq(rz_search_update(s, 0, block, 1), 1, "new search");
	free(block);
	rz_strbuf_fini(&hits);
	rz_search_free(s);
	mu_end;
}

static bool test_search_invalid_length(void) {
	RzStrBuf hits;
	RzSearch *s = legacy_search(RZ_SEARCH_KEYWORD, &hits);
	rz_search_kw_add(s, rz_search_keyword_new_str("aa", NULL, NULL, 0));
	mu_assert_eq(rz_search_update(s, 0, (const ut8 *)"aa", -1), -1, "failed read of the caller");
	mu_assert_eq(rz_search_mybinparse_update(s, 0, (const ut8 *)"aa", -1), -1, "keyword");
	mu_assert_eq(rz_search_deltakey_update(s, 0, (const ut8 *)"aa", -1), -1, "delta key");
	mu_assert_eq(rz_search_strings_update(s, 0, (const ut8 *)"aa", -1), -1, "strings");
	mu_assert_eq(rz_search_regexp_update(s, 0, (const ut8 *)"aa", -1), -1, "regexp");
	mu_assert_eq(rz_search_update(s, 0, (const ut8 *)"aa", 0), 0, "empty block");
	mu_assert_eq(rz_search_update(s, 0, (const ut8 *)"aa", 2), 1, "valid block");
	rz_strbuf_fini(&hits);
	rz_search_free(s);
	mu_end;
}

static bool test_search_regexp_groups(void) {
	RzStrBuf hits;
	RzSearch *s = legacy_search(RZ_SEARCH_REGEXP, &hits);
	rz_search_kw_add(s, rz_search_keyword_new_str("(a)|(bc)", NULL, NULL, 0));
	rz_search_kw_add(s, rz_search_keyword_new_str("x+", NULL, NULL, 0));
	mu_assert_eq(rz_search_update(s, 0x100, (const ut8 *)"xxbc", 4), 3, "number of hits");
	mu_assert_streq(rz_strbuf_get(&hits), "102:2 102:2 100:2 ", "the group which did not match is no hit");
	rz_strbuf_fini(&hits);
	rz_search_free(s);

	// The length of the keyword is the one of the last hit, here an empty group.
	s = legacy_search(RZ_SEARCH_REGEXP, &hits);
	rz_search_kw_add(s, rz_search_keyword_new_str("a(b*)", NULL, NULL, 0));
	rz_search_kw_add(s, rz_search_keyword_new_str("x", NULL, NULL, 0));
	mu_assert_eq(rz_search_update(s, 0x100, (const ut8 *)"xa", 2), 2, "number of hits");
	const int modes[] = { RZ_SEARCH_KEYWORD, RZ_SEARCH_DELTAKEY };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(modes); i++) {
		rz_search_reset(s, modes[i]);
		rz_search_begin(s);
		mu_assert_eq(rz_search_update(s, 0x200, (const ut8 *)"xa", 2), i == 0, "empty keyword is ignored");
	}
	mu_assert_streq(rz_strbuf_get(&hits), "101:1 100:1 200:1 ", "hits");
	rz_strbuf_fini(&hits);
	rz_search_free(s);
	mu_end;
}

static bool test_search_strings_max_hits(void) {
	const ut8 block[] = "hello\0world\0there\0foobar\0";
	RzStrBuf hits;
	RzSearch *s = legacy_search(RZ_SEARCH_STRING, &hits);
	rz_search_kw_add(s, rz_search_keyword_new_hexmask("00", NULL));
	rz_search_kw_add(s, rz_search_keyword_new_hexmask("00", NULL));
	s->maxhits = 2;
	mu_assert_eq(rz_search_update(s, 0, block, sizeof(block)), 2, "number of hits");
	mu_assert_streq(rz_strbuf_get(&hits), "0:1 6:1 ", "hits");
	rz_strbuf_fini(&hits);
	rz_search_free(s);
	mu_end;
}

static bool test_search_keyword_regexp_format(void) {
	RzSearchKeyword *kw = rz_search_keyword_new_regexp(" /a\\/\\n\\\\/i", NULL);
	mu_assert_notnull(kw, "escaped slash and escaped backslash");
	mu_assert_streq((char *)kw->bin_keyword, "a\\/\\n\\\\", "expression");
	mu_assert_eq(kw->keyword_length, 6, "length without the backslash of the special character");
	mu_assert_true(kw->icase, "option");
	rz_search_keyword_free(kw);
	mu_assert_null(rz_search_keyword_new_regexp("/a\\/", NULL), "no end");
	mu_assert_null(rz_search_keyword_new_regexp("/a/x", NULL), "unknown option");
	mu_end;
}

#define PATTERN_IO_BASE 0x1000

typedef struct {
	const char *data;
	size_t size;
	bool out_of_range;
} PatternIO;

static bool pattern_read_at(RzIO *io, ut64 addr, ut8 *buf, size_t len) {
	PatternIO *p = (PatternIO *)io;
	if (addr < PATTERN_IO_BASE || addr - PATTERN_IO_BASE + len > p->size) {
		p->out_of_range = true;
		return false;
	}
	memcpy(buf, p->data + addr - PATTERN_IO_BASE, len);
	return true;
}

static bool test_search_pattern(void) {
	const char data[] = "abcdabcdabcdxyzwxyzwabcdQQxyz";
	PatternIO io = { data, sizeof(data) - 1 };
	RzSearch *s = rz_search_new(RZ_SEARCH_PATTERN);
	s->iob.io = (RzIO *)&io;
	s->iob.read_at = pattern_read_at;

	char *path = NULL;
	int fd = rz_file_mkstemp("pattern", &path);
	mu_assert_neq(fd, -1, "temporary file");
	fflush(stderr);
	int old_stderr = dup(2);
	dup2(fd, 2);
	rz_search_pattern_size(s, 4);
	bool ok = rz_search_pattern(s, PATTERN_IO_BASE, PATTERN_IO_BASE + io.size);
	rz_search_pattern_size(s, 0);
	bool ok_empty = rz_search_pattern(s, 0, 1);
	rz_search_pattern_size(s, 1025);
	bool ok_long = rz_search_pattern(s, 0, 1);
	fflush(stderr);
	dup2(old_stderr, 2);
	close(old_stderr);
	close(fd);
	char *output = rz_file_slurp(path, NULL);
	rz_file_rm(path);
	free(path);

	mu_assert_true(ok, "search");
	mu_assert_false(ok_empty, "no pattern size");
	mu_assert_false(ok_long, "too large pattern size");
	mu_assert_false(io.out_of_range, "only reads the given range");
	mu_assert_streq_free(output,
		"Searching patterns between 0x00001000 and 0x0000101d\n"
		"\nbytes: 0: 61626364\nfound: 0: 0x00001000 0x00001004 0x00001008 0x00001014 \ncount: 0: 4\n"
		"\nbytes: 1: 78797a77\nfound: 1: 0x0000100c 0x00001010 \ncount: 1: 2\n"
		"\n"
		"Searching patterns between 0x00000000 and 0x00000001\n"
		"Invalid pattern length (must be > 1 and < 1024)\n"
		"Searching patterns between 0x00000000 and 0x00000001\n"
		"Invalid pattern length (must be > 1 and < 1024)\n",
		"output");
	rz_search_free(s);
	mu_end;
}

static bool test_search_opt_chunk_size(void) {
	RzSearchOpt *opt = rz_search_opt_new();
	mu_assert_notnull(opt, "options");
	mu_assert_true(rz_search_opt_set_chunk_size(opt, 0x4000000), "largest element");
	mu_assert_false(rz_search_opt_set_chunk_size(opt, 0x4000001), "too large element");
	mu_assert_false(rz_search_opt_set_chunk_size(opt, (1ull << 58) + 1), "overflow of the chunk size");
	mu_assert_eq(opt->element_size, 0x4000000, "element size");
	mu_assert_eq(opt->chunk_size, 0x100000000ull, "chunk size");
	rz_search_opt_free(opt);
	mu_end;
}

#define THREADS 4

static RzSearchOpt *threaded_search_opt(RzSearchProgress progress, size_t max_hits) {
	RzSearchOpt *opt = rz_search_opt_new();
	rz_search_opt_set_find_options(opt, rz_search_find_opt_new());
	rz_search_opt_set_max_threads(opt, THREADS);
	rz_search_opt_set_chunk_size(opt, 2);
	rz_search_opt_set_show_progress(opt, progress);
	rz_search_opt_set_max_hits(opt, max_hits);
	return opt;
}

static RzSearchCollection *two_bytes_collection(void) {
	RzSearchCollection *col = rz_search_collection_bytes();
	rz_search_collection_bytes_add(col, "RZ", (const ut8 *)"RZ", (const ut8 *)"\xff\xff", 2);
	return col;
}

static bool test_search_end_of_address_space(void) {
	// The last chunk ends less than the size of a chunk before the end.
	const ut64 addr = UT64_MAX - 0x2000;
	RzIO *io = rz_io_new();
	mu_assert_notnull(io, "io");
	mu_assert_notnull(rz_io_open_at(io, "malloc://0x2000", RZ_PERM_RW, 0, addr, NULL), "open");
	io->va = true;
	mu_assert_true(rz_io_write_at(io, addr + 0xfff, (const ut8 *)"RZ", 2), "write at the boundary of the chunks");
	mu_assert_true(rz_io_write_at(io, addr + 0x1ffe, (const ut8 *)"RZ", 2), "write at the end");
	RzSearchOpt *opt = threaded_search_opt(RZ_SEARCH_PROGRESS_DISABLED, 0);
	RzSearchCollection *col = two_bytes_collection();
	RzIOMap map = { .itv = { addr, 0x2000 } };
	RzList *maps = rz_list_new();
	rz_list_append(maps, &map);
	for (int i = 0; i < 2; i++) {
		// with and without the last byte
		map.itv.size = 0x2000 - i;
		RzList *hits = rz_search_on_io(opt, col, io, maps);
		mu_assert_notnull(hits, "hits");
		mu_assert_eq(rz_list_length(hits), 2 - i, "number of hits");
		mu_assert_eq(((RzSearchHit *)rz_list_first_val(hits))->address, addr + 0xfff, "first hit");
		rz_list_free(hits);
	}
	rz_list_free(maps);
	rz_search_collection_free(col);
	rz_search_opt_free(opt);
	rz_io_free(io);
	mu_end;
}

static st64 failing_buf_read(RzBuffer *b, ut8 *buf, ut64 len) {
	SlowBufCtx *ctx = b->priv;
	return ctx->offset < 0x2000 ? slow_buf_read(b, buf, len) : -1;
}

static bool test_search_failing_buffer(void) {
	RzBufferMethods methods = slow_buf_methods;
	methods.read = failing_buf_read;
	SlowBufCtx buf_ctx = { 0 };
	RzBuffer *buf = rz_buf_new_with_methods(&methods, &buf_ctx, RZ_BUFFER_CUSTOM);
	RzSearchOpt *opt = threaded_search_opt(RZ_SEARCH_PROGRESS_INTERVALS, 0);
	RzSearchCollection *col = rz_search_collection_bytes();
	rz_search_collection_bytes_add(col, "R", (const ut8 *)"R", (const ut8 *)"\xff", 1);
	RzList *hits = rz_search_on_buffer(opt, col, buf, NULL);
	mu_assert_notnull(hits, "hits before the failure");
	mu_assert_true(rz_list_length(hits) <= THREADS, "the search stops");
	rz_list_free(hits);

	// beyond the end, and an offset which cannot be read
	RzInterval ranges[] = { { SLOW_BUF_SIZE + 5, 5 }, { UT64_MAX - 100, 50 } };
	RzList *list = rz_list_new();
	rz_list_append(list, &ranges[0]);
	rz_list_append(list, &ranges[1]);
	hits = rz_search_on_buffer(opt, col, buf, list);
	mu_assert_notnull(hits, "hits of ranges");
	mu_assert_eq(rz_list_length(hits), 0, "nothing to find");
	rz_list_free(hits);
	rz_list_free(list);
	rz_search_collection_free(col);
	rz_search_opt_free(opt);
	rz_buf_free(buf);
	mu_end;
}

// Many hits of several threads, also over the boundaries of the chunks.
static bool test_search_threads(void) {
	const size_t size = 0x100000;
	const size_t period = 0x101;
	ut8 *data = calloc(1, size);
	mu_assert_notnull(data, "data");
	size_t n_hits = 0;
	for (size_t i = 0; i + 1 < size; i += period, n_hits++) {
		memcpy(data + i, "RZ", 2);
	}
	RzBuffer *buf = rz_buf_new_with_pointers(data, size, true);
	RzSearchCollection *col = two_bytes_collection();
	const RzSearchProgress progress[] = { RZ_SEARCH_PROGRESS_DISABLED, RZ_SEARCH_PROGRESS_NUM_HITS, RZ_SEARCH_PROGRESS_INTERVALS };
	for (size_t p = 0; p < RZ_ARRAY_SIZE(progress); p++) {
		RzSearchOpt *opt = threaded_search_opt(progress[p], 0);
		RzList *hits = rz_search_on_buffer(opt, col, buf, NULL);
		mu_assert_notnull(hits, "hits");
		mu_assert_eq(rz_list_length(hits), n_hits, "number of hits");
		RzListIter *it;
		RzSearchHit *hit;
		ut64 expected = 0;
		rz_list_foreach (hits, it, hit) {
			mu_assert_eq(hit->address, expected, "address in ascending order");
			mu_assert_eq(hit->size, 2, "size");
			mu_assert_streq(hit->hit_desc, "RZ", "description");
			expected += period;
		}
		rz_list_free(hits);

		rz_search_opt_set_max_hits(opt, 7);
		hits = rz_search_on_buffer(opt, col, buf, NULL);
		mu_assert_notnull(hits, "limited hits");
		mu_assert_eq(rz_list_length(hits), 7, "limited number of hits");
		rz_list_free(hits);
		rz_search_opt_free(opt);
	}
	rz_search_collection_free(col);
	rz_buf_free(buf);
	mu_end;
}

static bool test_search_threads_interrupted(void) {
	RzInterrupt *intr = rz_interrupt_new();
	mu_assert_notnull(intr, "interrupt");
	rz_interrupt_raise(intr);
	SlowBufCtx buf_ctx = { 0 };
	RzBuffer *buf = rz_buf_new_with_methods(&slow_buf_methods, &buf_ctx, RZ_BUFFER_CUSTOM);
	RzSearchOpt *opt = threaded_search_opt(RZ_SEARCH_PROGRESS_INTERVALS, 0);
	rz_search_opt_set_interrupt(opt, intr);
	RzSearchCollection *col = rz_search_collection_bytes();
	rz_search_collection_bytes_add(col, "R", (const ut8 *)"R", (const ut8 *)"\xff", 1);
	RzList *hits = rz_search_on_buffer(opt, col, buf, NULL);
	mu_assert_notnull(hits, "search failed");
	mu_assert_true(rz_list_length(hits) < SLOW_N_HITS, "search stops when interrupted");
	rz_list_free(hits);
	rz_search_collection_free(col);
	rz_search_opt_free(opt);
	rz_buf_free(buf);
	rz_interrupt_free(intr);
	mu_end;
}

int all_tests() {
	mu_run_test(test_search_not_interrupted);
	mu_run_test(test_search_interrupted);
	mu_run_test(test_search_crypto_constants_api);
	mu_run_test(test_search_crypto_constants_extended);
	mu_run_test(test_search_regexp_keyword_str);
	mu_run_test(test_search_crypto_element_size);
	mu_run_test(test_search_crypto_chunk_boundary);
	mu_run_test(test_rz_search_layout);
	mu_run_test(test_search_longer_keyword_after_update);
	mu_run_test(test_search_adjacent_hits_of_blocks);
	mu_run_test(test_search_overlap_in_previous_block);
	mu_run_test(test_search_block_before_last_hit);
	mu_run_test(test_search_invalid_length);
	mu_run_test(test_search_regexp_groups);
	mu_run_test(test_search_strings_max_hits);
	mu_run_test(test_search_keyword_regexp_format);
	mu_run_test(test_search_pattern);
	mu_run_test(test_search_opt_chunk_size);
	mu_run_test(test_search_end_of_address_space);
	mu_run_test(test_search_failing_buffer);
	mu_run_test(test_search_threads);
	mu_run_test(test_search_threads_interrupted);
	return tests_passed != tests_run;
}

mu_main(all_tests)
