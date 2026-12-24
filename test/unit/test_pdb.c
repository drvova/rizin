// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_pdb.h>
#include <rz_endian.h>
#include "../../librz/bin/pdb/pdb.h"
#include "minunit.h"

// Regression cluster for the PDB TPI NULL-data crash.
//
// A malformed TPI type record whose leaf is a known aggregate (LF_STRUCTURE,
// LF_UNION, LF_ENUM, ...) but whose body is too short makes the per-leaf
// parser (class_parse / union_parse / enum_parse) fail and return NULL. Such a
// record used to be stored with its known kind and data == NULL, and the public
// accessors then dereferenced data by kind and crashed.
//
// These tests build exactly that degenerate record by hand and assert every
// public accessor handles it gracefully instead of dereferencing NULL.

static RzPdbTpiType make_null_data_type(RzPDBTpiKind kind, ut16 leaf) {
	RzPdbTpiType t = { 0 };
	t.index = 0x1000;
	t.leaf = leaf;
	t.kind = kind;
	t.data = NULL;
	return t;
}

bool test_pdb_is_fwdref_null_data(void) {
	RzPdbTpiType c = make_null_data_type(TpiKind_CLASS, 0x1505 /* LF_STRUCTURE */);
	RzPdbTpiType u = make_null_data_type(TpiKind_UNION, 0x1506 /* LF_UNION */);
	RzPdbTpiType e = make_null_data_type(TpiKind_ENUM, 0x1507 /* LF_ENUM */);
	mu_assert_false(rz_bin_pdb_type_is_fwdref(&c), "CLASS with NULL data must not be a fwdref");
	mu_assert_false(rz_bin_pdb_type_is_fwdref(&u), "UNION with NULL data must not be a fwdref");
	mu_assert_false(rz_bin_pdb_type_is_fwdref(&e), "ENUM with NULL data must not be a fwdref");
	mu_end;
}

bool test_pdb_get_type_members_null_data(void) {
	RzPdbTpiType c = make_null_data_type(TpiKind_CLASS, 0x1505);
	RzPdbTpiType u = make_null_data_type(TpiKind_UNION, 0x1506);
	RzPdbTpiType e = make_null_data_type(TpiKind_ENUM, 0x1507);
	mu_assert_null(rz_bin_pdb_get_type_members(NULL, &c), "CLASS with NULL data has no members");
	mu_assert_null(rz_bin_pdb_get_type_members(NULL, &u), "UNION with NULL data has no members");
	mu_assert_null(rz_bin_pdb_get_type_members(NULL, &e), "ENUM with NULL data has no members");
	mu_end;
}

bool test_pdb_get_type_val_null_data(void) {
	RzPdbTpiType c = make_null_data_type(TpiKind_CLASS, 0x1505);
	RzPdbTpiType u = make_null_data_type(TpiKind_UNION, 0x1506);
	// Must return the neutral value rather than dereferencing NULL data.
	mu_assert_eq(rz_bin_pdb_get_type_val(&c), 0, "CLASS with NULL data must yield 0");
	mu_assert_eq(rz_bin_pdb_get_type_val(&u), 0, "UNION with NULL data must yield 0");
	mu_end;
}

bool test_pdb_get_type_name_null_data(void) {
	RzPdbTpiType c = make_null_data_type(TpiKind_CLASS, 0x1505);
	mu_assert_null(rz_bin_pdb_get_type_name(&c), "CLASS with NULL data has no name");
	mu_end;
}

bool test_pdb_msf_dir_overflow(void) {
	// 256 streams of size 0x04000000 with block_size=16 wraps ut32 total_blocks * 4 to 0.
	static const char magic[32] = "Microsoft C/C++ MSF 7.00\r\n\x1a"
				      "DS\0\0";
	const ut32 bs = 16;
	const ut32 nstreams = 256;
	const ut32 msd_size = 4 + nstreams * 4;
	const ut32 dir_blks = (msd_size + bs - 1) / bs;
	const ut32 total_blks = 90;
	ut8 raw[90 * 16] = { 0 };

	memcpy(raw, magic, 32);
	rz_write_le32(raw + 32, bs);
	rz_write_le32(raw + 36, 1);
	rz_write_le32(raw + 40, total_blks);
	rz_write_le32(raw + 44, msd_size);
	rz_write_le32(raw + 48, 0);
	rz_write_le32(raw + 52, 4);
	for (ut32 i = 0; i < dir_blks; i++) {
		rz_write_le32(raw + bs * 4 + i * 4, 21 + i);
	}
	rz_write_le32(raw + bs * 21, nstreams);
	for (ut32 i = 0; i < nstreams; i++) {
		rz_write_le32(raw + bs * 21 + 4 + i * 4, 0x04000000);
	}

	RzBuffer *buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "create pdb buffer");
	RzPdb *pdb = rz_bin_pdb_parse_from_buf(buf);
	mu_assert_null(pdb, "overflowing MSF stream directory must fail cleanly");

	// Stream count exceeding num_directory_bytes must also fail cleanly before allocation.
	rz_write_le32(raw + bs * 21, 0x10000);
	buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "create oversized stream count pdb buffer");
	pdb = rz_bin_pdb_parse_from_buf(buf);
	mu_assert_null(pdb, "oversized MSF NumStreams must fail cleanly");
	mu_end;
}

bool test_pdb_invalid_stream_block_map(void) {
	// Stream 1 references an out-of-range block index inside pdb7_extract_streams(),
	// leaving trailing stream slots NULL so rz_pvector_free() exercises msf_stream_free(NULL).
	static const char magic[32] = "Microsoft C/C++ MSF 7.00\r\n\x1a"
				      "DS\0\0";
	const ut32 bs = 128;
	const ut32 total_blks = 8;
	const ut32 nstreams = 4;
	const ut32 msd_size = 4 + nstreams * 4 + 2 * 4;
	ut8 raw[8 * 128] = { 0 };

	memcpy(raw, magic, 32);
	rz_write_le32(raw + 32, bs);
	rz_write_le32(raw + 36, 1);
	rz_write_le32(raw + 40, total_blks);
	rz_write_le32(raw + 44, msd_size);
	rz_write_le32(raw + 48, 0);
	rz_write_le32(raw + 52, 2); // block_map_addr = block 2

	rz_write_le32(raw + bs * 2, 3); // directory block -> block 3

	ut8 *dir = raw + bs * 3;
	rz_write_le32(dir + 0, nstreams);
	rz_write_le32(dir + 4, 0); // stream 0: 0 bytes (populated before failure)
	rz_write_le32(dir + 8, 28); // stream 1: 1 block (invalid block_idx triggers failure)
	rz_write_le32(dir + 12, 28); // stream 2: 1 block (remains NULL in streams pvector)
	rz_write_le32(dir + 16, 0); // stream 3: 0 bytes (remains NULL in streams pvector)
	rz_write_le32(dir + 20, total_blks); // OOB block_idx for stream 1
	rz_write_le32(dir + 24, 4); // block_idx for stream 2

	RzBuffer *buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "create invalid stream block map pdb buffer");
	RzPdb *pdb = rz_bin_pdb_parse_from_buf(buf);
	mu_assert_null(pdb, "out-of-range stream block index must fail cleanly");
	mu_end;
}

static RzBuffer *make_synthetic_pdb_buf(const ut8 *omap_data, ut32 omap_sz, const ut8 *pe_data, ut32 pe_sz) {
	static const char magic[32] = "Microsoft C/C++ MSF 7.00\r\n\x1a"
				      "DS\0\0";
	const ut32 bs = 128;
	const ut32 total_blks = 16;
	ut8 raw[16 * 128] = { 0 };

	// Streams: 0=root(0B), 1=PDB(28B, blk 4), 2=TPI(56B, blk 5), 3=DBI(86B, blk 6),
	//          4=OMAP(omap_sz, blk 7 if >0), 5=PE(pe_sz, blk 8 if >0)
	ut32 sizes[6] = { 0, 28, 56, 86, omap_sz, pe_sz };
	ut32 blks[6] = { 0, 4, 5, 6, 7, 8 };
	ut32 nblks = 0;
	for (ut32 i = 0; i < 6; i++) {
		if (sizes[i] > 0) {
			nblks++;
		}
	}
	const ut32 msd_size = 4 + 6 * 4 + nblks * 4;

	memcpy(raw, magic, 32);
	rz_write_le32(raw + 32, bs);
	rz_write_le32(raw + 36, 1);
	rz_write_le32(raw + 40, total_blks);
	rz_write_le32(raw + 44, msd_size);
	rz_write_le32(raw + 48, 0);
	rz_write_le32(raw + 52, 2); // block_map_addr = block 2

	// Block 2: directory block map -> block 3
	rz_write_le32(raw + bs * 2, 3);

	// Block 3: MSF stream directory
	ut8 *dir = raw + bs * 3;
	rz_write_le32(dir, 6);
	ut32 off = 4;
	for (ut32 i = 0; i < 6; i++) {
		rz_write_le32(dir + off, sizes[i]);
		off += 4;
	}
	for (ut32 i = 0; i < 6; i++) {
		if (sizes[i] > 0) {
			rz_write_le32(dir + off, blks[i]);
			off += 4;
		}
	}

	// Block 4: Stream 1 (PDB header, VC70 = 20000404)
	rz_write_le32(raw + bs * 4, 20000404);

	// Block 5: Stream 2 (TPI header: HeaderSize=56, TypeIndexBegin=0x1000, TypeIndexEnd=0x1000)
	ut8 *tpi = raw + bs * 5;
	rz_write_le32(tpi + 4, 56);
	rz_write_le32(tpi + 8, 0x1000);
	rz_write_le32(tpi + 12, 0x1000);

	// Block 6: Stream 3 (DBI 64B header + 22B dbg_hdr)
	ut8 *dbi = raw + bs * 6;
	rz_write_le16(dbi + 20, 0xffff); // sym_record_stream = none
	ut8 *dbg_hdr = dbi + 64;
	for (ut32 i = 0; i < 11; i++) {
		rz_write_le16(dbg_hdr + i * 2, 0xffff);
	}
	if (omap_sz > 0) {
		rz_write_le16(dbg_hdr + 3 * 2, 4); // sn_omap_to_src = stream 4
	}
	if (pe_sz > 0) {
		rz_write_le16(dbg_hdr + 5 * 2, 5); // sn_section_hdr = stream 5
	}

	if (omap_data && omap_sz > 0 && omap_sz <= bs) {
		memcpy(raw + bs * 7, omap_data, omap_sz);
	}
	if (pe_data && pe_sz > 0 && pe_sz <= bs) {
		memcpy(raw + bs * 8, pe_data, pe_sz);
	}

	return rz_buf_new_with_bytes(raw, sizeof(raw));
}

bool test_pdb_omap_and_pe_streams(void) {
	// Valid OMAP + PE stream: exercise pdb_omap_remap() allocating froms and omap_stream_free() freeing it.
	ut8 valid_omap[16] = { 0 };
	rz_write_le32(valid_omap + 0, 0x1000);
	rz_write_le32(valid_omap + 4, 0x2000);
	rz_write_le32(valid_omap + 8, 0x2000);
	rz_write_le32(valid_omap + 12, 0x3000);

	ut8 valid_pe[40] = { 0 };
	memcpy(valid_pe, ".text\0\0\0", 8);
	rz_write_le32(valid_pe + 12, 0x1000); // virtual_address

	RzBuffer *buf = make_synthetic_pdb_buf(valid_omap, sizeof(valid_omap), valid_pe, sizeof(valid_pe));
	mu_assert_notnull(buf, "create valid omap+pe pdb buffer");
	RzPdb *pdb = rz_bin_pdb_parse_from_buf(buf);
	mu_assert_notnull(pdb, "parse valid synthetic pdb");
	PDBSectionOffset sec_off = { .section_index = 1, .offset = 0 };
	(void)rz_bin_pdb_to_rva(pdb, &sec_off);
	rz_bin_pdb_free(pdb);

	// Truncated OMAP stream (4 bytes < 8-byte OmapEntry) must fail cleanly without double-free.
	ut8 trunc_omap[4] = { 0x01, 0x02, 0x03, 0x04 };
	buf = make_synthetic_pdb_buf(trunc_omap, sizeof(trunc_omap), NULL, 0);
	mu_assert_notnull(buf, "create truncated omap pdb buffer");
	mu_assert_null(rz_bin_pdb_parse_from_buf(buf), "truncated omap stream fails cleanly");

	// Truncated PE stream (16 bytes < 40-byte PeImageSectionHeader) must fail cleanly without double-free.
	ut8 trunc_pe[16] = { 0 };
	buf = make_synthetic_pdb_buf(NULL, 0, trunc_pe, sizeof(trunc_pe));
	mu_assert_notnull(buf, "create truncated pe pdb buffer");
	mu_assert_null(rz_bin_pdb_parse_from_buf(buf), "truncated pe stream fails cleanly");

	mu_end;
}

#define MSF_BLOCK_SIZE 4096

typedef struct {
	const ut8 *data;
	ut32 size;
} TestStream;

static void write_msf_header(ut8 *raw, ut32 block_size, ut32 num_blocks, ut32 directory_size, ut32 map_block) {
	memcpy(raw, PDB_SIGNATURE, PDB_SIGNATURE_LEN);
	rz_write_le32(raw + 32, block_size);
	rz_write_le32(raw + 36, 1);
	rz_write_le32(raw + 40, num_blocks);
	rz_write_le32(raw + 44, directory_size);
	rz_write_le32(raw + 52, map_block);
}

static ut32 msf_blocks(ut32 size) {
	return (size + MSF_BLOCK_SIZE - 1) / MSF_BLOCK_SIZE;
}

/**
 * A file with the given streams. The directory has to fit into one block.
 */
static RzBuffer *msf_new(const TestStream *streams, ut32 count) {
	ut32 blocks = 0;
	for (ut32 i = 0; i < count; i++) {
		blocks += msf_blocks(streams[i].size);
	}
	const ut32 total = 4 + blocks;
	ut8 *raw = RZ_NEWS0(ut8, (size_t)total * MSF_BLOCK_SIZE);
	write_msf_header(raw, MSF_BLOCK_SIZE, total, 4 + (count + blocks) * 4, 2);
	rz_write_le32(raw + 2 * MSF_BLOCK_SIZE, 3);
	ut8 *directory = raw + 3 * MSF_BLOCK_SIZE;
	rz_write_le32(directory, count);
	ut8 *map = directory + 4 + count * 4;
	ut32 block = 4;
	for (ut32 i = 0; i < count; i++) {
		rz_write_le32(directory + 4 + i * 4, streams[i].size);
		if (streams[i].size) {
			memcpy(raw + block * MSF_BLOCK_SIZE, streams[i].data, streams[i].size);
		}
		for (ut32 j = msf_blocks(streams[i].size); j; j--, map += 4) {
			rz_write_le32(map, block++);
		}
	}
	RzBuffer *b = rz_buf_new_with_bytes(raw, (ut64)total * MSF_BLOCK_SIZE);
	free(raw);
	return b;
}

// Fields of the header at the end of the DBI stream
enum {
	DBG_OMAP_TO_SRC = 3,
	DBG_OMAP_FROM_SRC = 4,
	DBG_SECTION_HDR = 5,
	DBG_SECTION_HDR_ORIG = 10,
};

typedef struct {
	RzStrBuf types; ///< records of the TPI stream
	ut32 types_count;
	RzStrBuf modules; ///< of the DBI stream
	ut16 symbols; ///< index of the stream with the global symbols
	ut16 dbg[11];
	TestStream extra[5]; ///< the streams from index 4 on
} TestPdb;

static void test_pdb_init(TestPdb *t) {
	memset(t, 0, sizeof(*t));
	rz_strbuf_init(&t->types);
	rz_strbuf_init(&t->modules);
	t->symbols = UT16_MAX;
	memset(t->dbg, 0xff, sizeof(t->dbg));
}

static void test_pdb_add_type(TestPdb *t, const ut8 *record, ut16 size) {
	ut8 length[2];
	rz_write_le16(length, size);
	rz_strbuf_append_n(&t->types, (const char *)length, sizeof(length));
	rz_strbuf_append_n(&t->types, (const char *)record, size);
	t->types_count++;
}

#define TPI_HEADER_SIZE 56
#define DBI_HEADER_SIZE 64

static RzPdb *test_pdb_open(TestPdb *t) {
	ut8 info[28] = { 0 };
	rz_write_le32(info, VC70);

	const ut32 tpi_size = TPI_HEADER_SIZE + t->types.len;
	ut8 *tpi = RZ_NEWS0(ut8, tpi_size);
	rz_write_le32(tpi, V80);
	rz_write_le32(tpi + 4, TPI_HEADER_SIZE);
	rz_write_le32(tpi + 8, 0x1000);
	rz_write_le32(tpi + 12, 0x1000 + t->types_count);
	memcpy(tpi + TPI_HEADER_SIZE, rz_strbuf_get(&t->types), t->types.len);

	const ut32 dbi_size = DBI_HEADER_SIZE + t->modules.len + sizeof(t->dbg);
	ut8 *dbi = RZ_NEWS0(ut8, dbi_size);
	rz_write_le16(dbi + 20, t->symbols);
	rz_write_le32(dbi + 24, t->modules.len);
	memcpy(dbi + DBI_HEADER_SIZE, rz_strbuf_get(&t->modules), t->modules.len);
	for (size_t i = 0; i < RZ_ARRAY_SIZE(t->dbg); i++) {
		rz_write_le16(dbi + DBI_HEADER_SIZE + t->modules.len + i * 2, t->dbg[i]);
	}

	TestStream streams[4 + RZ_ARRAY_SIZE(t->extra)] = {
		{ NULL, 0 }, { info, sizeof(info) }, { tpi, tpi_size }, { dbi, dbi_size }
	};
	memcpy(streams + 4, t->extra, sizeof(t->extra));
	RzPdb *pdb = rz_bin_pdb_parse_from_buf(msf_new(streams, RZ_ARRAY_SIZE(streams)));
	free(tpi);
	free(dbi);
	rz_strbuf_fini(&t->types);
	rz_strbuf_fini(&t->modules);
	return pdb;
}

/**
 * A file with a single type at index 0x1000.
 */
static RzPdb *open_with_type(const ut8 *record, ut16 size) {
	TestPdb t;
	test_pdb_init(&t);
	test_pdb_add_type(&t, record, size);
	return test_pdb_open(&t);
}

bool test_pdb_directory_size_overflow(void) {
	// The size of the 0x100000 blocks of the directory is 0 in 32 bits
	const ut32 block_size = 0x1000;
	const ut32 num_blocks = 0x402;
	ut8 *raw = RZ_NEWS0(ut8, (size_t)num_blocks * block_size);
	write_msf_header(raw, block_size, num_blocks, UT32_MAX, 2);
	RzBuffer *buf = rz_buf_new_with_bytes(raw, (ut64)num_blocks * block_size);
	free(raw);
	mu_assert_null(rz_bin_pdb_parse_from_buf(buf), "directory larger than the file");
	mu_end;
}

bool test_pdb_repeated_blocks(void) {
	// 64 streams with the 6 blocks of the file, more than the file has
	enum { count = 64,
		blocks = 6 };
	ut8 raw[blocks * MSF_BLOCK_SIZE * 2] = { 0 };
	const ut32 directory_size = 4 + count * 4 + 3 * 4 + (count - 4) * blocks * 4;
	mu_assert_true(directory_size <= 4 * MSF_BLOCK_SIZE, "size of the directory");
	write_msf_header(raw, MSF_BLOCK_SIZE, blocks * 2, directory_size, 2);
	for (ut32 i = 0; i < 4; i++) {
		rz_write_le32(raw + 2 * MSF_BLOCK_SIZE + i * 4, 3 + i);
	}
	ut8 *directory = raw + 3 * MSF_BLOCK_SIZE;
	rz_write_le32(directory, count);
	ut8 *map = directory + 4 + count * 4;
	const ut32 sizes[] = { 0, 28, TPI_HEADER_SIZE, DBI_HEADER_SIZE + 22 };
	for (ut32 i = 0; i < count; i++) {
		const ut32 size = i < 4 ? sizes[i] : blocks * MSF_BLOCK_SIZE;
		rz_write_le32(directory + 4 + i * 4, size);
		for (ut32 j = 0; j < msf_blocks(size); j++, map += 4) {
			rz_write_le32(map, i < 4 ? 6 + i : j);
		}
	}
	rz_write_le32(raw + 7 * MSF_BLOCK_SIZE, VC70);
	rz_write_le32(raw + 8 * MSF_BLOCK_SIZE + 4, TPI_HEADER_SIZE);
	memset(raw + 9 * MSF_BLOCK_SIZE + DBI_HEADER_SIZE, 0xff, 22);
	rz_write_le16(raw + 9 * MSF_BLOCK_SIZE + 20, UT16_MAX);
	RzPdb *pdb = rz_bin_pdb_parse_from_buf(rz_buf_new_with_bytes(raw, sizeof(raw)));
	mu_assert_null(pdb, "streams with more blocks than the file");
	mu_end;
}

// A buffer with one block that cannot be read

typedef struct {
	ut8 *data;
	ut64 size;
	ut64 cursor;
	ut32 block; ///< the broken one
} BrokenBuffer;

static bool broken_init(RzBuffer *b, const void *user) {
	b->priv = (void *)user;
	return true;
}

static bool broken_fini(RzBuffer *b) {
	BrokenBuffer *broken = b->priv;
	free(broken->data);
	free(broken);
	return true;
}

static st64 broken_read(RzBuffer *b, ut8 *buf, ut64 len) {
	BrokenBuffer *broken = b->priv;
	ut64 n = 0;
	for (; n < len && broken->cursor < broken->size; n++, broken->cursor++) {
		if (broken->cursor / MSF_BLOCK_SIZE == broken->block) {
			return n ? (st64)n : -1;
		}
		buf[n] = broken->data[broken->cursor];
	}
	return n;
}

static ut64 broken_get_size(RzBuffer *b) {
	return ((BrokenBuffer *)b->priv)->size;
}

static st64 broken_seek(RzBuffer *b, st64 addr, int whence) {
	BrokenBuffer *broken = b->priv;
	return broken->cursor = rz_seek_offset(broken->cursor, broken->size, addr, whence);
}

static const RzBufferMethods broken_methods = {
	.init = broken_init,
	.fini = broken_fini,
	.read = broken_read,
	.get_size = broken_get_size,
	.seek = broken_seek,
};

bool test_pdb_unreadable_block(void) {
	ut8 info[28] = { 0 };
	rz_write_le32(info, VC70);
	ut8 tpi[TPI_HEADER_SIZE] = { 0 };
	rz_write_le32(tpi + 4, TPI_HEADER_SIZE);
	ut8 dbi[DBI_HEADER_SIZE + 22] = { 0 };
	rz_write_le16(dbi + 20, UT16_MAX);
	memset(dbi + DBI_HEADER_SIZE, 0xff, 22);
	ut8 content[3 * MSF_BLOCK_SIZE];
	memset(content, 'x', sizeof(content));
	const TestStream streams[] = {
		{ NULL, 0 }, { info, sizeof(info) }, { tpi, sizeof(tpi) }, { dbi, sizeof(dbi) }, { content, sizeof(content) }
	};
	// The content is in the blocks from 7 on, the last ones of the file
	for (ut32 i = 0; i < 3; i++) {
		RzBuffer *whole = msf_new(streams, RZ_ARRAY_SIZE(streams));
		BrokenBuffer *broken = RZ_NEW0(BrokenBuffer);
		broken->block = 7 + i;
		broken->size = rz_buf_size(whole);
		broken->data = malloc(broken->size);
		rz_buf_read_at(whole, 0, broken->data, broken->size);
		rz_buf_free(whole);

		RzPdb *pdb = rz_bin_pdb_parse_from_buf(rz_buf_new_with_methods(&broken_methods, broken, RZ_BUFFER_CUSTOM));
		mu_assert_notnull(pdb, "parse");
		RzPdbMsfStream *stream = rz_pvector_at(pdb->streams, 4);
		ut8 actual[sizeof(content)], expected[sizeof(content)];
		mu_assert_eq(rz_buf_read_at(stream->stream_data, 0, actual, sizeof(actual)), sizeof(actual), "size");
		memcpy(expected, content, sizeof(expected));
		memset(expected + i * MSF_BLOCK_SIZE, 0, MSF_BLOCK_SIZE);
		mu_assert_memeq(actual, expected, sizeof(expected), "zeros in place of the block, and all others");
		rz_bin_pdb_free(pdb);
	}
	mu_end;
}

bool test_pdb_empty_streams(void) {
	// Must not depend on the checks of rz_buf, which RZ_CHECKS_LEVEL can disable
	TestPdb t;
	test_pdb_init(&t);
	t.symbols = 4;
	t.dbg[DBG_SECTION_HDR] = 5;
	t.dbg[DBG_OMAP_FROM_SRC] = 6;
	RzPdb *pdb = test_pdb_open(&t);
	mu_assert_notnull(pdb, "parse");
	for (ut32 i = 4; i < 7; i++) {
		RzPdbMsfStream *stream = rz_pvector_at(pdb->streams, i);
		mu_assert_notnull(stream->stream_data, "an empty stream has a buffer");
		mu_assert_eq(rz_buf_size(stream->stream_data), 0, "size");
	}
	mu_assert_notnull(pdb->s_gdata, "symbols");
	mu_assert_eq(rz_pvector_len(pdb->s_gdata->global_symbols), 0, "no symbols");
	mu_assert_eq(rz_list_length(pdb->s_pe->sections_hdrs), 0, "no sections");
	mu_assert_eq(rz_list_length(pdb->s_omap->entries), 0, "no entries");
	rz_bin_pdb_free(pdb);
	mu_end;
}

bool test_pdb_module_truncated_name(void) {
	// The second name has no end. The first one must be released, which LeakSanitizer checks
	TestPdb t;
	test_pdb_init(&t);
	ut8 module[80] = { 0 };
	strcpy((char *)module + 64, "module");
	memset(module + 71, 'x', sizeof(module) - 71);
	rz_strbuf_append_n(&t.modules, (const char *)module, sizeof(module));
	// The debug header follows, which is not part of the modules
	mu_assert_null(test_pdb_open(&t), "module without the end of a name");
	mu_end;
}

bool test_pdb_vftable(void) {
	ut8 record[] = {
		0x1d, 0x15, // LF_VFTABLE
		0x01, 0x10, 0, 0, // class
		0x02, 0x10, 0, 0, // base
		8, 0, 0, 0, // offset
		10, 0, // size of the names
		'a', 'b', 0, 'c', 0, 0xf3, 0xf2, 0xf1
	};
	RzPdb *pdb = open_with_type(record, sizeof(record));
	mu_assert_notnull(pdb, "parse");
	RzPdbTpiType *type = rz_bin_pdb_get_type_by_index(pdb->s_tpi, 0x1000);
	mu_assert_eq(type->kind, TpiKind_VFTABLE, "kind");
	Tpi_LF_Vftable *vft = type->data;
	mu_assert_eq(rz_pvector_len(&vft->method_names), 2, "names");
	mu_assert_streq(rz_pvector_at(&vft->method_names, 0), "ab", "first name");
	mu_assert_streq(rz_pvector_at(&vft->method_names, 1), "c", "second name");
	rz_bin_pdb_free(pdb);

	// The parser must end if a name has no end
	record[sizeof(record) - 4] = 'd';
	record[sizeof(record) - 3] = 'e';
	record[sizeof(record) - 2] = 'f';
	record[sizeof(record) - 1] = 'g';
	pdb = open_with_type(record, sizeof(record));
	mu_assert_notnull(pdb, "parse");
	type = rz_bin_pdb_get_type_by_index(pdb->s_tpi, 0x1000);
	mu_assert_eq(type->kind, TpiKind_INVALID, "kind");
	rz_bin_pdb_free(pdb);
	mu_end;
}

bool test_pdb_members_of_other_type(void) {
	// The list of the members refers to a simple type, and then to the structure itself
	const ut32 indices[] = { 0x74, 0x1000 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(indices); i++) {
		ut8 record[] = {
			0x05, 0x15, // LF_STRUCTURE
			1, 0, // count
			0, 0, // properties
			0, 0, 0, 0, // fields
			0, 0, 0, 0,
			0, 0, 0, 0,
			4, 0, // size
			's', 0
		};
		rz_write_le32(record + 6, indices[i]);
		RzPdb *pdb = open_with_type(record, sizeof(record));
		mu_assert_notnull(pdb, "parse");
		RzPdbTpiType *type = rz_bin_pdb_get_type_by_index(pdb->s_tpi, 0x1000);
		mu_assert_eq(type->kind, TpiKind_CLASS, "kind");
		mu_assert_null(rz_bin_pdb_get_type_members(pdb->s_tpi, type), "not a list of members");
		rz_bin_pdb_free(pdb);
	}
	mu_end;
}

bool test_pdb_nested_field_lists(void) {
	// Each field list is the only member of the previous one
	enum { size = 0xfffe };
	ut8 *record = malloc(size);
	for (ut32 i = 0; i < size; i += 2) {
		rz_write_le16(record + i, LF_FIELDLIST);
	}
	RzPdb *pdb = open_with_type(record, size);
	free(record);
	mu_assert_notnull(pdb, "parse");
	RzPdbTpiType *type = rz_bin_pdb_get_type_by_index(pdb->s_tpi, 0x1000);
	mu_assert_notnull(type, "type");
	mu_assert_eq(type->kind, TpiKind_INVALID, "a field list is no member");
	rz_bin_pdb_free(pdb);
	mu_end;
}

bool test_pdb_pascal_strings(void) {
	const ut8 record[] = {
		0x03, 0x12, // LF_FIELDLIST
		0x05, 0x14, 3, 0, 0x74, 0, 0, 0, 0, 0, 3, 'f', 'o', 'o', // LF_MEMBER_ST
		0x05, 0x14, 3, 0, 0x70, 0, 0, 0, 4, 0, 2, 'h', 'i', 0xf1, // LF_MEMBER_ST
		0x03, 0x04, 3, 0, 7, 0, 1, 'e', // LF_ENUMERATE_ST
	};
	RzPdb *pdb = open_with_type(record, sizeof(record));
	mu_assert_notnull(pdb, "parse");
	RzPdbTpiType *type = rz_bin_pdb_get_type_by_index(pdb->s_tpi, 0x1000);
	RzPVector *members = rz_bin_pdb_get_type_members(pdb->s_tpi, type);
	mu_assert_notnull(members, "members");
	mu_assert_eq(rz_pvector_len(members), 3, "members");
	mu_assert_streq(rz_bin_pdb_get_type_name(rz_pvector_at(members, 0)), "foo", "first name");
	mu_assert_streq(rz_bin_pdb_get_type_name(rz_pvector_at(members, 1)), "hi", "second name");
	mu_assert_eq(rz_bin_pdb_get_type_val(rz_pvector_at(members, 1)), 4, "offset");
	mu_assert_streq(rz_bin_pdb_get_type_name(rz_pvector_at(members, 2)), "e", "third name");
	mu_assert_eq(rz_bin_pdb_get_type_val(rz_pvector_at(members, 2)), 7, "value");
	rz_bin_pdb_free(pdb);

	// Shorter than its length
	const ut8 truncated[] = { 0x05, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 5, 'a', 'b' };
	pdb = open_with_type(truncated, sizeof(truncated));
	mu_assert_notnull(pdb, "parse");
	type = rz_bin_pdb_get_type_by_index(pdb->s_tpi, 0x1000);
	mu_assert_eq(type->kind, TpiKind_INVALID, "truncated name");
	rz_bin_pdb_free(pdb);
	mu_end;
}

bool test_pdb_attributes(void) {
	ut8 structure[] = {
		0x05, 0x15, // LF_STRUCTURE
		1, 0, // count
		0, 0, // properties
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // indices
		4, 0, // size
		's', 0, 'u', 0
	};
	for (ut32 bit = 0; bit < 16; bit++) {
		rz_write_le16(structure + 4, 1 << bit);
		RzPdb *pdb = open_with_type(structure, sizeof(structure));
		mu_assert_notnull(pdb, "parse");
		RzPdbTpiType *type = rz_bin_pdb_get_type_by_index(pdb->s_tpi, 0x1000);
		TpiCVProperty prop = ((Tpi_LF_Class *)type->data)->prop;
		mu_assert_eq(prop.packed, bit == 0, "packed");
		mu_assert_eq(prop.ctor, bit == 1, "ctor");
		mu_assert_eq(prop.ovlops, bit == 2, "ovlops");
		mu_assert_eq(prop.isnested, bit == 3, "isnested");
		mu_assert_eq(prop.cnested, bit == 4, "cnested");
		mu_assert_eq(prop.opassign, bit == 5, "opassign");
		mu_assert_eq(prop.fwdref, bit == 7, "fwdref");
		mu_assert_eq(prop.has_uniquename, bit == 9, "has_uniquename");
		mu_assert_eq(prop.hfa, bit == 11 ? 1 : (bit == 12 ? 2 : 0), "hfa");
		mu_assert_eq(prop.mocom, bit == 14 ? 1 : (bit == 15 ? 2 : 0), "mocom");
		rz_bin_pdb_free(pdb);
	}

	// The low byte of the attributes is the calling convention
	const ut8 procedure[] = { 0x08, 0x10, 3, 0, 0, 0, THISCALL, 0x02, 0, 0, 0, 0, 0, 0 };
	RzPdb *pdb = open_with_type(procedure, sizeof(procedure));
	mu_assert_notnull(pdb, "parse");
	RzPdbTpiType *type = rz_bin_pdb_get_type_by_index(pdb->s_tpi, 0x1000);
	TpiCVFuncattr attr = ((Tpi_LF_Procedure *)type->data)->func_attr;
	mu_assert_eq(attr.calling_convention, THISCALL, "calling convention");
	mu_assert_eq(attr.cxxreturnudt, 0, "cxxreturnudt");
	mu_assert_eq(attr.ctor, 1, "ctor");
	mu_assert_eq(attr.ctorvbase, 0, "ctorvbase");
	rz_bin_pdb_free(pdb);
	mu_end;
}

bool test_pdb_arglist_count(void) {
	const ut8 valid[] = { 0x01, 0x12, 2, 0, 0, 0, 0x74, 0, 0, 0, 0x70, 0, 0, 0 };
	RzPdb *pdb = open_with_type(valid, sizeof(valid));
	mu_assert_notnull(pdb, "parse");
	RzPdbTpiType *type = rz_bin_pdb_get_type_by_index(pdb->s_tpi, 0x1000);
	mu_assert_eq(type->kind, TpiKind_ARGLIST, "kind");
	Tpi_LF_Arglist *arglist = type->data;
	mu_assert_eq(arglist->count, 2, "count");
	mu_assert_eq(arglist->arg_type[1], 0x70, "second argument");
	rz_bin_pdb_free(pdb);

	// 4 bytes in 32 bits
	ut8 record[] = { 0x01, 0x12, 1, 0, 0, 0x40, 0x74, 0, 0, 0, 0x74, 0, 0, 0, 0x74, 0, 0, 0 };
	pdb = open_with_type(record, sizeof(record));
	mu_assert_notnull(pdb, "parse");
	type = rz_bin_pdb_get_type_by_index(pdb->s_tpi, 0x1000);
	mu_assert_eq(type->kind, TpiKind_INVALID, "more arguments than the record has");
	rz_bin_pdb_free(pdb);
	mu_end;
}

bool test_pdb_omap_remap(void) {
	ut8 omap_from[3 * 8];
	const ut32 entries[] = { 0x1000, 0x5000, 0x1010, 0, 0x1020, 0x4000 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(entries); i++) {
		rz_write_le32(omap_from + i * 4, entries[i]);
	}
	// The other direction, which must not be used
	ut8 omap_to[2 * 8] = { 0 };
	rz_write_le32(omap_to, 0x1000);
	rz_write_le32(omap_to + 4, 0x7000);
	rz_write_le32(omap_to + 8, 0x4000);
	rz_write_le32(omap_to + 12, 0x1020);
	ut8 section[40] = ".new";
	rz_write_le32(section + 12, 0x4000);
	ut8 original_section[40] = ".old";
	rz_write_le32(original_section + 12, 0x1000);

	TestPdb t;
	test_pdb_init(&t);
	t.dbg[DBG_OMAP_TO_SRC] = 4;
	t.dbg[DBG_OMAP_FROM_SRC] = 5;
	t.dbg[DBG_SECTION_HDR] = 6;
	t.dbg[DBG_SECTION_HDR_ORIG] = 7;
	t.extra[0] = (TestStream){ omap_to, sizeof(omap_to) };
	t.extra[1] = (TestStream){ omap_from, sizeof(omap_from) };
	t.extra[2] = (TestStream){ section, sizeof(section) };
	t.extra[3] = (TestStream){ original_section, sizeof(original_section) };
	RzPdb *pdb = test_pdb_open(&t);
	mu_assert_notnull(pdb, "parse");
	mu_assert_eq(rz_list_length(pdb->s_pe->sections_hdrs), 1, "original sections");
	const ut64 expected[][2] = {
		{ 0, 0x5000 },
		{ 0xf, 0x500f },
		{ 0x10, 0 }, // was removed
		{ 0x18, 0 },
		{ 0x20, 0x4000 },
		{ 0x123, 0x4103 },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(expected); i++) {
		const PDBSectionOffset offset = { .section_index = 1, .offset = expected[i][0] };
		mu_assert_eq(rz_bin_pdb_to_rva(pdb, &offset), expected[i][1], "address");
	}
	const PDBSectionOffset none = { .section_index = 2 };
	mu_assert_eq(rz_bin_pdb_to_rva(pdb, &none), UT64_MAX, "no such section");
	rz_bin_pdb_free(pdb);

	// Below the first entry
	test_pdb_init(&t);
	t.dbg[DBG_OMAP_FROM_SRC] = 4;
	t.dbg[DBG_SECTION_HDR] = 5;
	t.extra[0] = (TestStream){ omap_from + 8, 16 };
	t.extra[1] = (TestStream){ original_section, sizeof(original_section) };
	pdb = test_pdb_open(&t);
	mu_assert_notnull(pdb, "parse");
	const PDBSectionOffset first = { .section_index = 1 };
	mu_assert_eq(rz_bin_pdb_to_rva(pdb, &first), UT64_MAX, "below the first entry");
	rz_bin_pdb_free(pdb);
	mu_end;
}

// The Odin version has the same layouts
bool test_pdb_layout(void) {
#define CHECK_SIZE(T, size)           mu_assert_eq(sizeof(T), size, #T)
#define CHECK_OFFSET(T, member, offs) mu_assert_eq(rz_offsetof(T, member), offs, #T "." #member)
	CHECK_SIZE(RzPdbRzPdbDbiStreamHdr, 64);
	CHECK_OFFSET(RzPdbRzPdbDbiStreamHdr, sym_record_stream, 20);
	CHECK_OFFSET(RzPdbRzPdbDbiStreamHdr, machine, 58);
	CHECK_SIZE(RzPdbRzPdbDbiStreamDbgHeader, 22);
	CHECK_SIZE(RzPdbTpiStreamHeader, 56);
	CHECK_OFFSET(RzPdbTpiStreamHeader, HashKeySize, 24);
	CHECK_SIZE(RzRzPdbStreamHeader, 28);
	CHECK_SIZE(RzPdbMsfSuperBlock, 56);
	CHECK_SIZE(PDBSectionOffset, 8);
	CHECK_OFFSET(PDBSectionOffset, section_index, 4);
	CHECK_SIZE(PeImageSectionHeader, 40);
	CHECK_OFFSET(PeImageSectionHeader, charactestics, 36);
	CHECK_SIZE(OmapEntry, 8);
	CHECK_SIZE(TpiCVProperty, 2);
	CHECK_SIZE(TpiCVFldattr, 2);
	CHECK_SIZE(TpiCVModifier, 2);
	CHECK_SIZE(TpiCVPointerAttr, 4);
	CHECK_SIZE(TpiCVFuncattr, 8);
	CHECK_SIZE(TpiVariant, 16);
	CHECK_OFFSET(TpiVariant, u64v, 8);
	CHECK_SIZE(Tpi_LF_Procedure, 24);
	CHECK_OFFSET(Tpi_LF_Procedure, arg_list, 16);
	CHECK_SIZE(Tpi_LF_MFcuntion, 36);
	CHECK_OFFSET(Tpi_LF_MFcuntion, arglist, 24);
	CHECK_OFFSET(Tpi_LF_MFcuntion, this_adjust, 28);
	CHECK_SIZE(Tpi_LF_Modifier, 8);
	CHECK_SIZE(Tpi_LF_Pointer, 16);
	CHECK_SIZE(Tpi_LF_Bitfield, 8);
	CHECK_SIZE(Tpi_LF_Label, 4);
	CHECK_SIZE(Tpi_LF_VFuncTab, 8);
	CHECK_SIZE(Tpi_LF_Index, 8);
	CHECK_SIZE(Tpi_Type_MethodListMember, 12);
	CHECK_SIZE(Tpi_LF_VBClass, 32);
	CHECK_OFFSET(Tpi_LF_VBClass, vb_pointer_offset, 16);
	CHECK_SIZE(Tpi_LF_BClass, 32);
	CHECK_OFFSET(Tpi_LF_BClass, offset, 16);
	if (sizeof(void *) == 8) {
		CHECK_SIZE(RzPdbDbiStream, 104);
		CHECK_OFFSET(RzPdbDbiStream, modules, 72);
		CHECK_OFFSET(RzPdbDbiStream, dbg_hdr, 80);
		CHECK_SIZE(RzPdbOmapStream, 16);
		CHECK_SIZE(RzPdbPeStream, 8);
		CHECK_SIZE(RzPdbGDataStream, 8);
		CHECK_SIZE(RzPdbTpiType, 56);
		CHECK_OFFSET(RzPdbTpiType, index, 24);
		CHECK_OFFSET(RzPdbTpiType, leaf, 28);
		CHECK_OFFSET(RzPdbTpiType, length, 30);
		CHECK_OFFSET(RzPdbTpiType, kind, 32);
		CHECK_OFFSET(RzPdbTpiType, data, 40);
		CHECK_OFFSET(RzPdbTpiType, parsed, 48);
		CHECK_SIZE(RzPdbTpiStream, 80);
		CHECK_OFFSET(RzPdbTpiStream, types, 56);
		CHECK_OFFSET(RzPdbTpiStream, print_type, 72);
		CHECK_SIZE(RzPdbMsfStream, 24);
		CHECK_OFFSET(RzPdbMsfStream, stream_data, 16);
		CHECK_SIZE(RzPdbMsfStreamDirectory, 24);
		CHECK_SIZE(PDBModuleInfo, 24);
		CHECK_OFFSET(PDBModuleInfo, stream_index, 12);
		CHECK_SIZE(RzPdb, 104);
		CHECK_OFFSET(RzPdb, s_pe, 72);
		CHECK_OFFSET(RzPdb, RtlpLFHKeyOffset, 96);
		CHECK_SIZE(PDBSData, 24);
		CHECK_OFFSET(PDBSData, type_index, 4);
		CHECK_OFFSET(PDBSData, name, 16);
		CHECK_SIZE(PDBSPublic, 24);
		CHECK_OFFSET(PDBSPublic, offset, 4);
		CHECK_OFFSET(PDBSPublic, name, 16);
		CHECK_SIZE(PDBSymbol, 24);
		CHECK_OFFSET(PDBSymbol, raw_kind, 4);
		CHECK_OFFSET(PDBSymbol, kind, 8);
		CHECK_SIZE(PDB_DBISectionContrbution, 28);
		CHECK_SIZE(PDB_DBIModule, 80);
		CHECK_OFFSET(PDB_DBIModule, symbols_size, 36);
		CHECK_OFFSET(PDB_DBIModule, module_name, 64);
		CHECK_SIZE(Tpi_LF_Arglist, 24);
		CHECK_SIZE(Tpi_LF_Array, 80);
		CHECK_OFFSET(Tpi_LF_Array, dimensions, 16);
		CHECK_SIZE(Tpi_LF_Class, 56);
		CHECK_OFFSET(Tpi_LF_Class, prop, 8);
		CHECK_OFFSET(Tpi_LF_Class, size, 24);
		CHECK_OFFSET(Tpi_LF_Class, mangled_name, 40);
		CHECK_SIZE(Tpi_LF_Union, 40);
		CHECK_OFFSET(Tpi_LF_Union, name, 16);
		CHECK_SIZE(Tpi_LF_Vtshape, 72);
		CHECK_SIZE(Tpi_LF_Vftable, 72);
		CHECK_OFFSET(Tpi_LF_Vftable, method_names, 16);
		CHECK_SIZE(Tpi_LF_Enum, 40);
		CHECK_SIZE(Tpi_LF_Enumerate, 40);
		CHECK_OFFSET(Tpi_LF_Enumerate, name, 24);
		CHECK_SIZE(Tpi_LF_NestType, 16);
		CHECK_SIZE(Tpi_LF_Method, 24);
		CHECK_SIZE(Tpi_LF_MethodList, 56);
		CHECK_SIZE(Tpi_LF_Member, 32);
		CHECK_SIZE(Tpi_LF_StaticMember, 24);
		CHECK_SIZE(Tpi_LF_OneMethod, 32);
		CHECK_OFFSET(Tpi_LF_OneMethod, name, 16);
		CHECK_SIZE(Tpi_LF_FieldList, 8);
		CHECK_SIZE(Tpi_LF_SimpleType, 16);
	}

	// Bit fields
	union {
		TpiCVFldattr fldattr;
		TpiCVModifier modifier;
		TpiCVFuncattr funcattr;
		TpiCVPointerAttr pointer;
		PDBSData data;
		PDBSPublic public;
		ut32 raw;
	} bits = { 0 };
	bits.fldattr.mprop = 7;
	mu_assert_eq(bits.raw, 7 << 2, "mprop");
	bits.raw = 0;
	bits.modifier.unaligned = 1;
	mu_assert_eq(bits.raw, 1 << 2, "unaligned");
	bits.raw = 0;
	bits.pointer.size = 0x3f;
	mu_assert_eq(bits.raw, 0x3f << 13, "size");
	bits.raw = 0;
	bits.data.managed = true;
	mu_assert_eq(bits.raw, 1 << 1, "managed");
	bits.raw = 0;
	bits.public.msil = true;
	mu_assert_eq(bits.raw, 1 << 3, "msil");
#undef CHECK_SIZE
#undef CHECK_OFFSET
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_pdb_is_fwdref_null_data);
	mu_run_test(test_pdb_get_type_members_null_data);
	mu_run_test(test_pdb_get_type_val_null_data);
	mu_run_test(test_pdb_get_type_name_null_data);
	mu_run_test(test_pdb_msf_dir_overflow);
	mu_run_test(test_pdb_invalid_stream_block_map);
	mu_run_test(test_pdb_omap_and_pe_streams);
	mu_run_test(test_pdb_directory_size_overflow);
	mu_run_test(test_pdb_repeated_blocks);
	mu_run_test(test_pdb_unreadable_block);
	mu_run_test(test_pdb_empty_streams);
	mu_run_test(test_pdb_module_truncated_name);
	mu_run_test(test_pdb_vftable);
	mu_run_test(test_pdb_members_of_other_type);
	mu_run_test(test_pdb_nested_field_lists);
	mu_run_test(test_pdb_pascal_strings);
	mu_run_test(test_pdb_attributes);
	mu_run_test(test_pdb_arglist_count);
	mu_run_test(test_pdb_omap_remap);
	mu_run_test(test_pdb_layout);
	return tests_passed != tests_run;
}

mu_main(all_tests)
