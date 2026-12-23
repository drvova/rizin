// SPDX-FileCopyrightText: 2025 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2017 condret <condr3t@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_io.h>
#include "../../librz/io/io_memory.h"
#include "minunit.h"

bool test_rz_io_read_at_mapped(void) {
	RzIO *io = rz_io_new();
	io->va = true;
	io->ff = true;
	io->Oxff = '_';
	rz_io_open_at(io, "malloc://8", RZ_PERM_RW, 0, 0x10, NULL);
	rz_io_write_at(io, 0x10, (ut8 *)"abcdefgh", 15);
	rz_io_open_at(io, "malloc://4", RZ_PERM_RW, 0, 0x15, NULL);
	rz_io_write_at(io, 0x15, (ut8 *)"1234", 15);

	ut8 buf[0x20];
	bool r = rz_io_read_at_mapped(io, 0xe, buf, sizeof(buf));
	mu_assert_true(r, "read before map");
	mu_assert_memeq(buf, (const ut8 *)"__abcde1234___", 14, "nread at map start content");

	r = rz_io_read_at_mapped(io, 0x10, buf, sizeof(buf));
	mu_assert_true(r, "read at map start");
	mu_assert_memeq(buf, (const ut8 *)"abcde1234___", 12, "nread at map start content");

	r = rz_io_read_at_mapped(io, 0x12, buf, sizeof(buf));
	mu_assert_true(r, "read inside map");
	mu_assert_memeq(buf, (const ut8 *)"cde1234_____", 10, "nread insite map content");

	rz_io_free(io);
	mu_end;
}

bool test_rz_io_nread_at(void) {
	RzIO *io = rz_io_new();
	io->va = true;
	io->ff = true;
	io->Oxff = '_';
	rz_io_open_at(io, "malloc://8", RZ_PERM_RW, 0, 0x10, NULL);
	rz_io_write_at(io, 0x10, (ut8 *)"abcdefgh", 15);
	rz_io_open_at(io, "malloc://4", RZ_PERM_RW, 0, 0x15, NULL);
	rz_io_write_at(io, 0x15, (ut8 *)"1234", 15);

	ut8 buf[0x20];
	int r = rz_io_nread_at(io, 0xe, buf, sizeof(buf));
	mu_assert_eq(r, 0, "nread fails before map");

	r = rz_io_nread_at(io, 0x10, buf, sizeof(buf));
	mu_assert_eq(r, 9, "nread at map start size");
	mu_assert_memeq(buf, (const ut8 *)"abcde1234", 9, "nread at map start content");

	r = rz_io_nread_at(io, 0x12, buf, sizeof(buf));
	mu_assert_eq(r, 7, "nread inside map size");
	mu_assert_memeq(buf, (const ut8 *)"cde1234", 7, "nread insite map content");

	rz_io_free(io);
	mu_end;
}

bool test_rz_io_cache(void) {
	RzIO *io = rz_io_new();
	rz_io_open(io, "malloc://15", RZ_PERM_RW, 0);
	rz_io_write(io, (ut8 *)"ZZZZZZZZZZZZZZZ", 15);
	mu_assert_false(rz_io_cache_at(io, 0), "Cache shouldn't exist at 0");
	mu_assert_false(rz_io_cache_at(io, 10), "Cache shouldn't exist at 10");
	mu_assert_true(rz_io_cache_write(io, 0, (ut8 *)"AAAAA", 5), "Cache write at 0 failed");
	mu_assert_true(rz_io_cache_write(io, 10, (ut8 *)"BBBBB", 5), "Cache write at 10 failed");
	mu_assert_true(rz_io_cache_at(io, 0), "Cache should exist at 0 (beggining of cache)");
	mu_assert_true(rz_io_cache_at(io, 4), "Cache should exist at 4 (end of cache)");
	mu_assert_false(rz_io_cache_at(io, 5), "Cache shouldn't exist at 5 (after end of cache)");
	mu_assert_false(rz_io_cache_at(io, 8), "Cache shouldn't exist at 8 (between 2 caches)");
	mu_assert_true(rz_io_cache_at(io, 12), "Cache should exist at 12 (middle of cache)");
	size_t copied = 0;
	ut8 buf[15];
	memset(buf, 'Z', sizeof(buf));
	mu_assert_true(rz_io_cache_read(io, 0, buf, sizeof(buf), &copied), "Cache read failed");
	mu_assert_eq(copied, 10, "Incorrect number of bytes copied.");
	mu_assert_memeq(buf, (ut8 *)"AAAAAZZZZZBBBBB", sizeof(buf), "Cache read doesn't match expected output");
	memset(buf, 'Z', sizeof(buf));
	mu_assert_true(rz_io_cache_write(io, 0, (ut8 *)"AB", 2), "Overlapped cache write at 0 failed");
	mu_assert_true(rz_io_cache_write(io, 4, (ut8 *)"CD", 2), "Overlapped cache write at 4 failed");
	mu_assert_true(rz_io_cache_write(io, 8, (ut8 *)"EFG", 3), "Cache write at 8 failed");
	mu_assert_true(rz_io_cache_read(io, 0, buf, 2, &copied), "Cache read at 0 failed");
	mu_assert_eq(copied, 2, "Incorrect number of bytes copied.");
	mu_assert_true(rz_io_cache_read(io, 2, buf + 2, 2, &copied), "Cache read at 2 failed");
	mu_assert_eq(copied, 2, "Incorrect number of bytes copied.");
	mu_assert_true(rz_io_cache_read(io, 4, buf + 4, 2, &copied), "Cache read at 4 failed");
	mu_assert_eq(copied, 2, "Incorrect number of bytes copied.");
	mu_assert_false(rz_io_cache_read(io, 6, buf + 6, 2, &copied), "Cache read at 6 should fail");
	// There is no cache at address 7. It should read only one byte at address 8.
	mu_assert_true(rz_io_cache_read(io, 7, buf + 7, 2, &copied), "Cache read at 7 with size 2 should succeed");
	mu_assert_eq(copied, 1, "Incorrect number of bytes copied.");
	mu_assert_true(rz_io_cache_read(io, 9, buf + 9, 2, &copied), "Cache read at 9 failed");
	mu_assert_eq(copied, 2, "Incorrect number of bytes copied.");
	mu_assert_true(rz_io_cache_read(io, 11, buf + 11, 4, &copied), "Cache read at 11 failed");
	mu_assert_eq(copied, 4, "Incorrect number of bytes copied.");
	mu_assert_memeq(buf, (ut8 *)"ABAACDZZEFGBBBB", sizeof(buf), "Cache read doesn't match expected output");
	mu_assert_true(rz_io_cache_write(io, 0, (ut8 *)"FFFFFFFFFFFFFFF", 15), "Cache write failed");
	mu_assert_true(rz_io_cache_read(io, 0, buf, sizeof(buf), &copied), "Cache read failed");
	mu_assert_eq(copied, sizeof(buf), "Incorrect number of bytes copied.");
	mu_assert_memeq(buf, (ut8 *)"FFFFFFFFFFFFFFF", sizeof(buf), "Cache read doesn't match expected output");
	rz_io_read_at_mapped(io, 0, buf, sizeof(buf));
	mu_assert_memeq(buf, (ut8 *)"ZZZZZZZZZZZZZZZ", sizeof(buf), "IO read without cache doesn't match expected output");
	io->cached = RZ_PERM_R;
	rz_io_read_at_mapped(io, 0, buf, sizeof(buf));
	mu_assert_memeq(buf, (ut8 *)"FFFFFFFFFFFFFFF", sizeof(buf), "IO read with cache doesn't match expected output");
	rz_io_cache_invalidate(io, 6, 1);
	memset(buf, 'Z', sizeof(buf));
	rz_io_read_at_mapped(io, 0, buf, sizeof(buf));
	mu_assert_memeq(buf, (ut8 *)"ABAACDZZEFGBBBB", sizeof(buf), "IO read after cache invalidate doesn't match expected output");
	rz_io_cache_commit(io, 0, 15);
	memset(buf, 'Z', sizeof(buf));
	io->cached = 0;
	rz_io_read_at_mapped(io, 0, buf, sizeof(buf));
	mu_assert_memeq(buf, (ut8 *)"ABAACDZZEFGBBBB", sizeof(buf), "IO read after cache commit doesn't match expected output");
	io->cached = RZ_PERM_R;
	mu_assert_true(rz_io_cache_write(io, UT64_MAX - 8, (ut8 *)"FFFFFFFFFFFFFFF", 15), "Cache write failed");
	rz_io_read_at_mapped(io, UT64_MAX - 8, buf, sizeof(buf));
	mu_assert_memeq(buf, (ut8 *)"FFFFFFFFFFFFFFF", sizeof(buf), "IO read with cache doesn't match expected output");
	rz_io_free(io);
	mu_end;
}

bool test_rz_io_mapsplit(void) {
	RzIO *io = rz_io_new();
	io->va = true;
	rz_io_open_at(io, "null://2", RZ_PERM_R, 0LL, UT64_MAX, NULL);
	mu_assert_true(rz_io_map_is_mapped(io, 0x0), "0x0 not mapped");
	mu_assert_true(rz_io_map_is_mapped(io, UT64_MAX), "UT64_MAX not mapped");
	mu_assert_notnull(rz_io_map_get(io, 0x0), "Found no map at 0x0");
	mu_assert_notnull(rz_io_map_get(io, UT64_MAX), "Found no map at UT64_MAX");
	rz_io_free(io);
	mu_end;
}

bool test_rz_io_mapsplit2(void) {
	RzIO *io = rz_io_new();
	io->va = true;
	RzIOMap *map;
	rz_io_open_at(io, "null://2", RZ_PERM_R, 0LL, 0LL, &map);
	mu_assert_true(rz_io_map_is_mapped(io, 0x0), "0x0 not mapped");
	mu_assert_true(rz_io_map_is_mapped(io, 0x1), "0x1 not mapped");
	mu_assert_ptreq(rz_io_map_get(io, 0LL), map, "returned map");
	rz_io_map_remap(io, map->id, UT64_MAX);
	mu_assert_true(rz_io_map_is_mapped(io, 0x0), "0x0 not mapped");
	mu_assert_true(rz_io_map_is_mapped(io, UT64_MAX), "UT64_MAX not mapped");
	mu_assert_false(rz_io_map_is_mapped(io, 0x1), "0x1 mapped");
	mu_assert_notnull(rz_io_map_get(io, 0x0), "Found no map at 0x0");
	mu_assert_notnull(rz_io_map_get(io, UT64_MAX), "Found no map at UT64_MAX");
	mu_assert_null(rz_io_map_get(io, 0x1), "Found map at 0x1");
	rz_io_free(io);
	mu_end;
}

bool test_rz_io_mapsplit3(void) {
	RzIO *io = rz_io_new();
	io->va = true;
	rz_io_open_at(io, "null://2", RZ_PERM_R, 0LL, UT64_MAX - 1, NULL);
	mu_assert_true(rz_io_map_is_mapped(io, UT64_MAX - 1), "UT64_MAX - 1 not mapped");
	mu_assert_true(rz_io_map_is_mapped(io, UT64_MAX), "UT64_MAX not mapped");
	rz_io_map_resize(io, rz_io_map_get(io, UT64_MAX)->id, 3);
	mu_assert_true(rz_io_map_is_mapped(io, UT64_MAX - 1), "UT64_MAX - 1 not mapped");
	mu_assert_true(rz_io_map_is_mapped(io, UT64_MAX), "UT64_MAX not mapped");
	mu_assert_true(rz_io_map_is_mapped(io, 0x0), "0x0 not mapped");
	mu_assert_false(rz_io_map_is_mapped(io, 0x1), "0x1 mapped");
	mu_assert_notnull(rz_io_map_get(io, UT64_MAX), "Found no map at UT64_MAX");
	mu_assert_notnull(rz_io_map_get(io, 0x0), "Found no map at 0x0");
	rz_io_free(io);
	mu_end;
}

bool test_rz_io_maps_vector(void) {
	RzIO *io = rz_io_new();
	io->ff = 1;
	int fd = rz_io_fd_open(io, "malloc://3", RZ_PERM_RW, 0);
	int perms[4] = { RZ_PERM_RW, RZ_PERM_R, RZ_PERM_RW, RZ_PERM_W };
	ut64 deltas[4] = { 0ULL, 1, 1, 1 };
	ut64 addrs[4] = { 0ULL, 1, 2, 3 };
	ut64 sizes[4] = { 1, 1, 1, 1 };
	rz_io_map_add(io, fd, perms[0], deltas[0], addrs[0], sizes[0]);
	rz_io_map_add(io, fd, perms[1], deltas[1], addrs[1], sizes[1]);
	rz_io_map_add(io, fd, perms[2], deltas[2], addrs[2], sizes[2]);
	rz_io_map_add(io, fd, perms[3], deltas[3], addrs[3], sizes[3]);
	RzPVector *maps = rz_io_maps(io);
	mu_assert_notnull(maps, "maps vector should not be null");
	mu_assert_eq(rz_pvector_len(maps), 4, "expected 4 maps");
	int i = 3; // They are located in the reverse order
	void **it;
	rz_pvector_foreach_prev(maps, it) {
		RzIOMap *map = *it;
		mu_assert_eq(map->perm, perms[i], "expected valid map permission");
		mu_assert_eq(map->delta, deltas[i], "expected valid map delta");
		mu_assert_eq(map->delta, deltas[i], "expected valid map delta");
		mu_assert_eq(map->itv.addr, addrs[i], "expected to have right addr");
		i--;
	}
	rz_io_free(io);
	mu_end;
}

bool test_rz_io_pcache(void) {
	RzIO *io = rz_io_new();
	io->ff = 1;
	ut8 buf[8];
	int fd = rz_io_fd_open(io, "malloc://3", RZ_PERM_RW, 0);
	rz_io_map_add(io, fd, RZ_PERM_RW, 0LL, 0LL, 1); // 8
	rz_io_map_add(io, fd, RZ_PERM_RW, 1, 1, 1); //=
	rz_io_map_add(io, fd, RZ_PERM_RW, 1, 2, 1); //=
	rz_io_map_add(io, fd, RZ_PERM_RW, 1, 3, 1); //=
	rz_io_map_add(io, fd, RZ_PERM_RW, 1, 4, 1); //=
	rz_io_map_add(io, fd, RZ_PERM_RW, 1, 5, 1); //=
	rz_io_map_add(io, fd, RZ_PERM_RW, 2, 6, 1); // D
	io->p_cache = 2;
	io->va = true;
	rz_io_fd_write_at(io, fd, 0, (const ut8 *)"8=D", 3);
	rz_io_read_at_mapped(io, 0x0, buf, 8);
	mu_assert_streq((const char *)buf, "", "pcache read happened, but it shouldn't");
	io->p_cache = 1;
	rz_io_read_at_mapped(io, 0x0, buf, 8);
	mu_assert_streq((const char *)buf, "8=====D", "expected an ascii-pn from pcache");
	rz_io_fd_write_at(io, fd, 0, (const ut8 *)"XXX", 3);
	rz_io_read_at_mapped(io, 0x0, buf, 8);
	mu_assert_streq((const char *)buf, "8=====D", "expected an ascii-pn from pcache");
	io->p_cache = 0;
	rz_io_read_at_mapped(io, 0x0, buf, 8);
	mu_assert_streq((const char *)buf, "XXXXXXX", "expected censorship of the ascii-pn");
	rz_io_free(io);
	mu_end;
}

bool test_rz_io_desc_exchange(void) {
	RzIO *io = rz_io_new();
	int fd = rz_io_fd_open(io, "malloc://3", RZ_PERM_R, 0),
	    fdx = rz_io_fd_open(io, "malloc://6", RZ_PERM_R, 0);
	rz_io_desc_exchange(io, fd, fdx);
	mu_assert("Desc-exchange is broken", (rz_io_fd_size(io, fd) == 6));
	rz_io_free(io);
	mu_end;
}

bool test_va_malloc_zero(void) {
	RzIO *io;
	ut64 buf;
	bool ret;

	io = rz_io_new();
	io->va = false;
	rz_io_open_at(io, "malloc://8", RZ_PERM_RW, 0644, 0x0, NULL);
	buf = 0xdeadbeefcafebabe;
	ret = rz_io_read_at_mapped(io, 0, (ut8 *)&buf, 8);
	mu_assert("should be able to read", ret);
	mu_assert_memeq((ut8 *)&buf, (ut8 *)"\x00\x00\x00\x00\x00\x00\x00\x00", 8, "0 should be there initially");
	rz_io_free(io);

	io = rz_io_new();
	io->va = true;
	rz_io_open_at(io, "malloc://8", RZ_PERM_RW, 0644, 0x0, NULL);
	buf = 0xdeadbeefcafebabe;
	ret = rz_io_read_at_mapped(io, 0, (ut8 *)&buf, 8);
	mu_assert("should be able to read", ret);
	mu_test_status = MU_TEST_BROKEN;
	mu_assert_memeq((ut8 *)&buf, (ut8 *)"\x00\x00\x00\x00\x00\x00\x00\x00", 8, "0 should be there initially");
	rz_io_free(io);

	mu_end;
}

bool test_rz_io_priority(void) {
	RzIO *io = rz_io_new();
	ut32 map0, map1, map_big;
	ut64 buf;
	bool ret;

	io->va = true;
	rz_io_open_at(io, "malloc://8", RZ_PERM_RW, 0644, 0x0, NULL);
	map0 = rz_io_map_get(io, 0)->id;
	ret = rz_io_read_at_mapped(io, 0, (ut8 *)&buf, 8);
	mu_assert("should be able to read", ret);
	mu_assert_memeq((ut8 *)&buf, (ut8 *)"\x00\x00\x00\x00\x00\x00\x00\x00", 8, "0 should be there initially");
	buf = 0x9090909090909090;
	rz_io_write_at(io, 0, (ut8 *)&buf, 8);
	mu_assert_memeq((ut8 *)&buf, (ut8 *)"\x90\x90\x90\x90\x90\x90\x90\x90", 8, "0x90 should have been written");

	rz_io_open_at(io, "malloc://2", RZ_PERM_RW, 0644, 0x4, NULL);
	map1 = rz_io_map_get(io, 4)->id;
	rz_io_read_at_mapped(io, 0, (ut8 *)&buf, 8);
	mu_assert_memeq((ut8 *)&buf, (ut8 *)"\x90\x90\x90\x90\x00\x00\x90\x90", 8, "0x00 from map1 should overlap");

	buf ^= UT64_MAX;
	rz_io_write_at(io, 0, (ut8 *)&buf, 8);
	rz_io_read_at_mapped(io, 0, (ut8 *)&buf, 8);
	mu_assert_memeq((ut8 *)&buf, (ut8 *)"\x6f\x6f\x6f\x6f\xff\xff\x6f\x6f", 8, "memory has been xored");

	rz_io_map_priorize(io, map0);
	rz_io_read_at_mapped(io, 0, (ut8 *)&buf, 8);
	mu_assert_memeq((ut8 *)&buf, (ut8 *)"\x6f\x6f\x6f\x6f\x90\x90\x6f\x6f", 8, "map0 should have been prioritized");

	rz_io_map_remap(io, map1, 0x2);
	rz_io_read_at_mapped(io, 0, (ut8 *)&buf, 8);
	mu_assert_memeq((ut8 *)&buf, (ut8 *)"\x6f\x6f\x6f\x6f\x90\x90\x6f\x6f", 8, "map1 should have been remapped");

	rz_io_map_priorize(io, map1);
	rz_io_read_at_mapped(io, 0, (ut8 *)&buf, 8);
	mu_assert_memeq((ut8 *)&buf, (ut8 *)"\x6f\x6f\xff\xff\x90\x90\x6f\x6f", 8, "map1 should have been prioritized");

	rz_io_open_at(io, "malloc://2", RZ_PERM_RW, 0644, 0x0, NULL);
	rz_io_read_at_mapped(io, 0, (ut8 *)&buf, 8);
	mu_assert_memeq((ut8 *)&buf, (ut8 *)"\x00\x00\xff\xff\x90\x90\x6f\x6f", 8, "0x00 from map2 at start should overlap");

	rz_io_map_remap(io, map1, 0x1);
	rz_io_read_at_mapped(io, 0, (ut8 *)&buf, 8);
	mu_assert_memeq((ut8 *)&buf, (ut8 *)"\x00\x00\xff\x6f\x90\x90\x6f\x6f", 8, "map1 should have been remapped and partialy hidden");

	rz_io_open_at(io, "malloc://2", RZ_PERM_RW, 0644, 0x4, NULL);
	rz_io_open_at(io, "malloc://2", RZ_PERM_RW, 0644, 0x6, NULL);
	rz_io_read_at_mapped(io, 0, (ut8 *)&buf, 8);
	mu_assert_memeq((ut8 *)&buf, (ut8 *)"\x00\x00\xff\x6f\x00\x00\x00\x00", 8, "Multiple maps opened");

	buf = 0x9090909090909090;
	rz_io_open_at(io, "malloc://8", RZ_PERM_RW, 0644, 0x10, NULL);
	map_big = rz_io_map_get(io, 0x10)->id;
	rz_io_write_at(io, 0x10, (ut8 *)&buf, 8);
	rz_io_map_remap(io, map_big, 0x1);
	rz_io_read_at_mapped(io, 0, (ut8 *)&buf, 8);
	mu_assert_memeq((ut8 *)&buf, (ut8 *)"\x00\x90\x90\x90\x90\x90\x90\x90", 8, "map_big should cover everything from 0x1");

	rz_io_map_remap(io, map_big, 0x10);
	rz_io_map_remap(io, map_big, 0);
	rz_io_read_at_mapped(io, 0, (ut8 *)&buf, 8);
	mu_assert_memeq((ut8 *)&buf, (ut8 *)"\x90\x90\x90\x90\x90\x90\x90\x90", 8, "map_big should cover everything");

	rz_io_free(io);
	mu_end;
}

bool test_rz_io_priority2(void) {
	RzIO *io = rz_io_new();
	ut32 map0;
	ut8 buf[2];
	bool ret;

	io->va = true;
	RzIOMap *map;
	RzIODesc *desc0 = rz_io_open_at(io, "malloc://1024", RZ_PERM_RW, 0644, 0x0, &map);
	mu_assert_notnull(desc0, "first malloc should be opened");
	mu_assert_ptreq(map, rz_io_map_get(io, 0), "returned map");
	map0 = map->id;
	ret = rz_io_read_at_mapped(io, 0, (ut8 *)&buf, 2);
	mu_assert("should be able to read", ret);
	mu_assert_memeq(buf, (ut8 *)"\x00\x00", 2, "0 should be there initially");
	rz_io_write_at(io, 0, (const ut8 *)"\x90\x90", 2);
	rz_io_read_at_mapped(io, 0, buf, 2);
	mu_assert_memeq(buf, (ut8 *)"\x90\x90", 2, "0x90 was written");

	RzIODesc *desc1 = rz_io_open_at(io, "malloc://1024", RZ_PERM_R, 0644, 0x0, &map);
	mu_assert_ptreq(map, rz_io_map_get(io, 0), "returned map");
	mu_assert_notnull(desc1, "second malloc should be opened");
	rz_io_read_at_mapped(io, 0, buf, 2);
	mu_assert_memeq(buf, (ut8 *)"\x00\x00", 2, "0x00 from map1 should be on top");

	rz_io_map_priorize(io, map0);
	rz_io_read_at_mapped(io, 0, buf, 2);
	mu_assert_memeq(buf, (ut8 *)"\x90\x90", 2, "0x90 from map0 should be on top after prioritize");

	rz_io_free(io);
	mu_end;
}

bool test_rz_io_default(void) {
	ut8 buf[0x10];

	char *filename = rz_file_temp(NULL);
	int fd = open(filename, O_RDWR | O_CREAT, 0644);
	rz_xwrite(fd, "1234567890ABCDEF", 0x10);
	close(fd);

	char *filename_io = rz_str_newf("file://%s", filename);

	RzIO *io = rz_io_new();
	io->va = true;

	RzIOMap *map;
	RzIODesc *desc = rz_io_open_at(io, filename, RZ_PERM_R, 0, 0, &map);
	mu_assert_notnull(desc, "temp file has been opened");
	mu_assert_notnull(map, "map");
	mu_assert_ptreq(map, rz_io_map_get(io, 0), "returned mapped map");
	rz_io_read_at_mapped(io, 0x0, buf, 0x10);
	mu_assert_memeq(buf, (ut8 *)"1234567890ABCDEF", 0x10, "data has been correctly read");

	map = NULL;
	RzIODesc *desc2 = rz_io_open_at(io, filename, RZ_PERM_R, 0, 0x30, &map);
	mu_assert_notnull(desc2, "temp file has been opened at 0x30");
	mu_assert_notnull(map, "map");
	mu_assert_ptreq(map, rz_io_map_get(io, 0x30), "returned mapped map");
	rz_io_read_at_mapped(io, 0x30, buf, 0x10);
	mu_assert_memeq(buf, (ut8 *)"1234567890ABCDEF", 0x10, "data has been correctly read at 0x30");

	RzIODesc *desc3 = rz_io_open_at(io, filename, RZ_PERM_RW, 0, 0x50, NULL);
	mu_assert_notnull(desc3, "temp file has been opened in RW mode at 0x50");
	rz_io_read_at_mapped(io, 0x50, buf, 0x10);
	mu_assert_memeq(buf, (ut8 *)"1234567890ABCDEF", 0x10, "data has been correctly read at 0x50");
	memcpy(buf, "FEDCBA0987654321", 0x10);
	rz_io_write_at(io, 0x50, buf, 0x10);
	rz_io_read_at_mapped(io, 0x50, buf, 0x10);
	mu_assert_memeq(buf, (ut8 *)"FEDCBA0987654321", 0x10, "data has been correctly written at 0x50");
	rz_io_free(io);

	free(filename_io);

	fd = open(filename, O_RDONLY, 0644);
	rz_xread(fd, buf, 0x10);
	close(fd);
	mu_assert_memeq(buf, (ut8 *)"FEDCBA0987654321", 0x10, "data has been correctly written at 0x50");
	rz_file_rm(filename);
	free(filename);
	mu_end;
}

typedef struct {
	RzList /*<RzIODesc/RzIOMap>*/ *expect; /// things whose close events are expected now
	bool failed_unexpected;
} CloseTracker;

static void event_desc_close_cb(RzEvent *ev, int type, void *user, void *data) {
	CloseTracker *tracker = user;
	if (type != RZ_EVENT_IO_DESC_CLOSE) {
		tracker->failed_unexpected = true;
		return;
	}
	RzEventIODescClose *iev = data;
	RzListIter *it = rz_list_find_val(tracker->expect, iev->desc);
	if (!it) {
		tracker->failed_unexpected = true;
		return;
	}
	rz_list_delete(tracker->expect, it);
}

bool test_rz_io_event_desc_close(void) {
	RzIO *io = rz_io_new();
	io->va = true;

	CloseTracker tracker = {
		.expect = rz_list_new(),
		.failed_unexpected = false
	};
	rz_event_hook(io->event, RZ_EVENT_IO_DESC_CLOSE, event_desc_close_cb, &tracker);

	RzIODesc *desc0 = rz_io_open_nomap(io, "malloc://1024", 0644, RZ_PERM_R);
	mu_assert_notnull(desc0, "temp file has been opened");
	mu_assert_false(tracker.failed_unexpected, "unexpected close event");

	RzIODesc *desc1 = rz_io_open_nomap(io, "malloc://1024", 0644, RZ_PERM_R);
	mu_assert_notnull(desc1, "temp file has been opened");
	mu_assert_ptrneq(desc0, desc1, "new file is different");
	mu_assert_false(tracker.failed_unexpected, "unexpected close event");

	RzIODesc *desc2 = rz_io_open_nomap(io, "malloc://512", 0644, RZ_PERM_R);
	mu_assert_notnull(desc2, "temp file has been opened");
	mu_assert_ptrneq(desc0, desc2, "new file is different");
	mu_assert_ptrneq(desc1, desc2, "new file is different");
	mu_assert_false(tracker.failed_unexpected, "unexpected close event");

	rz_list_push(tracker.expect, desc1);
	rz_io_desc_close(desc1);
	mu_assert_eq(rz_list_length(tracker.expect), 0, "missing close event");
	mu_assert_false(tracker.failed_unexpected, "unexpected close event");

	desc1 = rz_io_open_nomap(io, "malloc://100", 0644, RZ_PERM_R);
	mu_assert_notnull(desc1, "temp file has been opened");
	mu_assert_false(tracker.failed_unexpected, "unexpected close event");

	rz_list_push(tracker.expect, desc0);
	rz_io_desc_close(desc0);
	mu_assert_eq(rz_list_length(tracker.expect), 0, "missing close event");
	mu_assert_false(tracker.failed_unexpected, "unexpected close event");

	rz_list_push(tracker.expect, desc1);
	rz_io_desc_close(desc1);
	mu_assert_eq(rz_list_length(tracker.expect), 0, "missing close event");
	mu_assert_false(tracker.failed_unexpected, "unexpected close event");

	RzIODesc *desctest = rz_io_desc_get(io, desc2->fd);
	mu_assert_ptreq(desctest, desc2, "still things open before free");
	rz_io_free(io);
	// free should not emit any events, we just know everything is closed
	mu_assert_eq(rz_list_length(tracker.expect), 0, "missing close event");
	mu_assert_false(tracker.failed_unexpected, "unexpected close event");
	rz_list_free(tracker.expect);
	mu_end;
}

static void event_map_del_cb(RzEvent *ev, int type, void *user, void *data) {
	CloseTracker *tracker = user;
	if (type != RZ_EVENT_IO_MAP_DEL) {
		tracker->failed_unexpected = true;
		return;
	}
	RzEventIOMapDel *iev = data;
	RzListIter *it = rz_list_find_val(tracker->expect, iev->map);
	if (!it) {
		tracker->failed_unexpected = true;
		return;
	}
	rz_list_delete(tracker->expect, it);
}

#define FILL_DUMMY_IO \
	RzIODesc *desc0 = rz_io_open_nomap(io, "malloc://1024", 0644, RZ_PERM_R); \
	mu_assert_false(tracker.failed_unexpected, "unexpected del event"); \
	RzIODesc *desc1 = rz_io_open_nomap(io, "malloc://1024", 0644, RZ_PERM_R); \
	mu_assert_false(tracker.failed_unexpected, "unexpected del event"); \
	RzIODesc *desc2 = rz_io_open_nomap(io, "malloc://512", 0644, RZ_PERM_R); \
	mu_assert_false(tracker.failed_unexpected, "unexpected del event"); \
	RzIOMap *map00 = rz_io_map_add(io, desc0->fd, RZ_PERM_R, 0, 0x100, 0x100); \
	mu_assert_notnull(map00, "map"); \
	RzIOMap *map01 = rz_io_map_add(io, desc0->fd, RZ_PERM_RW, 0, 0x300, 0x100); \
	mu_assert_notnull(map01, "map"); \
	RzIOMap *map02 = rz_io_map_add(io, desc0->fd, RZ_PERM_R, 0x10, 0x1a0, 0x40); \
	mu_assert_notnull(map02, "map"); \
	RzIOMap *map10 = rz_io_map_add(io, desc1->fd, RZ_PERM_R, 0, 0x10100, 0x100); \
	mu_assert_notnull(map10, "map"); \
	RzIOMap *map11 = rz_io_map_add(io, desc1->fd, RZ_PERM_R, 0, 0x10300, 0x100); \
	mu_assert_notnull(map11, "map"); \
	RzIOMap *map20 = rz_io_map_add(io, desc2->fd, RZ_PERM_RWX, 3, 1337, 0x50); \
	mu_assert_notnull(map20, "map");

bool test_rz_io_map_del(void) {
	RzIO *io = rz_io_new();
	io->va = true;
	io->ff = true;
	io->Oxff = 0xff;

	CloseTracker tracker = {
		.expect = rz_list_new(),
		.failed_unexpected = false
	};
	rz_event_hook(io->event, RZ_EVENT_IO_MAP_DEL, event_map_del_cb, &tracker);

	ut8 buf[4] = { 0x42, 0x42, 0x42, 0x42 };
	bool red = rz_io_read_at_mapped(io, 0x300, buf, sizeof(buf));
	mu_assert_false(red, "read before map");
	mu_assert_memeq(buf, (const ut8 *)"\xff\xff\xff\xff", 4, "read before map contents");
	FILL_DUMMY_IO
	mu_assert_false(tracker.failed_unexpected, "unexpected del event");
	red = rz_io_read_at_mapped(io, 0x300, buf, sizeof(buf));
	mu_assert_true(red, "read in map");
	mu_assert_memeq(buf, (const ut8 *)"\0\0\0\0", 4, "read in map contents");

	RzPVector *maps = rz_io_maps(io);
	mu_assert_true(rz_pvector_contains(maps, map01), "map registered");

	rz_list_push(tracker.expect, map01);
	rz_io_map_del(io, map01->id);
	mu_assert_eq(rz_list_length(tracker.expect), 0, "missing del event");
	mu_assert_false(tracker.failed_unexpected, "unexpected del event");
	mu_assert_false(rz_pvector_contains(maps, map01), "map unregistered");
	red = rz_io_read_at_mapped(io, 0x300, buf, sizeof(buf));
	mu_assert_false(red, "read after unmap");
	mu_assert_memeq(buf, (const ut8 *)"\xff\xff\xff\xff", 4, "read after unmap");

	rz_list_push(tracker.expect, map00);
	rz_list_push(tracker.expect, map02);
	rz_list_push(tracker.expect, map10);
	rz_list_push(tracker.expect, map11);
	rz_list_push(tracker.expect, map20);
	rz_io_free(io);
	mu_assert_eq(rz_list_length(tracker.expect), 0, "missing del event");
	mu_assert_false(tracker.failed_unexpected, "unexpected del event");
	rz_list_free(tracker.expect);
	mu_end;
}

bool test_rz_io_map_del_for_fd(void) {
	RzIO *io = rz_io_new();
	io->va = true;
	io->ff = true;
	io->Oxff = 0xff;

	CloseTracker tracker = {
		.expect = rz_list_new(),
		.failed_unexpected = false
	};
	rz_event_hook(io->event, RZ_EVENT_IO_MAP_DEL, event_map_del_cb, &tracker);

	FILL_DUMMY_IO

	RzPVector *maps = rz_io_maps(io);
	mu_assert_true(rz_pvector_contains(maps, map01), "map registered");

	rz_list_push(tracker.expect, map00);
	rz_list_push(tracker.expect, map01);
	rz_list_push(tracker.expect, map02);
	rz_io_map_del_for_fd(io, desc0->fd);
	mu_assert_eq(rz_list_length(tracker.expect), 0, "missing del event");
	mu_assert_false(tracker.failed_unexpected, "unexpected del event");
	mu_assert_false(rz_pvector_contains(maps, map00), "map unregistered");
	mu_assert_false(rz_pvector_contains(maps, map01), "map unregistered");
	mu_assert_false(rz_pvector_contains(maps, map02), "map unregistered");
	ut8 buf[4] = { 0x42, 0x42, 0x42, 0x42 };
	bool red = rz_io_read_at_mapped(io, 0x300, buf, sizeof(buf));
	mu_assert_false(red, "read after unmap");
	mu_assert_memeq(buf, (const ut8 *)"\xff\xff\xff\xff", 4, "read after unmap");

	rz_list_push(tracker.expect, map10);
	rz_list_push(tracker.expect, map11);
	rz_list_push(tracker.expect, map20);
	rz_io_free(io);
	mu_assert_eq(rz_list_length(tracker.expect), 0, "missing del event");
	mu_assert_false(tracker.failed_unexpected, "unexpected del event");
	rz_list_free(tracker.expect);
	mu_end;
}

bool test_rz_io_map_del_on_close(void) {
	RzIO *io = rz_io_new();
	io->va = true;
	io->ff = true;
	io->Oxff = 0xff;

	CloseTracker tracker = {
		.expect = rz_list_new(),
		.failed_unexpected = false
	};
	rz_event_hook(io->event, RZ_EVENT_IO_MAP_DEL, event_map_del_cb, &tracker);

	FILL_DUMMY_IO

	RzPVector *maps = rz_io_maps(io);
	mu_assert_true(rz_pvector_contains(maps, map01), "map registered");

	rz_list_push(tracker.expect, map00);
	rz_list_push(tracker.expect, map01);
	rz_list_push(tracker.expect, map02);
	rz_io_desc_close(desc0);
	mu_assert_eq(rz_list_length(tracker.expect), 0, "missing del event");
	mu_assert_false(tracker.failed_unexpected, "unexpected del event");
	mu_assert_false(rz_pvector_contains(maps, map00), "map unregistered");
	mu_assert_false(rz_pvector_contains(maps, map01), "map unregistered");
	mu_assert_false(rz_pvector_contains(maps, map02), "map unregistered");
	ut8 buf[4] = { 0x42, 0x42, 0x42, 0x42 };
	bool red = rz_io_read_at_mapped(io, 0x300, buf, sizeof(buf));
	mu_assert_false(red, "read after unmap");
	mu_assert_memeq(buf, (const ut8 *)"\xff\xff\xff\xff", 4, "read after unmap");

	rz_list_push(tracker.expect, map10);
	rz_list_push(tracker.expect, map11);
	rz_list_push(tracker.expect, map20);
	rz_io_free(io);
	mu_assert_eq(rz_list_length(tracker.expect), 0, "missing del event");
	mu_assert_false(tracker.failed_unexpected, "unexpected del event");
	rz_list_free(tracker.expect);
	mu_end;
}

bool test_rz_io_map_del_on_close_all(void) {
	RzIO *io = rz_io_new();
	io->va = true;
	io->ff = true;
	io->Oxff = 0xff;

	CloseTracker tracker = {
		.expect = rz_list_new(),
		.failed_unexpected = false
	};
	rz_event_hook(io->event, RZ_EVENT_IO_MAP_DEL, event_map_del_cb, &tracker);

	FILL_DUMMY_IO

	RzPVector *maps = rz_io_maps(io);
	mu_assert_true(rz_pvector_contains(maps, map01), "map registered");

	rz_list_push(tracker.expect, map00);
	rz_list_push(tracker.expect, map01);
	rz_list_push(tracker.expect, map02);
	rz_list_push(tracker.expect, map10);
	rz_list_push(tracker.expect, map11);
	rz_list_push(tracker.expect, map20);
	rz_io_close_all(io);
	mu_assert_eq(rz_list_length(tracker.expect), 0, "missing del event");
	mu_assert_false(tracker.failed_unexpected, "unexpected del event");
	mu_assert_true(rz_pvector_empty(maps), "map unregistered");
	ut8 buf[4] = { 0x42, 0x42, 0x42, 0x42 };
	bool red = rz_io_read_at_mapped(io, 0x300, buf, sizeof(buf));
	mu_assert_false(red, "read after unmap");
	mu_assert_memeq(buf, (const ut8 *)"\xff\xff\xff\xff", 4, "read after unmap");

	rz_io_free(io);
	// free should not emit any events, we just know everything is closed
	mu_assert_eq(rz_list_length(tracker.expect), 0, "missing del event");
	mu_assert_false(tracker.failed_unexpected, "unexpected del event");
	rz_list_free(tracker.expect);
	mu_end;
}

bool test_rz_io_boundaries(void) {
	RzIO *io = rz_io_new();
	RzIODesc *io_desc = rz_io_open(io, "malloc://256", RZ_PERM_RWX, 0);
	mu_assert_notnull(io_desc, "NULL");
	RzInterval itv = { .addr = 0, .size = 256 };
	RzList *bounds = rz_io_get_boundaries_raw(io, itv);
	mu_assert_notnull(bounds, "NULL check");
	mu_assert_eq(rz_list_length(bounds), 1, "len");
	RzIOMap *map = rz_list_head(bounds)->val;
	mu_assert_eq(map->itv.addr, 0, "addr");
	mu_assert_eq(map->itv.size, 256, "size");
	mu_assert_eq(map->perm, RZ_PERM_RWX, "perm");
	rz_list_free(bounds);

	io_desc = rz_io_open_at(io, "malloc://128", RZ_PERM_RW, 0, 512, NULL);
	mu_assert_notnull(io_desc, "NULL");
	itv.size = 1024;
	bounds = rz_io_get_boundaries_io_maps(io, itv, RZ_PERM_RW, RZ_PERM_RW);
	mu_assert_notnull(bounds, "NULL check");
	mu_assert_eq(rz_list_length(bounds), 2, "len");
	map = rz_list_head(bounds)->val;
	mu_assert_eq(map->itv.addr, 0, "addr");
	mu_assert_eq(map->itv.size, 256, "size");
	mu_assert_eq(map->perm, RZ_PERM_RWX, "perm");
	map = rz_list_tail(bounds)->val;
	mu_assert_eq(map->itv.addr, 512, "addr");
	mu_assert_eq(map->itv.size, 128, "size");
	mu_assert_eq(map->perm, RZ_PERM_RW, "perm");
	rz_list_free(bounds);

	itv.size = 1024;
	bounds = rz_io_get_boundaries_io_skyline(io, itv, RZ_PERM_RW, RZ_PERM_RW);
	mu_assert_notnull(bounds, "NULL check");
	mu_assert_eq(rz_list_length(bounds), 2, "len");
	map = rz_list_head(bounds)->val;
	mu_assert_eq(map->itv.addr, 0, "addr");
	mu_assert_eq(map->itv.size, 256, "size");
	mu_assert_eq(map->perm, RZ_PERM_RWX, "perm");
	map = rz_list_tail(bounds)->val;
	mu_assert_eq(map->itv.addr, 512, "addr");
	mu_assert_eq(map->itv.size, 128, "size");
	mu_assert_eq(map->perm, RZ_PERM_RW, "perm");
	rz_list_free(bounds);

	rz_io_close_all(io);
	rz_io_free(io);

	mu_end;
}

static bool open_srec_sample(const char *content, bool expect_ok, ut8 *first_byte) {
	char *filename = NULL;
	int fd = rz_file_mkstemp("srec", &filename);
	if (fd < 0) {
		return false;
	}
	close(fd);
	bool dumped = rz_file_dump(filename, (const ut8 *)content, strlen(content), false);
	char *uri = rz_str_newf("srec://%s", filename);
	RzIO *io = rz_io_new();
	RzIODesc *desc = dumped ? rz_io_open_nomap(io, uri, RZ_PERM_R, 0) : NULL;
	bool ok = dumped && (expect_ok ? (desc != NULL) : (desc == NULL));
	if (ok && desc && first_byte) {
		ok = rz_io_fd_read_at(io, desc->fd, 0, first_byte, 1) == 1;
	}
	rz_io_free(io);
	free(uri);
	rz_file_rm(filename);
	free(filename);
	return ok;
}

bool test_rz_io_srec_malformed(void) {
	// 8-byte S5 record claiming byte_count=0xFF must reject without 504-byte heap over-read.
	mu_assert_true(open_srec_sample("S5FF0000", false, NULL), "truncated S5FF0000 must fail safely");
	// Reserved S4 record must advance instead of spinning infinitely.
	mu_assert_true(open_srec_sample("S400", true, NULL), "reserved S400 must terminate cleanly");
	// Too-small byte_count for S1 (min 3) and S3 (min 5) must fail without negative counter underflow.
	mu_assert_true(open_srec_sample("S1020000", false, NULL), "S1 with byte_count < 3 must fail");
	mu_assert_true(open_srec_sample("S30400000000", false, NULL), "S3 with byte_count < 5 must fail");
	// Reserved S4 followed by valid S1 and S9 terminator still parses data.
	ut8 b = 0;
	mu_assert_true(open_srec_sample("S400\nS104000041BA\nS9030000FC\n", true, &b), "S4 followed by valid S1/S9");
	mu_assert_eq(b, 0x41, "S1 payload byte parsed after S4");
	// Concatenated records without CR/LF must still parse in O(n), and truncated ones must fail at the next 'S'.
	b = 0;
	mu_assert_true(open_srec_sample("S104000041BAS9030000FC", true, &b), "concatenated S1+S9 without newlines");
	mu_assert_eq(b, 0x41, "concatenated S1 payload byte");
	mu_assert_true(open_srec_sample("S104000041S9030000FC", false, NULL), "truncated S1 concatenated with S9 must fail");
	// Many concatenated records without newlines verify linear-time bounds checking.
	const char *rec = "S1030000FC";
	const size_t nrecs = 2000;
	const size_t rec_len = strlen(rec);
	char *many = malloc(nrecs * rec_len + 11);
	mu_assert_notnull(many, "alloc many srec");
	for (size_t i = 0; i < nrecs; i++) {
		memcpy(many + i * rec_len, rec, rec_len);
	}
	memcpy(many + nrecs * rec_len, "S9030000FC", 11);
	mu_assert_true(open_srec_sample(many, true, NULL), "many concatenated S1 records without newlines");
	free(many);
	mu_end;
}

static ut8 *numbered_bytes(size_t len) {
	ut8 *r = malloc(len);
	for (size_t i = 0; r && i < len; i++) {
		r[i] = i * 7 + (i >> 8);
	}
	return r;
}

bool test_rz_io_address_space_end(void) {
	RzIO *io = rz_io_new();
	io->va = true;
	io->ff = true;
	io->Oxff = '_';
	mu_assert_notnull(rz_io_open_at(io, "malloc://8", RZ_PERM_RW, 0, UT64_MAX - 3, NULL), "open");
	mu_assert_true(rz_io_write_at(io, UT64_MAX - 3, (const ut8 *)"abcdefgh", 8), "write around the end");

	ut8 buf[16];
	mu_assert_true(rz_io_read_at_mapped(io, UT64_MAX - 3, buf, 4), "read up to the last address");
	mu_assert_memeq(buf, (const ut8 *)"abcd", 4, "content up to the last address");
	mu_assert_true(rz_io_read_at_mapped(io, 0, buf, 6), "read from 0");
	mu_assert_memeq(buf, (const ut8 *)"efgh__", 6, "content from 0");
	mu_assert_true(rz_io_read_at_mapped(io, UT64_MAX - 5, buf, sizeof(buf)), "read around the end");
	mu_assert_memeq(buf, (const ut8 *)"__abcdefgh______", sizeof(buf), "content around the end");
	mu_assert_eq(rz_io_nread_at(io, UT64_MAX - 1, buf, 8), 6, "nread around the end");
	mu_assert_memeq(buf, (const ut8 *)"cdefgh__", 8, "nread content around the end");
	rz_io_free(io);
	mu_end;
}

bool test_rz_io_incomplete_access(void) {
	RzIO *io = rz_io_new();
	io->va = true;
	io->ff = true;
	io->Oxff = '_';
	rz_io_open_at(io, "malloc://4", RZ_PERM_RW, 0, 0, NULL);
	RzIODesc *desc = rz_io_open_nomap(io, "malloc://4", RZ_PERM_RW, 0);
	RzIOMap *map = rz_io_map_add(io, desc->fd, RZ_PERM_W, 0, 2, 2);
	mu_assert_notnull(map, "map");

	ut8 buf[4];
	mu_assert_false(rz_io_read_at_mapped(io, 0, buf, 4), "the last map is not readable");
	mu_assert_false(rz_io_read_at_mapped(io, 2, buf, 4), "the only map is not readable");
	rz_io_map_remap(io, map->id, 0);
	mu_assert_false(rz_io_read_at_mapped(io, 0, buf, 4), "the first map is not readable");
	mu_assert_memeq(buf, (const ut8 *)"__\0\0", 4, "readable part");
	map->perm = RZ_PERM_R;
	mu_assert_true(rz_io_read_at_mapped(io, 0, buf, 4), "both maps are readable");
	mu_assert_false(rz_io_write_at(io, 0, (const ut8 *)"abcd", 4), "the first map is not writable");
	mu_assert_true(rz_io_read_at_mapped(io, 0, buf, 4), "read again");
	mu_assert_memeq(buf, (const ut8 *)"\0\0cd", 4, "written part");
	rz_io_free(io);
	mu_end;
}

static void remove_map_cb(RzEvent *ev, int type, void *user, void *data) {
	rz_io_map_del(ev->user, *(ut32 *)user);
}

bool test_rz_io_change_maps_during_write(void) {
	RzIO *io = rz_io_new();
	io->va = true;
	rz_io_open_at(io, "malloc://4", RZ_PERM_RW, 0, 0, NULL);
	RzIOMap *map = NULL;
	RzIODesc *second = rz_io_open_at(io, "malloc://4", RZ_PERM_RW, 0, 4, &map);
	ut32 id = map->id;
	rz_event_hook(io->event, RZ_EVENT_IO_WRITE, remove_map_cb, &id);
	mu_assert_true(rz_io_write_at(io, 0, (const ut8 *)"abcdefgh", 8), "write");
	ut8 buf[4];
	mu_assert_true(rz_io_read_at_mapped(io, 0, buf, 4), "read the first map");
	mu_assert_memeq(buf, (const ut8 *)"abcd", 4, "first map");
	mu_assert_eq(rz_io_desc_read_at(second, 0, buf, 4), 4, "read the file of the second map");
	mu_assert_memeq(buf, (const ut8 *)"\0\0\0\0", 4, "a map which was removed is not written");
	rz_io_free(io);
	mu_end;
}

bool test_rz_io_map_resize_overflow(void) {
	RzIO *io = rz_io_new();
	int fd = rz_io_fd_open(io, "malloc://16", RZ_PERM_RW, 0);
	RzIOMap *map = rz_io_map_add(io, fd, RZ_PERM_RW, 0, UT64_MAX - 7, 2);
	mu_assert_true(rz_io_map_resize(io, map->id, 12), "resize");
	mu_assert_ptreq(rz_io_map_get(io, UT64_MAX - 5), map, "address behind the old end");
	mu_assert_ptreq(rz_io_map_get(io, UT64_MAX), map, "last address");
	mu_assert_notnull(rz_io_map_get(io, 3), "wrapped part");
	mu_assert_null(rz_io_map_get(io, 4), "behind the wrapped part");
	mu_assert_eq(rz_io_v2p(io, 3), 11, "offset of the wrapped part");
	rz_io_free(io);
	mu_end;
}

bool test_rz_io_map_next(void) {
	RzIO *io = rz_io_new();
	int fd = rz_io_fd_open(io, "malloc://16", RZ_PERM_RW, 0);
	mu_assert_eq(rz_io_map_next_address(io, 0), UT64_MAX, "no maps");
	mu_assert_eq(rz_io_map_next_available(io, 0x123, 0x10, 0x100), 0x123, "nothing to align to");
	rz_io_map_add(io, fd, RZ_PERM_R, 0, 0x100, 0x10);
	rz_io_map_add(io, fd, RZ_PERM_R, 0, 0x200, 0x10);
	rz_io_map_add(io, fd, RZ_PERM_R, 0, 0x300, 0x10);
	mu_assert_eq(rz_io_map_next_address(io, 0), 0x100, "start of the first map");
	mu_assert_eq(rz_io_map_next_address(io, 0x100), 0x110, "end of the first map");
	mu_assert_eq(rz_io_map_next_address(io, 0x110), 0x200, "start of the second map");
	mu_assert_eq(rz_io_map_next_address(io, 0x310), UT64_MAX, "behind all maps");

	mu_assert_eq(rz_io_map_next_available(io, 0, 0x10, 0x10), 0x110, "gap which is large enough");
	mu_assert_eq(rz_io_map_next_available(io, 0, 0x100, 0x10), 0x310, "gaps which are too small");
	mu_assert_eq(rz_io_map_next_available(io, 0x1f8, 0x10, 0x100), 0x400, "aligned address behind all maps");
	mu_assert_eq(rz_io_map_next_available(io, 0x1000, 0x10, 0x100), 0x1000, "address behind all maps");
	rz_io_map_add(io, fd, RZ_PERM_R, 0, 0x60000000, 0x10);
	mu_assert_eq(rz_io_map_location(io, 0x1000), 0x60200000, "occupied base");
	rz_io_map_add(io, fd, RZ_PERM_R, 0, 0x60200000, 0x10);
	mu_assert_eq(rz_io_map_location(io, 0x1000), 0x60400000, "occupied second location");
	rz_io_map_add(io, fd, RZ_PERM_R, 0, UT64_MAX - 0xf, 0x10);
	mu_assert_eq(rz_io_map_next_available(io, UT64_MAX - 0x1f, 0x20, 0x10), UT64_MAX, "no space");
	rz_io_map_reset(io);
	rz_io_map_add(io, fd, RZ_PERM_R, 0, UT64_MAX - 0xf, 0x10);
	mu_assert_eq(rz_io_map_next_available(io, UT64_MAX - 0x1f, 0x18, 0x10), UT64_MAX, "only space at 0");
	rz_io_free(io);
	mu_end;
}

bool test_rz_io_boundaries_empty(void) {
	RzIO *io = rz_io_new();
	RzInterval itv = { 0x10, 0x20 };
	RzList *l = rz_io_get_boundaries_raw(io, itv);
	mu_assert_eq(rz_list_length(l), 0, "no file");
	rz_list_free(l);
	int fd = rz_io_fd_open(io, "malloc://16", RZ_PERM_RW, 0);
	rz_io_map_add(io, fd, RZ_PERM_R, 0, 0, 0);
	l = rz_io_get_boundaries_io_maps(io, itv, 0, 0);
	mu_assert_eq(rz_list_length(l), 0, "empty map");
	rz_list_free(l);
	l = rz_io_get_boundaries_io_skyline(io, itv, 0, 0);
	mu_assert_eq(rz_list_length(l), 0, "empty skyline item");
	rz_list_free(l);
	rz_io_free(io);
	mu_end;
}

bool test_rz_io_cache_address_space_end(void) {
	RzIO *io = rz_io_new();
	ut8 buf[8];
	size_t copied = 0;
	mu_assert_true(rz_io_cache_write(io, UT64_MAX - 3, (const ut8 *)"abcd", 4), "write up to the last address");
	mu_assert_true(rz_io_cache_at(io, UT64_MAX), "last address");
	mu_assert_false(rz_io_cache_at(io, 0), "first address");
	mu_assert_true(rz_io_cache_read(io, UT64_MAX - 3, buf, 4, &copied), "read up to the last address");
	mu_assert_eq(copied, 4, "copied");
	mu_assert_memeq(buf, (const ut8 *)"abcd", 4, "content");
	memset(buf, '_', sizeof(buf));
	mu_assert_true(rz_io_cache_read(io, UT64_MAX - 1, buf, 4, &copied), "only the part before the end is cached");
	mu_assert_eq(copied, 2, "copied");
	mu_assert_memeq(buf, (const ut8 *)"cd__", 4, "content");

	rz_io_cache_reset(io, 0);
	mu_assert_true(rz_io_cache_write(io, UT64_MAX - 3, (const ut8 *)"abcdefgh", 8), "write around the end");
	mu_assert_true(rz_io_cache_at(io, UT64_MAX), "last address");
	mu_assert_true(rz_io_cache_at(io, 3), "last wrapped address");
	mu_assert_false(rz_io_cache_at(io, 4), "behind the last wrapped address");
	mu_assert_true(rz_io_cache_read(io, 0, buf, 8, &copied), "read the wrapped part");
	mu_assert_eq(copied, 4, "copied");
	mu_assert_memeq(buf, (const ut8 *)"efgh", 4, "content");
	mu_assert_true(rz_io_cache_read(io, UT64_MAX - 3, buf, 8, &copied), "read around the end");
	mu_assert_eq(copied, 8, "copied");
	mu_assert_memeq(buf, (const ut8 *)"abcdefgh", 8, "content");
	rz_io_free(io);
	mu_end;
}

bool test_rz_io_cache_empty_write(void) {
	RzIO *io = rz_io_new();
	ut8 buf[8];
	size_t copied = 0;
	mu_assert_true(rz_io_cache_write(io, 4, (const ut8 *)"abcd", 4), "write");
	mu_assert_true(rz_io_cache_write(io, 0, (const ut8 *)"", 0), "empty write");
	mu_assert_false(rz_io_cache_at(io, 2), "nothing was written at 2");
	mu_assert_true(rz_io_cache_read(io, 2, buf, sizeof(buf), &copied), "read");
	mu_assert_eq(copied, 4, "copied");
	mu_assert_memeq(buf + 2, (const ut8 *)"abcd", 4, "content");
	rz_io_free(io);
	mu_end;
}

/// The entries of the cache leaked if it was used after rz_io_close_all().
bool test_rz_io_cache_after_close_all(void) {
	RzIO *io = rz_io_new();
	mu_assert_true(rz_io_cache_write(io, 0, (const ut8 *)"abcd", 4), "write");
	rz_io_close_all(io);
	mu_assert_false(rz_io_cache_at(io, 0), "closed");
	mu_assert_notnull(io->cache.v.free, "entries are still owned by the cache");
	mu_assert_true(rz_io_cache_write(io, 0, (const ut8 *)"efgh", 4), "write after close");
	rz_io_cache_reset(io, 0);
	mu_assert_true(rz_io_cache_write(io, 0, (const ut8 *)"ijkl", 4), "write after reset");
	rz_io_free(io);
	mu_end;
}

bool test_rz_io_cachemode(void) {
	RzIO *io = rz_io_new();
	RzIODesc *desc = rz_io_open(io, "malloc://16", RZ_PERM_RW, 0);
	rz_io_write_at(io, 0, (const ut8 *)"0123456789abcdef", 16);
	io->cachemode = true;
	ut8 buf[8];
	mu_assert_eq(rz_io_desc_read_at(desc, 4, buf, 4), 4, "read from the file");
	mu_assert_memeq(buf, (const ut8 *)"4567", 4, "content of the file");
	mu_assert_true(rz_io_cache_at(io, 4), "cached");
	mu_assert_false(rz_io_cache_at(io, 8), "not cached");
	mu_assert_eq(rz_io_desc_read_at(desc, 4, buf, 4), 4, "read from the cache");
	mu_assert_memeq(buf, (const ut8 *)"4567", 4, "content of the cache");
	mu_assert_eq(rz_io_desc_seek(desc, 0, RZ_IO_SEEK_CUR), 8, "offset behind the read bytes");
	rz_io_cache_write(io, 6, (const ut8 *)"XY", 2);
	mu_assert_eq(rz_io_desc_read_at(desc, 4, buf, 8), 8, "read a partially cached range");
	mu_assert_memeq(buf, (const ut8 *)"45XY89ab", 8, "content of both");
	mu_assert_eq(rz_io_desc_read_at(desc, 12, buf, 8), 4, "read behind the end");
	mu_assert_true(rz_io_cache_at(io, 15), "last byte is cached");
	mu_assert_false(rz_io_cache_at(io, 16), "behind the end is not cached");
	rz_io_free(io);
	mu_end;
}

bool test_rz_io_pcache_read_length(void) {
	RzIO *io = rz_io_new();
	io->va = true;
	RzIODesc *desc = rz_io_open_at(io, "malloc://256", RZ_PERM_RW, 0, 0, NULL);
	ut8 *data = numbered_bytes(256);
	rz_io_write_at(io, 0, data, 256);
	ut8 buf[128];
	io->p_cache = 1;
	mu_assert_true(rz_io_read_at_mapped(io, 0, buf, sizeof(buf)), "nothing is cached");
	mu_assert_memeq(buf, data, sizeof(buf), "content");
	mu_assert_eq(rz_io_nread_at(io, 10, buf, 100), 100, "nread, nothing is cached");
	io->p_cache = 3;
	mu_assert_eq(rz_io_fd_write_at(io, desc->fd, 200, (const ut8 *)"abc", 3), 3, "write to the cache");
	mu_assert_eq(rz_io_desc_cache_read(desc, 10, buf, 3), 3, "read from a block which is not cached");
	mu_assert_true(rz_io_read_at_mapped(io, 10, buf, 3), "read of a block which is not cached");
	mu_assert_eq(rz_io_nread_at(io, 180, buf, 30), 30, "nread of a cached block");
	memcpy(data + 200, "abc", 3);
	mu_assert_memeq(buf, data + 180, 30, "content of a cached block");
	free(data);
	rz_io_free(io);
	mu_end;
}

bool test_rz_io_pcache_mode(void) {
	RzIO *io = rz_io_new();
	RzIODesc *desc = rz_io_open(io, "malloc://16", RZ_PERM_RW, 0);
	ut8 b = 0;
	io->p_cache = 3;
	mu_assert_eq(rz_io_pwrite_at(io, 0, (const ut8 *)"A", 1), 1, "write to the cache");
	RzList *writes = rz_io_desc_cache_list(desc);
	mu_assert_eq(rz_list_length(writes), 1, "writes");
	rz_list_free(writes);
	mu_assert_eq(io->p_cache, 3, "listing keeps the mode");
	mu_assert_eq(rz_io_pwrite_at(io, 1, (const ut8 *)"B", 1), 1, "write to the cache after listing");
	io->p_cache = 0;
	rz_io_pread_at(io, 1, &b, 1);
	mu_assert_eq(b, 0, "the file is not written");
	io->p_cache = 2;
	mu_assert_true(rz_io_desc_cache_commit(desc), "commit");
	mu_assert_eq(io->p_cache, 2, "committing keeps the mode");
	io->p_cache = 0;
	rz_io_pread_at(io, 1, &b, 1);
	mu_assert_eq(b, 'B', "the file is written");
	rz_io_free(io);
	mu_end;
}

static void event_write_cb(RzEvent *ev, int type, void *user, void *data) {
	RzEventIOWrite *write = data;
	rz_strbuf_appendf(user, "%" PFMT64u ":%.*s;", write->addr, (int)write->len, (const char *)write->buf);
}

bool test_rz_io_pcache_event(void) {
	RzIO *io = rz_io_new();
	RzIODesc *desc = rz_io_open(io, "malloc://100", RZ_PERM_RW, 0);
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	rz_event_hook(io->event, RZ_EVENT_IO_WRITE, event_write_cb, &sb);
	char *data = rz_str_dup("abcdefgh");
	mu_assert_eq(rz_io_desc_cache_write(desc, 60, (const ut8 *)data, 8), 8, "write");
	mu_assert_eq(rz_io_desc_cache_write(desc, 97, (const ut8 *)data, 8), 3, "write behind the end");
	mu_assert_streq(rz_strbuf_get(&sb), "60:abcdefgh;97:abc;", "events");
	free(data);
	rz_strbuf_fini(&sb);
	rz_io_free(io);
	mu_end;
}

static bool check_extend(ut64 file_size, ut64 addr, ut64 size) {
	ut8 *data = numbered_bytes(file_size);
	ut8 *expect = calloc(1, file_size + size);
	ut8 *buf = calloc(1, file_size + size);
	memcpy(expect, data, addr);
	memcpy(expect + addr + size, data + addr, file_size - addr);
	RzIO *io = rz_io_new();
	char *uri = rz_str_newf("malloc://%" PFMT64u, file_size);
	RzIODesc *desc = rz_io_open(io, uri, RZ_PERM_RW, 0);
	rz_io_pwrite_at(io, 0, data, file_size);
	bool ok = rz_io_extend_at(io, addr, size) && rz_io_desc_size(desc) == file_size + size &&
		rz_io_pread_at(io, 0, buf, file_size + size) == file_size + size &&
		!memcmp(buf, expect, file_size + size);
	rz_io_free(io);
	free(uri);
	free(buf);
	free(expect);
	free(data);
	return ok;
}

bool test_rz_io_extend_at(void) {
	mu_assert_true(check_extend(16, 4, 3), "less than a block");
	mu_assert_true(check_extend(256, 0, 10), "one block");
	mu_assert_true(check_extend(600, 0, 1), "overlapping blocks");
	mu_assert_true(check_extend(300, 10, 5), "incomplete first block");
	mu_assert_true(check_extend(1000, 17, 300), "distance of more than a block");
	mu_assert_true(check_extend(100, 100, 5), "at the end");
	mu_end;
}

bool test_rz_io_shift(void) {
	RzIO *io = rz_io_new();
	io->va = true;
	rz_io_open_at(io, "malloc://16", RZ_PERM_RW, 0, 0x1000, NULL);
	rz_io_write_at(io, 0x1000, (const ut8 *)"0123456789abcdef", 16);
	rz_io_seek(io, 0x1004, RZ_IO_SEEK_SET);
	mu_assert_true(rz_io_shift(io, 0x1004, 0x1010, 2), "shift up");
	mu_assert_eq(io->off, 0x1004, "the offset is kept");
	ut8 buf[16];
	rz_io_read_at_mapped(io, 0x1000, buf, 16);
	mu_assert_memeq(buf, (const ut8 *)"012345456789abcd", 16, "shifted up");
	mu_assert_true(rz_io_shift(io, 0x1004, 0x1010, -2), "shift down");
	rz_io_read_at_mapped(io, 0x1000, buf, 16);
	mu_assert_memeq(buf, (const ut8 *)"0123456789abcdcd", 16, "shifted down");
	rz_io_free(io);
	mu_end;
}

bool test_rz_io_write_mask(void) {
	RzIO *io = rz_io_new();
	rz_io_open(io, "malloc://4", RZ_PERM_RW, 0);
	ut8 buf[4];
	mu_assert_true(rz_io_set_write_mask(io, (const ut8 *)"\xf0\x0f", 2), "set");
	mu_assert_true(rz_io_write_at(io, 0, (const ut8 *)"\xff\xff\xff\xff", 4), "write");
	rz_io_read_at_mapped(io, 0, buf, 4);
	mu_assert_memeq(buf, (const ut8 *)"\xf0\x0f\xf0\x0f", 4, "masked");
	mu_assert_true(rz_io_set_write_mask(io, (const ut8 *)"", 0), "set an empty mask");
	mu_assert_true(rz_io_write_at(io, 0, (const ut8 *)"\xff\xff\xff\xff", 4), "write without a mask");
	rz_io_read_at_mapped(io, 0, buf, 4);
	mu_assert_memeq(buf, (const ut8 *)"\xff\xff\xff\xff", 4, "not masked");
	// rz_io_free() has to release the mask and the settings
	mu_assert_true(rz_io_set_write_mask(io, (const ut8 *)"\xf0\x0f", 2), "set again");
	io->args = rz_str_dup("arguments");
	rz_io_free(io);
	mu_end;
}

bool test_rz_io_nread_at_new_buf(void) {
	RzIO *io = rz_io_new();
	io->va = true;
	rz_io_open_at(io, "malloc://8", RZ_PERM_RW, 0, 0x10, NULL);
	rz_io_write_at(io, 0x10, (const ut8 *)"abcdefgh", 8);
	RzBuffer *b = rz_io_nread_at_new_buf(io, 0x12, 0x20);
	mu_assert_notnull(b, "buffer");
	mu_assert_eq(rz_buf_size(b), 0x20, "requested size");
	ut8 expect[0x20] = "cdefgh";
	ut8 buf[0x20];
	rz_buf_read_at(b, 0, buf, sizeof(buf));
	mu_assert_memeq(buf, expect, sizeof(buf), "bytes behind the map are 0");
	rz_buf_free(b);
	io->ff = true;
	io->Oxff = '_';
	b = rz_io_nread_at_new_buf(io, 0x12, 0x20);
	mu_assert_notnull(b, "buffer");
	memset(expect + 6, '_', sizeof(expect) - 6);
	rz_buf_read_at(b, 0, buf, sizeof(buf));
	mu_assert_memeq(buf, expect, sizeof(buf), "bytes behind the map are filled");
	rz_buf_free(b);
	mu_assert_null(rz_io_nread_at_new_buf(io, 0, 0x20), "not mapped");
	rz_io_free(io);
	mu_end;
}

bool test_rz_io_write_i(void) {
	RzIO *io = rz_io_new();
	rz_io_open(io, "malloc://8", RZ_PERM_RW, 0);
	ut8 buf[8];
	ut64 val = 0x1122334455667788;
	mu_assert_true(rz_io_write_i(io, 0, &val, 8, true), "write 8 bytes");
	rz_io_read_at_mapped(io, 0, buf, 8);
	mu_assert_memeq(buf, (const ut8 *)"\x11\x22\x33\x44\x55\x66\x77\x88", 8, "big endian");
	mu_assert_true(rz_io_write_i(io, 0, &val, 4, false), "write 4 bytes");
	mu_assert_true(rz_io_write_i(io, 4, &val, 1, false), "write 1 byte");
	rz_io_read_at_mapped(io, 0, buf, 8);
	mu_assert_memeq(buf, (const ut8 *)"\x88\x77\x66\x55\x88\x66\x77\x88", 8, "little endian");
	mu_assert_true(rz_io_read_i(io, 0, &val, 4, false), "read 4 bytes");
	mu_assert_eq(val, 0x55667788, "value");
	val = 0x1122334455667788;
	mu_assert_true(rz_io_write_i(io, 0, &val, 5, true), "write 5 bytes");
	mu_assert_true(rz_io_write_i(io, 5, &val, 3, false), "write 3 bytes");
	rz_io_read_at_mapped(io, 0, buf, 8);
	mu_assert_memeq(buf, (const ut8 *)"\x44\x55\x66\x77\x88\x88\x77\x66", 8, "sizes which are not a power of 2");
	// The bytes behind the map are not read, and are not filled with io->Oxff either
	io->ff = 0;
	io->va = true;
	val = UT64_MAX;
	mu_assert_false(rz_io_write_i(io, 0x100, &val, 8, false), "write unmapped, which leaves other data on the stack");
	mu_assert_true(rz_io_read_i(io, 5, &val, 8, false), "read behind the end");
	mu_assert_eq(val, 0x667788, "missing bytes are 0");
	rz_io_free(io);
	mu_end;
}

bool test_rz_io_reopen(void) {
	RzIO *io = rz_io_new();
	RzIODesc *desc = rz_io_open(io, "malloc://8", RZ_PERM_RW, 0);
	int fd = desc->fd;
	mu_assert_ptreq(io->desc, desc, "current");
	mu_assert_true(rz_io_reopen(io, fd, RZ_PERM_RW, 0), "reopen");
	mu_assert_notnull(io->desc, "still current");
	mu_assert_ptreq(io->desc, rz_io_desc_get(io, fd), "same fd");
	mu_assert_eq(rz_io_size(io), 8, "size");
	mu_assert_ptrneq(rz_io_map_get(io, 0), NULL, "still mapped");
	rz_io_free(io);
	mu_end;
}

bool test_rz_io_malloc_resize(void) {
	RzIO *io = rz_io_new();
	RzIODesc *desc = rz_io_open(io, "malloc://8", RZ_PERM_RW, 0);
	rz_io_desc_seek(desc, 6, RZ_IO_SEEK_SET);
	mu_assert_true(rz_io_desc_resize(desc, 4), "shrink below the offset");
	mu_assert_true(rz_io_desc_resize(desc, 6), "grow again");
	mu_assert_eq(rz_io_desc_size(desc), 6, "size");
	mu_assert_false(rz_io_desc_resize(desc, (ut64)UT32_MAX + 1), "the size has 32 bits");
	mu_assert_eq(rz_io_desc_size(desc), 6, "size is unchanged");
	rz_io_free(io);
	mu_end;
}

// Not declared in a header
RZ_API void rz_serialize_io_save(RZ_NONNULL Sdb *db, RZ_NONNULL RzIO *io);

bool test_rz_serialize_io_save(void) {
	RzIO *io = rz_io_new();
	RzIODesc *desc = rz_io_open(io, "malloc://1024", RZ_PERM_RW, 0);
	io->p_cache = 3;
	mu_assert_eq(rz_io_pwrite_at(io, 0x81, (const ut8 *)"AB", 2), 2, "write to the cache");
	rz_io_open_nomap(io, "malloc://8", RZ_PERM_R, 0);
	Sdb *db = sdb_new0();
	rz_serialize_io_save(db, io);
	mu_assert_eq(desc->fd, 3, "fd");
	mu_assert_streq(sdb_const_get(sdb_ns_path(db, "files", false), "3"),
		"{\"perm\":6,\"uri\":\"malloc://1024\",\"name\":\"malloc://1024\"}", "file");
	mu_assert_notnull(sdb_const_get(sdb_ns_path(db, "files", false), "4"), "file without a cache");
	mu_assert_streq(sdb_const_get(sdb_ns_path(db, "files/pcache", false), "3.0x2"),
		"{\"cached\":6,\"data\":\"AEFCAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\"}", "cache");
	sdb_free(db);
	rz_io_free(io);
	mu_end;
}

#if HAVE_PTRACE && USE_PTRACE_WRAP && __linux__
#include <sys/syscall.h>

static void *current_thread_cb(void *user) {
	*(long *)user = syscall(SYS_gettid);
	return user;
}

/// The thread which makes the ptrace calls has to end with its RzIO.
bool test_rz_io_ptrace_thread(void) {
	RzIO *io = rz_io_new();
	long tid = 0;
	mu_assert_ptreq(rz_io_ptrace_func(io, current_thread_cb, &tid), &tid, "result");
	mu_assert_neq(tid, 0, "called");
	mu_assert_neq(tid, syscall(SYS_gettid), "called in another thread");
	mu_assert_eq(syscall(SYS_tgkill, getpid(), tid, 0), 0, "the thread is running");
	rz_io_free(io);
	// The kernel removes a thread shortly after it can be joined.
	bool running = true;
	for (int i = 0; i < 1000 && running; i++) {
		running = !syscall(SYS_tgkill, getpid(), tid, 0);
		if (running) {
			rz_sys_usleep(1000);
		}
	}
	mu_assert_false(running, "the thread has ended");
	mu_end;
}
#endif

/// The same layouts are asserted by librz/io/odin/abi.odin.
bool test_rz_io_layout(void) {
	mu_assert_eq(rz_offsetof(RzIO, ff), rz_offsetof(RzIO, off) + 16, "RzIO.ff");
	mu_assert_eq(rz_offsetof(RzIO, p_cache), rz_offsetof(RzIO, off) + 40, "RzIO.p_cache");
	mu_assert_eq(rz_offsetof(RzIOMalloc, size), sizeof(void *), "RzIOMalloc.size");
	if (sizeof(void *) == 8) {
#if USE_PTRACE_WRAP
		const size_t args = 344;
#else
		const size_t args = 336;
#endif
#if HAVE_PTRACE
		const size_t bind_size = 288;
#else
		const size_t bind_size = 272;
#endif
		mu_assert_eq(rz_offsetof(RzIO, off), 8, "RzIO.off");
		mu_assert_eq(rz_offsetof(RzIO, map_ids), 56, "RzIO.map_ids");
		mu_assert_eq(rz_offsetof(RzIO, maps), 64, "RzIO.maps");
		mu_assert_eq(rz_offsetof(RzIO, map_skyline), 120, "RzIO.map_skyline");
		mu_assert_eq(rz_offsetof(RzIO, files), 176, "RzIO.files");
		mu_assert_eq(rz_offsetof(RzIO, cache), 184, "RzIO.cache");
		mu_assert_eq(rz_offsetof(RzIO, cache_skyline), 240, "RzIO.cache_skyline");
		mu_assert_eq(rz_offsetof(RzIO, write_mask), 296, "RzIO.write_mask");
		mu_assert_eq(rz_offsetof(RzIO, plugins), 312, "RzIO.plugins");
		mu_assert_eq(rz_offsetof(RzIO, envprofile), 328, "RzIO.envprofile");
		mu_assert_eq(rz_offsetof(RzIO, args), args, "RzIO.args");
		mu_assert_eq(rz_offsetof(RzIO, corebind), args + 32, "RzIO.corebind");
		mu_assert_eq(rz_offsetof(RzIO, intr), args + 248, "RzIO.intr");
		mu_assert_eq(sizeof(RzIO), args + 256, "RzIO");
		mu_assert_eq(rz_offsetof(RzIODesc, uri), 8, "RzIODesc.uri");
		mu_assert_eq(rz_offsetof(RzIODesc, cache), 32, "RzIODesc.cache");
		mu_assert_eq(rz_offsetof(RzIODesc, io), 56, "RzIODesc.io");
		mu_assert_eq(sizeof(RzIODesc), 64, "RzIODesc");
		mu_assert_eq(rz_offsetof(RzIODescData, data), 16, "RzIODescData.data");
		mu_assert_eq(sizeof(RzIODescData), 24, "RzIODescData");
		mu_assert_eq(rz_offsetof(RzIOPlugin, isdbg), 64, "RzIOPlugin.isdbg");
		mu_assert_eq(rz_offsetof(RzIOPlugin, open), 80, "RzIOPlugin.open");
		mu_assert_eq(rz_offsetof(RzIOPlugin, read), 96, "RzIOPlugin.read");
		mu_assert_eq(rz_offsetof(RzIOPlugin, close), 120, "RzIOPlugin.close");
		mu_assert_eq(rz_offsetof(RzIOPlugin, resize), 168, "RzIOPlugin.resize");
		mu_assert_eq(rz_offsetof(RzIOPlugin, check), 192, "RzIOPlugin.check");
		mu_assert_eq(rz_offsetof(RzIOPlugin, download_file), 208, "RzIOPlugin.download_file");
		mu_assert_eq(sizeof(RzIOPlugin), 216, "RzIOPlugin");
		mu_assert_eq(rz_offsetof(RzIOMap, itv), 16, "RzIOMap.itv");
		mu_assert_eq(rz_offsetof(RzIOMap, delta), 32, "RzIOMap.delta");
		mu_assert_eq(rz_offsetof(RzIOMap, name), 40, "RzIOMap.name");
		mu_assert_eq(sizeof(RzIOMap), 56, "RzIOMap");
		mu_assert_eq(rz_offsetof(RzIOCache, data), 16, "RzIOCache.data");
		mu_assert_eq(rz_offsetof(RzIOCache, written), 32, "RzIOCache.written");
		mu_assert_eq(sizeof(RzIOCache), 40, "RzIOCache");
		mu_assert_eq(rz_offsetof(RzIODescCache, cdata), 8, "RzIODescCache.cdata");
		mu_assert_eq(sizeof(RzIODescCache), 72, "RzIODescCache");
		mu_assert_eq(sizeof(RzEventIOWrite), 24, "RzEventIOWrite");
		mu_assert_eq(sizeof(RzEventIODescClose), 8, "RzEventIODescClose");
		mu_assert_eq(sizeof(RzEventIOMapDel), 8, "RzEventIOMapDel");
		mu_assert_eq(rz_offsetof(RzIOMalloc, offset), 16, "RzIOMalloc.offset");
		mu_assert_eq(sizeof(RzIOMalloc), 24, "RzIOMalloc");
		mu_assert_eq(rz_offsetof(RzIOBind, read_at), 72, "RzIOBind.read_at");
		mu_assert_eq(rz_offsetof(RzIOBind, fd_seek), 120, "RzIOBind.fd_seek");
		mu_assert_eq(rz_offsetof(RzIOBind, fd_getbuf), 208, "RzIOBind.fd_getbuf");
		mu_assert_eq(rz_offsetof(RzIOBind, map_add), 248, "RzIOBind.map_add");
		mu_assert_eq(rz_offsetof(RzIOBind, p2v), 264, "RzIOBind.p2v");
		mu_assert_eq(sizeof(RzIOBind), bind_size, "RzIOBind");
	}
	mu_assert_eq(RZ_EVENT_IO_WRITE, 11, "RZ_EVENT_IO_WRITE");
	mu_assert_eq(RZ_EVENT_IO_DESC_CLOSE, 12, "RZ_EVENT_IO_DESC_CLOSE");
	mu_assert_eq(RZ_EVENT_IO_MAP_DEL, 13, "RZ_EVENT_IO_MAP_DEL");
	mu_end;
}

bool all_tests(void) {
	mu_run_test(test_rz_io_layout);
	mu_run_test(test_rz_io_read_at_mapped);
	mu_run_test(test_rz_io_nread_at);
	mu_run_test(test_rz_io_cache);
	mu_run_test(test_rz_io_mapsplit);
	mu_run_test(test_rz_io_mapsplit2);
	mu_run_test(test_rz_io_mapsplit3);
	mu_run_test(test_rz_io_maps_vector);
	mu_run_test(test_rz_io_pcache);
	mu_run_test(test_rz_io_desc_exchange);
	mu_run_test(test_rz_io_priority);
	mu_run_test(test_rz_io_priority2);
	mu_run_test(test_va_malloc_zero);
	mu_run_test(test_rz_io_default);
	mu_run_test(test_rz_io_event_desc_close);
	mu_run_test(test_rz_io_map_del);
	mu_run_test(test_rz_io_map_del_for_fd);
	mu_run_test(test_rz_io_map_del_on_close);
	mu_run_test(test_rz_io_map_del_on_close_all);
	mu_run_test(test_rz_io_boundaries);
	mu_run_test(test_rz_io_srec_malformed);
	mu_run_test(test_rz_io_address_space_end);
	mu_run_test(test_rz_io_incomplete_access);
	mu_run_test(test_rz_io_change_maps_during_write);
	mu_run_test(test_rz_io_map_resize_overflow);
	mu_run_test(test_rz_io_map_next);
	mu_run_test(test_rz_io_boundaries_empty);
	mu_run_test(test_rz_io_cache_address_space_end);
	mu_run_test(test_rz_io_cache_empty_write);
	mu_run_test(test_rz_io_cache_after_close_all);
	mu_run_test(test_rz_io_cachemode);
	mu_run_test(test_rz_io_pcache_read_length);
	mu_run_test(test_rz_io_pcache_mode);
	mu_run_test(test_rz_io_pcache_event);
	mu_run_test(test_rz_io_extend_at);
	mu_run_test(test_rz_io_shift);
	mu_run_test(test_rz_io_write_mask);
	mu_run_test(test_rz_io_nread_at_new_buf);
	mu_run_test(test_rz_io_write_i);
	mu_run_test(test_rz_io_reopen);
	mu_run_test(test_rz_io_malloc_resize);
	mu_run_test(test_rz_serialize_io_save);
#if HAVE_PTRACE && USE_PTRACE_WRAP && __linux__
	mu_run_test(test_rz_io_ptrace_thread);
#endif
	return tests_passed != tests_run;
}

mu_main(all_tests)
