// SPDX-FileCopyrightText: 2020 thestr4ng3r
// SPDX-License-Identifier: LGPL-3.0-only

package rz_io

import "core:c"
import util "rz:util/odin"

// Format of the database:
//
// /files
//   <fd>={perm:<int>, uri:<str>, name:<str>, referer?:<str>}
//   /pcache
//     <fd>.0x<key of the block>={cached:<u64>, data:<base64>}

// Enough for all numbers in a key
@(private = "file")
KEY_SIZE :: 0x30

@(private = "file")
Cache_Context :: struct {
	db: ^util.Sdb,
	fd: c.int,
}

@(private = "file")
set_json :: proc "contextless" (db: ^util.Sdb, key: cstring, j: ^util.Pj) {
	util.pj_end(j)
	util.sdb_set(db, key, cstring(util.pj_string(j)))
	util.pj_free(j)
}

@(private = "file")
save_block :: proc "c" (user: rawptr, key: u64, value: rawptr) -> c.bool {
	ctx := (^Cache_Context)(user)
	block := (^Descriptor_Cache)(value)
	name: [KEY_SIZE]u8
	util.snprintf(raw_data(&name), len(name), "%d.0x%llx", ctx.fd, c.ulonglong(key))
	data: [DESCRIPTOR_CACHE_SIZE * 4 + 1]u8
	util.rz_base64_encode(raw_data(&data), raw_data(&block.data), len(block.data))
	j := util.pj_new()
	if j == nil {
		return false
	}
	util.pj_o(j)
	util.pj_kn(j, "cached", block.cached)
	util.pj_ks(j, "data", cstring(raw_data(&data)))
	set_json(ctx.db, cstring(raw_data(&name)), j)
	return true
}

@(private = "file")
save_file :: proc "c" (user, item: rawptr, _: u32) -> c.bool {
	db := (^util.Sdb)(user)
	descriptor := (^Descriptor)(item)
	name: [KEY_SIZE]u8
	util.snprintf(raw_data(&name), len(name), "%d", descriptor.fd)
	j := util.pj_new()
	if j == nil {
		return false
	}
	util.pj_o(j)
	util.pj_ki(j, "perm", descriptor.perm)
	util.pj_ks(j, "uri", descriptor.uri)
	util.pj_ks(j, "name", descriptor.name)
	if descriptor.referer != nil {
		util.pj_ks(j, "referer", descriptor.referer)
	}
	set_json(db, cstring(raw_data(&name)), j)

	if descriptor.cache != nil && util.ht_up_size(descriptor.cache) > 0 {
		ctx := Cache_Context{util.sdb_ns(db, "pcache", 1), descriptor.fd}
		util.ht_up_foreach(descriptor.cache, save_block, &ctx)
	}
	return true
}

@(export)
rz_serialize_io_files_save :: proc "c" (db: ^util.Sdb, io: ^Io) {
	util.sdb_ns(db, "pcache", 1)
	util.rz_id_storage_foreach(io.files, save_file, db)
}

// The files are saved for other programs, loading them is not supported. This
// always succeeds.
@(export)
rz_serialize_io_files_load :: proc "c" (db: ^util.Sdb, io: ^Io, result: ^util.List) -> c.bool {
	return true
}

@(export)
rz_serialize_io_save :: proc "c" (db: ^util.Sdb, io: ^Io) {
	rz_serialize_io_files_save(util.sdb_ns(db, "files", 1), io)
}

// Only checks that the namespace exists. result can be nil, otherwise it gets a
// message on failure.
@(export)
rz_serialize_io_load :: proc "c" (db: ^util.Sdb, io: ^Io, result: ^util.List) -> c.bool {
	files := util.sdb_ns(db, "files", 0)
	if files == nil {
		if result != nil {
			util.rz_list_push(result, rawptr(util.rz_str_dup("missing files namespace")))
		}
		return false
	}
	return rz_serialize_io_files_load(files, io, result)
}
