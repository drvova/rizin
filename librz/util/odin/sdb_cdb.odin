// SPDX-FileCopyrightText: D. J. Bernstein
// SPDX-FileCopyrightText: 2014-2016 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: CC-PDDC

package rz_util

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import "core:sys/linux"

// The binary format of SDB files, see <https://cr.yp.to/cdb.html>. In contrast
// to cdb, the lengths of a pair have 8 and 24 bits, and include a NUL behind
// the key and the value:
//
//	u32le end of the pairs and position of table 0, positions of tables 1..255
//	pairs: u8 key length, u24le value length, key, value
//	tables: (u32le hash, u32le position of the pair, or 0 if unused)...
//
// A table is selected by the lowest byte of the hash.

when ODIN_OS != .Linux {
	#panic("the Odin version of the SDB store only supports Linux, whose Windows and non-mmap() code is in cdb.c")
}

CDB_TABLES :: 256
CDB_HEADER_SIZE :: CDB_TABLES * 4
// Size of the lengths in front of a key.
CDB_LENGTHS_SIZE :: 4
CDB_MAX_KEY :: 0xff
CDB_MAX_VALUE :: 0xffffff
// Size of the hash and the position in a table.
CDB_SLOT_SIZE :: 8

// Offsets have 64 bits, like with _FILE_OFFSET_BITS in rz_types.h.
@(private = "file")
LARGE_FILE_SUFFIX :: "64" when size_of(rawptr) == 4 else ""

@(private = "file", default_calling_convention = "c")
foreign _ {
	@(link_name = "mmap" + LARGE_FILE_SUFFIX)
	mmap :: proc(address: rawptr, size: c.size_t, protection, flags, fd: c.int, offset: i64) -> rawptr ---
	munmap :: proc(address: rawptr, size: c.size_t) -> c.int ---
	@(link_name = "lseek" + LARGE_FILE_SUFFIX)
	lseek :: proc(fd: c.int, offset: i64, whence: c.int) -> i64 ---
	@(link_name = "fstat" + LARGE_FILE_SUFFIX)
	fstat :: proc(fd: c.int, status: ^linux.Stat) -> c.int ---
	read :: proc(fd: c.int, data: rawptr, size: c.size_t) -> int ---
	close :: proc(fd: c.int) -> c.int ---
}

@(private = "file")
PROT_READ :: 1
@(private = "file")
MAP_SHARED :: 1

// Mirrors struct cdb in cdb.h. test_sdb_layout checks the C side of all layouts
// of the SDB store.
Cdb :: struct {
	// The mapped file, or nil. Its size is only valid if this is set.
	data:       [^]u8,
	fd:         c.int,
	size:       u32,
	// The state of a search.
	loop:       u32,
	hash:       u32,
	slot:       u32,
	table:      u32,
	slot_count: u32,
	// Position and length, including the NUL, of the value which was found.
	value:      u32,
	value_size: u32,
}

#assert(offset_of(Cdb, fd) == size_of(rawptr))
#assert(offset_of(Cdb, size) == size_of(rawptr) + 4)
#assert(offset_of(Cdb, value_size) == size_of(rawptr) + 32)
#assert(size_of(Cdb) == 2 * size_of(rawptr) + 32)

Cdb_Result :: enum {
	Error,
	Missing,
	Found,
}

load_u32le :: #force_inline proc "contextless" (bytes: []u8) -> u32 {
	return u32(intrinsics.unaligned_load((^u32le)(raw_data(bytes[:4]))))
}

store_u32le :: #force_inline proc "contextless" (bytes: []u8, value: u32) {
	intrinsics.unaligned_store((^u32le)(raw_data(bytes[:4])), u32le(value))
}

fd_seek_to :: proc "contextless" (fd: c.int, offset: i64) -> bool {
	return fd != -1 && lseek(fd, offset, 0) != -1
}

fd_is_regular_file :: proc "contextless" (fd: c.int) -> bool {
	status: linux.Stat
	return fstat(fd, &status) == -1 || .IFREG in status.mode
}

// Release the mapping, but not the file descriptor.
cdb_free :: proc "contextless" (db: ^Cdb) {
	if db.data != nil {
		munmap(db.data, c.size_t(db.size))
		db.data = nil
		db.size = 0
	}
}

// Use another file, or none if fd is -1. The old mapping is released and the
// old file is closed. Offsets have 32 bits, so the rest of a larger file is
// ignored. Returns false if the file is not mapped.
cdb_init :: proc "contextless" (db: ^Cdb, fd: c.int) -> bool {
	if fd != db.fd && db.fd != -1 {
		close(db.fd)
	}
	cdb_free(db)
	db.fd = fd
	db.loop = 0
	status: linux.Stat
	if fd == -1 || fstat(fd, &status) == -1 || i64(status.size) <= 4 {
		return false
	}
	size := u32(min(u64(status.size), u64(max(u32))))
	data := mmap(nil, c.size_t(size), PROT_READ, MAP_SHARED, fd, 0)
	if uintptr(data) == max(uintptr) {
		libc.fprintf(libc.stderr, "Cannot mmap %u\n", c.uint(size))
		return false
	}
	db.data = ([^]u8)(data)
	db.size = size
	return true
}

// Returns len(buffer) bytes of the file, which are either a part of the
// mapping or read into the buffer, or nil if the file is too short.
cdb_read :: #force_inline proc "contextless" (db: ^Cdb, buffer: []u8, position: u32) -> []u8 {
	if db.data != nil {
		if u64(position) + u64(len(buffer)) > u64(db.size) {
			return nil
		}
		return db.data[position:][:len(buffer)]
	}
	return read_unmapped(db, buffer, position)
}

@(private = "file")
read_unmapped :: #force_no_inline proc "contextless" (db: ^Cdb, buffer: []u8, position: u32) -> []u8 {
	if !fd_seek_to(db.fd, i64(position)) || read(db.fd, raw_data(buffer), len(buffer)) != len(buffer) {
		return nil
	}
	return buffer
}

// Read the sizes of the key and the value, including the NULs, of the pair at
// this position.
cdb_pair_sizes :: #force_inline proc "contextless" (db: ^Cdb, position: u32) -> (key, value: u32, ok: bool) {
	buffer: [CDB_LENGTHS_SIZE]u8 = ---
	bytes := cdb_read(db, buffer[:], position)
	if bytes == nil {
		return 0, 0, false
	}
	lengths := load_u32le(bytes)
	return lengths & 0xff, lengths >> 8, true
}

@(private = "file")
key_is :: #force_inline proc "contextless" (db: ^Cdb, key: []u8, position: u32) -> Cdb_Result {
	key, position := key, position
	buffer: [32]u8 = ---
	for len(key) > 0 {
		length := min(len(key), len(buffer))
		bytes := cdb_read(db, buffer[:length], position)
		if bytes == nil {
			return .Error
		}
		if memcmp(raw_data(bytes), raw_data(key), c.size_t(length)) != 0 {
			return .Missing
		}
		key = key[length:]
		position += u32(length)
	}
	return .Found
}

// Search the key, which must be followed by a NUL. The position of the value
// is not checked.
cdb_find :: proc "contextless" (db: ^Cdb, hash: u32, key: []u8) -> Cdb_Result {
	terminated_key := raw_data(key)[:len(key) + 1]
	db.loop = 0
	if db.fd == -1 {
		return .Error
	}
	db.slot_count = 0
	buffer: [8]u8 = ---
	index := hash & 0xff
	// The last table ends at the end of the file.
	is_last := index == CDB_TABLES - 1
	header := cdb_read(db, buffer[:4 if is_last else 8], index * 4)
	if header == nil {
		return .Error
	}
	db.table = load_u32le(header)
	end := db.size if is_last else load_u32le(header[4:])
	if end < db.table {
		return .Error
	}
	db.slot_count = (end - db.table) / CDB_SLOT_SIZE
	if db.slot_count == 0 {
		return .Missing
	}
	db.hash = hash
	db.slot = db.table + (hash >> 8) % db.slot_count * CDB_SLOT_SIZE

	for db.loop < db.slot_count {
		slot := cdb_read(db, buffer[:], db.slot)
		if slot == nil {
			return .Missing
		}
		slot_hash, position := load_u32le(slot), load_u32le(slot[4:])
		if position == 0 {
			return .Missing
		}
		db.loop += 1
		db.slot += CDB_SLOT_SIZE
		if db.slot == db.table + db.slot_count * CDB_SLOT_SIZE {
			db.slot = db.table
		}
		if slot_hash != hash {
			continue
		}
		key_size, value_size, ok := cdb_pair_sizes(db, position)
		db.value_size = value_size
		if !ok || key_size == 0 {
			return .Error
		}
		if int(key_size) != len(terminated_key) {
			continue
		}
		switch key_is(db, terminated_key, position + CDB_LENGTHS_SIZE) {
		case .Error:
			return .Missing
		case .Found:
			db.value = position + CDB_LENGTHS_SIZE + key_size
			return .Found
		case .Missing:
		}
	}
	return .Missing
}
