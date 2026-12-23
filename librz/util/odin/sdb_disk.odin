// SPDX-FileCopyrightText: 2012-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: MIT

package rz_util

import "core:c"
import "core:c/libc"

@(private = "file")
LARGE_FILE_SUFFIX :: "64" when size_of(rawptr) == 4 else ""

@(private = "file", default_calling_convention = "c")
foreign _ {
	@(link_name = "open" + LARGE_FILE_SUFFIX)
	open :: proc(path: cstring, flags: c.int, #c_vararg mode: ..any) -> c.int ---
	close :: proc(fd: c.int) -> c.int ---
	write :: proc(fd: c.int, data: rawptr, size: c.size_t) -> int ---
	fsync :: proc(fd: c.int) -> c.int ---
	rename :: proc(from, to: cstring) -> c.int ---
	unlink :: proc(path: cstring) -> c.int ---
	rz_file_dirname :: proc(path: cstring) -> [^]u8 ---
	rz_sys_mkdirp :: proc(path: cstring) -> c.bool ---
	rz_sys_getpid :: proc() -> c.int ---
	rz_sys_sleep :: proc(seconds: c.int) -> c.int ---
}

// The values of these flags in Linux for all architectures which Odin supports.
@(private = "file")
O_WRONLY :: 0o1
@(private = "file")
O_RDWR :: 0o2
@(private = "file")
O_CREAT :: 0o100
@(private = "file")
O_EXCL :: 0o200
@(private = "file")
O_TRUNC :: 0o1000
@(private = "file")
EEXIST :: 17

// Mirrors SDB_MODE in sdb.h.
@(private = "file")
FILE_MODE :: c.int(0o644)

// Size of the buffer for sdb_itoa().
@(private = "file")
NUMBER_SIZE :: 64

// Longer paths cannot be locked.
@(private = "file")
MAX_LOCKED_PATH :: 118

// Returns a new string with both parts, or nil if there is no memory.
@(private = "file")
path_with_suffix :: proc "contextless" (path: []u8, suffix: string) -> cstring {
	joined := ([^]u8)(malloc(c.size_t(len(path) + len(suffix) + 1)))
	if joined != nil {
		copy(joined[:len(path)], path)
		copy(joined[len(path):][:len(suffix)], suffix)
		joined[len(path) + len(suffix)] = 0
	}
	return cstring(joined)
}

// Create the temporary file which sdb_disk_finish() renames.
@(export)
sdb_disk_create :: proc "c" (db: ^Sdb) -> c.bool {
	if db == nil || db.fdump >= 0 {
		return false
	}
	if db.dir == nil && db.name != nil {
		db.dir = rz_str_dup(db.name)
	}
	dir: cstring = db.dir if db.dir != nil else "./"
	free(rawptr(db.ndump))
	db.ndump = nil

	parent := rz_file_dirname(dir)
	if parent == nil {
		return false
	}
	rz_sys_mkdirp(cstring(parent))
	free(parent)

	path := path_with_suffix(str_slice(dir), ".tmp")
	if path == nil {
		return false
	}
	db.fdump = open(path, O_RDWR | O_CREAT | O_TRUNC, FILE_MODE)
	if db.fdump == -1 {
		libc.fprintf(libc.stderr, "sdb: Cannot open '%s' for writing.\n", path)
		free(rawptr(path))
		return false
	}
	cdb_make_start(&db.m, db.fdump)
	db.ndump = path
	return true
}

// Append a pair to the file started with sdb_disk_create(). Returns false if it
// is too large for the format or could not be written.
@(export)
sdb_disk_insert :: proc "c" (db: ^Sdb, key, value: cstring) -> c.bool {
	if db == nil || db.fdump < 0 || key == nil || value == nil {
		return false
	}
	return cdb_make_add(&db.m, str_slice(key), str_slice(value))
}

// Complete the file started with sdb_disk_create() and open it. Returns false
// if it could not be written completely. In this case, the previous version of
// the file is kept and opened again.
@(export)
sdb_disk_finish :: proc "c" (db: ^Sdb) -> c.bool {
	if db == nil || db.fdump < 0 {
		return false
	}
	ok := cdb_make_finish(&db.m)
	ok = fsync(db.fdump) == 0 && ok
	ok = close(db.fdump) == 0 && ok
	db.fdump = -1
	if db.fd != -1 {
		close(db.fd)
		db.fd = -1
		db.db.fd = -1
	}
	ok = ok && db.dir != nil && rename(db.ndump, db.dir) == 0
	if !ok {
		unlink(db.ndump)
	}
	free(rawptr(db.ndump))
	db.ndump = nil
	return sdb_open(db, db.dir) >= 0 && ok
}

// Give up the file started with sdb_disk_create(), if there is one.
sdb_disk_abandon :: proc "contextless" (db: ^Sdb) {
	if db.fdump >= 0 {
		cdb_make_free(&db.m)
		close(db.fdump)
		db.fdump = -1
		unlink(db.ndump)
	}
	free(rawptr(db.ndump))
	db.ndump = nil
}

@(export)
sdb_disk_unlink :: proc "c" (db: ^Sdb) -> c.bool {
	return db.dir != nil && ([^]u8)(db.dir)[0] != 0 && unlink(db.dir) != -1
}

// Returns the new name of the lock file which belongs to a file, or nil if the
// path is nil, empty or too long.
@(export)
sdb_lock_file :: proc "c" (path: cstring) -> cstring {
	if path == nil {
		return nil
	}
	bytes := str_slice(path)
	if len(bytes) == 0 || len(bytes) > MAX_LOCKED_PATH {
		return nil
	}
	return path_with_suffix(bytes, ".lock")
}

// Create the lock file, which contains the id of the process. Returns false if
// it exists, with errno being EEXIST, or if it cannot be written.
@(export)
sdb_lock :: proc "c" (name: cstring) -> c.bool {
	if name == nil {
		return false
	}
	fd := open(name, O_CREAT | O_TRUNC | O_WRONLY | O_EXCL, FILE_MODE)
	if fd == -1 {
		return false
	}
	buffer: [NUMBER_SIZE]u8 = ---
	pid := sdb_itoa(u64(rz_sys_getpid()), raw_data(&buffer), 10)
	if write(fd, pid, strlen(cstring(pid))) < 0 || write(fd, raw_data(string("\n")), 1) < 0 {
		error := libc.errno()^
		close(fd)
		unlink(name)
		libc.errno()^ = error
		return false
	}
	close(fd)
	return true
}

// Wait until the lock file can be created. Returns 1 on success, or 0 if this
// fails for another reason than being locked.
@(export)
sdb_lock_wait :: proc "c" (name: cstring) -> c.int {
	if name == nil {
		return 0
	}
	for !sdb_lock(name) {
		if libc.errno()^ != EEXIST {
			return 0
		}
		rz_sys_sleep(1)
	}
	return 1
}

@(export)
sdb_unlock :: proc "c" (name: cstring) {
	if name != nil {
		unlink(name)
	}
}
