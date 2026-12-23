// SPDX-FileCopyrightText: 2012-2016 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2012-2016 Adam Pridgen <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

// The part of libzip which the plugin for zip files uses.
package rz_io

import "core:c"
import "core:c/libc"

// Values of ZIP_* in zip.h.
ZIP_CREATE :: 1
ZIP_ERROR_READ :: 5
ZIP_ERROR_NO_ENTRY :: 9
ZIP_ERROR_OPEN :: 11
ZIP_ERROR_INVALID :: 18
ZIP_ERROR_NO_ZIP :: 19
ZIP_ERROR_INCONSISTENT :: 21

// Opaque types of libzip.
Zip :: struct {}
Zip_File :: struct {}
Zip_Source :: struct {}

// Mirrors struct zip_stat.
Zip_Stat :: struct {
	// Which of the following members have a value.
	valid:             u64,
	// Owned by the archive.
	name:              cstring,
	index:             u64,
	size:              u64,
	compressed_size:   u64,
	modification_time: libc.time_t,
	crc:               u32,
	method:            u16,
	encryption:        u16,
	flags:             u32,
}

// test_rz_io_zip_layout in test_io_files_layout.c checks the C side of the same layout
// and the constants.
when size_of(rawptr) == 8 {
	#assert(offset_of(Zip_Stat, name) == 8)
	#assert(offset_of(Zip_Stat, index) == 16)
	#assert(offset_of(Zip_Stat, size) == 24)
	#assert(offset_of(Zip_Stat, modification_time) == 40)
	#assert(offset_of(Zip_Stat, crc) == 48)
	#assert(offset_of(Zip_Stat, encryption) == 54)
	#assert(offset_of(Zip_Stat, flags) == 56)
	#assert(size_of(Zip_Stat) == 64)
}

@(default_calling_convention = "c")
foreign {
	zip_open :: proc(path: cstring, flags: c.int, error: ^c.int) -> ^Zip ---
	// Writes the changes. The archive stays open on failure.
	zip_close :: proc(archive: ^Zip) -> c.int ---
	zip_discard :: proc(archive: ^Zip) ---
	zip_strerror :: proc(archive: ^Zip) -> cstring ---
	zip_get_num_entries :: proc(archive: ^Zip, flags: u32) -> i64 ---
	zip_stat_init :: proc(stat: ^Zip_Stat) ---
	zip_stat_index :: proc(archive: ^Zip, index: u64, flags: u32, stat: ^Zip_Stat) -> c.int ---
	zip_fopen_index :: proc(archive: ^Zip, index: u64, flags: u32) -> ^Zip_File ---
	zip_fread :: proc(file: ^Zip_File, data: rawptr, length: u64) -> i64 ---
	zip_fclose :: proc(file: ^Zip_File) -> c.int ---
	zip_source_buffer :: proc(archive: ^Zip, data: rawptr, length: u64, free: c.int) -> ^Zip_Source ---
	zip_source_free :: proc(source: ^Zip_Source) ---
	// Take the ownership of source on success. zip_file_add() returns the index
	// of the entry, or -1.
	zip_file_add :: proc(archive: ^Zip, name: cstring, source: ^Zip_Source, flags: u32) -> i64 ---
	zip_file_replace :: proc(archive: ^Zip, index: u64, source: ^Zip_Source, flags: u32) -> c.int ---
}
