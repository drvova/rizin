// SPDX-FileCopyrightText: 2017 xarkes <antide.petit@gmail.com>
// SPDX-FileCopyrightText: 2023 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The functions of rzar, which stays in C.
package rz_io

import "core:c"
import util "rz:util/odin"

// Mirrors RzArFp in ar.h: a file in an archive.
Archive_Member :: struct {
	name:   cstring,
	// The range of the content in buffer, which is the whole archive.
	start:  u64,
	end:    u64,
	buffer: ^util.Buffer,
	mode:   u32,
}

// test_rz_io_ar_layout in test_io_files_layout.c checks the C side of the same layout.
#assert(offset_of(Archive_Member, start) == 8)
#assert(offset_of(Archive_Member, end) == 16)
#assert(offset_of(Archive_Member, buffer) == 24)
#assert(offset_of(Archive_Member, mode) == 24 + size_of(rawptr))
when size_of(rawptr) == 8 {
	#assert(size_of(Archive_Member) == 40)
}

// perm has the flags of open().
@(default_calling_convention = "c")
foreign {
	ar_open_file :: proc(archive: cstring, perm: c.int, filename: cstring) -> ^Archive_Member ---
	// Returns a list which owns its ^Archive_Member.
	ar_open_all :: proc(archive: cstring, perm: c.int) -> ^util.List ---
	ar_close :: proc(member: ^Archive_Member) ---
	// The offset is relative to the start of the member. They return the number
	// of bytes, or -1 on failure.
	ar_read_at :: proc(member: ^Archive_Member, offset: u64, data: rawptr, length: c.int) -> c.int ---
	ar_write_at :: proc(member: ^Archive_Member, offset: u64, data: rawptr, length: c.int) -> c.int ---
}
