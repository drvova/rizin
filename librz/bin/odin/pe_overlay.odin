// SPDX-FileCopyrightText: 2008-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2019 inisider <inisider@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import util "rz:util/odin"

@(private = "file")
Area :: struct {
	offset: u64,
	size:   u64,
}

// Areas which are not completely in the file are ignored.
@(private = "file")
keep_last_area :: proc "contextless" (last: ^Area, area: Area, file_size: u64) {
	end := area.offset + area.size
	if end <= file_size && end > last.offset + last.size {
		last^ = area
	}
}

// Returns the data after all headers, sections and directories. The offset is 0 if
// there is none. Like in the Python module pefile.
pe_overlay :: proc "contextless" (bin: ^Pe_Object($A)) -> (offset, size: u64) {
	last: Area
	optional_header := Area {
		bin.nt_header_offset + u64(offset_of(Pe_Nt_Headers(A), optional_header)),
		u64(bin.nt_headers.file_header.size_of_optional_header),
	}
	keep_last_area(&last, optional_header, bin.size)
	for i := 0; bin.sections[i].last == 0; i += 1 {
		keep_last_area(&last, {bin.sections[i].paddr, bin.sections[i].size}, bin.size)
	}
	for directory, kind in bin.data_directory {
		// The certificates are part of the overlay.
		if kind != .Security {
			area := Area{u64(pe_rva_to_paddr(bin, A(directory.virtual_address))), u64(directory.size)}
			keep_last_area(&last, area, bin.size)
		}
	}
	end := last.offset + last.size
	if bin.size > end {
		return end, bin.size - end
	}
	return 0, 0
}

pe_init_overlay :: proc "contextless" (bin: ^Pe_Object($A)) {
	offset, size := pe_overlay(bin)
	if offset != 0 {
		util.sdb_num_set(bin.kv, "pe_overlay.offset", offset)
		util.sdb_num_set(bin.kv, "pe_overlay.size", size)
	}
}
