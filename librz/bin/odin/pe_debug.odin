// SPDX-FileCopyrightText: 2022 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2008-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2019 inisider <inisider@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

@(private = "file")
Guid :: struct {
	data1: u32,
	data2: u16,
	data3: u16,
	data4: [8]u8,
}

// The name of the PDB file follows after both headers.

@(private = "file")
Rsds_Header :: struct {
	signature: [4]u8,
	guid:      Guid,
	age:       u32,
}

@(private = "file")
Nb10_Header :: struct {
	signature: [4]u8,
	offset:    u32,
	timestamp: u32,
	age:       u32,
}

#assert(size_of(Rsds_Header) == 24)
#assert(size_of(Nb10_Header) == 16)

// Reads the header and the name after it, which size includes. Fails if the name is
// cut.
@(private = "file")
read_header :: proc "contextless" (
	buffer: ^util.Buffer,
	address, size: u64,
	header: ^$T,
	name: ^[PE_DEBUG_FILE_NAME_LENGTH]u8,
) -> bool {
	if size < size_of(T) || !buffer_read_record(buffer, address, header) {
		return false
	}
	length := min(size - size_of(T), PE_DEBUG_FILE_NAME_LENGTH - 1)
	return util.rz_buf_read_at(buffer, address + size_of(T), raw_data(name), length) == i64(length)
}

@(private = "file")
read_codeview :: proc "contextless" (
	buffer: ^util.Buffer,
	address, size: u64,
	signature: [4]u8,
	info: ^Pe_Debug_Info,
) -> bool {
	MIN_NB10_SIZE :: 20
	switch transmute(u32)signature {
	case 'R' | 'S' << 8 | 'D' << 16 | 'S' << 24:
		header: Rsds_Header
		if !read_header(buffer, address, size, &header, &info.file_name) {
			pe_log(.Info, "bin: pe: Cannot read PE debug info\n")
			return false
		}
		guid := &header.guid
		util.snprintf(
			raw_data(&info.guid),
			len(info.guid),
			"%08X%04X%04X%02X%02X%02X%02X%02X%02X%02X%02X%X",
			guid.data1,
			c.uint(guid.data2),
			c.uint(guid.data3),
			c.uint(guid.data4[0]),
			c.uint(guid.data4[1]),
			c.uint(guid.data4[2]),
			c.uint(guid.data4[3]),
			c.uint(guid.data4[4]),
			c.uint(guid.data4[5]),
			c.uint(guid.data4[6]),
			c.uint(guid.data4[7]),
			header.age,
		)
		return true
	case 'N' | 'B' << 8 | '1' << 16 | '0' << 24:
		if size < MIN_NB10_SIZE {
			pe_log(.Error, "bin: pe: Truncated NB10 entry, not enough data to parse\n")
			return false
		}
		header: Nb10_Header
		if !read_header(buffer, address, size, &header, &info.file_name) {
			pe_log(.Info, "bin: pe: Cannot read PE NB10 entry\n")
			return false
		}
		util.snprintf(raw_data(&info.guid), len(info.guid), "%X%X", header.timestamp, header.age)
		return true
	}
	pe_log(.Info, "bin: pe: CodeView section not NB10 or RSDS\n")
	return false
}

// Reads where the debug information is, from the first entry of the directory. The
// result is only valid if there is one.
pe_debug_info :: proc "contextless" (bin: ^Pe_Object($A)) -> (info: Pe_Debug_Info, ok: bool) {
	address := pe_rva_to_paddr(bin, A(bin.data_directory[.Debug].virtual_address))
	if i32(address) < 0 || u64(address) >= bin.size {
		return
	}
	entry: Pe_Debug_Directory_Entry
	if !buffer_read_record(bin.b, u64(address), &entry) {
		return
	}
	data := min(u64(entry.pointer_to_raw_data), bin.size)
	size := min(u64(entry.size_of_data), bin.size - data)
	signature: [4]u8
	if size == 0 || !buffer_read(bin.b, data, &signature) || entry.type != PE_DEBUG_TYPE_CODEVIEW {
		return
	}
	ok = read_codeview(bin.b, data, size, signature, &info)
	return
}
