// SPDX-FileCopyrightText: 2012-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2012-2018 Fedor Sakharov <fedor.sakharov@gmail.com>
// SPDX-FileCopyrightText: 2023 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// Takes ownership of the reader.
@(export)
rz_bin_dwarf_addr_new :: proc "c" (reader: ^Endian_Reader) -> ^Dwarf_Addr {
	if !util.precondition(reader != nil) {
		return nil
	}
	addr := (^Dwarf_Addr)(util.calloc(1, size_of(Dwarf_Addr)))
	if addr == nil {
		return nil
	}
	addr.R = reader
	return addr
}

@(export)
rz_bin_dwarf_addr_from_file :: proc "c" (file: ^Bin_File) -> ^Dwarf_Addr {
	if !util.precondition(file != nil) {
		return nil
	}
	reader := dwarf_reader_from_file(file, ".debug_addr")
	return rz_bin_dwarf_addr_new(reader) if reader != nil else nil
}

@(export)
rz_bin_dwarf_addr_free :: proc "c" (addr: ^Dwarf_Addr) {
	if addr == nil {
		return
	}
	reader_free(addr.R)
	util.free(addr)
}

// base is the offset of the first address of the unit in .debug_addr. address
// is only set if there is one with the index.
@(export)
rz_bin_dwarf_addr_get :: proc "c" (addr: ^Dwarf_Addr, address: ^u64, address_size: u8, base, index: u64) -> c.bool {
	if !util.precondition(addr != nil && addr.R != nil && address != nil) {
		return false
	}
	if !reader_seek(addr.R, base + index * u64(address_size)) {
		return false
	}
	address^ = reader_read_address(addr.R, address_size) or_return
	return true
}

dwarf_read_range :: proc "contextless" (reader: ^Endian_Reader, address_size: u8) -> (range: Dwarf_Range, ok: bool) {
	range.begin = reader_read_address(reader, address_size) or_return
	range.end = reader_read_address(reader, address_size) or_return
	return range, true
}

// Returns the range moved by the address, which wraps around.
dwarf_range_at :: proc "contextless" (range: Dwarf_Range, address: u64, address_size: u8) -> Dwarf_Range {
	mask := address_mask(address_size)
	return {(address + range.begin) & mask, (address + range.end) & mask}
}

@(export)
rz_bin_dwarf_arange_set_free :: proc "c" (set: ^Dwarf_Arange_Set) {
	if set == nil {
		return
	}
	util.free(set.aranges)
	util.free(set)
}

@(private = "file")
release_arange_set :: proc "c" (set: rawptr) {
	rz_bin_dwarf_arange_set_free((^Dwarf_Arange_Set)(set))
}

@(export)
rz_bin_dwarf_aranges_free :: proc "c" (aranges: ^Dwarf_Aranges) {
	if aranges == nil {
		return
	}
	util.rz_list_free(aranges.list)
	reader_free(aranges.R)
	util.free(aranges)
}

// Reads the members after the length of the unit, and the addresses.
@(private = "file")
read_arange_set :: proc "contextless" (reader: ^Endian_Reader, set: ^Dwarf_Arange_Set, unit_offset, header_size: u64) -> (ok: bool) {
	set.version = reader_read(reader, u16) or_return
	set.debug_info_offset = reader_read_offset(reader, bool(set.is_64bit)) or_return
	set.address_size = reader_read(reader, u8) or_return
	set.segment_size = reader_read(reader, u8) or_return
	if set.address_size == 0 {
		return false
	}
	entry_size := 2 * u64(set.address_size)

	// The addresses are aligned to the size of an entry, relative to the unit.
	remaining := set.unit_length - header_size
	used := (reader.offset - unit_offset) % entry_size
	padding := entry_size - used if used != 0 else 0
	if padding > remaining || padding > reader.length - reader.offset {
		return false
	}
	reader.offset += padding

	capacity := (remaining - padding) / entry_size
	if capacity == 0 {
		return false
	}
	set.aranges = ([^]Dwarf_Arange)(util.calloc(c.size_t(capacity), size_of(Dwarf_Arange)))
	if set.aranges == nil {
		return false
	}
	for &arange in set.aranges[:capacity] {
		arange.addr = reader_read_address(reader, set.address_size) or_return
		arange.length = reader_read_address(reader, set.address_size) or_return
		set.aranges_count += 1
		// The last entry has two zeros.
		if arange.addr == 0 && arange.length == 0 {
			break
		}
	}
	return true
}

// Reads the sets until one of them is malformed.
@(private = "file")
read_aranges :: proc "contextless" (reader: ^Endian_Reader, list: ^util.List) {
	for {
		unit_offset := reader.offset
		unit_length, is_64bit, ok := reader_read_initial_length(reader)
		if !ok {
			return
		}
		// Size of the members before the address size, which are always there.
		header_size: u64 = 2 + (8 if is_64bit else 4) + 1 + 1
		if unit_length < header_size || unit_length > reader.length - reader.offset {
			return
		}
		next := reader.offset + unit_length
		set := (^Dwarf_Arange_Set)(util.calloc(1, size_of(Dwarf_Arange_Set)))
		if set == nil {
			return
		}
		set.unit_length = unit_length
		set.is_64bit = c.bool(is_64bit)
		if !read_arange_set(reader, set, unit_offset, header_size) {
			rz_bin_dwarf_arange_set_free(set)
			return
		}
		reader.offset = next
		util.rz_list_push(list, set)
	}
}

// Takes ownership of the reader.
@(export)
rz_bin_dwarf_aranges_new :: proc "c" (reader: ^Endian_Reader) -> ^Dwarf_Aranges {
	aranges := (^Dwarf_Aranges)(util.calloc(1, size_of(Dwarf_Aranges)))
	if aranges == nil {
		return nil
	}
	aranges.list = util.rz_list_newf(release_arange_set)
	if aranges.list == nil {
		util.free(aranges)
		return nil
	}
	aranges.R = reader
	if util.precondition(reader != nil) {
		read_aranges(reader, aranges.list)
	}
	return aranges
}

@(export)
rz_bin_dwarf_aranges_from_file :: proc "c" (file: ^Bin_File) -> ^Dwarf_Aranges {
	if !util.precondition(file != nil) {
		return nil
	}
	reader := dwarf_reader_from_file(file, ".debug_aranges")
	return rz_bin_dwarf_aranges_new(reader) if reader != nil else nil
}

@(export)
rz_bin_dwarf_aranges_dump :: proc "c" (aranges: ^Dwarf_Aranges, sb: ^util.String_Buffer) {
	if !util.precondition(aranges != nil && sb != nil) {
		return
	}
	node: ^util.List_Node
	if aranges.list != nil && aranges.list.length != 0 {
		util.rz_strbuf_append(sb, "\n.debug_aranges content:\n")
		node = aranges.list.head
	}
	for value in next_value(&node) {
		set := (^Dwarf_Arange_Set)(value)
		util.rz_strbuf_append(sb, "\tAddress Range Set\n")
		util.rz_strbuf_appendf(sb, "\tUnit Length\t0x%llx\n", set.unit_length)
		util.rz_strbuf_appendf(sb, "\t64bit\t%s\n", util.rz_str_bool(c.int(set.is_64bit)))
		util.rz_strbuf_appendf(sb, "\tVersion\t%u\n", c.uint(set.version))
		util.rz_strbuf_appendf(sb, "\tOffset in .debug_info\t0x%llx\n", set.debug_info_offset)
		util.rz_strbuf_appendf(sb, "\tAddress Size\t%u\n", c.uint(set.address_size))
		util.rz_strbuf_appendf(sb, "\tSegment Size\t%u\n", c.uint(set.segment_size))
		util.rz_strbuf_append(sb, "\tRanges:\n")
		util.rz_strbuf_append(sb, "\taddress\tlength\n")
		for arange in set.aranges[:set.aranges_count] {
			util.rz_strbuf_appendf(sb, "\t0x%016llx\t0x%016llx\n", arange.addr, arange.length)
		}
	}
	util.rz_strbuf_append(sb, "\n")
}
