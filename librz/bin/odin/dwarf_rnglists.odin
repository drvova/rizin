// SPDX-FileCopyrightText: 2023 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

@(private = "file")
release_list :: proc "c" (value: rawptr) {
	list := (^Dwarf_Range_List)(value)
	if list == nil {
		return
	}
	util.rz_pvector_fini(&list.raw_entries)
	util.rz_pvector_fini(&list.entries)
	util.free(list)
}

// Addresses with this value belong to code which the linker removed. All ones
// is the kind of a base address before DWARF 5, therefore it is one less there.
dwarf_tombstone :: proc "contextless" (encoding: Dwarf_Encoding) -> u64 {
	mask := address_mask(encoding.address_size)
	return mask - 1 if encoding.version <= 4 else mask
}

@(private = "file")
read_entry :: proc "contextless" (
	reader: ^Endian_Reader,
	encoding: Dwarf_Encoding,
	format: Dwarf_List_Format,
	entry: ^Dwarf_Raw_Range_List_Entry,
) -> (
	ok: bool,
) {
	size := encoding.address_size
	if format == .Bare {
		range := dwarf_read_range(reader, size) or_return
		switch {
		case range == {}:
		case range.begin == address_mask(size):
			entry.encoding = .Base_Address
			entry.addr = range.end
		case:
			entry.is_address_or_offset_pair = true
			entry.begin = range.begin
			entry.end = range.end
		}
		return true
	}
	entry.encoding = Dwarf_Range_List_Entry_Kind(reader_read(reader, u8) or_return)
	switch entry.encoding {
	case .End_Of_List:
	case .Base_Addressx:
		entry.addr = reader_read_unsigned(reader) or_return
	case .Startx_Endx, .Startx_Length, .Offset_Pair:
		entry.begin = reader_read_unsigned(reader) or_return
		entry.end = reader_read_unsigned(reader) or_return
	case .Base_Address:
		entry.addr = reader_read_address(reader, size) or_return
	case .Start_End:
		entry.begin = reader_read_address(reader, size) or_return
		entry.end = reader_read_address(reader, size) or_return
	case .Start_Length:
		entry.begin = reader_read_address(reader, size) or_return
		entry.length = reader_read_unsigned(reader) or_return
	case:
		when BUILD_DEBUG {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Debug,
				nil,
				"Invalid address range list encoding: %u\n",
				entry.encoding,
			)
		}
		return false
	}
	return true
}

// Returns the range of the entry, false if it has none. An entry with a base
// address changes the one of the lists.
@(private = "file")
resolve_entry :: proc "contextless" (
	lists: ^Dwarf_Range_Lists,
	addr: ^Dwarf_Addr,
	unit: ^Dwarf_Unit,
	entry: ^Dwarf_Raw_Range_List_Entry,
) -> (
	range: Dwarf_Range,
	ok: bool,
) {
	size := unit.hdr.encoding.address_size
	tombstone := dwarf_tombstone(unit.hdr.encoding)
	range = {entry.begin, entry.end}
	if entry.is_address_or_offset_pair || entry.encoding == .Offset_Pair {
		if lists.base_address == tombstone {
			return
		}
		range = dwarf_range_at(range, lists.base_address, size)
	} else {
		#partial switch entry.encoding {
		case .Base_Address:
			lists.base_address = entry.addr
			return
		case .Base_Addressx:
			rz_bin_dwarf_addr_get(addr, &lists.base_address, size, unit.addr_base, entry.addr)
			return
		case .Startx_Endx:
			if !rz_bin_dwarf_addr_get(addr, &range.begin, size, unit.addr_base, entry.begin) ||
			   !rz_bin_dwarf_addr_get(addr, &range.end, size, unit.addr_base, entry.end) {
				return
			}
		case .Startx_Length:
			if !rz_bin_dwarf_addr_get(addr, &range.begin, size, unit.addr_base, entry.begin) {
				return
			}
			range.end = (range.begin + entry.length) & address_mask(size)
		case .Start_Length:
			range.end = (range.begin + entry.length) & address_mask(size)
		}
	}
	return range, dwarf_check_range(range, tombstone)
}

// Whether the range is in use and valid.
dwarf_check_range :: proc "contextless" (range: Dwarf_Range, tombstone: u64) -> bool {
	if range.begin == tombstone {
		return false
	}
	if range.begin > range.end {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Verbose,
			nil,
			"Invalid Address Range (0x%llx,0x%llx)\n",
			range.begin,
			range.end,
		)
		return false
	}
	return true
}

@(private = "file")
read_list :: proc "contextless" (
	lists: ^Dwarf_Range_Lists,
	reader: ^Endian_Reader,
	addr: ^Dwarf_Addr,
	unit: ^Dwarf_Unit,
	list: ^Dwarf_Range_List,
) -> bool {
	format := Dwarf_List_Format.Bare if unit.hdr.encoding.version <= 4 else .Tagged
	lists.base_address = unit.low_pc
	for {
		raw := (^Dwarf_Raw_Range_List_Entry)(util.calloc(1, size_of(Dwarf_Raw_Range_List_Entry)))
		if raw == nil {
			return false
		}
		if !read_entry(reader, unit.hdr.encoding, format, raw) {
			util.free(raw)
			return false
		}
		dwarf_push_pointer(&list.raw_entries, raw)
		if raw.encoding == .End_Of_List && !raw.is_address_or_offset_pair {
			return true
		}
		range, ok := resolve_entry(lists, addr, unit, raw)
		if !ok {
			continue
		}
		entry := (^Dwarf_Range)(util.malloc(size_of(Dwarf_Range)))
		if entry == nil {
			continue
		}
		entry^ = range
		dwarf_push_pointer(&list.entries, entry)
	}
}

// Takes ownership of the readers. One of them can be nil.
@(export)
rz_bin_dwarf_rnglists_new :: proc "c" (rnglists, ranges: ^Endian_Reader) -> ^Dwarf_Range_Lists {
	if !util.precondition(rnglists != nil || ranges != nil) {
		return nil
	}
	lists := (^Dwarf_Range_Lists)(util.calloc(1, size_of(Dwarf_Range_Lists)))
	if lists == nil {
		return nil
	}
	lists.rnglists = rnglists
	lists.ranges = ranges
	lists.by_offset = util.ht_up_new(nil, release_list)
	return lists
}

@(export)
rz_bin_dwarf_rnglists_new_from_file :: proc "c" (file: ^Bin_File) -> ^Dwarf_Range_Lists {
	if file == nil {
		return nil
	}
	rnglists := dwarf_reader_from_file(file, ".debug_rnglists")
	ranges := dwarf_reader_from_file(file, ".debug_ranges")
	return rz_bin_dwarf_rnglists_new(rnglists, ranges) if rnglists != nil || ranges != nil else nil
}

dwarf_rnglists_free :: proc "contextless" (lists: ^Dwarf_Range_Lists) {
	if lists == nil {
		return
	}
	reader_free(lists.ranges)
	reader_free(lists.rnglists)
	util.ht_up_free(lists.by_offset)
	util.free(lists)
}

// Returns the list at the offset, which lists owns, or nil if it is malformed.
// addr is only used for indexed addresses.
@(export)
rz_bin_dwarf_rnglists_get :: proc "c" (
	lists: ^Dwarf_Range_Lists,
	addr: ^Dwarf_Addr,
	unit: ^Dwarf_Unit,
	offset: u64,
) -> ^Dwarf_Range_List {
	if !util.precondition(lists != nil && unit != nil) {
		return nil
	}
	if list := (^Dwarf_Range_List)(util.ht_up_find(lists.by_offset, offset, nil)); list != nil {
		return list
	}
	reader := lists.ranges if unit.hdr.encoding.version <= 4 else lists.rnglists
	if reader == nil || !reader_seek(reader, offset) {
		return nil
	}
	list := (^Dwarf_Range_List)(util.calloc(1, size_of(Dwarf_Range_List)))
	if list == nil {
		return nil
	}
	list.offset = offset
	util.rz_pvector_init(&list.raw_entries, util.free)
	util.rz_pvector_init(&list.entries, util.free)
	if !read_list(lists, reader, addr, unit, list) {
		release_list(list)
		return nil
	}
	util.ht_up_update(lists.by_offset, offset, list)
	return list
}

@(private = "file")
dump_list :: proc "c" (user: rawptr, _: u64, value: rawptr) -> c.bool {
	sb := (^util.String_Buffer)(user)
	list := (^Dwarf_Range_List)(value)
	if list == nil || sb == nil {
		return false
	}
	util.rz_strbuf_appendf(sb, "0x%llx\n", list.offset)
	for range in elements(&list.entries, Dwarf_Range) {
		util.rz_strbuf_appendf(sb, "\t(0x%llx, 0x%llx)\n", range.begin, range.end)
	}
	return true
}

@(export)
rz_bin_dwarf_rnglists_dump :: proc "c" (lists: ^Dwarf_Range_Lists, sb: ^util.String_Buffer) {
	if !util.precondition(lists != nil && lists.by_offset != nil && sb != nil) {
		return
	}
	if util.ht_up_size(lists.by_offset) > 0 {
		util.rz_strbuf_append(sb, ".debug_loclists content:\n")
	}
	util.ht_up_foreach(lists.by_offset, dump_list, sb)
	util.rz_strbuf_append(sb, "\n")
}
