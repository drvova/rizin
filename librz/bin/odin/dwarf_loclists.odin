// SPDX-FileCopyrightText: 2012-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2012-2018 Fedor Sakharov <fedor.sakharov@gmail.com>
// SPDX-FileCopyrightText: 2023 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

@(private = "file")
release_entry :: proc "c" (value: rawptr) {
	entry := (^Dwarf_Location_List_Entry)(value)
	if entry == nil {
		return
	}
	rz_bin_dwarf_location_free(entry.location)
	util.free(entry)
}

@(private = "file")
release_list :: proc "c" (value: rawptr) {
	list := (^Dwarf_Location_List)(value)
	if list == nil {
		return
	}
	util.rz_pvector_fini(&list.raw_entries)
	util.rz_pvector_fini(&list.entries)
	util.free(list)
}

@(private = "file")
read_expression :: proc "contextless" (
	reader: ^Endian_Reader,
	encoding: Dwarf_Encoding,
) -> (
	block: Dwarf_Block,
	ok: bool,
) {
	length: u64
	if encoding.version >= 5 {
		length = reader_read_unsigned(reader) or_return
	} else {
		length = u64(reader_read(reader, u16) or_return)
	}
	return reader_read_block(reader, length)
}

@(private = "file")
read_entry :: proc "contextless" (
	reader: ^Endian_Reader,
	encoding: Dwarf_Encoding,
	format: Dwarf_List_Format,
	entry: ^Dwarf_Raw_Location_List_Entry,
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
			entry.data = read_expression(reader, encoding) or_return
		}
		return true
	}
	entry.encoding = Dwarf_Location_List_Entry_Kind(reader_read(reader, u8) or_return)
	switch entry.encoding {
	case .End_Of_List:
		return true
	case .Base_Addressx:
		entry.addr = reader_read_unsigned(reader) or_return
		return true
	case .Base_Address:
		entry.addr = reader_read_address(reader, size) or_return
		return true
	case .Default_Location:
		entry.default_data = read_expression(reader, encoding) or_return
		return true
	case .Startx_Endx, .Offset_Pair, .Startx_Length:
		entry.begin = reader_read_unsigned(reader) or_return
		entry.end = reader_read_unsigned(reader) or_return
	case .Start_End:
		entry.begin = reader_read_address(reader, size) or_return
		entry.end = reader_read_address(reader, size) or_return
	case .Start_Length:
		entry.begin = reader_read_address(reader, size) or_return
		entry.length = reader_read_unsigned(reader) or_return
	case .GNU_View_Pair:
		log_error("GNU_view_pair not implemented\n", #procedure)
		return false
	case:
		when BUILD_DEBUG {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Debug,
				nil,
				"Invalid location list encoding: %u\n",
				entry.encoding,
			)
		}
		return false
	}
	entry.data = read_expression(reader, encoding) or_return
	return true
}

// Returns the range of the entry and its expression, false if it has none. An
// entry with a base address changes the one of the lists.
@(private = "file")
resolve_entry :: proc "contextless" (
	lists: ^Dwarf_Location_Lists,
	addr: ^Dwarf_Addr,
	unit: ^Dwarf_Unit,
	entry: ^Dwarf_Raw_Location_List_Entry,
) -> (
	range: Dwarf_Range,
	expression: ^Dwarf_Block,
	ok: bool,
) {
	size := unit.hdr.encoding.address_size
	tombstone := dwarf_tombstone(unit.hdr.encoding)
	range = {entry.begin, entry.end}
	expression = &entry.data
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
		case .Default_Location:
			range = {}
			expression = &entry.default_data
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
	return range, expression, dwarf_check_range(range, tombstone)
}

@(private = "file")
read_list :: proc "contextless" (
	lists: ^Dwarf_Location_Lists,
	reader: ^Endian_Reader,
	addr: ^Dwarf_Addr,
	unit: ^Dwarf_Unit,
	list: ^Dwarf_Location_List,
) -> bool {
	format := Dwarf_List_Format.Bare if unit.hdr.encoding.version <= 4 else .Tagged
	lists.base_address = unit.low_pc
	for {
		raw := (^Dwarf_Raw_Location_List_Entry)(util.calloc(1, size_of(Dwarf_Raw_Location_List_Entry)))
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
		range, expression, ok := resolve_entry(lists, addr, unit, raw)
		if !ok {
			continue
		}
		entry := (^Dwarf_Location_List_Entry)(util.calloc(1, size_of(Dwarf_Location_List_Entry)))
		if entry == nil {
			continue
		}
		entry.range = range
		entry.expression = expression
		dwarf_push_pointer(&list.entries, entry)
	}
}

// Takes ownership of the readers. One of them can be nil.
@(export)
rz_bin_dwarf_loclists_new :: proc "c" (loclists, loc: ^Endian_Reader) -> ^Dwarf_Location_Lists {
	if !util.precondition(loclists != nil || loc != nil) {
		return nil
	}
	lists := (^Dwarf_Location_Lists)(util.calloc(1, size_of(Dwarf_Location_Lists)))
	if lists == nil {
		return nil
	}
	lists.loclists = loclists
	lists.loc = loc
	lists.by_offset = util.ht_up_new(nil, release_list)
	return lists
}

@(export)
rz_bin_dwarf_loclists_new_from_file :: proc "c" (file: ^Bin_File) -> ^Dwarf_Location_Lists {
	if file == nil {
		return nil
	}
	loclists := dwarf_reader_from_file(file, ".debug_loclists")
	loc := dwarf_reader_from_file(file, ".debug_loc")
	return rz_bin_dwarf_loclists_new(loclists, loc) if loclists != nil || loc != nil else nil
}

@(export)
rz_bin_dwarf_loclists_free :: proc "c" (lists: ^Dwarf_Location_Lists) {
	if lists == nil {
		return
	}
	util.ht_up_free(lists.by_offset)
	reader_free(lists.loclists)
	reader_free(lists.loc)
	util.free(lists)
}

// Returns the list at the offset, which lists owns, or nil if it is malformed.
// addr is only used for indexed addresses.
@(export)
rz_bin_dwarf_loclists_get :: proc "c" (
	lists: ^Dwarf_Location_Lists,
	addr: ^Dwarf_Addr,
	unit: ^Dwarf_Unit,
	offset: u64,
) -> ^Dwarf_Location_List {
	if !util.precondition(lists != nil && unit != nil) {
		return nil
	}
	if list := (^Dwarf_Location_List)(util.ht_up_find(lists.by_offset, offset, nil)); list != nil {
		return list
	}
	reader := lists.loc if unit.hdr.encoding.version <= 4 else lists.loclists
	if reader == nil || !reader_seek(reader, offset) {
		return nil
	}
	list := (^Dwarf_Location_List)(util.calloc(1, size_of(Dwarf_Location_List)))
	if list == nil {
		return nil
	}
	list.offset = offset
	util.rz_pvector_init(&list.raw_entries, util.free)
	util.rz_pvector_init(&list.entries, release_entry)
	if !read_list(lists, reader, addr, unit, list) {
		release_list(list)
		return nil
	}
	util.ht_up_update(lists.by_offset, offset, list)
	return list
}

@(private = "file")
Dump_Context :: struct {
	dw: ^Dwarf,
	sb: ^util.String_Buffer,
}

@(private = "file")
dump_list :: proc "c" (user: rawptr, offset: u64, value: rawptr) -> c.bool {
	ctx := (^Dump_Context)(user)
	list := (^Dwarf_Location_List)(value)
	if list == nil {
		return false
	}
	encoding: ^Dwarf_Encoding
	if ctx.dw.info != nil {
		encoding = (^Dwarf_Encoding)(util.ht_up_find(ctx.dw.info.location_encoding, offset, nil))
	}
	options := Dwarf_Dump_Options {
		loclist_sep    = ",\t",
		loclist_indent = "",
		expr_sep       = ", ",
	}
	util.rz_strbuf_appendf(ctx.sb, "0x%llx\n", list.offset)
	for entry in elements(&list.entries, Dwarf_Location_List_Entry) {
		util.rz_strbuf_appendf(ctx.sb, "\t(0x%llx, 0x%llx)\t", entry.range.begin, entry.range.end)
		if entry.expression != nil {
			if encoding == nil {
				continue
			}
			rz_bin_dwarf_expression_dump(encoding, entry.expression, ctx.sb, &options)
		}
		util.rz_strbuf_append(ctx.sb, "\n")
	}
	return true
}

@(export)
rz_bin_dwarf_loclists_dump :: proc "c" (lists: ^Dwarf_Location_Lists, dw: ^Dwarf, sb: ^util.String_Buffer) {
	if !util.precondition(dw != nil && lists != nil && lists.by_offset != nil && sb != nil) {
		return
	}
	if util.ht_up_size(lists.by_offset) > 0 {
		util.rz_strbuf_append(sb, ".debug_loclists content:\n")
	}
	ctx := Dump_Context{dw, sb}
	util.ht_up_foreach(lists.by_offset, dump_list, &ctx)
	util.rz_strbuf_append(sb, "\n")
}
