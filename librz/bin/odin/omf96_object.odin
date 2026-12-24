// SPDX-FileCopyrightText: 2015 ampotos <mercie_i@epitech.eu>
// SPDX-FileCopyrightText: 2015-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2025-2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import "core:c/libc"
import io "rz:io/odin"
import util "rz:util/odin"

// The parsed OMF96 file and its conversion into the types of rz_bin.

@(private = "file")
name_at :: #force_inline proc "contextless" (object: ^Omf96_Storage, index: u16) -> ^Omf_Logical_Name {
	return omf_at(object.names, int(index), Omf_Logical_Name)
}

// The segment of an index which starts at 1, or nil.
@(private = "file")
segment_at :: #force_inline proc "contextless" (object: ^Omf96_Storage, index: u16) -> ^Omf96_Segment {
	return omf_at(object.segments, int(index) - 1, Omf96_Segment)
}

@(private = "file")
max_record_size :: proc "c" () -> u16 {
	return 1 << 10
}

@(private = "file")
get_bits :: proc "c" (target: rawptr) -> u8 {
	object := (^Omf96_Storage)(target)
	object.bits = 32
	for segment in elements(object.segments, Omf96_Segment) {
		if !segment.is_32bit {
			object.bits = 16
			break
		}
	}
	return object.bits
}

// Orders Omf_Image_Data by segment and position in the file.
@(private = "file")
compare_image_data :: proc "c" (a, b, user: rawptr) -> c.int {
	a, b := (^Omf_Image_Data)(a), (^Omf_Image_Data)(b)
	if a.seg_idx != b.seg_idx {
		return -1 if a.seg_idx < b.seg_idx else 1
	}
	return c.int(a.paddr > b.paddr) - c.int(a.paddr < b.paddr)
}

// Place the segments one after another in the address space.
@(private = "file")
post_init :: proc "c" (target: rawptr) -> c.bool {
	PARAGRAPH :: 16
	object := (^Omf96_Storage)(target)
	util.rz_pvector_sort(object.image, compare_image_data, nil)
	segments := elements(object.segments, Omf96_Segment)
	for segment, i in segments {
		segment.length = max(segment.length, 1)
		// The index has 16 bits: the addresses start again after 0x10000 segments.
		if position := u16(i); position == 0 {
			segment.vaddr = omf96_segment_address(int(segment.index))
		} else {
			previous := segments[position - 1]
			segment.vaddr = (previous.vaddr + u64(previous.length) + PARAGRAPH - 1) &~ (PARAGRAPH - 1)
		}
		name := name_at(object, segment.name_idx)
		if name == nil {
			libc.printf("unknown section segment id: 0x%02x\n", c.int(segment.name_idx))
			util.warn_if_reached()
		}
		class := name_at(object, segment.class_name_idx)
		if class == nil {
			libc.printf("unknown section class id: 0x%02x\n", c.int(segment.class_name_idx))
			util.warn_if_reached()
		}
		omf96_trace_placed_segment(segment, omf_name_or_unknown(name), omf_name_or_unknown(class))
	}
	util.rz_pvector_sort(object.lines, omf_compare_lines, nil)
	return true
}

@(private = "file")
entry :: proc "c" (target: rawptr) -> ^Bin_Addr {
	object := (^Omf96_Storage)(target)
	for symbol in elements(object.symbols, Omf_Symbol) {
		if util.strcmp(omf_text(&symbol.name), "_start") != 0 {
			continue
		}
		segment := segment_at(object, symbol.seg_idx)
		if segment == nil {
			log_error("Invalid segment index for symbol _start\n", "rz_bin_omf96_get_entry")
			return nil
		}
		address := new_zeroed(Bin_Addr)
		if address == nil {
			return nil
		}
		address.paddr = u64(symbol.offset - segment.offset + segment.paddr)
		address.vaddr = u64(u32(segment.name_idx) << 4 + segment.offset) + u64(symbol.offset) + object.base_addr
		return address
	}
	return nil
}

@(private = "file")
symbol_paddr :: proc "contextless" (object: ^Omf96_Storage, symbol: ^Omf_Symbol) -> u64 {
	segment := segment_at(object, symbol.seg_idx)
	return u64(symbol.offset - segment.paddr) if segment != nil else 0
}

@(private = "file")
symbol_vaddr :: proc "contextless" (object: ^Omf96_Storage, symbol: ^Omf_Symbol) -> u64 {
	if symbol.seg_idx == 0 {
		return 0
	}
	segment := segment_at(object, symbol.seg_idx)
	if segment == nil {
		log_text(
			.Error,
			"Invalid segment index for symbol %s\n",
			omf_text(&symbol.name),
			"rz_bin_omf_get_vaddr_sym",
		)
		return 0
	}
	return segment.vaddr + u64(symbol.offset)
}

@(private = "file")
alignment_in_bytes :: proc "contextless" (alignment: u8) -> u64 {
	switch alignment {
	case 2:
		return 2
	case 3:
		return 16
	case 4:
		return 256
	case 5:
		return 4
	}
	return 1
}

@(private = "file")
sections :: proc "c" (target: rawptr) -> ^util.Pointer_Vector {
	object := (^Omf96_Storage)(target)
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_section_free)))
	if result == nil {
		return nil
	}
	for segment in elements(object.segments, Omf96_Segment) {
		section := omf_add_new(result, Bin_Section)
		if section == nil {
			util.rz_pvector_free(result)
			return nil
		}
		name := name_at(object, segment.name_idx)
		if name == nil {
			libc.printf("unknown section segment id: 0x%02x\n", c.int(segment.name_idx))
			util.warn_if_reached()
		}
		class := name_at(object, segment.class_name_idx)
		if class == nil {
			util.warn_if_reached()
		}
		class_name := omf_name_or_unknown(class)
		section.name = util.rz_str_newf("%s_%s", omf_name_or_unknown(name), class_name)
		omf96_trace_section(segment, omf_name_or_unknown(name), class_name)
		section.size = u64(segment.length)
		section.vsize = u64(segment.length)
		section.paddr = u64(segment.paddr)
		section.vaddr = segment.vaddr
		section.is_segment = true
		section.align = alignment_in_bytes(segment.alignment)
		section.bits = 32 if segment.is_32bit else 16
		switch string(class_name) {
		case "CODE":
			section.perm = io.PERM_RX
		case "DATA":
			section.perm = io.PERM_RW
		case:
			section.perm = io.PERM_R
		}
	}
	return result
}

// The permissions of a segment by its name, which includes its class.
@(private = "file")
permissions_of_name :: proc "contextless" (name: cstring) -> u32 {
	switch {
	case util.strstr(name, OMF_UNKNOWN_NAME) != nil, util.strstr(name, "DWARF") != nil:
		return io.PERM_R
	case util.strstr(name, "DATA") != nil:
		return io.PERM_RW
	case util.strstr(name, "CODE") != nil:
		return io.PERM_RX
	}
	return io.PERM_R
}

@(private = "file")
maps :: proc "c" (target: rawptr) -> ^util.Pointer_Vector {
	object := (^Omf96_Storage)(target)
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_map_free)))
	if result == nil {
		return nil
	}
	name_or_warn :: proc "contextless" (object: ^Omf96_Storage, index: u16) -> cstring {
		name := name_at(object, index)
		if name == nil {
			omf96_trace_unknown_name(index)
			util.warn_if_reached()
		}
		return omf_name_or_unknown(name)
	}
	for data in elements(object.image, Omf_Image_Data) {
		segment := segment_at(object, data.seg_idx)
		if segment == nil {
			util.warn_if_reached()
			util.rz_pvector_free(result)
			return nil
		}
		name := util.rz_str_newf(
			"%s_%s",
			name_or_warn(object, segment.name_idx),
			name_or_warn(object, segment.class_name_idx),
		)
		if name == nil {
			util.rz_pvector_free(result)
			return nil
		}
		mapping := omf_new_map(data, segment.vaddr + u64(data.offset), name, permissions_of_name(name))
		if mapping == nil {
			util.rz_pvector_free(result)
			return nil
		}
		omf96_trace_map(data, mapping)
		append_pointer(result, mapping)
	}
	return result
}

@(private = "file")
symbols :: proc "c" (target: rawptr) -> ^util.Pointer_Vector {
	object := (^Omf96_Storage)(target)
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_symbol_free)))
	if result == nil {
		return nil
	}
	for source, i in elements(object.symbols, Omf_Symbol) {
		symbol := omf_add_new(result, Bin_Symbol)
		if symbol == nil {
			break
		}
		symbol.name = util.rz_str_dup(omf_text(&source.name))
		symbol.forwarder = "NONE"
		symbol.paddr = symbol_paddr(object, source)
		symbol.vaddr = symbol_vaddr(object, source)
		symbol.ordinal = u32(i)
		symbol.bind = BIN_BIND_GLOBAL_STR
		omf96_trace_bin_symbol(source, symbol)
	}
	return result
}

@(private = "file")
info :: proc "c" (target: rawptr) -> ^Bin_Info {
	object := (^Omf96_Storage)(target)
	result := new_zeroed(Bin_Info)
	if result == nil {
		return nil
	}
	result.bclass = util.rz_str_dup(OMF_CLASS_NAME)
	result.rclass = util.rz_str_dup("OMF96")
	// The "E" makes the same addresses for files with 16 and with 32 bits.
	result.type = util.rz_str_dup("E OMF (Relocatable Object Module Format)")
	result.os = util.rz_str_dup("any")
	result.machine = util.rz_str_dup("i386")
	result.arch = util.rz_str_dup("x86")
	result.has_va = true
	result.bits = c.int(object.bits)
	result.dbg_info = BIN_DBG_STRIPPED
	return result
}

@(private = "file")
baddr :: proc "c" (target: rawptr) -> u64 {
	return (^Omf96_Storage)(target).base_addr
}

// The name with the index before the one of the segment, or an empty text.
@(private = "file")
structure_name :: proc "contextless" (object: ^Omf96_Storage, segment: ^Omf96_Segment) -> cstring {
	if segment == nil {
		return ""
	}
	name := omf_at(object.names, int(segment.name_idx) - 1, Omf_Logical_Name)
	return omf_text(&name.name) if name != nil else ""
}

@(private = "file")
add_symbol_structure :: proc "contextless" (object: ^Omf96_Storage, symbol: ^Omf_Symbol, output: ^util.Structured_Data) {
	add :: util.rz_structured_data_map_add_unsigned
	add_string :: util.rz_structured_data_map_add_string
	add_string(output, "name", omf_text(&symbol.name))
	add(output, "base", u64(symbol.base), false)
	add(output, "seg_idx", u64(symbol.seg_idx), false)
	add(output, "offset", u64(symbol.offset), true)
	if symbol.seg_idx > 0 && int(symbol.seg_idx) <= vector_length(object.names) {
		segment := omf_at(object.segments, int(symbol.seg_idx), Omf96_Segment)
		add_string(output, "segment", structure_name(object, segment))
	}
	add(output, "paddr", symbol_paddr(object, symbol), true)
	add(output, "vaddr", symbol_vaddr(object, symbol), true)
	add(output, "type_index", u64(symbol.type_index), false)
	switch symbol.rec_type {
	case OMF96_PUBDEF:
		add_string(output, "visibility", "public")
		add_string(output, "type", "OMF_PUBDEF - Public Names Definition Record 16 bits")
	case OMF96_PUBDEF32:
		add_string(output, "visibility", "public")
		add_string(output, "type", "OMF_PUBDEF32 - Public Names Definition Record 32 bits")
	case OMF96_LPUBDEF:
		add_string(output, "visibility", "static")
		add_string(output, "type", "OMF_LPUBDEF - Local Public Names Definition Record 16 bits")
	case OMF96_LPUBDEF32:
		add_string(output, "type", "OMF_LPUBDEF32 - Local Public Names Definition Record 32 bits")
	}
	if symbol.is_extdef {
		util.rz_structured_data_map_add_boolean(output, "extrn", true)
	}
}

@(private = "file")
add_names_structure :: proc "contextless" (object: ^Omf96_Storage, omf: ^util.Structured_Data) {
	names := elements(object.names, Omf_Logical_Name)
	if len(names) == 0 {
		return
	}
	list := util.rz_structured_data_map_add_array(omf, "names")
	if list == nil {
		return
	}
	for name in names {
		if name.name[0] != 0 {
			util.rz_structured_data_array_add_string(list, omf_text(&name.name))
		}
	}
}

@(private = "file")
add_segments_structure :: proc "contextless" (object: ^Omf96_Storage, omf: ^util.Structured_Data) {
	add :: util.rz_structured_data_map_add_unsigned
	list := util.rz_structured_data_map_add_array(omf, "sections")
	if list == nil {
		return
	}
	for segment in elements(object.segments, Omf96_Segment) {
		output := util.rz_structured_data_array_add_map(list)
		if output == nil {
			continue
		}
		util.rz_structured_data_map_add_string(output, "name", structure_name(object, segment))
		add(output, "name_idx", u64(segment.name_idx), false)
		add(output, "vaddr", segment.vaddr, true)
		add(output, "size", u64(segment.length), false)
		add(output, "bits", u64(segment.bits), false)
	}
}

@(private = "file")
add_symbols_structure :: proc "contextless" (object: ^Omf96_Storage, omf: ^util.Structured_Data) {
	symbols := elements(object.symbols, Omf_Symbol)
	if len(symbols) == 0 {
		return
	}
	list := util.rz_structured_data_map_add_array(omf, "symbols")
	if list == nil {
		return
	}
	for symbol in symbols {
		if output := util.rz_structured_data_array_add_map(list); output != nil {
			add_symbol_structure(object, symbol, output)
		}
	}
}

@(private = "file")
structure :: proc "c" (target: rawptr) -> ^util.Structured_Data {
	add :: util.rz_structured_data_map_add_unsigned
	object := (^Omf96_Storage)(target)
	root := util.rz_structured_data_new_map()
	if root == nil {
		return nil
	}
	omf := util.rz_structured_data_map_add_map(root, "omf")
	if omf == nil {
		util.rz_structured_data_free(root)
		return nil
	}
	segment_count := vector_length(object.segments)
	add(omf, "bits", u64(object.bits), false)
	add(omf, "num_names", u64(vector_length(object.names)), false)
	add(omf, "num_sections", u64(segment_count), false)
	add(omf, "num_symbols", u64(vector_length(object.symbols)), false)
	add_names_structure(object, omf)
	if segment_count != 0 {
		add_segments_structure(object, omf)
		add_symbols_structure(object, omf)
	}
	return root
}

@(rodata)
omf96_dialect := Omf_Object {
	init_internal_storage = omf96_init_storage,
	get_bits              = get_bits,
	load_omf_content      = omf96_load_content,
	is_valid_omf_type     = omf96_is_valid_type,
	omf_structure         = structure,
	free_all_omf_obj      = omf96_free_object,
	post_init             = post_init,
	max_record_size       = max_record_size,
	sections              = sections,
	maps                  = maps,
	symbols               = symbols,
	get_entry             = entry,
	info                  = info,
	baddr                 = baddr,
}
