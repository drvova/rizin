// SPDX-FileCopyrightText: 2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

// Conversions into the types of rz_bin which OMF166 and OMF51 share, and the names
// which are the same in all dialects.

OMF_CLASS_NAME :: "OMF (Object Module Format)"
OMF_UNKNOWN_NAME :: "UNKNOWN"

// Mirrors c166_class_t, the indices of the predefined classes in the table of names.
@(private = "file")
Class :: enum u8 {
	Icode,
	Fcode,
	Fconst,
	Hconst,
	Xconst,
	Sdata,
	Sdata0,
	Idata,
	Idata0,
	Fdata,
	Fdata0,
	Hdata,
	Hdata0,
	Xdata,
	Xdata0,
	Ndata,
	Ndata0,
	Nconst,
	Ncode,
	Bit,
	Bit0,
	Bdata,
	Bdata0,
	Ebdata,
	Ebdata0,
}

@(private = "file")
SECTION_TYPE_CODE :: 2

@(private = "file")
class_permissions :: proc "contextless" (class_index: u8) -> u32 {
	switch Class(class_index) {
	case .Icode, .Fcode, .Ncode:
		return io.PERM_RX
	case .Sdata ..= .Ndata0, .Bit ..= .Ebdata0:
		return io.PERM_RW
	case .Fconst, .Hconst, .Xconst, .Nconst:
		return io.PERM_R
	}
	return io.PERM_R
}

omf_segment_address :: #force_inline proc "contextless" (segment: u8, offset: u32) -> u64 {
	return u64(u32(segment) << 16 + offset)
}

// The name of the type of a section or of an image, or nil.
omf_data_type_name :: proc "contextless" (type: u8) -> cstring {
	switch type {
	case 0:
		return "BIT"
	case 1:
		return "DATA"
	case 2:
		return "CODE"
	case 3:
		return "CONST"
	}
	return nil
}

omf_data_type_permissions :: proc "contextless" (type: u8) -> u32 {
	switch type {
	case 0, 1:
		return io.PERM_RW
	case 2:
		return io.PERM_RX
	case 3:
		return io.PERM_R
	}
	util.warn_if_reached()
	return io.PERM_R
}

omf_name_or_unknown :: proc "contextless" (name: ^Omf_Logical_Name) -> cstring {
	return omf_text(&name.name) if name != nil && name.name[0] != 0 else OMF_UNKNOWN_NAME
}

// The map takes the ownership of the name.
omf_new_map :: proc "contextless" (data: ^Omf_Image_Data, vaddr: u64, name: cstring, permissions: u32) -> ^Bin_Map {
	mapping := new_zeroed(Bin_Map)
	if mapping == nil {
		util.free(rawptr(name))
		return nil
	}
	mapping.paddr = u64(data.paddr)
	mapping.vaddr = vaddr
	mapping.psize = u64(data.size)
	mapping.vsize = u64(data.size)
	mapping.perm = permissions
	mapping.name = name
	return mapping
}

// The section takes the ownership of the name.
omf_new_section :: proc "contextless" (source: ^Omf_Section, name: cstring) -> ^Bin_Section {
	section := new_zeroed(Bin_Section)
	if section == nil {
		util.free(rawptr(name))
		return nil
	}
	section.name = name
	section.size = u64(source.length)
	section.vsize = u64(source.length)
	section.vaddr = omf_segment_address(source.segment_number, source.offset)
	section.has_strings = source.type != SECTION_TYPE_CODE
	section.is_data = source.type != SECTION_TYPE_CODE
	section.perm = class_permissions(source.class_index)
	return section
}

@(private = "file")
compare_symbols :: proc "c" (a, b, user: rawptr) -> c.int {
	a, b := (^Omf_Symbol)(a), (^Omf_Symbol)(b)
	if a.offset != b.offset {
		return -1 if a.offset < b.offset else 1
	}
	return util.strcmp(omf_text(&a.name), omf_text(&b.name))
}

// The predefined types of OMF166 which are no data types.
OMF_TYPE_LABEL :: 0x4b
OMF_TYPE_NEAR :: 0x4d
OMF_TYPE_FAR :: 0x4e
OMF_TYPE_INTNO :: 0x53
OMF_TYPE_REGBANK :: 0x54

@(private = "file")
name_prefix :: proc "contextless" (type_index: u16) -> cstring {
	switch type_index {
	case OMF_TYPE_LABEL:
		return "label."
	case OMF_TYPE_NEAR:
		return "a166_NEAR."
	case OMF_TYPE_FAR:
		return "a166_FAR."
	case OMF_TYPE_INTNO:
		return "a166_INTNO."
	case OMF_TYPE_REGBANK:
		return "a166_REGBANK."
	}
	return ""
}

// Create the symbols of the code. Orders the source by offset and name. Returns nil
// if there are no symbols, not even those of data.
omf_new_symbols :: proc "contextless" (source: ^util.Pointer_Vector) -> ^util.Pointer_Vector {
	if vector_length(source) == 0 {
		return nil
	}
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_symbol_free)))
	if result == nil {
		return nil
	}
	util.rz_pvector_sort(source, compare_symbols, nil)
	for entry in elements(source, Omf_Symbol) {
		if entry.is_data {
			continue
		}
		symbol := omf_add_new(result, Bin_Symbol)
		if symbol == nil {
			break
		}
		symbol.name = util.rz_str_newf("%s%s", name_prefix(entry.type_index), omf_text(&entry.name))
		symbol.paddr = u64(entry.offset)
		symbol.vaddr = u64(entry.base + entry.offset)
		symbol.forwarder = "NONE"
		symbol.size = u32(entry.size)
		symbol.bits = 16 if entry.type_index == OMF_TYPE_NEAR else 32
		switch entry.rec_type {
		case OMF166_GLBDEF, OMF166_PUBDEF:
			symbol.bind = BIN_BIND_GLOBAL_STR
			symbol.type = BIN_TYPE_FUNC_STR
		case OMF166_LOCSYM:
			symbol.bind = BIN_BIND_LOCAL_STR
			symbol.type = BIN_TYPE_FUNC_STR
		case:
			symbol.bind = BIN_BIND_UNKNOWN_STR
			symbol.type = BIN_TYPE_UNKNOWN_STR
		}
	}
	return result
}
