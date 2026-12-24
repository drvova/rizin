// SPDX-FileCopyrightText: 2023 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// Returns text, or the string which functions of the C library print for nil.
@(private)
text_or_null :: #force_inline proc "contextless" (text: cstring) -> cstring {
	return text if text != nil else "(null)"
}

// Returns text, or an empty string for nil.
@(private)
text_or_empty :: #force_inline proc "contextless" (text: cstring) -> cstring {
	return text if text != nil else ""
}

// Appends the string with escaped control characters, nothing for nil.
@(private)
append_escaped :: proc "contextless" (sb: ^util.String_Buffer, text: cstring) {
	if text == nil {
		return
	}
	options := util.Escape_Options {
		dot_nl            = true,
		esc_bslash        = true,
		esc_double_quotes = true,
		keep_printable    = true,
	}
	escaped := util.rz_str_escape_utf8(text, &options)
	if escaped != nil {
		util.rz_strbuf_append(sb, cstring(escaped))
		util.free(escaped)
	}
}

// Reads the value of an attribute into value, which must be zero before.
// References in the unit become offsets in the section.
dwarf_read_attribute_value :: proc "contextless" (
	reader: ^Endian_Reader,
	form: Dwarf_Form,
	encoding: Dwarf_Encoding,
	unit_offset: u64,
	implicit_const: i64,
	value: ^Dwarf_Attribute_Value,
) -> (
	ok: bool,
) {
	is_64bit := bool(encoding.is_64bit)
	#partial switch form {
	case .Addr:
		value.kind = .Addr
		value.unsigned = reader_read_address(reader, encoding.address_size) or_return
	case .Data1:
		value.kind = .UConstant
		value.unsigned = u64(reader_read(reader, u8) or_return)
	case .Data2:
		value.kind = .UConstant
		value.unsigned = u64(reader_read(reader, u16) or_return)
	case .Data4:
		value.kind = .UConstant
		value.unsigned = u64(reader_read(reader, u32) or_return)
	case .Data8:
		value.kind = .UConstant
		value.unsigned = reader_read(reader, u64) or_return
	case .Data16:
		value.kind = .UConstant
		value.wide = reader_read_u128(reader) or_return
	case .Sdata:
		value.kind = .Constant
		value.signed = reader_read_signed(reader) or_return
	case .Udata:
		value.kind = .UConstant
		value.unsigned = reader_read_unsigned(reader) or_return
	case .String:
		value.kind = .String
		value.string = reader_read_string(reader) or_return
	case .Block1:
		value.kind = .Block
		length := u64(reader_read(reader, u8) or_return)
		value.block = reader_read_block(reader, length) or_return
	case .Block2:
		value.kind = .Block
		length := u64(reader_read(reader, u16) or_return)
		value.block = reader_read_block(reader, length) or_return
	case .Block4:
		value.kind = .Block
		length := u64(reader_read(reader, u32) or_return)
		value.block = reader_read_block(reader, length) or_return
	case .Block, .Exprloc:
		value.kind = .Block
		length := reader_read_unsigned(reader) or_return
		value.block = reader_read_block(reader, length) or_return
	case .Flag:
		value.kind = .Flag
		value.flag = reader_read(reader, u8) or_return
	case .Flag_Present:
		value.kind = .Flag
		value.flag = 1
	case .Strp, .Strp_Sup:
		value.kind = .Str_Ref
		value.unsigned = reader_read_offset(reader, is_64bit) or_return
	case .Line_Ptr:
		value.kind = .Line_Str_Ref
		value.unsigned = reader_read_offset(reader, is_64bit) or_return
	case .Ref_Addr:
		value.kind = .Reference
		if encoding.version == 2 {
			value.unsigned = reader_read_address(reader, encoding.address_size) or_return
		} else {
			value.unsigned = reader_read_offset(reader, is_64bit) or_return
		}
	case .Ref1:
		value.kind = .Unit_Ref
		value.unsigned = unit_offset + (reader_read_address(reader, 1) or_return)
	case .Ref2:
		value.kind = .Unit_Ref
		value.unsigned = unit_offset + (reader_read_address(reader, 2) or_return)
	case .Ref4:
		value.kind = .Unit_Ref
		value.unsigned = unit_offset + (reader_read_address(reader, 4) or_return)
	case .Ref8:
		value.kind = .Unit_Ref
		value.unsigned = unit_offset + (reader_read_address(reader, 8) or_return)
	case .Ref_Udata:
		value.kind = .Unit_Ref
		value.unsigned = unit_offset + (reader_read_unsigned(reader) or_return)
	case .Ref_Sup4:
		value.kind = .Reference
		value.unsigned = u64(reader_read(reader, u32) or_return)
	case .Ref_Sig8, .Ref_Sup8:
		value.kind = .Reference
		value.unsigned = reader_read(reader, u64) or_return
	case .Sec_Offset:
		value.kind = .Sec_Offset
		value.unsigned = reader_read_offset(reader, is_64bit) or_return
	case .Strx:
		value.kind = .Str_Offset_Index
		value.unsigned = reader_read_unsigned(reader) or_return
	case .Strx1:
		value.kind = .Str_Offset_Index
		value.unsigned = u64(reader_read(reader, u8) or_return)
	case .Strx2:
		value.kind = .Str_Offset_Index
		value.unsigned = u64(reader_read(reader, u16) or_return)
	case .Strx3:
		value.kind = .Str_Offset_Index
		value.unsigned = reader_read_u24(reader) or_return
	case .Strx4:
		value.kind = .Str_Offset_Index
		value.unsigned = u64(reader_read(reader, u32) or_return)
	case .Addrx:
		value.kind = .Addr_Index
		value.unsigned = reader_read_unsigned(reader) or_return
	case .Addrx1:
		value.kind = .Addr_Index
		value.unsigned = u64(reader_read(reader, u8) or_return)
	case .Addrx2:
		value.kind = .Addr_Index
		value.unsigned = u64(reader_read(reader, u16) or_return)
	case .Addrx3:
		value.kind = .Addr_Index
		value.unsigned = reader_read_u24(reader) or_return
	case .Addrx4:
		value.kind = .Addr_Index
		value.unsigned = u64(reader_read(reader, u32) or_return)
	case .Implicit_Const:
		value.kind = .Constant
		value.signed = implicit_const
	case .Loclistx:
		value.kind = .Loclist_Ptr
		value.unsigned = reader_read_unsigned(reader) or_return
	case .Rnglistx:
		value.kind = .Rangelist_Ptr
		value.unsigned = reader_read_unsigned(reader) or_return
	case:
		util.rz_log(#procedure, #file, #line, .Error, nil, "Unknown DW_FORM 0x%02x\n", form)
		return false
	}
	return true
}

// Counterpart of rz_bin_dwarf_attr_addr(), which is inline in C.
dwarf_attribute_address :: proc "contextless" (
	attribute: ^Dwarf_Attribute,
	dw: ^Dwarf,
	address_size: u8,
	base: u64,
) -> u64 {
	value := &attribute.value
	if value.kind == .Addr_Index {
		if addr := dwarf_addr(dw); addr != nil {
			address: u64
			if rz_bin_dwarf_addr_get(addr, &address, address_size, base, value.unsigned) {
				return address
			}
		}
	}
	return value.unsigned
}

// Returns the string of the attribute, or nil if it has none. It is borrowed
// from the section. str_offsets_base is explained at rz_bin_dwarf_str_offsets_get().
@(export)
rz_bin_dwarf_attr_string :: proc "c" (attribute: ^Dwarf_Attribute, dw: ^Dwarf, str_offsets_base: u64) -> cstring {
	if !util.precondition(attribute != nil) {
		return nil
	}
	value := &attribute.value
	if value.kind == .String {
		return value.string
	}
	if dw == nil {
		return nil
	}
	#partial switch value.kind {
	case .Str_Ref:
		return rz_bin_dwarf_str_get(dw.str, value.unsigned)
	case .Str_Offset_Index:
		return rz_bin_dwarf_str_offsets_get(dw.str, dw.str_offsets, str_offsets_base, value.unsigned)
	case .Line_Str_Ref:
		return rz_bin_dwarf_line_str_get(dwarf_line_str(dw), value.unsigned)
	}
	return nil
}

@(export)
rz_bin_dwarf_attr_string_escaped :: proc "c" (
	attribute: ^Dwarf_Attribute,
	dw: ^Dwarf,
	str_offsets_base: u64,
) -> [^]u8 {
	text := rz_bin_dwarf_attr_string(attribute, dw, str_offsets_base)
	if text == nil {
		return nil
	}
	options := util.Escape_Options {
		dot_nl            = true,
		esc_bslash        = true,
		esc_double_quotes = true,
		keep_printable    = true,
	}
	return util.rz_str_escape_utf8(text, &options)
}

@(export)
rz_bin_dwarf_block_data :: proc "c" (block: ^Dwarf_Block) -> [^]u8 {
	return block.data if util.precondition(block != nil) else nil
}

@(export)
rz_bin_dwarf_block_empty :: proc "c" (block: ^Dwarf_Block) -> c.bool {
	return block == nil || block.length == 0
}

@(export)
rz_bin_dwarf_block_dump :: proc "c" (block: ^Dwarf_Block, sb: ^util.String_Buffer) {
	if !util.precondition(block != nil && sb != nil) {
		return
	}
	if block.length == 0 {
		util.rz_strbuf_append(sb, " <null>")
		return
	}
	digits := util.rz_hex_bin2strdup(block.data, c.int(block.length))
	if digits == nil {
		util.rz_strbuf_append(sb, " <error>")
		return
	}
	defer util.free(digits)
	util.rz_strbuf_append(sb, " 0x")
	util.rz_strbuf_append(sb, cstring(digits))
}

@(export)
rz_bin_dwarf_attr_dump :: proc "c" (
	attribute: ^Dwarf_Attribute,
	dw: ^Dwarf,
	str_offsets_base: u64,
	sb: ^util.String_Buffer,
) {
	if !util.precondition(attribute != nil && sb != nil) {
		return
	}
	value := &attribute.value

	if name := rz_bin_dwarf_attr(attribute.at); name != nil {
		util.rz_strbuf_appendf(sb, "\t%s ", name)
	} else {
		util.rz_strbuf_appendf(sb, "\tAT_unk [0x%-3x]\t ", attribute.at)
	}
	util.rz_strbuf_appendf(sb, "[%s]\t: ", text_or_null(rz_bin_dwarf_form(attribute.form)))

	#partial switch attribute.at {
	case .Language:
		util.rz_strbuf_append(sb, text_or_null(rz_bin_dwarf_lang(Dwarf_Language(u32(value.unsigned)))))
		util.rz_strbuf_append(sb, ", raw: ")
	case .Encoding:
		util.rz_strbuf_append(sb, text_or_null(rz_bin_dwarf_ate(Dwarf_Base_Type_Encoding(u32(value.unsigned)))))
		util.rz_strbuf_append(sb, ", raw: ")
	}

	#partial switch attribute.form {
	case .Block, .Block1, .Block2, .Block4, .Exprloc:
		if !util.precondition(value.kind == .Block) {
			return
		}
		util.rz_strbuf_appendf(sb, "%llu byte block:", value.block.length)
		rz_bin_dwarf_block_dump(&value.block, sb)
	case .Data1, .Data2, .Data4, .Data8, .Data16, .Udata:
		util.rz_strbuf_appendf(sb, "%llu", value.unsigned)
	case .Flag:
		util.rz_strbuf_append(sb, "1" if value.flag != 0 else "0")
	case .Sdata:
		util.rz_strbuf_appendf(sb, "%lld", value.signed)
	case .Ref_Addr, .Ref1, .Ref2, .Ref4, .Ref8, .Ref_Sig8, .Ref_Udata, .Ref_Sup4, .Ref_Sup8, .Sec_Offset:
		util.rz_strbuf_appendf(sb, "<0x%llx>", value.unsigned)
	case .Flag_Present:
		util.rz_strbuf_append(sb, "1")
	case .String, .Strx, .Strx1, .Strx2, .Strx3, .Strx4, .Line_Ptr, .Strp_Sup, .Strp:
		#partial switch value.kind {
		case .Str_Offset_Index:
			util.rz_strbuf_appendf(sb, "(index 0x%llx): ", value.unsigned)
		case .Str_Ref:
			util.rz_strbuf_appendf(sb, "(.debug_str+0x%llx): ", value.unsigned)
		case .Line_Str_Ref:
			util.rz_strbuf_appendf(sb, "(.debug_line_str+0x%llx): ", value.unsigned)
		}
		append_escaped(sb, rz_bin_dwarf_attr_string(attribute, dw, str_offsets_base))
	case .Addr, .Addrx, .Addrx1, .Addrx2, .Addrx3, .Addrx4, .Loclistx, .Rnglistx:
		util.rz_strbuf_appendf(sb, "0x%llx", value.unsigned)
	case .Implicit_Const:
		util.rz_strbuf_appendf(sb, "0x%lld", value.unsigned)
	case:
		util.rz_strbuf_appendf(sb, "Unknown attr value form %s\n", rz_bin_dwarf_form(attribute.form))
	}
}
