// SPDX-FileCopyrightText: 2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

// OMF166 of the Keil tools for C166, which describes a linked program.

@(private = "file")
BLKEND :: 0x7c
@(private = "file")
SECDEF :: 0xb0
@(private = "file")
GRPDEF :: 0xb1
OMF166_PUBDEF :: 0xb3
OMF166_LOCSYM :: 0xb5
@(private = "file")
DEBSYM :: 0xb6
@(private = "file")
BLKDEF :: 0xb7
@(private = "file")
LEDATA :: 0xb8
@(private = "file")
PEDATA :: 0xb9
@(private = "file")
XSECDEF :: 0xc5
@(private = "file")
REGDEF :: 0xe3
@(private = "file")
SSKDEF :: 0xe5
OMF166_GLBDEF :: 0xe6
@(private = "file")
MODINF :: 0xe7
@(private = "file")
VECTAB :: 0xe9
@(private = "file")
TYPNEW :: 0xf0

// Mirrors omf_memory_model_t.
@(private = "file")
Memory_Model :: enum u8 {
	Xlarge,
	Tiny,
	Small,
	Compact,
	Medium,
	Large,
	Hcompact,
	Hlarge,
}

// Mirrors the values of Omf_Symbol.representation.
@(private = "file")
Representation :: enum u8 {
	Bit,
	Variable,
	Label,
	Register_Bank,
	Interrupt_Number,
	Constant,
	Register_Variable,
	Automatic,
}

// The bits of Omf166_Object.modinfo. The memory model is between them.
@(private = "file")
MODINFO_SEGMENTED :: 0x01
@(private = "file")
MODINFO_CASE_SENSITIVE :: 0x02
@(private = "file")
MODINFO_MOD167 :: 0x20
@(private = "file")
MODINFO_FLOAT_USED :: 0x40
@(private = "file")
MODINFO_DOUBLE_USED :: 0x80

@(export)
c166_memory_model_type :: proc "c" (modinfo: u8) -> u8 {
	return modinfo >> 2 & 7
}

// Describe the memory model. The result is owned by the caller.
@(export)
c166_get_memory_model :: proc "c" (modinfo: u8) -> cstring {
	text: cstring
	switch Memory_Model(c166_memory_model_type(modinfo)) {
	case .Xlarge:
		text = "XLarge: 'xhuge' data, 'far' funcs"
	case .Tiny:
		text = "Tiny: program 64K or less"
	case .Small:
		text = "Small: 'near' functions and data"
	case .Compact:
		text = "Compact: 'far' data, 'near' funcs"
	case .Medium:
		text = "Medium: 'near' data, 'far' funcs"
	case .Large:
		text = "Large: 'far' functions and data"
	case .Hcompact:
		text = "HCompact: 'huge' data, 'near' funcs"
	case .Hlarge:
		text = "HLarge: 'huge' data, 'far' funcs"
	}
	return util.rz_str_dup(text)
}

// Read a name with its length and move the cursor behind it. A name which does not
// fit into the record stays empty. Returns the length.
omf166_read_name :: proc "contextless" (cursor: ^Omf_Cursor, name: ^Omf_Name) -> u8 {
	length := omf_read_u8(cursor)
	if omf_has_name(cursor^, length) {
		omf_copy_name(name, cursor^, int(length))
	} else {
		util.rz_log(
			"omf_read_string",
			#file,
			#line,
			.Warn,
			nil,
			"File may be corrupted (Overflow detected). [ n: %d, bufsize: %zd ]\n",
			c.int(length),
			len(cursor.record),
		)
	}
	cursor.at += int(length)
	return length
}

@(private = "file")
is_valid_type :: proc "c" (type: u8) -> c.bool {
	RTXDEF :: 0x30
	UNKNOWN5 :: 0x65
	LIBNAMES :: 0xa6
	LIBLOC :: 0xa8
	LIBDICT :: 0xaa
	LIBHDR :: 0xba
	PHEADR :: 0xe0
	switch type {
	case RTXDEF, OMF_UNKNOWN0 ..= UNKNOWN5, OMF_DEPLST, OMF166_REGMSK, BLKEND,
	     OMF_THEADR, OMF_LHEADR, OMF_COMMENT, OMF_MODEND, OMF_EXTDEF, OMF_LINNUM, OMF_LNAMES,
	     LIBNAMES, LIBLOC, LIBDICT, SECDEF ..= LIBHDR, XSECDEF, PHEADR ..= MODINF, VECTAB, TYPNEW:
		return true
	}
	omf_log_invalid_type(type, "is_valid_omf166_type")
	return false
}

@(private = "file")
max_record_size :: proc "c" () -> u16 {
	return max(u16)
}

@(private = "file")
get_bits :: proc "c" (target: rawptr) -> u8 {
	object := (^Omf166_Object)(target)
	object.bits = 16
	return object.bits
}

@(private = "file")
init_storage :: proc "c" (target: rawptr) -> c.bool {
	object := (^Omf166_Object)(target)
	omf166_init_types(object) or_return
	omf_init_vectors(
		{
			&object.sections,
			&object.symbols,
			&object.blocks,
			&object.image,
			&object.names,
			&object.deplsts,
			&object.lines,
			&object.comments,
			&object.includes,
			&object.data,
		},
	) or_return
	object.interrupts = util.rz_vector_new(size_of(u64), nil, nil)
	return object.interrupts != nil
}

@(private = "file")
free_object :: proc "c" (target: rawptr) {
	object := (^Omf166_Object)(target)
	if object == nil {
		return
	}
	if object.interrupts != nil {
		util.rz_vector_free(object.interrupts)
	}
	util.ht_up_free(object.types)
	omf_free_vectors(
		{
			object.sections,
			object.symbols,
			object.blocks,
			object.image,
			object.names,
			object.deplsts,
			object.lines,
			object.comments,
			object.includes,
			object.data,
		},
	)
	util.free(object)
}

@(private = "file")
load_symbols :: proc "contextless" (object: ^Omf166_Object, record: ^Omf_Record, cursor: ^Omf_Cursor) -> bool {
	if record.size <= 3 {
		return false
	}
	base: u32
	if record.type == DEBSYM {
		switch method := omf_read_u8(cursor) & 7; method {
		case 0:
			base = omf_read_u32(cursor)
		case 2:
			base = u32(omf_read_u8(cursor))
		case:
			util.rz_log(
				"load_omf166_global_sym_record",
				#file,
				#line,
				.Error,
				nil,
				"Invalid frame method: 0x%x\n",
				c.int(method),
			)
			base = u32(omf_read_u8(cursor))
		}
	} else {
		base = omf_read_u32(cursor)
	}
	size := int(record.size)
	if size <= cursor.at {
		log_error("Invalid sym record (bad size)\n", "load_omf166_global_sym_record")
		return false
	}
	for cursor.at < size {
		symbol := omf_add_new(object.symbols, Omf_Symbol)
		if symbol == nil {
			return false
		}
		symbol.rec_type = record.type
		symbol.base = base
		symbol.seg_idx = u16(base >> 16)
		symbol.n = omf166_read_name(cursor, &symbol.name)
		symbol.offset = u32(omf_read_u16(cursor))
		symbol.rep8 = omf_read_u8(cursor)
		symbol.is_negative = symbol.rep8 >= 0x80
		symbol.representation = symbol.rep8 >> 4 & 7
		symbol.bit_position = symbol.rep8 & 0x0f
		symbol.type_index = omf_read_index(cursor)
		symbol.is_data = Representation(symbol.representation) != .Label
	}
	return true
}

@(private = "file")
load_logical_data :: proc "contextless" (object: ^Omf166_Object, record: ^Omf_Record, cursor: ^Omf_Cursor) -> bool {
	cursor.at += 1
	seg_idx := omf_read_index(cursor)
	// An index above 0xff has one byte more.
	if record.size < 6 || seg_idx > 0xff && record.size < 7 {
		log_error("Invalid Ledata record (bad size)\n", "load_omf_data")
		return false
	}
	data := omf_add_new(object.data, Omf_Logical_Data)
	if data == nil {
		return false
	}
	data.seg_idx = seg_idx
	data.offset = omf_read_u16(cursor)
	return true
}

@(private = "file")
load_block :: proc "contextless" (object: ^Omf166_Object, cursor: ^Omf_Cursor) -> bool {
	block := new_zeroed(Omf_Block)
	if block == nil {
		return false
	}
	block.group_index = omf_read_index(cursor)
	block.section_index = omf_read_index(cursor)
	if block.group_index == 0 && block.section_index == 0 {
		block.frame_number = omf_read_u16(cursor)
	}
	block.n = omf166_read_name(cursor, &block.name)
	block.offset = omf_read_u16(cursor)
	block.length = omf_read_u16(cursor)
	block.is_procedure = omf_read_u8(cursor) >= 0x80
	cursor.at += 2
	block.type_index = omf_read_index(cursor)
	// Blocks without a name are not used.
	if block.n == 0 {
		util.free(block)
	} else {
		append_pointer(object.blocks, block)
	}
	return true
}

@(private = "file")
load_comment :: proc "contextless" (object: ^Omf166_Object, cursor: ^Omf_Cursor) -> bool {
	comment := omf_add_new(object.comments, Omf_Comment)
	if comment == nil {
		return false
	}
	comment.is_filename = omf_read_u8(cursor) == OMF_COMMENT_FILENAME
	comment.nopurge = omf_read_u8(cursor) >= 0x80
	comment.n = omf_read_comment_text(cursor^, &comment.text)
	return true
}

@(private = "file")
load_dependencies :: proc "contextless" (record: ^Omf_Record, cursor: ^Omf_Cursor) {
	INVOCATION_LINE :: 0xff
	for cursor.at < int(record.size) {
		type := omf_read_u8(cursor)
		mark: u8
		time: u32
		if type != INVOCATION_LINE {
			mark = omf_read_u8(cursor)
			time = omf_read_u32(cursor)
		}
		name: Omf_Name
		length := omf166_read_name(cursor, &name)
		omf166_trace_dependency(type, mark, time, length, &name)
	}
}

// The name of the source file is in the last comment.
@(private = "file")
load_lines :: proc "contextless" (object: ^Omf166_Object, record: ^Omf_Record, cursor: ^Omf_Cursor) -> bool {
	group_index := omf_read_index(cursor)
	section_index := omf_read_index(cursor)
	frame_number: u16
	if group_index == 0 && section_index == 0 {
		frame_number = omf_read_u16(cursor)
	}
	comment := omf_last(object.comments, Omf_Comment)
	for cursor.at < int(record.size) {
		line := omf_add_new(object.lines, Omf_Line)
		if line == nil {
			return false
		}
		line.line_number = omf_read_u16(cursor)
		line.address = u64(frame_number) << 16 | u64(omf_read_u16(cursor))
		if comment != nil {
			line.n = comment.n
			// Without the last character, which is the checksum.
			util.rz_str_ncpy(&line.filename[0], omf_text(&comment.text), c.size_t(comment.n))
		}
	}
	return true
}

@(private = "file")
load_image_data :: proc "contextless" (
	object: ^Omf166_Object,
	record: ^Omf_Record,
	cursor: ^Omf_Cursor,
	file_offset: u64,
) -> bool {
	if record.size < 5 {
		log_error("Invalid Pedata record (bad size)\n", "load_omf_pedata")
		return false
	}
	data := omf_add_new(object.image, Omf_Image_Data)
	if data == nil {
		return false
	}
	data.segment_number = omf_read_u8(cursor)
	data.offset = u32(omf_read_u16(cursor))
	data.data_type = omf_read_u8(cursor)
	data.is_vector = record.type == VECTAB
	data.psize = u32(len(cursor.record) - cursor.at - 1)
	data.size = data.psize
	data.paddr = u32(file_offset) + u32(cursor.at)
	if data.is_vector {
		object.base_addr = u64(data.segment_number) << 16
		address := object.base_addr + u64(data.offset)
		util.rz_vector_push(object.interrupts, &address)
	}
	return true
}

@(private = "file")
load_section :: proc "contextless" (object: ^Omf166_Object, record: ^Omf_Record, cursor: ^Omf_Cursor) -> bool {
	section := omf_add_new(object.sections, Omf_Section)
	if section == nil {
		return false
	}
	type := omf_read_u8(cursor)
	section.type = type >> 6
	section.is_xhuge = type & 0x20 != 0
	section.is_huge = type & 0x10 != 0
	section.bit_position = type & 0x0f
	section.attributes = omf_read_u8(cursor)
	section.segment_number = omf_read_u8(cursor)
	cursor.at += 1
	section.offset = u32(omf_read_u16(cursor))
	section.is_xsec = record.type == XSECDEF
	section.length = omf_read_u32(cursor) if section.is_xsec else u32(omf_read_u16(cursor))
	// The indices start at 1 in the file.
	section.index = u16(omf_read_u8(cursor)) - 1
	section.class_index = omf_read_u8(cursor) - 1
	object.sec_index += 1
	return true
}

// Records with information about the compilation are only read in debug builds, as
// they are only of use for the development of the parser.
@(private = "file")
load_compiler_record :: proc "contextless" (
	object: ^Omf166_Object,
	record: ^Omf_Record,
	cursor: ^Omf_Cursor,
	file_offset: u64,
) -> bool {
	when BUILD_DEBUG {
		switch record.type {
		case OMF_INCLUDES:
			include := omf_add_new(object.includes, Omf_Include)
			if include == nil {
				return false
			}
			cursor.at = 9
			include.n = omf166_read_name(cursor, &include.name)
			omf166_trace_include(record, cursor^, &include.name, file_offset)
		case OMF_UNKNOWN2, OMF_UNKNOWN3:
			name: Omf_Name
			cursor.at = 7
			omf166_read_name(cursor, &name)
			omf166_trace_unknown(record, cursor^, &name, file_offset)
		case OMF_UNKNOWN4:
			omf166_trace_record(
				"load_omf_unk4",
				"load_omf = UNKNOWN4  =  [%05d] [0x%08llx] 0x%02x (%10zu)\n",
				record,
				cursor^,
				file_offset,
			)
			count := omf_read_u16(cursor)
			if count == 0 {
				return false
			}
			omf166_trace_references(cursor, count)
		}
	}
	return true
}

@(private = "file")
load_content :: proc "c" (
	target: rawptr,
	record: ^Omf_Record,
	buffer: [^]u8,
	file_offset: u64,
	buffer_size: c.size_t,
) -> c.bool {
	object := (^Omf166_Object)(target)
	// Names which are not used are read to report those which are broken.
	cursor := omf_cursor(buffer, buffer_size)
	switch record.type {
	case OMF_LNAMES:
		return omf_load_names(object.names, record, &cursor)
	case OMF166_GLBDEF, OMF166_LOCSYM, OMF166_PUBDEF, DEBSYM:
		return load_symbols(object, record, &cursor)
	case BLKDEF:
		return load_block(object, &cursor)
	case VECTAB, PEDATA:
		return load_image_data(object, record, &cursor, file_offset)
	case OMF_THEADR, OMF_LHEADR:
		name: Omf_Name
		omf166_read_name(&cursor, &name)
		omf166_trace_module(record, &name, file_offset)
	case MODINF:
		omf166_trace_module_info(cursor)
		object.modinfo = omf_read_u8(&cursor)
	case OMF_LINNUM:
		return load_lines(object, record, &cursor)
	case OMF_COMMENT:
		return load_comment(object, &cursor)
	case OMF_DEPLST:
		load_dependencies(record, &cursor)
	case LEDATA:
		return load_logical_data(object, record, &cursor)
	case TYPNEW:
		return omf166_load_type(object, &cursor)
	case SECDEF, XSECDEF:
		return load_section(object, record, &cursor)
	case OMF_UNKNOWN0:
		cursor.at = 14
		name: Omf_Name
		for cursor.at < int(record.size) - 1 {
			omf166_read_name(&cursor, &name)
		}
	case OMF_INCLUDES, OMF_UNKNOWN2, OMF_UNKNOWN3, OMF_UNKNOWN4:
		return load_compiler_record(object, record, &cursor, file_offset)
	case OMF_MODEND:
		omf166_trace_record(
			"rz_bin_format_omf166_load_content",
			"load_omf = MODEND  =  [%05d] [0x%08llx] 0x%02x (%zu)\n",
			record,
			cursor,
			file_offset,
		)
	case BLKEND:
		omf166_trace_record(
			"rz_bin_format_omf166_load_content",
			"load_omf = BLKEND  =  [%05d] [0x%08llx] 0x%02x (%zu)\n",
			record,
			cursor,
			file_offset,
		)
	case REGDEF:
		omf166_trace_record(
			"rz_bin_format_omf166_load_content",
			"load_omf = REGDEF  =  [%05d] [0x%08llx] 0x%02x (%zu)\n",
			record,
			cursor,
			file_offset,
		)
	case GRPDEF:
		omf166_trace_record(
			"load_grpdef_data",
			"load_omf = GRPDEF  =  [%05d] [0x%08llx] 0x%02x\n",
			record,
			cursor,
			file_offset,
		)
	case SSKDEF:
		omf166_trace_record(
			"rz_bin_format_omf166_load_content",
			"load_omf: [%05d] [0x%08llx] 0x%02x (%zu)\n",
			record,
			cursor,
			file_offset,
		)
	case:
		omf166_trace_record(
			"rz_bin_format_omf166_load_content",
			"load_omf: [%05d] [0x%08llx] 0x%02x (%zu)\t",
			record,
			cursor,
			file_offset,
		)
		util.warn_if_reached()
	}
	return true
}

@(private = "file")
compare_blocks :: proc "c" (a, b, user: rawptr) -> c.int {
	a, b := (^Omf_Block)(a), (^Omf_Block)(b)
	return c.int(a.offset) - c.int(b.offset)
}

@(private = "file")
compare_sections :: proc "c" (a, b, user: rawptr) -> c.int {
	a, b := (^Omf_Section)(a), (^Omf_Section)(b)
	address_a := u32(a.segment_number) << 16 | a.offset
	address_b := u32(b.segment_number) << 16 | b.offset
	return c.int(address_a > address_b) - c.int(address_a < address_b)
}

// Set the sizes of the symbols by the blocks. Blocks without a symbol get one.
@(private = "file")
merge_blocks :: proc "contextless" (object: ^Omf166_Object) -> bool {
	symbols_of_addresses := util.ht_up_new(nil, nil)
	if symbols_of_addresses == nil {
		return false
	}
	defer util.ht_up_free(symbols_of_addresses)
	for symbol in elements(object.symbols, Omf_Symbol) {
		// Only the first symbol of an address is used, a second one is not inserted.
		util.ht_up_insert(symbols_of_addresses, u64(u32(symbol.seg_idx) << 16 | symbol.offset), symbol)
	}
	for block in elements(object.blocks, Omf_Block) {
		address := u32(block.frame_number) << 16 | u32(block.offset)
		symbol := (^Omf_Symbol)(util.ht_up_find(symbols_of_addresses, u64(address), nil))
		if symbol == nil {
			symbol = omf_add_new(object.symbols, Omf_Symbol)
			if symbol == nil {
				return false
			}
			symbol.base = u32(block.frame_number) << 16
			symbol.n = block.n
			symbol.name = block.name
			symbol.seg_idx = block.frame_number
			symbol.offset = u32(block.offset)
			symbol.type_index = block.type_index
			symbol.rec_type = BLKDEF
			omf166_trace_new_symbol(symbol)
			util.ht_up_insert(symbols_of_addresses, u64(address), symbol)
		}
		symbol.size = u64(block.length)
	}
	return true
}

@(private = "file")
post_init :: proc "c" (target: rawptr) -> c.bool {
	object := (^Omf166_Object)(target)
	util.rz_pvector_sort(object.lines, omf_compare_lines, nil)
	omf166_break_type_cycles(object)
	if vector_length(object.blocks) == 0 {
		return true
	}
	util.rz_pvector_sort(object.sections, compare_sections, nil)
	util.rz_pvector_sort(object.blocks, compare_blocks, nil)
	return merge_blocks(object)
}

@(private = "file")
entry :: proc "c" (target: rawptr) -> ^Bin_Addr {
	address := new_zeroed(Bin_Addr)
	if address != nil {
		address.vaddr = (^Omf166_Object)(target).base_addr
	}
	return address
}

@(private = "file")
maps :: proc "c" (target: rawptr) -> ^util.Pointer_Vector {
	object := (^Omf166_Object)(target)
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_map_free)))
	if result == nil {
		return nil
	}
	ram := omf_add_new(result, Bin_Map)
	if ram != nil {
		ram.vaddr = 0xf000
		ram.vsize = 0x1000
		ram.perm = io.PERM_RW
		ram.name = util.rz_str_dup("ram_sfr")
	}
	for data in elements(object.image, Omf_Image_Data) {
		permissions := omf_data_type_permissions(data.data_type)
		name := omf_data_type_name(data.data_type)
		if name == nil {
			util.warn_if_reached()
		}
		address := omf_segment_address(data.segment_number, data.offset)
		mapping := omf_new_map(data, address, util.rz_str_dup(name), permissions)
		if mapping == nil {
			util.rz_pvector_free(result)
			return nil
		}
		append_pointer(result, mapping)
	}
	return result
}

// The name of a section and its class, or nil if one of them is not in the table.
// The result is owned by the caller.
@(private = "file")
name_of_section :: proc "contextless" (object: ^Omf166_Object, section: ^Omf_Section) -> cstring {
	name := omf_at(object.names, int(section.index), Omf_Logical_Name)
	class := omf_at(object.names, int(section.class_index), Omf_Logical_Name)
	if name == nil || class == nil {
		util.warn_if_reached()
		return nil
	}
	return util.rz_str_newf("%s_%s", omf_name_or_unknown(name), omf_name_or_unknown(class))
}

@(private = "file")
sections :: proc "c" (target: rawptr) -> ^util.Pointer_Vector {
	object := (^Omf166_Object)(target)
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_section_free)))
	if result == nil {
		return nil
	}
	for source in elements(object.sections, Omf_Section) {
		name := name_of_section(object, source)
		if name == nil {
			continue
		}
		section := omf_new_section(source, name)
		if section == nil {
			util.rz_pvector_free(result)
			return nil
		}
		append_pointer(result, section)
	}
	return result
}

@(private = "file")
symbols :: proc "c" (target: rawptr) -> ^util.Pointer_Vector {
	object := (^Omf166_Object)(target)
	result := omf_new_symbols(object.symbols)
	if result != nil {
		c166_add_interrupts(result, object.interrupts, object.base_addr)
	}
	return result
}

@(private = "file")
add_section_structure :: proc "contextless" (object: ^Omf166_Object, source: ^Omf_Section, output: ^util.Structured_Data) {
	add :: util.rz_structured_data_map_add_unsigned
	add_boolean :: util.rz_structured_data_map_add_boolean
	name := name_of_section(object, source)
	if name == nil {
		return
	}
	defer util.free(rawptr(name))
	util.rz_structured_data_map_add_string(output, "name", name)
	add(output, "name_idx", u64(source.segment_number), true)
	add(output, "vaddr", omf_segment_address(source.segment_number, source.offset), true)
	add(output, "size", u64(source.length), false)
	if source.is_xsec {
		add_boolean(output, "isXSec", true)
	}
	if source.is_huge {
		add_boolean(output, "isHuge", true)
	}
	if source.is_xhuge {
		add_boolean(output, "isXhuge", true)
	}
	util.rz_structured_data_map_add_string(output, "type", omf_data_type_name(source.type))
}

@(private = "file")
add_structure :: proc "contextless" (object: ^Omf166_Object, root: ^util.Structured_Data) -> bool {
	add :: util.rz_structured_data_map_add_unsigned
	cpu := c166_cpu_name(object.cpu)
	util.rz_structured_data_map_add_string(root, "cpu", cpu)
	add(root, "bits", u64(object.bits), false)
	add(root, "isr_count", u64(object.interrupts.len), false)

	omf := util.rz_structured_data_map_add_map(root, "omf166")
	if omf == nil {
		return false
	}
	add(omf, "base_addr", object.base_addr, true)
	modinfo := util.rz_structured_data_map_add_map(omf, "modinfo")
	if modinfo == nil {
		return false
	}
	add_flag :: proc "contextless" (output: ^util.Structured_Data, name: cstring, modinfo, flag: u8) {
		util.rz_structured_data_map_add_boolean(output, name, modinfo & flag != 0)
	}
	omf166_trace_structure(object.modinfo)
	add_flag(modinfo, "DoubleUsed", object.modinfo, MODINFO_DOUBLE_USED)
	add_flag(modinfo, "FloatUsed", object.modinfo, MODINFO_FLOAT_USED)
	add_flag(modinfo, "MOD167", object.modinfo, MODINFO_MOD167)
	add_flag(modinfo, "CaseSensitive", object.modinfo, MODINFO_CASE_SENSITIVE)
	add_flag(modinfo, "Segmented", object.modinfo, MODINFO_SEGMENTED)
	model := c166_get_memory_model(object.modinfo)
	util.rz_structured_data_map_add_string(modinfo, "MemoryModel", model)
	util.free(rawptr(model))

	add(omf, "num_sections", u64(vector_length(object.sections)), false)
	list := util.rz_structured_data_map_add_array(omf, "sections")
	if list == nil {
		return false
	}
	for section in elements(object.sections, Omf_Section) {
		output := util.rz_structured_data_array_add_map(list)
		if output == nil {
			return false
		}
		add_section_structure(object, section, output)
	}
	return true
}

@(private = "file")
structure :: proc "c" (target: rawptr) -> ^util.Structured_Data {
	root := util.rz_structured_data_new_map()
	if root != nil && !add_structure((^Omf166_Object)(target), root) {
		util.rz_structured_data_free(root)
		return nil
	}
	return root
}

@(private = "file")
info :: proc "c" (target: rawptr) -> ^Bin_Info {
	object := (^Omf166_Object)(target)
	result := new_zeroed(Bin_Info)
	if result == nil {
		return nil
	}
	result.type = c166_get_memory_model(object.modinfo)
	result.bclass = util.rz_str_dup(OMF_CLASS_NAME)
	result.rclass = util.rz_str_dup("OMF166")
	c166_describe_machine(result, object.cpu)
	return result
}

@(private = "file")
baddr :: proc "c" (target: rawptr) -> u64 {
	return (^Omf166_Object)(target).base_addr
}

@(rodata)
omf166_dialect := Omf_Object {
	init_internal_storage = init_storage,
	get_bits              = get_bits,
	load_omf_content      = load_content,
	is_valid_omf_type     = is_valid_type,
	omf_structure         = structure,
	free_all_omf_obj      = free_object,
	post_init             = post_init,
	max_record_size       = max_record_size,
	sections              = sections,
	maps                  = maps,
	symbols               = symbols,
	get_entry             = entry,
	info                  = info,
	baddr                 = baddr,
}
