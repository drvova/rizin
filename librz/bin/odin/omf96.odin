// SPDX-FileCopyrightText: 2015 ampotos <mercie_i@epitech.eu>
// SPDX-FileCopyrightText: 2015-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2025-2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// The records of OMF96, the relocatable objects of x86 compilers. A record type with
// the lowest bit set has numbers of 32 bits instead of 16.

OMF96_PUBDEF :: OMF_PUBDEF
OMF96_PUBDEF32 :: 0x91
@(private = "file")
LINNUM32 :: 0x95
@(private = "file")
SEGDEF :: 0x98
@(private = "file")
SEGDEF32 :: 0x99
@(private = "file")
FIXUPP :: 0x9c
@(private = "file")
FIXUPP32 :: 0x9d
@(private = "file")
LEDATA :: 0xa0
@(private = "file")
LEDATA32 :: 0xa1
@(private = "file")
LIDATA32 :: 0xa3
@(private = "file")
COMDEF :: 0xb0
@(private = "file")
BAKPAT :: 0xb2
@(private = "file")
BAKPAT32 :: 0xb3
@(private = "file")
LEXTDEF :: 0xb4
OMF96_LPUBDEF :: 0xb6
OMF96_LPUBDEF32 :: 0xb7
@(private = "file")
LCOMDEF :: 0xb8
@(private = "file")
CEXTDEF :: 0xbc
@(private = "file")
COMDAT :: 0xc2
@(private = "file")
NBKPAT :: 0xc8
@(private = "file")
LLNAMES :: 0xca
@(private = "file")
VERNUM :: 0xcc
@(private = "file")
VENDEXT :: 0xce

Omf96_Storage :: struct {
	using object:   Omf96_Object,
	// The names of the externals, which own them.
	external_names: ^util.String_Set,
}

omf96_is_valid_type :: proc "c" (type: u8) -> c.bool {
	switch type {
	case OMF_THEADR, OMF_LHEADR, OMF_COMMENT, OMF_MODEND ..= OMF_EXTDEF, OMF_PUBDEF, OMF96_PUBDEF32,
	     OMF_LINNUM ..= OMF_LNAMES, SEGDEF ..= OMF_GRPDEF, FIXUPP, FIXUPP32, LEDATA ..= LIDATA32, COMDEF,
	     BAKPAT ..= LEXTDEF, OMF96_LPUBDEF ..= LCOMDEF, CEXTDEF, COMDAT ..= OMF_ALIAS, NBKPAT ..= LLNAMES,
	     VERNUM, VENDEXT:
		return true
	}
	return false
}

omf96_init_storage :: proc "c" (target: rawptr) -> c.bool {
	object := (^Omf96_Storage)(target)
	object.external_names = util.rz_set_s_new(.Constant)
	return(
		object.external_names != nil &&
		omf_init_vectors(
			{
				&object.groups,
				&object.segments,
				&object.externals,
				&object.symbols,
				&object.names,
				&object.image,
				&object.fixups,
				&object.lines,
				&object.comments,
			},
		) \
	)
}

omf96_free_object :: proc "c" (target: rawptr) {
	object := (^Omf96_Storage)(target)
	if object == nil {
		return
	}
	util.rz_set_s_free(object.external_names)
	omf_free_vectors(
		{
			object.groups,
			object.segments,
			object.externals,
			object.symbols,
			object.names,
			object.image,
			object.fixups,
			object.lines,
			object.comments,
		},
	)
	util.free(object)
}

@(private = "file")
load_segment :: proc "contextless" (object: ^Omf96_Storage, record: ^Omf_Record, cursor: ^Omf_Cursor) -> bool {
	MESSAGE :: "Invalid Segdef record (bad size)\n"
	if record.size < 2 {
		log_error(MESSAGE, "load_omf_segdef")
		return false
	}
	position := vector_length(object.segments)
	segment := omf_add_new(object.segments, Omf96_Segment)
	if segment == nil {
		return false
	}
	segment.index = u8(position) + 1
	segment.attributes = omf_read_u8(cursor)
	segment.alignment = segment.attributes >> 5
	segment.combination = segment.attributes >> 2 & 7
	segment.is_big = segment.attributes & 2 != 0
	segment.is_32bit = segment.attributes & 1 != 0
	segment.bits = 32 if segment.is_32bit else 16
	if segment.alignment == 0 {
		segment.frame_number = omf_read_u16(cursor)
		segment.offset = u32(omf_read_u8(cursor))
	}
	omf96_trace_alignment(segment)
	// The size of the length decides, not the type of the record.
	switch record.size {
	case 7:
		segment.length = u32(omf_read_u16(cursor))
		if segment.is_big {
			segment.length = 0x10000
		}
	case 9:
		segment.length = omf_read_u32(cursor)
		if segment.is_big {
			segment.length = max(u32)
		}
	case:
		log_error(MESSAGE, "load_omf_segdef")
		// Without names.
		cursor.at = len(cursor.record)
	}
	// The indices start at 1 in the file.
	segment.name_idx = u16(omf_read_u8(cursor)) - 1
	segment.class_name_idx = u16(omf_read_u8(cursor)) - 1
	segment.overlay_name_idx = u16(omf_read_u8(cursor)) - 1
	name := omf_at(object.names, int(segment.name_idx), Omf_Logical_Name)
	if name == nil {
		util.rz_log(
			"load_omf_segdef",
			#file,
			#line,
			.Warn,
			nil,
			"unknown section segment id: 0x%02x\n",
			c.int(segment.name_idx),
		)
		util.warn_if_reached()
	}
	omf96_trace_segment(record, segment, name, position)
	return true
}

@(private = "file")
load_symbols :: proc "contextless" (object: ^Omf96_Storage, record: ^Omf_Record, cursor: ^Omf_Cursor) -> bool {
	if record.size <= 3 {
		return false
	}
	size := int(record.size)
	base_group := omf_read_index(cursor)
	seg_idx := omf_read_index(cursor)
	if base_group == 0 && seg_idx == 0 {
		// The number of the frame.
		cursor.at += 2
	}
	if cursor.at > size + 2 {
		log_error("Invalid Pubdef record (bad size)\n", "load_omf_pubdef")
		return false
	}
	for cursor.at < size {
		length := omf_read_u8(cursor)
		if !omf_has_name(cursor^, length) {
			log_error("Invalid sym record (overflow)\n", "load_omf_pubdef")
			continue
		}
		symbol := omf_add_new(object.symbols, Omf_Symbol)
		if symbol == nil {
			return false
		}
		symbol.rec_type = record.type
		symbol.seg_idx = seg_idx
		symbol.base = u32(base_group)
		symbol.n = length
		omf_copy_name(&symbol.name, cursor^, int(length))
		cursor.at += int(length)
		symbol.offset = omf_read_u32(cursor) if record.type & 1 != 0 else u32(omf_read_u16(cursor))
		symbol.type_index = omf_read_index(cursor)
		omf96_trace_symbol(symbol)
		symbol.is_extdef = util.rz_set_s_contains(object.external_names, omf_text(&symbol.name))
	}
	return true
}

@(private = "file")
load_externals :: proc "contextless" (object: ^Omf96_Storage, record: ^Omf_Record, cursor: ^Omf_Cursor) -> bool {
	for cursor.at < len(cursor.record) - 1 {
		length := omf_read_u8(cursor)
		if !omf_has_name(cursor^, length) {
			log_error("Invalid record (overflow)\n", "load_omf_lextdef")
			return true
		}
		external := omf_add_new(object.externals, Omf96_External)
		if external == nil {
			return false
		}
		external.n = length
		omf_copy_name(&external.name, cursor^, int(length))
		cursor.at += int(length)
		external.type_index = u16(omf_read_u8(cursor))
		external.record_type = record.type
		omf96_trace_external(external)
		util.rz_set_s_add(object.external_names, omf_text(&external.name))
	}
	return true
}

@(private = "file")
load_image_data :: proc "contextless" (
	object: ^Omf96_Storage,
	record: ^Omf_Record,
	cursor: ^Omf_Cursor,
	file_offset: u64,
) -> bool {
	is_32bit := record.type == LEDATA32
	if record.size < (6 if is_32bit else 4) {
		log_error(
			"Invalid Ledata32 record (bad size)\n" if is_32bit else "Invalid Ledata16 record (bad size)\n",
			"load_omf_data",
		)
		return false
	}
	seg_idx := omf_read_index(cursor)
	offset := omf_read_u32(cursor) if is_32bit else u32(omf_read_u16(cursor))
	if cursor.at > len(cursor.record) - 1 {
		log_error("Invalid Ledata record (bad size)\n", "load_omf_data")
		return false
	}
	data := omf_add_new(object.image, Omf_Image_Data)
	if data == nil {
		return false
	}
	data.use32 = c.bool(is_32bit)
	data.seg_idx = seg_idx
	data.offset = offset
	data.psize = u32(len(cursor.record) - cursor.at - 1)
	data.size = data.psize
	data.paddr = u32(file_offset) + u32(cursor.at)
	omf96_trace_image_data(data, cursor^, file_offset)
	return true
}

@(private = "file")
load_file_name :: proc "contextless" (object: ^Omf96_Storage, cursor: ^Omf_Cursor) {
	length := omf_read_u8(cursor)
	if !omf_has_name(cursor^, length) {
		log_error("Invalid record (overflow)\n", "rz_bin_format_omf96_load_omf_content")
		return
	}
	omf_copy_name(&object.source_filename, cursor^, int(length))
	omf96_trace_file_name(&object.source_filename, length)
}

@(private = "file")
load_comment :: proc "contextless" (object: ^Omf96_Storage, record: ^Omf_Record, cursor: ^Omf_Cursor) -> bool {
	CLASS_COMPILER_DATE :: 0x9b
	CLASS_DEPENDENCY :: 0xe9
	type := omf_read_u8(cursor)
	class := omf_read_u8(cursor)
	// The other comments are only counted: line numbers have to follow one.
	if type != OMF_COMMENT_FILENAME {
		if record.size == 3 {
			return true
		}
		switch class {
		case CLASS_COMPILER_DATE:
			omf96_trace_time(cursor^)
		case CLASS_DEPENDENCY:
			// The time of the file and its name.
			if int(record.size) <= cursor.at + 4 {
				return true
			}
			time := omf_read_u32(cursor)
			length := omf_read_u8(cursor)
			if !omf_has_name(cursor^, length) {
				log_error("Invalid record (overflow)\n", "load_comment_data")
				return true
			}
			omf96_trace_dependency(cursor^, time, length)
		case:
			omf96_trace_unused_comment(cursor^, type, class)
			return true
		}
	}
	comment := omf_add_new(object.comments, Omf_Comment)
	if comment == nil {
		return false
	}
	comment.nopurge = type >= 0x80
	if type == OMF_COMMENT_FILENAME {
		comment.is_filename = true
		comment.n = omf_read_comment_text(cursor^, &comment.text)
	}
	return true
}

@(private = "file")
load_lines :: proc "contextless" (object: ^Omf96_Storage, record: ^Omf_Record, cursor: ^Omf_Cursor) -> bool {
	group_index := omf_read_index(cursor)
	section_index := omf_read_index(cursor)
	frame_number: u16
	if group_index == 0 && section_index == 0 {
		frame_number = omf_read_u16(cursor)
	}
	for cursor.at < int(record.size) {
		if vector_length(object.comments) == 0 {
			return false
		}
		line := omf_add_new(object.lines, Omf_Line)
		if line == nil {
			return false
		}
		line.line_number = omf_read_u16(cursor)
		line.address = omf96_segment_address(int(section_index) - 1) + u64(omf_read_u16(cursor))
		omf96_trace_line(line, group_index, section_index, frame_number)
	}
	return true
}

// The segments are loaded behind a page for the operating system.
omf96_segment_address :: #force_inline proc "contextless" (segment: int) -> u64 {
	return u64(0x10000 + segment << 4)
}

// A thread is a target or a frame which following fixups can use. It is only shown.
@(private = "file")
print_thread :: proc "contextless" (cursor: ^Omf_Cursor, first: u8) {
	is_frame := first & 0x40 != 0
	method := first >> 2 & 7
	index: u8
	if !is_frame || method <= 3 {
		index = omf_read_u8(cursor)
	}
	libc.printf(
		"\t\t THREAD ct: %3lu 0x%04x `%s` %s%d %d, idx: 0x%02x\n",
		c.ulong(cursor.at),
		c.int(first),
		cstring("FRAME") if is_frame else cstring("TARGET"),
		cstring("F") if is_frame else cstring("T"),
		c.int(method),
		c.int(first & 3),
		c.int(index),
	)
}

@(private = "file")
load_fixups :: proc "contextless" (object: ^Omf96_Storage, cursor: ^Omf_Cursor) -> bool {
	NO_DATUM :: 0xff
	for cursor.at < len(cursor.record) - 1 {
		first := omf_read_u8(cursor)
		if first < 0x80 {
			print_thread(cursor, first)
			continue
		}
		fixup := omf_add_new(object.fixups, Omf96_Fixup)
		if fixup == nil {
			return false
		}
		fixup.locat = u16(first) << 8 | u16(omf_read_u8(cursor))
		fixup.is_segment_based = fixup.locat & 0x4000 != 0
		fixup.location = u8(fixup.locat >> 10 & 0x0f)
		fixup.data_record_offset = u32(fixup.locat & 0x3ff)

		data := omf_read_u8(cursor)
		fixup.fix_data = data
		fixup.has_frame_thread = data & 0x80 != 0
		fixup.frame = data >> 4 & 7
		if fixup.has_frame_thread {
			fixup.frame &= 3
		} else {
			if fixup.frame > 5 {
				log_error("Frame not in the range F0 to F5\n", "load_omf_fixup")
			}
			fixup.frame_datum = omf_read_u8(cursor) if fixup.frame <= 2 else NO_DATUM
		}
		fixup.has_target_thread = data & 0x08 != 0
		if fixup.has_target_thread {
			fixup.target = data & 3
			fixup.target_datum = NO_DATUM
		} else {
			fixup.target = data & 7
			fixup.target_datum = omf_read_u8(cursor)
		}
		fixup.has_no_target_disp = data & 0x04 != 0
		fixup.target_disp = NO_DATUM if fixup.has_no_target_disp else u32(omf_read_u16(cursor))
		// The fixups belong to the last data.
		fixup.ledata_index = u8(vector_length(object.image))
		if last := omf_last(object.image, Omf_Image_Data); last != nil {
			fixup.ledata_seg_index = u8(last.seg_idx)
		}
		omf96_trace_fixup(fixup)
	}
	return true
}

@(private = "file")
load_group :: proc "contextless" (object: ^Omf96_Storage, cursor: ^Omf_Cursor) -> bool {
	SEGMENT_INDEX :: 0xff
	index := int(omf_read_u8(cursor))
	if index == 0 {
		log_error("Invalid group_idx (must be > 0)\n", "load_omf_grpdef")
		return false
	}
	group := omf_add_new(object.groups, Omf96_Group)
	if group == nil {
		return false
	}
	group.index = u16(index)
	name := omf_at(object.names, index - 1, Omf_Logical_Name)
	if name == nil {
		libc.printf("unknown group->index: 0x%02x\n", c.int(index - 1))
		util.warn_if_reached()
	}
	omf96_trace_group("\t 0x%02x: `%s`\n", u32(index), name)
	// Pairs of a constant and an index. The checksum behind them can have the value
	// of the constant as well.
	for cursor.at + 1 < len(cursor.record) - 1 && int(group.count) < len(group.sections) {
		if omf_read_u8(cursor) != SEGMENT_INDEX {
			break
		}
		segment_index := omf_read_u8(cursor)
		group.sections[group.count] = u32(segment_index)
		group.count += 1
		segment := omf_at(object.segments, int(segment_index) - 1, Omf96_Segment)
		segment_name: ^Omf_Logical_Name
		if segment != nil {
			segment_name = omf_at(object.names, int(segment.name_idx), Omf_Logical_Name)
		}
		if segment_name == nil {
			libc.printf("unknown group->sections[group->count]: 0x%02x\n", c.uint(segment_index) - 1)
			util.warn_if_reached()
		}
		omf96_trace_group("\t\t 0x%02x: `%s`\n", u32(segment_index), segment_name)
	}
	return true
}

omf96_load_content :: proc "c" (
	target: rawptr,
	record: ^Omf_Record,
	buffer: [^]u8,
	file_offset: u64,
	buffer_size: c.size_t,
) -> c.bool {
	object := (^Omf96_Storage)(target)
	cursor := omf_cursor(buffer, buffer_size)
	switch record.type {
	case OMF_LNAMES:
		omf96_trace_record(
			"rz_bin_format_omf96_load_omf_content",
			"\t\trecord type: OMF_LNAMES (0x%02x) size: %d [%lld]\n",
			record,
			file_offset,
		)
		return omf_load_names(object.names, record, &cursor)
	case SEGDEF, SEGDEF32:
		omf96_trace_record(
			"rz_bin_format_omf96_load_omf_content",
			"\t\trecord type: OMF_SEGDEF(32) (0x%02x) size: %d [%lld]\n",
			record,
			file_offset,
		)
		return load_segment(object, record, &cursor)
	case OMF96_PUBDEF, OMF96_PUBDEF32, OMF96_LPUBDEF, OMF96_LPUBDEF32:
		omf96_trace_record(
			"rz_bin_format_omf96_load_omf_content",
			"\t\trecord type: OMF_(L)PUBDEF(32) (0x%02x) size: %d [%lld]\n",
			record,
			file_offset,
		)
		return load_symbols(object, record, &cursor)
	case OMF_EXTDEF:
		omf96_trace_record(
			"load_omf_lextdef",
			"Implemented record type: OMF_EXTDEF (0x%02x) size: %d [%lld]\n",
			record,
			file_offset,
		)
		return load_externals(object, record, &cursor)
	case LEDATA, LEDATA32:
		omf96_trace_record(
			"load_omf_data",
			"\t\trecord type: OMF_LEDATA(32) (0x%02x) size: %d [%lld]\n",
			record,
			file_offset,
		)
		return load_image_data(object, record, &cursor, file_offset)
	case OMF_THEADR:
		omf96_trace_record(
			"rz_bin_format_omf96_load_omf_content",
			"Implemented record type: OMF_THEADR (0x%02x) size: %d [%lld]\n",
			record,
			file_offset,
		)
		load_file_name(object, &cursor)
	case OMF_COMMENT:
		omf96_trace_record(
			"load_comment_data",
			"\nImplemented record type: OMF_COMMENT (0x%02x) size: %d [%lld]\t\t",
			record,
			file_offset,
		)
		return load_comment(object, record, &cursor)
	case OMF_GRPDEF:
		return load_group(object, &cursor)
	case FIXUPP:
		return load_fixups(object, &cursor)
	case OMF_LINNUM:
		omf96_trace_record(
			"rz_bin_format_omf96_load_omf_content",
			"Implemented record type: OMF_LINNUM (0x%02x) size: %d [%lld]\n",
			record,
			file_offset,
		)
		return load_lines(object, record, &cursor)
	case LEXTDEF:
	case FIXUPP32:
		omf96_trace_record(
			"rz_bin_format_omf96_load_omf_content",
			"Unimplemented record type: OMF_FIXUPP32 (0x%02x) size: %d [%lld]\n",
			record,
			file_offset,
		)
	case LINNUM32:
		omf96_trace_record(
			"rz_bin_format_omf96_load_omf_content",
			"Unimplemented record type: OMF_LINNUM32 (0x%02x) size: %d [%lld]\n",
			record,
			file_offset,
		)
	case OMF_MODEND:
		omf96_trace_record(
			"rz_bin_format_omf96_load_omf_content",
			"Unimplemented record type: OMF_MODEND (0x%02x) size: %d [%lld]\n",
			record,
			file_offset,
		)
	case:
		omf96_trace_record(
			"rz_bin_format_omf96_load_omf_content",
			"Unimplemented record type: 0x%02x\n",
			record,
			file_offset,
		)
		util.warn_if_reached()
	}
	return true
}
