// SPDX-FileCopyrightText: 2025-2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// Messages about the records for the development of the parsers. As those of
// RZ_LOG_DEBUG() in C only debug builds write them.

@(private = "file")
truth :: #force_inline proc "contextless" (value: c.bool) -> cstring {
	return "true" if value else "false"
}

@(private = "file")
peek :: proc "contextless" (cursor: Omf_Cursor, $N: int) -> (bytes: [N]c.int) {
	cursor := cursor
	for &byte in bytes {
		byte = c.int(omf_read_u8(&cursor))
	}
	return
}

@(private = "file")
Time_Text :: [80]u8

@(private = "file")
format_time :: proc "contextless" (seconds: u32, text: ^Time_Text) -> cstring {
	// The type of time_t in the C library.
	time := c.long(seconds)
	date: libc.tm
	util.rz_localtime_r(&time, &date)
	libc.strftime(raw_data(text), len(text), "%Y-%m-%d %H:%M:%S", &date)
	return cstring(raw_data(text))
}

omf_trace_name :: proc "contextless" (name: ^Omf_Logical_Name, length: u8) {
	when BUILD_DEBUG {
		util.rz_log(
			"load_omf_lnames",
			#file,
			#line,
			.Debug,
			nil,
			"[%02d] lname->name: `%s`, (%d)\n",
			c.int(name.index),
			omf_text(&name.name),
			c.int(length),
		)
	}
}

omf166_trace_module_info :: proc "contextless" (cursor: Omf_Cursor) {
	when BUILD_DEBUG {
		bytes := peek({cursor.record, 0}, 5)
		util.rz_log(
			"load_omf_modinf",
			#file,
			#line,
			.Debug,
			nil,
			"0x%02x 0x%02x 0x%02x 0x%02x 0x%02x\n",
			bytes[0],
			bytes[1],
			bytes[2],
			bytes[3],
			bytes[4],
		)
	}
}

@(private = "file")
trace_start :: proc "contextless" (format: cstring, bytes: [15]c.int) {
	b := bytes
	util.rz_log(
		"load_omf_unk3",
		#file,
		#line,
		.Debug,
		nil,
		format,
		b[0],
		b[1],
		b[2],
		b[3],
		b[4],
		b[5],
		b[6],
		b[7],
		b[8],
		b[9],
		b[10],
		b[11],
		b[12],
		b[13],
		b[14],
	)
}

// Elements of 16 bytes, which seem to be references to a line.
@(private = "file")
trace_references :: proc "contextless" (
	cursor: ^Omf_Cursor,
	count: u16,
	count_format, format: cstring,
	operation_name: proc "contextless" (type: u8) -> cstring,
) {
	first := peek(cursor^, 4)
	util.rz_log(
		"load_omf_unk4",
		#file,
		#line,
		.Debug,
		nil,
		count_format,
		c.int(count),
		first[0],
		first[1],
		first[2],
		first[3],
	)
	cursor.at += 2
	for _ in 0 ..< count {
		if cursor.at + 1 >= len(cursor.record) {
			break
		}
		start := peek(cursor^, 4)
		cursor.at += 4
		line := omf_read_u16(cursor)
		rest := peek(cursor^, 10)
		cursor.at += 10
		util.rz_log(
			"load_omf_unk4",
			#file,
			#line,
			.Debug,
			nil,
			format,
			start[0],
			start[1],
			start[2],
			start[3],
			c.int(line),
			rest[0],
			rest[1],
			operation_name(u8(rest[2])),
			rest[2],
			rest[3],
			rest[4],
			rest[5],
			rest[6],
			rest[7],
			rest[8],
			rest[9],
		)
	}
}

// The format takes the size and the position of the record, its type and the size with
// the header.
omf166_trace_record :: proc "contextless" (
	procedure, format: cstring,
	record: ^Omf_Record,
	cursor: Omf_Cursor,
	file_offset: u64,
) {
	when BUILD_DEBUG {
		util.rz_log(
			procedure,
			#file,
			#line,
			.Debug,
			nil,
			format,
			c.int(record.size),
			file_offset,
			c.int(record.type),
			c.size_t(len(cursor.record)),
		)
	}
}

omf166_trace_module :: proc "contextless" (record: ^Omf_Record, name: ^Omf_Name, file_offset: u64) {
	when BUILD_DEBUG {
		util.rz_log(
			"rz_bin_format_omf166_load_content",
			#file,
			#line,
			.Debug,
			nil,
			"load_omf = %s  =  [0x%08llx] (%05d) `%s`\n",
			cstring("THEADR") if record.type == OMF_THEADR else cstring("LHEADR"),
			file_offset,
			c.int(record.size),
			omf_text(name),
		)
	}
}

omf166_trace_dependency :: proc "contextless" (type, mark: u8, time: u32, length: u8, name: ^Omf_Name) {
	when BUILD_DEBUG {
		type_name: cstring
		switch type {
		case 0:
			type_name = "Outputfile"
		case 1:
			type_name = "Inputfile"
		case 2:
			type_name = "Includefile"
		case 3:
			type_name = "Commandfile"
		case 4:
			type_name = "Object-Inputfile"
		case 0xff:
			type_name = "InvocationLine"
		case:
			util.rz_log("name_of_iTyp", #file, #line, .Warn, nil, "UNKNOWN iTyp (%x).\n", c.uint(type))
			type_name = "UNKNOWN"
		}
		util.rz_log(
			"load_deplst_data",
			#file,
			#line,
			.Debug,
			nil,
			"iTyp: [0x%02x] `%16s`, Mark8: 0x%02x, Time32: %d, n: %3d `%s`\n",
			c.int(type),
			type_name,
			c.int(mark),
			time,
			c.int(length),
			omf_text(name),
		)
	}
}

omf166_trace_include :: proc "contextless" (record: ^Omf_Record, cursor: Omf_Cursor, name: ^Omf_Name, file_offset: u64) {
	when BUILD_DEBUG {
		util.rz_log(
			"load_omf_unk1",
			#file,
			#line,
			.Debug,
			nil,
			"load_omf = INCLUDES  =  [%05d] [0x%08llx] 0x%02x (%10zu)\t `%s`\n",
			c.int(record.size),
			file_offset,
			c.int(record.type),
			c.size_t(len(cursor.record)),
			omf_text(name),
		)
	}
}

// The records OMF_UNKNOWN2 and OMF_UNKNOWN3.
omf166_trace_unknown :: proc "contextless" (record: ^Omf_Record, cursor: Omf_Cursor, name: ^Omf_Name, file_offset: u64) {
	when BUILD_DEBUG {
		if record.type == OMF_UNKNOWN2 {
			bytes := peek({cursor.record, OMF_HEADER_SIZE}, 4)
			util.rz_log(
				"load_omf_unk2",
				#file,
				#line,
				.Debug,
				nil,
				"load_omf = UNKNOWN2  =  [%05d] [0x%08llx] 0x%02x (%10zu)\t 0x%02x 0x%02x 0x%02x 0x%02x  `%s`\n",
				c.int(record.size),
				file_offset,
				c.int(record.type),
				c.size_t(len(cursor.record)),
				bytes[0],
				bytes[1],
				bytes[2],
				bytes[3],
				omf_text(name),
			)
			return
		}
		util.rz_log(
			"load_omf_unk3",
			#file,
			#line,
			.Debug,
			nil,
			"load_omf = UNKNOWN3  =  [%05d] [0x%08llx] 0x%02x (%10zu)\t `%s`\n",
			c.int(record.size),
			file_offset,
			c.int(record.type),
			c.size_t(len(cursor.record)),
			omf_text(name),
		)
		trace_start(
			"%02x %02x %02x \n%02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x\n",
			peek({cursor.record, 0}, 15),
		)
	}
}

omf166_trace_references :: proc "contextless" (cursor: ^Omf_Cursor, count: u16) {
	when BUILD_DEBUG {
		operation_name :: proc "contextless" (type: u8) -> cstring {
			return "references" if type != 0 else "definition"
		}
		trace_references(
			cursor,
			count,
			"count: %2d [%02x %02x]\n%02x %02x\n",
			"%02x %02x %02x %02x  [line: %5d]   %02x %02x %s (0x%02x) %02x %02x %02x %02x %02x %02x %02x\n",
			operation_name,
		)
	}
}

omf166_trace_new_symbol :: proc "contextless" (symbol: ^Omf_Symbol) {
	when BUILD_DEBUG {
		log_text(.Debug, "New sym: `%s`\n", omf_text(&symbol.name), "rz_bin_format_omf166_post_init")
	}
}

omf166_trace_structure :: proc "contextless" (modinfo: u8) {
	when BUILD_DEBUG {
		util.rz_log("omf166_structure", #file, #line, .Debug, nil, "OMF166_MODINF: 0x%02x\n", c.int(modinfo))
	}
}

// The format takes the size of the record, two times its position, its type and the
// size with the header.
omf51_trace_record :: proc "contextless" (
	procedure, format: cstring,
	record: ^Omf_Record,
	cursor: Omf_Cursor,
	file_offset: u64,
) {
	when BUILD_DEBUG {
		util.rz_log(
			procedure,
			#file,
			#line,
			.Debug,
			nil,
			format,
			c.int(record.size),
			file_offset,
			file_offset,
			c.int(record.type),
			c.size_t(len(cursor.record)),
		)
	}
}

// The first bytes of the record OMF_UNKNOWN3.
omf51_trace_start :: proc "contextless" (cursor: Omf_Cursor) {
	when BUILD_DEBUG {
		trace_start(
			"%02x \t%02x %02x \t%02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x\n",
			peek({cursor.record, 0}, 15),
		)
	}
}

omf51_trace_include :: proc "contextless" (include: ^Omf_Include) {
	when BUILD_DEBUG {
		text: Time_Text
		util.rz_log(
			"load_omf_unk1",
			#file,
			#line,
			.Debug,
			nil,
			"[%u] [ %s ] %u `%s`\n",
			c.uint(include.index),
			format_time(include.timestamp, &text),
			include.timestamp,
			omf_text(&include.name),
		)
	}
}

// The content of the record OMF_UNKNOWN2.
omf51_trace_scope :: proc "contextless" (cursor: Omf_Cursor) {
	when BUILD_DEBUG {
		cursor := cursor
		index := omf_read_u16(&cursor)
		flags := omf_read_u16(&cursor)
		length := omf_read_u8(&cursor)
		name: Omf_Name
		omf_copy_name(&name, cursor, int(length))
		util.rz_log(
			"load_omf_unk2",
			#file,
			#line,
			.Debug,
			nil,
			"index: %d flags: 0x%04x  `%s`\n",
			c.int(index),
			c.int(flags),
			omf_text(&name),
		)
	}
}

omf51_trace_references :: proc "contextless" (cursor: ^Omf_Cursor, count: u16) {
	when BUILD_DEBUG {
		operation_name :: proc "contextless" (type: u8) -> cstring {
			switch type {
			case 0:
				return "definition"
			case 1:
				return "condition"
			case 2:
				return "assignment"
			}
			libc.printf("sym_operation_name: 0x%02x\n", c.int(type))
			util.warn_if_reached()
			return "references"
		}
		trace_references(
			cursor,
			count,
			"count: %2d [%02x %02x]\t%02x %02x\n",
			"\t\t%02x %02x %02x %02x  [line: %5d]   %02x %02x %10s (0x%02x) %02x %02x %02x %02x %02x %02x %02x\n",
			operation_name,
		)
		util.rz_log("load_omf_unk4", #file, #line, .Debug, nil, "\n")
	}
}

// The format takes the type, the size and the position of the record.
omf96_trace_record :: proc "contextless" (procedure, format: cstring, record: ^Omf_Record, file_offset: u64) {
	when BUILD_DEBUG {
		util.rz_log(
			procedure,
			#file,
			#line,
			.Debug,
			nil,
			format,
			c.int(record.type),
			c.int(record.size),
			file_offset,
		)
	}
}

omf96_trace_file_name :: proc "contextless" (name: ^Omf_Name, length: u8) {
	when BUILD_DEBUG {
		util.rz_log(
			"rz_bin_format_omf96_load_omf_content",
			#file,
			#line,
			.Debug,
			nil,
			"\t\tobj->source_filename: `%s` size: %d\n",
			omf_text(name),
			c.int(length),
		)
	}
}

omf96_trace_alignment :: proc "contextless" (segment: ^Omf96_Segment) {
	when BUILD_DEBUG {
		if segment.alignment == 0 {
			util.rz_log(
				"load_omf_segdef",
				#file,
				#line,
				.Debug,
				nil,
				"seg_alignment = 0\t frame_number: 0x%04x, offset: 0x%02x\n",
				c.int(segment.frame_number),
				segment.offset,
			)
			return
		}
		util.rz_log("load_omf_segdef", #file, #line, .Debug, nil, "seg_alignment = %d\n", c.int(segment.alignment))
	}
}

@(private = "file")
alignment_text :: proc "contextless" (alignment: u8) -> cstring {
	switch alignment {
	case 0:
		return "Absolute segment."
	case 1:
		return "Relocatable, byte aligned."
	case 2:
		return "Relocatable, word (2-byte, 16-bit) aligned."
	case 3:
		return "Relocatable, paragraph (16-byte) aligned."
	case 4:
		return "Relocatable, aligned on a page boundary."
	case 5:
		return "Relocatable, aligned on a double word (4-byte) boundary"
	case 6:
		return "Not supported."
	}
	return "Not defined."
}

@(private = "file")
combination_text :: proc "contextless" (combination: u8) -> cstring {
	switch combination {
	case 0:
		return "Private."
	case 1, 3:
		return "Reserved."
	case 5:
		return "Stack."
	case 6:
		return "Common."
	}
	return "Public."
}

// The name can be nil.
omf96_trace_segment :: proc "contextless" (
	record: ^Omf_Record,
	segment: ^Omf96_Segment,
	name: ^Omf_Logical_Name,
	position: int,
) {
	when BUILD_DEBUG {
		util.rz_log(
			"load_omf_segdef",
			#file,
			#line,
			.Debug,
			nil,
			"\nsegment alignment: `%s` (%d)\nseg_combination_desc: `%s`\nseg_length: %u\nseg_name_idx: %u\n class_name_idx: %u\noverlay_name_idx: %u\nseg_b: %s\nseg_p: %s\nlen: %zd, ret->name_idx: %u (%s), ret->bits: %u, record->type: 0x%02x\n",
			alignment_text(segment.alignment),
			c.int(segment.alignment),
			combination_text(segment.combination),
			segment.length,
			c.uint(segment.name_idx),
			c.uint(segment.class_name_idx),
			c.uint(segment.overlay_name_idx),
			truth(segment.is_big),
			truth(segment.is_32bit),
			position,
			c.uint(segment.name_idx),
			omf_text(&name.name) if name != nil else cstring(""),
			c.uint(segment.bits),
			c.int(record.type),
		)
	}
}

// The segment after its address is known.
omf96_trace_placed_segment :: proc "contextless" (segment: ^Omf96_Segment, name, class_name: cstring) {
	when BUILD_DEBUG {
		util.rz_log(
			"rz_bin_format_omf96_post_init",
			#file,
			#line,
			.Debug,
			nil,
			"segment alignment: `%s`\nseg_combination_desc: `%s`\nseg_length: %u\nseg_name_idx: %u (%s)\nclass_name_idx: %u [%s]\noverlay_name_idx: %u\nseg_b: %s\naddressing mode: %d (seg_p)\nsection->vaddr: 0x%llx\nsection->end: 0x%llx\n",
			alignment_text(segment.alignment),
			combination_text(segment.combination),
			segment.length,
			c.uint(segment.name_idx),
			name,
			c.uint(segment.class_name_idx),
			class_name,
			c.uint(segment.overlay_name_idx),
			truth(segment.is_big),
			c.int(32 if segment.is_32bit else 16),
			segment.vaddr,
			segment.vaddr + u64(segment.length),
		)
	}
}

omf96_trace_section :: proc "contextless" (segment: ^Omf96_Segment, name, class_name: cstring) {
	when BUILD_DEBUG {
		util.rz_log(
			"omf96_sections",
			#file,
			#line,
			.Debug,
			nil,
			"{%2d} seg_b: %s, seg_p: %s, seg_length: %3d, [%d] c_lname->name: `%s`, [%d] lname->name: `%s` [0x%06x], seg_alignment: %d\n",
			c.int(segment.index),
			truth(segment.is_big),
			cstring("32-bit") if segment.is_32bit else cstring("16-bit"),
			segment.length,
			c.int(segment.class_name_idx),
			class_name,
			c.int(segment.name_idx),
			name,
			segment.offset,
			c.int(segment.alignment),
		)
	}
}

@(private = "file")
trace_comment_time :: proc "contextless" (time: u32, name: ^Omf_Name, format: cstring, value: u8) {
	text: Time_Text
	util.rz_log(
		"load_comment_data",
		#file,
		#line,
		.Debug,
		nil,
		format,
		format_time(time, &text),
		time,
		omf_text(name),
		c.int(value),
	)
}

// A comment about a source file. The cursor is at the name.
omf96_trace_dependency :: proc "contextless" (cursor: Omf_Cursor, time: u32, length: u8) {
	when BUILD_DEBUG {
		name: Omf_Name
		omf_copy_name(&name, cursor, int(length))
		trace_comment_time(time, &name, "\t\t[ %s ] %u name: `%s` size: %d\n", length)
	}
}

// A comment with the time of the compilation.
omf96_trace_time :: proc "contextless" (cursor: Omf_Cursor) {
	when BUILD_DEBUG {
		cursor := cursor
		name: Omf_Name
		time := omf_read_u32(&cursor)
		trace_comment_time(time, &name, "\t\t[ %s ] %u name: `%s` unknown: 0x%02x\n", omf_read_u8(&cursor))
		log_text(.Debug, "%s", "Subtype: DOS-Extension: Time/Date Stamp\n", "load_comment_data")
	}
}

omf96_trace_unused_comment :: proc "contextless" (cursor: Omf_Cursor, type, class: u8) {
	when BUILD_DEBUG {
		class_name: cstring
		switch class {
		case 0:
			class_name = "Translator"
		case 1:
			class_name = "Intel copyright"
		case 2 ..= 0x9b:
			class_name = "Intel reserved"
		case 0x9c:
			class_name = "MS-DOS version"
		case 0x9d:
			class_name = "Memory model"
		case 0x9e:
			class_name = "DOSSEG"
		case 0x9f:
			class_name = "Default library search name"
		case 0xa0:
			class_name = "OMF extensions"
		case 0xa1:
			class_name = "New OMF extensions"
		case 0xa2:
			class_name = "Link Pass Separator"
		case 0xa3:
			class_name = "LIBMOD Library module comment record"
		case 0xa4:
			class_name = "EXESTR Executable string"
		case 0xa6:
			class_name = "INCERR Incremental compilation error"
		case 0xa7:
			class_name = "NOPAD No segment padding"
		case 0xa8:
			class_name = "WKEXT Weak Extern record"
		case 0xa9:
			class_name = "LZEXT Lazy Extern record"
		case 0xda:
			class_name = "Comment For random comment"
		case 0xdb:
			class_name = "Compiler For pragma comment(compiler)"
		case 0xdc:
			class_name = "Date For pragma comment(date stamp)"
		case 0xdd:
			class_name = "Timestamp For pragma comment(timestamp)"
		case 0xdf:
			class_name = "User For pragma comment(user)"
		case 0xff:
			class_name = "Command line (Microsoft QuickC)"
		case:
			class_name = "C0H-FFH"
		}
		bytes := peek({cursor.record, 0}, 3)
		util.rz_log(
			"load_comment_data",
			#file,
			#line,
			.Debug,
			nil,
			"0x%02x   0x%02x 0x%02x   ",
			bytes[0],
			bytes[1],
			bytes[2],
		)
		util.rz_log(
			"load_comment_data",
			#file,
			#line,
			.Debug,
			nil,
			"nopurge: %s, NL: %s, comment_type: 0x%02x, comment_class: 0x%02x `%s` ct: %zd\n",
			truth(type & 0x80 != 0),
			truth(type & 0x40 != 0),
			c.int(type),
			c.int(class),
			class_name,
			cursor.at,
		)
	}
}

omf96_trace_line :: proc "contextless" (line: ^Omf_Line, group_index, section_index, frame_number: u16) {
	when BUILD_DEBUG {
		util.rz_log(
			"load_linnum_data",
			#file,
			#line,
			.Debug,
			nil,
			"GroupIndex: 0x%02x, SectionIndex: 0x%02x, FrameNumber: 0x%02x, Linnum LineNumber: %d. 0x%06llx, `%s` \n",
			c.int(group_index),
			c.int(section_index),
			c.int(frame_number),
			c.int(line.line_number),
			line.address,
			omf_text(&line.filename),
		)
	}
}

omf96_trace_symbol :: proc "contextless" (symbol: ^Omf_Symbol) {
	when BUILD_DEBUG {
		util.rz_log(
			"load_omf_pubdef",
			#file,
			#line,
			.Debug,
			nil,
			"sym offset: 0x%06x, base_grp: %02x, seg_idx: %02x, name: [%d] `%s` ",
			symbol.offset,
			symbol.base,
			c.int(symbol.seg_idx),
			c.int(symbol.n),
			omf_text(&symbol.name),
		)
		text: cstring
		switch symbol.rec_type {
		case OMF96_PUBDEF:
			text = "OMF_PUBDEF - Public Names Definition Record 16 bits\n"
		case OMF96_PUBDEF32:
			text = "OMF_PUBDEF32 - Public Names Definition Record 32 bits\n"
		case OMF96_LPUBDEF:
			text = "OMF_LPUBDEF - Local Public Names Definition Record 16 bits\n"
		case:
			text = "OMF_LPUBDEF32 - Local Public Names Definition Record 32 bits\n"
		}
		log_text(.Debug, "%s", text, "load_omf_pubdef")
	}
}

omf96_trace_bin_symbol :: proc "contextless" (source: ^Omf_Symbol, symbol: ^Bin_Symbol) {
	when BUILD_DEBUG {
		util.rz_log(
			"omf96_symbols",
			#file,
			#line,
			.Debug,
			nil,
			"ext: [%d] seg_idx: %d, sym->name: `%s`, sym->forwarder: %s, sym->paddr: 0x%06llx, sym->vaddr: 0x%06llx\n",
			c.int(source.is_extdef),
			c.int(source.seg_idx),
			symbol.name,
			symbol.forwarder,
			symbol.paddr,
			symbol.vaddr,
		)
	}
}

omf96_trace_external :: proc "contextless" (external: ^Omf96_External) {
	when BUILD_DEBUG {
		util.rz_log(
			"load_omf_lextdef",
			#file,
			#line,
			.Debug,
			nil,
			"\t\t (%d) type_index: [0x%02x] %s\n",
			c.int(external.n),
			c.int(external.type_index),
			omf_text(&external.name),
		)
	}
}

omf96_trace_image_data :: proc "contextless" (data: ^Omf_Image_Data, cursor: Omf_Cursor, file_offset: u64) {
	when BUILD_DEBUG {
		util.rz_log(
			"load_omf_data",
			#file,
			#line,
			.Debug,
			nil,
			"OMF_LEDATA\t%s\tseg_idx: %d, offset: 0x%06x, pe->paddr: 0x%06x [%u] (%u) global_ct: %lld, ct: %zd\n",
			cstring("32") if data.use32 else cstring("16"),
			c.int(data.seg_idx),
			data.offset,
			data.paddr,
			data.paddr,
			data.psize,
			file_offset,
			cursor.at,
		)
	}
}

omf96_trace_map :: proc "contextless" (data: ^Omf_Image_Data, mapping: ^Bin_Map) {
	when BUILD_DEBUG {
		util.rz_log(
			"omf96_maps",
			#file,
			#line,
			.Debug,
			nil,
			"OMF_LEDATA\t%d\tseg_idx: %d, map->name: `%s`, offset: 0x%06x, pe->paddr: 0x%06x [%u] map->vaddr: 0x%06llx, psize: %u\n",
			c.int(32 if data.use32 else 16),
			c.int(data.seg_idx),
			mapping.name,
			data.offset,
			data.paddr,
			data.paddr,
			mapping.vaddr,
			data.psize,
		)
	}
}

omf96_trace_unknown_name :: proc "contextless" (index: u16) {
	when BUILD_DEBUG {
		util.rz_log("name_or_unknown", #file, #line, .Debug, nil, "unknown name: 0x%02x\n", c.int(index))
	}
}

// The group itself or one of its segments. The name can be nil.
omf96_trace_group :: proc "contextless" (format: cstring, index: u32, name: ^Omf_Logical_Name) {
	when BUILD_DEBUG {
		text := omf_text(&name.name) if name != nil else cstring("")
		util.rz_log("load_omf_grpdef", #file, #line, .Debug, nil, format, index, text)
	}
}

omf96_trace_fixup :: proc "contextless" (fixup: ^Omf96_Fixup) {
	when BUILD_DEBUG {
		location: cstring
		switch fixup.location {
		case 0:
			location = "Low-order byte (8-bit displacement or low byte of 16-bit offset)"
		case 1:
			location = "16-bit offset"
		case 2:
			location = "16-bit base—logical segment base (selector)"
		case 3:
			location = "32-bit Long pointer (16-bit base:16-bit offset)"
		case 4:
			location = "High-order byte (high byte of 16-bit offset)"
		case 5:
			location = "16-bit loader-resolved offset, treated as Location=1"
		case 9:
			location = "32-bit offset"
		case 6 ..= 8, 10, 12:
			location = "Not defined, reserved"
		case 11:
			location = "48-bit pointer (16-bit base:32-bit offset)"
		case 13:
			location = "32-bit loader-resolved offset, treated as Location=9 by the linker"
		case:
			util.warn_if_reached()
			location = "Unknown"
		}
		mode: cstring = "M=0 for self-relative fixups"
		if fixup.is_segment_based {
			mode = "M=1 for segment-relative fixups"
		}
		util.rz_log(
			"load_omf_fixup",
			#file,
			#line,
			.Debug,
			nil,
			"\t\t FIXUP le_idx: %d, le_seg_idx: %d, locat: 0x%04x `%32s` DRO: [0x%06x] fix_data: 0x%02x F: %d, Frame: %d, T: %d, P: %d, Targt: 0x%02x, targdisp: 0x%02x, Frame_Datum: 0x%02x, Target_Datum: 0x%02x, location: (%d) `%s`\n",
			c.int(fixup.ledata_index),
			c.int(fixup.ledata_seg_index),
			c.int(fixup.locat),
			mode,
			fixup.data_record_offset,
			c.int(fixup.fix_data),
			c.int(fixup.has_frame_thread),
			c.int(fixup.frame),
			c.int(fixup.has_target_thread),
			c.int(fixup.has_no_target_disp),
			c.int(fixup.target),
			0 if fixup.has_no_target_disp else fixup.target_disp,
			c.int(fixup.frame_datum),
			c.int(fixup.target_datum),
			c.int(fixup.location),
			location,
		)
	}
}
