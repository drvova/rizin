// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2023 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2010-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2010-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// This file reads the tables which the load commands describe into the object.
// offset is the one of the load command.

// Limits the memory for the sections of malformed files. If a file has more,
// only the low bits of their number are used.
@(private = "file")
MAX_SECTIONS :: 128
@(private = "file")
SECTIONS_WRAP_MASK :: 0xf

@(private = "file")
KEY_SIZE :: 128

// Determines the byte order from the magic number.
mach0_read_magic :: proc "contextless" (
	buffer: ^util.Buffer,
	offset: u64,
) -> (
	big_endian: bool,
	ok: bool,
) {
	for order in ([2]bool{false, true}) {
		cursor := offset
		magic: Mach0_Magic
		if !mach0_read_words({buffer, order}, &cursor, &magic) {
			return false, false
		}
		#partial switch magic {
		case .Mach_32, .Mach_64, .Fat:
			return order, true
		}
	}
	return false, false
}

mach0_parse_header :: proc "contextless" (object: ^Mach0_Object($W), buffer: ^util.Buffer) -> bool {
	big_endian, ok := mach0_read_magic(buffer, object.options.header_at)
	if !ok {
		return false
	}
	object.big_endian = c.bool(big_endian)
	offset := object.options.header_at
	if !mach0_read_words(mach0_source(object, buffer), &offset, &object.hdr) {
		log_error("mach0: read (hdr)\n", #procedure)
		return false
	}
	mach0_set_formats(object.kv)
	util.sdb_num_set(object.kv, "mach0_header.offset", 0)
	return true
}

// Whether the size bytes at the offset are in the file.
@(private = "file")
fits :: #force_inline proc "contextless" (object: ^Mach0_Object($W), offset, size: u64) -> bool {
	return offset <= object.size && offset + size <= object.size
}

// Whether the elements are in the file. There must be at least one.
@(private = "file")
table_fits :: proc "contextless" (object: ^Mach0_Object($W), offset, count, element_size: u32) -> bool {
	offset := u64(offset)
	return count != 0 && offset <= object.size && u64(count) <= (object.size - offset) / u64(element_size)
}

@(private = "file")
has_pac_name :: proc "contextless" (section: ^Mach0_Section_Header($W)) -> bool {
	for name in ([2]^[16]u8{&section.sectname, &section.segname}) {
		switch mach0_fixed_text(name) {
		case "__auth_stubs", "__auth_got", "__auth_ptr":
			return true
		}
	}
	return false
}

mach0_read_segment :: proc "contextless" (
	source: Mach0_Source,
	offset: ^u64,
	segment: ^Mach0_Segment_Command($W),
) -> bool {
	return mach0_read(
		source,
		offset,
		segment,
		Mach0_Run{4, 2},
		Mach0_Run{1, 16},
		Mach0_Run{size_of(W), 4},
		Mach0_Run{4, 4},
	)
}

mach0_read_section :: proc "contextless" (
	source: Mach0_Source,
	offset: ^u64,
	section: ^Mach0_Section_Header($W),
) -> bool {
	return mach0_read(
		source,
		offset,
		section,
		Mach0_Run{1, 32},
		Mach0_Run{size_of(W), 2},
		Mach0_Run{4, 7 + size_of(W) / 8},
	)
}

// Reads the segment, which is the last one according to nsegs, and its sections.
mach0_parse_segment :: proc "contextless" (
	object: ^Mach0_Object($W),
	buffer: ^util.Buffer,
	offset: u64,
) -> bool {
	Segment :: Mach0_Segment_Command(W)
	Section :: Mach0_Section_Header(W)
	source := mach0_source(object, buffer)

	segments_size := u64(u32(object.nsegs)) * size_of(Segment)
	if segments_size == 0 || segments_size > u64(max(u32)) || segments_size > object.size {
		return false
	}
	if !fits(object, offset, size_of(Segment)) {
		return false
	}
	segments := ([^]Segment)(util.realloc(object.segs, uint(segments_size)))
	if segments == nil {
		return false
	}
	object.segs = segments
	index := int(object.nsegs) - 1
	segment := &segments[index]
	cursor := offset
	if !mach0_read_segment(source, &cursor, segment) {
		log_error("mach0: read (seg)\n", #procedure)
		return false
	}

	WORD_SUFFIX :: "64" when size_of(W) == 8 else ""
	key: [KEY_SIZE]u8
	util.snprintf(raw_data(key[:]), KEY_SIZE, "mach0_segment" + WORD_SUFFIX + "_%zu.offset", index)
	util.sdb_num_set(object.kv, cstring(raw_data(key[:])), offset)
	util.sdb_num_set(object.kv, "mach0_segments.count", 0)

	if segment.nsects == 0 {
		return true
	}
	first := int(object.nsects)
	total := i64(first) + i64(segment.nsects)
	if total > MAX_SECTIONS {
		wrapped := total & SECTIONS_WRAP_MASK
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"mach0: header contains too many sections (%llu). Wrapping to %d\n",
			total,
			c.int(wrapped),
		)
		total = wrapped
	}
	if total < 1 {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "mach0: invalid number of sections\n")
		return false
	}
	added := int(total) - first
	if added <= 0 || u64(added) * size_of(Section) > object.size {
		return false
	}
	if u64(segment.cmdsize) != size_of(Segment) + size_of(Section) * u64(segment.nsects) {
		return false
	}
	if !fits(object, offset, size_of(Segment) + u64(added) * size_of(Section)) {
		return false
	}
	sections := ([^]Section)(util.realloc(object.sects, uint(total) * size_of(Section)))
	if sections == nil {
		return false
	}
	object.sects = sections
	for &section in sections[first:total] {
		section_offset := cursor
		if !mach0_read_section(source, &cursor, &section) {
			log_error("mach0: read (sects)\n", #procedure)
			return false
		}
		if has_pac_name(&section) {
			object.has_pac_sections = true
		}
		segment_name := cstring(raw_data(section.segname[:]))
		section_name := cstring(raw_data(section.sectname[:]))
		util.snprintf(
			raw_data(key[:]),
			KEY_SIZE,
			"mach0_section_%.16s_%.16s.offset",
			segment_name,
			section_name,
		)
		util.sdb_num_set(object.kv, cstring(raw_data(key[:])), section_offset)
		util.snprintf(
			raw_data(key[:]),
			KEY_SIZE,
			"mach0_section_%.16s_%.16s.format",
			segment_name,
			section_name,
		)
		util.sdb_set(object.kv, cstring(raw_data(key[:])), "mach0_section" + WORD_SUFFIX)
	}
	object.nsects = c.int(total)
	return true
}

@(private = "file")
free_symtab :: proc "contextless" (object: ^Mach0_Object($W)) {
	util.free(object.symtab)
	util.free(object.symstr)
	object.symtab = nil
	object.symstr = nil
	object.nsymtab = 0
	object.symstrlen = 0
}

@(private = "file")
load_symtab :: proc "contextless" (
	object: ^Mach0_Object($W),
	source: Mach0_Source,
	command: ^Mach0_Symtab_Command,
) -> (
	message: cstring,
) {
	Entry :: Mach0_Symbol_Entry(W)
	symbols := u64(command.symoff) + object.options.symbols_off
	strings := u64(command.stroff) + object.options.symbols_off
	size := u64(command.nsyms) * size_of(Entry)
	if strings > object.size || u64(command.strsize) > object.size - strings {
		return "fail"
	}
	if size > u64(max(u32)) {
		return "fail2"
	}
	if symbols > object.size || size > object.size - symbols {
		return "symoff is out of bounds"
	}
	if uint(command.strsize) > max(uint) - 2 {
		return "symbol string table is too large"
	}
	object.symstr = ([^]u8)(util.calloc(1, uint(command.strsize) + 2))
	if object.symstr == nil {
		return "cannot allocate the symbol string table"
	}
	if !mach0_read_bytes(source.buffer, strings, object.symstr, u64(command.strsize)) {
		return "Error: read (symstr)"
	}
	object.symtab = ([^]Entry)(util.calloc(uint(command.nsyms), size_of(Entry)))
	if object.symtab == nil {
		return ""
	}
	if !mach0_read_elements(
		source,
		symbols,
		object.symtab[:command.nsyms],
		Mach0_Run{4, 1},
		Mach0_Run{1, 2},
		Mach0_Run{2, 1},
		Mach0_Run{size_of(W), 1},
	) {
		return "read (nlist)"
	}
	object.nsymtab = c.int(command.nsyms)
	object.symstrlen = c.int(command.strsize)
	return nil
}

// A file can have more than one symbol table, the last one wins.
mach0_parse_symtab :: proc "contextless" (
	object: ^Mach0_Object($W),
	buffer: ^util.Buffer,
	offset: u64,
) -> bool {
	if !fits(object, offset, size_of(Mach0_Symtab_Command)) {
		return false
	}
	source := mach0_source(object, buffer)
	cursor := offset
	command: Mach0_Symtab_Command
	if !mach0_read_words(source, &cursor, &command) {
		log_error("mach0: read (symtab)\n", #procedure)
		return false
	}
	free_symtab(object)
	if command.strsize == 0 || u64(command.strsize) >= object.size || command.nsyms == 0 {
		return true
	}
	message := load_symtab(object, source, &command)
	if message != nil {
		free_symtab(object)
		log_text(.Error, "mach0: %s\n", message, #procedure)
		return false
	}
	return true
}

mach0_free_dysymtab :: proc "contextless" (object: ^Mach0_Object($W)) {
	util.free(object.toc)
	util.free(object.modtab)
	util.free(object.indirectsyms)
	object.toc = nil
	object.ntoc = 0
	object.modtab = nil
	object.nmodtab = 0
	object.indirectsyms = nil
	object.nindirectsyms = 0
}

@(private = "file")
load_table :: proc "contextless" (
	object: ^Mach0_Object($W),
	source: Mach0_Source,
	offset, count: u32,
	message: cstring,
	$T: typeid,
	runs: ..Mach0_Run,
) -> (
	table: [^]T,
	ok: bool,
) {
	if count == 0 {
		return nil, true
	}
	if !table_fits(object, offset, count, size_of(T)) {
		return nil, false
	}
	table = ([^]T)(util.calloc(uint(count), size_of(T)))
	if table == nil {
		return nil, false
	}
	if !mach0_read_elements(source, u64(offset), table[:count], ..runs) {
		log_error(message, "parse_dysymtab")
		util.free(table)
		return nil, false
	}
	return table, true
}

@(private = "file")
load_dysymtab :: proc "contextless" (object: ^Mach0_Object($W), source: Mach0_Source) -> bool {
	Module :: Mach0_Dylib_Module(W)
	command := &object.dysymtab
	object.toc = load_table(
		object,
		source,
		command.tocoff,
		command.ntoc,
		"mach0: read (toc)\n",
		Mach0_Dylib_Table_Of_Contents,
		Mach0_Run{4, 2},
	) or_return
	object.ntoc = command.ntoc
	object.modtab = load_table(
		object,
		source,
		command.modtaboff,
		command.nmodtab,
		"mach0: read (modtab)\n",
		Module,
		Mach0_Run{4, 12},
		Mach0_Run{size_of(W), 1},
	) or_return
	object.nmodtab = command.nmodtab
	object.indirectsyms = load_table(
		object,
		source,
		command.indirectsymoff,
		command.nindirectsyms,
		"mach0: read (indirect syms)\n",
		u32,
		Mach0_Run{4, 1},
	) or_return
	object.nindirectsyms = command.nindirectsyms
	return true
}

// A file can have more than one dynamic symbol table, the last one wins.
mach0_parse_dysymtab :: proc "contextless" (
	object: ^Mach0_Object($W),
	buffer: ^util.Buffer,
	offset: u64,
) -> bool {
	if !fits(object, offset, size_of(Mach0_Dysymtab_Command)) {
		return false
	}
	source := mach0_source(object, buffer)
	cursor := offset
	if !mach0_read_words(source, &cursor, &object.dysymtab) {
		log_error("mach0: read (dysymtab)\n", #procedure)
		return false
	}
	mach0_free_dysymtab(object)
	if !load_dysymtab(object, source) {
		mach0_free_dysymtab(object)
		return false
	}
	return true
}

// Only the data of the last command is kept.
mach0_parse_function_starts :: proc "contextless" (
	object: ^Mach0_Object($W),
	buffer: ^util.Buffer,
	offset: u64,
) -> bool {
	OVERFLOW :: "mach0: likely overflow while parsing LC_FUNCTION_STARTS command\n"
	if !fits(object, offset, size_of(Mach0_Linkedit_Data_Command)) {
		log_error(OVERFLOW, #procedure)
		return false
	}
	util.free(object.func_start)
	object.func_start = nil
	object.func_size = 0
	cursor := offset
	command: Mach0_Linkedit_Data_Command
	if !mach0_read_words(mach0_source(object, buffer), &cursor, &command) {
		log_error("mach0: failed to get data while parsing LC_FUNCTION_STARTS command\n", #procedure)
		return false
	}
	if command.datasize == 0 || command.datasize > u32(max(i32)) {
		return false
	}
	start, size := u64(command.dataoff), u64(command.datasize)
	if start > object.size || size > object.size - start {
		log_error(OVERFLOW, #procedure)
		return false
	}
	// The additional byte ends the last number.
	data := ([^]u8)(util.calloc(1, uint(size) + 1))
	if data == nil {
		log_error("mach0: failed to allocate buffer\n", #procedure)
		return false
	}
	if !mach0_read_bytes(buffer, start, data, size) {
		util.free(data)
		log_error("mach0: failed to get data while parsing LC_FUNCTION_STARTS\n", #procedure)
		return false
	}
	object.func_start = data
	object.func_size = c.int(size)
	return true
}
