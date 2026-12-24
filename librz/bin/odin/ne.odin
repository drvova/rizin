// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2019 GustavoLCR <gugulcr@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// Mirrors RZ_SDB of rz_userconf.h.
@(private = "file")
RZ_SDB :: #config(RZ_SDB, "share/rizin")

@(private = "file")
SEGMENT_MAX_SIZE :: 64 * 1024

@(private = "file", rodata)
HEADER_SIZES := [?]u8 {
	0       = 2,
	1 ..= 2 = 1,
	3 ..= 4 = 2,
	5       = 4,
	6 ..= 11 = 2,
	12      = 4,
	13 ..= 20 = 2,
	21      = 4,
	22 ..= 24 = 2,
	25 ..= 26 = 1,
	27 ..= 29 = 2,
	30      = 2,
}
#assert(len(HEADER_SIZES) == intrinsics.type_struct_field_count(Ne_Header))

// Read a text with a length in the first byte. An empty one is nil. Characters
// which are not printable are replaced.
ne_read_text :: proc "contextless" (buffer: ^util.Buffer, offset: ^u64) -> (text: cstring, ok: bool) {
	content: [max(u8)]u8
	size: u8
	if !le_read(buffer, offset, &size) ||
	   util.rz_buf_read_at(buffer, offset^, raw_data(&content), u64(size)) != i64(size) {
		util.rz_log(
			"ne",
			#file,
			#line,
			.Error,
			nil,
			"ne: failed to parse string at 0x%llx\n",
			c.ulonglong(offset^),
		)
		return
	}
	offset^ += u64(size)
	for &character in content[:size] {
		if character == 0 {
			break
		}
		if !util.str_is_printable(character) {
			character = '?'
		}
	}
	return util.rz_str_ndup(raw_data(&content), int(size)) if size != 0 else nil, true
}

// Returns the element with an index of the file, or nil if there is none.
ne_element :: proc "contextless" (vector: ^util.Vector, $T: typeid, index: u16) -> ^T {
	elements := vector_elements(vector, T)
	return &elements[index - 1] if index != 0 && int(index) <= len(elements) else nil
}

// Returns nil if the module is unknown or has an empty name.
ne_module :: proc "contextless" (file: ^Ne_File, index: u16) -> cstring {
	modules := elements(file.modules, u8)
	return cstring(modules[index - 1]) if index != 0 && int(index) <= len(modules) else nil
}

ne_segment_offset :: #force_inline proc "contextless" (file: ^Ne_File, segment: ^Ne_Segment) -> u64 {
	return u64(segment.sector) * u64(file.alignment)
}

ne_segment_size :: #force_inline proc "contextless" (segment: ^Ne_Segment) -> u64 {
	return u64(segment.size) if segment.size != 0 else SEGMENT_MAX_SIZE
}

// Returns the offset of an entry in the file, or CACHE_UNMAPPED.
ne_entry_offset :: proc "contextless" (file: ^Ne_File, entry: ^Ne_Entry) -> u64 {
	if entry == nil || entry.indicator == NE_ENTRY_UNUSED {
		return CACHE_UNMAPPED
	}
	index, offset := u16(entry.indicator), entry.fixed.offset
	if entry.indicator == NE_ENTRY_MOVABLE {
		index, offset = u16(entry.movable.segment), entry.movable.offset
	}
	segment := ne_element(file.segments, Ne_Segment, index)
	return ne_segment_offset(file, segment) + u64(offset) if segment != nil else CACHE_UNMAPPED
}

// Returns the name of an exported function of a known library, or nil.
@(private = "file")
find_ordinal_name :: proc "contextless" (file: ^Ne_File, module: cstring, ordinal: u16) -> cstring {
	if util.str_is_empty(module) {
		return nil
	}
	directory := util.rz_path_system(file.path, RZ_SDB + "/format")
	if directory == nil {
		return nil
	}
	path := util.rz_str_newf("%s/dll/%s.sdb", directory, module)
	util.free(directory)
	defer util.free(rawptr(path))
	if !util.rz_file_exists(path) {
		util.rz_log(
			"ne",
			#file,
			#line,
			.Info,
			nil,
			"ne: cannot resolve ordinal %u from %s (file not exists: %s)\n",
			c.uint(ordinal),
			module,
			path,
		)
		return nil
	}
	names := util.sdb_new(nil, path, 0)
	if names == nil {
		return nil
	}
	key: [8]u8
	util.snprintf(raw_data(&key), len(key), "%u", c.uint(ordinal))
	name := util.sdb_get(names, cstring(raw_data(&key)))
	util.sdb_close(names)
	util.sdb_free(names)
	return name
}

@(private = "file")
read_reloc_entry :: proc "contextless" (file: ^Ne_File, buffer: ^util.Buffer, offset: ^u64, entry: ^Ne_Reloc_Entry) -> bool {
	le_read(buffer, offset, &entry.source) or_return
	le_read(buffer, offset, &entry.flags_and_target) or_return
	le_read(buffer, offset, &entry.chain) or_return
	if Ne_Reloc_Target(entry.flags_and_target & NE_RELOC_TARGET_MASK) == .Internal {
		le_read(buffer, offset, &entry.internal.segment) or_return
		le_read(buffer, offset, &entry.internal.zero) or_return
		return le_read(buffer, offset, &entry.internal.index)
	}
	le_read(buffer, offset, &entry.imported.module) or_return
	return le_read(buffer, offset, &entry.imported.procedure)
}

// Append the relocations of a segment, which are behind its data. Reads at most
// left relocations and subtracts them.
@(private = "file")
load_segment_relocs :: proc "contextless" (
	file: ^Ne_File,
	buffer: ^util.Buffer,
	segment: ^Ne_Segment,
	left: ^u64,
) -> bool {
	if segment.flags & NE_SEGMENT_HAS_RELOCS == 0 {
		return true
	}
	offset := ne_segment_offset(file, segment) + ne_segment_size(segment)
	count: u16
	if !le_read(buffer, &offset, &count) {
		log_error("ne: failed to parse seg_relocation_entry count\n", "ne")
		return false
	}
	for _ in 0 ..< count {
		if left^ == 0 {
			util.rz_log(
				"ne",
				#file,
				#line,
				.Warn,
				nil,
				"ne: segments share relocations, skipping the remainder\n",
			)
			return true
		}
		left^ -= 1
		reloc: Ne_Reloc
		if !read_reloc_entry(file, buffer, &offset, &reloc.entry) {
			log_error("ne: failed to parse seg_relocation_entry\n", "ne")
			return false
		}
		reloc.segment = segment
		#partial switch Ne_Reloc_Target(reloc.flags_and_target & NE_RELOC_TARGET_MASK) {
		case .Import_Name:
			names := u64(file.header.import_names) + u64(file.header_offset)
			name_offset := names + u64(reloc.imported.procedure)
			ok: bool
			reloc.procedure, ok = ne_read_text(buffer, &name_offset)
			if !ok {
				log_error("ne: failed to parse seg_relocation_entry procedure name\n", "ne")
				return false
			}
		case .Import_Ordinal:
			reloc.procedure = find_ordinal_name(file, ne_module(file, reloc.imported.module), reloc.imported.procedure)
		}
		if util.rz_vector_push(file.relocs, &reloc) == nil {
			util.free(rawptr(reloc.procedure))
			return false
		}
	}
	return true
}

@(private = "file")
release_reloc :: proc "c" (element, user: rawptr) {
	util.free(rawptr((^Ne_Reloc)(element).procedure))
}

@(private = "file")
load_relocs :: proc "contextless" (file: ^Ne_File, buffer: ^util.Buffer) -> bool {
	file.relocs = util.rz_vector_new(size_of(Ne_Reloc), release_reloc, nil)
	if file.relocs == nil {
		log_error("ne: failed to allocate relocation_entries\n", "ne")
		return false
	}
	// Every segment has its own relocations, so all of them together are not larger
	// than the file.
	left := util.rz_buf_size(buffer) / size_of(Ne_Reloc_Entry)
	for &segment in vector_elements(file.segments, Ne_Segment) {
		load_segment_relocs(file, buffer, &segment, &left) or_return
	}
	return true
}

@(private = "file")
load_segments :: proc "contextless" (file: ^Ne_File, buffer: ^util.Buffer) -> bool {
	count := file.header.segment_count
	if count == 0 {
		log_error("ne: image_segment_entries count is < 1\n", "ne")
		return false
	}
	file.segments = util.rz_vector_new(size_of(Ne_Segment), nil, nil)
	if file.segments == nil {
		log_error("ne: failed to allocate image_segment_entries\n", "ne")
		return false
	}
	offset := u64(file.header.segment_table) + u64(file.header_offset)
	for i in 0 ..< count {
		segment: Ne_Segment
		MEMBERS :: size_of(Ne_Segment) / size_of(u16)
		if !le_read_integers(buffer, &offset, ([^]u16)(&segment)[:MEMBERS]) {
			util.rz_log(
				"ne",
				#file,
				#line,
				.Error,
				nil,
				"ne: failed to parse image_segment_entry[%zu]\n",
				c.size_t(i),
			)
			return false
		}
		if util.rz_vector_push(file.segments, &segment) == nil {
			return false
		}
	}
	return true
}

@(private = "file")
release_name :: proc "c" (element, user: rawptr) {
	util.free(rawptr((^Ne_Name)(element).name))
}

// Append the names from an offset, 0 is none.
@(private = "file")
load_names :: proc "contextless" (names: ^util.Vector, buffer: ^util.Buffer, start: u64) -> bool {
	if names == nil {
		log_error("ne: failed to allocate resident_name_entries\n", "ne")
		return false
	}
	if start == 0 {
		return true
	}
	offset := start
	for {
		entry: Ne_Name
		ok: bool
		entry.name, ok = ne_read_text(buffer, &offset)
		if !ok || !le_read(buffer, &offset, &entry.ordinal) {
			util.free(rawptr(entry.name))
			log_error("ne: failed to parse NE_resident_name_entry\n", "ne")
			return false
		}
		if entry.name == nil {
			return true
		}
		if util.rz_vector_push(names, &entry) == nil {
			util.free(rawptr(entry.name))
			return false
		}
	}
}

@(private = "file")
load_name_tables :: proc "contextless" (file: ^Ne_File, buffer: ^util.Buffer) -> bool {
	file.resident_names = util.rz_vector_new(size_of(Ne_Name), release_name, nil)
	file.non_resident_names = util.rz_vector_new(size_of(Ne_Name), release_name, nil)
	resident := u64(file.header.resident_names) + u64(file.header_offset)
	return(
		load_names(file.resident_names, buffer, resident) &&
		load_names(file.non_resident_names, buffer, u64(file.header.non_resident_names)) \
	)
}

@(private = "file")
read_entry :: proc "contextless" (buffer: ^util.Buffer, offset: ^u64, entry: ^Ne_Entry) -> bool {
	switch entry.indicator {
	case NE_ENTRY_UNUSED:
		return true
	case NE_ENTRY_MOVABLE:
		movable := &entry.movable
		if le_read(buffer, offset, &movable.flags) &&
		   le_read(buffer, offset, &movable.interrupt) &&
		   le_read(buffer, offset, &movable.segment) &&
		   le_read(buffer, offset, &movable.offset) {
			return true
		}
		log_error("ne: failed to parse NE_movable_segment_entry\n", "ne")
	case:
		if le_read(buffer, offset, &entry.fixed.flags) && le_read(buffer, offset, &entry.fixed.offset) {
			return true
		}
		log_error("ne: failed to parse NE_fixed_segment_entry\n", "ne")
	}
	return false
}

// The entry table has bundles of entries with the same indicator.
@(private = "file")
load_entries :: proc "contextless" (file: ^Ne_File, buffer: ^util.Buffer) -> bool {
	file.entries = util.rz_vector_new(size_of(Ne_Entry), nil, nil)
	if file.entries == nil {
		return false
	}
	offset := u64(file.header_offset) + u64(file.header.entry_table)
	end := offset + u64(file.header.entry_table_size)
	for offset < end {
		count, indicator: u8
		if !le_read(buffer, &offset, &count) {
			log_error("ne: failed to parse NE_segment_entry count\n", "ne")
			return false
		}
		if !le_read(buffer, &offset, &indicator) {
			log_error("ne: failed to parse NE_segment_entry segment indicator\n", "ne")
			return false
		}
		if file.entries.len + c.size_t(count) > c.size_t(max(u16)) {
			util.rz_log(
				"ne",
				#file,
				#line,
				.Warn,
				nil,
				"ne: entry table is longer than the largest ordinal, skipping the remainder\n",
			)
			break
		}
		for _ in 0 ..< count {
			entry := Ne_Entry {
				indicator = indicator,
			}
			if !read_entry(buffer, &offset, &entry) {
				log_error("ne: failed to parse NE_segment_entry segment indicator\n", "ne")
				return false
			}
			if util.rz_vector_push(file.entries, &entry) == nil {
				return false
			}
		}
	}
	return true
}

@(private = "file")
load_modules :: proc "contextless" (file: ^Ne_File, buffer: ^util.Buffer) -> bool {
	file.module_refs = util.rz_vector_new(size_of(u16), nil, nil)
	file.modules = util.rz_pvector_new(util.free)
	if file.module_refs == nil || file.modules == nil {
		return false
	}
	names := u64(file.header.import_names) + u64(file.header_offset)
	offset := u64(file.header.module_table) + u64(file.header_offset)
	for _ in 0 ..< file.header.module_count {
		reference: u16
		le_read(buffer, &offset, &reference) or_return
		if util.rz_vector_push(file.module_refs, &reference) == nil {
			return false
		}
		name_offset := names + u64(reference)
		name := ne_read_text(buffer, &name_offset) or_return
		if !append_pointer(file.modules, rawptr(name)) {
			util.free(rawptr(name))
			return false
		}
	}
	return true
}

@(private = "file")
system_name :: proc "contextless" (header: ^Ne_Header) -> cstring {
	switch header.os {
	case 1:
		return "OS/2"
	case 2:
		return "Windows"
	case 3:
		return "European MS-DOS 4.x"
	case 4:
		return "Windows 386"
	case 5:
		return "BOSS (Borland Operating System Services)"
	}
	return "Unknown"
}

@(private = "file")
load :: proc "contextless" (file: ^Ne_File, buffer: ^util.Buffer) -> bool {
	cache_read(buffer, 0x3c, &file.header_offset) or_return
	file.path = util.rz_path_new()
	file.header = cache_new(Ne_Header)
	if file.header == nil || file.path == nil {
		return false
	}
	offset := u64(file.header_offset)
	le_read_record(buffer, &offset, file.header, HEADER_SIZES[:]) or_return
	shift := file.header.alignment_shift
	if shift > 31 {
		return false
	}
	file.alignment = 1 << 9
	if shift < 16 {
		file.alignment = 1 << shift
	}
	file.os = system_name(file.header)
	loaded :=
		load_modules(file, buffer) &&
		load_segments(file, buffer) &&
		load_entries(file, buffer) &&
		load_name_tables(file, buffer) &&
		load_relocs(file, buffer) &&
		ne_load_resources(file, buffer)
	if !loaded {
		log_error("ne: failed to parse bin\n", "ne")
	}
	return loaded
}

ne_free :: proc "contextless" (file: ^Ne_File) {
	if file == nil {
		return
	}
	util.free(file.header)
	util.rz_list_free(file.resources)
	util.rz_vector_free(file.resident_names)
	util.rz_vector_free(file.non_resident_names)
	util.rz_vector_free(file.segments)
	util.rz_vector_free(file.entries)
	util.rz_vector_free(file.relocs)
	util.rz_vector_free(file.module_refs)
	util.rz_pvector_free(file.modules)
	util.rz_path_free(file.path)
	util.free(file)
}

// Returns nil on failure.
ne_new :: proc "contextless" (buffer: ^util.Buffer) -> ^Ne_File {
	file := cache_new(Ne_File)
	if file == nil || !load(file, buffer) {
		ne_free(file)
		return nil
	}
	return file
}
