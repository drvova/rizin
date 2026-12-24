// SPDX-FileCopyrightText: 2023 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	ZSTD_getFrameContentSize :: proc(source: rawptr, size: c.size_t) -> c.ulonglong ---
	ZSTD_decompress :: proc(destination: rawptr, capacity: c.size_t, source: rawptr, size: c.size_t) -> c.size_t ---
	ZSTD_isError :: proc(code: c.size_t) -> c.uint ---
}

@(private = "file")
ZSTD_CONTENTSIZE_UNKNOWN :: max(u64)
@(private = "file")
ZSTD_CONTENTSIZE_ERROR :: max(u64) - 1

// Constants of ELF, which are also used for other formats.
@(private = "file")
SHF_COMPRESSED :: 1 << 11

@(private = "file")
Compression :: enum u32 {
	Zlib = 1,
	Zstd = 2,
}

@(private = "file")
Header_32 :: struct {
	type:      u32,
	size:      u32,
	alignment: u32,
}

@(private = "file")
Header_64 :: struct {
	type:      u32,
	reserved:  u32,
	size:      u64,
	alignment: u64,
}

// "ZLIB" and the big endian size.
@(private = "file")
GNU_HEADER_SIZE :: 12

@(private = "file")
Section_Alias :: struct {
	name:       cstring,
	split:      cstring,
	// Shortened to the limit of Mach-O, nil if that is not necessary.
	mach0_name: cstring,
}

@(private = "file", rodata)
SECTION_ALIASES := [?]Section_Alias {
	{name = ".debug_str_offsets", split = ".debug_str_offsets.dwo", mach0_name = ".__DWARF.__debug_str_offs"},
	{name = ".debug_str", split = ".debug_str.dwo"},
	{name = ".debug_addr", split = ".debug_addr.dwo"},
	{name = ".debug_line_str", split = ".debug_line_str.dwo"},
	{name = ".debug_aranges", split = ".debug_aranges.dwo"},
	{name = ".debug_loclists", split = ".debug_loclists.dwo"},
	{name = ".debug_loc", split = ".debug_loc.dwo"},
	{name = ".debug_rnglists", split = ".debug_rnglists.dwo"},
	{name = ".debug_ranges", split = ".debug_ranges.dwo"},
	{name = ".debug_abbrev", split = ".debug_abbrev.dwo"},
	{name = ".debug_info", split = ".debug_info.dwo"},
	{name = ".debug_line", split = ".debug_line.dwo"},
}

// Returns the first section whose name ends with the name without its dot, or
// with one of its aliases.
dwarf_section_by_name :: proc "contextless" (file: ^Bin_File, name: cstring) -> ^Bin_Section {
	if !util.precondition(file != nil && name != nil) {
		return nil
	}
	object := file.o
	if object == nil || object.sections == nil || util.str_is_empty(name) {
		return nil
	}
	sections := elements(object.sections, Bin_Section)
	suffix := cstring(([^]u8)(name)[1:])
	for section in sections {
		if section.name != nil && util.rz_str_endswith(section.name, suffix) {
			return section
		}
	}
	for &alias in SECTION_ALIASES {
		if util.strcmp(name, alias.name) != 0 {
			continue
		}
		for section in sections {
			if section.name == nil {
				continue
			}
			if util.rz_str_endswith(section.name, alias.split) ||
			   alias.mach0_name != nil && util.rz_str_endswith(section.name, alias.mach0_name) {
				return section
			}
		}
	}
	return nil
}

// The COFF files of the TMS320C55x have DWARF as big endian words of 16 bits,
// even if their headers are little endian.
@(private = "file")
is_big_endian :: proc "contextless" (file: ^Bin_File) -> bool {
	if file.o == nil || file.o.info == nil {
		return false
	}
	info := file.o.info
	return info.arch != nil && util.strcmp(info.arch, "tms320") == 0 || bool(info.big_endian)
}

// If ok is false, the caller does not have to log the error.
@(private = "file")
decompress :: proc "contextless" (type: u32, source: []u8) -> (data: [^]u8, length: u64, ok: bool) {
	#partial switch Compression(type) {
	case .Zlib:
		size: c.int
		data = util.rz_inflate(raw_data(source), c.int(len(source)), nil, &size)
		return data, u64(size), true
	case .Zstd:
		length = u64(ZSTD_getFrameContentSize(raw_data(source), c.size_t(len(source))))
		switch length {
		case ZSTD_CONTENTSIZE_UNKNOWN:
			log_error("ZSTD_CONTENTSIZE_UNKNOWN\n", #procedure)
			return nil, 0, false
		case ZSTD_CONTENTSIZE_ERROR:
			log_error("ZSTD_CONTENTSIZE_ERROR\n", #procedure)
			return nil, 0, false
		}
		data = ([^]u8)(util.malloc(c.size_t(length)))
		if data == nil {
			return nil, 0, false
		}
		code := ZSTD_decompress(data, c.size_t(length), raw_data(source), c.size_t(len(source)))
		if ZSTD_isError(code) != 0 {
			util.free(data)
			return nil, 0, false
		}
		return data, length, true
	}
	util.rz_log(#procedure, #file, #line, .Warn, nil, "Unsupported compression type: %d\n", type)
	return nil, 0, true
}

// Returns a new reader for the content of the section, which is decompressed if
// necessary. The caller releases it with reader_free().
dwarf_section_reader :: proc "contextless" (file: ^Bin_File, section: ^Bin_Section) -> ^Endian_Reader {
	if !util.precondition(file != nil && section != nil) {
		return nil
	}
	file_size := u64(file.size)
	if section.paddr >= file_size {
		return nil
	}
	length := min(section.size, file_size - section.paddr)
	big_endian := is_big_endian(file)

	data := ([^]u8)(util.malloc(c.size_t(length)))
	if data == nil || u64(util.rz_buf_read_at(file.buf, section.paddr, data, length)) != length {
		util.free(data)
		return nil
	}
	is_gnu := bool(util.rz_str_startswith(section.name, ".zdebug"))
	if section.flags & SHF_COMPRESSED == 0 && !is_gnu {
		reader := reader_new(data, length, big_endian, true)
		if reader == nil {
			util.free(data)
		}
		return reader
	}
	defer util.free(data)

	is_64bit := file.o != nil && file.o.info != nil && file.o.info.bits == 64
	header_size: u64 = GNU_HEADER_SIZE if is_gnu else size_of(Header_64) if is_64bit else size_of(Header_32)
	if length < header_size {
		log_error("corrupted compressed section header\n", #procedure)
		return nil
	}
	type := u32(Compression.Zlib)
	if !is_gnu {
		type = intrinsics.unaligned_load((^u32)(data))
		if big_endian != (ODIN_ENDIAN == .Big) {
			type = intrinsics.byte_swap(type)
		}
	}
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Verbose,
		nil,
		"Section %s is compressed, type %d%s\n",
		section.name,
		type,
		cstring(" (GNU)") if is_gnu else cstring(""),
	)
	content, content_length, ok := decompress(type, data[header_size:length])
	if !ok {
		return nil
	}
	if content == nil || content_length == 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "section [%s] uncompress failed\n", section.name)
		util.free(content)
		return nil
	}
	reader := reader_new(content, content_length, big_endian, true)
	if reader == nil {
		util.free(content)
	}
	return reader
}

// The values are copied, because a reader can outlive the file.
@(private = "file")
add_relocations :: proc "contextless" (file: ^Bin_File, section: ^Bin_Section, relocations: ^util.HtUP) {
	storage := file.o.relocs
	if storage == nil {
		return
	}
	for reloc in storage.relocs[:storage.relocs_count] {
		if reloc.section_vaddr != section.vaddr {
			continue
		}
		addend := (^i64)(util.malloc(size_of(i64)))
		if addend == nil {
			return
		}
		addend^ = reloc.addend
		// The first relocation of an offset wins.
		if !util.ht_up_insert(relocations, reloc.vaddr - section.vaddr, addend) {
			util.free(addend)
		}
	}
}

// Returns a new reader for the section with the name, which applies the
// relocations of the file, or nil if there is no such section.
dwarf_reader_from_file :: proc "contextless" (file: ^Bin_File, name: cstring) -> ^Endian_Reader {
	if !util.precondition(file != nil && name != nil) {
		return nil
	}
	section := dwarf_section_by_name(file, name)
	if section == nil {
		return nil
	}
	reader := dwarf_section_reader(file, section)
	if reader == nil {
		return nil
	}
	reader.relocations = util.ht_up_new(nil, util.free)
	if reader.relocations == nil {
		reader_free(reader)
		return nil
	}
	add_relocations(file, section, reader.relocations)
	return reader
}
