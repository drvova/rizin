// SPDX-FileCopyrightText: 2025-2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2025-2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// Mirrors ECOFF_F_FLAGS_*.
ECOFF_FLAG_RELOCS_STRIPPED :: 0x0001
ECOFF_FLAG_LINES_STRIPPED :: 0x0004
ECOFF_FLAG_LOCAL_SYMBOLS_STRIPPED :: 0x0008

Ecoff_Machine :: struct {
	magic:       u16,
	is_64:       bool,
	big_endian:  bool,
	bits:        u8,
	name:        cstring,
	// With the magic number.
	description: cstring,
	arch:        cstring,
	// Can be nil.
	cpu:         cstring,
}

@(rodata, private = "file")
machines := [?]Ecoff_Machine {
	{0x0180, false, false, 32, "MIPS I", "MIPS1 (0x0180)", "mips", "mips1"},
	{0x0162, false, false, 32, "MIPS I LE", "MIPS1 little endian (0x0162)", "mips", "mips1"},
	{0x0160, false, true, 32, "MIPS I BE", "MIPS1 big endian (0x0160)", "mips", "mips1"},
	{0x0166, false, false, 32, "MIPS II EL", "MIPS2 little endian (0x0166)", "mips", "mips2"},
	{0x0163, false, true, 32, "MIPS II BE", "MIPS2 big endian (0x0163)", "mips", "mips2"},
	{0x0142, false, false, 32, "MIPS III EL", "MIPS3 little endian (0x0142)", "mips", "mips3"},
	{0x0140, false, true, 32, "MIPS III BE", "MIPS3 big endian (0x0140)", "mips", "mips3"},
	{0x0185, true, false, 32, "Alpha", "ALPHA (0x0185)", "alpha", nil},
	{0x0183, true, false, 64, "Alpha BSD", "ALPHA (0x0183)", "alpha", nil},
}

// An opened file.
Ecoff_Object :: struct {
	machine:         ^Ecoff_Machine,
	header:          Ecoff_Header,
	optional_header: Ecoff_Optional_Header,
	format:          Ecoff_Format,
	symbolic_header: Ecoff_Symbolic_Header,
	sections:        util.Vector, // Ecoff_Section
	files:           util.Vector, // Ecoff_File
	procedures:      util.Vector, // Ecoff_Procedure
	symbols:         util.Vector, // Ecoff_Symbol
	externals:       util.Vector, // Ecoff_Symbol
	old_symbols:     util.Vector, // Ecoff_Old_Symbol
}

// A symbol of the old format, which is that of COFF.
Ecoff_Old_Symbol :: struct {
	using symbol: Coff_Symbol,
	// Owned, never nil.
	text:         cstring,
}

// Finds the machine of the file, or returns nil.
ecoff_find_machine :: proc "contextless" (buffer: ^util.Buffer) -> ^Ecoff_Machine {
	magic: u16
	if !buffer_read(buffer, 0, &magic) {
		return nil
	}
	swapped := intrinsics.byte_swap(magic)
	for &machine in machines {
		if machine.magic == (swapped if machine.big_endian else magic) {
			return &machine
		}
	}
	return nil
}

@(private = "file")
log_failure :: #force_no_inline proc "contextless" (format: cstring, is_64: bool) {
	util.rz_log("ecoff_parse_from_buffer", #file, #line, .Error, nil, format, c.int(64 if is_64 else 32))
}

// Returns the name of a section or a symbol of the old format, or nil if it is
// outside of the file. If the first 4 bytes are 0, it is an offset after the old
// symbols. Files with other symbols do not have such names.
@(private = "file")
new_name :: proc "contextless" (object: ^Ecoff_Object, buffer: ^util.Buffer, name: ^[8]u8) -> cstring {
	MAX_LENGTH :: 255
	parts := transmute([2]u32)name^
	if parts[0] != 0 {
		return util.rz_str_ndup(raw_data(name[:]), len(name))
	}
	if object.format != .None {
		return nil
	}
	header := &object.header
	strings := u64(header.symbols_offset) + u64(i64(header.symbol_count) * COFF_SYMBOL_SIZE)
	offset := strings + u64(pe_byte_order(parts[1], object.machine.big_endian))
	text: [MAX_LENGTH + 1]u8
	if util.rz_buf_read_at(buffer, offset, raw_data(text[:]), MAX_LENGTH) < 1 {
		return nil
	}
	return util.rz_str_dup(cstring(raw_data(text[:])))
}

@(private = "file")
new_unknown_name :: proc "contextless" (offset: u64) -> cstring {
	return util.rz_str_newf("unknown_%llx", offset)
}

@(private = "file")
read_optional_header :: proc "contextless" (object: ^Ecoff_Object, reader: ^Ecoff_Reader) -> bool {
	size := object.header.optional_size
	if size == 0 {
		log_failure("ecoff: f_opthdr in ecoff%d header is 0\n", reader.is_64)
		return false
	}
	start := reader.offset
	members := ecoff_optional_members_alpha[:] if reader.is_64 else ecoff_optional_members_mips[:]
	ecoff_read(reader, &object.optional_header, members) or_return
	// The sections start after the size in the header.
	reader.offset = start + u64(size)
	return true
}

@(private = "file")
read_sections :: proc "contextless" (object: ^Ecoff_Object, reader: ^Ecoff_Reader) -> bool {
	for _ in 0 ..< object.header.section_count {
		start := reader.offset
		section: Ecoff_Section
		name: [8]u8
		buffer_read(reader.buffer, start, &name) or_return
		reader.offset += size_of(name)
		ecoff_read(reader, &section, ecoff_section_members[:]) or_return
		section.name = new_name(object, reader.buffer, &name)
		if section.name == nil {
			section.name = new_unknown_name(start)
		}
		util.rz_vector_push(&object.sections, &section)
	}
	return true
}

// Reads the symbols of the old format. The auxiliary entries after a symbol have
// the same size.
@(private = "file")
read_old_symbols :: proc "contextless" (object: ^Ecoff_Object, buffer: ^util.Buffer) -> bool {
	count := i64(object.header.symbol_count)
	if count < 0 {
		return false
	}
	source := Mach0_Source{buffer, object.machine.big_endian}
	offset := u64(object.header.symbols_offset)
	size := util.rz_buf_size(buffer)
	for i: i64 = 0; i < count; {
		if offset >= size {
			return false
		}
		start := offset
		symbol: Ecoff_Old_Symbol
		coff_read_symbol(source, &offset, &symbol.symbol) or_return
		symbol.text = new_name(object, buffer, &symbol.name)
		if symbol.text == nil {
			symbol.text = new_unknown_name(start)
		}
		util.rz_vector_push(&object.old_symbols, &symbol)
		offset += u64(symbol.aux_count) * COFF_SYMBOL_SIZE
		i += 1 + i64(symbol.aux_count)
	}
	return true
}

// Fails if a record is outside of the file. Some buffers can also be read there.
@(private = "file")
read_records :: proc "contextless" (
	reader: Ecoff_Reader,
	offset: u64,
	count: i32,
	records: ^util.Vector,
	$T: typeid,
	members, more_members: []Ecoff_Member,
) -> bool {
	reader := reader
	reader.offset = offset
	size := util.rz_buf_size(reader.buffer)
	for _ in 0 ..< max(count, 0) {
		if reader.offset >= size {
			return false
		}
		record: T
		ecoff_read(&reader, &record, members) or_return
		if len(more_members) != 0 {
			ecoff_read(&reader, &record, more_members) or_return
		}
		if util.rz_vector_push(records, &record) == nil {
			return false
		}
	}
	return true
}

ecoff_procedure_members :: #force_inline proc "contextless" (format: Ecoff_Format) -> []Ecoff_Member {
	return ecoff_procedure_members_alpha[:] if format == .Alpha else ecoff_procedure_members_mips[:]
}

ecoff_file_members :: #force_inline proc "contextless" (format: Ecoff_Format) -> []Ecoff_Member {
	return ecoff_file_members_alpha[:] if format == .Alpha else ecoff_file_members_mips[:]
}

// Returns the name of a symbol of the file, or nil if it has none.
@(private = "file")
new_symbol_name :: proc "contextless" (
	object: ^Ecoff_Object,
	buffer: ^util.Buffer,
	file: ^Ecoff_File,
	symbol: ^Ecoff_Symbol,
) -> cstring {
	MAX_LENGTH :: 511
	if symbol.name_offset < 1 {
		return nil
	}
	strings := object.symbolic_header.strings
	end := strings + u64(i64(object.symbolic_header.strings_size))
	offset := strings + u64(i64(file.strings_base) + i64(symbol.name_offset))
	if offset >= end {
		return nil
	}
	text: [MAX_LENGTH + 1]u8
	if util.rz_buf_read_at(buffer, offset, raw_data(text[:]), min(end - offset, len(text))) < 1 {
		return nil
	}
	text[MAX_LENGTH] = 0
	return util.rz_str_dup(cstring(raw_data(text[:]))) if text[0] != 0 else nil
}

@(private = "file")
set_symbol_names :: proc "contextless" (object: ^Ecoff_Object, buffer: ^util.Buffer) {
	symbols := vector_elements(&object.symbols, Ecoff_Symbol)
	for &file in vector_elements(&object.files, Ecoff_File) {
		if file.symbol_count < 1 || file.symbols_base < 0 || file.strings_base < 0 {
			continue
		}
		first := int(file.symbols_base)
		for i in first ..< min(first + int(file.symbol_count), len(symbols)) {
			symbol := &symbols[i]
			if symbol.name != nil {
				// Files do not share symbols.
				break
			}
			symbol.name = new_symbol_name(object, buffer, &file, symbol)
			if symbol.name == nil {
				symbol.name = util.rz_str_newf("no_name_%llu", u64(i))
			}
		}
	}
}

@(private = "file")
read_symbols :: proc "contextless" (object: ^Ecoff_Object, reader: Ecoff_Reader) -> bool {
	MAGIC_MIPS :: 0x7009
	MAGIC_ALPHA :: 0x1992
	if object.header.symbols_offset <= 0 {
		// Without an offset, there are no symbols.
		return object.header.symbols_offset == 0
	}
	reader := reader
	reader.offset = u64(object.header.symbols_offset)
	header := &object.symbolic_header
	ecoff_read(&reader, header, ecoff_symbolic_members[:]) or_return
	switch header.magic {
	case MAGIC_ALPHA:
		ecoff_read(&reader, header, ecoff_symbolic_members_alpha[:]) or_return
		object.format = .Alpha
	case MAGIC_MIPS:
		ecoff_read(&reader, header, ecoff_symbolic_members_mips[:]) or_return
		object.format = .Mips
	case:
		return !reader.is_64 && read_old_symbols(object, reader.buffer)
	}
	read_records(
		reader,
		header.symbols,
		header.symbol_count,
		&object.symbols,
		Ecoff_Symbol,
		ecoff_symbol_members[:],
		nil,
	) or_return
	read_records(
		reader,
		header.externals,
		header.external_count,
		&object.externals,
		Ecoff_Symbol,
		ecoff_symbol_members[:],
		ecoff_external_members[:],
	) or_return
	read_records(
		reader,
		header.files,
		header.file_count,
		&object.files,
		Ecoff_File,
		ecoff_file_members(object.format),
		nil,
	) or_return
	read_records(
		reader,
		header.procedures,
		header.procedure_count,
		&object.procedures,
		Ecoff_Procedure,
		ecoff_procedure_members(object.format),
		nil,
	) or_return
	set_symbol_names(object, reader.buffer)
	return true
}

@(private = "file")
read_object :: proc "contextless" (object: ^Ecoff_Object, buffer: ^util.Buffer) -> bool {
	is_64 := object.machine.is_64
	reader := Ecoff_Reader {
		buffer     = buffer,
		is_64      = is_64,
		big_endian = object.machine.big_endian,
	}
	if !ecoff_read(&reader, &object.header, ecoff_header_members[:]) {
		log_failure("ecoff: failed to read ecoff%d header\n", is_64)
		return false
	}
	if !read_optional_header(object, &reader) {
		log_failure("ecoff: failed to read ecoff%d aouthdr\n", is_64)
		return false
	}
	// The names of the sections depend on the format of the symbols.
	if !read_symbols(object, reader) {
		log_failure("ecoff: failed to parse ecoff%d symbols\n", is_64)
		return false
	}
	if !read_sections(object, &reader) {
		log_failure("ecoff: failed to read ecoff%d section table\n", is_64)
		return false
	}
	return true
}

// Returns nil if the file is malformed.
ecoff_new :: proc "contextless" (buffer: ^util.Buffer) -> ^Ecoff_Object {
	machine := ecoff_find_machine(buffer)
	if machine == nil {
		log_error("ecoff: is not an ecoff file\n", "ecoff_parse_from_buffer")
		return nil
	}
	object := (^Ecoff_Object)(util.calloc(1, size_of(Ecoff_Object)))
	if object == nil {
		return nil
	}
	object.machine = machine
	util.rz_vector_init(&object.sections, size_of(Ecoff_Section), nil, nil)
	util.rz_vector_init(&object.files, size_of(Ecoff_File), nil, nil)
	util.rz_vector_init(&object.procedures, size_of(Ecoff_Procedure), nil, nil)
	util.rz_vector_init(&object.symbols, size_of(Ecoff_Symbol), nil, nil)
	util.rz_vector_init(&object.externals, size_of(Ecoff_Symbol), nil, nil)
	util.rz_vector_init(&object.old_symbols, size_of(Ecoff_Old_Symbol), nil, nil)
	if !read_object(object, buffer) {
		ecoff_free(object)
		return nil
	}
	return object
}

ecoff_free :: proc "contextless" (object: ^Ecoff_Object) {
	if object == nil {
		return
	}
	for &section in vector_elements(&object.sections, Ecoff_Section) {
		util.free(rawptr(section.name))
	}
	for &symbol in vector_elements(&object.symbols, Ecoff_Symbol) {
		util.free(rawptr(symbol.name))
	}
	for &symbol in vector_elements(&object.old_symbols, Ecoff_Old_Symbol) {
		util.free(rawptr(symbol.text))
	}
	util.rz_vector_fini(&object.sections)
	util.rz_vector_fini(&object.files)
	util.rz_vector_fini(&object.procedures)
	util.rz_vector_fini(&object.symbols)
	util.rz_vector_fini(&object.externals)
	util.rz_vector_fini(&object.old_symbols)
	util.free(object)
}
