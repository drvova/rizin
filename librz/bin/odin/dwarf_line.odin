// SPDX-FileCopyrightText: 2012-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2012-2018 Fedor Sakharov <fedor.sakharov@gmail.com>
// SPDX-FileCopyrightText: 2023 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_bin_source_line_info_builder_init :: proc(builder: ^Bin_Source_Line_Info_Builder) ---
	rz_bin_source_line_info_builder_push_sample :: proc(builder: ^Bin_Source_Line_Info_Builder, address: u64, line, column: u32, file: cstring) ---
	rz_bin_source_line_info_builder_build_and_fini :: proc(builder: ^Bin_Source_Line_Info_Builder) -> ^Bin_Source_Line_Info ---
	rz_bin_source_line_info_free :: proc(info: ^Bin_Source_Line_Info) ---
}

// The registers of the state machine which have an effect on the samples.
@(private = "file")
Registers :: struct {
	address: u64,
	file:    u64,
	line:    u64,
	column:  u64,
}

@(private = "file")
INITIAL_REGISTERS :: Registers {
	file = 1,
	line = 1,
}

@(private = "file")
Line_Parser :: struct {
	reader:  ^Endian_Reader,
	dw:      ^Dwarf,
	builder: Bin_Source_Line_Info_Builder,
}

@(private = "file")
release_unit :: proc "c" (value: rawptr) {
	unit := (^Dwarf_Line_Unit)(value)
	if unit == nil {
		return
	}
	header := &unit.hdr
	util.rz_vector_fini(&header.file_name_entry_formats)
	util.rz_vector_fini(&header.file_names)
	util.rz_vector_fini(&header.directory_entry_formats)
	util.rz_pvector_fini(&header.directories)
	util.rz_vector_fini(&unit.ops)
	util.free(unit)
}

// Exactly one of the formats has to be a path.
@(private = "file")
read_entry_formats :: proc "contextless" (
	reader: ^Endian_Reader,
	formats: ^util.Vector,
	unit_offset: u64,
) -> (
	ok: bool,
) {
	count := reader_read(reader, u8) or_return
	util.rz_vector_reserve(formats, c.size_t(count))
	path_count := 0
	for _ in 0 ..< count {
		format: Dwarf_File_Entry_Format
		format.content_type = Dwarf_Line_Content_Type(u32(reader_read_unsigned(reader) or_return))
		format.form = Dwarf_Form(u32(reader_read_unsigned(reader) or_return))
		if u32(format.form) > u32(max(u16)) {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"invalid file entry format form %x\n",
				format.form,
			)
			return false
		}
		if format.content_type == .Path {
			path_count += 1
		}
		util.rz_vector_push(formats, &format)
	}
	if path_count != 1 {
		when BUILD_DEBUG {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Debug,
				nil,
				"Missing file entry format path <.debug_line+0x%llx>\n",
				unit_offset,
			)
		}
		return false
	}
	return true
}

@(private = "file")
read_directory_v5 :: proc "contextless" (parser: ^Line_Parser, header: ^Dwarf_Line_Header) -> (name: cstring) {
	for format in vector_elements(&header.directory_entry_formats, Dwarf_File_Entry_Format) {
		attribute := Dwarf_Attribute {
			form = format.form,
		}
		if !dwarf_read_attribute_value(parser.reader, format.form, header.encoding, 0, 0, &attribute.value) {
			return nil
		}
		if format.content_type == .Path {
			name = rz_bin_dwarf_attr_string(&attribute, parser.dw, max(u64))
		}
	}
	return name
}

@(private = "file")
read_file_v5 :: proc "contextless" (
	parser: ^Line_Parser,
	header: ^Dwarf_Line_Header,
	entry: ^Dwarf_File_Entry,
) -> bool {
	reader := parser.reader
	for format in vector_elements(&header.file_name_entry_formats, Dwarf_File_Entry_Format) {
		attribute := Dwarf_Attribute {
			form = format.form,
		}
		value := &attribute.value
		if !dwarf_read_attribute_value(reader, format.form, header.encoding, 0, 0, value) {
			return false
		}
		#partial switch format.content_type {
		case .Path:
			entry.path_name = rz_bin_dwarf_attr_string(&attribute, parser.dw, max(u64))
		case .Directory_Index:
			entry.directory_index = value.unsigned
		case .Timestamp:
			entry.timestamp = value.unsigned
		case .Size:
			entry.size = value.unsigned
		case .MD5:
			if format.form == .Data16 {
				// The digest is not a number, its bytes have the same order in every file.
				digest := reader.data[reader.offset - size_of(entry.md5):]
				copy(entry.md5[:], digest[:size_of(entry.md5)])
			}
		}
	}
	return true
}

// An entry with an empty name ends the list.
@(private = "file")
read_file_v4 :: proc "contextless" (reader: ^Endian_Reader, entry: ^Dwarf_File_Entry) -> (ok: bool) {
	entry.path_name = reader_read_string(reader) or_return
	if util.str_is_empty(entry.path_name) {
		return false
	}
	entry.directory_index = reader_read_unsigned(reader) or_return
	entry.timestamp = reader_read_unsigned(reader) or_return
	entry.size = reader_read_unsigned(reader) or_return
	return true
}

@(private = "file")
read_tables_v5 :: proc "contextless" (parser: ^Line_Parser, header: ^Dwarf_Line_Header) -> (ok: bool) {
	reader := parser.reader
	read_entry_formats(reader, &header.directory_entry_formats, header.offset) or_return
	directory_count := reader_read_unsigned(reader) or_return
	for _ in 0 ..< directory_count {
		directory := read_directory_v5(parser, header)
		if directory == nil {
			break
		}
		dwarf_push_pointer(&header.directories, rawptr(directory))
	}

	read_entry_formats(reader, &header.file_name_entry_formats, header.offset) or_return
	file_count := reader_read_unsigned(reader) or_return
	for _ in 0 ..< file_count {
		entry: Dwarf_File_Entry
		offset := reader.offset
		// The size of the section does not limit the number of entries without data.
		if !read_file_v5(parser, header, &entry) || reader.offset == offset {
			break
		}
		util.rz_vector_push(&header.file_names, &entry)
	}
	return true
}

@(private = "file")
read_tables_v4 :: proc "contextless" (parser: ^Line_Parser, header: ^Dwarf_Line_Header) {
	for {
		directory, ok := reader_read_string(parser.reader)
		if !ok || util.str_is_empty(directory) {
			break
		}
		dwarf_push_pointer(&header.directories, rawptr(directory))
	}
	for {
		entry: Dwarf_File_Entry
		if !read_file_v4(parser.reader, &entry) {
			break
		}
		util.rz_vector_push(&header.file_names, &entry)
	}
}

// Only headers since DWARF 5 have an address size.
@(private = "file")
read_header :: proc "contextless" (
	parser: ^Line_Parser,
	header: ^Dwarf_Line_Header,
	address_size: u8,
) -> (
	ok: bool,
) {
	reader := parser.reader
	header.offset = reader.offset
	length, is_64bit := reader_read_initial_length(reader) or_return
	header.unit_length = length
	header.encoding.is_64bit = c.bool(is_64bit)
	header.encoding.version = reader_read(reader, u16) or_return
	version := header.encoding.version
	if version < 2 || version > 5 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Verbose,
			nil,
			"DWARF line hdr version %d is not supported\n",
			c.int(version),
		)
		return false
	}
	if version == 5 {
		header.encoding.address_size = reader_read(reader, u8) or_return
		header.segment_selector_size = reader_read(reader, u8) or_return
		if header.segment_selector_size != 0 {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"DWARF line hdr segment selector size %d is not supported\n",
				c.int(header.segment_selector_size),
			)
			return false
		}
	} else {
		header.encoding.address_size = address_size
	}

	header.header_length = reader_read_offset(reader, is_64bit) or_return
	header.min_inst_len = reader_read(reader, u8) or_return
	if header.min_inst_len == 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Verbose,
			nil,
			"DWARF line hdr min inst len %d is not supported\n",
			c.int(0),
		)
		return false
	}
	header.max_ops_per_inst = 1
	if version >= 4 {
		header.max_ops_per_inst = reader_read(reader, u8) or_return
	}
	if header.max_ops_per_inst == 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Verbose,
			nil,
			"DWARF line hdr max ops per inst %d is not supported\n",
			c.int(0),
		)
		return false
	}
	header.default_is_stmt = reader_read(reader, u8) or_return
	header.line_base = i32(i8(reader_read(reader, u8) or_return))
	header.line_range = reader_read(reader, u8) or_return
	if header.line_range == 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"DWARF line hdr line range %d is not supported\n",
			c.int(0),
		)
		return false
	}
	header.opcode_base = reader_read(reader, u8) or_return
	if header.opcode_base == 0 {
		log_error("DWARF line hdr opcode base 0 is not supported\n", #procedure)
		return false
	}
	if header.opcode_base > 1 {
		header.std_opcode_lengths = reader_take(reader, u64(header.opcode_base) - 1) or_return
	}
	if version == 5 {
		return read_tables_v5(parser, header)
	}
	read_tables_v4(parser, header)
	return true
}

// Returns the new path of the file which the caller frees, or nil. The index
// starts at 0 for all versions.
@(private = "file")
full_file_path :: proc "contextless" (dw: ^Dwarf, header: ^Dwarf_Line_Header, index: u64) -> cstring {
	files := vector_elements(&header.file_names, Dwarf_File_Entry)
	if index >= u64(len(files)) {
		return nil
	}
	file := &files[index]
	if file.path_name == nil {
		return nil
	}
	compilation_directory: cstring
	if dw != nil && dw.info != nil {
		compilation_directory = cstring(util.ht_up_find(dw.info.comp_dir_by_offset, header.offset, nil))
	}
	// Before DWARF 5, 0 is the directory of the compilation.
	directory_index := file.directory_index - 1 if header.encoding.version < 5 else file.directory_index
	directories := util.pointers(&header.directories)
	directory := cstring(directories[directory_index]) if directory_index < u64(len(directories)) else nil

	// The separator depends on the target, but it is not known to be a
	// backslash in any file, not even in those of MinGW.
	switch {
	case compilation_directory != nil && directory != nil:
		if ([^]u8)(directory)[0] == '/' {
			return util.rz_str_newf("%s/%s", directory, file.path_name)
		}
		return util.rz_str_newf("%s/%s/%s", compilation_directory, directory, file.path_name)
	case compilation_directory != nil:
		return util.rz_str_newf("%s/%s", compilation_directory, file.path_name)
	case directory != nil:
		return util.rz_str_newf("%s/%s", directory, file.path_name)
	}
	return cstring(util.rz_str_dup(file.path_name))
}

// Returns the new path of the file which the caller frees, or nil if there is
// no file with the index. It starts at 0 for all versions.
@(export)
rz_bin_dwarf_file_path :: proc "c" (dw: ^Dwarf, unit: ^Dwarf_Line_Unit, index: u64) -> cstring {
	if !util.precondition(dw != nil && unit != nil) {
		return nil
	}
	return full_file_path(dw, &unit.hdr, index)
}

// How much the special opcode adds to the address.
@(private = "file")
special_address_advance :: #force_inline proc "contextless" (header: ^Dwarf_Line_Header, opcode: u8) -> u64 {
	if header.line_range == 0 {
		return 0
	}
	advance := u64((opcode - header.opcode_base) / header.line_range)
	if header.max_ops_per_inst != 1 {
		advance /= u64(header.max_ops_per_inst)
	}
	return advance * u64(header.min_inst_len)
}

// How much the special opcode adds to the line.
@(private = "file")
special_line_advance :: #force_inline proc "contextless" (header: ^Dwarf_Line_Header, opcode: u8) -> i64 {
	if header.line_range == 0 {
		return 0
	}
	return i64(header.line_base) + i64((opcode - header.opcode_base) % header.line_range)
}

@(private = "file")
read_extended_op :: proc "contextless" (
	reader: ^Endian_Reader,
	header: ^Dwarf_Line_Header,
	op: ^Dwarf_Line_Op,
) -> (
	ok: bool,
) {
	// It includes the opcode.
	length := reader_read_unsigned(reader) or_return
	if length == 0 {
		return false
	}
	rest := reader_split(reader, length) or_return
	op.ext_opcode = Dwarf_Line_Extended_Op(reader_read(&rest, u8) or_return)
	op.type = .Extended
	#partial switch op.ext_opcode {
	case .Set_Address:
		op.args.set_address = reader_read_address(&rest, header.encoding.address_size) or_return
	case .Define_File:
		if header.encoding.version > 4 {
			op.type = .Extended_Unknown
		} else {
			read_file_v4(&rest, &op.args.define_file) or_return
		}
	case .Set_Discriminator:
		op.args.set_discriminator = reader_read_unsigned(&rest) or_return
	}
	return true
}

@(private = "file")
read_standard_op :: proc "contextless" (
	reader: ^Endian_Reader,
	header: ^Dwarf_Line_Header,
	op: ^Dwarf_Line_Op,
) -> (
	ok: bool,
) {
	op.type = .Standard
	switch op.opcode {
	case .Advance_Pc:
		op.args.advance_pc = reader_read_unsigned(reader) or_return
	case .Advance_Line:
		op.args.advance_line = reader_read_signed(reader) or_return
	case .Set_File:
		op.args.set_file = reader_read_unsigned(reader) or_return
	case .Set_Column:
		op.args.set_column = reader_read_unsigned(reader) or_return
	case .Fixed_Advance_Pc:
		op.args.fixed_advance_pc = u64(reader_read(reader, u16) or_return)
	case .Set_Isa:
		op.args.set_isa = reader_read_unsigned(reader) or_return
	case .Copy, .Negate_Stmt, .Set_Basic_Block, .Const_Add_Pc, .Set_Prologue_End, .Set_Epilogue_Begin:
	case:
		// An opcode below opcode_base, therefore it has a length.
		for _ in 0 ..< header.std_opcode_lengths[u32(op.opcode) - 1] {
			value, has_value := reader_read_unsigned(reader)
			if !has_value {
				break
			}
			op.args.advance_pc = value
		}
	}
	return true
}

@(private = "file")
read_op :: proc "contextless" (
	reader: ^Endian_Reader,
	header: ^Dwarf_Line_Header,
	op: ^Dwarf_Line_Op,
) -> (
	ok: bool,
) {
	op.offset = reader.offset
	opcode := reader_read(reader, u8) or_return
	op.opcode = Dwarf_Line_Standard_Op(opcode)
	switch {
	case opcode == 0:
		return read_extended_op(reader, header, op)
	case opcode >= header.opcode_base:
		op.type = .Special
		return true
	}
	return read_standard_op(reader, header, op)
}

// Reads the operations until the end of the unit or a malformed one, and moves
// the reader to the end.
@(private = "file")
read_ops :: proc "contextless" (reader: ^Endian_Reader, unit: ^Dwarf_Line_Unit) {
	header := &unit.hdr
	begin := header.offset + (12 if header.encoding.is_64bit else 4)
	end := begin + min(header.unit_length, reader.length - begin)
	for reader.offset < end {
		op: Dwarf_Line_Op
		if !read_op(reader, header, &op) {
			break
		}
		util.rz_vector_push(&unit.ops, &op)
	}
	reader.offset = max(reader.offset, end)
}

// Returns the path of the file with the index of the register, or nil. paths
// has the known ones and owns them. It is nil if there was no memory for it.
@(private = "file")
cached_file_path :: proc "contextless" (
	parser: ^Line_Parser,
	header: ^Dwarf_Line_Header,
	paths: ^util.Pointer_Vector,
	file: u64,
) -> cstring {
	index := file - 1 if header.encoding.version <= 4 else file
	files := vector_elements(&header.file_names, Dwarf_File_Entry)
	if index >= u64(len(files)) {
		return nil
	}
	if paths == nil || index >= u64(paths.v.len) {
		return files[index].path_name
	}
	path := &util.pointers(paths)[index]
	if path^ == nil {
		path^ = rawptr(full_file_path(parser.dw, header, index))
	}
	return cstring(path^)
}

// Runs the operations and adds the lines to the builder. An unknown one ends
// the program.
@(private = "file")
run_ops :: proc "contextless" (parser: ^Line_Parser, unit: ^Dwarf_Line_Unit) {
	header := &unit.hdr
	paths := util.rz_pvector_new_with_len(util.free, header.file_names.len)
	defer util.rz_pvector_free(paths)
	registers := INITIAL_REGISTERS

	for &op in vector_elements(&unit.ops, Dwarf_Line_Op) {
		has_sample := false
		switch op.type {
		case .Special:
			opcode := u8(op.opcode)
			registers.address += special_address_advance(header, opcode)
			registers.line += u64(special_line_advance(header, opcode))
			has_sample = true
		case .Standard:
			switch op.opcode {
			case .Copy:
				has_sample = true
			case .Advance_Pc:
				registers.address += op.args.advance_pc * u64(header.min_inst_len)
			case .Advance_Line:
				registers.line += u64(op.args.advance_line)
			case .Set_File:
				registers.file = op.args.set_file
			case .Set_Column:
				registers.column = op.args.set_column
			case .Const_Add_Pc:
				registers.address += special_address_advance(header, 255)
			case .Fixed_Advance_Pc:
				registers.address += op.args.fixed_advance_pc
			case .Negate_Stmt, .Set_Basic_Block, .Set_Prologue_End, .Set_Epilogue_Begin, .Set_Isa:
			case:
				return
			}
		case .Extended:
			#partial switch op.ext_opcode {
			case .End_Sequence:
				rz_bin_source_line_info_builder_push_sample(&parser.builder, registers.address, 0, 0, nil)
				registers = INITIAL_REGISTERS
			case .Set_Address:
				registers.address = op.args.set_address
			case .Define_File:
				util.rz_vector_push(&header.file_names, &op.args.define_file)
				if paths != nil {
					dwarf_push_pointer(paths, nil)
				}
			case .Set_Discriminator:
			case:
				return
			}
		case .Extended_Unknown:
			return
		}
		if has_sample {
			rz_bin_source_line_info_builder_push_sample(
				&parser.builder,
				registers.address,
				u32(registers.line),
				u32(registers.column),
				cached_file_path(parser, header, paths, registers.file),
			)
		}
	}
}

@(private = "file")
read_unit :: proc "contextless" (parser: ^Line_Parser, address_size: u8) -> ^Dwarf_Line_Unit {
	unit := (^Dwarf_Line_Unit)(util.calloc(1, size_of(Dwarf_Line_Unit)))
	if unit == nil {
		return nil
	}
	header := &unit.hdr
	util.rz_vector_init(&header.file_name_entry_formats, size_of(Dwarf_File_Entry_Format), nil, nil)
	util.rz_vector_init(&header.file_names, size_of(Dwarf_File_Entry), nil, nil)
	util.rz_vector_init(&header.directory_entry_formats, size_of(Dwarf_File_Entry_Format), nil, nil)
	util.rz_pvector_init(&header.directories, nil)
	util.rz_vector_init(&unit.ops, size_of(Dwarf_Line_Op), nil, nil)
	if !read_header(parser, header, address_size) {
		release_unit(unit)
		return nil
	}
	read_ops(parser.reader, unit)
	return unit
}

// Takes ownership of the reader unless it returns nil. dw can be nil, it is
// used for the strings and the directories. encoding has the address size for
// versions before DWARF 5.
@(export)
rz_bin_dwarf_line_new :: proc "c" (
	reader: ^Endian_Reader,
	encoding: ^Dwarf_Encoding,
	dw: ^Dwarf,
) -> ^Dwarf_Line {
	if !util.precondition(reader != nil && encoding != nil) {
		return nil
	}
	line := (^Dwarf_Line)(util.calloc(1, size_of(Dwarf_Line)))
	if line == nil {
		return nil
	}
	line.units = util.rz_pvector_new(release_unit)
	if line.units == nil {
		util.free(line)
		return nil
	}
	line.R = reader

	parser := Line_Parser {
		reader = reader,
		dw     = dw,
	}
	rz_bin_source_line_info_builder_init(&parser.builder)
	for {
		unit := read_unit(&parser, encoding.address_size)
		if unit == nil {
			break
		}
		run_ops(&parser, unit)
		dwarf_push_pointer(line.units, unit)
	}
	line.lines = rz_bin_source_line_info_builder_build_and_fini(&parser.builder)
	return line
}

@(export)
rz_bin_dwarf_line_from_file :: proc "c" (dw: ^Dwarf, file: ^Bin_File) -> ^Dwarf_Line {
	if !util.precondition(file != nil) || file.o == nil || file.o.info == nil {
		return nil
	}
	bits := file.o.info.bits
	encoding := Dwarf_Encoding {
		address_size = u8(bits / 8) if bits != 0 else 4,
	}
	reader := dwarf_reader_from_file(file, ".debug_line")
	return rz_bin_dwarf_line_new(reader, &encoding, dw) if reader != nil else nil
}

@(export)
rz_bin_dwarf_line_free :: proc "c" (line: ^Dwarf_Line) {
	if line == nil {
		return
	}
	reader_free(line.R)
	util.rz_pvector_free(line.units)
	rz_bin_source_line_info_free(line.lines)
	util.free(line)
}

@(private = "file")
dump_op :: proc "contextless" (sb: ^util.String_Buffer, header: ^Dwarf_Line_Header, op: ^Dwarf_Line_Op) {
	util.rz_strbuf_appendf(sb, "0x%08llx ", op.offset)
	switch op.type {
	case .Standard:
		util.rz_strbuf_append(sb, text_or_null(rz_bin_dwarf_lns(op.opcode)))
		#partial switch op.opcode {
		case .Advance_Pc, .Advance_Line, .Set_File, .Set_Column, .Fixed_Advance_Pc, .Set_Isa:
			// All members have the same offset.
			util.rz_strbuf_appendf(sb, "\t%llu", op.args.advance_pc)
		}
	case .Extended:
		util.rz_strbuf_append(sb, text_or_null(rz_bin_dwarf_lne(op.ext_opcode)))
		#partial switch op.ext_opcode {
		case .Set_Address:
			util.rz_strbuf_appendf(sb, "\t0x%llx", op.args.set_address)
		case .Define_File:
			util.rz_strbuf_appendf(
				sb,
				"\tfilename \"%s\", dir_index %llu, ",
				op.args.define_file.path_name,
				op.args.define_file.directory_index,
			)
		case .Set_Discriminator:
			util.rz_strbuf_appendf(sb, "\t%llu\n", op.args.set_discriminator)
		}
	case .Special:
		opcode := u8(op.opcode)
		util.rz_strbuf_appendf(
			sb,
			"address += %lld, line += %lld",
			special_address_advance(header, opcode),
			special_line_advance(header, opcode),
		)
	case .Extended_Unknown:
		util.rz_strbuf_appendf(sb, "Unknown opcode type %u, opcode: %x", op.type, op.opcode)
	}
	util.rz_strbuf_append(sb, "\n")
}

@(private = "file")
dump_header :: proc "contextless" (sb: ^util.String_Buffer, header: ^Dwarf_Line_Header) {
	util.rz_strbuf_appendf(sb, "debug_line[0x%llx]\n", header.offset)
	util.rz_strbuf_append(sb, "Line table prologue:\n")
	util.rz_strbuf_appendf(sb, "\tlength\t%#llx\n", header.unit_length)
	util.rz_strbuf_append(sb, "\tformat\tDWARF64\n" if header.encoding.is_64bit else "\tformat\tDWARF32\n")
	util.rz_strbuf_appendf(sb, "\tversion\t%d\n", c.int(header.encoding.version))
	util.rz_strbuf_appendf(sb, "\tprologue_length\t%#llx\n", header.header_length)
	util.rz_strbuf_appendf(sb, "\tmin_inst_length\t%d\n", c.int(header.min_inst_len))
	util.rz_strbuf_appendf(sb, "\tmax_ops_per_inst: %d\n", c.int(header.max_ops_per_inst))
	util.rz_strbuf_appendf(sb, "\tdefault_is_stmt\t%d\n", c.int(header.default_is_stmt))
	util.rz_strbuf_appendf(sb, "\tline base\t%d\n", header.line_base)
	util.rz_strbuf_appendf(sb, "\tline range\t%d\n", c.int(header.line_range))
	util.rz_strbuf_appendf(sb, "\topcode base\t%d\n", c.int(header.opcode_base))
	for opcode in 1 ..< u32(header.opcode_base) {
		util.rz_strbuf_appendf(
			sb,
			"\tstd_opcode_lengths[%s]\t= %d\n",
			text_or_null(rz_bin_dwarf_lns(Dwarf_Line_Standard_Op(opcode))),
			c.int(header.std_opcode_lengths[opcode - 1]),
		)
	}
	directories := util.pointers(&header.directories)
	if len(directories) > 0 {
		util.rz_strbuf_append(sb, "The Directory Table:\n")
	}
	for directory, i in directories {
		util.rz_strbuf_appendf(sb, "\t%u\t%s\n", u32(i) + 1, cstring(directory))
	}
	files := vector_elements(&header.file_names, Dwarf_File_Entry)
	if len(files) > 0 {
		util.rz_strbuf_append(sb, "The File Name Table:\n")
		util.rz_strbuf_append(sb, "\tEntry Dir\tTime\tSize\tName\n")
	}
	for &file, i in files {
		util.rz_strbuf_appendf(
			sb,
			"\t%u\t%llu\t%llu\t%llu\t",
			u32(i) + 1,
			file.directory_index,
			file.timestamp,
			file.size,
		)
		if util.precondition(file.path_name != nil) {
			append_escaped(sb, file.path_name)
		}
		util.rz_strbuf_append(sb, "\n")
	}
}

@(export)
rz_bin_dwarf_line_units_dump :: proc "c" (line: ^Dwarf_Line, sb: ^util.String_Buffer) {
	if !util.precondition(line != nil && line.R != nil && sb != nil) {
		return
	}
	units := elements(line.units, Dwarf_Line_Unit)
	if len(units) > 0 {
		util.rz_strbuf_append(sb, ".debug_line content:\n")
	}
	for unit, i in units {
		if i > 0 {
			util.rz_strbuf_append(sb, "\n")
		}
		dump_header(sb, &unit.hdr)
		util.rz_strbuf_append(sb, "Line table statements:\n")
		ops := vector_elements(&unit.ops, Dwarf_Line_Op)
		for &op, j in ops {
			util.rz_strbuf_append(sb, "\t")
			dump_op(sb, &unit.hdr, &op)
			if op.type == .Extended && op.ext_opcode == .End_Sequence && j + 1 < len(ops) {
				// It separates the sequences.
				util.rz_strbuf_append(sb, "\n")
			}
		}
		util.rz_strbuf_append(sb, "\n")
	}
	util.rz_strbuf_append(sb, "\n")
}
