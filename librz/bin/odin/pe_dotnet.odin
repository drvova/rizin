// SPDX-FileCopyrightText: 2022. The YARA Authors. All Rights Reserved.
// SPDX-FileCopyrightText: 2022 wingdeans <wingdeans@protonmail.com>
// SPDX-License-Identifier: Apache-2.0

package rz_bin

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// The metadata of .NET files, see ECMA-335 partition II.

// The bit in Pe_Metadata_Tilde_Header.valid of each table. The comments name
// those which are not in the standard.
@(private = "file")
Table :: enum u8 {
	Module                   = 0x00,
	Type_Ref                 = 0x01,
	Type_Def                 = 0x02,
	Field_Ptr                = 0x03, // Not in ECMA-335
	Field                    = 0x04,
	Method_Def_Ptr           = 0x05, // Not in ECMA-335
	Method_Def               = 0x06,
	Param                    = 0x08,
	Interface_Impl           = 0x09,
	Member_Ref               = 0x0a,
	Constant                 = 0x0b,
	Custom_Attribute         = 0x0c,
	Field_Marshal            = 0x0d,
	Decl_Security            = 0x0e,
	Class_Layout             = 0x0f,
	Field_Layout             = 0x10,
	Stand_Alone_Sig          = 0x11,
	Event_Map                = 0x12,
	Event_Ptr                = 0x13, // Not in ECMA-335
	Event                    = 0x14,
	Property_Map             = 0x15,
	Property_Ptr             = 0x16, // Not in ECMA-335
	Property                 = 0x17,
	Method_Semantics         = 0x18,
	Method_Impl              = 0x19,
	Module_Ref               = 0x1a,
	Type_Spec                = 0x1b,
	Impl_Map                 = 0x1c,
	Field_Rva                = 0x1d,
	Enc_Log                  = 0x1e, // Not in ECMA-335
	Enc_Map                  = 0x1f, // Not in ECMA-335
	Assembly                 = 0x20,
	Assembly_Processor       = 0x21,
	Assembly_Os              = 0x22,
	Assembly_Ref             = 0x23,
	Assembly_Ref_Processor   = 0x24,
	Assembly_Ref_Os          = 0x25,
	File                     = 0x26,
	Exported_Type            = 0x27,
	Manifest_Resource        = 0x28,
	Nested_Class             = 0x29,
	Generic_Param            = 0x2a,
	Method_Spec              = 0x2b,
	Generic_Param_Constraint = 0x2c,
}

// Of all bits, some of them belong to no table.
@(private = "file")
TABLE_COUNT :: 64

@(private = "file")
Tables :: bit_set[Table;u64]

// The number of rows of each table and the size of indices into the heaps.
@(private = "file")
Layout :: struct {
	rows:   [TABLE_COUNT]u32,
	string: u32,
	guid:   u32,
	blob:   u32,
}

@(private = "file")
SMALL_INDEX_MAX :: 0xffff

@(private = "file")
index_size :: proc "contextless" (layout: ^Layout, table: Table) -> u32 {
	return 4 if layout.rows[table] > SMALL_INDEX_MAX else 2
}

// Returns the size of an index into one of several tables, whose lowest bits select
// the table.
@(private = "file")
coded_index_size :: proc "contextless" (layout: ^Layout, tables: Tables, bits: uint) -> u32 {
	rows: u32
	for table in tables {
		rows = max(rows, layout.rows[table])
	}
	return 4 if rows > SMALL_INDEX_MAX >> bits else 2
}

// Coded indices with the number of bits for the table.
@(private = "file")
TYPE_DEF_OR_REF :: Tables{.Type_Def, .Type_Ref, .Type_Spec}
@(private = "file")
TYPE_DEF_OR_REF_BITS :: 2
@(private = "file")
METHOD_DEF_OR_REF :: Tables{.Method_Def, .Member_Ref}
@(private = "file")
METHOD_DEF_OR_REF_BITS :: 1
// The tag has a third table which is not checked here.
@(private = "file")
IMPLEMENTATION :: Tables{.File, .Assembly_Ref}
@(private = "file")
IMPLEMENTATION_BITS :: 2

@(private = "file")
HAS_CUSTOM_ATTRIBUTE :: Tables {
	.Method_Def,
	.Field,
	.Type_Ref,
	.Type_Def,
	.Param,
	.Interface_Impl,
	.Member_Ref,
	.Module,
	.Property,
	.Event,
	.Stand_Alone_Sig,
	.Module_Ref,
	.Type_Spec,
	.Assembly,
	.Assembly_Ref,
	.File,
	.Exported_Type,
	.Manifest_Resource,
	.Generic_Param,
	.Generic_Param_Constraint,
	.Method_Spec,
}

// Returns the size of a row in the file, or 0 if the table is not known.
@(private = "file")
row_size :: proc "contextless" (layout: ^Layout, table: Table) -> u32 {
	type_def_or_ref := coded_index_size(layout, TYPE_DEF_OR_REF, TYPE_DEF_OR_REF_BITS)
	switch table {
	case .Module:
		return 2 + layout.string + 3 * layout.guid
	case .Type_Ref:
		scope := coded_index_size(layout, {.Module, .Module_Ref, .Assembly_Ref, .Type_Ref}, 2)
		return scope + 2 * layout.string
	case .Type_Def:
		return(
			4 +
			2 * layout.string +
			type_def_or_ref +
			index_size(layout, .Field) +
			index_size(layout, .Method_Def) \
		)
	case .Field_Ptr:
		return index_size(layout, .Field)
	case .Field, .Property:
		return 2 + layout.string + layout.blob
	case .Method_Def_Ptr:
		return index_size(layout, .Method_Def)
	case .Method_Def:
		return 8 + layout.string + layout.blob + index_size(layout, .Param)
	case .Param:
		return 4 + layout.string
	case .Interface_Impl:
		return index_size(layout, .Type_Def) + type_def_or_ref
	case .Member_Ref:
		parent := coded_index_size(layout, {.Method_Def, .Module_Ref, .Type_Ref, .Type_Spec}, 3)
		return parent + layout.string + layout.blob
	case .Constant:
		return 2 + coded_index_size(layout, {.Param, .Field, .Property}, 2) + layout.blob
	case .Custom_Attribute:
		parent := coded_index_size(layout, HAS_CUSTOM_ATTRIBUTE, 5)
		return parent + coded_index_size(layout, METHOD_DEF_OR_REF, 3) + layout.blob
	case .Field_Marshal:
		return coded_index_size(layout, {.Field, .Param}, 1) + layout.blob
	case .Decl_Security:
		return 2 + coded_index_size(layout, {.Type_Def, .Method_Def, .Assembly}, 2) + layout.blob
	case .Class_Layout:
		return 6 + index_size(layout, .Type_Def)
	case .Field_Layout, .Field_Rva:
		return 4 + index_size(layout, .Field)
	case .Stand_Alone_Sig, .Type_Spec:
		return layout.blob
	case .Event_Map:
		return index_size(layout, .Type_Def) + index_size(layout, .Event)
	case .Event_Ptr:
		return index_size(layout, .Event)
	case .Event:
		return 2 + layout.string + type_def_or_ref
	case .Property_Map:
		return index_size(layout, .Type_Def) + index_size(layout, .Property)
	case .Property_Ptr:
		return index_size(layout, .Property)
	case .Method_Semantics:
		return 2 + index_size(layout, .Method_Def) + coded_index_size(layout, {.Event, .Property}, 1)
	case .Method_Impl:
		method := coded_index_size(layout, METHOD_DEF_OR_REF, METHOD_DEF_OR_REF_BITS)
		return index_size(layout, .Type_Def) + 2 * method
	case .Module_Ref:
		return layout.string
	case .Impl_Map:
		member := coded_index_size(layout, {.Field, .Method_Def}, 1)
		return 2 + member + layout.string + index_size(layout, .Module_Ref)
	case .Enc_Log:
		return 8
	case .Enc_Map, .Assembly_Processor:
		return 4
	case .Assembly:
		return 16 + layout.blob + 2 * layout.string
	case .Assembly_Os:
		return 12
	case .Assembly_Ref:
		return 12 + 2 * layout.blob + 2 * layout.string
	case .Assembly_Ref_Processor:
		return 4 + index_size(layout, .Assembly_Ref_Processor)
	case .Assembly_Ref_Os:
		return 12 + index_size(layout, .Assembly_Ref)
	case .File:
		return 4 + layout.string + layout.blob
	case .Exported_Type:
		implementation := coded_index_size(layout, {.File, .Assembly_Ref, .Exported_Type}, IMPLEMENTATION_BITS)
		return 8 + 2 * layout.string + implementation
	case .Manifest_Resource:
		return 8 + layout.string + coded_index_size(layout, IMPLEMENTATION, IMPLEMENTATION_BITS)
	case .Nested_Class:
		return 2 * index_size(layout, .Type_Def)
	case .Generic_Param:
		return 4 + coded_index_size(layout, {.Type_Def, .Method_Def}, 1) + layout.string
	case .Method_Spec:
		return coded_index_size(layout, METHOD_DEF_OR_REF, METHOD_DEF_OR_REF_BITS) + layout.blob
	case .Generic_Param_Constraint:
		return index_size(layout, .Generic_Param) + type_def_or_ref
	}
	return 0
}

// Reads the columns of a row, which are little endian.
@(private = "file")
Row :: struct {
	data: [^]u8,
}

@(private = "file")
next_column :: #force_inline proc "contextless" (row: ^Row, $T: typeid) -> T {
	value := intrinsics.unaligned_load((^T)(row.data))
	row.data = row.data[size_of(T):]
	return value
}

@(private = "file")
next_index :: #force_inline proc "contextless" (row: ^Row, size: u32) -> u32 {
	return u32(next_column(row, u16)) if size == 2 else next_column(row, u32)
}

@(private = "file")
append_type_def :: proc "contextless" (clr: ^Pe_Clr, layout: ^Layout, row: Row) -> bool {
	type := (^Pe_Type_Def)(util.malloc(size_of(Pe_Type_Def)))
	if type == nil {
		return false
	}
	row := row
	type.flags = next_column(&row, u32)
	type.name = next_index(&row, layout.string)
	type.namespace = next_index(&row, layout.string)
	type.extends = next_index(&row, coded_index_size(layout, TYPE_DEF_OR_REF, TYPE_DEF_OR_REF_BITS))
	type.field_list = next_index(&row, index_size(layout, .Field))
	type.method_list = next_index(&row, index_size(layout, .Method_Def))
	util.rz_list_append(clr.type_defs, type)
	return true
}

@(private = "file")
append_method_def :: proc "contextless" (clr: ^Pe_Clr, layout: ^Layout, row: Row) -> bool {
	method := (^Pe_Method_Def)(util.malloc(size_of(Pe_Method_Def)))
	if method == nil {
		return false
	}
	row := row
	method.rva = next_column(&row, u32)
	method.impl_flags = next_column(&row, u16)
	method.flags = next_column(&row, u16)
	method.name = next_index(&row, layout.string)
	method.signature = next_index(&row, layout.blob)
	method.param_list = next_index(&row, index_size(layout, .Param))
	return append_pointer(clr.method_defs, method)
}

@(private = "file")
append_manifest_resource :: proc "contextless" (clr: ^Pe_Clr, layout: ^Layout, row: Row) -> bool {
	resource := (^Pe_Manifest_Resource)(util.malloc(size_of(Pe_Manifest_Resource)))
	if resource == nil {
		return false
	}
	row := row
	resource.offset = next_column(&row, u32)
	resource.flags = next_column(&row, u32)
	resource.name = next_index(&row, layout.string)
	resource.implementation = next_index(&row, coded_index_size(layout, IMPLEMENTATION, IMPLEMENTATION_BITS))
	return append_pointer(clr.manifest_resources, resource)
}

// Keeps the rows of the tables which are needed. Fails if they are not completely in
// the file.
@(private = "file")
read_table :: proc "contextless" (
	clr: ^Pe_Clr,
	buffer: ^util.Buffer,
	layout: ^Layout,
	table: Table,
	address, size: u64,
) -> bool {
	append_row: proc "contextless" (clr: ^Pe_Clr, layout: ^Layout, row: Row) -> bool
	#partial switch table {
	case .Type_Def:
		append_row = append_type_def
	case .Method_Def:
		append_row = append_method_def
	case .Manifest_Resource:
		append_row = append_manifest_resource
	case:
		return true
	}
	if layout.rows[table] == 0 {
		return true
	}
	file_size := util.rz_buf_size(buffer)
	if address > file_size || size > file_size - address {
		return false
	}
	rows := ([^]u8)(util.malloc(c.size_t(size)))
	if rows == nil {
		return false
	}
	defer util.free(rows)
	if util.rz_buf_read_at(buffer, address, rows, size) != i64(size) {
		return false
	}
	step := row_size(layout, table)
	for i in 0 ..< u64(layout.rows[table]) {
		append_row(clr, layout, {rows[i * u64(step):]}) or_return
	}
	return true
}

// Fails if the size of one of the tables is not known, which hides where the next
// ones are. The tables before it are kept.
@(private = "file")
read_tables :: proc "contextless" (clr: ^Pe_Clr, buffer: ^util.Buffer, address: u64) -> bool {
	HEAP_SIZE_STRING :: 0x01
	HEAP_SIZE_GUID :: 0x02
	HEAP_SIZE_BLOB :: 0x04
	header := clr.tilde
	address := address
	buffer_read_record(buffer, address, header) or_return
	address += size_of(Pe_Metadata_Tilde_Header)
	layout := Layout {
		string = 4 if header.heap_sizes & HEAP_SIZE_STRING != 0 else 2,
		guid   = 4 if header.heap_sizes & HEAP_SIZE_GUID != 0 else 2,
		blob   = 4 if header.heap_sizes & HEAP_SIZE_BLOB != 0 else 2,
	}
	for bit in 0 ..< uint(TABLE_COUNT) {
		if header.valid >> bit & 1 != 0 {
			buffer_read(buffer, address, &layout.rows[bit]) or_return
			address += size_of(u32)
		}
	}
	for bit in 0 ..< uint(TABLE_COUNT) {
		if header.valid >> bit & 1 == 0 {
			continue
		}
		size := row_size(&layout, Table(bit))
		if size == 0 {
			util.rz_log("pe", #file, #line, .Warn, nil, "Unknown bit in metatable: %i\n", c.int(bit))
			return false
		}
		table_size := u64(layout.rows[bit]) * u64(size)
		read_table(clr, buffer, &layout, Table(bit), address, table_size) or_return
		address += table_size
	}
	return true
}

@(private = "file")
free_stream :: proc "c" (data: rawptr) {
	stream := (^Pe_Metadata_Stream)(data)
	if stream != nil {
		util.free(rawptr(stream.name))
		util.free(stream)
	}
}

@(private = "file")
STREAM_NAME_SIZE :: 256

@(private = "file")
new_stream :: proc "contextless" (
	buffer: ^util.Buffer,
	address: u64,
	big_endian: bool,
) -> (
	stream: ^Pe_Metadata_Stream,
	next: u64,
) {
	header: struct {
		offset: u32,
		size:   u32,
	}
	// The name of the last stream needs as much space as the longest name.
	if !buffer_read_record(buffer, address, &header) ||
	   util.rz_buf_size(buffer) < address + size_of(header) + STREAM_NAME_SIZE {
		return nil, 0
	}
	name := ([^]u8)(util.calloc(1, STREAM_NAME_SIZE + 1))
	stream = (^Pe_Metadata_Stream)(util.malloc(size_of(Pe_Metadata_Stream)))
	if name == nil ||
	   stream == nil ||
	   util.rz_buf_read_at(buffer, address + size_of(header), name, STREAM_NAME_SIZE) != STREAM_NAME_SIZE {
		util.free(name)
		util.free(stream)
		return nil, 0
	}
	length := util.strlen(cstring(name))
	stream^ = {
		pe_byte_order(header.offset, big_endian),
		pe_byte_order(header.size, big_endian),
		cstring(name),
	}
	// With the NUL, if there is one, and padding
	name_size := min((u64(length) + 1 + 3) &~ 3, STREAM_NAME_SIZE)
	return stream, address + size_of(header) + name_size
}

// Finds the streams with a meaning. Only for blobs, the last one counts.
@(private = "file")
select_stream :: proc "contextless" (clr: ^Pe_Clr, stream: ^Pe_Metadata_Stream) {
	starts_with :: proc "contextless" (text: cstring, prefix: cstring) -> bool {
		return util.rz_str_startswith(text, prefix)
	}
	switch {
	case clr.strings_stream == nil && starts_with(stream.name, "#Strings"):
		clr.strings_stream = stream
	case clr.tilde_stream == nil && starts_with(stream.name, "#~"):
		clr.tilde_stream = stream
	case starts_with(stream.name, "#Blob"):
		clr.blob_stream = stream
	case clr.us_stream == nil && util.strcmp(stream.name, "#US") == 0:
		clr.us_stream = stream
	}
}

@(private = "file")
read_streams :: proc "contextless" (
	clr: ^Pe_Clr,
	buffer: ^util.Buffer,
	address: u64,
	count: u16,
	big_endian: bool,
) -> bool {
	streams := util.rz_list_newf(free_stream)
	if streams == nil {
		return false
	}
	address := address
	for _ in 0 ..< count {
		stream, next := new_stream(buffer, address, big_endian)
		if stream == nil {
			util.rz_list_free(streams)
			clr.strings_stream = nil
			clr.tilde_stream = nil
			clr.blob_stream = nil
			clr.us_stream = nil
			return false
		}
		util.rz_list_append(streams, stream)
		select_stream(clr, stream)
		address = next
	}
	clr.streams = streams
	return true
}

// Returns nil if a part of the header is not in the file.
@(private = "file")
new_metadata_header :: proc "contextless" (
	buffer: ^util.Buffer,
	address: u64,
	big_endian: bool,
) -> (
	metadata: ^Pe_Metadata_Header,
	end: u64,
) {
	header: struct {
		signature:      u32,
		major_version:  u16,
		minor_version:  u16,
		reserved:       u32,
		version_length: u32,
	}
	if !buffer_read_record(buffer, address, &header) {
		return nil, 0
	}
	version_length := pe_byte_order(header.version_length, big_endian)
	version_address := address + size_of(header)
	size := util.rz_buf_size(buffer)
	if version_length > 0 && (version_address > size || u64(version_length) > size - version_address) {
		return nil, 0
	}
	flags: [2]u16
	flags_address := version_address + u64(version_length)
	if !buffer_read(buffer, flags_address, &flags) {
		return nil, 0
	}
	metadata = (^Pe_Metadata_Header)(util.calloc(1, size_of(Pe_Metadata_Header)))
	if metadata == nil {
		return nil, 0
	}
	if version_length > 0 {
		version := ([^]u8)(util.calloc(1, uint(version_length) + 1))
		if version == nil ||
		   util.rz_buf_read_at(buffer, version_address, version, u64(version_length)) != i64(version_length) {
			util.free(version)
			util.free(metadata)
			return nil, 0
		}
		metadata.version_string = cstring(version)
	}
	// The members with the version stay 0, their values are in the upper half of
	// the signature.
	metadata.signature =
		u64(pe_byte_order(header.signature, big_endian)) |
		u64(pe_byte_order(header.major_version, big_endian)) << 32 |
		u64(pe_byte_order(header.minor_version, big_endian)) << 48
	metadata.reserved = pe_byte_order(header.reserved, big_endian)
	metadata.version_string_length = version_length
	metadata.flags = pe_byte_order(flags[0], big_endian)
	metadata.number_of_streams = pe_byte_order(flags[1], big_endian)
	return metadata, flags_address + size_of(flags)
}

@(private = "file")
free_metadata_header :: proc "contextless" (metadata: ^Pe_Metadata_Header) {
	if metadata != nil {
		util.free(rawptr(metadata.version_string))
		util.free(metadata)
	}
}

@(private = "file")
read_metadata :: proc "contextless" (
	clr: ^Pe_Clr,
	buffer: ^util.Buffer,
	address: u64,
	big_endian: bool,
) -> bool {
	end: u64
	clr.metadata_header, end = new_metadata_header(buffer, address, big_endian)
	if clr.metadata_header == nil {
		return false
	}
	read_streams(clr, buffer, end, clr.metadata_header.number_of_streams, big_endian) or_return
	if stream := clr.strings_stream; stream != nil {
		clr.strings = util.rz_buf_new_slice(buffer, address + u64(stream.offset), u64(stream.size))
		if clr.strings == nil {
			return true
		}
	}
	// The first byte of the heap is always an empty string.
	if stream := clr.us_stream; stream != nil && stream.size > 1 {
		clr.us = util.rz_buf_new_slice(buffer, address + u64(stream.offset), u64(stream.size))
	}
	if clr.tilde_stream == nil || clr.blob_stream == nil || clr.strings == nil {
		return true
	}
	clr.method_defs = util.rz_pvector_new(util.free)
	clr.type_defs = util.rz_list_newf(util.free)
	clr.manifest_resources = util.rz_pvector_new(util.free)
	clr.tilde = (^Pe_Metadata_Tilde_Header)(util.calloc(1, size_of(Pe_Metadata_Tilde_Header)))
	if clr.method_defs == nil || clr.type_defs == nil || clr.manifest_resources == nil || clr.tilde == nil {
		return false
	}
	if !read_tables(clr, buffer, address + u64(clr.tilde_stream.offset)) {
		pe_log(.Warn, "read (metadata tilde header)\n")
		return false
	}
	return true
}

// Returns nil if this is not a .NET file. Without a valid metadata header, the object
// has only what could be read.
pe_new_clr :: proc "contextless" (buffer: ^util.Buffer, address: u64) -> ^Pe_Clr {
	header: Pe_Clr_Header
	if !buffer_read_record(buffer, address, &header) || header.header_size != size_of(Pe_Clr_Header) {
		return nil
	}
	clr := (^Pe_Clr)(util.calloc(1, size_of(Pe_Clr)))
	if clr == nil {
		return nil
	}
	clr.header = (^Pe_Clr_Header)(util.malloc(size_of(Pe_Clr_Header)))
	if clr.header == nil {
		util.free(clr)
		return nil
	}
	clr.header^ = header
	return clr
}

pe_init_metadata :: proc "contextless" (clr: ^Pe_Clr, buffer: ^util.Buffer, address: u64, big_endian: bool) {
	if address != 0 && !read_metadata(clr, buffer, address, big_endian) {
		pe_log(.Warn, "read (metadata header)\n")
		free_metadata_header(clr.metadata_header)
		clr.metadata_header = nil
	}
}

@(private = "file")
warn_unless :: proc "contextless" (ok: bool, expression := #caller_expression(ok), location := #caller_location) {
	if ok {
		return
	}
	util.rz_assert_log(
		.Warn,
		"(%.*s:%d):%.*s: runtime check failed: (%.*s)\n",
		c.int(len(location.file_path)),
		raw_data(location.file_path),
		c.int(location.line),
		c.int(len(location.procedure)),
		raw_data(location.procedure),
		c.int(len(expression)),
		raw_data(expression),
	)
}

// Moves the addresses of a method from its header to its code and sets the size.
pe_skip_method_header :: proc "contextless" (buffer: ^util.Buffer, symbol: ^Bin_Symbol) -> bool {
	FORMAT_MASK :: 0x3
	FORMAT_TINY :: 0x2
	FORMAT_FAT :: 0x3
	Fat_Header :: struct {
		// The upper 4 bits are the size of this header in units of 4 bytes.
		flags:     u16,
		max_stack: u16,
		size:      u32,
		token:     u32,
	}
	first: u8
	buffer_read(buffer, symbol.paddr, &first) or_return
	switch first & FORMAT_MASK {
	case FORMAT_TINY:
		symbol.paddr += size_of(first)
		symbol.vaddr += size_of(first)
		symbol.size = u32(first >> 2)
	case FORMAT_FAT:
		header: Fat_Header
		pe_read_partly(buffer, symbol.paddr, &header)
		warn_unless(header.flags >> 12 == size_of(Fat_Header) / 4)
		symbol.paddr += size_of(Fat_Header)
		symbol.vaddr += size_of(Fat_Header)
		symbol.size = header.size
	case:
		util.warn_if_reached()
	}
	return true
}

pe_free_clr :: proc "contextless" (clr: ^Pe_Clr) {
	if clr == nil {
		return
	}
	util.free(clr.header)
	util.free(clr.tilde)
	free_metadata_header(clr.metadata_header)
	util.rz_list_free(clr.streams)
	util.rz_buf_free(clr.strings)
	util.rz_buf_free(clr.us)
	util.rz_pvector_free(clr.method_defs)
	util.rz_list_free(clr.type_defs)
	util.rz_pvector_free(clr.manifest_resources)
	util.free(clr)
}
