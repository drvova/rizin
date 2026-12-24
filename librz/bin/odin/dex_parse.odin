// SPDX-FileCopyrightText: 2021-2023 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2023 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// Size of the smallest file.
@(private = "file")
MINIMUM_SIZE :: 116
// Valid files share some lists, but not more than this.
@(private = "file")
MAX_COPIES_OF_FILE :: 16
@(private = "file")
MAX_UTF8_PER_UTF16 :: 3
@(private = "file")
RETURN_VOID :: 0x000e

// The index of the type of a class has 16 bits.
DEX_MAX_TYPES :: 0x10000

@(private = "file")
Reader :: struct {
	buffer: ^util.Buffer,
	size:   u64,
	// Address of the start of the buffer in the file.
	base:   u64,
	// Bytes which all lists and strings together may still have. Without a limit,
	// all entries of the tables could refer to the same large list.
	budget: u64,
}

// The entries of the tables in the file.
@(private = "file")
Raw_Proto :: struct {
	shorty_idx, return_type_idx, parameters_offset: u32,
}
@(private = "file", rodata)
raw_proto_parts := [?]u8{4, 4, 4}

@(private = "file")
Raw_Member :: struct {
	class_idx, other_idx: u16,
	name_idx:             u32,
}
@(private = "file", rodata)
raw_member_parts := [?]u8{2, 2, 4}

@(private = "file")
RAW_CLASS_SIZE :: 32
@(private = "file", rodata)
raw_class_parts := [?]u8{2, 2, 4, 2, 2, 4, 4, 4, 4, 4}
#assert(offset_of(Dex_Class_Def, offset) == RAW_CLASS_SIZE)

@(private = "file")
Raw_Code :: struct {
	registers_size, ins_size, outs_size, tries_size: u16,
	debug_info_offset, size:                         u32,
}
@(private = "file", rodata)
raw_code_parts := [?]u8{2, 2, 2, 2, 4, 4}

#assert(size_of(Raw_Proto) == 12 && size_of(Raw_Member) == 8 && size_of(Raw_Code) == 16)

@(private = "file")
take :: #force_inline proc "contextless" (reader: ^Reader, size: u64) -> bool {
	if size > reader.budget {
		return false
	}
	reader.budget -= size
	return true
}

@(private = "file")
read_next :: #force_inline proc "contextless" (reader: ^Reader, value: ^$T) -> bool {
	return util.rz_buf_read(reader.buffer, ([^]u8)(value), size_of(T)) == size_of(T)
}

@(private = "file")
seek :: #force_inline proc "contextless" (reader: ^Reader, offset: u64) -> bool {
	return util.rz_buf_seek(reader.buffer, i64(offset), util.BUFFER_SEEK_SET) >= 0
}

// Read an entry of a table and leave the cursor behind it. A buffer which can't
// deliver the entry at once is asked for each part of it.
@(private = "file")
read_entry :: #force_inline proc "contextless" (reader: ^Reader, offset: u64, entry: [^]u8, parts: []u8, size: u64) -> bool {
	seek(reader, offset) or_return
	if util.rz_buf_read(reader.buffer, entry, size) == i64(size) {
		return true
	}
	seek(reader, offset) or_return
	position := 0
	for part in parts {
		if util.rz_buf_read(reader.buffer, entry[position:], u64(part)) != i64(part) {
			return false
		}
		position += int(part)
	}
	return true
}

// Same as read_entry(), but keeps the cursor.
@(private = "file")
read_entry_at :: #force_inline proc "contextless" (reader: ^Reader, offset: u64, entry: [^]u8, parts: []u8, size: u64) -> bool {
	if util.rz_buf_read_at(reader.buffer, offset, entry, size) == i64(size) {
		return true
	}
	position := 0
	for part in parts {
		if util.rz_buf_read_at(reader.buffer, offset + u64(position), entry[position:], u64(part)) != i64(part) {
			return false
		}
		position += int(part)
	}
	return true
}

// Read a list of 16 bit values, whose size is at offset.
@(private = "file")
read_type_list :: proc "contextless" (reader: ^Reader, offset: u32) -> (list: [^]u16, count: u32, ok: bool) {
	cache_read(reader.buffer, u64(offset), &count) or_return
	start := u64(offset) + size_of(count)
	list_size := u64(count) * size_of(u16)
	if !cache_in_buffer(reader.size, start, list_size) || !take(reader, list_size) {
		return
	}
	list = cache_new_array(u16, u64(max(count, 1)))
	if list == nil {
		return
	}
	if !cache_read_slice(reader.buffer, start, list[:count]) {
		util.free(list)
		return
	}
	return list, count, true
}

// Read a string at the cursor, which ends with a NUL byte and has up to 3 bytes
// for each UTF-16 code unit. Hot path of the parser.
@(private = "file")
read_string_data :: proc "contextless" (reader: ^Reader, unit_count: u64) -> (data: [^]u8, size: u64) {
	offset := util.rz_buf_tell(reader.buffer)
	if offset > reader.size || unit_count > reader.size - offset {
		return ([^]u8)(util.rz_str_dup("")) if unit_count == 0 else nil, 0
	}
	available := reader.size - offset
	maximum := min(unit_count * MAX_UTF8_PER_UTF16, available)
	// Most strings have one byte per unit, and are followed by the NUL byte.
	capacity := min(unit_count + 1, available)
	for {
		if !take(reader, capacity) {
			return nil, 0
		}
		data = ([^]u8)(util.malloc(c.size_t(capacity + 1)))
		if data == nil {
			return nil, 0
		}
		count := util.rz_buf_read_at(reader.buffer, offset, data, capacity)
		if count < 0 || u64(count) < unit_count {
			util.free(data)
			return nil, 0
		}
		data[count] = 0
		length := u64(util.strlen(cstring(data)))
		if length <= unit_count || capacity >= maximum {
			size = min(length, maximum)
			data[size] = 0
			return data, size
		}
		util.free(data)
		capacity = maximum
	}
}

@(private = "file")
string_new :: proc "contextless" (reader: ^Reader, offset: u32) -> ^Dex_String {
	if !seek(reader, u64(offset)) {
		return nil
	}
	// A size which can't be read is 0.
	unit_count: u64
	util.rz_buf_uleb128(reader.buffer, &unit_count)
	entry := cache_new(Dex_String)
	if entry == nil {
		return nil
	}
	entry.offset = reader.base + u64(offset)
	entry.data, entry.size = read_string_data(reader, unit_count)
	if entry.data == nil {
		util.free(entry)
		return nil
	}
	return entry
}

@(private = "file")
string_free :: proc "c" (value: rawptr) {
	if value != nil {
		util.free((^Dex_String)(value).data)
		util.free(value)
	}
}

@(private = "file")
proto_new :: proc "contextless" (reader: ^Reader, offset: u64) -> ^Dex_Proto_Id {
	raw: Raw_Proto
	if !read_entry(reader, offset, ([^]u8)(&raw), raw_proto_parts[:], size_of(raw)) {
		return nil
	}
	proto := cache_new(Dex_Proto_Id)
	if proto == nil {
		return nil
	}
	proto.offset = reader.base + offset
	proto.shorty_idx = raw.shorty_idx
	proto.return_type_idx = raw.return_type_idx
	if raw.parameters_offset > 0 {
		ok: bool
		if proto.type_list, proto.type_list_size, ok = read_type_list(reader, raw.parameters_offset); !ok {
			util.free(proto)
			return nil
		}
	}
	return proto
}

@(private = "file")
proto_free :: proc "c" (value: rawptr) {
	if value != nil {
		util.free((^Dex_Proto_Id)(value).type_list)
		util.free(value)
	}
}

@(private = "file")
field_new :: proc "contextless" (reader: ^Reader, offset: u64) -> ^Dex_Field_Id {
	raw: Raw_Member
	if !read_entry(reader, offset, ([^]u8)(&raw), raw_member_parts[:], size_of(raw)) {
		return nil
	}
	field := cache_new(Dex_Field_Id)
	if field != nil {
		field^ = {raw.class_idx, raw.other_idx, raw.name_idx, reader.base + offset}
	}
	return field
}

@(private = "file")
method_new :: proc "contextless" (reader: ^Reader, offset: u64) -> ^Dex_Method_Id {
	raw: Raw_Member
	if !read_entry(reader, offset, ([^]u8)(&raw), raw_member_parts[:], size_of(raw)) {
		return nil
	}
	method := cache_new(Dex_Method_Id)
	if method != nil {
		method.class_idx = raw.class_idx
		method.proto_idx = raw.other_idx
		method.name_idx = raw.name_idx
		method.offset = reader.base + offset
	}
	return method
}

@(private = "file")
class_free :: proc "c" (value: rawptr) {
	class := (^Dex_Class_Def)(value)
	if class == nil {
		return
	}
	util.rz_list_free(class.static_fields)
	util.rz_list_free(class.instance_fields)
	util.rz_list_free(class.direct_methods)
	util.rz_list_free(class.virtual_methods)
	util.free(class.interfaces)
	util.free(class)
}

// The indices of a list are stored as differences to the index before.
@(private = "file")
read_encoded_fields :: proc "contextless" (reader: ^Reader, fields: ^util.List, count: u64) -> bool {
	index: u64
	for _ in 0 ..< count {
		field: Dex_Encoded_Field
		field.offset = util.rz_buf_tell(reader.buffer) + reader.base
		difference: u64
		if util.rz_buf_uleb128(reader.buffer, &difference) < 0 ||
		   util.rz_buf_uleb128(reader.buffer, &field.access_flags) < 0 {
			return false
		}
		index += difference
		field.field_idx = index
		append_copy(fields, field) or_return
	}
	return true
}

@(private = "file")
read_encoded_methods :: proc "contextless" (reader: ^Reader, methods: ^util.List, count: u64, ids: []rawptr) -> bool {
	index: u64
	for _ in 0 ..< count {
		method: Dex_Encoded_Method
		method.offset = util.rz_buf_tell(reader.buffer) + reader.base
		difference, code_offset: u64
		if util.rz_buf_uleb128(reader.buffer, &difference) < 0 ||
		   util.rz_buf_uleb128(reader.buffer, &method.access_flags) < 0 ||
		   util.rz_buf_uleb128(reader.buffer, &code_offset) < 0 {
			return false
		}
		index += difference
		method.method_idx = index
		if code_offset > 0 {
			code: Raw_Code
			read_entry_at(reader, code_offset, ([^]u8)(&code), raw_code_parts[:], size_of(code)) or_return
			method.registers_size = code.registers_size
			method.ins_size = code.ins_size
			method.outs_size = code.outs_size
			method.tries_size = code.tries_size
			method.debug_info_offset = code.debug_info_offset
			// The size in the file is a number of 16 bit units.
			method.code_size = code.size * size_of(u16)
			method.code_offset = code_offset + size_of(Raw_Code) + reader.base
			if index < u64(len(ids)) {
				id := (^Dex_Method_Id)(ids[index])
				id.code_offset = method.code_offset
				id.code_size = u64(method.code_size)
			}
		}
		append_copy(methods, method) or_return
	}
	return true
}

@(private = "file")
append_copy :: #force_inline proc "contextless" (list: ^util.List, value: $T) -> bool {
	entry := (^T)(util.malloc(size_of(T)))
	if entry == nil {
		return false
	}
	entry^ = value
	if util.rz_list_append(list, entry) == nil {
		util.free(entry)
		return false
	}
	return true
}

@(private = "file")
load_class :: proc "contextless" (reader: ^Reader, class: ^Dex_Class_Def, offset: u64, ids: []rawptr) -> bool {
	read_entry(reader, offset, ([^]u8)(class), raw_class_parts[:], RAW_CLASS_SIZE) or_return
	class.offset = reader.base + offset
	if class.interfaces_offset > 0 {
		class.interfaces, class.n_interfaces = read_type_list(reader, class.interfaces_offset) or_return
	}
	if class.class_data_offset == 0 {
		return true
	}
	seek(reader, u64(class.class_data_offset)) or_return
	// A size which can't be read is 0.
	counts: [4]u64
	for &count in counts {
		util.rz_buf_uleb128(reader.buffer, &count)
	}
	for count in counts {
		if count > reader.size {
			return false
		}
	}
	// Each field has at least 2 bytes, each method at least 3 bytes.
	take(reader, 2 * (counts[0] + counts[1])) or_return
	take(reader, 3 * (counts[2] + counts[3])) or_return
	return(
		read_encoded_fields(reader, class.static_fields, counts[0]) &&
		read_encoded_fields(reader, class.instance_fields, counts[1]) &&
		read_encoded_methods(reader, class.direct_methods, counts[2], ids) &&
		read_encoded_methods(reader, class.virtual_methods, counts[3], ids) \
	)
}

@(private = "file")
class_new :: proc "contextless" (reader: ^Reader, offset: u64, ids: []rawptr) -> ^Dex_Class_Def {
	class := cache_new(Dex_Class_Def)
	if class == nil {
		return nil
	}
	class.static_fields = util.rz_list_newf(util.free)
	class.instance_fields = util.rz_list_newf(util.free)
	class.direct_methods = util.rz_list_newf(util.free)
	class.virtual_methods = util.rz_list_newf(util.free)
	if !load_class(reader, class, offset, ids) {
		class_free(class)
		return nil
	}
	return class
}

@(private = "file")
method_key :: #force_inline proc "contextless" (class_idx: u16, method: ^Dex_Method_Id) -> u64 {
	return u64(class_idx) << 48 | u64(method.proto_idx) << 32 | u64(method.name_idx)
}

// Methods which a class only inherits have the code of the method in its
// superclass. The order of the table decides how far the code is inherited.
@(private = "file")
resolve_inherited_methods :: proc "contextless" (dex: ^Bin_Dex) -> bool {
	class_defs, method_ids := util.pointers(dex.class_defs), util.pointers(dex.method_ids)
	if len(class_defs) == 0 || len(method_ids) == 0 {
		return true
	}
	methods := util.ht_up_new(nil, nil)
	defer util.ht_up_free(methods)
	classes := cache_new_array(^Dex_Class_Def, DEX_MAX_TYPES)
	defer util.free(classes)
	if methods == nil || classes == nil {
		return false
	}
	// The first definition of a class and of a method counts.
	#reverse for pointer in class_defs {
		class := (^Dex_Class_Def)(pointer)
		classes[class.class_idx] = class
	}
	for pointer in method_ids {
		method := (^Dex_Method_Id)(pointer)
		util.ht_up_insert(methods, method_key(method.class_idx, method), method)
	}
	for pointer in method_ids {
		method := (^Dex_Method_Id)(pointer)
		class := classes[method.class_idx]
		if method.code_offset != 0 || class == nil {
			continue
		}
		inherited := (^Dex_Method_Id)(util.ht_up_find(methods, method_key(class.superclass_idx, method), nil))
		if inherited != nil {
			method.code_offset = inherited.code_offset
			method.code_size = inherited.code_size
		}
	}
	return true
}

// Returns the address of a new relocation.
@(private = "file")
add_relocation :: #force_inline proc "contextless" (dex: ^Bin_Dex) -> u64 {
	address := dex.relocs_offset + u64(dex.relocs_size)
	dex.relocs_size += size_of(u16)
	return address
}

@(private = "file")
relocate_methods :: proc "contextless" (dex: ^Bin_Dex, methods: ^util.List) {
	ids := util.pointers(dex.method_ids)
	for node := methods.head; node != nil; node = node.next {
		method := (^Dex_Encoded_Method)(node.val)
		if method.code_offset != 0 {
			continue
		}
		id := (^Dex_Method_Id)(ids[method.method_idx]) if method.method_idx < u64(len(ids)) else nil
		if id != nil && id.code_offset != 0 {
			method.code_offset = id.code_offset
			method.code_size = u32(id.code_size)
			continue
		}
		method.code_offset = add_relocation(dex)
		method.code_size = size_of(u16)
		if id != nil {
			id.code_offset = method.code_offset
			id.code_size = size_of(u16)
		}
	}
}

// Give each method without code an own 'return-void', so that references to
// imported methods have a target.
@(private = "file")
create_relocations :: proc "contextless" (dex: ^Bin_Dex) -> bool {
	dex.relocs_size = 0
	for pointer in util.pointers(dex.method_ids) {
		method := (^Dex_Method_Id)(pointer)
		if method.code_offset == 0 {
			method.code_offset = add_relocation(dex)
			method.code_size = size_of(u16)
		}
	}
	for pointer in util.pointers(dex.class_defs) {
		class := (^Dex_Class_Def)(pointer)
		relocate_methods(dex, class.direct_methods)
		relocate_methods(dex, class.virtual_methods)
	}
	if dex.relocs_size == 0 {
		return true
	}
	dex.relocs_code = ([^]u8)(util.malloc(c.size_t(dex.relocs_size)))
	if dex.relocs_code == nil {
		return false
	}
	code := ([^]u16)(dex.relocs_code)[:dex.relocs_size / size_of(u16)]
	for &instruction in code {
		instruction = RETURN_VOID
	}
	dex.relocs_buffer = util.rz_buf_new_with_bytes(dex.relocs_code, u64(dex.relocs_size))
	return dex.relocs_buffer != nil
}

@(private = "file")
read_header :: proc "contextless" (reader: ^Reader, dex: ^Bin_Dex) -> bool {
	// These can be incomplete, the read of the next value fails then.
	util.rz_buf_read(reader.buffer, &dex.magic[0], size_of(dex.magic))
	util.rz_buf_read(reader.buffer, &dex.version[0], size_of(dex.version))
	dex.checksum_offset = util.rz_buf_tell(reader.buffer) + reader.base
	read_next(reader, &dex.checksum) or_return
	dex.signature_offset = util.rz_buf_tell(reader.buffer) + reader.base
	util.rz_buf_read(reader.buffer, &dex.signature[0], size_of(dex.signature))

	// file_size ... data_offset are in the same order as in the file.
	values := ([^]u32)(&dex.file_size)[:VALUE_COUNT]
	for &value in values {
		read_next(reader, &value) or_return
	}
	Table :: struct {
		offset, count, entry_size: u32,
	}
	tables := [?]Table {
		{dex.string_ids_offset, dex.string_ids_size, size_of(u32)},
		{dex.type_ids_offset, dex.type_ids_size, size_of(u32)},
		{dex.proto_ids_offset, dex.proto_ids_size, size_of(Raw_Proto)},
		{dex.field_ids_offset, dex.field_ids_size, size_of(Raw_Member)},
		{dex.method_ids_offset, dex.method_ids_size, size_of(Raw_Member)},
	}
	for table in tables {
		if u64(table.offset) + u64(table.count) * u64(table.entry_size) >= reader.size {
			return false
		}
	}
	return(
		dex.class_defs_size == 0 ||
		u64(dex.class_defs_offset) + u64(dex.class_defs_size) * RAW_CLASS_SIZE <= reader.size \
	)
}

@(private = "file")
VALUE_COUNT :: 20
#assert(offset_of(Bin_Dex, data_offset) == offset_of(Bin_Dex, file_size) + (VALUE_COUNT - 1) * size_of(u32))

// Read the count entries of a table.
@(private = "file")
load_table :: #force_inline proc "contextless" (
	reader: ^Reader,
	table: ^util.Pointer_Vector,
	offset, count: u32,
	entry_size: u64,
	$load: proc "contextless" (reader: ^Reader, offset: u64) -> ^$T,
) -> bool {
	if count > 0 && util.rz_vector_reserve(&table.v, c.size_t(count)) == nil {
		return false
	}
	position := u64(offset)
	for _ in 0 ..< count {
		entry := load(reader, position)
		if entry == nil {
			return false
		}
		append_pointer(table, entry)
		position += entry_size
	}
	return true
}

@(private = "file")
load_types :: proc "contextless" (reader: ^Reader, dex: ^Bin_Dex) -> bool {
	count := dex.type_ids_size
	dex.types = cache_new_array(u32, u64(count))
	if dex.types == nil {
		return false
	}
	seek(reader, u64(dex.type_ids_offset)) or_return
	size := u64(count) * size_of(u32)
	if size == 0 || util.rz_buf_read(reader.buffer, ([^]u8)(dex.types), size) == i64(size) {
		return true
	}
	seek(reader, u64(dex.type_ids_offset)) or_return
	for &type in dex.types[:count] {
		read_next(reader, &type) or_return
	}
	return true
}

@(private = "file")
load :: proc "contextless" (reader: ^Reader, dex: ^Bin_Dex) -> bool {
	if i64(reader.size) < MINIMUM_SIZE {
		log_error("dex bin: invalid buffer size (size < 116)\n", "dex_parse")
		return false
	}
	dex.header_offset = reader.base
	dex.relocs_offset = reader.base + DEX_RELOC_ADDRESS
	read_header(reader, dex) or_return

	string_at :: proc "contextless" (reader: ^Reader, offset: u64) -> ^Dex_String {
		string_offset: u32
		return string_new(reader, string_offset) if cache_read(reader.buffer, offset, &string_offset) else nil
	}
	load_table(reader, dex.strings, dex.string_ids_offset, dex.string_ids_size, size_of(u32), string_at) or_return
	load_types(reader, dex) or_return
	load_table(reader, dex.proto_ids, dex.proto_ids_offset, dex.proto_ids_size, size_of(Raw_Proto), proto_new) or_return
	load_table(reader, dex.field_ids, dex.field_ids_offset, dex.field_ids_size, size_of(Raw_Member), field_new) or_return
	load_table(reader, dex.method_ids, dex.method_ids_offset, dex.method_ids_size, size_of(Raw_Member), method_new) or_return

	if dex.class_defs_size > 0 && util.rz_vector_reserve(&dex.class_defs.v, c.size_t(dex.class_defs_size)) == nil {
		return false
	}
	ids := util.pointers(dex.method_ids)
	for i in 0 ..< u64(dex.class_defs_size) {
		class := class_new(reader, u64(dex.class_defs_offset) + i * RAW_CLASS_SIZE, ids)
		if class == nil {
			return false
		}
		append_pointer(dex.class_defs, class)
	}
	return resolve_inherited_methods(dex) && create_relocations(dex)
}

@(export)
rz_bin_dex_free :: proc "c" (dex: ^Bin_Dex) {
	if dex == nil {
		return
	}
	util.rz_pvector_free(dex.strings)
	util.rz_pvector_free(dex.proto_ids)
	util.rz_pvector_free(dex.field_ids)
	util.rz_pvector_free(dex.method_ids)
	util.rz_pvector_free(dex.class_defs)
	util.rz_buf_free(dex.relocs_buffer)
	util.free(dex.types)
	util.free(dex.relocs_code)
	util.free(dex)
}

// Parse the file at the cursor of a buffer. All offsets of the result are
// relative to base. Returns nil if the file is malformed.
@(export)
rz_bin_dex_new :: proc "c" (buffer: ^util.Buffer, base: u64, database: ^util.Sdb) -> ^Bin_Dex {
	if !util.precondition(buffer != nil) {
		return nil
	}
	dex := cache_new(Bin_Dex)
	if dex == nil {
		return nil
	}
	dex.strings = util.rz_pvector_new(string_free)
	dex.proto_ids = util.rz_pvector_new(proto_free)
	dex.field_ids = util.rz_pvector_new(util.free)
	dex.method_ids = util.rz_pvector_new(util.free)
	dex.class_defs = util.rz_pvector_new(class_free)
	size := util.rz_buf_size(buffer)
	reader := Reader{buffer, size, base, size * MAX_COPIES_OF_FILE}
	if dex.strings == nil ||
	   dex.proto_ids == nil ||
	   dex.field_ids == nil ||
	   dex.method_ids == nil ||
	   dex.class_defs == nil ||
	   !load(&reader, dex) {
		rz_bin_dex_free(dex)
		return nil
	}
	return dex
}
