// SPDX-FileCopyrightText: 2008-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2019 inisider <inisider@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// A version resource consists of nested blocks which are aligned to 4 bytes, with a
// header, a key in UTF-16 and then a value or other blocks. Nothing is stored if a
// part of it is malformed.

@(private = "file")
Reader :: struct($A: typeid) {
	buffer:  ^util.Buffer,
	size:    u64,
	address: A,
}

@(private = "file")
Block_Header :: struct {
	// Without the padding after the block.
	length:       u16,
	value_length: u16,
	// 0 for binary values, 1 for text.
	type:         u16,
}

@(private = "file")
log_field :: proc "contextless" (format, block, field: cstring, location := #caller_location) {
	util.rz_log("pe", #file, u32(location.line), .Info, nil, format, block, field)
}

@(private = "file")
align :: proc "contextless" (reader: ^Reader($A)) {
	reader.address = (reader.address + 3) &~ 3
}

@(private = "file")
has_bytes :: proc "contextless" (reader: ^Reader($A), size: u64) -> bool {
	address := u64(reader.address)
	return address <= reader.size && size <= reader.size - address
}

@(private = "file")
read_field :: proc "contextless" (reader: ^Reader($A), block, name: cstring) -> (value: u16, ok: bool) {
	if !buffer_read(reader.buffer, u64(reader.address), &value) {
		log_field("read (%s %s)\n", block, name)
		return 0, false
	}
	reader.address += size_of(value)
	return value, true
}

@(private = "file")
read_block_header :: proc "contextless" (
	reader: ^Reader($A),
	name: cstring,
	can_have_value: bool,
) -> (
	header: Block_Header,
	ok: bool,
) {
	header.length = read_field(reader, name, "wLength") or_return
	header.value_length = read_field(reader, name, "wValueLength") or_return
	if header.value_length != 0 && !can_have_value {
		log_field("check (%s %s)\n", name, "wValueLength")
		return
	}
	header.type = read_field(reader, name, "wType") or_return
	if header.type > 1 {
		log_field("check (%s %s)\n", name, "wType")
		return
	}
	return header, true
}

// Fails if the next characters, with the NUL, are different. Only the key of the
// first block can be different without a message.
@(private = "file")
read_key :: proc "contextless" (reader: ^Reader($A), $KEY: string, block: cstring, is_first := false) -> bool {
	expected: string = KEY
	key: [len(KEY) + 1]u16
	size := util.rz_buf_read_at(reader.buffer, u64(reader.address), ([^]u8)(&key), size_of(key))
	// The rest of a key which is cut by the end of the file is different.
	if size < 1 || (size < size_of(key) && expected != "Translation") {
		log_field("read (%s %s)\n", block, "szKey")
		return false
	}
	reader.address += size_of(key)
	is_equal := key[len(KEY)] == 0
	for i in 0 ..< len(KEY) {
		is_equal &&= key[i] == u16(expected[i])
	}
	if !is_equal && !is_first {
		log_field("check (%s %s)\n", block, "szKey")
	}
	return is_equal
}

// Stores the blocks up to end as namespaces with a number after their name. Returns
// how many there are.
@(private = "file")
parse_children :: proc "contextless" (
	reader: ^Reader($A),
	sdb: ^util.Sdb,
	end: A,
	parse: proc "contextless" (reader: ^Reader(A)) -> (sdb: ^util.Sdb, ok: bool),
	key_format, block, child: cstring,
) -> (
	count: c.int,
	ok: bool,
) {
	align(reader)
	for end > reader.address {
		// The database is nil if there is nothing to store.
		database, is_valid := parse(reader)
		if !is_valid {
			log_text(.Info, "bad parsing %s\n", child, "pe")
			return count, false
		}
		key: [32]u8 = ---
		util.snprintf(raw_data(&key), len(key), key_format, count)
		pe_set_namespace(sdb, cstring(raw_data(&key)), database)
		count += 1
		align(reader)
	}
	return count, true
}

// Pairs of a language and a code page.
@(private = "file")
parse_translation :: proc "contextless" (reader: ^Reader($A)) -> (sdb: ^util.Sdb, ok: bool) {
	header := read_block_header(reader, "Var", true) or_return
	read_key(reader, "Translation", "Var") or_return
	align(reader)
	count := int(header.value_length) / size_of(u32)
	if count == 0 {
		log_field("check (%s %s)\n", "Var", "numOfValues")
		return nil, false
	}
	values := ([^]u32)(util.malloc(uint(header.value_length)))
	if values == nil {
		return nil, false
	}
	defer util.free(values)
	length := u64(header.value_length)
	if util.rz_buf_read_at(reader.buffer, u64(reader.address), ([^]u8)(values), length) != i64(length) {
		log_field("read (%s %s)\n", "Var", "Value")
		return nil, false
	}
	reader.address += A(length)
	sdb = util.sdb_new0()
	for value, i in values[:count] {
		key: [32]u8 = ---
		util.snprintf(raw_data(&key), len(key), "%d", c.int(i))
		util.sdb_num_set(sdb, cstring(raw_data(&key)), u64(value))
	}
	return sdb, true
}

@(private = "file")
parse_var_file_info :: proc "contextless" (reader: ^Reader($A)) -> ^util.Sdb {
	start := reader.address
	header, ok := read_block_header(reader, "VarFileInfo", false)
	if !ok || !read_key(reader, "VarFileInfo", "VarFileInfo") {
		return nil
	}
	sdb := util.sdb_new0()
	_, ok = parse_children(
		reader,
		sdb,
		start + A(header.length),
		parse_translation,
		"var%d",
		"VarFileInfo",
		"Var",
	)
	if !ok {
		util.sdb_free(sdb)
		return nil
	}
	return sdb
}

@(private = "file")
store_encoded :: proc "contextless" (sdb: ^util.Sdb, key: cstring, bytes: []u8) {
	encoded := util.sdb_encode(raw_data(bytes), c.int(len(bytes)))
	util.sdb_set(sdb, key, cstring(encoded))
	util.free(encoded)
}

// A name and its value, for example "FileVersion" and "1.0".
@(private = "file")
parse_string :: proc "contextless" (reader: ^Reader($A)) -> (sdb: ^util.Sdb, ok: bool) {
	start := reader.address
	if !has_bytes(reader, size_of(Block_Header)) {
		return nil, false
	}
	header := read_block_header(reader, "String", true) or_return
	// All parts are in the block, only the last character of a key without a NUL can
	// be cut by its end.
	length := int(header.length)
	block := ([^]u8)(util.malloc(uint(length) + 1))
	if block == nil {
		return nil, false
	}
	defer util.free(block)
	available := int(min(reader.size - u64(start), u64(length) + 1))
	if util.rz_buf_read_at(reader.buffer, u64(start), block, u64(available)) != i64(available) {
		log_field("read (%s %s)\n", "String", "Value")
		return nil, false
	}
	key_start := size_of(Block_Header)
	key_end := key_start
	for key_end < length {
		if key_end + size_of(u16) > available {
			return nil, false
		}
		is_terminator := block[key_end] == 0 && block[key_end + 1] == 0
		key_end += size_of(u16)
		if is_terminator {
			break
		}
	}
	reader.address = start + A(key_end)
	align(reader)
	// The padding after the key can end after the block.
	value_start := int(reader.address - start)
	value_length := 0
	if value_start < length {
		value_length = min(int(header.value_length) * size_of(u16), length - value_start)
	}
	if !has_bytes(reader, u64(value_length)) {
		return nil, false
	}
	reader.address += A(value_length)
	if key_end == key_start {
		return nil, true
	}
	sdb = util.sdb_new0()
	store_encoded(sdb, "key", block[key_start:key_end])
	store_encoded(sdb, "value", block[value_start:][:value_length] if value_length > 0 else block[:0])
	return sdb, true
}

// The strings for a language and a code page, whose numbers are the key.
@(private = "file")
parse_string_table :: proc "contextless" (reader: ^Reader($A)) -> (sdb: ^util.Sdb, ok: bool) {
	start := reader.address
	header := read_block_header(reader, "StringTable", false) or_return
	// 8 hexadecimal digits and a NUL.
	key: [9]u16
	if !buffer_read(reader.buffer, u64(reader.address), &key) {
		log_field("read (%s %s)\n", "StringTable", "szKey")
		return nil, false
	}
	reader.address += size_of(key)
	sdb = util.sdb_new0()
	store_encoded(sdb, "key", ([^]u8)(&key)[:size_of(key)])
	count: c.int
	count, ok = parse_children(
		reader,
		sdb,
		start + A(header.length),
		parse_string,
		"string%d",
		"StringTable",
		"String",
	)
	if ok && count == 0 {
		log_field("check (%s %s)\n", "StringTable", "numOfChildren")
	}
	if !ok || count == 0 {
		util.sdb_free(sdb)
		return nil, false
	}
	return sdb, true
}

@(private = "file")
parse_string_file_info :: proc "contextless" (reader: ^Reader($A)) -> ^util.Sdb {
	start := reader.address
	header, ok := read_block_header(reader, "StringFileInfo", false)
	if !ok || !read_key(reader, "StringFileInfo", "StringFileInfo") {
		return nil
	}
	sdb := util.sdb_new0()
	count: c.int
	count, ok = parse_children(
		reader,
		sdb,
		start + A(header.length),
		parse_string_table,
		"stringtable%d",
		"StringFileInfo",
		"StringTable",
	)
	if ok && count == 0 {
		log_field("check (%s %s)\n", "StringFileInfo", "numOfChildren")
	}
	if !ok || count == 0 {
		util.sdb_free(sdb)
		return nil
	}
	return sdb
}

// The names of the 32 bit members of VS_FIXEDFILEINFO.
@(private = "file", rodata)
fixed_file_info_names := [?]cstring {
	"Signature",
	"StrucVersion",
	"FileVersionMS",
	"FileVersionLS",
	"ProductVersionMS",
	"ProductVersionLS",
	"FileFlagsMask",
	"FileFlags",
	"FileOS",
	"FileType",
	"FileSubType",
	"FileDateMS",
	"FileDateLS",
}

@(private = "file")
parse_fixed_file_info :: proc "contextless" (reader: ^Reader($A), length: u16) -> ^util.Sdb {
	SIGNATURE :: 0xfeef04bd
	values: [len(fixed_file_info_names)]u32
	if int(length) != size_of(values) {
		pe_log(.Info, "check (VS_VERSIONINFO wValueLength != sizeof PE_VS_FIXEDFILEINFO)\n")
		return nil
	}
	if !has_bytes(reader, size_of(values)) {
		return nil
	}
	if !buffer_read(reader.buffer, u64(reader.address), &values) {
		pe_log(.Info, "read (VS_VERSIONINFO Value)\n")
		return nil
	}
	if values[0] != SIGNATURE {
		util.rz_log(
			"pe",
			#file,
			#line,
			.Info,
			nil,
			"check (PE_VS_FIXEDFILEINFO signature) 0x%08x\n",
			c.uint(values[0]),
		)
		return nil
	}
	reader.address += size_of(values)
	align(reader)
	sdb := util.sdb_new0()
	for value, i in values {
		util.sdb_num_set(sdb, fixed_file_info_names[i], u64(value))
	}
	return sdb
}

// Parses the block for strings if the first letter of its key is S, otherwise the
// one with the translations.
@(private = "file")
parse_file_info :: proc "contextless" (
	reader: ^Reader($A),
	letter: u8,
	strings, variables: ^^util.Sdb,
) -> bool {
	if letter == 'S' {
		strings^ = parse_string_file_info(reader)
		if strings^ == nil {
			pe_log(.Info, "bad parsing (VS_VERSIONINFO StringFileInfo)\n")
			return false
		}
	} else {
		variables^ = parse_var_file_info(reader)
		if variables^ == nil {
			pe_log(.Info, "bad parsing (VS_VERSIONINFO VarFileInfo)\n")
			return false
		}
	}
	return true
}

@(private = "file")
parse_children_of_version :: proc "contextless" (
	reader: ^Reader($A),
	end: A,
	strings, variables: ^^util.Sdb,
) -> bool {
	MIN_CHILD_SIZE :: 12
	if end <= reader.address {
		return true
	}
	if !has_bytes(reader, MIN_CHILD_SIZE) {
		return false
	}
	letter: u8
	if !buffer_read(reader.buffer, u64(reader.address) + size_of(Block_Header), &letter) {
		pe_log(.Info, "read (VS_VERSIONINFO Children V or S)\n")
		return false
	}
	if letter != 'S' && letter != 'V' {
		pe_log(.Info, "bad type (VS_VERSIONINFO Children)\n")
		return false
	}
	parse_file_info(reader, letter, strings, variables) or_return
	align(reader)
	if end <= reader.address {
		return true
	}
	parse_file_info(reader, 'V' if letter == 'S' else 'S', strings, variables) or_return
	if end > reader.address {
		pe_log(.Info, "bad parsing (VS_VERSIONINFO wLength left)\n")
		return false
	}
	return true
}

@(private = "file")
parse_version :: proc "contextless" (reader: ^Reader($A)) -> (sdb: ^util.Sdb, length: u16) {
	start := reader.address
	if !has_bytes(reader, size_of(Block_Header)) {
		return nil, 0
	}
	header, ok := read_block_header(reader, "VS_VERSIONINFO", true)
	if !ok || !has_bytes(reader, len("VS_VERSION_INFO\x00") * size_of(u16)) {
		return nil, 0
	}
	if !read_key(reader, "VS_VERSION_INFO", "VS_VERSIONINFO", true) {
		return nil, 0
	}
	align(reader)
	fixed, strings, variables: ^util.Sdb
	if header.value_length != 0 {
		fixed = parse_fixed_file_info(reader, header.value_length)
		if fixed == nil {
			return nil, 0
		}
	}
	if !parse_children_of_version(reader, start + A(header.length), &strings, &variables) {
		util.sdb_free(fixed)
		util.sdb_free(strings)
		util.sdb_free(variables)
		return nil, 0
	}
	sdb = util.sdb_new0()
	pe_set_namespace(sdb, "fixed_file_info", fixed)
	pe_set_namespace(sdb, "var_file_info", variables)
	pe_set_namespace(sdb, "string_file_info", strings)
	return sdb, header.length
}

// Stores the content of a version resource as namespace vs_version_info.
pe_store_version :: proc "contextless" (bin: ^Pe_Object($A), data: ^Pe_Resource_Data_Entry) {
	sdb := util.sdb_new0()
	if sdb == nil {
		return
	}
	address := pe_rva_to_paddr(bin, A(data.offset_to_data))
	end := address + A(data.size)
	reader := Reader(A){bin.b, bin.size, address}
	for count: c.int = 0; address < end && u64(address) < bin.size; count += 1 {
		reader.address = address
		version, length := parse_version(&reader)
		if version == nil {
			break
		}
		key: [64]u8 = ---
		util.snprintf(raw_data(&key), len(key), "VS_VERSIONINFO%d", count)
		pe_set_namespace(sdb, cstring(raw_data(&key)), version)
		if length == 0 {
			break
		}
		reader.address = address + A(length)
		align(&reader)
		address = reader.address
	}
	pe_set_namespace(bin.kv, "vs_version_info", sdb)
}
