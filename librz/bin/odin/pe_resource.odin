// SPDX-FileCopyrightText: 2008-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2019 inisider <inisider@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

@(private = "file")
RESOURCE_TYPE_VERSION :: 16

// The highest bit of the members of an entry.
@(private = "file")
IS_OFFSET :: 0x8000_0000

@(private = "file")
language_name :: proc "contextless" (id: u32) -> cstring {
	switch id {
	case 0x00:
		return "LANG_NEUTRAL"
	case 0x7f:
		return "LANG_INVARIANT"
	case 0x36:
		return "LANG_AFRIKAANS"
	case 0x1c:
		return "LANG_ALBANIAN "
	case 0x01:
		return "LANG_ARABIC"
	case 0x2b:
		return "LANG_ARMENIAN"
	case 0x4d:
		return "LANG_ASSAMESE"
	case 0x2c:
		return "LANG_AZERI"
	case 0x2d:
		return "LANG_BASQUE"
	case 0x23:
		return "LANG_BELARUSIAN"
	case 0x45:
		return "LANG_BENGALI"
	case 0x02:
		return "LANG_BULGARIAN"
	case 0x03:
		return "LANG_CATALAN"
	case 0x04:
		return "LANG_CHINESE"
	case 0x1a:
		return "LANG_CROATIAN"
	case 0x05:
		return "LANG_CZECH"
	case 0x06:
		return "LANG_DANISH"
	case 0x65:
		return "LANG_DIVEHI"
	case 0x13:
		return "LANG_DUTCH"
	case 0x09:
		return "LANG_ENGLISH"
	case 0x25:
		return "LANG_ESTONIAN"
	case 0x38:
		return "LANG_FAEROESE"
	case 0x29:
		return "LANG_FARSI"
	case 0x0b:
		return "LANG_FINNISH"
	case 0x0c:
		return "LANG_FRENCH"
	case 0x56:
		return "LANG_GALICIAN"
	case 0x37:
		return "LANG_GEORGIAN"
	case 0x07:
		return "LANG_GERMAN"
	case 0x08:
		return "LANG_GREEK"
	case 0x47:
		return "LANG_GUJARATI"
	case 0x0d:
		return "LANG_HEBREW"
	case 0x39:
		return "LANG_HINDI"
	case 0x0e:
		return "LANG_HUNGARIAN"
	case 0x0f:
		return "LANG_ICELANDIC"
	case 0x21:
		return "LANG_INDONESIAN"
	case 0x10:
		return "LANG_ITALIAN"
	case 0x11:
		return "LANG_JAPANESE"
	case 0x4b:
		return "LANG_KANNADA"
	case 0x60:
		return "LANG_KASHMIRI"
	case 0x3f:
		return "LANG_KAZAK"
	case 0x57:
		return "LANG_KONKANI"
	case 0x12:
		return "LANG_KOREAN"
	case 0x40:
		return "LANG_KYRGYZ"
	case 0x26:
		return "LANG_LATVIAN"
	case 0x27:
		return "LANG_LITHUANIAN"
	case 0x2f:
		return "LANG_MACEDONIAN"
	case 0x3e:
		return "LANG_MALAY"
	case 0x4c:
		return "LANG_MALAYALAM"
	case 0x58:
		return "LANG_MANIPURI"
	case 0x4e:
		return "LANG_MARATHI"
	case 0x50:
		return "LANG_MONGOLIAN"
	case 0x61:
		return "LANG_NEPALI"
	case 0x14:
		return "LANG_NORWEGIAN"
	case 0x48:
		return "LANG_ORIYA"
	case 0x15:
		return "LANG_POLISH"
	case 0x16:
		return "LANG_PORTUGUESE"
	case 0x46:
		return "LANG_PUNJABI"
	case 0x18:
		return "LANG_ROMANIAN"
	case 0x19:
		return "LANG_RUSSIAN"
	case 0x4f:
		return "LANG_SANSKRIT"
	case 0x59:
		return "LANG_SINDHI"
	case 0x1b:
		return "LANG_SLOVAK"
	case 0x24:
		return "LANG_SLOVENIAN"
	case 0x0a:
		return "LANG_SPANISH "
	case 0x41:
		return "LANG_SWAHILI"
	case 0x1d:
		return "LANG_SWEDISH"
	case 0x5a:
		return "LANG_SYRIAC"
	case 0x49:
		return "LANG_TAMIL"
	case 0x44:
		return "LANG_TATAR"
	case 0x4a:
		return "LANG_TELUGU"
	case 0x1e:
		return "LANG_THAI"
	case 0x1f:
		return "LANG_TURKISH"
	case 0x22:
		return "LANG_UKRAINIAN"
	case 0x20:
		return "LANG_URDU"
	case 0x43:
		return "LANG_UZBEK"
	case 0x2a:
		return "LANG_VIETNAMESE"
	case 0x3c:
		return "LANG_GAELIC"
	case 0x3a:
		return "LANG_MALTESE"
	case 0x28:
		return "LANG_MAORI"
	case 0x17:
		return "LANG_RHAETO_ROMANCE"
	case 0x3b:
		return "LANG_SAAMI"
	case 0x2e:
		return "LANG_SORBIAN"
	case 0x30:
		return "LANG_SUTU"
	case 0x31:
		return "LANG_TSONGA"
	case 0x32:
		return "LANG_TSWANA"
	case 0x33:
		return "LANG_VENDA"
	case 0x34:
		return "LANG_XHOSA"
	case 0x35:
		return "LANG_ZULU"
	case 0x8f:
		return "LANG_ESPERANTO"
	case 0x90:
		return "LANG_WALON"
	case 0x91:
		return "LANG_CORNISH"
	case 0x92:
		return "LANG_WELSH"
	case 0x93:
		return "LANG_BRETON"
	}
	return "UNKNOWN"
}

@(private = "file")
new_type_name :: proc "contextless" (type: u16) -> cstring {
	name: cstring
	switch type {
	case 1:
		name = "CURSOR"
	case 2:
		name = "BITMAP"
	case 3:
		name = "ICON"
	case 4:
		name = "MENU"
	case 5:
		name = "DIALOG"
	case 6:
		name = "STRING"
	case 7:
		name = "FONTDIR"
	case 8:
		name = "FONT"
	case 9:
		name = "ACCELERATOR"
	case 10:
		name = "RCDATA"
	case 11:
		name = "MESSAGETABLE"
	case 12:
		name = "GROUP_CURSOR"
	case 14:
		name = "GROUP_ICON"
	case 16:
		name = "VERSION"
	case 17:
		name = "DLGINCLUDE"
	case 19:
		name = "PLUGPLAY"
	case 20:
		name = "VXD"
	case 21:
		name = "ANICURSOR"
	case 22:
		name = "ANIICON"
	case 23:
		name = "HTML"
	case 24:
		name = "MANIFEST"
	case:
		return util.rz_str_newf("UNKNOWN (%d)", c.int(type))
	}
	return util.rz_str_dup(name)
}

@(private = "file")
free_resource :: proc "c" (data: rawptr) {
	resource := (^Pe_Resource)(data)
	if resource != nil {
		util.free(rawptr(resource.name))
		util.free(rawptr(resource.timestr))
		util.free(resource.data)
		util.free(rawptr(resource.type))
		util.free(rawptr(resource.language))
		util.free(resource)
	}
}

pe_init_resource_directory :: proc "contextless" (bin: ^Pe_Object($A)) {
	address := pe_rva_to_paddr(bin, A(bin.data_directory[.Resource].virtual_address))
	if address == 0 {
		return
	}
	bin.resources = util.rz_list_newf(free_resource)
	directory := (^Pe_Resource_Directory)(util.malloc(size_of(Pe_Resource_Directory)))
	if bin.resources == nil || directory == nil {
		util.free(directory)
		return
	}
	if !buffer_read_record(bin.b, u64(address), directory) {
		pe_log(.Info, "read (resource directory)\n")
		util.free(directory)
		return
	}
	bin.resource_directory = directory
	bin.resource_directory_offset = u64(address)
}

// Resources are in a tree, usually with the levels type, name and language.
@(private = "file")
Directory :: struct {
	header: Pe_Resource_Directory,
	// Relative to the first directory.
	offset: u64,
	type:   u16,
	// Of the entry of the parent. The name is borrowed and nil if there is none.
	id:     u16,
	name:   cstring,
	depth:  int,
}

@(private = "file")
entry_count :: proc "contextless" (directory: ^Pe_Resource_Directory) -> int {
	return int(directory.number_of_named_entries) + int(directory.number_of_id_entries)
}

// Returns the name with one byte per UTF-16 unit, or nil if a character is 0 or not
// in the file. It is owned by the caller.
@(private = "file")
new_entry_name :: proc "contextless" (buffer: ^util.Buffer, address: u64, length: u16) -> cstring {
	count := int(length)
	name := ([^]u8)(util.calloc(uint(count) * 2 + 1, 1))
	if name == nil || count == 0 {
		return cstring(name)
	}
	// The high byte of the last character is not used.
	size := u64(count) * 2 - 1
	if util.rz_buf_read_at(buffer, address, name, size) != i64(size) {
		util.free(name)
		return nil
	}
	for i in 0 ..< count {
		name[i] = name[i * 2]
		if name[i] == 0 {
			util.free(name)
			return nil
		}
	}
	name[count] = 0
	return cstring(name)
}

// Returns whether the next entry can be read.
@(private = "file")
append_resource :: proc "contextless" (
	bin: ^Pe_Object($A),
	directory: ^Directory,
	entry: Pe_Resource_Directory_Entry,
) -> bool {
	offset := bin.resource_directory_offset + u64(entry.offset_to_data)
	if offset > bin.size || offset + size_of(Pe_Resource_Data_Entry) > bin.size {
		return false
	}
	data: Pe_Resource_Data_Entry
	if !pe_read_partly(bin.b, offset, &data) {
		pe_log(.Error, "read (resource data entry)\n")
		return false
	}
	if directory.type == RESOURCE_TYPE_VERSION {
		address := pe_rva_to_paddr(bin, A(data.offset_to_data))
		if address == 0 || address % size_of(u32) != 0 {
			pe_log(.Info, "bad address of version info\n")
			return true
		}
	}
	resource := (^Pe_Resource)(util.calloc(1, size_of(Pe_Resource)))
	stored_data := (^Pe_Resource_Data_Entry)(util.malloc(size_of(Pe_Resource_Data_Entry)))
	if resource == nil || stored_data == nil {
		util.free(resource)
		util.free(stored_data)
		return false
	}
	stored_data^ = data
	timestamp := directory.header.time_date_stamp
	// Some tools store a date of DOS, which only the time of the file reveals.
	file_timestamp := u32(util.sdb_num_get(bin.kv, "image_file_header.TimeDateStamp"))
	if util.rz_time_stamp_is_dos_format(file_timestamp, timestamp) {
		timestamp = util.rz_time_dos_time_stamp_to_posix(timestamp)
	}
	resource.timestr = util.rz_time_stamp_to_str(timestamp)
	resource.type = new_type_name(directory.type)
	resource.language = util.rz_str_dup(language_name(entry.name & 0x3ff))
	resource.data = stored_data
	if directory.name != nil {
		resource.name = util.rz_str_dup(directory.name)
	} else {
		resource.name = util.rz_str_newf("%d", c.int(directory.id))
	}
	util.rz_list_append(bin.resources, resource)
	return true
}

// Appends the resources in the directory and in those below it. Entries which are
// in visited are parsed already, and stop the directory.
@(private = "file")
append_directory :: proc "contextless" (bin: ^Pe_Object($A), directory: ^Directory, visited: ^util.HtUU) {
	count := entry_count(&directory.header)
	if count > PE_MAX_RESOURCES || directory.depth > PE_MAX_RESOURCE_DEPTH {
		return
	}
	base := bin.resource_directory_offset
	for i in 0 ..< u64(count) {
		offset :=
			base +
			directory.offset +
			size_of(Pe_Resource_Directory) +
			i * size_of(Pe_Resource_Directory_Entry)
		if util.ht_uu_find(visited, offset, nil) != 0 {
			return
		}
		util.ht_uu_insert(visited, offset, 1)
		if offset > bin.size || offset + size_of(Pe_Resource_Directory_Entry) > bin.size {
			return
		}
		entry: Pe_Resource_Directory_Entry
		if !buffer_read_record(bin.b, offset, &entry) {
			pe_log(.Error, "read resource entry\n")
			return
		}
		has_name := entry.name & IS_OFFSET != 0
		name_offset := base + u64(entry.name &~ IS_OFFSET)
		name_length: u16
		if has_name && !buffer_read(bin.b, name_offset, &name_length) {
			return
		}
		if entry.offset_to_data & IS_OFFSET == 0 {
			if !append_resource(bin, directory, entry) {
				return
			}
			continue
		}
		child := Directory {
			offset = u64(entry.offset_to_data &~ IS_OFFSET),
			type   = directory.type,
			id     = u16(entry.name),
			depth  = directory.depth + 1,
		}
		if !buffer_read_record(bin.b, base + child.offset, &child.header) {
			pe_log(.Error, "parsing resource directory\n")
			continue
		}
		if has_name {
			child.name = new_entry_name(bin.b, name_offset + size_of(name_length), name_length)
		}
		append_directory(bin, &child, visited)
		util.free(rawptr(child.name))
	}
}

@(private = "file")
append_resources :: proc "contextless" (bin: ^Pe_Object($A), visited: ^util.HtUU) {
	base := bin.resource_directory_offset
	for i in 0 ..< u64(entry_count(bin.resource_directory)) {
		offset := base + size_of(Pe_Resource_Directory) + i * size_of(Pe_Resource_Directory_Entry)
		util.ht_uu_insert(visited, offset, 1)
		if offset > bin.size || offset + size_of(Pe_Resource_Directory_Entry) > bin.size {
			return
		}
		entry: Pe_Resource_Directory_Entry
		if !buffer_read_record(bin.b, offset, &entry) {
			pe_log(.Error, "read resource directory entry\n")
			return
		}
		if entry.offset_to_data & IS_OFFSET == 0 {
			continue
		}
		child := Directory {
			offset = u64(entry.offset_to_data &~ IS_OFFSET),
			type   = u16(entry.name),
			depth  = 1,
		}
		if buffer_read_record(bin.b, base + child.offset, &child.header) {
			append_directory(bin, &child, visited)
		} else {
			pe_log(.Error, "parsing resource directory\n")
		}
	}
}

@(private = "file")
resource_key :: proc "contextless" (key: ^[64]u8, format: cstring, index: c.int) -> cstring {
	util.snprintf(raw_data(key), len(key), format, index)
	return cstring(raw_data(key))
}

@(private = "file")
store_resources :: proc "contextless" (bin: ^Pe_Object($A)) {
	sdb := util.sdb_new0()
	if sdb == nil {
		return
	}
	index: c.int
	node := bin.resources.head
	for data in next_value(&node) {
		resource := (^Pe_Resource)(data)
		key: [64]u8 = ---
		address := pe_rva_to_va(bin, A(resource.data.offset_to_data))
		util.sdb_set(sdb, resource_key(&key, "resource.%d.timestr", index), resource.timestr)
		util.sdb_num_set(sdb, resource_key(&key, "resource.%d.vaddr", index), u64(address))
		util.sdb_set(sdb, resource_key(&key, "resource.%d.name", index), resource.name)
		util.sdb_num_set(sdb, resource_key(&key, "resource.%d.size", index), u64(resource.data.size))
		util.sdb_set(sdb, resource_key(&key, "resource.%d.type", index), resource.type)
		util.sdb_set(sdb, resource_key(&key, "resource.%d.language", index), resource.language)
		index += 1
	}
	pe_set_namespace(bin.kv, "pe_resource", sdb)
}

// Appends all resources to those of the object and stores them in its database.
pe_parse_resources :: proc "contextless" (bin: ^Pe_Object($A)) {
	if bin.resource_directory == nil {
		return
	}
	if entry_count(bin.resource_directory) > PE_MAX_RESOURCES {
		pe_log(.Error, "Cannot parse resource directory\n")
		return
	}
	// Directories can contain themselves.
	visited := util.ht_uu_new()
	if visited == nil {
		return
	}
	append_resources(bin, visited)
	util.ht_uu_free(visited)
	// Only the last version resource is kept, so the others are not parsed.
	for node := bin.resources.tail; node != nil; node = node.prev {
		resource := (^Pe_Resource)(node.val)
		if util.strcmp(resource.type, "VERSION") == 0 {
			pe_store_version(bin, resource.data)
			break
		}
	}
	store_resources(bin)
}

// Adds child as a namespace, which becomes its only owner. Nil is ignored.
pe_set_namespace :: proc "contextless" (sdb: ^util.Sdb, name: cstring, child: ^util.Sdb) {
	util.sdb_ns_set(sdb, name, child)
	util.sdb_free(child)
}
