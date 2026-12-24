// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2019 GustavoLCR <gugulcr@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// Set in a type or name which is a number and not an offset.
@(private = "file")
IS_NUMBER :: 0x8000

@(private = "file")
Type_Info :: struct {
	type:     u16,
	count:    u16,
	reserved: u32,
}

@(private = "file")
Name_Info :: struct {
	// In units of the alignment, like the size.
	offset: u16,
	size:   u16,
	flags:  u16,
	id:     u16,
	handle: u16,
	usage:  u16,
}

#assert(size_of(Type_Info) == 8)
#assert(size_of(Name_Info) == 12)

@(private = "file", rodata)
TYPE_NAMES := [?]cstring {
	1  = "CURSOR",
	2  = "BITMAP",
	3  = "ICON",
	4  = "MENU",
	5  = "DIALOG",
	6  = "STRING",
	7  = "FONTDIR",
	8  = "FONT",
	9  = "ACCELERATOR",
	10 = "RCDATA",
	11 = "MESSAGETABLE",
	12 = "GROUP_CURSOR",
	14 = "GROUP_ICON",
	15 = "NAMETABLE",
	16 = "VERSION",
	17 = "DLGINCLUDE",
	19 = "PLUGPLAY",
	20 = "VXD",
	21 = "ANICURSOR",
	22 = "ANIICON",
	23 = "HTML",
	24 = "MANIFEST",
}

@(private = "file")
type_name :: proc "contextless" (type: u16) -> cstring {
	if int(type) < len(TYPE_NAMES) && TYPE_NAMES[type] != nil {
		return util.rz_str_dup(TYPE_NAMES[type])
	}
	return util.rz_str_newf("UNKNOWN (%d)", c.int(type))
}

@(private = "file")
free_entry :: proc "c" (value: rawptr) {
	util.free(rawptr((^Ne_Resource_Entry)(value).name))
	util.free(value)
}

@(private = "file")
free_resource :: proc "c" (value: rawptr) {
	resource := (^Ne_Resource)(value)
	util.free(rawptr(resource.name))
	util.rz_list_free(resource.entries)
	util.free(resource)
}

// Append the resources of a type as far as they can be read.
@(private = "file")
load_entries :: proc "contextless" (
	resource: ^Ne_Resource,
	buffer: ^util.Buffer,
	table: u64,
	offset: ^u64,
	count: u16,
	shift: u16,
) {
	for _ in 0 ..< count {
		info: Name_Info
		MEMBERS :: size_of(Name_Info) / size_of(u16)
		if !le_read_integers(buffer, offset, ([^]u16)(&info)[:MEMBERS]) {
			return
		}
		entry := new_zeroed(Ne_Resource_Entry)
		if entry == nil {
			return
		}
		entry.offset = u32(info.offset) << shift
		entry.size = u32(info.size) << shift
		entry.flags = info.flags
		if info.id & IS_NUMBER != 0 {
			entry.name = util.rz_str_newf("%d", c.int(info.id &~ IS_NUMBER))
		} else {
			name_offset := table + u64(info.id)
			entry.name, _ = ne_read_text(buffer, &name_offset)
		}
		if util.rz_list_append(resource.entries, entry) == nil {
			free_entry(entry)
			return
		}
	}
}

// The table has groups of resources with the same type.
ne_load_resources :: proc "contextless" (file: ^Ne_File, buffer: ^util.Buffer) -> bool {
	file.resources = util.rz_list_newf(free_resource)
	if file.resources == nil {
		return false
	}
	header := file.header
	if header.resource_table == header.resident_names {
		// The resident names follow the resource table, so there is none.
		return true
	}
	table := u64(header.resource_table) + u64(file.header_offset)
	offset := table
	shift: u16
	le_read(buffer, &offset, &shift) or_return
	if shift > 31 {
		return false
	}
	for {
		info: Type_Info
		if !le_read_record(buffer, &offset, &info, {2, 2, 4}) || info.type == 0 {
			break
		}
		resource := new_zeroed(Ne_Resource)
		if resource == nil {
			break
		}
		resource.entries = util.rz_list_newf(free_entry)
		if resource.entries == nil || util.rz_list_append(file.resources, resource) == nil {
			free_resource(resource)
			break
		}
		if info.type & IS_NUMBER != 0 {
			resource.name = type_name(info.type &~ IS_NUMBER)
		} else {
			name_offset := table + u64(info.type)
			resource.name, _ = ne_read_text(buffer, &name_offset)
		}
		load_entries(resource, buffer, table, &offset, info.count, shift)
	}
	return true
}

@(private = "file")
flag_names :: proc "contextless" (flags: u16) -> cstring {
	text: util.String_Buffer
	util.rz_strbuf_init(&text)
	add :: proc "contextless" (text: ^util.String_Buffer, name: cstring) {
		if text.length != 0 {
			util.rz_strbuf_append(text, ", ")
		}
		util.rz_strbuf_append(text, name)
	}
	if flags & NE_RESOURCE_MOVABLE != 0 {
		add(&text, "MOVABLE")
	}
	if flags & NE_RESOURCE_PURE != 0 {
		add(&text, "PURE")
	}
	if flags & NE_RESOURCE_PRELOAD != 0 {
		add(&text, "PRELOAD")
	}
	if text.length == 0 {
		if flags != 0 {
			util.rz_strbuf_appendf(&text, "FLAGS %u", c.uint(flags))
		} else {
			util.rz_strbuf_append(&text, "NONE")
		}
	}
	return cstring(util.rz_strbuf_drain_nofree(&text))
}

ne_resources :: proc "contextless" (file: ^Ne_File) -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_resource_free)))
	if result == nil {
		return nil
	}
	node := file.resources.head
	for value in next_value(&node) {
		resource := (^Ne_Resource)(value)
		entry_node := resource.entries.head
		for element in next_value(&entry_node) {
			entry := (^Ne_Resource_Entry)(element)
			added := new_zeroed(Bin_Resource)
			if added == nil {
				break
			}
			added.name = util.rz_str_newf("%s %s", resource.name, entry.name)
			if added.name == nil || !append_pointer(result, added) {
				rz_bin_resource_free(added)
				break
			}
			added.time = util.rz_str_dup("-")
			added.language = util.rz_str_dup("-")
			added.vaddr = u64(entry.offset)
			added.paddr = u64(entry.offset)
			added.size = u64(entry.size)
			added.type = flag_names(entry.flags)
		}
	}
	return result
}
