// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2015-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

// The image of the heap of the Android Runtime.

@(private = "file")
Header :: struct {
	magic:          [4]u8,
	version:        [4]u8,
	image_base:     u32,
	image_size:     u32,
	bitmap_offset:  u32,
	bitmap_size:    u32,
	checksum:       u32,
	oat_file_begin: u32,
	oat_data_begin: u32,
	oat_data_end:   u32,
	oat_file_end:   u32,
	// Distance by which the image was relocated.
	patch_delta:    i32,
	// Address of the array of objects needed to initialize.
	image_roots:    u32,
	compile_pic:    u32,
}
#assert(size_of(Header) == 56)

@(private = "file")
Art_Object :: struct {
	kv:     ^util.Sdb,
	header: Header,
	buffer: ^util.Buffer,
}

@(private = "file")
art_of :: #force_inline proc "contextless" (file: ^Bin_File) -> ^Art_Object {
	return (^Art_Object)(file.o.bin_obj)
}

@(private = "file")
load_header :: proc "contextless" (art: ^Art_Object) {
	if util.rz_buf_size(art.buffer) < size_of(Header) {
		return
	}
	header := &art.header
	// Values which can't be read are 0.
	util.rz_buf_fread_at(art.buffer, 0, ([^]u8)(header), "8c12i", 1)
	Value :: struct {
		key:   cstring,
		value: u32,
	}
	set :: proc "contextless" (kv: ^util.Sdb, entry: Value) {
		text: [16]u8
		util.snprintf(&text[0], len(text), "0x%x", entry.value)
		util.sdb_set(kv, entry.key, cstring(&text[0]))
	}
	set(art.kv, {"img.base", header.image_base})
	set(art.kv, {"img.size", header.image_size})
	set(art.kv, {"art.checksum", header.checksum})
	version := [4]u8{header.version[0], header.version[1], header.version[2], 0}
	util.sdb_set(art.kv, "art.version", cstring(&version[0]))
	set(art.kv, {"oat.begin", header.oat_file_begin})
	set(art.kv, {"oat.end", header.oat_file_end})
	set(art.kv, {"oat_data.begin", header.oat_data_begin})
	set(art.kv, {"oat_data.end", header.oat_data_end})
	set(art.kv, {"patch_delta", u32(header.patch_delta)})
	set(art.kv, {"image_roots", header.image_roots})
	set(art.kv, {"compile_pic", header.compile_pic})
}

@(private = "file")
get_sdb :: proc "c" (file: ^Bin_File) -> ^util.Sdb {
	if file.o == nil {
		return nil
	}
	art := art_of(file)
	return art.kv if art != nil else nil
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	art := new_zeroed(Art_Object)
	if art == nil {
		return false
	}
	art.kv = util.sdb_new0()
	if art.kv == nil {
		util.free(art)
		return false
	}
	art.buffer = util.rz_buf_ref(buffer)
	load_header(art)
	util.sdb_ns_set(sdb, "info", art.kv)
	object.bin_obj = art
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	art := art_of(file)
	util.rz_buf_free(art.buffer)
	util.sdb_free(art.kv)
	util.free(art)
}

@(private = "file")
get_baddr :: proc "c" (file: ^Bin_File) -> u64 {
	art := art_of(file)
	return u64(art.header.image_base) if art != nil else 0
}

@(private = "file")
get_strings :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return nil
}

@(private = "file")
get_info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	if !util.precondition(file != nil && file.o != nil && file.o.bin_obj != nil) {
		return nil
	}
	info := new_zeroed(Bin_Info)
	if info == nil {
		return nil
	}
	header := &art_of(file).header
	info.file = util.rz_str_dup(file.file)
	info.type = util.rz_str_dup("ART")
	version := new_zeroed_array(u8, 5)
	if version != nil {
		copy(version[:3], header.version[:3])
	}
	info.bclass = cstring(version)
	info.rclass = util.rz_str_dup("program")
	info.os = util.rz_str_dup("android")
	info.subsystem = util.rz_str_dup("unknown")
	info.machine = util.rz_str_dup("arm")
	info.arch = util.rz_str_dup("arm")
	info.has_va = true
	info.has_pie = header.compile_pic != 0
	info.bits = 16
	info.dbg_info = BIN_DBG_STRIPPED
	return info
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	magic: [4]u8
	return buffer_read(buffer, 0, &magic) && magic == {'a', 'r', 't', '\n'}
}

@(private = "file")
get_entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	entries := util.rz_pvector_new(util.free)
	entry := new_zeroed(Bin_Addr) if entries != nil else nil
	if entry != nil {
		append_pointer(entries, entry)
	}
	return entries
}

@(private = "file")
get_sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	art := art_of(file)
	if art == nil {
		return nil
	}
	free_section :: proc "c" (value: rawptr) {
		rz_bin_section_free((^Bin_Section)(value))
	}
	sections := util.rz_pvector_new(free_section)
	if sections == nil {
		return nil
	}
	add :: proc "contextless" (sections: ^util.Pointer_Vector, name: cstring, size, vsize: u64, paddr, vaddr, permissions: u32) {
		section := new_zeroed(Bin_Section)
		if section == nil {
			return
		}
		section.name = util.rz_str_dup(name)
		section.size = size
		section.vsize = vsize
		section.paddr = u64(paddr)
		section.vaddr = u64(vaddr)
		section.perm = permissions
		append_pointer(sections, section)
	}
	// The size of a section wraps if its end is before its start.
	header := &art.header
	bitmap_size := u64(header.bitmap_size)
	oat_size := u64(header.oat_file_end - header.oat_file_begin)
	oat_data_size := u64(header.oat_data_end - header.oat_data_begin)
	READ_EXECUTE :: io.PERM_R | io.PERM_X
	add(sections, "load", util.rz_buf_size(file.buf), u64(header.image_size), 0, header.image_base, io.PERM_R)
	add(
		sections,
		"bitmap",
		bitmap_size,
		bitmap_size,
		header.bitmap_offset,
		header.image_base + header.bitmap_offset,
		READ_EXECUTE,
	)
	add(sections, "oat", oat_size, oat_size, header.bitmap_offset, header.oat_file_begin, READ_EXECUTE)
	add(sections, "oat_data", oat_data_size, oat_data_size, header.bitmap_offset, header.oat_data_begin, io.PERM_R)
	return sections
}

@(export)
rz_bin_plugin_art: Bin_Plugin = {
	name         = "art",
	desc         = "Android Runtime",
	license      = "LGPL3",
	author       = "pancake",
	get_sdb      = get_sdb,
	load_buffer  = load_buffer,
	destroy      = destroy,
	check_buffer = check_buffer,
	baddr        = get_baddr,
	maps         = rz_bin_maps_of_file_sections,
	sections     = get_sections,
	entries      = get_entries,
	strings      = get_strings,
	info         = get_info,
}
