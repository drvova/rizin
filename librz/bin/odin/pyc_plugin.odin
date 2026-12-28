// SPDX-FileCopyrightText: 2016-2020 c0riolis
// SPDX-FileCopyrightText: 2016-2020 x0urc3
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

@(private = "file")
MAGIC_SIZE :: 4

@(private = "file")
context_of :: #force_inline proc "contextless" (file: ^Bin_File) -> ^Pyc_Context {
	return (^Pyc_Context)(file.o.bin_obj)
}

@(private = "file")
find_release :: proc "contextless" (buffer: ^util.Buffer) -> (release: int, ok: bool) {
	magic: u32
	if !buffer_read(buffer, 0, &magic) {
		magic = 0
	}
	return pyc_find_release(magic)
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	if util.rz_buf_size(buffer) <= MAGIC_SIZE {
		return false
	}
	_, ok := find_release(buffer)
	return c.bool(ok)
}

@(private = "file")
free_vector :: proc "contextless" (vector: ^^util.Pointer_Vector) {
	util.rz_pvector_free(vector^)
	vector^ = nil
}

@(private = "file")
clear_objects :: proc "contextless" (pyc: ^Pyc_Context) {
	util.rz_list_free(pyc.shared)
	pyc.shared = nil
	free_vector(&pyc.interned_table)
	free_vector(&pyc.refs)
	free_vector(&pyc.objects)
	free_vector(&pyc.sections_cache)
	free_vector(&pyc.symbols_cache)
	free_vector(&pyc.strings_cache)
}

@(private = "file")
new_objects :: proc "contextless" (pyc: ^Pyc_Context) -> ^util.List {
	pyc.shared = util.rz_list_newf(util.List_Free(rawptr(util.rz_list_free)))
	pyc.interned_table = util.rz_pvector_new(nil)
	pyc.refs = util.rz_pvector_new(nil)
	pyc.objects = util.rz_pvector_new(pyc_free_object)
	pyc.sections_cache = util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_section_free)))
	pyc.symbols_cache = util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_symbol_free)))
	pyc.strings_cache = util.rz_pvector_new(rz_bin_string_free)
	pyc.symbols_ordinal = 0
	codes := util.rz_list_new()
	if pyc.shared == nil ||
	   pyc.interned_table == nil ||
	   pyc.refs == nil ||
	   pyc.objects == nil ||
	   pyc.sections_cache == nil ||
	   pyc.symbols_cache == nil ||
	   pyc.strings_cache == nil ||
	   codes == nil ||
	   util.rz_list_append(pyc.shared, codes) == nil {
		util.rz_list_free(codes)
		clear_objects(pyc)
		return nil
	}
	return codes
}

// Return the size of the header, which the first code object follows. It is the magic
// number and the time stamp of the source, since Python 3.3a1 also the size of the
// source (PEP 3147) and since Python 3.7a4 a set of flags (PEP 552). The fields can have
// any value, so the code object cannot be searched for.
@(private = "file")
header_size :: proc "contextless" (release: int) -> u64 {
	V0_9 :: 0x9494
	V3_3A0 :: 0x0c80
	V3_3A1 :: 0x0c8a
	V3_7A3 :: 0x0d3f
	switch {
	case pyc_is_within(release, V0_9, V3_3A0):
		return 8
	case pyc_is_within(release, V3_3A1, V3_7A3):
		return 12
	}
	return 16
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	pyc := new_zeroed(Pyc_Context)
	if pyc == nil {
		return false
	}
	if release, ok := find_release(buffer); ok {
		pyc.version = pyc_version_of(release)
		pyc.code_start_offset = header_size(release)
	} else {
		pyc.version.magic = max(u32)
	}
	object.bin_obj = pyc
	return true
}

// Whether a type in the file is the one of a code object. Python before 1.0 has
// another one.
@(private = "file")
is_code_type :: proc "contextless" (type: u8, magic: u32) -> bool {
	#partial switch Pyc_Type(type &~ PYC_FLAG_REF) {
	case .Code:
		return true
	case .Code_V0:
		return magic == 0x00949494 || magic == 0x0099be2a || magic == 0x0099be3a || magic == 0x00999901
	}
	return false
}

// Return the offset of the instructions of the first code object, or of itself if they
// are cut off.
@(private = "file")
find_entry :: proc "contextless" (pyc: ^Pyc_Context, buffer: ^util.Buffer) -> u64 {
	offset := pyc.code_start_offset
	type: u8
	if !buffer_read(buffer, offset, &type) || !is_code_type(type, pyc.version.magic) {
		return 0
	}
	util.rz_buf_seek(buffer, i64(offset + size_of(type)), util.BUFFER_SEEK_SET)
	return pyc_find_instructions(pyc, buffer) or_else offset
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	V0_9 :: 0x9494
	V3_6 :: 0x0d16
	version := &context_of(file).version
	release, ok := pyc_find_release(version.magic)
	if !ok {
		log_error("Cannot find pyc target_magic.\n", "info")
		return nil
	}
	result := new_zeroed(Bin_Info)
	if result == nil {
		return nil
	}
	result.file = util.rz_str_dup(file.file)
	result.type = util.rz_str_newf("Python %s byte-compiled file", version.version)
	result.bclass = util.rz_str_dup("Python byte-compiled file")
	result.rclass = util.rz_str_dup("pyc")
	result.arch = util.rz_str_dup("pyc")
	result.machine = util.rz_str_newf("Python %s VM (rev %s)", version.version, version.revision)
	result.os = util.rz_str_dup("any")
	result.bits = 16 if pyc_is_within(release, V0_9, V3_6) else 8
	// The plugins for the instructions get the version from here.
	result.cpu = util.rz_str_dup(version.version)
	return result
}

// This is the first request which needs the objects, so it parses them for the
// others.
@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	pyc := context_of(file)
	result := util.rz_pvector_new(util.free)
	entry := new_zeroed(Bin_Addr)
	if result == nil || entry == nil {
		util.free(entry)
		util.rz_pvector_free(result)
		return nil
	}
	offset := find_entry(pyc, file.buf)
	entry.paddr = offset
	entry.vaddr = offset
	append_pointer(result, entry)

	clear_objects(pyc)
	codes := new_objects(pyc)
	if codes == nil {
		util.rz_pvector_free(result)
		return nil
	}
	util.rz_buf_seek(file.buf, i64(pyc.code_start_offset), util.BUFFER_SEEK_SET)
	pyc_parse(pyc, file.buf, codes)
	return result
}

@(private = "file")
baddr :: proc "c" (file: ^Bin_File) -> u64 {
	return 0
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return bin_share_elements(context_of(file).sections_cache)
}

@(private = "file")
symbols :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return bin_share_elements(context_of(file).symbols_cache)
}

@(private = "file")
strings :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	cache := context_of(file).strings_cache
	return bin_copy_strings(cache) if cache != nil else nil
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	pyc := context_of(file)
	clear_objects(pyc)
	util.free(pyc)
	file.o.bin_obj = nil
}

@(private = "file")
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	if !util.precondition(file != nil && file.o != nil && file.o.bin_obj != nil) {
		return nil
	}
	pyc := context_of(file)
	root := util.rz_structured_data_new_map()
	if root == nil {
		return nil
	}
	output := util.rz_structured_data_map_add_map(root, "pyc")
	if output == nil {
		util.rz_structured_data_free(root)
		return nil
	}
	version := &pyc.version
	util.rz_structured_data_map_add_unsigned(output, "magic", u64(version.magic), true)
	util.rz_structured_data_map_add_string(output, "python_version", version.version if version.version != nil else "")
	util.rz_structured_data_map_add_string(output, "revision", version.revision if version.revision != nil else "")
	util.rz_structured_data_map_add_unsigned(output, "code_start_offset", pyc.code_start_offset, true)
	return root
}

@(export)
rz_bin_plugin_pyc: Bin_Plugin = {
	name          = "pyc",
	desc          = "Python byte-compiled",
	license       = "LGPL3",
	author        = "c0riolis",
	info          = info,
	load_buffer   = load_buffer,
	check_buffer  = check_buffer,
	entries       = entries,
	sections      = sections,
	baddr         = baddr,
	symbols       = symbols,
	strings       = strings,
	destroy       = destroy,
	bin_structure = structure,
}
