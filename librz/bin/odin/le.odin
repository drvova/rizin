// SPDX-FileCopyrightText: 2019 GustavoLCR <gugulcr@gmail.com>
// SPDX-FileCopyrightText: 2023 svr <svr.work@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// Read a little endian value and move the offset behind it.
le_read :: #force_inline proc "contextless" (buffer: ^util.Buffer, offset: ^u64, value: ^$T) -> bool {
	buffer_read(buffer, offset^, value) or_return
	offset^ += size_of(T)
	return true
}

// Read little endian integers which follow each other without padding. They are read
// one by one because the count which a sparse buffer returns depends on the range.
le_read_integers :: proc "contextless" (buffer: ^util.Buffer, offset: ^u64, integers: []$T) -> bool {
	for &integer in integers {
		le_read(buffer, offset, &integer) or_return
	}
	return true
}

// Read a record which consists of integers of the given sizes without padding.
le_read_record :: proc "contextless" (buffer: ^util.Buffer, offset: ^u64, record: ^$T, sizes: []u8) -> bool {
	target := ([^]u8)(record)
	for size in sizes {
		if util.rz_buf_read_at(buffer, offset^, target, u64(size)) != i64(size) {
			return false
		}
		offset^ += u64(size)
		target = target[size:]
	}
	return true
}

// Read a text with a length in the first byte. An empty one is nil. Fails if
// there are other characters than ASCII.
le_read_text :: proc "contextless" (buffer: ^util.Buffer, offset: ^u64) -> (text: cstring, ok: bool) {
	length: u8
	le_read(buffer, offset, &length) or_return
	if length == 0 {
		return nil, true
	}
	content := new_zeroed_array(u8, u64(length) + 1)
	if content == nil {
		return
	}
	if util.rz_buf_read_at(buffer, offset^, content, u64(length)) != i64(length) {
		util.free(content)
		return
	}
	offset^ += u64(length)
	for character in content[:length] {
		if character == 0 || character > 127 {
			util.free(content)
			return
		}
	}
	return cstring(content), true
}

le_objects :: #force_inline proc "contextless" (file: ^Le_File) -> []Le_Object_Entry {
	return file.objects[:file.header.objcnt]
}

le_pages :: #force_inline proc "contextless" (file: ^Le_File) -> []Le_Page {
	return file.le_pages[:file.header.mpages]
}

le_maps :: #force_inline proc "contextless" (file: ^Le_File) -> []Le_Map {
	return vector_elements(file.le_maps, Le_Map)
}

// Returns the offset in the file, or 0 if there is none for the address.
le_file_offset :: proc "contextless" (file: ^Le_File, address: u32) -> u64 {
	for &m in le_maps(file) {
		offset := address - m.vaddr
		if address >= m.vaddr && offset < m.vsize {
			return m.paddr + u64(offset) if offset < m.size else 0
		}
	}
	return 0
}

// Find the header, and the last MZ header in front of it. The file can be
// - the program only,
// - a stub for DOS and the program (MZ, LE),
// - bound to a DOS extender (MZ, BW, MZ, LE).
// Every header must be behind the previous one. See [3].
@(private = "file")
find_headers :: proc "contextless" (buffer: ^util.Buffer) -> (mz_offset, le_offset: u64, ok: bool) {
	offset: u64
	for {
		magic: [2]u8
		buffer_read(buffer, offset, &magic) or_return
		is_mz: bool
		switch magic {
		case {'L', 'E'}, {'L', 'X'}, {'L', 'C'}:
			return mz_offset, offset, true
		case {'M', 'Z'}:
			is_mz = true
			bound: u32
			buffer_read(buffer, offset + 0x3c, &bound) or_return
			if bound & 0xffff != 0 {
				mz_offset = offset
				offset += u64(bound)
				continue
			}
		case {'B', 'W'}:
		case:
			return
		}
		last_page_size, page_count: u16
		buffer_read(buffer, offset + 2, &last_page_size) or_return
		buffer_read(buffer, offset + 4, &page_count) or_return
		next := offset + (u64(page_count) - u64(is_mz)) * 512 + u64(last_page_size)
		if next <= offset {
			return
		}
		offset = next
	}
}

@(private = "file", rodata)
HEADER_SIZES := [?]u8{0 = 2, 1 ..= 2 = 1, 3 = 4, 4 ..= 5 = 2, 6 ..= 46 = 4}
#assert(len(HEADER_SIZES) == intrinsics.type_struct_field_count(Le_Header))

// See [1] 3.2.
@(private = "file")
load_header :: proc "contextless" (file: ^Le_File) -> bool {
	file.mz_off, file.le_off = find_headers(file.buf) or_return
	header := new_zeroed(Le_Header)
	if header == nil {
		return false
	}
	file.header = header
	offset := file.le_off
	le_read_record(file.buf, &offset, header, HEADER_SIZES[:]) or_return
	if header.border != 0 || header.worder != 0 {
		util.rz_log(
			"le",
			#file,
			#line,
			.Error,
			nil,
			"LE: only little-endian byte and word order is supported, got (%d, %d), expected (0, 0).\n",
			c.int(header.border),
			c.int(header.worder),
		)
		return false
	}
	file.is_le = header.magic == {'L', 'E'}
	return true
}

// See [1] 3.4. A library which only forwards has no objects.
@(private = "file")
load_objects :: proc "contextless" (file: ^Le_File) -> bool {
	count := file.header.objcnt
	if count == 0 {
		return true
	}
	offset := file.le_off + u64(file.header.objtab)
	if util.rz_buf_size(file.buf) < offset + u64(count) * size_of(Le_Object_Entry) {
		return false
	}
	file.objects = new_zeroed_array(Le_Object_Entry, u64(count))
	if file.objects == nil {
		return false
	}
	MEMBERS :: size_of(Le_Object_Entry) / size_of(u32)
	return le_read_integers(file.buf, &offset, ([^]u32)(file.objects)[:u64(count) * MEMBERS])
}

@(private = "file")
load_module_names :: proc "contextless" (file: ^Le_File) -> bool {
	file.imp_mod_names = util.rz_pvector_new(util.free)
	if file.imp_mod_names == nil {
		return false
	}
	offset := file.le_off + u64(file.header.impmod)
	size := util.rz_buf_size(file.buf)
	for _ in 0 ..< file.header.impmodcnt {
		if offset >= size {
			break
		}
		name := le_read_text(file.buf, &offset) or_break
		if !append_pointer(file.imp_mod_names, rawptr(name)) {
			util.free(rawptr(name))
			return false
		}
	}
	return true
}

@(private = "file")
module_type :: proc "contextless" (header: ^Le_Header) -> cstring {
	switch header.mflags & LE_MODULE_TYPE_MASK {
	case LE_MODULE_TYPE_EXE:
		return "Program module (EXE)"
	case LE_MODULE_TYPE_DLL:
		return "Library module (DLL)"
	case LE_MODULE_TYPE_PDD:
		return "Physical Device Driver"
	case LE_MODULE_TYPE_VDD:
		return "Virtual Device Driver"
	}
	return "Unknown"
}

@(private = "file")
system_name :: proc "contextless" (header: ^Le_Header) -> cstring {
	switch header.os {
	case 1:
		return "OS/2"
	case 2:
		return "Windows"
	case 3:
		return "DOS 4.x"
	case 4:
		return "Windows 386"
	case 5:
		return "IBM Microkernel Personality Neutral"
	}
	return "Unknown"
}

@(private = "file")
processor :: proc "contextless" (header: ^Le_Header) -> (name, arch: cstring) {
	switch header.cpu {
	case 1:
		return "80286", "x86"
	case 2:
		return "80386", "x86"
	case 3:
		return "80486", "x86"
	case 0x20:
		return "N10", "i860"
	case 0x21:
		return "N11", "i860"
	case 0x40:
		return "r3000", "mips"
	case 0x41:
		return "r6000", "mips"
	case 0x42:
		return "r4000", "mips"
	}
	return "Unknown", "Unknown"
}

// Fill a file which has the buffer. Returns the part which failed, or nil.
@(private = "file")
load :: proc "contextless" (file: ^Le_File) -> (failed: cstring) {
	if !load_header(file) {
		return ", unable to load file header."
	}
	header := file.header
	if header.objcnt != 0 {
		file.buf_patched = util.rz_buf_new_sparse_overlay(file.buf, .Sparse)
		if file.buf_patched == nil {
			return ", unable to load file header."
		}
	} else {
		util.rz_log(
			"le",
			#file,
			#line,
			.Warn,
			nil,
			"LE: binary has no code, probably a forwarder-only library.\n",
		)
	}
	file.type = module_type(header)
	file.cpu, file.arch = processor(header)
	file.os = system_name(header)
	offset := file.le_off + u64(header.restab)
	file.modname, _ = le_read_text(file.buf, &offset)

	if !load_objects(file) {
		return ", unable to load objects."
	}
	if !le_load_pages(file) {
		return ", unable to load data pages."
	}
	if !le_create_maps(file) {
		return ", unable to build maps."
	}
	file.imports = util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_import_free)))
	file.symbols = util.rz_list_newf(util.List_Free(rawptr(rz_bin_symbol_free)))
	if file.imports == nil || file.symbols == nil || !load_module_names(file) || !le_load_entries(file) {
		return ", unable to load imports."
	}
	if !le_load_fixups(file) || !le_apply_fixups(file) {
		return ", unable to load and apply relocations."
	}
	return nil
}

le_free :: proc "contextless" (file: ^Le_File) {
	if file == nil {
		return
	}
	util.free(file.header)
	util.free(rawptr(file.modname))
	util.rz_buf_free(file.buf_patched)
	util.free(file.objects)
	util.free(file.le_pages)
	util.rz_vector_free(file.le_maps)
	util.rz_pvector_free(file.imp_mod_names)
	util.rz_list_free(file.symbols)
	util.rz_vector_free(file.le_entries)
	util.rz_pvector_free(file.imports)
	util.ht_pp_free(file.le_import_ht)
	util.rz_list_free(file.le_relocs)
	util.free(file)
}

// Borrows the buffer. Returns nil on failure.
le_new :: proc "contextless" (buffer: ^util.Buffer) -> ^Le_File {
	failed: cstring = ", unable to load file header."
	file := new_zeroed(Le_File)
	if file != nil {
		file.buf = buffer
		failed = load(file)
		if failed == nil {
			return file
		}
	}
	util.rz_log("le", #file, #line, .Error, nil, "LE: loading binary failed%s\n", failed)
	le_free(file)
	return nil
}

le_is_file :: proc "contextless" (buffer: ^util.Buffer) -> bool {
	_, _, ok := find_headers(buffer)
	return ok
}

// Whether index is the number of one of count elements. Numbers start at 1.
le_is_number :: #force_inline proc "contextless" (number: $T, count: u64) -> bool where intrinsics.type_is_unsigned(T) {
	return number != 0 && u64(number) <= count
}
