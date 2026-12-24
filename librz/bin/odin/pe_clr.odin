// SPDX-FileCopyrightText: 2008-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2019 inisider <inisider@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import util "rz:util/odin"

pe_init_clr :: proc "contextless" (bin: ^Pe_Object($A)) {
	directory := bin.data_directory[.Com_Descriptor].virtual_address
	bin.clr = pe_new_clr(bin.b, u64(pe_rva_to_paddr(bin, A(directory))))
	if bin.clr != nil {
		metadata := pe_rva_to_paddr(bin, A(bin.clr.header.metadata_directory_address))
		pe_init_metadata(bin.clr, bin.b, u64(metadata), bin.big_endian != 0)
	}
}

// Returns a string of the heap, owned by the caller, or nil if it is not valid.
@(private = "file")
new_name :: proc "contextless" (clr: ^Pe_Clr, offset: u32) -> cstring {
	// Longer identifiers are not valid, and many entries can refer to the same long
	// string.
	MAX_LENGTH :: 1023
	return cstring(util.rz_buf_get_nstring(clr.strings, u64(offset), MAX_LENGTH, true))
}

// The type which the methods belong to.
@(private = "file")
Type_Cursor :: struct {
	clr:       ^Pe_Clr,
	next:      ^util.List_Node,
	name:      cstring,
	namespace: cstring,
	// The number of the first method of the next type.
	end:       u32,
}

@(private = "file")
free_cursor :: proc "contextless" (cursor: ^Type_Cursor) {
	util.free(rawptr(cursor.name))
	util.free(rawptr(cursor.namespace))
}

@(private = "file")
next_type :: proc "contextless" (cursor: ^Type_Cursor) -> ^Pe_Type_Def {
	value, ok := next_value(&cursor.next)
	if !ok {
		return nil
	}
	type := (^Pe_Type_Def)(value)
	free_cursor(cursor)
	cursor.name = new_name(cursor.clr, type.name)
	cursor.namespace = new_name(cursor.clr, type.namespace)
	if cursor.next != nil {
		cursor.end = (^Pe_Type_Def)(cursor.next.val).method_list
	} else {
		cursor.end = u32(vector_length(cursor.clr.method_defs)) + 1
	}
	return type
}

@(private = "file")
is_native :: proc "contextless" (method: ^Pe_Method_Def) -> bool {
	IMPL_FLAG_NATIVE :: 1
	return method.impl_flags & IMPL_FLAG_NATIVE != 0
}

// Sets the addresses and the size of the code of a method.
@(private = "file")
locate_method :: proc "contextless" (
	bin: ^Pe_Object($A),
	method: ^Pe_Method_Def,
	symbol: ^Bin_Symbol,
) -> bool {
	symbol.vaddr = u64(pe_rva_to_va(bin, A(method.rva)))
	symbol.paddr = u64(pe_rva_to_paddr(bin, A(method.rva)))
	return is_native(method) || method.rva == 0 || pe_skip_method_header(bin.b, symbol)
}

@(private = "file")
new_method_name :: proc "contextless" (cursor: ^Type_Cursor, method: ^Pe_Method_Def) -> cstring {
	text :: proc "contextless" (text: cstring) -> cstring {
		return text if text != nil else ""
	}
	name := new_name(cursor.clr, method.name)
	defer util.free(rawptr(name))
	return util.rz_str_newf(
		"%s%s%s::%s",
		text(cursor.namespace),
		cstring("" if util.str_is_empty(cursor.namespace) else "::"),
		text(cursor.name),
		text(name),
	)
}

// Appends the methods up to the first one whose code is not in the file.
pe_append_clr_symbols :: proc "contextless" (bin: ^Pe_Object($A), symbols: ^util.Pointer_Vector) {
	if bin.clr == nil || bin.clr.method_defs == nil {
		return
	}
	methods := elements(bin.clr.method_defs, Pe_Method_Def)
	cursor := Type_Cursor {
		clr  = bin.clr,
		next = bin.clr.type_defs.head,
	}
	defer free_cursor(&cursor)
	start := u32(len(methods)) + 1
	if type := next_type(&cursor); type != nil {
		start = type.method_list
	}
	for method, i in methods {
		number := u32(i) + 1
		// Types without methods have the same start as the next type.
		for cursor.next != nil && number >= start && number >= cursor.end {
			next_type(&cursor)
		}
		symbol := (^Bin_Symbol)(util.calloc(1, size_of(Bin_Symbol)))
		if symbol == nil {
			return
		}
		symbol.name = new_method_name(&cursor, method)
		symbol.type = BIN_TYPE_FUNC_STR
		if !locate_method(bin, method, symbol) || !append_pointer(symbols, symbol) {
			rz_bin_symbol_free(symbol)
			return
		}
	}
}

// Returns the virtual address of the code of a method, or max(u64). The first method
// has the number 1.
pe_method_address :: proc "contextless" (bin: ^Pe_Object($A), number: int) -> u64 {
	if bin.clr == nil || !util.precondition(bin.clr.method_defs != nil) {
		return max(u64)
	}
	methods := elements(bin.clr.method_defs, Pe_Method_Def)
	if number < 1 || number > len(methods) {
		return max(u64)
	}
	symbol: Bin_Symbol
	return symbol.vaddr if locate_method(bin, methods[number - 1], &symbol) else max(u64)
}

// Appends the resources which are in this file. The index is that of the next
// resource.
pe_append_clr_resources :: proc "contextless" (
	bin: ^Pe_Object($A),
	resources: ^util.Pointer_Vector,
	index: uint,
) {
	VISIBILITY_MASK :: 0x7
	VISIBILITY_PUBLIC :: 1
	if bin.clr == nil || bin.clr.manifest_resources == nil || bin.clr.strings == nil {
		return
	}
	index := index
	base := bin.clr.header.resources_directory_address
	size := bin.clr.header.resources_directory_size
	// The size of a resource is before its content.
	length: u32
	if base == 0 || size < size_of(length) {
		return
	}
	for manifest in elements(bin.clr.manifest_resources, Pe_Manifest_Resource) {
		if manifest.implementation != 0 ||
		   manifest.offset > size ||
		   size - manifest.offset < size_of(length) ||
		   base + manifest.offset < base {
			continue
		}
		rva := base + manifest.offset
		paddr := u64(pe_rva_to_paddr(bin, A(rva)))
		if !buffer_read(bin.b, paddr, &length) || length > size - manifest.offset - size_of(length) {
			continue
		}
		name := new_name(bin.clr, manifest.name)
		if name == nil {
			continue
		}
		resource := (^Bin_Resource)(util.calloc(1, size_of(Bin_Resource)))
		if resource == nil {
			util.free(rawptr(name))
			return
		}
		is_public := manifest.flags & VISIBILITY_MASK == VISIBILITY_PUBLIC
		resource^ = {
			index    = index,
			name     = name,
			time     = util.rz_str_dup(""),
			type     = util.rz_str_dup("CLR_MANIFEST"),
			language = util.rz_str_dup("PUBLIC" if is_public else "PRIVATE"),
			paddr    = paddr + size_of(length),
			vaddr    = pe_image_base(bin) + u64(rva) + size_of(length),
			size     = u64(length),
		}
		index += 1
		if !append_pointer(resources, resource) {
			rz_bin_resource_free(resource)
			return
		}
	}
}

// Reads the length of a blob, which has 7, 14 or 29 bits.
@(private = "file")
read_blob_length :: proc "contextless" (
	buffer: ^util.Buffer,
	offset: u64,
) -> (
	length: u32,
	size: u64,
	ok: bool,
) {
	bytes: [4]u8
	count := util.rz_buf_read_at(buffer, offset, raw_data(&bytes), len(bytes))
	switch {
	case count >= 1 && bytes[0] & 0x80 == 0:
		return u32(bytes[0]), 1, true
	case count >= 2 && bytes[0] & 0xc0 == 0x80:
		return u32(bytes[0] & 0x3f) << 8 | u32(bytes[1]), 2, true
	case count >= 4 && bytes[0] & 0xe0 == 0xc0:
		return u32(transmute(u32be)bytes) & 0x1fff_ffff, 4, true
	}
	return
}

@(private = "file")
new_user_string :: proc "contextless" (buffer: ^util.Buffer, offset: u64, size: u32) -> ^Bin_String {
	bytes := ([^]u8)(util.malloc(uint(size)))
	if bytes == nil {
		return nil
	}
	defer util.free(bytes)
	if util.rz_buf_read_at(buffer, offset, bytes, u64(size)) != i64(size) {
		return nil
	}
	text := cstring(util.rz_str_utf16_to_utf8(bytes, uint(size), false))
	if util.str_is_empty(text) {
		util.free(rawptr(text))
		return nil
	}
	string := (^Bin_String)(util.calloc(1, size_of(Bin_String)))
	if string == nil {
		util.free(rawptr(text))
		return nil
	}
	string.string = text
	string.size = size
	string.length = size / size_of(u16)
	string.type = .Utf16_LE
	return string
}

// Appends the string literals which are not in the vector already.
pe_append_clr_strings :: proc "contextless" (bin: ^Pe_Object($A), strings: ^util.Pointer_Vector) {
	if bin.clr == nil || bin.clr.us == nil || bin.clr.us_stream == nil {
		return
	}
	heap := bin.clr.us
	heap_size := util.rz_buf_size(heap)
	metadata := bin.clr.header.metadata_directory_address
	heap_offset := u64(bin.clr.us_stream.offset)
	paddr := u64(pe_rva_to_paddr(bin, A(metadata))) + heap_offset
	vaddr := pe_image_base(bin) + u64(metadata) + heap_offset
	known := util.rz_set_u_new()
	if known == nil {
		return
	}
	defer util.rz_set_u_free(known)
	for string in elements(strings, Bin_String) {
		util.rz_set_u_add(known, string.paddr)
	}
	offset: u64 = 1
	for offset < heap_size {
		length, header_size := read_blob_length(heap, offset) or_break
		start := offset + header_size
		if start > heap_size || u64(length) > heap_size - start {
			break
		}
		// There is one byte after the characters.
		size := length &~ 1
		if size != 0 && !util.rz_set_u_contains(known, paddr + start) {
			if string := new_user_string(heap, start, size); string != nil {
				string.paddr = paddr + start
				string.vaddr = vaddr + start
				if !append_pointer(strings, string) {
					rz_bin_string_free(string)
					break
				}
				util.rz_set_u_add(known, paddr + start)
			}
		}
		offset = start + u64(length)
	}
}
