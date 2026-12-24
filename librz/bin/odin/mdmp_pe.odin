// SPDX-FileCopyrightText: 2016-2018 Davis
// SPDX-FileCopyrightText: 2016-2018 Alex Kornitzer <alex.kornitzer@countercept.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The modules of a minidump whose image is in the dump. They are PE files, but with the
// sections where the loader placed them.
package rz_bin

import "core:c"
import util "rz:util/odin"
import io "rz:io/odin"

Mdmp_Image :: struct($A: typeid) {
	vaddr: u64,
	// Offset in the dump.
	paddr: u64,
	// nil if the image can not be used.
	bin:   ^Pe_Object(A),
}

Mdmp_Images :: struct($A: typeid) {
	list:       ^util.Pointer_Vector, // Mdmp_Image(A)
	// Borrowed elements of the list.
	by_address: ^util.HtUP, // Mdmp_Image(A)
}

mdmp_init_images :: proc "contextless" (images: ^Mdmp_Images($A)) -> bool {
	images.list = util.rz_pvector_new(nil)
	images.by_address = util.ht_up_new(nil, nil)
	return images.list != nil && images.by_address != nil
}

mdmp_free_images :: proc "contextless" (images: ^Mdmp_Images($A)) {
	for image in elements(images.list, Mdmp_Image(A)) {
		pe_free(image.bin)
		util.free(image)
	}
	util.rz_pvector_free(images.list)
	util.ht_up_free(images.by_address)
}

mdmp_find_image :: #force_inline proc "contextless" (images: ^Mdmp_Images($A), address: u64) -> ^Mdmp_Image(A) {
	return (^Mdmp_Image(A))(util.ht_up_find(images.by_address, address, nil))
}

@(private = "file")
Image_Type :: enum {
	None,
	Pe32,
	Pe64,
}

@(private = "file")
type_of_image :: proc "contextless" (buffer: ^util.Buffer, size: u64) -> Image_Type {
	OFFSET_OF_HEADERS :: 0x3c
	OFFSET_OF_MAGIC :: 0x18
	first, second, magic, headers: u16
	if !buffer_read_record(buffer, OFFSET_OF_HEADERS, &headers) {
		return .None
	}
	at := u64(headers)
	if !buffer_read_record(buffer, 0, &first) ||
	   !buffer_read_record(buffer, at, &second) ||
	   !buffer_read_record(buffer, at + OFFSET_OF_MAGIC, &magic) ||
	   first != 0x5a4d ||
	   second != 0x4550 {
		return .None
	}
	switch magic {
	case 0x10b:
		return .Pe32 if size > at + OFFSET_OF_MAGIC + size_of(magic) else .None
	case 0x20b:
		return .Pe64 if size >= at + 0x20 else .None
	}
	return .None
}

// Makes the sections refer to their place in memory. The file header is the same for both
// widths.
@(private = "file")
patch_section_headers :: proc "contextless" (buffer: ^util.Buffer) {
	dos: Pe_Dos_Header
	headers: Pe_Nt_Headers(u64)
	if !buffer_read_record(buffer, 0, &dos) || !buffer_read_record(buffer, u64(dos.e_lfanew), &headers) {
		return
	}
	offset :=
		u64(dos.e_lfanew) +
		u64(offset_of(Pe_Nt_Headers(u64), optional_header)) +
		u64(headers.file_header.size_of_optional_header)
	size := util.rz_buf_size(buffer)
	if offset >= size {
		return
	}
	count := min(u64(headers.file_header.number_of_sections), (size - offset) / size_of(Pe_Section_Header))
	length := count * size_of(Pe_Section_Header)
	data := ([^]u8)(util.malloc(uint(length))) if count != 0 else nil
	if data == nil {
		return
	}
	defer util.free(data)
	if util.rz_buf_read_at(buffer, offset, data, length) != i64(length) {
		return
	}
	for &section in ([^]Pe_Section_Header)(data)[:count] {
		section.pointer_to_raw_data = section.virtual_address
	}
	util.rz_buf_write_at(buffer, offset, data, length)
}

// Returns a new buffer with the changed headers. The image is not copied, because the images
// in malformed dumps can overlap.
@(private = "file")
new_image_buffer :: proc "contextless" (buffer: ^util.Buffer, size: u64) -> ^util.Buffer {
	patched := util.rz_buf_new_sparse_overlay(buffer, .Sparse)
	if patched == nil {
		return nil
	}
	patch_section_headers(patched)
	// The overlay itself has no end when it is read.
	result := util.rz_buf_new_slice(patched, 0, size)
	util.rz_buf_free(patched)
	return result
}

@(private = "file")
add_image :: proc "contextless" (images: ^Mdmp_Images($A), vaddr, paddr: u64, buffer: ^util.Buffer, size: u64) {
	image_buffer := new_image_buffer(buffer, size)
	if image_buffer == nil {
		return
	}
	defer util.rz_buf_free(image_buffer)
	image := (^Mdmp_Image(A))(util.malloc(size_of(Mdmp_Image(A))))
	if image == nil || !append_pointer(images.list, image) {
		util.free(image)
		return
	}
	image^ = {vaddr, paddr, pe_new(image_buffer, false, A)}
	util.ht_up_insert(images.by_address, vaddr, image)
}

mdmp_load_images :: proc "contextless" (object: ^Mdmp_Object) {
	for &module in vector_elements(&object.modules, Mdmp_Module) {
		vaddr := module.base_of_image
		paddr := mdmp_offset_of(object, vaddr)
		// A module can be in the list several times.
		if paddr == 0 ||
		   paddr >= object.size ||
		   mdmp_find_image(&object.images32, vaddr) != nil ||
		   mdmp_find_image(&object.images64, vaddr) != nil {
			continue
		}
		size := min(u64(module.size_of_image), object.size - paddr)
		buffer := util.rz_buf_new_slice(object.b, paddr, size)
		if buffer == nil {
			continue
		}
		switch type_of_image(buffer, size) {
		case .None:
		case .Pe32:
			add_image(&object.images32, vaddr, paddr, buffer, size)
		case .Pe64:
			add_image(&object.images64, vaddr, paddr, buffer, size)
		}
		util.rz_buf_free(buffer)
	}
}

// The address of the image in the header can differ from the one in memory.
@(private = "file")
address_in_image :: #force_inline proc "contextless" (image: ^Mdmp_Image($A), address: u64) -> u64 {
	return address if address > image.vaddr else address + image.vaddr
}

mdmp_add_entries :: proc "contextless" (image: ^Mdmp_Image($A), entries: ^util.Pointer_Vector) {
	entry := pe_new_entry(image.bin)
	if entry == nil {
		return
	}
	vaddr := address_in_image(image, entry.vaddr)
	dump_append(
		entries,
		Bin_Addr {
			paddr = vaddr - image.vaddr + image.paddr,
			vaddr = vaddr,
			hpaddr = image.paddr + entry.haddr,
			type = c.int(Bin_Entry_Type.Program),
		},
	)
	util.free(entry)
	for i: c.int = 0; true; i += 1 {
		callback := pe_tls_callback(image.bin, i) or_break
		dump_append(
			entries,
			Bin_Addr {
				paddr = callback.paddr,
				vaddr = callback.vaddr,
				hpaddr = callback.haddr,
				type = c.int(Bin_Entry_Type.Tls),
			},
		)
	}
}

@(private = "file")
text_of :: #force_inline proc "contextless" (name: ^Pe_Name) -> cstring {
	return cstring(&name[0])
}

@(private = "file")
new_text_or_nil :: #force_inline proc "contextless" (name: ^Pe_Name) -> cstring {
	return util.rz_str_dup(text_of(name)) if name[0] != 0 else nil
}

// Cuts the name at the first character which can not be printed.
@(private = "file")
cut_name :: proc "contextless" (name: ^Pe_Name) {
	for &char in name {
		if char == 0 {
			break
		}
		if char < 30 || char >= 0x7f {
			char = 0
			break
		}
	}
}

mdmp_add_imports :: proc "contextless" (image: ^Mdmp_Image($A), imports: ^util.Pointer_Vector) {
	source := pe_new_imports(image.bin)
	if source == nil {
		return
	}
	defer util.free(source)
	for i := 0; source[i].last == 0; i += 1 {
		import_ := &source[i]
		cut_name(&import_.name)
		dump_append(
			imports,
			Bin_Import {
				name = util.rz_str_dup(text_of(&import_.name)),
				libname = new_text_or_nil(&import_.libname),
				bind = "NONE",
				type = BIN_TYPE_FUNC_STR,
				ordinal = u32(import_.ordinal),
			},
		)
	}
}

// Adds the exports and then the imports.
mdmp_add_symbols :: proc "contextless" (image: ^Mdmp_Image($A), pool: ^util.String_Const_Pool, symbols: ^util.Pointer_Vector) {
	if image.bin == nil {
		return
	}
	if exports := pe_new_exports(image.bin); exports != nil {
		for i := 0; exports[i].last == 0; i += 1 {
			export := &exports[i]
			dump_append(
				symbols,
				Bin_Symbol {
					name = util.rz_str_dup(text_of(&export.name)),
					libname = new_text_or_nil(&export.libname),
					forwarder = util.rz_str_constpool_get(pool, text_of(&export.forwarder)),
					bind = BIN_BIND_GLOBAL_STR,
					type = BIN_TYPE_FUNC_STR,
					vaddr = address_in_image(image, export.vaddr),
					paddr = export.paddr + image.paddr,
					ordinal = u32(export.ordinal),
				},
			)
		}
		util.free(exports)
	}
	if imports := pe_new_imports(image.bin); imports != nil {
		for i := 0; imports[i].last == 0; i += 1 {
			import_ := &imports[i]
			dump_append(
				symbols,
				Bin_Symbol {
					name = util.rz_str_dup(text_of(&import_.name)),
					libname = new_text_or_nil(&import_.libname),
					is_imported = true,
					bind = "NONE",
					type = BIN_TYPE_FUNC_STR,
					vaddr = address_in_image(image, import_.vaddr),
					paddr = import_.paddr + image.paddr,
					ordinal = u32(import_.ordinal),
				},
			)
		}
		util.free(imports)
	}
}

mdmp_add_libraries :: proc "contextless" (image: ^Mdmp_Image($A), libraries: ^util.Pointer_Vector) {
	names := pe_new_libraries(image.bin)
	for name in elements(names, u8) {
		text := util.rz_str_newf("[0x%.08llx] - %s", image.vaddr, cstring(name))
		append_pointer(libraries, rawptr(text))
	}
	util.rz_pvector_free(names)
}

@(private = "file")
section_permissions :: proc "contextless" (flags: u64) -> (permissions: u32) {
	if flags & PE_SECTION_EXECUTE != 0 {
		permissions |= io.PERM_X
	}
	if flags & PE_SECTION_WRITE != 0 {
		permissions |= io.PERM_W
	}
	if flags & PE_SECTION_READ != 0 {
		permissions |= io.PERM_R
	}
	if flags & PE_SECTION_SHARED != 0 {
		permissions |= io.PERM_SHAR
	}
	return
}

@(rodata, private = "file")
data_names := [?]string{".rsrc", ".data", ".rdata"}

@(private = "file")
is_data_name :: proc "contextless" (name: string) -> bool {
	for prefix in data_names {
		if len(name) >= len(prefix) && name[:len(prefix)] == prefix {
			return true
		}
	}
	return false
}

mdmp_add_sections :: proc "contextless" (image: ^Mdmp_Image($A), sections: ^util.Pointer_Vector) {
	PAGE_SIZE :: 4096
	if image == nil || image.bin == nil || image.bin.sections == nil {
		return
	}
	bin := image.bin
	source := bin.sections
	pe_check_sections(bin, &source)
	for i := 0; source[i].last == 0; i += 1 {
		section := &source[i]
		name := cstring(&section.name[0])
		size := section.size
		if size > bin.size {
			size = section.vsize if section.vsize < bin.size else PAGE_SIZE
		}
		permissions := section_permissions(section.perm)
		dump_append(
			sections,
			Bin_Section {
				name = util.rz_str_dup(name),
				size = size,
				vsize = section.vsize if section.vsize != 0 else size,
				paddr = section.paddr + image.paddr,
				vaddr = section.vaddr + image.vaddr,
				perm = permissions,
				is_data = permissions & (io.PERM_R | io.PERM_X) == io.PERM_R && size > 0 && c.bool(is_data_name(string(name))),
			},
		)
	}
}
