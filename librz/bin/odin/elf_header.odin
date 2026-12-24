// SPDX-FileCopyrightText: 2021 08A <dev@08a.re>
// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The header at the start of an ELF file.
package rz_bin

import util "rz:util/odin"

// Reads the number if ok is set, and keeps the old one if this fails.
@(private = "file")
read_field :: #force_inline proc "contextless" (object: ^Elf_Object($A, $P, $S), offset: ^u64, field: ^$T) -> bool {
	field^ = elf_read_next(object, offset, T) or_return
	return true
}

@(private = "file")
read_required_fields :: proc "contextless" (object: ^Elf_Object($A, $P, $S), offset: ^u64) -> bool {
	header := &object.ehdr
	return(
		read_field(object, offset, &header.e_type) &&
		read_field(object, offset, &header.e_machine) &&
		read_field(object, offset, &header.e_version) &&
		read_field(object, offset, &header.e_entry) &&
		read_field(object, offset, &header.e_phoff) &&
		read_field(object, offset, &header.e_shoff) &&
		read_field(object, offset, &header.e_flags) &&
		read_field(object, offset, &header.e_ehsize) &&
		read_field(object, offset, &header.e_phentsize) \
	)
}

// Reads the header and the byte order of the file. The fields after e_phentsize
// are 0 if the file is too short for them.
elf_read_header :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> bool {
	PROCEDURE :: "read_ehdr_other"

	header := &object.ehdr
	header^ = {}
	if !elf_read_bytes(object, 0, header.e_ident[:]) {
		elf_log(.Warn, "Failed to read ELF header e_ident.\n", "rz_bin_elf_get_ehdr")
		return false
	}
	if magic := string(header.e_ident[:SELFMAG]); magic != ELFMAG && magic != CGCMAG {
		elf_log(.Warn, "Invalid ELF identification.\n", "rz_bin_elf_get_ehdr")
		return false
	}
	object.big_endian = header.e_ident[EI_DATA] == ELFDATA2MSB
	offset := u64(EI_NIDENT)
	if !read_required_fields(object, &offset) {
		elf_log(.Warn, "Failed to read beginning of the ELF header (until e_phnum).\n", PROCEDURE)
		return false
	}
	if !read_field(object, &offset, &header.e_phnum) {
		elf_log(.Warn, "Failed to read ELF header (e_phnum).\n", PROCEDURE)
	}
	if !read_field(object, &offset, &header.e_shentsize) {
		elf_log(.Warn, "Failed to read ELF header (e_shentsize).\n", PROCEDURE)
	}
	if !read_field(object, &offset, &header.e_shnum) {
		elf_log(.Warn, "Failed to read ELF header (e_shnum).\n", PROCEDURE)
	}
	if !read_field(object, &offset, &header.e_shstrndx) {
		elf_log(.Warn, "Failed to read ELF header (e_shstrndx).\n", PROCEDURE)
	}
	if object.size == ELF_TINY_SIZE {
		// The smallest file which Linux executes ends with the first byte of e_phnum.
		elf_log(.Warn, "The binary seems to be a tiny elf (45 bytes). Reload e_phnum value.\n", PROCEDURE)
		count, ok := elf_read(object, ELF_TINY_SIZE - 1, u8)
		if !ok {
			elf_log(.Warn, "Failed to read ELF header (e_phnum) in tiny elf mode.\n", "get_tiny_elf_phnum")
		}
		header.e_phnum = u16(count)
	}
	return true
}

// The bytes of e_ident as hexadecimal numbers which are separated by spaces, owned by the caller.
elf_identification_text :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> cstring {
	@(static, rodata)
	digits := "0123456789abcdef"

	text := ([^]u8)(util.malloc(3 * EI_NIDENT))
	if text == nil {
		return nil
	}
	for value, i in object.ehdr.e_ident {
		text[3 * i] = digits[value >> 4]
		text[3 * i + 1] = digits[value & 0xf]
		text[3 * i + 2] = ' '
	}
	text[3 * EI_NIDENT - 1] = 0
	return cstring(text)
}

@(private = "file")
fill_structure :: proc "contextless" (object: ^Elf_Object($A, $P, $S), root: ^util.Structured_Data) -> bool {
	header := &object.ehdr
	elf := util.rz_structured_data_map_add_map(root, "elf")
	if elf == nil {
		return false
	}
	ident := util.rz_structured_data_map_add_map(elf, "e_ident")
	if ident == nil {
		return false
	}
	bytes := elf_identification_text(object)
	defer util.free(rawptr(bytes))
	add :: util.rz_structured_data_map_add_unsigned
	return(
		bytes != nil &&
		util.rz_structured_data_map_add_string(ident, "bytes", bytes) &&
		add(ident, "ei_class", u64(header.e_ident[EI_CLASS]), false) &&
		add(ident, "ei_data", u64(header.e_ident[EI_DATA]), false) &&
		add(ident, "ei_version", u64(header.e_ident[EI_VERSION]), false) &&
		add(ident, "ei_osabi", u64(header.e_ident[EI_OSABI]), false) &&
		add(ident, "ei_abiversion", u64(header.e_ident[EI_ABIVERSION]), false) &&
		add(elf, "e_machine", u64(header.e_machine), false) &&
		add(elf, "e_version", u64(header.e_version), false) &&
		add(elf, "e_entry", u64(header.e_entry), true) &&
		add(elf, "e_phoff", u64(header.e_phoff), true) &&
		add(elf, "e_shoff", u64(header.e_shoff), true) &&
		add(elf, "e_flags", u64(header.e_flags), true) &&
		add(elf, "e_ehsize", u64(header.e_ehsize), false) &&
		add(elf, "e_phentsize", u64(header.e_phentsize), false) &&
		add(elf, "e_phnum", u64(header.e_phnum), false) &&
		add(elf, "e_shentsize", u64(header.e_shentsize), false) &&
		add(elf, "e_shnum", u64(header.e_shnum), false) &&
		add(elf, "e_shstrndx", u64(header.e_shstrndx), false) \
	)
}

// The fields of the header for the output of the structure of the file.
elf_header_structure :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> ^util.Structured_Data {
	root := util.rz_structured_data_new_map()
	if root != nil && !fill_structure(object, root) {
		util.rz_structured_data_free(root)
		return nil
	}
	return root
}
