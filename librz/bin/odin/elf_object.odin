// SPDX-FileCopyrightText: 2021 08A <dev@08a.re>
// SPDX-FileCopyrightText: 2008-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2020 alvaro_fe <alvaro.felipe91@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Creates the object with everything which is read from an ELF file.
package rz_bin

import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	Elf32_rz_bin_elf_relocs_new :: proc(object: ^Elf32_Object) -> ^util.Vector ---
	Elf64_rz_bin_elf_relocs_new :: proc(object: ^Elf64_Object) -> ^util.Vector ---
}

@(private = "file")
read_relocs :: proc{Elf32_rz_bin_elf_relocs_new, Elf64_rz_bin_elf_relocs_new}

@(private = "file")
init_segments :: proc "contextless" (
	object: ^Elf_Object($A, $P, $S),
	entries: ^util.Vector,
	options: ^Bin_Object_Load_Options,
) {
	if object.ehdr.e_phnum == 0 {
		elf_log(.Warn, "There is no program header.\n", "init_phdr")
		return
	}
	object.segments = elf_read_segments(object, entries, options)
	if object.segments == nil || !elf_add_segment_formats(object) {
		elf_log(.Warn, "Failed to initialize program header.\n", "init_phdr")
	}
}

@(private = "file")
read_dynamic :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> bool {
	object.dt_dynamic = elf_read_dynamic(object)
	if object.dt_dynamic == nil {
		return false
	}
	relro: cstring = "no"
	switch elf_relro(object) {
	case ELF_FULL_RELRO:
		relro = "full"
	case ELF_PART_RELRO:
		relro = "partial"
	}
	return bool(util.sdb_set(object.kv, "elf.relro", relro))
}

@(private = "file")
read_dynamic_strings :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> bool {
	address, has_address := elf_find_dynamic(object, DT_STRTAB)
	size, has_size := elf_find_dynamic(object, DT_STRSZ)
	if !has_address || !has_size {
		elf_log(.Info, "DT_STRTAB or DT_STRSZ key not found.\n", "init_dynstr_aux")
		return false
	}
	offset := elf_address_to_offset(object, address)
	if offset == max(u64) {
		elf_log(.Info, "Failed to convert DT_STRTAB to a physical offset.\n", "init_dynstr_aux")
		return false
	}
	object.dynstr = elf_read_strings(object, offset, size)
	return(
		object.dynstr != nil &&
		util.sdb_num_set(object.kv, "elf_dynstr.offset", offset) &&
		util.sdb_num_set(object.kv, "elf_dynstr.size", size) \
	)
}

@(private = "file")
add_versions :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> bool {
	versions := elf_new_versions(object)
	if versions == nil {
		return false
	}
	is_added := util.sdb_ns_set(object.kv, "versioninfo", versions) != 0
	util.sdb_free(versions)
	return is_added
}

@(private = "file")
init_dynamic :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) {
	if !read_dynamic(object) {
		elf_log(.Info, "Failed to initialize ELF DT_DYNAMIC.\n", "init_dt_dynamic")
	}
	if !read_dynamic_strings(object) {
		elf_log(.Info, "Failed to initialize string table for dynamic linking.\n", "init_dynstr")
	}
	if !add_versions(object) {
		elf_log(.Info, "Failed to initialize GNU symbols information.\n", "init_symbols_info")
	}
}

// Reads the names of the sections.
@(private = "file")
read_section_strings :: proc "contextless" (object: ^Elf_Object($A, $P, $S), entries: ^util.Vector) -> bool {
	if entries == nil {
		return true
	}
	index := object.ehdr.e_shstrndx
	if uint(index) >= entries.len {
		util.rz_log(
			"init_shstrtab_aux",
			#file,
			#line,
			.Warn,
			nil,
			"ELF header e_shstrndx value (%u) >= number of sections (%zu).\n",
			u32(index),
			entries.len,
		)
		return false
	}
	entry := &vector_elements(entries, Elf_Shdr(A))[index]
	offset := u64(entry.sh_offset)
	size := u64(entry.sh_size)
	object.shstrtab = elf_read_strings(object, offset, size)
	return(
		object.shstrtab != nil &&
		util.sdb_num_set(object.kv, "elf_shstrtab.offset", offset) &&
		util.sdb_num_set(object.kv, "elf_shstrtab.size", size) \
	)
}

@(private = "file")
init_sections :: proc "contextless" (
	object: ^Elf_Object($A, $P, $S),
	entries: ^util.Vector,
	options: ^Bin_Object_Load_Options,
) {
	if !read_section_strings(object, entries) {
		elf_log(.Warn, "Failed to initialize section string table.\n", "init_shstrtab")
	}
	object.sections = elf_convert_sections(object, options, entries)
	if object.sections == nil || !elf_add_section_formats(object) {
		elf_log(.Warn, "Failed to initialize section header.\n", "init_shdr")
	}
}

@(private = "file")
init_context :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> bool {
	address_of :: proc "contextless" (object: ^Elf_Object($A, $P, $S), tag: u64) -> A {
		value, ok := elf_find_dynamic(object, tag)
		return A(value) if ok else max(A)
	}

	elf := elf_allocate(Elf_Context(A))
	object.elfctx = elf
	if elf == nil {
		elf_log(.Error, "Failed to initialize ELF context.\n", "init_elf_context")
		return false
	}
	elf.got_addr = address_of(object, DT_PLTGOT)
	elf.jmprel = address_of(object, DT_JMPREL)
	elf.pltrelsz = address_of(object, DT_PLTRELSZ)
	elf.mips_got_addr = address_of(object, DT_MIPS_PLTGOT)
	if size_of(A) == 8 && object.ehdr.e_machine == EM_PARISC {
		elf.parisc_opd = elf_find_section(object, ".opd")
	}
	elf.plt_got = elf_find_section(object, ".plt.got")
	elf.plt_sec = elf_find_section(object, ".plt.sec")
	return true
}

// Reads the parts in the order in which they need each other. Everything except the
// header is optional.
@(private = "file")
init :: proc "contextless" (object: ^Elf_Object($A, $P, $S), options: ^Bin_Object_Load_Options) -> bool {
	if !elf_read_header(object) || !elf_add_header_formats(object) {
		return false
	}
	entries: ^util.Vector
	if options.elf_load_sections {
		entries = elf_read_section_header(object)
	}
	defer util.rz_vector_free(entries)
	if !elf_is_relocatable(object) {
		init_segments(object, entries, options)
		if !elf_is_static(object) {
			init_dynamic(object)
		}
	}
	if object.ehdr.e_type != ET_CORE {
		object.baddr = elf_base_address(object, options)
		if options.elf_load_sections {
			init_sections(object, entries, options)
		}
	}
	if !init_context(object) {
		return false
	}
	object.boffset = elf_base_offset(object)
	if !object.is_gnu_debugdata {
		object.relocs = read_relocs(object)
		object.reloc_targets_map_base = elf_relocation_targets_base(object)
		object.notes = elf_read_notes(object)
		object.symbols = elf_read_symbols(object)
		object.bits = elf_code_bits(object)
		object.imports = elf_read_imports(object)
	}
	object.got_sym_id_off = util.ht_uu_new()
	return true
}

// Reads the file, or returns nil if it has no valid header. An object for embedded debug data
// has no relocations, notes, symbols and imports.
elf_new :: proc "contextless" (
	$T: typeid,
	buffer: ^util.Buffer,
	options: ^Bin_Object_Load_Options,
	is_debug_data := false,
) -> ^T {
	object := elf_allocate(T)
	if object == nil {
		return nil
	}
	object.b = util.rz_buf_ref(buffer)
	object.kv = util.sdb_new0()
	object.size = util.rz_buf_size(buffer)
	object.is_gnu_debugdata = is_debug_data
	if !init(object, options) {
		elf_free(object)
		return nil
	}
	return object
}

elf_free :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) {
	if object == nil {
		return
	}
	util.rz_buf_free(object.b)
	util.rz_buf_free(object.buf_patched)
	util.sdb_free(object.kv)
	util.rz_vector_free(object.segments)
	util.rz_vector_free(object.sections)
	elf_free_dynamic(object.dt_dynamic)
	elf_free_strings(object.dynstr)
	elf_free_strings(object.shstrtab)
	util.rz_vector_free(object.relocs)
	util.rz_vector_free(object.notes)
	util.rz_vector_free(object.symbols)
	util.rz_vector_free(object.imports)
	util.ht_uu_free(object.got_sym_id_off)
	if object.elfctx != nil {
		util.ht_uu_free(object.elfctx.parisc_import_stubs)
		util.free(object.elfctx)
	}
	util.free(object)
}

@(export)
Elf32_rz_bin_elf_new_buf :: proc "c" (buffer: ^util.Buffer, options: ^Bin_Object_Load_Options) -> ^Elf32_Object {
	return elf_new(Elf32_Object, buffer, options) if util.precondition(buffer != nil && options != nil) else nil
}

@(export)
Elf32_rz_bin_elf_free :: proc "c" (object: ^Elf32_Object) {
	elf_free(object)
}
