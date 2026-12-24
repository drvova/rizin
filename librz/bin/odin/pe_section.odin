// SPDX-FileCopyrightText: 2008-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2019 inisider <inisider@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

@(private = "file")
Section_Flag :: struct {
	name:  cstring,
	mask:  u64,
	value: u64,
}

// The names have static lifetime, C code can keep them.
@(private = "file", rodata)
section_flags := [?]Section_Flag {
	{"TYPE_REG", max(u64), 0x0},
	{"TYPE_D_SECT", 0x1, 0x1},
	{"TYPE_NO_LOAD", 0x2, 0x2},
	{"TYPE_GROUP", 0x4, 0x4},
	{"TYPE_NO_PAD", 0x8, 0x8},
	{"TYPE_COPY", 0x10, 0x10},
	{"CNT_CODE", 0x20, 0x20},
	{"CNT_INITIALIZED_DATA", 0x40, 0x40},
	{"CNT_UNINITIALIZED_DATA", 0x80, 0x80},
	{"LNK_OTHER", 0x100, 0x100},
	{"LNK_INFO", 0x200, 0x200},
	{"TYPE_OVER", 0x400, 0x400},
	{"LNK_REMOVE", 0x800, 0x800},
	{"LNK_COMDAT", 0x1000, 0x1000},
	{"NO_DEFER_SPEC_EXC", 0x4000, 0x4000},
	{"GPREL", 0x8000, 0x8000},
	{"MEM_SYSHEAP", 0x10000, 0x10000},
	{"MEM_PURGEABLE", 0x20000, 0x20000},
	{"MEM_LOCKED", 0x40000, 0x40000},
	{"MEM_PRELOAD", 0x80000, 0x80000},
	{"ALIGN_1BYTES", PE_SECTION_ALIGN_MASK, 0x100000},
	{"ALIGN_2BYTES", PE_SECTION_ALIGN_MASK, 0x200000},
	{"ALIGN_4BYTES", PE_SECTION_ALIGN_MASK, 0x300000},
	{"ALIGN_8BYTES", PE_SECTION_ALIGN_MASK, 0x400000},
	{"ALIGN_16BYTES", PE_SECTION_ALIGN_MASK, 0x500000},
	{"ALIGN_32BYTES", PE_SECTION_ALIGN_MASK, 0x600000},
	{"ALIGN_64BYTES", PE_SECTION_ALIGN_MASK, 0x700000},
	{"ALIGN_128BYTES", PE_SECTION_ALIGN_MASK, 0x800000},
	{"ALIGN_256BYTES", PE_SECTION_ALIGN_MASK, 0x900000},
	{"ALIGN_512BYTES", PE_SECTION_ALIGN_MASK, 0xa00000},
	{"ALIGN_1024BYTES", PE_SECTION_ALIGN_MASK, 0xb00000},
	{"ALIGN_2048BYTES", PE_SECTION_ALIGN_MASK, 0xc00000},
	{"ALIGN_4096BYTES", PE_SECTION_ALIGN_MASK, 0xd00000},
	{"ALIGN_8192BYTES", PE_SECTION_ALIGN_MASK, 0xe00000},
	{"LNK_NRELOC_OVFL", 0x1000000, 0x1000000},
	{"MEM_DISCARDABLE", 0x2000000, 0x2000000},
	{"MEM_NOT_CACHED", 0x4000000, 0x4000000},
	{"MEM_NOT_PAGED", 0x8000000, 0x8000000},
	{"MEM_NO_READ", PE_SECTION_READ, 0x0},
}

// Returns a list of static strings, which the caller owns.
pe_section_flag_names :: proc "c" (flags: u64) -> ^util.List {
	names := util.rz_list_new()
	if names == nil {
		return nil
	}
	for i in 0 ..< len(section_flags) {
		if flags & section_flags[i].mask == section_flags[i].value {
			util.rz_list_append(names, rawptr(section_flags[i].name))
		}
	}
	return names
}

pe_init_section_headers :: proc "contextless" (bin: ^Pe_Object($A)) -> bool {
	count := int(bin.nt_headers.file_header.number_of_sections)
	if count == 0 {
		return true
	}
	headers := ([^]Pe_Section_Header)(util.calloc(uint(count), size_of(Pe_Section_Header)))
	if headers == nil {
		return false
	}
	bin.section_header = headers
	bin.section_header_offset =
		bin.nt_header_offset +
		u64(offset_of(Pe_Nt_Headers(A), optional_header)) +
		u64(bin.nt_headers.file_header.size_of_optional_header)
	valid := 0
	for i in 0 ..< count {
		address := bin.section_header_offset + u64(i) * size_of(Pe_Section_Header)
		if buffer_read_record(bin.b, address, &headers[valid]) {
			valid += 1
		} else {
			util.rz_log(
				"pe",
				#file,
				#line,
				.Warn,
				nil,
				"Failed to read section header at 0x%llx.\n",
				c.ulonglong(address),
			)
		}
	}
	bin.num_sections = c.int(valid)
	return true
}

// Counterpart of atoi() for names like "/123".
@(private = "file")
name_index :: proc "contextless" (name: []u8) -> i64 {
	i := 0
	for i < len(name) && (name[i] == ' ' || (name[i] >= '\t' && name[i] <= '\r')) {
		i += 1
	}
	negative := i < len(name) && name[i] == '-'
	if i < len(name) && (name[i] == '-' || name[i] == '+') {
		i += 1
	}
	index: i64
	for i < len(name) && name[i] >= '0' && name[i] <= '9' {
		index = index * 10 + i64(name[i] - '0')
		i += 1
	}
	return -index if negative else index
}

// The names of object files which are longer than 8 bytes are in the string table
// after the symbols.
@(private = "file")
read_long_name :: proc "contextless" (bin: ^Pe_Object($A), header: ^Pe_Section_Header, section: ^Pe_Section) {
	symbols := u64(bin.nt_headers.file_header.pointer_to_symbol_table)
	symbols_size := u64(bin.nt_headers.file_header.number_of_symbols) * PE_SYMBOL_SIZE
	address := symbols + symbols_size + u64(name_index(header.name[1:]))
	if symbols == 0 || symbols_size == 0 || address >= bin.size || address <= symbols_size {
		return
	}
	name: [len(section.name)]u8
	if util.rz_buf_read_at(bin.b, address, raw_data(&name), len(name)) != 0 {
		section.name = name
		section.name[len(name) - 1] = 0
	}
}

// Returns num_sections sections and one with the member last, owned by the caller.
pe_new_sections :: proc "contextless" (bin: ^Pe_Object($A)) -> [^]Pe_Section {
	sections := ([^]Pe_Section)(util.calloc(uint(bin.num_sections) + 1, size_of(Pe_Section)))
	if sections == nil {
		return nil
	}
	section_alignment := u64(bin.optional_header.section_alignment)
	file_alignment := u64(bin.optional_header.file_alignment)
	for i in 0 ..< bin.num_sections {
		header, section := &bin.section_header[i], &sections[i]
		switch header.name[0] {
		case 0:
			util.snprintf(raw_data(&section.name), len(section.name), "sect_%d", i)
		case '/':
			read_long_name(bin, header, section)
		case:
			for char, j in header.name {
				section.name[j] = char
			}
		}
		section.vaddr = u64(header.virtual_address)
		section.size = u64(header.size_of_raw_data)
		section.vsize = u64(header.virtual_size) if header.virtual_size != 0 else section.size
		section.paddr = u64(header.pointer_to_raw_data)
		section.flags = u64(header.characteristics)
		section.perm = u64(header.characteristics)
		if section_alignment != 0 {
			if rest := section.vsize % section_alignment; rest != 0 {
				section.vsize += section_alignment - rest
			}
			if section.vaddr % section_alignment != 0 {
				log_unaligned("section %s not aligned to SectionAlignment.\n", section)
			}
		}
		if file_alignment != 0 {
			if rest := section.paddr % file_alignment; rest != 0 {
				log_unaligned("section %s not aligned to FileAlignment.\n", section)
				section.paddr -= rest
				section.size += rest
			}
		}
	}
	sections[bin.num_sections].last = 1
	return sections
}

@(private = "file")
log_unaligned :: proc "contextless" (format: cstring, section: ^Pe_Section) {
	log_text(.Info, format, cstring(raw_data(&section.name)), "pe")
}

@(private = "file")
set_blob :: proc "contextless" (section: ^Pe_Section, entry: ^Pe_Address, base, size: u64) {
	copy(section.name[:], "blob\x00")
	section.paddr = entry.paddr
	section.vaddr = entry.vaddr - base
	section.size = size
	section.vsize = size
	section.perm = PE_SECTION_READ | PE_SECTION_WRITE | PE_SECTION_EXECUTE
}

// Whether a section other than the one for the code contains the entry point. It
// becomes executable.
@(private = "file")
find_section_of_entry :: proc "contextless" (
	bin: ^Pe_Object($A),
	sections: [^]Pe_Section,
	entry: ^Pe_Address,
	base: u64,
) -> bool {
	for i := 0; sections[i].last == 0; i += 1 {
		section := &sections[i]
		if entry.paddr < section.paddr || entry.paddr >= section.paddr + section.size {
			continue
		}
		if section.vsize == 0 {
			section.vsize = section.size
		}
		start := section.vaddr + base
		// One of the conditions is enough.
		if entry.vaddr < start && entry.vaddr >= start + section.vsize {
			continue
		}
		if section.perm & PE_SECTION_EXECUTE == 0 {
			if bin.verbose {
				pe_log(.Error, "Found entrypoint in non-executable section.\n")
			}
			section.perm |= PE_SECTION_EXECUTE
		}
		return true
	}
	return false
}

// Detects anomalies: there must be a section at the entry point. Otherwise one is
// changed or added, which moves the sections.
pe_check_sections :: proc "contextless" (bin: ^Pe_Object($A), sections_pointer: ^[^]Pe_Section) {
	sections := sections_pointer^
	entry := pe_new_entry(bin)
	if entry == nil {
		return
	}
	defer util.free(entry)
	base := pe_image_base(bin)
	blob_size := bin.size
	if entry.paddr <= bin.size {
		blob_size -= entry.paddr
	}

	for i := 0; sections[i].last == 0; i += 1 {
		section := &sections[i]
		if util.strstr(cstring(raw_data(&section.name)), "text") == nil {
			continue
		}
		start := section.vaddr + base
		is_inside :=
			entry.paddr >= section.paddr &&
			entry.paddr <= section.paddr + section.size &&
			entry.vaddr >= start &&
			entry.vaddr <= start + section.vsize
		if !find_section_of_entry(bin, sections, entry, base) && !is_inside {
			set_blob(section, entry, base, blob_size)
		}
		return
	}

	// No section has the name of the one with the code, look for the entry point.
	for i := 0; sections[i].last == 0; i += 1 {
		section := &sections[i]
		if section.size > bin.size || entry.paddr < section.paddr || entry.paddr >= section.paddr + section.size {
			continue
		}
		if section.vsize == 0 {
			section.vsize = section.size
		}
		start := section.vaddr + base
		if entry.vaddr < start || entry.vaddr > start + section.vsize {
			section.vaddr = entry.vaddr - base
		}
		return
	}

	count := int(bin.num_sections)
	new_sections := ([^]Pe_Section)(util.realloc(sections, uint(count + 2) * size_of(Pe_Section)))
	if new_sections == nil {
		return
	}
	bin.sections = new_sections
	sections_pointer^ = new_sections
	new_sections[count].last = 0
	set_blob(&new_sections[count], entry, base, blob_size)
	new_sections[count + 1] = {
		last = 1,
	}
}
