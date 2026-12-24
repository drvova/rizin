// SPDX-FileCopyrightText: 2021 08A <dev@08a.re>
// SPDX-FileCopyrightText: 2008-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2020 alvaro_fe <alvaro.felipe91@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Properties of an ELF file for the information about a binary.
package rz_bin

import "core:c"
import util "rz:util/odin"

elf_is_big_endian :: #force_inline proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> bool {
	return object.ehdr.e_ident[EI_DATA] == ELFDATA2MSB
}

elf_is_relocatable :: #force_inline proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> bool {
	return object.ehdr.e_type == ET_REL
}

// Whether the file is a program or a library.
elf_is_executable :: #force_inline proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> bool {
	return object.ehdr.e_type == ET_EXEC || object.ehdr.e_type == ET_DYN
}

// The number of bytes for one unit of an address in the file. The addresses of sections,
// segments, symbols and relocations of C2000 count words of 16 bits, sizes count bytes.
elf_address_scale :: #force_inline proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> u32 {
	return 2 if object.ehdr.e_machine == EM_TI_C2000 else 1
}

@(private = "file")
has_valid_segment :: proc "contextless" (object: ^Elf_Object($A, $P, $S), type: u32) -> bool {
	segment := elf_find_segment(object, type)
	return segment != nil && bool(segment.is_valid)
}

elf_is_static :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> bool {
	return !has_valid_segment(object, PT_INTERP) && !has_valid_segment(object, PT_DYNAMIC)
}

elf_is_stripped :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> bool {
	for &section in elf_sections_of(object) {
		if section.type == SHT_SYMTAB {
			return false
		}
	}
	return true
}

// Whether the stack is not executable.
elf_has_nx :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> bool {
	segment := elf_find_segment(object, PT_GNU_STACK)
	return segment != nil && bool(segment.is_valid) && segment.data.p_flags & PF_X == 0
}

// Whether OpenBSD does not enforce branch targets for the file.
elf_has_nobtcfi :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> bool {
	return has_valid_segment(object, PT_OPENBSD_NOBTCFI)
}

// ELF_NO_RELRO, ELF_PART_RELRO or ELF_FULL_RELRO.
elf_relro :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> int {
	if !has_valid_segment(object, PT_GNU_RELRO) {
		return ELF_NO_RELRO
	}
	_, is_bind_now := elf_find_dynamic(object, DT_BIND_NOW)
	flags, _ := elf_find_dynamic(object, DT_FLAGS_1)
	return ELF_FULL_RELRO if is_bind_now || flags & DF_1_NOW != 0 else ELF_PART_RELRO
}

// The lowest address of a loaded segment. Options can be nil.
elf_base_address :: proc "contextless" (object: ^Elf_Object($A, $P, $S), options: ^Bin_Object_Load_Options) -> u64 {
	if options != nil && options.force_elf_to_use_baddr {
		return options.baseaddr
	}
	if elf_is_relocatable(object) {
		return ELF_DEFAULT_BADDR_RELOC
	}
	base := max(u64)
	for &segment in elf_segments_of(object) {
		if segment.data.p_type == PT_LOAD {
			base = min(base, u64(segment.data.p_vaddr))
		}
	}
	return base if base != max(u64) else 0
}

// The lowest offset of a loaded segment.
elf_base_offset :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> u64 {
	base := max(u64)
	for &segment in elf_segments_of(object) {
		if segment.data.p_type == PT_LOAD {
			base = min(base, u64(segment.data.p_offset))
		}
	}
	return base if base != max(u64) else 0
}

// The offset of the entry point, max(u64) if there is none. Without e_entry it is the
// start of a section with code.
elf_entry_offset :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> u64 {
	if !elf_is_executable(object) {
		return max(u64)
	}
	if entry := u64(object.ehdr.e_entry); entry != 0 {
		offset := elf_address_to_offset(object, entry)
		return offset if offset != max(u64) else entry
	}
	section := elf_find_section(object, ".init.text")
	if section == nil {
		section = elf_find_section(object, ".text")
	}
	if section == nil {
		section = elf_find_section(object, ".init")
	}
	return section.offset if section != nil else max(u64)
}

// The offset of the function whose address is in the dynamic section, 0 if there is none.
elf_dynamic_function_offset :: proc "contextless" (object: ^Elf_Object($A, $P, $S), tag: u64) -> u64 {
	address, ok := elf_find_dynamic(object, tag)
	return elf_address_to_offset(object, address) if ok else 0
}

@(private = "file")
is_mips :: proc "contextless" (machine: u16) -> bool {
	return machine == EM_MIPS || machine == EM_MIPS_RS3_LE || machine == EM_MIPS_X || machine == EM_IMG1
}

@(private = "file")
is_mips_architecture_64 :: proc "contextless" (flags: u32) -> bool {
	switch flags & EF_MIPS_ARCH {
	case EF_MIPS_ARCH_3, EF_MIPS_ARCH_4, EF_MIPS_ARCH_5, EF_MIPS_ARCH_64, EF_MIPS_ARCH_64R2, EF_MIPS_ARCH_64R6:
		return true
	}
	return false
}

@(private = "file")
has_thumb_symbol :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> bool {
	for &symbol in elf_symbols_of(object) {
		if elf_is_thumb_address(symbol.paddr) || elf_is_thumb_address(symbol.vaddr) {
			return true
		}
	}
	return false
}

// The size of a register, or 16 for Thumb and other architectures with short instructions.
elf_code_bits :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> c.int {
	is_64_bit := object.ehdr.e_ident[EI_CLASS] == ELFCLASS64
	machine := object.ehdr.e_machine
	switch machine {
	case EM_ARC_A5, EM_ARC_COMPACT3_64, EM_ARC_COMPACT3, EM_H8_300, EM_H8_300H, EM_H8S, EM_H8_500, EM_MSP430:
		return 16
	case EM_ARM:
		if !elf_is_static(object) && has_thumb_symbol(object) || elf_is_thumb_address(elf_entry_offset(object)) {
			return 16
		}
	}
	// 64 bit code of MIPS can be in a file with 32 bits, for example for the PS2.
	return 64 if is_64_bit || is_mips(machine) && is_mips_architecture_64(object.ehdr.e_flags) else 32
}

// The functions below return new strings, or nil if the information is missing.

@(private = "file")
copy :: #force_inline proc "contextless" (text: cstring) -> cstring {
	return cstring(util.rz_str_dup(text))
}

elf_machine_text :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> cstring {
	machine := object.ehdr.e_machine
	name := elf_machine_name(machine)
	return copy(name) if name != nil else util.rz_str_newf("<unknown>: 0x%x", u32(machine))
}

// The plugin of rz_arch for the file.
elf_architecture_text :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> cstring {
	machine := object.ehdr.e_machine
	name := elf_architecture_name(machine)
	if name == nil {
		util.rz_log(
			"rz_bin_elf_get_arch",
			#file,
			#line,
			.Info,
			nil,
			"elf: unknown e_machine %u! defaulting to x86.\n",
			u32(machine),
		)
		name = "x86"
	}
	return copy(name)
}

elf_class_text :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> cstring {
	switch class := object.ehdr.e_ident[EI_CLASS]; class {
	case ELFCLASSNONE:
		return copy("none")
	case ELFCLASS32:
		return copy("ELF32")
	case ELFCLASS64:
		return copy("ELF64")
	case:
		return util.rz_str_newf("<unknown: %x>", u32(class))
	}
}

elf_file_type_text :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> cstring {
	switch type := object.ehdr.e_type; type {
	case ET_NONE:
		return copy("NONE (None)")
	case ET_REL:
		return copy("REL (Relocatable file)")
	case ET_EXEC:
		return copy("EXEC (Executable file)")
	case ET_DYN:
		return copy("DYN (Shared object file)")
	case ET_CORE:
		return copy("CORE (Core file)")
	case ET_LOPROC ..= ET_HIPROC:
		return util.rz_str_newf("Processor Specific: %x", u32(type))
	case ET_LOOS ..= ET_HIOS:
		return util.rz_str_newf("OS Specific: %x", u32(type))
	case:
		return util.rz_str_newf("<unknown>: %x", u32(type))
	}
}

@(private = "file")
mips_cpu_text :: proc "contextless" (flags: u32, is_64_bit: bool) -> cstring {
	text: util.String_Buffer
	util.rz_strbuf_init(&text)
	switch flags & EF_MIPS_ARCH_ASE {
	case EF_MIPS_ARCH_ASE_M16:
		return copy("mips16")
	case EF_MIPS_ARCH_ASE_MICROMIPS:
		switch flags & EF_MIPS_ARCH {
		case EF_MIPS_ARCH_32R2:
			// Release 3 includes release 2.
			return copy("micro32r3")
		case EF_MIPS_ARCH_32R6:
			return copy("micro32r6")
		}
		return copy("micromips")
	case EF_MIPS_ARCH_ASE_MDMX:
		util.rz_strbuf_append(&text, "mdmx ")
	}
	if name := elf_mips_machine_name(flags); name != nil {
		util.rz_strbuf_append(&text, name)
	}
	if name := elf_mips_architecture_name(flags, is_64_bit); name != nil {
		util.rz_strbuf_append(&text, name)
	}
	return cstring(util.rz_strbuf_drain_nofree(&text))
}

@(private = "file")
parisc_cpu :: proc "contextless" (flags: u32) -> cstring {
	if flags & EF_PARISC_WIDE != 0 {
		// 64 bit code has wider displacements in the same fields.
		return "hppa2.0w"
	}
	switch flags & EF_PARISC_ARCH {
	case EFA_PARISC_1_0:
		return "hppa1.0"
	case EFA_PARISC_1_1, EFA_PARISC_2_0:
		// Many files for 1.1 have instructions of 2.0.
		return "hppa2.0"
	}
	return "Unknown HP PARISC ISA"
}

// https://gem5.googlesource.com/arm/linux/+/b24413180f5600bcb3bb70fbed5cf186b60864bd/arch/h8300/include/asm/elf.h#29
@(private = "file")
h8_cpu :: proc "contextless" (machine: u16, flags: u32) -> cstring {
	switch machine {
	case EM_H8_300H:
		return "h8300h"
	case EM_H8S:
		return "h8300s"
	case EM_H8_500:
		return "h8500"
	}
	switch flags {
	case 0x810000, 0x830000:
		return "h8300h"
	case 0x820000:
		return "h8300s"
	}
	return "h8300"
}

@(private = "file")
arm_cpu :: proc "contextless" (modes: Elf_Arm_Modes) -> cstring {
	if .V8 in modes {
		return "cortexm v8" if .Cortex_M in modes else "v8"
	}
	return "cortexm" if .Cortex_M in modes else ""
}

elf_cpu_text :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> cstring {
	machine := object.ehdr.e_machine
	flags := object.ehdr.e_flags
	switch machine {
	case EM_IMG1:
		// Includes nanoMIPS and nms1.
		return copy("i7200")
	case EM_MIPS, EM_MIPS_RS3_LE, EM_MIPS_X:
		return mips_cpu_text(flags, object.ehdr.e_ident[EI_CLASS] == ELFCLASS64)
	case EM_SPARC:
		return copy("v8")
	case EM_SPARC32PLUS, EM_SPARCV9:
		return copy("v9")
	case EM_PARISC:
		return copy(parisc_cpu(flags))
	case EM_TI_C6000:
		// The file does not have the variant. This one includes all which the EABI supports.
		return copy("c674x")
	case EM_TI_C2000:
		// All supported parts have this core. The mode for C27x is only used after a reset.
		return copy("c28x")
	case EM_ARM, EM_AARCH64:
		return copy(arm_cpu(elf_arm_modes(object)))
	case EM_H8_300, EM_H8_300H, EM_H8S, EM_H8_500:
		return copy(h8_cpu(machine, flags))
	case EM_RISCV:
		return elf_riscv_arch(object)
	}
	return nil
}

// The flags for the ABI of MIPS.
elf_abi_text :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> cstring {
	Flag :: struct {
		mask, value: u32,
		name:        cstring,
	}
	@(static, rodata)
	flags := [?]Flag {
		{EF_MIPS_NOREORDER, EF_MIPS_NOREORDER, "noreorder "},
		{EF_MIPS_PIC, EF_MIPS_PIC, "pic "},
		{EF_MIPS_CPIC, EF_MIPS_CPIC, "cpic "},
		{EF_MIPS_XGOT, EF_MIPS_XGOT, "xgot "},
		{EF_MIPS_UCODE, EF_MIPS_UCODE, "ucode "},
		{EF_MIPS_ABI2, EF_MIPS_ABI2, "abi2 "},
		{EF_MIPS_FP64, EF_MIPS_FP64, "fp64 "},
		{EF_MIPS_NAN2008, EF_MIPS_NAN2008, "nan2008 "},
		{EF_MIPS_ABI, EF_MIPS_ABI_O32, "o32 "},
		{EF_MIPS_ABI, EF_MIPS_ABI_O64, "o64 "},
		{EF_MIPS_ABI, EF_MIPS_ABI_EABI32, "eabi32 "},
		{EF_MIPS_ABI, EF_MIPS_ABI_EABI64, "eabi64 "},
	}
	if !is_mips(object.ehdr.e_machine) {
		return nil
	}
	text: util.String_Buffer
	util.rz_strbuf_init(&text)
	for &flag in flags {
		if object.ehdr.e_flags & flag.mask == flag.value {
			util.rz_strbuf_append(&text, flag.name)
		}
	}
	switch object.ehdr.e_ident[EI_CLASS] {
	case ELFCLASS64:
		util.rz_strbuf_append(&text, "n64")
	case ELFCLASS32:
		util.rz_strbuf_append(&text, "n32")
	}
	if util.rz_strbuf_is_empty(&text) {
		return copy("Unknown ABI")
	}
	return cstring(util.rz_strbuf_drain_nofree(&text))
}

// The CPU and the ABI.
elf_flags_text :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> cstring {
	text := elf_cpu_text(object)
	if abi := elf_abi_text(object); abi != nil {
		text = cstring(util.rz_str_appendf(([^]u8)(text), " %s", abi))
		elf_free_text(abi)
	}
	if text == nil || ([^]u8)(text)[0] == 0 {
		elf_free_text(text)
		return copy("unknown_flag")
	}
	return text
}

// The system for a section with a note, borrowed.
@(private = "file")
system_of_notes :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> cstring {
	Note :: struct {
		section, system: cstring,
	}
	@(static, rodata)
	notes := [?]Note {
		{".note.openbsd.ident", "openbsd"},
		{".note.minix.ident", "minix"},
		{".note.netbsd.ident", "netbsd"},
		{".note.android.ident", "android"},
	}
	if object.shstrtab == nil {
		return nil
	}
	for &section in elf_sections_of(object) {
		if !section.is_valid || section.type != SHT_NOTE || section.name == nil {
			continue
		}
		for &note in notes {
			if util.strcmp(section.name, note.section) == 0 {
				return note.system
			}
		}
	}
	return nil
}

@(private = "file")
system_of :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> cstring {
	system := system_of_notes(object)
	switch object.ehdr.e_ident[EI_OSABI] {
	case ELFOSABI_LINUX:
		return "linux"
	case ELFOSABI_SOLARIS:
		return "solaris"
	case ELFOSABI_FREEBSD:
		return "freebsd"
	case ELFOSABI_HPUX:
		// The linkers for PA-RISC also use the number of HP-UX for the BSDs.
		if object.ehdr.e_machine == EM_PARISC {
			if system != nil {
				return system
			}
			if has_valid_segment(object, PT_OPENBSD_RANDOMIZE) {
				return "openbsd"
			}
		}
		return "hpux"
	}
	return system if system != nil else "linux"
}

elf_system_text :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> cstring {
	return copy(system_of(object))
}

// The path for shared libraries.
elf_rpath_text :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> cstring {
	if object.segments == nil || object.dynstr == nil {
		return nil
	}
	index, ok := elf_find_dynamic(object, DT_RPATH)
	if !ok {
		index, ok = elf_find_dynamic(object, DT_RUNPATH)
	}
	return elf_copy_string_at(object.dynstr, index) if ok else nil
}

// The program interpreter, which this also adds to the database.
elf_interpreter_text :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> cstring {
	segment := elf_find_segment(object, PT_INTERP)
	if segment == nil || !segment.is_valid {
		return nil
	}
	offset := u64(segment.data.p_offset)
	size := u64(segment.data.p_filesz)
	if !util.sdb_num_set(object.kv, "elf_header.intrp_addr", offset) ||
	   !util.sdb_num_set(object.kv, "elf_header.intrp_size", size) ||
	   size == 0 ||
	   size > util.rz_buf_size(object.b) {
		return nil
	}
	text := ([^]u8)(util.malloc(uint(size) + 1))
	if text == nil {
		return nil
	}
	text[size] = 0
	if util.rz_buf_read_at(object.b, offset, text, size) < 0 ||
	   !util.sdb_set(object.kv, "elf_header.intrp", cstring(text)) {
		util.free(text)
		return nil
	}
	return cstring(text)
}

// The first two strings in the section .comment.
elf_compiler_text :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> cstring {
	MAX_SIZE :: 128

	section := elf_find_section(object, ".comment")
	if section == nil || section.size == 0 {
		return nil
	}
	size := int(min(section.size, MAX_SIZE))
	text: [MAX_SIZE + 1]u8
	if util.rz_buf_read_at(object.b, section.offset, raw_data(text[:]), u64(size)) < 1 {
		return nil
	}
	text[size] = 0
	if length := int(util.strlen(cstring(raw_data(text[:])))); length != size && text[length + 1] != 0 {
		text[length] = ' '
	}
	util.rz_str_trim(raw_data(text[:]))
	return cstring(util.rz_str_escape(cstring(raw_data(text[:]))))
}

// A new vector with the names of the needed libraries, or nil if any name is invalid.
elf_new_libraries :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> ^util.Pointer_Vector {
	if object.dt_dynamic == nil || object.dynstr == nil {
		return nil
	}
	names := util.rz_pvector_new(util.free)
	if names == nil {
		return nil
	}
	for index in elf_needed_names(object) {
		name := elf_copy_string_at(object.dynstr, index)
		if name == nil || !append_pointer(names, rawptr(name)) {
			elf_free_text(name)
			util.rz_pvector_free(names)
			return nil
		}
	}
	return names
}

@(export)
Elf32_rz_bin_elf_is_relocatable :: proc "c" (object: ^Elf32_Object) -> c.bool {
	return util.precondition(object != nil) && elf_is_relocatable(object)
}

@(export)
Elf64_rz_bin_elf_is_relocatable :: proc "c" (object: ^Elf64_Object) -> c.bool {
	return util.precondition(object != nil) && elf_is_relocatable(object)
}

@(export)
Elf32_rz_bin_elf_addr_scale :: proc "c" (object: ^Elf32_Object) -> u32 {
	return elf_address_scale(object) if util.precondition(object != nil) else 1
}

@(export)
Elf64_rz_bin_elf_addr_scale :: proc "c" (object: ^Elf64_Object) -> u32 {
	return elf_address_scale(object) if util.precondition(object != nil) else 1
}

// The next ones are only used for MDT, whose segments are ELF files with 32 bits.

@(export)
Elf32_rz_bin_elf_is_big_endian :: proc "c" (object: ^Elf32_Object) -> c.bool {
	return util.precondition(object != nil) && elf_is_big_endian(object)
}

@(export)
Elf32_rz_bin_elf_has_va :: proc "c" (object: ^Elf32_Object) -> c.bool {
	return true
}

@(export)
Elf32_rz_bin_elf_has_nx :: proc "c" (object: ^Elf32_Object) -> c.bool {
	return util.precondition(object != nil) && elf_has_nx(object)
}

@(export)
Elf32_rz_bin_elf_get_intrp :: proc "c" (object: ^Elf32_Object) -> cstring {
	return elf_interpreter_text(object) if util.precondition(object != nil) else nil
}

@(export)
Elf32_rz_bin_elf_get_compiler :: proc "c" (object: ^Elf32_Object) -> cstring {
	return elf_compiler_text(object) if util.precondition(object != nil) else nil
}

@(export)
Elf32_rz_bin_elf_get_arch :: proc "c" (object: ^Elf32_Object) -> cstring {
	return elf_architecture_text(object) if util.precondition(object != nil) else nil
}

@(export)
Elf32_rz_bin_elf_get_cpu :: proc "c" (object: ^Elf32_Object) -> cstring {
	return elf_cpu_text(object) if util.precondition(object != nil) else nil
}

@(export)
Elf32_rz_bin_elf_get_machine_name :: proc "c" (object: ^Elf32_Object) -> cstring {
	return elf_machine_text(object) if util.precondition(object != nil) else nil
}
