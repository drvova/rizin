// SPDX-FileCopyrightText: 2008-2013 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2013 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2013 xvilka <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import io "rz:io/odin"
import util "rz:util/odin"

// The characters VZ.
TE_SIGNATURE :: 0x5a56

@(private = "file")
Te_Data_Directory :: struct {
	virtual_address: u32,
	size:            u32,
}

// Mirrors TE_image_file_header in te_specs.h.
Te_Header :: struct {
	signature:              u16,
	machine:                u16,
	number_of_sections:     u8,
	subsystem:              u8,
	// The size of the headers of the PE file which the TE header replaced.
	stripped_size:          u16,
	address_of_entry_point: u32,
	base_of_code:           u32,
	image_base:             u64,
	data_directory:         [2]Te_Data_Directory,
}

// Mirrors TE_image_section_header in te_specs.h. Addresses and offsets include
// the headers that were stripped.
Te_Section :: struct {
	name:                    [8]u8,
	virtual_size:            u32,
	virtual_address:         u32,
	size_of_raw_data:        u32,
	pointer_to_raw_data:     u32,
	pointer_to_relocations:  u32,
	pointer_to_line_numbers: u32,
	number_of_relocations:   u16,
	number_of_line_numbers:  u16,
	characteristics:         u32,
}

#assert(size_of(Te_Header) == 40)
#assert(size_of(Te_Section) == 40)

// An opened file.
Te_Object :: struct {
	header:   Te_Header,
	// The number is in the header.
	sections: [^]Te_Section,
	buffer:   ^util.Buffer,
	kv:       ^util.Sdb,
}

@(private = "file")
Member :: struct {
	// The message if it cannot be read.
	error:  cstring,
	offset: uintptr,
	size:   u64,
}

@(rodata, private = "file")
header_members := [?]Member {
	{"Failed to read TE_image_file_header.Signature\n", offset_of(Te_Header, signature), 2},
	{"Failed to read TE_image_file_header.Machine\n", offset_of(Te_Header, machine), 2},
	{"Failed to read TE_image_file_header.NumberOfSections\n", offset_of(Te_Header, number_of_sections), 1},
	{"Failed to read TE_image_file_header.Subsystem\n", offset_of(Te_Header, subsystem), 1},
	{"Failed to read TE_image_file_header.StrippedSize\n", offset_of(Te_Header, stripped_size), 2},
	{"Failed to read TE_image_file_header.AddressOfEntryPoint\n", offset_of(Te_Header, address_of_entry_point), 4},
	{"Failed to read TE_image_file_header.BaseOfCode\n", offset_of(Te_Header, base_of_code), 4},
	{"Failed to read TE_image_file_header.ImageBase\n", offset_of(Te_Header, image_base), 8},
	{"Failed to read TE_image_file_header.DataDirectory[0].VirtualAddress\n", offset_of(Te_Header, data_directory), 4},
	{"Failed to read TE_image_file_header.DataDirectory[0].Size\n", offset_of(Te_Header, data_directory) + 4, 4},
	{
		"Failed to read TE_image_file_header.DataDirectory[1].VirtualAddress\n",
		offset_of(Te_Header, data_directory) + 8,
		4,
	},
	{"Failed to read TE_image_file_header.DataDirectory[1].Size\n", offset_of(Te_Header, data_directory) + 12, 4},
}

te_free :: proc "contextless" (object: ^Te_Object) {
	if object == nil {
		return
	}
	util.free(object.sections)
	util.rz_buf_free(object.buffer)
	util.sdb_free(object.kv)
	util.free(object)
}

@(private = "file")
read_header :: proc "contextless" (object: ^Te_Object) -> bool {
	header := &object.header
	if !buffer_read(object.buffer, 0, header) {
		// Find out which member is missing.
		for &member in header_members {
			destination := ([^]u8)(header)[member.offset:]
			if util.rz_buf_read_at(object.buffer, u64(member.offset), destination, member.size) != i64(member.size) {
				log_error(member.error, "rz_bin_te_init_hdr")
				return false
			}
		}
	}
	return header.signature == TE_SIGNATURE
}

// Stores the formats of the headers, which the command pf understands.
@(private = "file")
store_formats :: proc "contextless" (kv: ^util.Sdb) {
	MACHINES ::
		"enum te_machine { TE_IMAGE_FILE_MACHINE_UNKNOWN=0x0, TE_IMAGE_FILE_MACHINE_ALPHA=0x184, " +
		"TE_IMAGE_FILE_MACHINE_ALPHA64=0x284, TE_IMAGE_FILE_MACHINE_AM33=0x1d3, TE_IMAGE_FILE_MACHINE_AMD64=0x8664, " +
		"TE_IMAGE_FILE_MACHINE_ARM=0x1c0, TE_IMAGE_FILE_MACHINE_AXP64=0x184, TE_IMAGE_FILE_MACHINE_CEE=0xc0ee, " +
		"TE_IMAGE_FILE_MACHINE_CEF=0x0cef, TE_IMAGE_FILE_MACHINE_EBC=0x0ebc, TE_IMAGE_FILE_MACHINE_I386=0x014c, " +
		"TE_IMAGE_FILE_MACHINE_IA64=0x0200, TE_IMAGE_FILE_MACHINE_M32R=0x9041, TE_IMAGE_FILE_MACHINE_M68K=0x0268, " +
		"TE_IMAGE_FILE_MACHINE_MIPS16=0x0266, TE_IMAGE_FILE_MACHINE_MIPSFPU=0x0366, TE_IMAGE_FILE_MACHINE_MIPSFPU16=0x0466, " +
		"TE_IMAGE_FILE_MACHINE_POWERPC=0x01f0, TE_IMAGE_FILE_MACHINE_POWERPCFP=0x01f1, TE_IMAGE_FILE_MACHINE_R10000=0x0168, " +
		"TE_IMAGE_FILE_MACHINE_R3000=0x0162, TE_IMAGE_FILE_MACHINE_R4000=0x0166, TE_IMAGE_FILE_MACHINE_SH3=0x01a2, " +
		"TE_IMAGE_FILE_MACHINE_SH3DSP=0x01a3, TE_IMAGE_FILE_MACHINE_SH3E=0x01a4, TE_IMAGE_FILE_MACHINE_SH4=0x01a6, " +
		"TE_IMAGE_FILE_MACHINE_SH5=0x01a8, TE_IMAGE_FILE_MACHINE_THUMB=0x01c2, TE_IMAGE_FILE_MACHINE_TRICORE=0x0520, " +
		"TE_IMAGE_FILE_MACHINE_WCEMIPSV2=0x0169};"
	SUBSYSTEMS ::
		"enum te_subsystem { TE_IMAGE_SUBSYSTEM_UNKNOWN=0, TE_IMAGE_SUBSYSTEM_NATIVE=1, " +
		"TE_IMAGE_SUBSYSTEM_WINDOWS_GUI=2, TE_IMAGE_SUBSYSTEM_WINDOWS_CUI=3, " +
		"TE_IMAGE_SUBSYSTEM_POSIX_CUI=7, TE_IMAGE_SUBSYSTEM_WINDOWS_CE_GU=9, " +
		"TE_IMAGE_SUBSYSTEM_EFI_APPLICATION=10, TE_IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER=11, TE_IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER=12, " +
		"TE_IMAGE_SUBSYSTEM_EFI_ROM=13, TE_IMAGE_SUBSYSTEM_XBOX=14};"
	HEADER ::
		"[2]z[2]Ex1[1]Ex2x4x4x8" +
		" Signature (te_machine)Machine NumberOfSections (te_subsystem)Subsystem StrippedSize AddressOfEntryPoint BaseOfCode ImageBase"
	DIRECTORY :: "x4x VirtualAddress Size"
	DIRECTORIES_OFFSET :: u64(offset_of(Te_Header, data_directory))
	util.sdb_set(kv, "te_machine.cparse", MACHINES)
	util.sdb_set(kv, "te_subsystem.cparse", SUBSYSTEMS)
	util.sdb_num_set(kv, "te_header.offset", 0)
	util.sdb_set(kv, "te_header.format", HEADER)
	util.sdb_num_set(kv, "te_directory1_header.offset", DIRECTORIES_OFFSET)
	util.sdb_set(kv, "te_directory1_header.format", DIRECTORY)
	util.sdb_num_set(kv, "te_directory2_header.offset", DIRECTORIES_OFFSET + size_of(Te_Data_Directory))
	util.sdb_set(kv, "te_directory2_header.format", DIRECTORY)
}

@(private = "file")
read_sections :: proc "contextless" (object: ^Te_Object, file_size: i32) -> bool {
	size := i32(object.header.number_of_sections) * size_of(Te_Section)
	if size > file_size {
		log_error("Invalid TE NumberOfSections value\n", "rz_bin_te_init_sections")
		return false
	}
	if size == 0 {
		return true
	}
	object.sections = ([^]Te_Section)(util.calloc(1, uint(size)))
	if object.sections == nil {
		log_error("Failed to allocate TE sections headers\n", "rz_bin_te_init_sections")
		return false
	}
	if util.rz_buf_read_at(object.buffer, size_of(Te_Header), ([^]u8)(object.sections), u64(size)) != i64(size) {
		log_error("Failed to read TE sections headers\n", "rz_bin_te_init_sections")
		return false
	}
	return true
}

@(private = "file")
read_object :: proc "contextless" (object: ^Te_Object, buffer: ^util.Buffer) -> bool {
	object.kv = util.sdb_new0()
	object.buffer = util.rz_buf_new_with_buf(buffer)
	if object.buffer == nil {
		return false
	}
	if object.kv == nil || !read_header(object) {
		log_text(.Warn, "%s", "File is not TE\n", "rz_bin_te_init")
		return false
	}
	store_formats(object.kv)
	if !read_sections(object, i32(util.rz_buf_size(buffer))) {
		log_text(.Warn, "%s", "Cannot initialize sections\n", "rz_bin_te_init")
		return false
	}
	return true
}

// Returns nil if the file is malformed.
te_new :: proc "contextless" (buffer: ^util.Buffer) -> ^Te_Object {
	object := (^Te_Object)(util.calloc(1, size_of(Te_Object)))
	if object != nil && !read_object(object, buffer) {
		te_free(object)
		return nil
	}
	return object
}

// Returns the difference between the offsets in the original PE file and those
// in this file. It wraps if the header of this file is larger.
@(private = "file")
stripped_delta :: #force_inline proc "contextless" (object: ^Te_Object) -> u64 {
	return u64(object.header.stripped_size) - size_of(Te_Header)
}

// Returns the offset in the file of an address without the stripped headers, or
// 0 if no section contains it.
@(private = "file")
te_paddr :: proc "contextless" (object: ^Te_Object, vaddr: u64) -> u64 {
	delta := stripped_delta(object)
	for &section in object.sections[:object.header.number_of_sections] {
		offset := vaddr + delta - u64(section.virtual_address)
		if offset < u64(section.virtual_size) {
			return u64(section.pointer_to_raw_data) - delta + offset
		}
	}
	return 0
}

te_entry :: proc "contextless" (object: ^Te_Object) -> ^Bin_Addr {
	if object == nil {
		return nil
	}
	entry := (^Bin_Addr)(util.calloc(1, size_of(Bin_Addr)))
	if entry == nil {
		return nil
	}
	entry.vaddr = u64(object.header.address_of_entry_point) - stripped_delta(object)
	if entry.vaddr == 0 {
		entry.vaddr = object.header.image_base
	}
	entry.paddr = te_paddr(object, entry.vaddr)
	return entry
}

// Returns the target of the call in the start code, or nil if there is none.
te_main :: proc "contextless" (object: ^Te_Object) -> ^Bin_Addr {
	CALL_OFFSET :: 367
	CALL_OPCODE :: 0xe8
	Call :: struct #packed {
		opcode:   u8,
		// Relative to the end of the instruction.
		distance: i32,
	}
	address := te_entry(object)
	if address == nil {
		return nil
	}
	call: Call
	if !buffer_read(object.buffer, address.paddr + CALL_OFFSET, &call) || call.opcode != CALL_OPCODE {
		util.free(address)
		return nil
	}
	address.vaddr += CALL_OFFSET + size_of(Call) + u64(i64(call.distance))
	address.paddr = te_paddr(object, address.vaddr)
	return address
}

@(private = "file")
section_permissions :: proc "contextless" (characteristics: u32) -> (perm: u32) {
	SHARED :: 0x10000000
	EXECUTE :: 0x20000000
	READ :: 0x40000000
	WRITE :: 0x80000000
	if characteristics & EXECUTE != 0 {
		perm |= io.PERM_X
	}
	if characteristics & WRITE != 0 {
		perm |= io.PERM_W
	}
	if characteristics & READ != 0 {
		perm |= io.PERM_R
	}
	if characteristics & SHARED != 0 {
		perm |= io.PERM_SHAR
	}
	return
}

te_new_sections :: proc "contextless" (object: ^Te_Object) -> ^util.Pointer_Vector {
	// The CPU starts in this section in 16 bit mode.
	RESET_SECTION :: [8]u8{'_', 'T', 'E', 'X', 'T', '_', 'R', 'E'}
	if object == nil {
		return nil
	}
	sections := util.rz_pvector_new(util.Pointer_Free(rz_bin_section_free))
	if sections == nil {
		return nil
	}
	delta := stripped_delta(object)
	for &header in object.sections[:object.header.number_of_sections] {
		section := (^Bin_Section)(util.calloc(1, size_of(Bin_Section)))
		if section == nil {
			break
		}
		section.name = util.rz_str_ndup(raw_data(&header.name), len(header.name))
		section.size = u64(header.size_of_raw_data)
		section.vsize = u64(header.virtual_size)
		section.paddr = u64(header.pointer_to_raw_data) - delta
		section.vaddr = u64(header.virtual_address) - delta
		section.perm = section_permissions(header.characteristics)
		if header.name == RESET_SECTION {
			// RZ_SYS_BITS_16, which is a flag and not the number of bits.
			section.bits = 2
		}
		append_pointer(sections, section)
	}
	return sections
}

@(private = "file")
Machine :: struct {
	id:   u16,
	name: cstring,
	arch: cstring,
	cpu:  cstring,
}

// The TE_IMAGE_FILE_MACHINE_* constants. The architecture of those without one
// is x86.
@(rodata, private = "file")
machines := [?]Machine {
	{0x0184, "Alpha", "alpha", nil},
	{0x0284, "Alpha 64", "alpha", nil},
	{0x01d3, "AM33", nil, nil},
	{0x8664, "AMD 64", nil, nil},
	{0x01c0, "ARM", "arm", nil},
	{0xc0ee, "CEE", nil, nil},
	{0x0cef, "CEF", nil, nil},
	{0x0ebc, "EBC", nil, nil},
	{0x014c, "i386", nil, nil},
	{0x0200, "ia64", nil, nil},
	{0x9041, "M32R", nil, nil},
	{0x0268, "M68K", "m68k", nil},
	{0x0266, "Mips 16", "mips", "mips16"},
	{0x0366, "Mips FPU", "mips", "mips32"},
	{0x0466, "Mips FPU 16", "mips", "mips16"},
	{0x01f0, "PowerPC", "ppc", nil},
	{0x01f1, "PowerPC FP", "ppc", nil},
	{0x0168, "R10000", nil, "r10000"},
	{0x0162, "R3000", nil, "r3000"},
	{0x0166, "R4000", nil, "r4000"},
	{0x01a2, "SH3", nil, nil},
	{0x01a3, "SH3DSP", nil, nil},
	{0x01a4, "SH3E", nil, nil},
	{0x01a6, "SH4", nil, nil},
	{0x01a8, "SH5", nil, nil},
	{0x01c2, "Thumb", "arm", nil},
	{0x0520, "Tricore", nil, nil},
	{0x0169, "WCE Mips V2", "mips", "mips2"},
}

@(private = "file")
Subsystem :: struct {
	id:   u8,
	name: cstring,
	os:   cstring,
}

// The TE_IMAGE_SUBSYSTEM_* constants.
@(rodata, private = "file")
subsystems := [?]Subsystem {
	{1, "Native", "native"},
	{2, "Windows GUI", "windows"},
	{3, "Windows CUI", "windows"},
	{7, "POSIX CUI", "posix"},
	{9, "Windows CE GUI", "windows"},
	{10, "EFI Application", "efi"},
	{11, "EFI Boot Service Driver", "efi"},
	{12, "EFI Runtime Driver", "efi"},
	{13, "EFI ROM", "efi"},
	{14, "XBOX", "xbox"},
}

// Sets the members which depend on the machine and the subsystem.
te_set_platform :: proc "contextless" (object: ^Te_Object, info: ^Bin_Info) {
	if object == nil {
		return
	}
	machine := Machine {
		name = "unknown",
	}
	for &candidate in machines {
		if candidate.id == object.header.machine {
			machine = candidate
			break
		}
	}
	subsystem := Subsystem {
		name = "Unknown",
		os   = "windows",
	}
	for &candidate in subsystems {
		if candidate.id == object.header.subsystem {
			subsystem = candidate
			break
		}
	}
	info.machine = util.rz_str_dup(machine.name)
	info.arch = util.rz_str_dup(machine.arch if machine.arch != nil else "x86")
	info.cpu = util.rz_str_dup(machine.cpu)
	info.subsystem = util.rz_str_dup(subsystem.name)
	info.os = util.rz_str_dup(subsystem.os)
}

te_image_base :: #force_inline proc "contextless" (object: ^Te_Object) -> u64 {
	return object.header.image_base if object != nil else 0
}
