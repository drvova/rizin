// SPDX-FileCopyrightText: 2024-2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2019 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Creates a small ELF or CGC program with the given code, all numbers in it are little endian.
package rz_bin

import "core:c"
import util "rz:util/odin"

// The start of a program with one segment, which includes the header.
@(private = "file")
Program :: struct($A, $P: typeid) #packed {
	header:  Elf_Ehdr(A),
	segment: P,
}

@(private = "file")
Description :: struct {
	magic:     string,
	// EI_VERSION is the first one.
	version:   [3]u8,
	machine:   u16,
	base:      u32,
	alignment: u32,
	// The size of what is in the segment behind the headers.
	size:      u64,
}

@(private = "file")
init_program :: proc "contextless" (program: ^Program($A, $P), description: Description) {
	size := A(size_of(program^) + description.size)
	header := &program.header
	copy(header.e_ident[:], description.magic)
	header.e_ident[EI_CLASS] = ELFCLASS64 when size_of(A) == 8 else ELFCLASS32
	header.e_ident[EI_DATA] = ELFDATA2LSB
	version := description.version
	copy(header.e_ident[EI_VERSION:], version[:])
	header.e_type = ET_EXEC
	header.e_machine = description.machine
	header.e_version = EV_CURRENT
	header.e_entry = A(description.base) + size_of(program^)
	header.e_phoff = size_of(header^)
	header.e_ehsize = size_of(header^)
	header.e_phentsize = size_of(P)
	header.e_phnum = 1
	program.segment = {
		p_type   = PT_LOAD,
		p_flags  = PF_X | PF_R,
		p_vaddr  = A(description.base),
		p_paddr  = A(description.base),
		p_filesz = size,
		p_memsz  = size,
		p_align  = A(description.alignment),
	}
}

@(private = "file")
new_file :: proc "contextless" (program: ^$T) -> ^util.Buffer {
	return util.rz_buf_new_with_bytes(([^]u8)(program), size_of(T))
}

@(private = "file")
append_code :: proc "contextless" (buffer: ^util.Buffer, code: [^]u8, code_size: c.int) -> bool {
	return util.rz_buf_append_bytes(buffer, code, u64(code_size))
}

@(private = "file")
append_data :: proc "contextless" (buffer: ^util.Buffer, data: [^]u8, data_size: c.int, procedure: cstring) {
	if data != nil && data_size > 0 {
		elf_log(.Warn, "DATA section not support for ELF yet\n", procedure)
		util.rz_buf_append_bytes(buffer, data, u64(data_size))
	}
}

// A new buffer with the program, the code and the data, or nil if the code cannot be added.
@(private = "file")
new_elf_file :: proc "contextless" (program: ^$T, code: [^]u8, code_size: c.int, data: [^]u8, data_size: c.int) -> ^util.Buffer {
	buffer := new_file(program)
	if buffer == nil {
		return nil
	}
	if !append_code(buffer, code, code_size) {
		util.rz_buf_free(buffer)
		return nil
	}
	append_data(buffer, data, data_size, "create_elf")
	return buffer
}

elf_create_32 :: proc "c" (
	bin: ^Bin,
	code: [^]u8,
	code_size: c.int,
	data: [^]u8,
	data_size: c.int,
	options: ^Bin_Arch_Options,
) -> ^util.Buffer {
	if !util.precondition(bin != nil && options != nil && options.arch != nil) {
		return nil
	}
	is_arm := util.strcmp(options.arch, "arm") == 0
	program: Program(u32, Elf32_Phdr)
	init_program(
		&program,
		{
			magic = ELFMAG,
			version = {EV_CURRENT, 0, 0},
			machine = EM_ARM if is_arm else EM_386,
			base = 0x40000 if is_arm else 0x8048000,
			alignment = 0x1000,
			size = u64(code_size),
		},
	)
	return new_elf_file(&program, code, code_size, data, data_size)
}

elf_create_64 :: proc "c" (
	bin: ^Bin,
	code: [^]u8,
	code_size: c.int,
	data: [^]u8,
	data_size: c.int,
	options: ^Bin_Arch_Options,
) -> ^util.Buffer {
	if !util.precondition(bin != nil && options != nil && options.arch != nil) {
		return nil
	}
	program: Program(u64, Elf64_Phdr)
	init_program(
		&program,
		{
			magic = ELFMAG,
			version = {EV_CURRENT, 0, 0},
			machine = EM_X86_64,
			base = 0x400000,
			alignment = 0x200000,
			size = u64(code_size),
		},
	)
	return new_elf_file(&program, code, code_size, data, data_size)
}

elf_create_cgc :: proc "c" (
	bin: ^Bin,
	code: [^]u8,
	code_size: c.int,
	data: [^]u8,
	data_size: c.int,
	options: ^Bin_Arch_Options,
) -> ^util.Buffer {
	CGC_SYSTEM :: 0x43

	program: Program(u32, Elf32_Phdr)
	init_program(
		&program,
		{
			magic = CGCMAG,
			version = {EV_CURRENT, CGC_SYSTEM, 0},
			machine = EM_386,
			base = 0x8048000,
			alignment = 0x1000,
			size = u64(code_size) + u64(data_size),
		},
	)
	buffer := new_file(&program)
	if buffer == nil {
		return nil
	}
	append_code(buffer, code, code_size)
	append_data(buffer, data, data_size, "create")
	return buffer
}

// Whether the file is for the Cyber Grand Challenge and has 32 bits.
elf_is_cgc :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	header: [SCGCMAG + 1]u8
	size := util.rz_buf_read_at(buffer, 0, raw_data(header[:]), len(header))
	return size > SCGCMAG && string(header[:SCGCMAG]) == CGCMAG && header[SCGCMAG] != ELFCLASS64
}
