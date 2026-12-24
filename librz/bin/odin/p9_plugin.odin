// SPDX-FileCopyrightText: 2011 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008 Anant Narayanan
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

// The loader for the a.out format of Plan 9.

// The numbers are big endian, no matter which CPU the file is for.
@(private = "file")
P9_Header :: struct {
	magic: u32be,
	text:  u32be,
	data:  u32be,
	bss:   u32be,
	syms:  u32be,
	entry: u32be,
	spsz:  u32be, // Size of the table with the stack offsets
	pcsz:  u32be, // Size of the table with the source lines
}
#assert(size_of(P9_Header) == 0x20)

// Set in the magic if the header has 8 more bytes.
@(private = "file")
EXPANDED_HEADER :: 0x8000

@(private = "file")
magic_number :: #force_inline proc "contextless" ($FLAGS, $ID: u32) -> u32 {
	return FLAGS | ((4 * ID * ID) + 7)
}

@(private = "file")
I386_ID :: 11

// Returns the CPU of a file with this magic, or nil if it is unknown or not supported.
@(private = "file")
cpu_of_magic :: proc "contextless" (magic: u32) -> (arch: cstring, bits: c.int) {
	switch magic {
	case magic_number(0, I386_ID):
		return "x86", 32
	case magic_number(EXPANDED_HEADER, 26):
		return "x86", 64
	case magic_number(0, 13):
		return "sparc", 32
	case magic_number(0, 25):
		return "sparc", 64
	case magic_number(0, 16), magic_number(0, 18), magic_number(0, 22), magic_number(0, 24):
		return "mips", 32
	case magic_number(0, 20):
		return "arm", 32
	case magic_number(0, 21):
		return "ppc", 32
	case magic_number(EXPANDED_HEADER, 27):
		return "ppc", 64
	}
	return nil, 0
}

@(private = "file")
read_cpu :: proc "contextless" (buffer: ^util.Buffer) -> (arch: cstring, bits: c.int) {
	magic: u32be
	if !buffer_read(buffer, 0, &magic) {
		return nil, 0
	}
	return cpu_of_magic(u32(magic))
}

// The parts of the file, which follow the header in this order.
@(private = "file")
Part :: struct {
	name: cstring,
	size: u32,
	perm: u32,
}

// Read the parts. The size of the bss and the entry are not needed.
@(private = "file")
read_parts :: proc "contextless" (buffer: ^util.Buffer) -> (parts: [5]Part, ok: bool) {
	read_size :: #force_inline proc "contextless" (buffer: ^util.Buffer, $MEMBER: uintptr) -> (size: u32, ok: bool) {
		value: u32be
		ok = buffer_read(buffer, u64(MEMBER), &value)
		return u32(value), ok
	}
	parts = {
		{"text", read_size(buffer, offset_of(P9_Header, text)) or_return, io.PERM_RX},
		{"data", read_size(buffer, offset_of(P9_Header, data)) or_return, io.PERM_RW},
		{"syms", read_size(buffer, offset_of(P9_Header, syms)) or_return, io.PERM_R},
		{"spsz", read_size(buffer, offset_of(P9_Header, spsz)) or_return, io.PERM_R},
		{"pcsz", read_size(buffer, offset_of(P9_Header, pcsz)) or_return, io.PERM_R},
	}
	return parts, true
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	arch, _ := read_cpu(buffer)
	return arch != nil
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	return check_buffer(buffer)
}

@(private = "file")
baddr :: proc "c" (file: ^Bin_File) -> u64 {
	return 0x1000000
}

@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	// The entry of the header is not used, the code starts after the header.
	return loader_new_entry(size_of(P9_Header), size_of(P9_Header))
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	if file.o.info == nil {
		return nil
	}
	parts, ok := read_parts(file.buf)
	if !ok {
		return nil
	}
	result := loader_new_sections()
	if result == nil {
		return nil
	}
	start: u64 = size_of(P9_Header)
	for part, i in parts {
		size := u64(part.size)
		// Only the text is always there.
		if i == 0 || size != 0 {
			vsize := loader_padded_size(size, LOADER_PAGE_SIZE)
			if loader_add_section(result, part.name, start, start, size, vsize, part.perm) == nil {
				break
			}
		}
		start += size
	}
	return result
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	arch, bits := read_cpu(file.buf)
	if arch == nil {
		return nil
	}
	result := new_zeroed(Bin_Info)
	if result == nil {
		return nil
	}
	result.file = util.rz_str_dup(file.file)
	result.bclass = util.rz_str_dup("program")
	result.rclass = util.rz_str_dup("p9")
	result.os = util.rz_str_dup("Plan9")
	result.arch = util.rz_str_dup(arch)
	result.machine = util.rz_str_dup(arch)
	result.subsystem = util.rz_str_dup("plan9")
	result.type = util.rz_str_dup("EXEC (executable file)")
	result.bits = bits
	result.has_va = true
	return result
}

@(private = "file")
size :: proc "c" (file: ^Bin_File) -> u64 {
	if file == nil {
		return 0
	}
	if file.o.info == nil {
		file.o.info = info(file)
	}
	if file.o.info == nil {
		return 0
	}
	parts, ok := read_parts(file.buf)
	if !ok {
		return 0
	}
	total: u64 = size_of(P9_Header)
	for part in parts {
		total += u64(part.size)
	}
	return total
}

@(private = "file")
create :: proc "c" (
	bin: ^Bin,
	code: [^]u8,
	code_length: c.int,
	data: [^]u8,
	data_length: c.int,
	options: ^Bin_Arch_Options,
) -> ^util.Buffer {
	header := P9_Header {
		magic = u32be(magic_number(0, I386_ID)),
		text  = u32be(code_length),
		data  = u32be(data_length),
		bss   = 4096,
		entry = size_of(P9_Header),
		spsz  = 4096,
		pcsz  = 4096,
	}
	buffer := util.rz_buf_new_with_bytes(nil, 0)
	util.rz_buf_append_bytes(buffer, ([^]u8)(&header), size_of(header))
	util.rz_buf_append_bytes(buffer, code, u64(code_length))
	if data_length > 0 {
		util.rz_buf_append_bytes(buffer, data, u64(data_length))
	}
	return buffer
}

@(export)
rz_bin_plugin_p9: Bin_Plugin = {
	name         = "p9",
	desc         = "Plan9 binary",
	license      = "LGPL3",
	author       = "pancake",
	load_buffer  = load_buffer,
	size         = size,
	check_buffer = check_buffer,
	baddr        = baddr,
	entries      = entries,
	maps         = rz_bin_maps_of_file_sections,
	sections     = sections,
	info         = info,
	create       = create,
}
