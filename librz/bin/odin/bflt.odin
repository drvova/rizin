// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2016 Oscar Salvador <osalvador.vilardaga@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import util "rz:util/odin"

// The bFLT format of uClinux, see include/uapi/linux/flat.h and fs/binfmt_flat.c in
// its kernel.

@(private = "file")
BFLT_VERSION :: 4

@(private = "file")
Bflt_Flag :: enum u32 {
	Load_To_Ram,
	// The data starts with a table of addresses, and all numbers which are relocated
	// have the byte order of the CPU.
	Got,
	Compressed,
	Data_Compressed,
	Trace,
}

// The numbers are big endian in the file, whatever the byte order of the CPU is.
Bflt_Header :: struct {
	magic:       [4]u8,
	version:     u32,
	entry:       u32,
	data_start:  u32,
	data_end:    u32,
	bss_end:     u32,
	stack_size:  u32,
	reloc_start: u32,
	reloc_count: u32,
	flags:       u32,
	build_date:  u32,
	padding:     [20]u8,
}
#assert(size_of(Bflt_Header) == 64)

Bflt_Reloc :: struct {
	// Where to write the address, from the start of the file.
	paddr:  u32,
	// The offset in the file which the address is for. If it is 0 the kernel does not
	// write anything, this keeps null pointers.
	target: u32,
}

Bflt_Object :: struct {
	header:     Bflt_Header,
	// Elements are Bflt_Reloc.
	relocs:     util.Vector,
	buffer:     ^util.Buffer,
	// The buffer with the addresses written into it, or nil.
	patched:    ^util.Buffer,
	baddr:      u64,
	// Of the CPU.
	big_endian: bool,
	arch:       cstring,
}

@(private = "file")
read_header :: proc "contextless" (buffer: ^util.Buffer, header: ^Bflt_Header) -> bool {
	cursor := Loader_Cursor {
		buffer     = buffer,
		big_endian = true,
	}
	loader_read(&cursor, &header.magic) or_return
	loader_read_words(
		&cursor,
		&header.version,
		&header.entry,
		&header.data_start,
		&header.data_end,
		&header.bss_end,
		&header.stack_size,
		&header.reloc_start,
		&header.reloc_count,
		&header.flags,
		&header.build_date,
	) or_return
	loader_read(&cursor, &header.padding) or_return
	if header.version != BFLT_VERSION {
		util.rz_log(
			"bflt_init_hdr",
			#file,
			#line,
			.Warn,
			nil,
			"only bFLT v4 is supported! This file has version %u\n",
			header.version,
		)
		return false
	}
	if has_flag(header, .Compressed) || has_flag(header, .Data_Compressed) {
		log_text(
			.Warn,
			"%s",
			"this bFLT file is compressed. This is not (yet) supported.\n",
			"bflt_init_hdr",
		)
	}
	return true
}

@(private = "file")
has_flag :: #force_inline proc "contextless" (header: ^Bflt_Header, flag: Bflt_Flag) -> bool {
	return header.flags & (1 << u32(flag)) != 0
}

// The header does not tell the CPU, guess it from the first instruction.
@(private = "file")
guess_cpu :: proc "contextless" (buffer: ^util.Buffer) -> (arch: cstring, big_endian: bool) {
	CODE_START :: 0x44
	// The first two bytes of an instruction.
	Pattern :: struct {
		value, mask: u16,
	}
	@(static, rodata)
	m68k := [?]Pattern {
		{0x2000, 0xf140}, // move.l
		{0x2040, 0xf140}, // movea.l
		{0x3040, 0xf140}, // move.w
		{0x48e0, 0xffff}, // movem.l
		{0x4e50, 0xfff8}, // link.w
		{0x9080, 0xf0c0}, // sub.l
		{0x9040, 0xf0c0}, // sub.w
		{0x9180, 0xf1a0}, // suba.l
		{0x9080, 0xf1a0}, // suba.w
		{0x7000, 0xff00}, // moveq
	}
	@(static, rodata)
	arm_big_endian := [?]Pattern {
		{0xe1a0, 0xfdff}, // mov
		{0xe92d, 0xfdff}, // push
	}
	code: [2]u16be
	if !buffer_read(buffer, CODE_START, &code) {
		return "arm", false
	}
	start := u16(code[0])
	for i in 0 ..< len(m68k) {
		if start & m68k[i].mask == m68k[i].value {
			return "m68k", true
		}
	}
	for i in 0 ..< len(arm_big_endian) {
		if start & arm_big_endian[i].mask == arm_big_endian[i].value {
			return "arm", true
		}
	}
	return "arm", false
}

@(private = "file")
read_word :: #force_inline proc "contextless" (buffer: ^util.Buffer, address: u32, big_endian: bool) -> (value: u32, ok: bool) {
	cursor := Loader_Cursor{buffer, u64(address), big_endian}
	ok = loader_read(&cursor, &value)
	return
}

// Read the table of addresses at the start of the data. It ends with max(u32).
@(private = "file")
read_got :: proc "contextless" (object: ^Bflt_Object) {
	size := util.rz_buf_size(object.buffer)
	for paddr := object.header.data_start; paddr <= max(u32) - 4 && u64(paddr) + 4 <= size; paddr += 4 {
		value, ok := read_word(object.buffer, paddr, object.big_endian)
		if !ok || value == max(u32) {
			return
		}
		reloc := Bflt_Reloc{paddr, value + size_of(Bflt_Header) if value != 0 else 0}
		if util.rz_vector_push(&object.relocs, &reloc) == nil {
			return
		}
	}
}

// Read the relocations which the table at the end of the file has the places of.
@(private = "file")
read_relocs :: proc "contextless" (object: ^Bflt_Object) {
	header := &object.header
	size := min(util.rz_buf_size(object.buffer), u64(max(u32)))
	big_endian := object.big_endian || !has_flag(header, .Got)
	for i in 0 ..< u64(header.reloc_count) {
		address := u64(header.reloc_start) + i * 4
		if address + 4 > size {
			return
		}
		offset, ok := read_word(object.buffer, u32(address), true)
		if !ok {
			return
		}
		// The header and the address have to be below 4 GiB.
		if offset > max(u32) - size_of(Bflt_Header) - 4 {
			continue
		}
		paddr := offset + size_of(Bflt_Header)
		if u64(paddr) > size {
			continue
		}
		value: u32
		if value, ok = read_word(object.buffer, paddr, big_endian); !ok {
			continue
		}
		reloc := Bflt_Reloc{paddr, value + size_of(Bflt_Header)}
		if util.rz_vector_push(&object.relocs, &reloc) == nil {
			return
		}
	}
}

@(private = "file")
new_patched :: proc "contextless" (object: ^Bflt_Object) -> ^util.Buffer {
	patched := util.rz_buf_new_sparse_overlay(object.buffer, .Sparse)
	if patched == nil {
		return nil
	}
	for reloc in vector_elements(&object.relocs, Bflt_Reloc) {
		if reloc.target == 0 {
			continue
		}
		address := u32(bflt_paddr_to_vaddr(object, reloc.target))
		if object.big_endian {
			address = intrinsics.byte_swap(address)
		}
		util.rz_buf_write_at(patched, u64(reloc.paddr), ([^]u8)(&address), size_of(address))
	}
	util.rz_buf_sparse_set_write_mode(patched, .Through)
	return patched
}

// Load a file at the address, which is max(u64) if it is unknown. The result has to
// be released with bflt_free(). Returns nil if the file cannot be loaded.
bflt_new :: proc "contextless" (buffer: ^util.Buffer, baddr: u64, patch_relocs: bool) -> ^Bflt_Object {
	object := new_zeroed(Bflt_Object)
	if object == nil {
		return nil
	}
	object.buffer = util.rz_buf_ref(buffer)
	object.baddr = baddr if baddr != max(u64) else 0
	util.rz_vector_init(&object.relocs, size_of(Bflt_Reloc), nil, nil)
	if !read_header(buffer, &object.header) {
		bflt_free(object)
		return nil
	}
	object.arch, object.big_endian = guess_cpu(buffer)
	if has_flag(&object.header, .Got) {
		read_got(object)
	}
	read_relocs(object)
	if patch_relocs {
		object.patched = new_patched(object)
	}
	return object
}

bflt_free :: proc "contextless" (object: ^Bflt_Object) {
	if object == nil {
		return
	}
	util.rz_buf_free(object.buffer)
	util.rz_buf_free(object.patched)
	util.rz_vector_fini(&object.relocs)
	util.free(object)
}

// Returns the address of the data and the bss. The kernel reserves space before them
// for a pointer to each shared library.
bflt_data_address :: proc "contextless" (object: ^Bflt_Object) -> u64 {
	MAX_SHARED_LIBRARIES :: 1
	ALIGNMENT :: 0x20
	start := object.baddr + u64(object.header.data_start) + MAX_SHARED_LIBRARIES * size_of(u32)
	return (start + ALIGNMENT - 1) & ~u64(ALIGNMENT - 1)
}

// Returns the size of the data in the file, 0 if it ends before its start.
bflt_data_size :: proc "contextless" (header: ^Bflt_Header) -> u64 {
	return u64(max(header.data_end, header.data_start) - header.data_start)
}

// Returns the size of the data and the bss.
bflt_data_vsize :: proc "contextless" (header: ^Bflt_Header) -> u64 {
	return u64(max(header.data_end, header.bss_end, header.data_start) - header.data_start)
}

bflt_paddr_to_vaddr :: proc "contextless" (object: ^Bflt_Object, paddr: u32) -> u64 {
	if paddr >= object.header.data_start {
		return bflt_data_address(object) + u64(paddr - object.header.data_start)
	}
	return object.baddr + u64(paddr)
}
