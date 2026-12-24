// SPDX-FileCopyrightText: 2026 StefBisti <stefbisti@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

// Executables of AmigaOS: a header, and for each hunk a sequence of blocks which
// ends with an end block. All numbers are big endian and have 32 bits, sizes are in
// numbers. The memory of the hunks is not contiguous, here they are placed one
// after another.

@(private = "file")
Block_Type :: enum u32 {
	Code    = 0x3e9,
	Data    = 0x3ea,
	Bss     = 0x3eb,
	Reloc32 = 0x3ec,
	Symbol  = 0x3f0,
	Debug   = 0x3f1,
	End     = 0x3f2,
	Header  = 0x3f3,
}

@(private = "file")
BASE_ADDRESS :: 0x8000
@(private = "file")
MAX_NAME_LENGTH :: 4096

@(private = "file")
Relocation :: struct {
	target_hunk: u32,
	offset:      u32,
}

@(private = "file")
Symbol :: struct {
	name:   cstring,
	offset: u32,
}

@(private = "file")
Hunk :: struct {
	// 0 if there is no block with the contents.
	type:    Block_Type,
	paddr:   u64,
	psize:   u64,
	vaddr:   u64,
	vsize:   u64,
	relocs:  util.Vector, // Relocation
	symbols: util.Vector, // Symbol
}

@(private = "file")
Program :: struct {
	hunks: [^]Hunk,
	count: u32,
}

@(private = "file")
Loader :: struct {
	buffer:       ^util.Buffer,
	size:         u64,
	paddr:        u64,
	vaddr:        u64,
	hunks:        []Hunk,
	current_hunk: int,
}

@(private = "file")
type_name :: proc "contextless" (type: Block_Type) -> cstring {
	switch type {
	case .Code:
		return "code"
	case .Data:
		return "data"
	case .Bss:
		return "bss"
	case .Reloc32:
		return "reloc"
	case .Symbol:
		return "symbol"
	case .Debug:
		return "debug"
	case .End:
		return "end"
	case .Header:
		return "header"
	}
	return ""
}

@(private = "file")
free_symbol :: proc "c" (element, user: rawptr) {
	util.free(rawptr((^Symbol)(element).name))
}

@(private = "file")
free_program :: proc "contextless" (program: ^Program) {
	for &hunk in program.hunks[:program.count] {
		util.rz_vector_fini(&hunk.relocs)
		util.rz_vector_fini(&hunk.symbols)
	}
	util.free(program.hunks)
	util.free(program)
}

@(private = "file")
read_number :: proc "contextless" (loader: ^Loader) -> (number: u32, ok: bool) {
	value: u32be
	buffer_read(loader.buffer, loader.paddr, &value) or_return
	loader.paddr += size_of(value)
	return u32(value), true
}

// Read the size of the contents of a block in bytes. The highest bits are flags for
// the kind of memory.
@(private = "file")
read_size :: proc "contextless" (loader: ^Loader) -> (size: u32, ok: bool) {
	return (read_number(loader) or_return) << 2, true
}

// The hunk to which additional blocks belong, or nil if there are no hunks. Blocks
// behind the last hunk belong to it.
@(private = "file")
hunk_of_block :: proc "contextless" (loader: ^Loader) -> ^Hunk {
	count := len(loader.hunks)
	return &loader.hunks[min(loader.current_hunk, count - 1)] if count > 0 else nil
}

@(private = "file")
load_contents :: proc "contextless" (loader: ^Loader, type: Block_Type) -> bool {
	if loader.current_hunk >= len(loader.hunks) {
		return false
	}
	size := read_size(loader) or_return
	hunk := &loader.hunks[loader.current_hunk]
	hunk.type = type
	hunk.paddr = loader.paddr
	hunk.vaddr = loader.vaddr
	hunk.vsize = u64(size)
	hunk.psize = 0 if type == .Bss else u64(size)
	loader.vaddr += hunk.vsize
	loader.paddr += hunk.psize
	return true
}

// Load groups of relocations with the same target. A group without elements is the
// end.
@(private = "file")
load_relocs :: proc "contextless" (loader: ^Loader) -> bool {
	hunk := hunk_of_block(loader)
	if hunk == nil {
		return false
	}
	for {
		count := read_number(loader) or_return
		if count == 0 {
			return true
		}
		target := read_number(loader) or_return
		for _ in 0 ..< count {
			// Some buffers can be read behind their end.
			if loader.paddr >= loader.size {
				return false
			}
			relocation := Relocation {
				target_hunk = target,
				offset      = read_number(loader) or_return,
			}
			util.rz_vector_push(&hunk.relocs, &relocation)
		}
	}
}

// Load names with their offsets up to an empty name.
@(private = "file")
load_symbols :: proc "contextless" (loader: ^Loader) -> bool {
	hunk := hunk_of_block(loader)
	if hunk == nil {
		return false
	}
	for {
		raw_length := read_number(loader) or_return
		if raw_length == 0 {
			return true
		}
		length := raw_length * 4
		if length == 0 || length > MAX_NAME_LENGTH {
			return false
		}
		symbol := Symbol {
			name = read_name(loader, length) or_return,
		}
		ok: bool
		symbol.offset, ok = read_number(loader)
		if !ok {
			util.free(rawptr(symbol.name))
			return false
		}
		util.rz_vector_push(&hunk.symbols, &symbol)
	}
}

@(private = "file")
read_name :: proc "contextless" (loader: ^Loader, length: u32) -> (name: cstring, ok: bool) {
	text := new_zeroed_array(u8, u64(length) + 1)
	if text == nil {
		return nil, false
	}
	if !buffer_read_slice(loader.buffer, loader.paddr, text[:length]) {
		util.free(text)
		return nil, false
	}
	loader.paddr += u64(length)
	return cstring(text), true
}

@(private = "file")
skip_debug :: proc "contextless" (loader: ^Loader) -> bool {
	if len(loader.hunks) == 0 {
		return false
	}
	loader.paddr += u64(read_size(loader) or_return)
	// An end block after debug information does not finish the hunk.
	if type, ok := read_number(loader); ok && Block_Type(type) != .End {
		loader.paddr -= size_of(type)
	}
	return true
}

@(private = "file")
load_block :: proc "contextless" (loader: ^Loader) -> bool {
	#partial switch type := Block_Type(read_number(loader) or_return); type {
	case .Code, .Data, .Bss:
		return load_contents(loader, type)
	case .Reloc32:
		return load_relocs(loader)
	case .Symbol:
		return load_symbols(loader)
	case .Debug:
		return skip_debug(loader)
	case .End:
		loader.current_hunk = min(loader.current_hunk + 1, len(loader.hunks))
		return true
	}
	return false
}

@(private = "file")
load_program :: proc "contextless" (file: ^Bin_File, program: ^Program) -> bool {
	loader := Loader {
		buffer = file.buf,
		size   = u64(file.size),
		paddr  = size_of(u32),
		vaddr  = BASE_ADDRESS,
	}
	// The names of the libraries.
	for {
		length, ok := read_number(&loader)
		if !ok || length == 0 {
			break
		}
		loader.paddr += u64(length) * 4
	}
	count := read_number(&loader) or_return
	// The numbers of the first and the last hunk, and the sizes of all.
	loader.paddr += 2 * size_of(u32) + u64(count) * size_of(u32)
	if loader.paddr > util.rz_buf_size(loader.buffer) {
		return false
	}
	if count > 0 {
		program.hunks = new_zeroed_array(Hunk, u64(count))
		if program.hunks == nil {
			return false
		}
		program.count = count
	}
	loader.hunks = program.hunks[:count]
	for &hunk in loader.hunks {
		util.rz_vector_init(&hunk.relocs, size_of(Relocation), nil, nil)
		util.rz_vector_init(&hunk.symbols, size_of(Symbol), free_symbol, nil)
	}
	for loader.paddr < loader.size {
		if !load_block(&loader) {
			break
		}
	}
	return loader.current_hunk == len(loader.hunks)
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	if !util.precondition(file != nil) {
		return false
	}
	program := new_zeroed(Program)
	if program == nil {
		return false
	}
	if !load_program(file, program) {
		free_program(program)
		return false
	}
	object.bin_obj = program
	return true
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	if !util.precondition(buffer != nil) {
		return false
	}
	magic: u32be
	return buffer_read(buffer, 0, &magic) && Block_Type(magic) == .Header
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	if file != nil && file.o != nil && file.o.bin_obj != nil {
		free_program((^Program)(file.o.bin_obj))
		file.o.bin_obj = nil
	}
}

@(private = "file")
has_program :: #force_inline proc "contextless" (file: ^Bin_File) -> bool {
	return util.precondition(file != nil && file.o != nil && file.o.bin_obj != nil)
}

@(private = "file")
hunks_of :: #force_inline proc "contextless" (file: ^Bin_File) -> []Hunk {
	program := (^Program)(file.o.bin_obj)
	return program.hunks[:program.count]
}

@(private = "file")
maps :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	if !has_program(file) {
		return nil
	}
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_map_free)))
	if result == nil {
		return nil
	}
	for &hunk, i in hunks_of(file) {
		mapping := new_zeroed(Bin_Map)
		if mapping == nil {
			return result
		}
		mapping.name = util.rz_str_newf("hunk_%u_%s", c.uint(i), type_name(hunk.type))
		mapping.paddr = hunk.paddr
		mapping.psize = hunk.psize
		mapping.vaddr = hunk.vaddr
		mapping.vsize = hunk.vsize
		mapping.perm = io.PERM_RX if hunk.type == .Code else io.PERM_RW
		append_pointer(result, mapping)
	}
	return result
}

// The entry point is the start of the first hunk with code.
@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	if !has_program(file) {
		return nil
	}
	result := util.rz_pvector_new(util.free)
	if result == nil {
		return nil
	}
	for &hunk in hunks_of(file) {
		if hunk.type != .Code {
			continue
		}
		entry := new_zeroed(Bin_Addr)
		if entry != nil {
			entry.vaddr = hunk.vaddr
			entry.paddr = hunk.paddr
			entry.hpaddr = hunk.paddr
			entry.type = c.int(Bin_Entry_Type.Program)
			append_pointer(result, entry)
		}
		break
	}
	return result
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	if !has_program(file) {
		return nil
	}
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_section_free)))
	if result == nil {
		return nil
	}
	for &hunk, i in hunks_of(file) {
		section := new_zeroed(Bin_Section)
		if section == nil {
			util.rz_pvector_free(result)
			return nil
		}
		is_code := hunk.type == .Code
		section.name = util.rz_str_newf("hunk_%d_%s", c.int(i), type_name(hunk.type))
		section.paddr = hunk.paddr
		section.vaddr = hunk.vaddr
		section.size = hunk.psize
		section.vsize = hunk.vsize
		section.perm = io.PERM_RX if is_code else io.PERM_RW
		section.is_data = !is_code
		section.bits = 32
		append_pointer(result, section)
	}
	return result
}

@(private = "file")
symbols :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	if !has_program(file) {
		return nil
	}
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_symbol_free)))
	if result == nil {
		return nil
	}
	for &hunk in hunks_of(file) {
		for source in ([^]Symbol)(hunk.symbols.a)[:hunk.symbols.len] {
			offset := u64(source.offset)
			symbol := rz_bin_symbol_new(source.name, hunk.paddr + offset, hunk.vaddr + offset)
			if symbol == nil {
				return result
			}
			symbol.type = BIN_TYPE_FUNC_STR if hunk.type == .Code else BIN_TYPE_OBJECT_STR
			append_pointer(result, symbol)
		}
	}
	return result
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	if !util.precondition(file != nil) {
		return nil
	}
	result := new_zeroed(Bin_Info)
	if result == nil {
		return nil
	}
	result.file = util.rz_str_dup(file.file)
	result.type = util.rz_str_dup("EXEC")
	result.os = util.rz_str_dup("AmigaOS")
	result.arch = util.rz_str_dup("m68k")
	result.machine = util.rz_str_dup("68000")
	result.bits = 32
	result.big_endian = true
	result.has_va = true
	return result
}

@(private = "file")
relocs :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	if !has_program(file) {
		return nil
	}
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_reloc_free)))
	if result == nil {
		return nil
	}
	for &hunk in hunks_of(file) {
		for source in ([^]Relocation)(hunk.relocs.a)[:hunk.relocs.len] {
			reloc := new_zeroed(Bin_Reloc)
			if reloc == nil {
				return result
			}
			reloc.vaddr = hunk.vaddr + u64(source.offset)
			reloc.paddr = hunk.paddr + u64(source.offset)
			reloc.type = .Bits_32
			reloc.additive = source.target_hunk != 0
			append_pointer(result, reloc)
		}
	}
	return result
}

@(private = "file")
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	add :: util.rz_structured_data_map_add_unsigned
	if !has_program(file) {
		return nil
	}
	root := util.rz_structured_data_new_map()
	if root == nil {
		return nil
	}
	hunks := hunks_of(file)
	add(root, "hunks_count", u64(len(hunks)), false)
	list := util.rz_structured_data_map_add_array(root, "hunks")
	if list == nil {
		return root
	}
	for &hunk, i in hunks {
		output := util.rz_structured_data_array_add_map(list)
		if output == nil {
			continue
		}
		add(output, "index", u64(i), false)
		util.rz_structured_data_map_add_string(output, "type", type_name(hunk.type))
		add(output, "vaddr", hunk.vaddr, true)
		add(output, "vsize", hunk.vsize, true)
		add(output, "psize", hunk.psize, true)
		add(output, "relocs_count", u64(hunk.relocs.len), false)
		add(output, "symbols_count", u64(hunk.symbols.len), false)
	}
	return root
}

@(export)
rz_bin_plugin_hunk: Bin_Plugin = {
	name          = "hunk",
	desc          = "Amiga Hunk file format",
	author        = "StefBisti",
	license       = "LGPL3",
	load_buffer   = load_buffer,
	destroy       = destroy,
	check_buffer  = check_buffer,
	maps          = maps,
	entries       = entries,
	sections      = sections,
	symbols       = symbols,
	info          = info,
	relocs        = relocs,
	bin_structure = structure,
}
