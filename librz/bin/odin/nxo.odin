// SPDX-FileCopyrightText: 2018 rkx1209 <rkx1209dev@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// The parts which the executables of the Nintendo Switch (NRO and NSO) have in
// common.

// The first bytes of the file, and of the uncompressed content of an NSO.
Nxo_Start :: struct {
	unused:        u32le,
	module_offset: u32le,
	padding:       u64le,
}
#assert(size_of(Nxo_Start) == 16)

// Symbols and imports of a module.
Nxo_Symbols :: struct {
	methods: ^util.Pointer_Vector,
	imports: ^util.Pointer_Vector,
}

@(private = "file")
Module_Header :: struct {
	magic:         [4]u8,
	dynamic_table: u32le,
	bss_start:     u32le,
	bss_end:       u32le,
	unwind_start:  u32le,
	unwind_end:    u32le,
	object:        u32le,
}
#assert(size_of(Module_Header) == 28)

@(private = "file")
Module_Object :: struct {
	next:              u64le,
	previous:          u64le,
	plt_relocs:        u64le,
	dynamic_relocs:    u64le,
	base:              u64le,
	dynamic_table:     u64le,
	is_rela:           u64le,
	plt_relocs_size:   u64le,
	init:              u64le,
	fini:              u64le,
	bucket:            u64le,
	chain:             u64le,
	string_table:      u64le,
	symbol_table:      u64le,
	string_table_size: u64le,
}
#assert(size_of(Module_Object) == 120)

@(private = "file")
SYMBOL_SIZE :: 24
@(private = "file")
RELOC_SIZE :: 24

// The part of a symbol in the file which is used, from the member value on.
@(private = "file")
Symbol :: struct #packed {
	address:   u64le,
	size:      u64le,
	next_name: u32le,
}
#assert(size_of(Symbol) == 20)

// Symbols start up to this offset in the table.
@(private = "file")
MAX_SYMBOL_OFFSET :: 99999

@(private = "file")
MAX_NAME_SIZE :: 128

// The name of the format of a magic, or nil.
nxo_format_name :: proc "contextless" (magic: [4]u8) -> cstring {
	switch magic {
	case {'N', 'R', 'O', '0'}:
		return "nro0"
	case {'N', 'R', 'R', '0'}:
		return "nrr0"
	case {'M', 'O', 'D', '0'}:
		return "mod0"
	case {'N', 'S', 'O', '0'}:
		return "nso0"
	}
	return nil
}

nxo_new_symbols :: proc "contextless" () -> Nxo_Symbols {
	return {
		methods = console_new_symbols(),
		imports = util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_import_free))),
	}
}

nxo_new_info :: proc "contextless" (file: ^Bin_File, format, class, type: cstring) -> ^Bin_Info {
	result := console_new_file_info(file, {type, "Nintendo Switch", "switch", "arm", 64})
	if result != nil {
		result.rclass = util.rz_str_dup(format)
		result.subsystem = util.rz_str_dup(format)
		result.bclass = util.rz_str_dup(class)
		result.dbg_info = BIN_DBG_STRIPPED
	}
	return result
}

// Publish the information about the headers. The result belongs to file.sdb.
nxo_set_sdb :: proc "contextless" (file: ^Bin_File, set: proc "contextless" (sdb: ^util.Sdb)) -> ^util.Sdb {
	sdb := util.sdb_new0()
	set(sdb)
	util.sdb_ns_set(file.sdb, "info", sdb)
	util.sdb_free(sdb)
	return sdb
}

@(private = "file")
log_info :: proc "contextless" (procedure, format: cstring, #any_int value: u64) {
	util.rz_log(procedure, #file, #line, .Info, nil, format, c.ulonglong(value))
}

// Returns up to MAX_NAME_SIZE - 1 characters, or nil if offset is not in the file.
@(private = "file")
read_name :: proc "contextless" (buffer: ^util.Buffer, offset: u64) -> cstring {
	name: [MAX_NAME_SIZE]u8
	count := util.rz_buf_read_at(buffer, offset, &name[0], len(name))
	if count < 1 {
		return nil
	}
	return console_text(name[:min(int(count), len(name) - 1)])
}

@(private = "file")
add_symbols :: proc "contextless" (
	symbols: Nxo_Symbols,
	buffer: ^util.Buffer,
	symbol_table, string_table, plt_relocs, base: u64,
) {
	imports_count: u64
	// The first name belongs to the null symbol.
	for offset := u64(8); offset < MAX_SYMBOL_OFFSET; offset += SYMBOL_SIZE {
		symbol: Symbol
		if !buffer_read_record(buffer, symbol_table + offset, &symbol) {
			return
		}
		name := read_name(buffer, string_table + u64(symbol.next_name))
		if name == nil {
			return
		}
		is_imported := symbol.address == 0
		paddr := u64(symbol.address)
		if is_imported {
			imports_count += 1
			plt_entry: u64le
			if !buffer_read(buffer, plt_relocs + imports_count * RELOC_SIZE, &plt_entry) {
				util.free(rawptr(name))
				return
			}
			paddr = u64(plt_entry) - 8
			console_append(
				symbols.imports,
				Bin_Import {
					name = util.rz_str_dup(name),
					type = BIN_TYPE_FUNC_STR,
					bind = "NONE",
					ordinal = u32(vector_length(symbols.imports)),
				},
			)
			util.rz_log(
				"walkSymbols",
				#file,
				#line,
				.Info,
				nil,
				"f sym.imp.%s @ 0x%llx\n",
				name,
				c.ulonglong(paddr),
			)
		} else {
			util.rz_log(
				"walkSymbols",
				#file,
				#line,
				.Info,
				nil,
				"f sym.%s %llu @ 0x%llx\n",
				name,
				c.ulonglong(symbol.size),
				c.ulonglong(paddr),
			)
		}
		console_append(
			symbols.methods,
			Bin_Symbol {
				name = name,
				type = BIN_TYPE_FUNC_STR,
				bind = "NONE",
				is_imported = is_imported,
				size = u32(symbol.size),
				paddr = paddr,
				vaddr = paddr + base,
			},
		)
	}
}

// Append the symbols of the module at offset, if it is valid.
nxo_parse_module :: proc "contextless" (symbols: Nxo_Symbols, buffer: ^util.Buffer, offset: u32, base: u64) {
	PROCEDURE :: "parseMod"
	magic: u32le
	if !buffer_read(buffer, u64(offset), &magic) {
		return
	}
	util.rz_log(PROCEDURE, #file, #line, .Info, nil, "magic %x at 0x%x\n", c.uint(magic), c.uint(offset))
	if transmute([4]u8)magic != {'M', 'O', 'D', '0'} {
		return
	}
	util.rz_log(PROCEDURE, #file, #line, .Info, nil, "is mode0\n")
	header: Module_Header
	if !buffer_read_record(buffer, u64(offset), &header) {
		return
	}
	object_offset := u32(header.object) + offset
	log_info(PROCEDURE, "magic 0x%llx\n", magic)
	log_info(PROCEDURE, "dynamic 0x%llx\n", header.dynamic_table)
	util.rz_log(
		PROCEDURE,
		#file,
		#line,
		.Info,
		nil,
		"bss 0x%x 0x%x\n",
		c.uint(header.bss_start),
		c.uint(header.bss_end),
	)
	util.rz_log(
		PROCEDURE,
		#file,
		#line,
		.Info,
		nil,
		"unwind 0x%x 0x%x\n",
		c.uint(header.unwind_start),
		c.uint(header.unwind_end),
	)
	util.rz_log(PROCEDURE, #file, #line, .Info, nil, "-------------\n")
	log_info(PROCEDURE, "mod 0x%llx\n", object_offset)

	object: Module_Object
	if !buffer_read_record(buffer, u64(object_offset), &object) {
		return
	}
	// The addresses of the tables are relative to the base.
	plt_relocs := u64(object.plt_relocs - object.base)
	symbol_table := u64(object.symbol_table - object.base)
	string_table := u64(object.string_table - object.base)
	log_info(PROCEDURE, "next 0x%llx\n", object.next)
	log_info(PROCEDURE, "prev 0x%llx\n", object.previous)
	log_info(PROCEDURE, "base 0x%llx\n", object.base)
	log_info(PROCEDURE, "init 0x%llx\n", object.init)
	log_info(PROCEDURE, "fini 0x%llx\n", object.fini)
	log_info(PROCEDURE, "relplt 0x%llx\n", plt_relocs)
	log_info(PROCEDURE, "symtab = 0x%llx\n", symbol_table)
	log_info(PROCEDURE, "strtab = 0x%llx\n", string_table)
	log_info(PROCEDURE, "strtabsz = 0x%llx\n", object.string_table_size)
	add_symbols(symbols, buffer, symbol_table, string_table, plt_relocs, base)
}
