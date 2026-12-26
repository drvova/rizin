// SPDX-FileCopyrightText: 2022-2024 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// Go binaries have the names of all functions in the table pclntab, see
// https://github.com/golang/go/blob/master/src/debug/gosym/pclntab.go#L188
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import types "rz:type/odin"
import util "rz:util/odin"

// The Go version which changed the format of the table.
@(private = "file")
Table_Version :: enum {
	V1_2,
	V1_16,
	V1_18,
	V1_20,
}

@(private = "file", rodata)
version_names := [Table_Version]cstring {
	.V1_2  = "go 1.2",
	.V1_16 = "go 1.16-1.17",
	.V1_18 = "go 1.18-1.19",
	.V1_20 = "go 1.20+",
}

@(private = "file", rodata)
version_magics := [Table_Version]u32 {
	.V1_2  = 0xfffffffb,
	.V1_16 = 0xfffffffa,
	.V1_18 = 0xfffffff0,
	.V1_20 = 0xfffffff1,
}

@(private = "file")
HEADER_SIZE :: 8

@(private = "file")
Line_Table :: struct {
	core:         ^Core,
	addr:         u64,
	size:         u32,
	version:      Table_Version,
	big_endian:   bool,
	pointer_size: u32,
	// Address of the code, which the functions are relative to since 1.18
	text:         u64,
	// Addresses of the parts of the table. Those of names, compilation units, program
	// counters and function data are not known before 1.16
	names, units, files, counters: u64,
	functions:                     u64,
	function_count:                u32,
}

// Entries of the function table have two numbers of this size.
@(private = "file")
entry_word_size :: proc "contextless" (table: ^Line_Table) -> u32 {
	return 4 if table.version >= .V1_18 else table.pointer_size
}

@(private = "file")
read_number :: proc "contextless" (data: [^]u8, size: u32, big_endian: bool) -> u64 {
	if size == 4 {
		value := (^[4]u8)(data)^
		return u64(transmute(u32be)value) if big_endian else u64(transmute(u32le)value)
	}
	return read_u64(data, big_endian)
}

// A pointer sized number after the header, or max(u64).
@(private = "file")
header_word :: proc "contextless" (table: ^Line_Table, index: u32) -> u64 {
	data: [8]u8
	addr := table.addr + HEADER_SIZE + u64(index * table.pointer_size)
	if io.rz_io_nread_at(table.core.io, addr, raw_data(&data), len(data)) < 0 {
		return max(u64)
	}
	return read_number(raw_data(&data), table.pointer_size, table.big_endian)
}

@(private = "file")
header_address :: proc "contextless" (table: ^Line_Table, index: u32) -> u64 {
	offset := header_word(table, index)
	return offset if offset == max(u64) else table.addr + offset
}

@(private = "file")
is_valid_table :: proc "contextless" (table: ^Line_Table) -> bool {
	is_inside :: proc "contextless" (table: ^Line_Table, addr: u64) -> bool {
		return addr > table.addr + HEADER_SIZE && addr < table.addr + u64(table.size)
	}
	if table.version > .V1_2 &&
	   (!is_inside(table, table.names) || !is_inside(table, table.units) || !is_inside(table, table.counters)) {
		return false
	}
	if table.version >= .V1_18 && table.text == 0 {
		return false
	}
	return(
		is_inside(table, table.files) &&
		is_inside(table, table.functions) &&
		functions_size(table) < u64(table.size - HEADER_SIZE) \
	)
}

@(private = "file")
functions_size :: proc "contextless" (table: ^Line_Table) -> u64 {
	return (u64(table.function_count) * 2 + 1) * u64(entry_word_size(table))
}

// Whether the function is known to never return. Only names of the runtime and of
// some packages are known.
@(private = "file")
is_noreturn :: proc "contextless" (name: cstring) -> bool {
	@(static, rodata)
	NAMES := [?]string {
		"runtime.gopanic",
		"runtime.throw",
		"runtime.fatalthrow",
		"runtime.fatal",
		"runtime.fatalpanic",
		"runtime.exit",
		"os.Exit",
		"syscall.Exit",
	}
	PANIC :: "runtime.panic"
	if libc.strstr(name, ".func") != nil || libc.strstr(name, ".deferwrap") != nil {
		return false
	}
	if util.rz_str_startswith(name, PANIC) {
		return !util.rz_str_startswith(cstring(([^]u8)(name)[len(PANIC):]), "Check")
	}
	if util.rz_str_startswith(name, "runtime.goPanic") {
		return true
	}
	text := string(name)
	for known in NAMES {
		if len(text) >= len(known) && text[:len(known)] == known {
			switch text[len(known):] {
			case "", ".abi0", ".abiinternal":
				return true
			}
		}
	}
	return false
}

@(private = "file")
add_function_symbol :: proc "contextless" (core: ^Core, name: cstring, addr: u64) {
	file := binary.rz_bin_cur(core.bin)
	if file == nil || file.o == nil || file.o.symbols == nil {
		return
	}
	symbol := binary.rz_bin_symbol_new(name, io.rz_io_v2p(core.io, addr), addr)
	if symbol == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed allocate new go symbol\n")
		return
	}
	symbol.bind = "GLOBAL"
	symbol.type = "FUNC"
	if util.rz_vector_push(&file.o.symbols.v, &symbol) == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed append new go symbol to symbols list\n")
		binary.rz_bin_symbol_free(symbol)
	}
	if name == "main.main" {
		flag.rz_flag_set(core.flags, "main", addr, 1)
	}
	if is_noreturn(name) {
		arch.rz_analysis_noreturn_add(core.analysis, nil, addr)
	}
}

// The package of a function, for example net/http of net/http.(*Server).Serve. It is empty
// for functions of the program itself and for methods of its types.
@(private = "file")
package_of :: proc "contextless" (name: cstring) -> (package_name: string, ok: bool) {
	VENDOR :: "vendor/"
	if util.rz_str_startswith(name, "main.") ||
	   util.rz_str_startswith(name, "type:") ||
	   util.rz_str_startswith(name, "type..") {
		return
	}
	text := string(name)
	if util.rz_str_startswith(name, VENDOR) {
		text = text[len(VENDOR):]
	}
	end := -1
	scan: for i in 0 ..< len(text) {
		switch text[i] {
		case '/':
			end = -1
		case '.':
			if end >= 0 {
				break scan
			}
			end = i
		case '(', ':', '{':
			if end < 0 {
				end = i
			}
			break scan
		}
	}
	return text[:max(end, 0)], end >= 0
}

@(private = "file")
add_library_of :: proc "contextless" (core: ^Core, function: cstring) {
	name, found := package_of(function)
	file := binary.rz_bin_cur(core.bin)
	if !found || file == nil || file.o == nil {
		return
	}
	if file.o.libs == nil {
		file.o.libs = util.rz_pvector_new(util.free)
	}
	for library in vector_pointers(file.o.libs) {
		if string(cstring(library)) == name {
			return
		}
	}
	library := util.rz_str_ndup(raw_data(name), len(name))
	if library == nil || util.rz_vector_push(&file.o.libs.v, &library) == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed append new go libname to libs list\n")
		util.free(rawptr(library))
	}
}

// Adds the function to the symbols and flags. The name is changed to a valid name of a flag.
@(private = "file")
add_function :: proc "contextless" (core: ^Core, addr: u64, name: ^[256]u8) {
	text := cstring(raw_data(name))
	util.rz_log(#procedure, #file, #line, .Info, nil, "Recovered symbol at 0x%08llx with name '%s'\n", addr, text)
	add_library_of(core, text)
	if util.rz_str_utf8_ansi_cols(text) > 0 {
		add_function_symbol(core, text, addr)
		util.rz_name_filter(raw_data(name), 0, true)
	} else {
		libc.snprintf(raw_data(name), len(name), "fcn.pclntab.unknown.%08llx", addr)
		add_function_symbol(core, text, addr)
	}
	flag_name := util.rz_str_newf("sym.go.%s", text)
	flag.rz_flag_set(core.flags, flag_name, addr, 1)
	util.free(rawptr(flag_name))
}

// Reads the names of all functions. Returns their number.
@(private = "file")
add_functions :: proc "contextless" (table: ^Line_Table) -> (count: u32) {
	core := table.core
	reader := core.io
	big_endian := table.big_endian
	word_size := entry_word_size(table)
	// The offsets are relative to the whole table before 1.16
	data_base, name_base := table.functions, table.names
	data_error: cstring = "Failed to read go function data address at 0x%08llx\n"
	if table.version == .V1_2 {
		data_base, name_base = table.addr, table.addr
		data_error = "Failed to read go function address data at 0x%08llx\n"
	}
	text := table.text if table.version >= .V1_18 else 0

	util.rz_spaces_push(&core.flags.spaces, "symbols")
	defer util.rz_spaces_pop(&core.flags.spaces)
	data: [8]u8
	for i in 0 ..< table.function_count {
		entry := table.functions + u64(i * word_size * 2)
		if io.rz_io_nread_at(reader, entry, raw_data(&data), len(data)) < 0 {
			util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to read go function address at 0x%08llx\n", entry)
			break
		}
		function := text + read_number(raw_data(&data), word_size, big_endian)
		if io.rz_io_nread_at(reader, entry + u64(word_size), raw_data(&data), len(data)) < 0 {
			util.rz_log(#procedure, #file, #line, .Error, nil, data_error, entry)
			break
		}
		// The data of the function starts with its address, then comes the offset of the name
		offset := read_number(raw_data(&data), word_size, big_endian)
		if io.rz_io_nread_at(reader, data_base + offset + u64(word_size), raw_data(&data), size_of(u32)) < 0 {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"Failed to read go function name address at 0x%08llx\n",
				entry,
			)
			break
		}
		// A name which cannot be read is empty
		name: [256]u8
		name_addr := name_base + read_number(raw_data(&data), size_of(u32), big_endian)
		io.rz_io_nread_at(reader, name_addr, raw_data(&name), len(name))
		name[len(name) - 1] = 0
		add_function(core, function, &name)
		count += 1
	}
	return
}

// Finds the parts of a table since 1.16.
@(private = "file")
find_parts :: proc "contextless" (table: ^Line_Table) {
	// 1.18 added the address of the code
	first: u32 = 3 if table.version >= .V1_18 else 2
	table.function_count = u32(header_word(table, 0))
	table.names = header_address(table, first)
	table.units = header_address(table, first + 1)
	table.files = header_address(table, first + 2)
	table.counters = header_address(table, first + 3)
	table.functions = header_address(table, first + 4)
}

// Finds the parts of a table before 1.16, where the table of files comes after
// the functions.
@(private = "file")
find_old_parts :: proc "contextless" (table: ^Line_Table) -> bool {
	reader := table.core.io
	data: [8]u8
	if io.rz_io_nread_at(reader, table.addr + HEADER_SIZE, raw_data(&data), len(data)) < 0 {
		return false
	}
	table.function_count = u32(read_number(raw_data(&data), table.pointer_size, table.big_endian))
	table.functions = table.addr + HEADER_SIZE + u64(table.pointer_size)
	if io.rz_io_nread_at(reader, table.functions + functions_size(table), raw_data(&data), size_of(u32)) < 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to read go functab at 0x%08llx\n", table.functions)
		return false
	}
	table.files = table.addr + read_number(raw_data(&data), size_of(u32), table.big_endian)
	if io.rz_io_nread_at(reader, table.files, raw_data(&data), size_of(u32)) < 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to read go filetab at 0x%08llx\n", table.files)
		return false
	}
	return true
}

@(private = "file")
recover_functions :: proc "contextless" (table: ^Line_Table) -> u32 {
	name := version_names[table.version]
	rz_core_notify_done(table.core, "Found %s pclntab data.", name)
	if table.version == .V1_2 {
		if !find_old_parts(table) {
			return 0
		}
	} else {
		find_parts(table)
	}
	if !is_valid_table(table) {
		rz_core_notify_error(table.core, "Invalid %s pclntab (invalid table).", name)
		return 0
	}
	return add_functions(table)
}

// Whether the five offsets from the word on are ascending and the functions fit in.
@(private = "file")
has_valid_offsets :: proc "contextless" (table: ^Line_Table, header_size, first: u32, functions, word_size: u64) -> bool {
	previous := u64(header_size)
	for i in 0 ..< u32(5) {
		offset := header_word(table, first + i)
		if offset < previous || offset >= u64(table.size) {
			return false
		}
		previous = offset
	}
	return (functions * 2 + 1) * word_size <= u64(table.size) - previous
}

// Finds the version by the other fields of the header, because obfuscators like
// garble since 0.9.0 have a random magic. Tables before 1.16 are not recognized.
@(private = "file")
guess_version :: proc "contextless" (table: ^Line_Table) -> bool {
	MAX_FUNCTIONS :: 0x100000
	table.big_endian = bool(config.rz_config_get_b(table.core.config, "cfg.bigendian"))
	functions := header_word(table, 0)
	if functions == 0 || functions > MAX_FUNCTIONS {
		return false
	}
	if size := HEADER_SIZE + 8 * table.pointer_size; table.size >= size {
		text := header_word(table, 2)
		if text != 0 &&
		   (table.text == 0 || text == table.text) &&
		   has_valid_offsets(table, size, 3, functions, 4) {
			table.text = text
			table.version = .V1_20
			return true
		}
	}
	if size := HEADER_SIZE + 7 * table.pointer_size;
	   table.size >= size && has_valid_offsets(table, size, 2, functions, u64(table.pointer_size)) {
		table.version = .V1_16
		return true
	}
	return false
}

@(private = "file")
find_version :: proc "contextless" (table: ^Line_Table, magic: [4]u8) -> bool {
	magic := magic
	little := u32(read_number(raw_data(&magic), 4, false))
	big := u32(read_number(raw_data(&magic), 4, true))
	for known, version in version_magics {
		if known == little || known == big {
			table.version = version
			table.big_endian = known == big
			return true
		}
	}
	return guess_version(table)
}

// The table has its own section in ELF and Mach-O. For PE rz_bin adds a symbol, because it
// is somewhere in .rdata.
@(private = "file")
find_table :: proc "contextless" (table: ^Line_Table) {
	MIN_SIZE :: 16
	object := binary.rz_bin_cur_object(table.core.bin)
	if object == nil {
		return
	}
	for element in vector_pointers(binary.rz_bin_object_get_sections_all(object)) {
		section := (^binary.Bin_Section)(element)
		if section.vsize >= MIN_SIZE && libc.strstr(section.name, "gopclntab") != nil {
			table.addr = section.vaddr
			table.size = u32(section.vsize)
		} else if table.text == 0 && (section.name == ".text" || libc.strstr(section.name, "__text") != nil) {
			table.text = section.vaddr
		}
	}
	if table.addr != 0 {
		return
	}
	for element in vector_pointers(binary.rz_bin_object_get_symbols(object)) {
		symbol := (^binary.Bin_Symbol)(element)
		if symbol.size >= MIN_SIZE && symbol.name != nil && symbol.name == "gopclntab" {
			table.addr = symbol.vaddr
			table.size = symbol.size
			return
		}
	}
}

@(private = "file")
sort_libraries :: proc "contextless" (core: ^Core) -> u32 {
	compare :: proc "c" (a, b, _: rawptr) -> c.int {
		return libc.strcmp(cstring(a), cstring(b))
	}
	file := binary.rz_bin_cur(core.bin)
	if file == nil || file.o == nil || file.o.libs == nil {
		return 0
	}
	util.rz_pvector_sort(file.o.libs, compare, nil)
	return u32(file.o.libs.v.len)
}

// Loads the types of the runtime, like string and slice.
@(private = "file")
load_types :: proc "contextless" (core: ^Core, pointer_size: u32) {
	// Mirrors RZ_SDB_TYPES
	TYPES_DIRECTORY :: #config(RZ_SDB, "share/rizin") + "/types"
	database := arch.rz_analysis_get_type_db(core.analysis)
	if database == nil {
		return
	}
	directory := util.rz_path_system(core.sys_path, TYPES_DIRECTORY)
	if directory == nil {
		return
	}
	defer util.free(directory)
	path := util.rz_file_path_join(
		cstring(directory),
		"types-golang-64.sdb" if pointer_size == 8 else "types-golang-32.sdb",
	)
	defer util.free(path)
	if types.rz_type_db_load_sdb(database, cstring(path)) {
		when arch.BUILD_DEBUG {
			util.rz_log(#procedure, #file, #line, .Debug, nil, "golang: loaded type database \"%s\"\n", cstring(path))
		}
	}
}

// Recovers the functions of a Go binary from its pclntab, analyzes them and loads the
// types of Go. Returns whether there was at least one function.
@(export)
rz_core_analysis_recover_golang_functions :: proc "c" (core: ^Core) -> c.bool {
	if !util.precondition(core != nil && core.bin != nil && core.io != nil) {
		return false
	}
	table := Line_Table {
		core = core,
	}
	find_table(&table)
	if table.addr == 0 {
		rz_core_notify_done(core, "Could not find go pclntab section")
		return false
	}
	// The magic, two bytes with 0, the minimal size of an instruction and the size of a pointer
	header: [HEADER_SIZE]u8
	if io.rz_io_nread_at(core.io, table.addr, raw_data(&header), len(header)) < 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to read gopclntab at address %llx\n", table.addr)
		return false
	}
	op_size, pointer_size := header[6], header[7]
	if header[4] != 0 ||
	   header[5] != 0 ||
	   (op_size != 1 && op_size != 2 && op_size != 4) ||
	   (pointer_size != 4 && pointer_size != 8) {
		rz_core_notify_error(core, "Invalid go pclntab (invalid pc quantum or pointer size).")
		return false
	}
	table.pointer_size = u32(pointer_size)
	if !find_version(&table, {header[0], header[1], header[2], header[3]}) {
		rz_core_notify_error(
			core,
			"Invalid go pclntab (unknown version: 0x%x). Please open an issue.",
			u32(read_number(raw_data(&header), 4, true)),
		)
		return false
	}

	count := recover_functions(&table)
	if count == 0 {
		rz_core_notify_error(core, "Could not recover any symbol from the go pclntab.")
		return false
	}
	libraries := sort_libraries(core)
	rz_core_notify_done(core, "Recovered %u symbols and saved them at sym.go.*", count)
	rz_core_notify_done(core, "Recovered %u go packages", libraries)
	analyze_golang_functions(core)
	load_types(core, table.pointer_size)
	return true
}
