// SPDX-FileCopyrightText: 2008-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2019 inisider <inisider@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

RZ_SDB :: #config(RZ_SDB, "share/rizin")

// Bytes for the name of a library, without a NUL.
@(private = "file")
NAME_BYTES :: PE_NAME_LENGTH

@(private = "file")
is_empty_directory :: proc "contextless" (directory: ^Pe_Import_Directory) -> bool {
	return directory^ == {}
}

// Keeps all entries up to the empty one at the end. Fails if one can not be read.
@(private = "file")
init_import_directory :: proc "contextless" (bin: ^Pe_Object($A)) -> bool {
	// For files which have a directory without a size.
	UNKNOWN_SIZE :: 0xffff
	data_directory := &bin.data_directory[.Import]
	if data_directory.size == 0 {
		data_directory.size = UNKNOWN_SIZE
	}
	size := i32(data_directory.size)
	address := pe_rva_to_paddr(bin, A(data_directory.virtual_address))
	if address == 0 {
		return true
	}
	max_size := max(i32(min(A(bin.size), address + A(size))) - i32(address), 0)
	if size < 1 || size > max_size {
		util.rz_log(
			"pe",
			#file,
			#line,
			.Info,
			nil,
			"Invalid import directory size: 0x%x is now 0x%x\n",
			c.int(size),
			c.int(max_size),
		)
		size = max_size
	}
	bin.import_directory_offset = u64(address)
	directories: [^]Pe_Import_Directory
	for i := 0; ; i += 1 {
		grown := ([^]Pe_Import_Directory)(util.realloc(directories, uint(i + 1) * size_of(Pe_Import_Directory)))
		if grown == nil {
			util.free(directories)
			directories = nil
			break
		}
		directories = grown
		if !buffer_read_record(bin.b, u64(address) + u64(i) * size_of(Pe_Import_Directory), &directories[i]) {
			pe_log(.Info, "read (import directory)\n")
			util.free(directories)
			return false
		}
		if (i + 2) * size_of(Pe_Import_Directory) > int(size) || is_empty_directory(&directories[i]) {
			break
		}
	}
	bin.import_directory = directories
	bin.import_directory_size = c.int(size)
	return true
}

@(private = "file")
init_delay_import_directory :: proc "contextless" (bin: ^Pe_Object($A), address: u64) {
	if address == 0 || address >= bin.size {
		return
	}
	bin.delay_import_directory_offset = address
	directories: [^]Pe_Delay_Import_Directory
	for i := 0; ; i += 1 {
		offset := address + u64(i) * size_of(Pe_Delay_Import_Directory)
		if offset + size_of(Pe_Delay_Import_Directory) > bin.size {
			pe_log(.Info, "Cannot find end of import symbols\n")
			break
		}
		grown := ([^]Pe_Delay_Import_Directory)(
			util.realloc(directories, uint(i + 1) * size_of(Pe_Delay_Import_Directory)),
		)
		if grown == nil {
			break
		}
		directories = grown
		if !pe_read_partly(bin.b, offset, &directories[i]) {
			pe_log(.Info, "read (delay import directory)\n")
			util.free(directories)
			util.free(bin.import_directory)
			bin.import_directory = nil
			return
		}
		if directories[i].name == 0 {
			break
		}
	}
	bin.delay_import_directory = directories
}

pe_init_imports :: proc "contextless" (bin: ^Pe_Object($A)) {
	delay_directory := bin.data_directory[.Delay_Import].virtual_address
	delay_address := u64(pe_rva_to_paddr(bin, A(delay_directory)))
	if bin.data_directory[.Delay_Import].size == 0 {
		bin.data_directory[.Delay_Import].size = 0xffff
	}
	if init_import_directory(bin) {
		init_delay_import_directory(bin, delay_address)
	}
}

@(private = "file")
Imports :: struct {
	elements: [^]Pe_Import,
	count:    int,
	path:     ^util.Path,
}

// Returns space for another import which is filled with 0.
@(private = "file")
append_import :: proc "contextless" (imports: ^Imports) -> ^Pe_Import {
	// The capacity is the next power of two.
	if imports.count & (imports.count - 1) == 0 {
		capacity := max(imports.count * 2, 1)
		grown := ([^]Pe_Import)(util.realloc(imports.elements, uint(capacity) * size_of(Pe_Import)))
		if grown == nil {
			return nil
		}
		imports.elements = grown
	}
	element := &imports.elements[imports.count]
	imports.count += 1
	element^ = {}
	return element
}

// Returns the database with the names of the functions for each ordinal, for
// libraries which have one. The name of the file is owned by the caller.
@(private = "file")
open_ordinal_names :: proc "contextless" (path: ^util.Path, library: cstring) -> (names: ^util.Sdb, file: cstring) {
	base: Pe_Name
	util.rz_str_ncpy(raw_data(&base), library, len(base))
	length := util.strlen(cstring(raw_data(&base)))
	util.rz_str_case(raw_data(&base), false)
	base[max(length, len(".dll")) - len(".dll")] = 0

	file = util.rz_str_newf("%s.sdb", raw_data(&base))
	if file == nil || !util.rz_file_exists(file) {
		util.free(rawptr(file))
		directory := util.rz_path_system(path, RZ_SDB + "/format")
		if directory == nil {
			return nil, nil
		}
		defer util.free(directory)
		file = util.rz_str_newf("%s/dll/%s.sdb", directory, raw_data(&base))
		if !util.rz_file_exists(file) {
			return nil, file
		}
	}
	return util.sdb_new(nil, file, 0), file
}

@(private = "file")
set_ordinal_name :: proc "contextless" (name: ^Pe_Name, names: ^util.Sdb, ordinal: u16) {
	if names != nil {
		key: [32]u8 = ---
		util.snprintf(raw_data(&key), len(key), "%d", c.int(ordinal))
		known := util.sdb_get(names, cstring(raw_data(&key)))
		defer util.free(rawptr(known))
		if !util.str_is_empty(known) {
			util.snprintf(raw_data(name), NAME_BYTES, "%s", known)
			return
		}
	}
	util.snprintf(raw_data(name), NAME_BYTES, "Ordinal_%i", c.int(ordinal))
}

// Appends the functions of a library. Returns false if there are none or if they
// are malformed, those before the malformed one are kept.
@(private = "file")
append_library :: proc "contextless" (
	bin: ^Pe_Object($A),
	imports: ^Imports,
	library: ^Pe_Name,
	lookup_table, address_table: A,
) -> bool {
	BY_ORDINAL :: A(1) << (size_of(A) * 8 - 1)
	if library[0] == 0 || library[0] == '0' {
		return false
	}
	table := pe_rva_to_paddr(bin, lookup_table)
	if table == 0 {
		table = pe_rva_to_paddr(bin, address_table)
	}
	if table == 0 {
		return false
	}
	names: ^util.Sdb
	defer util.sdb_free(names)
	is_open := false
	// Functions with a name have the number after that of the one before.
	ordinal: u16
	count := 0
	for ordinal < max(u16) {
		slot := u64(count) * size_of(A)
		if u64(table) + slot > bin.size {
			break
		}
		if u64(imports.count) >= bin.size / size_of(A) {
			// Every import has its own entry in a table, so directories use the same
			// table repeatedly.
			pe_log(.Warn, "More imports than fit into the file, ignoring the rest.\n")
			return false
		}
		value: A
		if !buffer_read(bin.b, u64(table) + slot, &value) {
			pe_log(.Info, "read (import table)\n")
			return false
		}
		if value == 0 {
			break
		}
		hint: u16
		name: Pe_Name
		if value & BY_ORDINAL != 0 {
			ordinal = u16(value)
			file: cstring
			if !is_open {
				names, file = open_ordinal_names(imports.path, cstring(raw_data(library)))
				if names == nil && file == nil {
					return false
				}
				is_open = true
			}
			if names == nil {
				log_text(.Info, "Cannot find %s\n", file, "pe")
			}
			util.free(rawptr(file))
			set_ordinal_name(&name, names, ordinal)
		} else {
			ordinal += 1
			address := u64(pe_rva_to_paddr(bin, value))
			if address > bin.size || address + size_of(hint) > bin.size {
				pe_log(.Info, "off > bin->size\n")
				return false
			}
			if !buffer_read(bin.b, address, &hint) {
				util.rz_log(
					"pe",
					#file,
					#line,
					.Info,
					nil,
					"read import hint at 0x%08llx\n",
					c.ulonglong(address),
				)
				return false
			}
			if util.rz_buf_read_at(bin.b, address + size_of(hint), raw_data(&name), NAME_BYTES) < 1 {
				pe_log(.Info, "read (import name)\n")
				return false
			}
			if name[0] == 0 {
				break
			}
		}
		element := append_import(imports)
		if element == nil {
			return false
		}
		element.name = name
		element.libname = library^
		element.libname[NAME_BYTES] = 0
		element.vaddr = u64(pe_rva_to_va(bin, address_table + A(slot)))
		element.paddr = u64(pe_rva_to_paddr(bin, address_table)) + slot
		element.hint = u64(hint)
		element.ordinal = u64(ordinal)
		count += 1
	}
	return count > 0
}

// The bytes after the end of the file are 0.
@(private = "file")
read_library_name :: proc "contextless" (bin: ^Pe_Object($A), address: u64, name: ^Pe_Name) -> bool {
	if address > bin.size {
		return false
	}
	name^ = {}
	length := min(bin.size - address, NAME_BYTES)
	return util.rz_buf_read_at(bin.b, address, raw_data(name), length) == i64(length)
}

@(private = "file")
Result :: enum {
	// The next directory follows.
	Complete,
	// Return the imports found so far.
	Stopped,
	// Return no imports.
	Failed,
}

@(private = "file")
append_imports :: proc "contextless" (bin: ^Pe_Object($A), imports: ^Imports) -> Result {
	address := bin.import_directory_offset
	if address == 0 {
		return .Complete
	}
	directory: Pe_Import_Directory
	if !buffer_read_record(bin.b, address, &directory) || bin.import_directory_size < 1 {
		return .Failed
	}
	if address + u64(bin.import_directory_size) > bin.size {
		pe_log(.Info, "read (import directory too big)\n")
		bin.import_directory_size = c.int(bin.size - address)
	}
	end := address + u64(bin.import_directory_size)
	for address + size_of(directory) <= end && !is_empty_directory(&directory) {
		library: Pe_Name
		if !read_library_name(bin, u64(pe_rva_to_paddr(bin, A(directory.name))), &library) {
			return .Stopped
		}
		if !append_library(bin, imports, &library, A(directory.characteristics), A(directory.first_thunk)) {
			break
		}
		address += size_of(directory)
		if !buffer_read_record(bin.b, address, &directory) {
			return .Failed
		}
	}
	return .Complete
}

@(private = "file")
append_delay_imports :: proc "contextless" (bin: ^Pe_Object($A), imports: ^Imports) {
	MIN_LIBRARY_LENGTH :: 5
	address := bin.delay_import_directory_offset
	if address == 0 || address + size_of(Pe_Delay_Import_Directory) > bin.size {
		return
	}
	for ;; address += size_of(Pe_Delay_Import_Directory) {
		directory: Pe_Delay_Import_Directory
		if !pe_read_partly(bin.b, address, &directory) ||
		   directory.name == 0 ||
		   directory.delay_import_address_table == 0 {
			return
		}
		// Old compilers use virtual addresses here.
		base := A(pe_image_base(bin)) if directory.attributes == 0 else 0
		name_address := u64(pe_rva_to_paddr(bin, A(directory.name) - base))
		library: Pe_Name
		if name_address > bin.size || name_address + NAME_BYTES > bin.size {
			return
		}
		if util.rz_buf_read_at(bin.b, name_address, raw_data(&library), NAME_BYTES) < MIN_LIBRARY_LENGTH {
			return
		}
		lookup_table := A(directory.delay_import_name_table) - base
		if !append_library(bin, imports, &library, lookup_table, A(directory.delay_import_address_table)) {
			return
		}
	}
}

// Returns the imported functions and one element with the member last, owned by the
// caller, or nil if there are none.
pe_new_imports :: proc "contextless" (bin: ^Pe_Object($A)) -> [^]Pe_Import {
	if bin == nil ||
	   bin.import_directory_offset >= bin.size ||
	   bin.import_directory_offset + size_of(Pe_Import_Directory) > bin.size {
		return nil
	}
	imports := Imports {
		path = util.rz_path_new(),
	}
	if imports.path == nil {
		return nil
	}
	defer util.rz_path_free(imports.path)
	switch append_imports(bin, &imports) {
	case .Complete:
		append_delay_imports(bin, &imports)
	case .Stopped:
	case .Failed:
		util.free(imports.elements)
		return nil
	}
	if imports.count == 0 {
		return nil
	}
	result := ([^]Pe_Import)(util.realloc(imports.elements, uint(imports.count + 1) * size_of(Pe_Import)))
	if result == nil {
		util.free(imports.elements)
		return nil
	}
	result[imports.count] = {
		last = 1,
	}
	return result
}

@(private = "file")
add_library :: proc "contextless" (bin: ^Pe_Object($A), libraries: ^util.String_Set, rva: u32) -> bool {
	name: [PE_NAME_LENGTH]u8
	length := util.rz_buf_read_at(bin.b, u64(pe_rva_to_paddr(bin, A(rva))), raw_data(&name), len(name))
	if length < 2 || name[0] == 0 {
		return false
	}
	name[length - 1] = 0
	util.rz_str_case(raw_data(&name), false)
	util.rz_set_s_add(libraries, cstring(raw_data(&name)))
	return true
}

// Returns the names of the libraries in lower case, each one once. The vector is
// owned by the caller, and nil if the directory is not in the file.
pe_new_libraries :: proc "contextless" (bin: ^Pe_Object($A)) -> ^util.Pointer_Vector {
	if bin == nil {
		return nil
	}
	address := bin.import_directory_offset
	end := address + u64(bin.import_directory_size)
	if end < address || end > bin.size {
		return nil
	}
	libraries := util.rz_set_s_new(.Duplicate)
	if libraries == nil {
		return nil
	}
	defer util.rz_set_s_free(libraries)
	if address != 0 {
		for ; address < end; address += size_of(Pe_Import_Directory) {
			directory: Pe_Import_Directory
			if !buffer_read_record(bin.b, address, &directory) ||
			   is_empty_directory(&directory) ||
			   !add_library(bin, libraries, directory.name) {
				break
			}
		}
	}
	address = bin.delay_import_directory_offset
	if address != 0 && address < bin.size {
		for ;; address += size_of(Pe_Delay_Import_Directory) {
			directory: Pe_Delay_Import_Directory
			if !pe_read_partly(bin.b, address, &directory) ||
			   directory.name == 0 ||
			   directory.delay_import_name_table == 0 ||
			   !add_library(bin, libraries, directory.name) {
				break
			}
		}
	}
	return util.rz_set_s_to_vector(libraries)
}
