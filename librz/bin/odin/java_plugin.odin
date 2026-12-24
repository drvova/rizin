// SPDX-FileCopyrightText: 2021-2023 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2023 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// Mirrors JAVA_ASM_CONSTANT_POOL_STR in librz/arch/isa/java/const.h.
@(private = "file")
CONSTANT_POOL_PREFIX :: "constant_pool."

@(private = "file")
class_of :: #force_inline proc "contextless" (file: ^Bin_File) -> ^Java_Class {
	return (^Java_Class)(file.o.bin_obj)
}

@(private = "file")
get_info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	class := class_of(file)
	info := new_zeroed(Bin_Info) if class != nil else nil
	if info == nil {
		return nil
	}
	info.lang = rz_bin_java_class_language(class)
	info.file = util.rz_str_dup(file.file)
	info.type = util.rz_str_dup("JAVA CLASS")
	info.bclass = rz_bin_java_class_version(class)
	info.rclass = util.rz_str_dup("class")
	info.os = util.rz_str_dup("any")
	info.subsystem = util.rz_str_dup("any")
	info.machine = util.rz_str_dup("jvm")
	info.arch = util.rz_str_dup("java")
	info.bits = 32
	info.big_endian = true
	info.dbg_info = rz_bin_java_class_debug_info(class)
	return info
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	class := rz_bin_java_class_new(buffer, object.opts.loadaddr, sdb)
	if class == nil {
		return false
	}
	object.bin_obj = class
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	rz_bin_java_class_free(class_of(file))
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	if util.rz_buf_size(buffer) <= 32 {
		return false
	}
	magic: [4]u8
	return buffer_read(buffer, 0, &magic) && magic == {0xca, 0xfe, 0xba, 0xbe}
}

@(private = "file")
get_baddr :: proc "c" (file: ^Bin_File) -> u64 {
	return 0
}

@(private = "file")
get_sdb :: proc "c" (file: ^Bin_File) -> ^util.Sdb {
	return file.sdb
}

@(private = "file")
get_classes :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	class := class_of(file)
	return rz_bin_java_class_as_classes(class) if class != nil else nil
}

@(private = "file")
get_imports :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	class := class_of(file)
	return rz_bin_java_class_const_pool_as_imports(class) if class != nil else nil
}

@(private = "file")
get_sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	class := class_of(file)
	return rz_bin_java_class_as_sections(class) if class != nil else nil
}

@(private = "file")
get_symbols :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	class := class_of(file)
	if class == nil {
		return nil
	}
	free_symbol :: proc "c" (value: rawptr) {
		rz_bin_symbol_free((^Bin_Symbol)(value))
	}
	symbols := util.rz_pvector_new(free_symbol)
	if symbols == nil {
		return nil
	}
	lists := [?]^util.List {
		rz_bin_java_class_methods_as_symbols(class),
		rz_bin_java_class_fields_as_symbols(class),
		rz_bin_java_class_const_pool_as_symbols(class),
	}
	for list in lists {
		if list == nil {
			continue
		}
		for node := list.head; node != nil; node = node.next {
			append_pointer(symbols, node.val)
		}
		// The vector owns the symbols now.
		list.free = nil
		util.rz_list_free(list)
	}
	return symbols
}

@(private = "file")
get_libraries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	class := class_of(file)
	return rz_bin_java_class_as_libraries(class) if class != nil else nil
}

@(private = "file")
get_special_symbol :: proc "c" (file: ^Bin_File, symbol: Bin_Special_Symbol) -> ^Bin_Addr {
	class := class_of(file)
	return rz_bin_java_class_resolve_symbol(class, symbol) if class != nil else nil
}

@(private = "file")
get_entrypoints :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	class := class_of(file)
	return rz_bin_java_class_entrypoints(class) if class != nil else nil
}

@(private = "file")
get_strings :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	class := class_of(file)
	return rz_bin_java_class_strings(class) if class != nil else nil
}

@(private = "file")
get_demangle_type :: proc "c" (text: cstring) -> c.int {
	return c.int(Bin_Language.Java)
}

// Returns the instruction with the value of its constant for the caller to free,
// or nil. All characters behind the index of the constant are dropped.
@(private = "file")
enrich_assembly :: proc "c" (file: ^Bin_File, assembly: cstring, length: c.int) -> cstring {
	class := class_of(file)
	if class == nil {
		return nil
	}
	start := ([^]u8)(assembly)
	for rest := assembly; length > 0; {
		found := ([^]u8)(util.strstr(rest, CONSTANT_POOL_PREFIX))
		if found == nil {
			break
		}
		offset := int(uintptr(found) - uintptr(start))
		if offset >= int(length) {
			break
		}
		number := found[len(CONSTANT_POOL_PREFIX):]
		if number[0] < '0' || number[0] > '9' {
			util.warn_if_reached()
			rest = cstring(number)
			continue
		}
		value := rz_bin_java_class_const_pool_resolve_index(class, libc.atoi(cstring(number)))
		if value == nil {
			util.warn_if_reached()
			return nil
		}
		defer util.free(rawptr(value))
		return util.rz_str_newf("%.*s%s", c.int(offset), assembly, value)
	}
	return nil
}

@(export)
rz_bin_plugin_java: Bin_Plugin = {
	name          = "java",
	desc          = "Java binary",
	license       = "LGPL3",
	author        = "deroad",
	get_sdb       = get_sdb,
	load_buffer   = load_buffer,
	destroy       = destroy,
	check_buffer  = check_buffer,
	baddr         = get_baddr,
	binsym        = get_special_symbol,
	entries       = get_entrypoints,
	maps          = rz_bin_maps_of_file_sections,
	sections      = get_sections,
	symbols       = get_symbols,
	imports       = get_imports,
	strings       = get_strings,
	enrich_asm    = enrich_assembly,
	info          = get_info,
	libs          = get_libraries,
	classes       = get_classes,
	demangle_type = get_demangle_type,
}
