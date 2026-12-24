// SPDX-FileCopyrightText: 2023 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2023 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import demangler "rz:demangler/odin"
import util "rz:util/odin"

// Procedures of files which are still in C.
@(private = "file", default_calling_convention = "c")
foreign {
	rz_bin_file_golang_compiler :: proc(file: ^Bin_File) -> cstring ---
	rz_bin_source_line_info_free :: proc(info: ^Bin_Source_Line_Info) ---
}

// Replaces the vector by the result of the callback. If there is none, the
// vector is an empty one whose elements are freed by the given procedure.
replace_vector :: proc "contextless" (
	vector: ^^util.Pointer_Vector,
	callback: Bin_Get_Vector,
	file: ^Bin_File,
	release: util.Pointer_Free,
) {
	util.rz_pvector_free(vector^)
	vector^ = callback(file) if callback != nil else nil
	if vector^ == nil {
		vector^ = util.rz_pvector_new(release)
	}
}

@(private = "file")
load_info :: proc "contextless" (file: ^Bin_File, object: ^Bin_Object) {
	plugin := object.plugin
	// The size and the offset of the plugin override those of the file.
	if plugin.boffset != nil {
		object.boffset = plugin.boffset(file)
	}
	if plugin.size != nil {
		object.size = plugin.size(file)
	}

	util.free(rawptr(object.regstate))
	object.regstate = nil
	if plugin.file_type != nil && plugin.regstate != nil && plugin.file_type(file) == .Core {
		object.regstate = plugin.regstate(file)
	}

	replace_vector(
		&object.vfiles,
		plugin.virtual_files,
		file,
		util.Pointer_Free(rawptr(rz_bin_virtual_file_free)),
	)

	for &address, symbol in object.binsym {
		util.free(address)
		address = plugin.binsym(file, symbol) if plugin.binsym != nil else nil
		if address != nil {
			address.paddr += object.opts.loadaddr
		}
	}

	replace_vector(&object.libs, plugin.libs, file, util.rz_mem_free)

	rz_bin_info_free(object.info)
	object.info = plugin.info(file) if plugin.info != nil else nil

	util.rz_structured_data_free(object.structured_data)
	object.structured_data = plugin.bin_structure(file) if plugin.bin_structure != nil else nil

	rz_bin_source_line_info_free(object.lines)
	object.lines = plugin.lines(file) if plugin.lines != nil else nil

	util.sdb_free(object.kv)
	object.kv = plugin.get_sdb(file) if plugin.get_sdb != nil else nil
	if object.kv != nil {
		object.kv.refs += 1
	} else {
		object.kv = util.sdb_new0()
	}

	replace_vector(&object.mem, plugin.mem, file, rz_bin_mem_free)
	replace_vector(&object.resources, plugin.resources, file, util.Pointer_Free(rawptr(rz_bin_resource_free)))
}

// Adds the offset at which the object was loaded, which plugins do not know.
@(private = "file")
rebase :: proc "contextless" (elements: []^$T, loadaddr: u64) {
	for element in elements {
		element.paddr += loadaddr
	}
}

@(private = "file")
load_sections :: proc "contextless" (file: ^Bin_File, object: ^Bin_Object) {
	replace_vector(
		&object.sections,
		object.plugin.sections,
		file,
		util.Pointer_Free(rawptr(rz_bin_section_free)),
	)
	sections := elements(object.sections, Bin_Section)
	rebase(sections, object.opts.loadaddr)
	if file.rbin.filter == 0 {
		return
	}
	// Give the sections unique names.
	names := util.ht_sp_new(.Duplicate, nil, nil)
	for section in sections {
		if section.name == nil || util.ht_sp_insert(names, section.name, section) {
			continue
		}
		name := util.rz_str_newf("%s_0x%llx", section.name, section.paddr)
		util.free(rawptr(section.name))
		section.name = name
	}
	util.ht_sp_free(names)
}

@(private = "file")
load_go_compiler :: proc "contextless" (file: ^Bin_File, object: ^Bin_Object) {
	info := object.info
	compiler := rz_bin_file_golang_compiler(file) if info != nil else nil
	if compiler == nil {
		return
	}
	info.lang = "go"
	object.lang = .Go
	if !util.str_is_empty(info.compiler) {
		both := util.rz_str_newf("%s %s", compiler, info.compiler)
		util.free(rawptr(compiler))
		compiler = both
	}
	util.free(rawptr(info.compiler))
	info.compiler = compiler
}

// Sets all members of the object which come from its plugin.
load_plugin_data :: proc "contextless" (file: ^Bin_File, object: ^Bin_Object) {
	plugin := object.plugin
	bin := file.rbin
	loadaddr := object.opts.loadaddr

	load_info(file, object)
	replace_vector(&object.entries, plugin.entries, file, util.rz_mem_free)
	rebase(elements(object.entries, Bin_Addr), loadaddr)
	replace_vector(&object.maps, plugin.maps, file, util.Pointer_Free(rawptr(rz_bin_map_free)))
	rebase(elements(object.maps, Bin_Map), loadaddr)
	replace_vector(&object.imports, plugin.imports, file, util.Pointer_Free(rawptr(rz_bin_import_free)))
	replace_vector(&object.symbols, plugin.symbols, file, util.Pointer_Free(rawptr(rz_bin_symbol_free)))
	load_sections(file, object)
	replace_vector(&object.fields, plugin.fields, file, util.Pointer_Free(rawptr(rz_bin_field_free)))
	rebase(elements(object.fields, Bin_Field), loadaddr)
	load_classes(file, object)

	load_go_compiler(file, object)
	if language_without_blocks(object.lang) == .Unknown {
		object.lang = rz_bin_language_detect(file)
	}
	// The encoding of the strings depends on the language.
	load_strings(file, object)

	flags := demangler.rz_demangler_get_flags(bin.demangler)
	language_plugin := demangler_of_language(bin, object.lang) if bin.demangle else nil
	process_symbols(object, language_plugin, flags)
	process_imports(object, language_plugin, flags)
	load_relocs(file, object, language_plugin, flags)
	detect_mitigations(object)
}

@(private = "file")
process_symbols :: proc "contextless" (
	object: ^Bin_Object,
	plugin: ^demangler.Demangler_Plugin,
	flags: demangler.Demangler_Flags,
) {
	if vector_length(object.symbols) == 0 {
		return
	}
	util.ht_sp_free(object.import_name_symbols)
	object.import_name_symbols = util.ht_sp_new(.Duplicate, nil, nil)
	for symbol in elements(object.symbols, Bin_Symbol) {
		symbol.paddr += object.opts.loadaddr
		if symbol.is_imported && !util.str_is_empty(symbol.name) {
			// This keeps the first symbol with the name.
			util.ht_sp_insert(object.import_name_symbols, symbol.name, symbol)
		}
		if demangle_symbol(symbol, plugin, flags, false) {
			add_symbol_to_class(object, symbol)
		}
	}
}

@(private = "file")
process_imports :: proc "contextless" (
	object: ^Bin_Object,
	plugin: ^demangler.Demangler_Plugin,
	flags: demangler.Demangler_Flags,
) {
	for import_ in elements(object.imports, Bin_Import) {
		if demangle_import(import_, plugin, flags, false) {
			add_import_to_class(object, import_)
		}
	}
}

@(private = "file")
contains :: #force_inline proc "contextless" (text, part: cstring) -> bool {
	return util.strstr(text, part) != nil
}

@(private = "file")
contains_any :: #force_inline proc "contextless" (text: cstring, parts: []cstring) -> bool {
	for part in parts {
		if contains(text, part) {
			return true
		}
	}
	return false
}

@(rodata, private = "file")
CANARIES := [?]cstring {
	"__stack_chk_fail",
	"__stack_chk_guard",
	"__intel_security_cookie",
	"__stack_smash_handler",
	"__security_init_cookie",
}

@(private = "file")
Sanitizer :: struct {
	prefix, namespace: cstring,
	flag:              u32,
}

@(rodata, private = "file")
SANITIZERS := [?]Sanitizer {
	{"__ubsan_", "__ubsan::", BIN_SANITIZER_UBSAN},
	{"__asan_", "__asan::", BIN_SANITIZER_ASAN},
	{"__tsan_", "__tsan::", BIN_SANITIZER_TSAN},
	{"__msan_", "__msan::", BIN_SANITIZER_MSAN},
	{"__sanitizer_", "__sanitizer::", BIN_SANITIZER_GENERIC},
}

@(rodata, private = "file")
REFERENCE_COUNTING := [?]cstring{"objc_retain", "objc_release", "objc_storeStrong"}

// These match the functions with a leading `v` as well.
@(rodata, private = "file")
FORTIFIED := [?]cstring {
	"memcpy_chk",
	"memmove_chk",
	"memset_chk",
	"stpcpy_chk",
	"stpncpy_chk",
	"strcat_chk",
	"strcpy_chk",
	"strncat_chk",
	"strncpy_chk",
	"snprintf_chk",
	"sprintf_chk",
}

// A name only counts for the first property in this order. The tables are only
// searched if a name has what all of their entries have in common.
@(private = "file")
detect_mitigation :: proc "contextless" (info: ^Bin_Info, name: cstring) {
	if name == nil {
		return
	}
	if contains(name, "__") {
		if contains_any(name, CANARIES[:]) {
			info.has_canary = true
			return
		}
		for &sanitizer in SANITIZERS {
			if contains(name, sanitizer.prefix) || contains(name, sanitizer.namespace) {
				info.sanitizers |= sanitizer.flag
				return
			}
		}
	}
	if contains(name, "objc_") && contains_any(name, REFERENCE_COUNTING[:]) {
		info.has_objc_arc = true
	} else if contains(name, "_chk") && contains_any(name, FORTIFIED[:]) {
		info.has_fortify_source = true
	}
}

// Detects properties of the object from the names of its functions.
@(private = "file")
detect_mitigations :: proc "contextless" (object: ^Bin_Object) {
	info := object.info
	if info == nil {
		return
	}
	info.sanitizers = BIN_SANITIZER_NONE
	for import_ in elements(object.imports, Bin_Import) {
		detect_mitigation(info, import_.name)
	}
	for symbol in elements(object.symbols, Bin_Symbol) {
		detect_mitigation(info, symbol.name)
	}
}
