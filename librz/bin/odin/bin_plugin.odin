// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2020 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// Procedures of files which are still in C.
@(private = "file", default_calling_convention = "c")
foreign {
	rz_bin_file_cur_plugin :: proc(file: ^Bin_File) -> ^Bin_Plugin ---
	rz_bin_file_delete :: proc(bin: ^Bin, file: ^Bin_File) -> c.bool ---
	rz_bin_file_get_trycatch :: proc(file: ^Bin_File) -> ^util.Pointer_Vector ---
}

// Mirrors RZ_SYS_BITS_* in rz_types.h.
@(private = "file")
BITS_32 :: 4
@(private = "file")
BITS_64 :: 8

// Mirrors RZ_SYS_ARCH and RZ_SYS_BITS in rz_types.h.
when ODIN_ARCH == .amd64 {
	@(private = "file")
	SYSTEM_ARCH :: "x86"
	@(private = "file")
	SYSTEM_BITS :: BITS_32 | BITS_64
} else when ODIN_ARCH == .i386 {
	@(private = "file")
	SYSTEM_ARCH :: "x86"
	@(private = "file")
	SYSTEM_BITS :: BITS_32
} else when ODIN_ARCH == .arm64 {
	@(private = "file")
	SYSTEM_ARCH :: "arm"
	@(private = "file")
	SYSTEM_BITS :: BITS_32 | BITS_64
} else when ODIN_ARCH == .arm32 {
	@(private = "file")
	SYSTEM_ARCH :: "arm"
	@(private = "file")
	SYSTEM_BITS :: BITS_32
} else when ODIN_ARCH == .riscv64 {
	@(private = "file")
	SYSTEM_ARCH :: "riscv"
	@(private = "file")
	SYSTEM_BITS :: BITS_32 | BITS_64
} else {
	#panic("RZ_SYS_ARCH is not known for this architecture")
}

@(private = "file")
JSON_FORMAT_QUIET :: 'q'

@(private = "file")
UNKNOWN_LICENSE :: "???"

// The start of Bin_Plugin and Bin_Xtr_Plugin.
@(private = "file")
Plugin_Header :: struct {
	name: cstring,
}

#assert(offset_of(Bin_Plugin, name) == 0)
#assert(offset_of(Bin_Xtr_Plugin, name) == 0)

@(private = "file")
insert_plugin :: proc "contextless" (table: ^util.HtSP, plugin: rawptr, procedure: cstring) -> bool {
	name := (^Plugin_Header)(plugin).name
	if util.ht_sp_insert(table, name, plugin) {
		return true
	}
	log_text(.Warn, "Plugin '%s' was already added.\n", name, procedure)
	return false
}

new_plugin_table :: proc "contextless" (first: ^^$T, count: c.size_t) -> ^util.HtSP {
	table := util.ht_sp_new(.Duplicate, nil, nil)
	for plugin in ([^]^T)(first)[:count] {
		insert_plugin(table, plugin, "rz_bin_new")
	}
	return table
}

@(private = "file")
finish_plugin :: proc "contextless" (bin: ^Bin, plugin: ^Bin_Xtr_Plugin) -> bool {
	return plugin.fini == nil || plugin.fini(bin.user) != 0
}

free_plugin_tables :: proc "contextless" (bin: ^Bin) {
	iterator: util.Iterator
	if bin.binxtrs != nil && util.ht_sp_as_iter(bin.binxtrs, &iterator) {
		for {
			value := (^^Bin_Xtr_Plugin)(util.rz_iterator_next(&iterator))
			if value == nil {
				break
			}
			finish_plugin(bin, value^)
		}
		util.rz_iterator_fini(&iterator)
	}
	util.ht_sp_free(bin.binxtrs)
	util.ht_sp_free(bin.plugins)
}

@(export)
rz_bin_get_binplugin_by_name :: proc "c" (bin: ^Bin, name: cstring) -> ^Bin_Plugin {
	if !util.precondition(bin != nil && name != nil) {
		return nil
	}
	return (^Bin_Plugin)(util.ht_sp_find(bin.plugins, name, nil))
}

@(export)
rz_bin_plugin_get :: proc "c" (bin: ^Bin, name: cstring) -> ^Bin_Plugin {
	if !util.precondition(bin != nil && name != nil) {
		return nil
	}
	return (^Bin_Plugin)(util.ht_sp_find(bin.plugins, name, nil))
}

@(export)
rz_bin_get_xtrplugin_by_name :: proc "c" (bin: ^Bin, name: cstring) -> ^Bin_Xtr_Plugin {
	if !util.precondition(bin != nil && name != nil) {
		return nil
	}
	return (^Bin_Xtr_Plugin)(util.ht_sp_find(bin.binxtrs, name, nil))
}

@(export)
rz_bin_xtrplugin_get :: proc "c" (bin: ^Bin, name: cstring) -> ^Bin_Xtr_Plugin {
	if !util.precondition(bin != nil && name != nil) {
		return nil
	}
	return (^Bin_Xtr_Plugin)(util.ht_sp_find(bin.binxtrs, name, nil))
}

// Tells the user about the plugins if there is more than one.
@(private = "file")
report_compatible_plugins :: proc "contextless" (names: []cstring) {
	list := util.rz_strbuf_new("")
	for name, i in names {
		util.rz_strbuf_append(list, name)
		if i + 1 < len(names) {
			util.rz_strbuf_append(list, ",")
		}
	}
	util.rz_log(
		"rz_bin_get_binplugin_by_buffer",
		#file,
		#line,
		.Warn,
		nil,
		"The input file can be opened by multiple binary plugins (%s). The '%s' plugin will be used by default.\n" +
		"You can also open the file with 'rizin -F <bin_plugin> <binary>' to force a specific one.\n\n",
		cstring(util.rz_strbuf_get(list)) if list != nil else "",
		names[0],
	)
	util.rz_strbuf_free(list)
}

// Returns the first plugin which can open the data in the buffer.
@(export)
rz_bin_get_binplugin_by_buffer :: proc "c" (bin: ^Bin, buffer: ^util.Buffer) -> ^Bin_Plugin {
	if !util.precondition(bin != nil && buffer != nil) {
		return nil
	}
	compatible := util.rz_pvector_new(nil)
	if compatible == nil {
		return nil
	}
	defer util.rz_pvector_free(compatible)
	iterator: util.Iterator
	if !util.ht_sp_as_iter_keys(bin.plugins, &iterator) {
		return nil
	}
	for {
		key := (^cstring)(util.rz_iterator_next(&iterator))
		if key == nil {
			break
		}
		plugin := (^Bin_Plugin)(util.ht_sp_find(bin.plugins, key^, nil))
		if plugin.check_buffer != nil && plugin.check_buffer(buffer) {
			util.rz_vector_push(&compatible.v, key)
		}
	}
	util.rz_iterator_fini(&iterator)

	names := ([^]cstring)(compatible.v.a)[:compatible.v.len]
	if len(names) == 0 {
		return nil
	}
	if len(names) > 1 {
		report_compatible_plugins(names)
	}
	return (^Bin_Plugin)(util.ht_sp_find(bin.plugins, names[0], nil))
}

// Returns the first plugin for files with the name of bin.file.
@(export)
rz_bin_get_binplugin_by_filename :: proc "c" (bin: ^Bin) -> ^Bin_Plugin {
	if !util.precondition(bin != nil) {
		return nil
	}
	iterator: util.Iterator
	if !util.ht_sp_as_iter(bin.plugins, &iterator) {
		return nil
	}
	defer util.rz_iterator_fini(&iterator)
	filename := bin.file
	path := string(bin.file)
	#reverse for character, i in transmute([]u8)path {
		if character == '/' {
			filename = cstring(raw_data(path)[i + 1:])
			break
		}
	}
	for {
		value := (^^Bin_Plugin)(util.rz_iterator_next(&iterator))
		if value == nil {
			return nil
		}
		if value^.check_filename != nil && value^.check_filename(filename) {
			return value^
		}
	}
}

@(export)
rz_bin_plugin_add :: proc "c" (bin: ^Bin, plugin: ^Bin_Plugin) -> c.bool {
	if !util.precondition(bin != nil && plugin != nil) {
		return false
	}
	insert_plugin(bin.plugins, plugin, "rz_bin_plugin_add")
	return true
}

// Deletes the files of the plugin, too.
@(export)
rz_bin_plugin_del :: proc "c" (bin: ^Bin, plugin: ^Bin_Plugin) -> c.bool {
	if !util.precondition(bin != nil && plugin != nil) {
		return false
	}
	node := bin.binfiles.head if bin.binfiles != nil else nil
	for value in next_value(&node) {
		file := (^Bin_File)(value)
		if file.o != nil && file.o.plugin == plugin {
			rz_bin_file_delete(bin, file)
		}
	}
	return util.ht_sp_delete(bin.plugins, plugin.name)
}

@(export)
rz_bin_xtr_plugin_add :: proc "c" (bin: ^Bin, plugin: ^Bin_Xtr_Plugin) -> c.bool {
	if !util.precondition(bin != nil && plugin != nil) {
		return false
	}
	if insert_plugin(bin.binxtrs, plugin, "rz_bin_xtr_plugin_add") && plugin.init != nil {
		plugin.init(bin.user)
	}
	return true
}

// Deletes the files of the plugin, too. Returns false if the plugin was not
// added or if its fini callback failed.
@(export)
rz_bin_xtr_plugin_del :: proc "c" (bin: ^Bin, plugin: ^Bin_Xtr_Plugin) -> c.bool {
	if !util.precondition(bin != nil && plugin != nil) {
		return false
	}
	if rz_bin_get_xtrplugin_by_name(bin, plugin.name) != plugin {
		return false
	}
	node := bin.binfiles.head if bin.binfiles != nil else nil
	for value in next_value(&node) {
		file := (^Bin_File)(value)
		if file.curxtr == plugin {
			rz_bin_file_delete(bin, file)
		}
	}
	return finish_plugin(bin, plugin) && util.ht_sp_delete(bin.binxtrs, plugin.name)
}

@(private = "file")
print_member :: proc "contextless" (bin: ^Bin, format, value: cstring) {
	if value != nil {
		bin.cb_printf(bin.cb_printf_user, format, value)
	}
}

@(private = "file")
write_plugin :: proc "contextless" (json: ^util.Pj, name, description, license: cstring) {
	util.pj_o(json)
	util.pj_ks(json, "name", name)
	util.pj_ks(json, "description", description)
	util.pj_ks(json, "license", license if license != nil else UNKNOWN_LICENSE)
	util.pj_end(json)
}

@(private = "file")
print_plugin :: proc "contextless" (bin: ^Bin, plugin: ^Bin_Plugin, json: ^util.Pj, format: c.int) {
	switch format {
	case JSON_FORMAT_QUIET:
		bin.cb_printf(bin.cb_printf_user, "%s\n", plugin.name)
	case 0:
		bin.cb_printf(bin.cb_printf_user, "Name: %s\n", plugin.name)
		bin.cb_printf(bin.cb_printf_user, "Description: %s\n", plugin.desc)
		print_member(bin, "License: %s\n", plugin.license)
		print_member(bin, "Version: %s\n", plugin.version)
		print_member(bin, "Author: %s\n", plugin.author)
	case:
		write_plugin(json, plugin.name, plugin.desc, plugin.license)
	}
}

@(private = "file")
print_xtr_plugin :: proc "contextless" (bin: ^Bin, plugin: ^Bin_Xtr_Plugin, format: c.int) {
	switch format {
	case JSON_FORMAT_QUIET:
		bin.cb_printf(bin.cb_printf_user, "%s\n", plugin.name)
	case 0:
		bin.cb_printf(bin.cb_printf_user, "Name: %s\n", plugin.name)
		bin.cb_printf(bin.cb_printf_user, "Description: %s\n", plugin.desc)
		print_member(bin, "License: %s\n", plugin.license)
	case:
		json := util.pj_new()
		if json == nil {
			return
		}
		write_plugin(json, plugin.name, plugin.desc, plugin.license)
		bin.cb_printf(bin.cb_printf_user, "%s\n", cstring(util.pj_string(json)))
		util.pj_free(json)
	}
}

// Prints the plugin as text if format is 0, only its name if it is 'q' and as
// JSON otherwise. The JSON of an extract plugin is printed, not added to json.
@(export)
rz_bin_list_plugin :: proc "c" (bin: ^Bin, name: cstring, json: ^util.Pj, format: c.int) -> c.bool {
	if !util.precondition(bin != nil && name != nil) {
		return false
	}
	if plugin := (^Bin_Plugin)(util.ht_sp_find(bin.plugins, name, nil)); plugin != nil {
		print_plugin(bin, plugin, json, format)
		return true
	}
	if plugin := (^Bin_Xtr_Plugin)(util.ht_sp_find(bin.binxtrs, name, nil)); plugin != nil {
		print_xtr_plugin(bin, plugin, format)
		return true
	}
	log_text(.Error, "Cannot find plugin %s\n", name, "rz_bin_list_plugin")
	return false
}

// Makes files open with the plugin, or with any one if there is no name.
@(export)
rz_bin_force_plugin :: proc "c" (bin: ^Bin, name: cstring) {
	if !util.precondition(bin != nil) {
		return
	}
	util.free(rawptr(bin.force))
	bin.force = util.rz_str_dup(name) if !util.str_is_empty(name) else nil
}

// Uses the values of this machine for those which are 0.
@(export)
rz_bin_arch_options_init :: proc "c" (options: ^Bin_Arch_Options, arch: cstring, bits: c.int) {
	options.arch = arch if arch != nil else SYSTEM_ARCH
	options.bits = bits if bits != 0 else SYSTEM_BITS
}

// Returns a new file with the code and the data in the format of the plugin.
@(export)
rz_bin_create :: proc "c" (
	bin: ^Bin,
	plugin_name: cstring,
	code: [^]u8,
	code_length: c.int,
	data: [^]u8,
	data_length: c.int,
	options: ^Bin_Arch_Options,
) -> ^util.Buffer {
	if !util.precondition(bin != nil && plugin_name != nil && options != nil) {
		return nil
	}
	plugin := rz_bin_get_binplugin_by_name(bin, plugin_name)
	if plugin == nil {
		log_text(.Warn, "Cannot find RzBin plugin named '%s'.\n", plugin_name, "rz_bin_create")
		return nil
	}
	if plugin.create == nil {
		log_text(.Warn, "RzBin plugin '%s' does not implement \"create\" method.\n", plugin_name, "rz_bin_create")
		return nil
	}
	return plugin.create(bin, code, max(code_length, 0), data, max(data_length, 0), options)
}

// Returns a string for the caller to free, whose text depends on the format of
// the current file.
@(export)
rz_bin_section_type_to_string :: proc "c" (bin: ^Bin, type: u64) -> cstring {
	plugin := rz_bin_file_cur_plugin(rz_bin_cur(bin))
	if plugin == nil || plugin.section_type_to_string == nil {
		return nil
	}
	return plugin.section_type_to_string(type)
}

// Returns a list of names for the caller to free.
@(export)
rz_bin_section_flag_to_list :: proc "c" (bin: ^Bin, flag: u64) -> ^util.List {
	plugin := rz_bin_file_cur_plugin(rz_bin_cur(bin))
	if plugin == nil || plugin.section_flag_to_rzlist == nil {
		return nil
	}
	return plugin.section_flag_to_rzlist(flag)
}

@(private = "file")
bound_get_offset :: proc "c" (bin: ^Bin, type, index: c.int) -> u64 {
	file := rz_bin_cur(bin)
	plugin := rz_bin_file_cur_plugin(file)
	if plugin == nil || plugin.get_offset == nil {
		return max(u64)
	}
	return plugin.get_offset(file, type, index)
}

@(private = "file")
bound_get_name :: proc "c" (bin: ^Bin, type, index: c.int) -> cstring {
	file := rz_bin_cur(bin)
	plugin := rz_bin_file_cur_plugin(file)
	if plugin == nil || plugin.get_name == nil {
		return nil
	}
	return plugin.get_name(file, type, index)
}

@(private = "file")
bound_get_section_at :: proc "c" (bin: ^Bin, vaddr: u64) -> ^Bin_Section {
	if !util.precondition(bin != nil) {
		return nil
	}
	if bin.cur == nil || bin.cur.o == nil {
		return nil
	}
	return rz_bin_get_section_at(bin.cur.o, vaddr, true)
}

@(private = "file")
bound_get_object :: proc "c" (bin: ^Bin) -> ^Bin_Object {
	return rz_bin_cur_object(bin)
}

@(private = "file")
bound_get_trycatch :: proc "c" (bin: ^Bin) -> ^util.Pointer_Vector {
	if !util.precondition(bin != nil) {
		return nil
	}
	return rz_bin_file_get_trycatch(bin.cur) if bin.cur != nil else nil
}

@(export)
rz_bin_bind :: proc "c" (bin: ^Bin, bind: ^Bin_Bind) {
	if bind == nil {
		return
	}
	bind.bin = bin
	bind.get_offset = bound_get_offset
	bind.get_name = bound_get_name
	bind.get_sections = rz_bin_object_get_sections_all
	bind.get_vsect_at = bound_get_section_at
	bind.demangle = rz_bin_demangle
	bind.get_bin_object = bound_get_object
	bind.get_trycatch = bound_get_trycatch
}
