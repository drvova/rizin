// SPDX-FileCopyrightText: 2011-2020 earada <pkedurat@gmail.com>
// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Applies the strings of a binary, and searches the strings in a whole file.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
STRINGS_SPACE :: "strings"

// Whether a filtered name has more than separators.
@(private = "file")
is_meaningful :: proc "contextless" (name: cstring) -> bool {
	for character in util.str_slice(name) {
		switch character {
		case '_', '.', ':':
		case:
			return true
		}
	}
	return false
}

@(private = "file")
string_flag_name :: proc "contextless" (core: ^Core, text: cstring, address: u64, size: u32) -> cstring {
	filtered := ([^]u8)(util.rz_str_dup(text))
	defer util.free(filtered)
	util.rz_name_filter(filtered, c.int(size) if size <= u32(max(c.int)) else 0, true)

	prefix: cstring = ""
	if core.bin != nil {
		prefix = text_or_empty(core.bin.prefix)
	}
	separator: cstring = "" if util.str_is_empty(prefix) else "."
	name: cstring
	if is_meaningful(cstring(filtered)) {
		name = util.rz_str_newf("%s%sstr.%s", prefix, separator, cstring(filtered))
	} else {
		name = util.rz_str_newf("%s%sstr.%08llx", prefix, separator, address)
	}
	util.rz_name_filter(([^]u8)(name), 0, true)
	return name
}

// Sets a unique flag for the string. Without a useful name, the flag is named
// after the address.
@(export)
rz_core_bin_set_string_flag :: proc "c" (core: ^Core, text: cstring, address: u64, size: u32) -> ^flag.Flag_Item {
	if !util.precondition(core != nil && text != nil) {
		return nil
	}
	name := string_flag_name(core, text, address, size)
	defer util.free(rawptr(name))
	spaces := &core.flags.spaces
	is_selected := spaces.current != nil && spaces.current.name == STRINGS_SPACE
	if !is_selected {
		util.rz_spaces_push(spaces, STRINGS_SPACE)
	}
	defer if !is_selected {
		util.rz_spaces_pop(spaces)
	}
	return flag.rz_flag_set_next(core.flags, name, address, size)
}

// Core dumps without sections have no strings of their own, and a search in all
// their memory takes long: it has to be requested.
@(private = "file")
has_only_memory :: proc "contextless" (core: ^Core, file: ^binary.Bin_File) -> bool {
	plugin := binary.rz_bin_file_cur_plugin(file)
	return(
		core.bin.str_search_cfg.mode == .Auto &&
		len(binary.elements(file.o.sections, binary.Bin_Section)) == 0 &&
		plugin != nil &&
		plugin.strings == nil &&
		plugin.file_type != nil &&
		plugin.file_type(file) == .Core \
	)
}

// The strings of the current binary, or nil if they are disabled for the file.
@(private = "file")
enabled_strings :: proc "contextless" (core: ^Core, file: ^binary.Bin_File) -> ^util.Pointer_Vector {
	plugin := binary.rz_bin_file_cur_plugin(file)
	if plugin == nil || config.rz_config_get_i(core.config, "bin.strings") == 0 {
		return nil
	}
	if plugin.name != nil && plugin.name == "any" {
		return nil
	}
	object := binary.rz_bin_cur_object(core.bin)
	return binary.rz_bin_object_get_strings(object) if object != nil else nil
}

@(export)
rz_core_bin_apply_strings :: proc "c" (core: ^Core, file: ^binary.Bin_File) -> c.bool {
	if !util.precondition(core != nil && file != nil) {
		return false
	}
	object := file.o
	if object == nil {
		return false
	}
	if has_only_memory(core, file) {
		return true
	}
	strings := enabled_strings(core, file)
	if strings == nil {
		return false
	}
	addressing := bin_addressing(object.info != nil && object.info.has_va)
	util.rz_spaces_push(&core.flags.spaces, STRINGS_SPACE)
	defer util.rz_spaces_pop(&core.flags.spaces)
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	for item in binary.elements(strings, binary.Bin_String) {
		if !bin_address_is_valid(item.paddr, item.vaddr, addressing) {
			continue
		}
		address := bin_address(object, item.paddr, item.vaddr, addressing)
		if !binary.rz_bin_string_filter(core.bin, item.string, address) {
			continue
		}
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		arch.rz_meta_set_with_subtype(
			core.analysis,
			.String,
			c.int(item.type),
			address,
			u64(item.size),
			item.string,
		)
		rz_core_bin_set_string_flag(core, item.string, address, item.size)
	}
	return true
}

// Files on "malloc://" can be changed by the core: rz_bin has to see it.
@(private = "file")
synchronize_memory_file :: proc "contextless" (core: ^Core, file: ^binary.Bin_File) {
	if file.file == nil || util.strstr(file.file, "malloc://") == nil {
		return
	}
	size := c.size_t(max(file.size, 0))
	content := ([^]u8)(util.malloc(max(size, 1)))
	if content == nil {
		return
	}
	defer util.free(content)
	io.rz_io_read_at_mapped(core.io, 0, content, size)
	util.rz_buf_write_at(file.buf, 0, content, u64(size))
}

// Searches a file which was opened without loading its binary.
@(private = "file")
strings_of_core_file :: proc "contextless" (
	core: ^Core,
	options: ^binary.Bin_String_Search_Options,
) -> ^util.Pointer_Vector {
	descriptor := io.rz_io_desc_get(core.io, core.file.fd)
	if descriptor == nil {
		return nil
	}
	file := binary.Bin_File {
		file = descriptor.name,
		size = c.int(io.rz_io_desc_size(descriptor)),
		rbin = core.bin,
	}
	if file.size == -1 {
		return nil
	}
	file.buf = util.rz_buf_new_with_io_fd(&core.bin.iob, core.file.fd)
	defer util.rz_buf_free(file.buf)
	return binary.rz_bin_file_strings(&file, options)
}

// Searches strings everywhere in the file, not only in its sections. Without a
// loaded binary, the current file is searched.
@(export)
rz_core_bin_whole_strings :: proc "c" (core: ^Core, file: ^binary.Bin_File) -> ^util.Pointer_Vector {
	if !util.precondition(core != nil) {
		return nil
	}
	if file != nil {
		synchronize_memory_file(core, file)
	}
	if core.file == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Core file not open\n")
		return nil
	}
	options := core.bin.str_search_cfg
	options.mode = .Raw_Binary
	if file == nil {
		return strings_of_core_file(core, &options)
	}
	return binary.rz_bin_file_strings(file, &options)
}
