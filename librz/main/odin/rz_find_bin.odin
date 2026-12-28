// SPDX-FileCopyrightText: 2021-2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// rz-find: the names of imports and symbols, and the strings of a file.
package rz_main

import "core:c"
import "core:c/libc"
import binary "rz:bin/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// Opens the input with io. The descriptor is not mapped, and has the contents of stdin.
open_find_input :: proc "contextless" (state: ^io.Io, input: Find_Input) -> ^io.Descriptor {
	descriptor := io.rz_io_open_nomap(state, input.path, io.PERM_R, 0)
	if descriptor != nil && input.is_stdin {
		io.rz_io_write_at(state, 0, raw_data(input.stdin), c.size_t(len(input.stdin)))
	}
	return descriptor
}

// descriptor is nil if state did not open the input.
open_find_file :: proc "contextless" (
	options: ^Find_Options,
	bin: ^binary.Bin,
	state: ^io.Io,
	input: Find_Input,
	descriptor: ^io.Descriptor,
) -> ^binary.Bin_File {
	io.rz_io_bind(state, (^io.Io_Bind)(&bin.iob))
	settings: binary.Bin_Options
	binary.rz_bin_options_init(&settings, 0, 0, 0, false)
	if input.is_stdin && descriptor != nil {
		// Another descriptor of malloc:// would not have the data.
		settings.fd = descriptor.fd
	}
	if options.force_raw {
		binary.rz_bin_force_plugin(bin, "any")
	}
	return binary.rz_bin_open(bin, input.path, &settings)
}

@(private = "file")
print_file_name :: proc "contextless" (options: ^Find_Options, input: Find_Input) {
	if !options.is_quiet {
		libc.printf("File: %s\n", input.path)
	}
}

@(private = "file")
print_import :: proc "contextless" (options: ^Find_Options, input: Find_Input, element: ^binary.Bin_Import) {
	if options.is_json {
		print_find_separator(options)
		libc.printf("{\"ordinal\":%d", element.ordinal)
		print_find_member("name", element.name)
		libc.printf("}")
		return
	}
	print_file_name(options, input)
	libc.printf("ordinal: %d %s\n", element.ordinal, element.name)
}

@(private = "file")
print_symbol :: proc "contextless" (options: ^Find_Options, input: Find_Input, symbol: ^binary.Bin_Symbol) {
	if options.is_json {
		print_find_separator(options)
		libc.printf("{\"vaddr\":%llu,\"paddr\":%llu", symbol.vaddr, symbol.paddr)
		print_find_member("type", symbol.type)
		print_find_member("name", symbol.name)
		libc.printf("}")
		return
	}
	print_file_name(options, input)
	libc.printf(
		"paddr: 0x%08llx vaddr: 0x%08llx type: %s %s\n",
		symbol.paddr,
		symbol.vaddr,
		symbol.type,
		symbol.name,
	)
}

@(private = "file")
print_imports :: proc "contextless" (options: ^Find_Options, input: Find_Input, imports: []^binary.Bin_Import) {
	for node := options.keywords.head; node != nil; node = node.next {
		name := cstring(node.val)
		for element in imports {
			if element.name == name {
				print_import(options, input, element)
			}
		}
	}
}

@(private = "file")
print_symbols :: proc "contextless" (options: ^Find_Options, input: Find_Input, symbols: []^binary.Bin_Symbol) {
	for node := options.keywords.head; node != nil; node = node.next {
		name := cstring(node.val)
		for symbol in symbols {
			if symbol.name != nil && symbol.name == name {
				print_symbol(options, input, symbol)
			}
		}
	}
}

search_names :: proc "contextless" (options: ^Find_Options, input: Find_Input) -> bool {
	state := io.rz_io_new()
	defer io.rz_io_free(state)
	bin := binary.rz_bin_new()
	defer binary.rz_bin_free(bin)
	if state == nil || bin == nil {
		return false
	}
	descriptor: ^io.Descriptor
	if input.is_stdin {
		descriptor = open_find_input(state, input)
		if descriptor == nil {
			return false
		}
	}
	file := open_find_file(options, bin, state, input, descriptor)
	if file == nil {
		return false
	}
	if options.search_imports {
		print_imports(options, input, binary.elements(binary.rz_bin_object_get_imports(file.o), binary.Bin_Import))
	}
	if options.search_symbols {
		print_symbols(options, input, binary.elements(binary.rz_bin_object_get_symbols(file.o), binary.Bin_Symbol))
	}
	return true
}

@(private = "file")
print_json_string :: proc "contextless" (options: ^Find_Options, object: ^binary.Bin_Object, text: ^binary.Bin_String) {
	section := binary.rz_bin_get_section_at(object, text.paddr, false) if object != nil else nil
	address := text.vaddr
	if section != nil {
		address = section.vaddr + (text.paddr - section.paddr)
	}
	address = binary.rz_bin_object_get_vaddr(object, text.paddr, address) if object != nil else max(u64)

	section_name := section.name if section != nil else nil
	json_section := util.rz_str_escape_utf8_for_json(section_name if section_name != nil else "", -1)
	defer util.free(json_section)
	json_text := util.rz_str_escape_utf8_for_json(text.string if text.string != nil else "", -1)
	defer util.free(json_text)
	print_find_separator(options)
	libc.printf(
		"{\"vaddr\":%llu,\"paddr\":%llu,\"size\":%u,\"length\":%u,\"section\":\"%s\",\"type\":\"%s\",\"string\":\"%s\"}",
		address,
		text.paddr,
		text.size,
		text.length,
		json_section,
		util.rz_str_enc_as_string(text.type),
		json_text,
	)
}

// Prints all strings of the file, not only those in sections.
print_file_strings :: proc "contextless" (
	options: ^Find_Options,
	input: Find_Input,
	bin: ^binary.Bin,
	file: ^binary.Bin_File,
) {
	settings := bin.str_search_cfg
	settings.mode = .Raw_Binary
	settings.max_region_size = max(c.size_t)
	strings := binary.rz_bin_file_strings(file, &settings)
	defer util.rz_pvector_free(strings)
	for text in binary.elements(strings, binary.Bin_String) {
		if options.is_json {
			print_json_string(options, file.o, text)
			continue
		}
		print_file_name(options, input)
		libc.printf("%s\n", text.string if text.string != nil else "")
	}
}
