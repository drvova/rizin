// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The parts of rz-bin which work without rz_core: demangling, strings, the creation of
// files and the operations of -O, -x and -m.
package rz_main

import "core:c"
import "core:c/libc"
import binary "rz:bin/odin"
import cons "rz:cons/odin"
import demangler "rz:demangler/odin"
import util "rz:util/odin"

// Returns the next line without its newline for the caller to free, or nil at the end.
read_stdin_line :: proc "contextless" () -> cstring {
	line: util.String_Buffer
	util.rz_strbuf_init(&line)
	part: [4096]u8
	is_found := false
	for libc.fgets(&part[0], len(part), libc.stdin) != nil {
		is_found = true
		length := len(cstring(&part[0]))
		ends := length > 0 && part[length - 1] == '\n'
		util.rz_strbuf_append_n(&line, &part[0], c.size_t(length - 1 if ends else length))
		if ends {
			break
		}
	}
	if !is_found {
		util.rz_strbuf_fini(&line)
		return nil
	}
	return cstring(util.rz_strbuf_drain_nofree(&line))
}

// Prints the demangled symbol, or else the symbol. Returns whether it was demangled.
@(private = "file")
print_demangled :: proc "contextless" (
	plugin: ^demangler.Demangler_Plugin,
	symbol: cstring,
	flags: demangler.Demangler_Flags,
) -> bool {
	demangled: cstring
	if symbol != "" {
		demangled = plugin.demangle(symbol, flags)
	}
	defer util.free(rawptr(demangled))
	if util.str_is_empty(demangled) {
		libc.printf("%s\n", symbol)
		return false
	}
	libc.printf("%s\n", demangled)
	return true
}

// Demangles symbol, or the lines of stdin if it is "-". Returns whether any of them was
// demangled.
demangle_with_bin_tool :: proc "contextless" (tool: ^Bin_Tool, symbol: cstring) -> (ok: bool) {
	print_plugin :: proc "c" (plugin: ^demangler.Demangler_Plugin, _: demangler.Demangler_Flags, _: rawptr) -> c.bool {
		libc.printf("%-6s %-12s %s\n", plugin.language, plugin.license, plugin.author)
		return true
	}
	plugin := demangler.rz_demangler_plugin_get(tool.bin.demangler, tool.language)
	if plugin == nil {
		libc.printf("Language '%s' is unsupported\nList of supported languages:\n", tool.language)
		demangler.rz_demangler_plugin_iterate(tool.bin.demangler, print_plugin, nil)
		return false
	}
	flags := demangler.rz_demangler_get_flags(tool.bin.demangler)
	if symbol != "-" {
		return print_demangled(plugin, symbol, flags)
	}
	for {
		line := read_stdin_line()
		if line == nil {
			return
		}
		if print_demangled(plugin, line, flags) {
			ok = true
		}
		util.free(rawptr(line))
	}
}

@(private = "file")
print_bin_string :: proc "contextless" (tool: ^Bin_Tool, file: ^binary.Bin_File, text: ^binary.Bin_String, writer: ^util.Pj) {
	section := binary.rz_bin_get_section_at(file.o, text.paddr, false)
	section_name: cstring = ""
	if section != nil {
		text.vaddr = section.vaddr + (text.paddr - section.paddr)
		section_name = section.name
	}
	vaddr := NO_VADDR if file.o == nil else binary.rz_bin_object_get_vaddr(file.o, text.paddr, text.vaddr)
	encoding := util.rz_str_enc_as_string(text.type)
	#partial switch tool.mode {
	case .Json:
		util.pj_o(writer)
		util.pj_kn(writer, "vaddr", vaddr)
		util.pj_kn(writer, "paddr", text.paddr)
		util.pj_kn(writer, "size", u64(text.size))
		util.pj_kn(writer, "length", u64(text.length))
		util.pj_ks(writer, "section", section_name)
		util.pj_ks(writer, "type", encoding)
		util.pj_ks(writer, "string", text.string)
		util.pj_end(writer)
	case .Quietest:
		libc.printf("%s\n", text.string)
	case .Quiet:
		libc.printf("0x%llx %u %u %s\n", vaddr, text.size, text.length, text.string)
	case .Standard:
		libc.printf(
			"0x%08llx 0x%08llx %u %u (%s) %s %s\n",
			text.paddr,
			vaddr,
			text.length,
			text.size,
			section_name,
			encoding,
			text.string,
		)
	}
}

@(private = "file")
NO_VADDR :: max(u64)

// Prints the strings of the whole file. In JSON they become a member of the object of
// writer.
print_raw_strings :: proc "contextless" (tool: ^Bin_Tool, file: ^binary.Bin_File, writer: ^util.Pj) {
	options := tool.bin.str_search_cfg
	options.mode = .Raw_Binary
	strings := binary.rz_bin_file_strings(file, &options)
	defer util.rz_pvector_free(strings)
	if writer != nil {
		util.pj_ka(writer, "strings")
	}
	if strings != nil {
		for text in ([^]^binary.Bin_String)(strings.v.a)[:strings.v.len] {
			print_bin_string(tool, file, text, writer)
		}
	}
	if writer != nil {
		util.pj_end(writer)
	}
	// What follows is written without the buffer of stdout.
	libc.fflush(libc.stdout)
}

// Decodes the digits for the caller to free. Returns nil if there is no memory.
@(private = "file")
decode_hexadecimal :: proc "contextless" (digits: cstring) -> (bytes: [^]u8, length: c.int) {
	bytes = ([^]u8)(util.malloc(len(digits) + 1))
	if bytes != nil {
		// The length is negative for an odd number of digits.
		length = abs(util.rz_hex_str2bin(([^]u8)(digits), bytes))
	}
	return
}

// Creates the file from "format:code:data" of the option -C, in which code and data are
// hexadecimal digits.
create_bin :: proc "contextless" (tool: ^Bin_Tool) -> bool {
	format := util.rz_str_dup(tool.creation)
	defer util.free(rawptr(format))
	separator := libc.strchr(format, ':')
	if separator == nil {
		libc.fprintf(libc.stderr, "Invalid format for -C flag. Use 'format:codehexpair:datahexpair'\n")
		return false
	}
	separator[0] = 0
	code_digits := cstring(separator[1:])

	data: [^]u8
	data_length: c.int
	defer util.free(data)
	if separator = libc.strchr(code_digits, ':'); separator != nil {
		separator[0] = 0
		data, data_length = decode_hexadecimal(cstring(separator[1:]))
		if data == nil {
			return false
		}
	}
	code, code_length := decode_hexadecimal(code_digits)
	if code == nil {
		return false
	}
	defer util.free(code)

	options: binary.Bin_Arch_Options
	binary.rz_bin_arch_options_init(&options, tool.arch, tool.bits)
	created := binary.rz_bin_create(tool.bin, format, code, code_length, data, data_length, &options)
	if created == nil {
		libc.fprintf(libc.stderr, "Cannot create binary for this format '%s'.\n", format)
		return false
	}
	defer util.rz_buf_free(created)
	size: u64
	bytes := util.rz_buf_data(created, &size)
	if !util.rz_file_dump(tool.path, bytes, c.int(size), false) {
		libc.fprintf(libc.stderr, "Error dumping into '%s'\n", tool.path)
		return false
	}
	libc.fprintf(libc.stderr, "Dumped %lld bytes in '%s'\n", i64(size), tool.path)
	util.rz_file_chmod(tool.path, "+x", 0)
	return true
}

// Writes the binary of index inside of file into the directory "<file>.fat".
@(private = "file")
extract_binary :: proc "contextless" (file: ^binary.Bin_File, data: ^binary.Bin_Xtr_Data, index: c.int) -> bool {
	if file.file == nil {
		return false
	}
	metadata: binary.Bin_Xtr_Metadata
	if data.metadata != nil {
		metadata = data.metadata^
	}
	if metadata.xtr_type != nil && metadata.xtr_type == "fat" && data.size == u64(i64(file.size)) && data.size != 0 {
		libc.fprintf(libc.stderr, "This is not a fat bin\n")
		return false
	}
	bytes := ([^]u8)(util.malloc(c.size_t(data.size)))
	if bytes == nil {
		libc.fprintf(libc.stderr, "error: BinFile buffer is empty\n")
		return false
	}
	defer util.free(bytes)
	if util.rz_buf_read_at(data.buf, 0, bytes, data.size) <= 0 {
		libc.fprintf(libc.stderr, "Couldn't read xtrdata\n")
		return false
	}
	name := util.rz_file_basename(file.file)
	directory := util.rz_str_newf("%s.fat", name)
	defer util.free(rawptr(directory))
	if directory == nil || !util.rz_sys_mkdirp(directory) {
		libc.fprintf(libc.stderr, "Error creating dir structure\n")
		return false
	}
	arch := metadata.arch if metadata.arch != nil else cstring("unknown")
	path: cstring
	if metadata.libname != nil {
		path = util.rz_str_newf("%s/%s.%s.%s_%i.%d", directory, name, arch, metadata.libname, metadata.bits, index)
	} else {
		path = util.rz_str_newf("%s/%s.%s_%i.%d", directory, name, arch, metadata.bits, index)
	}
	defer util.free(rawptr(path))
	if path == nil || !util.rz_file_dump(path, bytes, c.int(data.size), false) {
		libc.fprintf(libc.stderr, "Error extracting %s\n", path)
		return false
	}
	libc.printf("%s created (%lld)\n", path, i64(data.size))
	return true
}

// Extracts all binaries inside of the current file, or only the first one if the options
// select an architecture.
@(private = "file")
extract_binaries :: proc "contextless" (tool: ^Bin_Tool) {
	file := binary.rz_bin_cur(tool.bin)
	if file == nil || file.xtr_data == nil {
		return
	}
	is_selected := tool.arch != nil || tool.machine != nil || tool.bits != 0
	index: c.int
	for node := file.xtr_data.head; node != nil; node = node.next {
		if !extract_binary(file, (^binary.Bin_Xtr_Data)(node.val), index) || is_selected {
			return
		}
		index += 1
	}
}

@(private = "file")
SYMBOL_SIZE :: 32

// Prints the bytes of each symbol. limit can be 0 for the size of the symbol.
@(private = "file")
dump_symbols :: proc "contextless" (tool: ^Bin_Tool, limit: c.int) {
	object := binary.rz_bin_cur_object(tool.bin)
	if object == nil {
		return
	}
	symbols := binary.rz_bin_object_get_symbols(object)
	if symbols == nil {
		return
	}
	for symbol in ([^]^binary.Bin_Symbol)(symbols.v.a)[:symbols.v.len] {
		length := limit
		if symbol.size != 0 && (u32(limit) > symbol.size || limit == 0) {
			length = c.int(symbol.size)
		} else if symbol.size == 0 && limit == 0 {
			length = SYMBOL_SIZE
		}
		if length < 0 || length > max(c.int) / 2 {
			return
		}
		bytes := ([^]u8)(util.calloc(1, c.size_t(length)))
		defer util.free(bytes)
		digits := ([^]u8)(util.malloc(c.size_t(length) * 2 + 1))
		defer util.free(digits)
		if bytes == nil || digits == nil {
			return
		}
		if util.rz_buf_read_at(tool.bin.cur.buf, symbol.paddr, bytes, u64(length)) != i64(length) {
			libc.fprintf(libc.stderr, "Cannot read from buffer\n")
			continue
		}
		util.rz_hex_bin2str(bytes, length, digits)
		libc.printf("%s %s\n", symbol.name, digits)
	}
}

// Writes the first section of this name into the output file, or prints its bytes if
// there is none.
@(private = "file")
dump_section :: proc "contextless" (tool: ^Bin_Tool, name: cstring) {
	object := binary.rz_bin_cur_object(tool.bin)
	if object == nil {
		return
	}
	sections := binary.rz_bin_object_get_sections_all(object)
	if sections == nil {
		return
	}
	buffer := tool.bin.cur.buf
	for section in ([^]^binary.Bin_Section)(sections.v.a)[:sections.v.len] {
		if section.name != name {
			continue
		}
		file_size := util.rz_buf_size(buffer)
		if section.paddr > file_size || section.size > file_size || section.paddr + section.size > file_size {
			return
		}
		bytes := ([^]u8)(util.malloc(c.size_t(section.size)))
		defer util.free(bytes)
		if bytes == nil || util.rz_buf_read_at(buffer, section.paddr, bytes, section.size) < 1 {
			return
		}
		if tool.output != nil && tool.output != tool.path {
			util.rz_file_dump(tool.output, bytes, c.int(section.size), false)
			return
		}
		digits := util.rz_hex_bin2strdup(bytes, c.int(section.size))
		if digits != nil {
			libc.printf("%s\n", digits)
			util.free(digits)
		}
		return
	}
}

// Prints the entitlements. A file with several binaries uses the first one, if the options
// select none.
@(private = "file")
print_signature :: proc "contextless" (tool: ^Bin_Tool) {
	file := binary.rz_bin_cur(tool.bin)
	if file == nil {
		return
	}
	plugin := binary.rz_bin_file_cur_plugin(file)
	if plugin == nil {
		if file.xtr_data != nil {
			data := (^binary.Bin_Xtr_Data)(util.rz_list_get_n(file.xtr_data, 0))
			options := binary.Bin_Object_Load_Options {
				baseaddr = NO_VADDR,
				loadaddr = binary.rz_bin_get_laddr(tool.bin),
			}
			if data != nil &&
			   data.loaded == 0 &&
			   !binary.rz_bin_file_set_xtr_data_as_current_obj(tool.bin, file, &options, data) {
				return
			}
		}
		plugin = binary.rz_bin_file_cur_plugin(file)
	}
	if plugin == nil || plugin.signature == nil {
		return
	}
	signature := plugin.signature(file, tool.mode == .Json)
	if signature != nil {
		cons.rz_cons_println(tool.cons, signature)
		cons.rz_cons_flush(tool.cons)
		util.free(rawptr(signature))
	}
}

print_bin_operation_help :: proc "contextless" () {
	libc.printf(
		"Usage: iO [expression]:\n" +
		" d/s/1024          dump symbols\n" +
		" d/S/.text         dump section\n" +
		" c                 show Codesign data\n" +
		" C                 show LDID entitlements\n",
	)
}

// Runs "<operation>/<kind>/<argument>" of the option -O. Only the first letters of the
// operation and the kind matter.
@(private = "file")
run_operation :: proc "contextless" (tool: ^Bin_Tool) {
	// The operations work on a copy of the file.
	if file := binary.rz_bin_cur(tool.bin); file != nil {
		copied := util.rz_buf_new_with_buf(file.buf)
		util.rz_buf_free(file.buf)
		file.buf = copied
	}
	operation := util.rz_str_dup(tool.operation)
	defer util.free(rawptr(operation))
	kind, argument: [^]u8
	if separator := libc.strchr(operation, '/'); separator != nil {
		separator[0] = 0
		kind = separator[1:]
		if separator = libc.strchr(cstring(kind), '/'); separator != nil {
			separator[0] = 0
			argument = separator[1:]
		}
	}
	letter := ([^]u8)(operation)[0]
	switch {
	case letter == 'C':
		print_signature(tool)
	case letter == 'd' && kind != nil && kind[0] == 's':
		limit: u64
		if argument != nil {
			limit = util.rz_num_math_ut64(nil, cstring(argument))
		}
		dump_symbols(tool, c.int(limit))
	case letter == 'd' && kind != nil && kind[0] == 'S' && argument != nil:
		dump_section(tool, cstring(argument))
	case:
		libc.fprintf(libc.stderr, "Unknown operation. use -O help\n")
	}
}

@(private = "file")
print_source_line :: proc "contextless" (tool: ^Bin_Tool) {
	object := binary.rz_bin_cur_object(tool.bin)
	if object == nil || object.lines == nil || tool.address == NO_VADDR {
		return
	}
	options: binary.Debug_Info_Option
	options.file = true
	options.abspath = true
	line := binary.rz_bin_source_line_addr2text(object.lines, tool.address, options)
	libc.printf("%s\n", line)
	util.free(rawptr(line))
}

// Runs the operations of the options -m, -x and -O, which use stdout directly.
run_bin_operations :: proc "contextless" (tool: ^Bin_Tool, file: ^binary.Bin_File) {
	if tool.actions & binary.BIN_REQ_SRCLINE != 0 {
		print_source_line(tool)
	}
	if tool.actions & binary.BIN_REQ_EXTRACT != 0 {
		if file.xtr_data != nil {
			extract_binaries(tool)
		} else {
			libc.fprintf(
				libc.stderr,
				"Cannot extract bins from '%s'. No supported plugins found!\n",
				tool.bin.file,
			)
		}
	}
	if tool.actions & binary.BIN_REQ_OPERATION != 0 {
		run_operation(tool)
	}
}
