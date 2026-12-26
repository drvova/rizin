// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2014-2016 jfrankowski <jody.frankowski@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Creates, converts and prints files with FLIRT signatures.
package rz_core

import "core:c"
import "core:sys/posix"
import config "rz:config/odin"
import cons "rz:cons/odin"
import sign "rz:sign/odin"
import util "rz:util/odin"

// Mirrors RZ_FLIRT_LIBRARY_NAME_DFL.
@(private = "file")
DEFAULT_LIBRARY_NAME :: "Built with rizin " + util.RZ_VERSION

@(private = "file")
Named_Architecture :: struct {
	name: cstring,
	id:   u8,
}

// The architectures of the format which have a plugin. The first of several
// entries with the same name is used to find the id.
@(rodata, private = "file")
architectures := []Named_Architecture {
	{"x86", 0},
	{"z80", 1},
	{"8051", 3},
	{"6502", 5},
	{"m68k", 7},
	{"java", 8},
	{"m680x", 9},
	{"mips", 12},
	{"arm", 13},
	{"ppc", 15},
	{"sh", 18},
	{"avr", 20},
	{"h8300", 21},
	{"pic", 22},
	{"sparc", 23},
	{"hppa", 25},
	{"tricore", 27},
	// TMS320C55
	{"tms320", 35},
	{"cr16", 52},
	{"v850", 55},
	{"ebc", 57},
	{"msp430", 58},
	{"dalvik", 60},
	{"arc", 63},
	// 16-bit PIC
	{"pic", 69},
	{"riscv", 72},
	{"sysz", 70},
	{"spc700", 67},
	{"xtensa", 71},
}

// The names of the flags are in the order of the bits.
@(rodata, private = "file")
file_types := []cstring {
	"dos:exe:old",
	"dos:com:old",
	"bin",
	"dosdrv",
	"ne",
	"intelhex",
	"moshex",
	"lx",
	"le",
	"nlm",
	"coff",
	"pe",
	"omf",
	"srec",
	"zip",
	"omflib",
	"ar",
	"loader",
	"elf",
	"w32run",
	"aout",
	"pilot",
	"dos:exe",
	"dos:com",
	"aixar",
}

@(rodata, private = "file")
operating_systems := []cstring{"msdos", "win", "os2", "netware", "unix", "other"}

@(rodata, private = "file")
application_types := []cstring {
	"console",
	"graphics",
	"exe",
	"dll",
	"drv",
	"thread:single",
	"thread:multi",
	"16bit",
	"32bit",
	"64bit",
}

@(private = "file")
File_Format :: enum {
	Unknown,
	Sig,
	Pat,
}

@(private = "file")
Open_Mode :: enum {
	Read,
	Write,
}

// Returns FLIRT_ARCH_ANY if the format does not have the architecture.
@(export)
rz_core_flirt_arch_from_name :: proc "c" (name: cstring) -> u8 {
	if !util.precondition(!util.str_is_empty(name)) {
		return sign.FLIRT_ARCH_ANY
	}
	for architecture in architectures {
		if architecture.name == name {
			return architecture.id
		}
	}
	return sign.FLIRT_ARCH_ANY
}

@(export)
rz_core_flirt_arch_from_id :: proc "c" (id: u8) -> cstring {
	for architecture in architectures {
		if architecture.id == id {
			return architecture.name
		}
	}
	return "unknown"
}

// Returns the flags of the names which are separated by commas, all bits if the
// text contains "all". Unknown names are ignored.
@(private = "file")
flags_from_names :: proc "contextless" (text: cstring, names: []cstring) -> (flags: u32) {
	if util.strstr(text, "all") != nil {
		return max(u32)
	}
	tokens := util.rz_str_split_duplist(text, ",", true)
	defer util.rz_list_free(tokens)
	for node := tokens.head; node != nil; node = node.next {
		for name, bit in names {
			if cstring(node.val) == name {
				flags |= 1 << uint(bit)
			}
		}
	}
	return flags
}

@(export)
rz_core_flirt_file_from_option_list :: proc "c" (names: cstring) -> u32 {
	if !util.precondition(!util.str_is_empty(names)) {
		return 0
	}
	return flags_from_names(names, file_types)
}

@(export)
rz_core_flirt_os_from_option_list :: proc "c" (names: cstring) -> u16 {
	if !util.precondition(!util.str_is_empty(names)) {
		return 0
	}
	return u16(flags_from_names(names, operating_systems))
}

@(export)
rz_core_flirt_app_from_option_list :: proc "c" (names: cstring) -> u16 {
	if !util.precondition(!util.str_is_empty(names)) {
		return 0
	}
	return u16(flags_from_names(names, application_types))
}

@(private = "file")
format_of_file :: proc "contextless" (path: cstring) -> (format: File_Format, extension: cstring) {
	extension = util.rz_str_lchr(path, '.')
	if extension == nil {
		return .Unknown, nil
	}
	switch extension {
	case ".sig":
		return .Sig, extension
	case ".pat":
		return .Pat, extension
	}
	return .Unknown, extension
}

@(private = "file")
open_buffer :: proc "contextless" (path: cstring, mode: Open_Mode) -> ^util.Buffer {
	switch mode {
	case .Read:
		return util.rz_buf_new_file(path, transmute(c.int)posix.O_Flags{}, 0)
	case .Write:
		return util.rz_buf_new_file(path, transmute(c.int)posix.O_Flags{.RDWR, .CREAT, .TRUNC}, 0o644)
	}
	return nil
}

// Reports errors to the user.
@(private = "file")
read_signatures :: proc "contextless" (
	path: cstring,
	format: File_Format,
	optimization: sign.Flirt_Optimization,
	info: ^sign.Flirt_Info,
) -> (
	root: ^sign.Flirt_Node,
	ok: bool,
) {
	buffer := open_buffer(path, .Read)
	if buffer == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "FLIRT: cannot open %s (read mode)\n", path)
		return nil, false
	}
	defer util.rz_buf_free(buffer)
	if format == .Pat {
		root = sign.rz_sign_flirt_parse_string_pattern_from_buffer(buffer, optimization, info)
	} else {
		root = sign.rz_sign_flirt_parse_compressed_pattern_from_buffer(buffer, sign.FLIRT_ARCH_ANY, info)
	}
	if root == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"FLIRT: we encountered an error while parsing the file. Sorry.\n",
		)
		return nil, false
	}
	return root, true
}

// Returns false if the configured architecture is not supported by the format.
@(private = "file")
header_from_config :: proc "contextless" (
	settings: ^config.Config,
) -> (
	options: sign.Flirt_Compressed_Options,
	ok: bool,
) {
	options = {
		version = u8(config.rz_config_get_i(settings, "flirt.sig.version")),
		app     = max(u16),
		deflate = config.rz_config_get_b(settings, "flirt.sig.deflate"),
		libname = config.rz_config_get(settings, "flirt.sig.library"),
	}
	name := config.rz_config_get(settings, "asm.arch")
	options.arch = rz_core_flirt_arch_from_name(name)
	if util.str_is_empty(options.libname) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"config 'flirt.sig.library' is empty. using default value '" + DEFAULT_LIBRARY_NAME + "'\n",
		)
		options.libname = DEFAULT_LIBRARY_NAME
	}
	if options.arch >= sign.FLIRT_ARCH_ANY {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"FLIRT: architecture '%s' is not supported as .sig file, we suggest to use the .pat format.\n",
			name,
		)
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"FLIRT: we suggest to open an issue to discuss with the rizin team about it.\n",
		)
		return options, false
	}
	options.file = rz_core_flirt_file_from_option_list(config.rz_config_get(settings, "flirt.sig.file"))
	options.os = rz_core_flirt_os_from_option_list(config.rz_config_get(settings, "flirt.sig.os"))
	return options, true
}

@(private = "file")
optimization_from_config :: proc "contextless" (
	settings: ^config.Config,
) -> (
	optimization: sign.Flirt_Optimization,
	ok: bool,
) {
	value := config.rz_config_get_i(settings, "flirt.node.optimize")
	if value > u64(max(sign.Flirt_Optimization)) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"config 'flirt.node.optimize' is set to an invalid value.\n",
		)
		return .None, false
	}
	return sign.Flirt_Optimization(value), true
}

@(export)
rz_core_flirt_create_file :: proc "c" (core: ^Core, path: cstring, written_nodes: ^u32) -> c.bool {
	if !util.precondition(core != nil && !util.str_is_empty(path)) {
		return false
	}
	format, extension := format_of_file(path)
	if format == .Unknown {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"missing or unknown extension '%s'. supported only .pat and .sig\n",
			extension,
		)
		return false
	}
	optimization := optimization_from_config(core.config) or_return
	ignore_unknown := config.rz_config_get_b(core.config, "flirt.ignore.unknown")
	root := sign.rz_sign_flirt_node_new((^sign.Analysis)(core.analysis), optimization, ignore_unknown)
	if root == nil {
		return false
	}
	defer sign.rz_sign_flirt_node_free(root)
	buffer := open_buffer(path, .Write)
	if buffer == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "cannot create file '%s'\n", path)
		return false
	}
	defer util.rz_buf_free(buffer)
	written: c.bool
	if format == .Pat {
		written = sign.rz_sign_flirt_write_string_pattern_to_buffer(root, buffer)
	} else {
		options := header_from_config(core.config) or_return
		written = sign.rz_sign_flirt_write_compressed_pattern_to_buffer(root, buffer, &options)
	}
	if written_nodes != nil {
		written_nodes^ = sign.rz_sign_flirt_node_count_nodes(root)
	}
	return written
}

@(export)
rz_core_flirt_convert_file :: proc "c" (core: ^Core, input, output: cstring) -> c.bool {
	if !util.precondition(core != nil && !util.str_is_empty(input) && !util.str_is_empty(output)) {
		return false
	}
	input_format, input_extension := format_of_file(input)
	if input_format == .Unknown {
		util.rz_log(#procedure, #file, #line, .Error, nil, "FLIRT: unknown input extension '%s'\n", input_extension)
		return false
	}
	output_format, output_extension := format_of_file(output)
	if output_format == .Unknown {
		util.rz_log(#procedure, #file, #line, .Error, nil, "FLIRT: unknown output extension '%s'\n", output_extension)
		return false
	}
	if input_format == output_format {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"FLIRT: cannot convert '%s' to '%s' because the format is the same\n",
			input,
			output,
		)
		return false
	}
	optimization := optimization_from_config(core.config) or_return
	root := read_signatures(input, input_format, optimization, nil) or_return
	defer sign.rz_sign_flirt_node_free(root)
	buffer := open_buffer(output, .Write)
	if buffer == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "FLIRT: cannot open %s (write mode)\n", output)
		return false
	}
	defer util.rz_buf_free(buffer)
	if output_format == .Pat {
		return sign.rz_sign_flirt_write_string_pattern_to_buffer(root, buffer)
	}
	options := header_from_config(core.config) or_return
	return sign.rz_sign_flirt_write_compressed_pattern_to_buffer(root, buffer, &options)
}

@(private = "file")
print_public_functions :: proc "contextless" (console: ^cons.Cons, functions: ^util.List) {
	if functions == nil {
		return
	}
	for node := functions.head; node != nil; node = node.next {
		function := (^sign.Flirt_Function)(node.val)
		if function.is_local || function.is_collision {
			cons.rz_cons_printf(
				console,
				"(%s%s)",
				cstring("l") if function.is_local else cstring(""),
				cstring("!") if function.is_collision else cstring(""),
			)
		}
		cons.rz_cons_printf(console, "%04X:%s", function.offset, cstring(&function.name[0]))
		if node.next != nil {
			cons.rz_cons_printf(console, " ")
		}
	}
}

@(private = "file")
print_referenced_functions :: proc "contextless" (console: ^cons.Cons, functions: ^util.List) {
	if functions == nil {
		return
	}
	cons.rz_cons_printf(console, " (REF ")
	for node := functions.head; node != nil; node = node.next {
		function := (^sign.Flirt_Function)(node.val)
		cons.rz_cons_printf(console, "%04X: %s", function.offset, cstring(&function.name[0]))
		if node.next != nil {
			cons.rz_cons_printf(console, " ")
		}
	}
	cons.rz_cons_printf(console, ")")
}

@(private = "file")
print_module :: proc "contextless" (console: ^cons.Cons, module: ^sign.Flirt_Module) {
	cons.rz_cons_printf(console, "%02X %04X %04X ", module.crc_length, module.crc16, module.length)
	print_public_functions(console, module.public_functions)
	if module.tail_bytes != nil {
		for node := module.tail_bytes.head; node != nil; node = node.next {
			tail_byte := (^sign.Flirt_Tail_Byte)(node.val)
			cons.rz_cons_printf(console, " (%04X: %02X)", c.int(tail_byte.offset), c.int(tail_byte.value))
		}
	}
	print_referenced_functions(console, module.referenced_functions)
	cons.rz_cons_printf(console, "\n")
}

@(private = "file")
print_indentation :: proc "contextless" (console: ^cons.Cons, indentation: int) {
	cons.rz_cons_printf(console, "%*s", c.int(indentation), cstring(""))
}

@(private = "file")
print_pattern :: proc "contextless" (console: ^cons.Cons, node: ^sign.Flirt_Node) {
	for i in 0 ..< node.length {
		if node.pattern_mask[i] != 0 {
			cons.rz_cons_printf(console, "%02X", c.int(node.pattern_bytes[i]))
		} else {
			cons.rz_cons_printf(console, "..")
		}
	}
	cons.rz_cons_printf(console, ":\n")
}

// The output is similar to the one of dumpsig. The root node has no pattern.
@(private = "file")
print_signature_node :: proc "contextless" (console: ^cons.Cons, node: ^sign.Flirt_Node, indentation: int) {
	if node.pattern_bytes != nil {
		print_indentation(console, indentation)
		print_pattern(console, node)
	}
	if node.child_list != nil {
		for child := node.child_list.head; child != nil; child = child.next {
			print_signature_node(console, (^sign.Flirt_Node)(child.val), indentation + 1)
		}
	} else if node.module_list != nil {
		index: c.int
		for module := node.module_list.head; module != nil; module = module.next {
			print_indentation(console, indentation + 1)
			cons.rz_cons_printf(console, "%d. ", index)
			print_module(console, (^sign.Flirt_Module)(module.val))
			index += 1
		}
	}
}

@(private = "file")
print_header :: proc "contextless" (console: ^cons.Cons, info: ^sign.Flirt_Info) {
	switch info.type {
	case .Sig:
		header := &info.u.sig
		cons.rz_cons_printf(console, "SIG format\n")
		cons.rz_cons_printf(console, "Signature:    %s, %u modules\n", text_or_empty(header.name), header.n_modules)
		cons.rz_cons_printf(console, "Version:      %u\n", c.uint(header.version))
		cons.rz_cons_printf(
			console,
			"Architecture: %u (%s)\n",
			c.uint(header.architecture),
			rz_core_flirt_arch_from_id(header.architecture),
		)
	case .Pat:
		cons.rz_cons_printf(console, "PAT format\n")
		cons.rz_cons_printf(console, "Signature:    %u modules\n", info.u.pat.n_modules)
	case .Unknown:
		util.warn_if_reached()
	}
}

@(export)
rz_core_flirt_dump_file :: proc "c" (core: ^Core, path: cstring) -> c.bool {
	if !util.precondition(!util.str_is_empty(path)) {
		return false
	}
	format, extension := format_of_file(path)
	if format == .Unknown {
		util.rz_log(#procedure, #file, #line, .Error, nil, "FLIRT: unknown extension '%s'\n", extension)
		return false
	}
	info: sign.Flirt_Info
	root := read_signatures(path, format, .Normal, &info) or_return
	defer sign.rz_sign_flirt_node_free(root)
	defer sign.rz_sign_flirt_info_fini(&info)
	print_header(core.cons, &info)
	print_signature_node(core.cons, root, -1)
	return true
}
