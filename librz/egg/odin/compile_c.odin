// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_egg

import "core:c"
import "core:c/libc"
import "core:sys/posix"
import binary "rz:bin/odin"
import util "rz:util/odin"

// Compiles C to position independent machine code with the tools of the system.

Compiler_Config :: struct {
	// <os>-<arch>-<bits>
	triplet:      cstring,
	// Command that replaces the compiler of the system, or nil.
	compiler:     cstring,
	cflags:       cstring,
	ldflags:      cstring,
	// Name of the section with the machine code.
	text_section: cstring,
	// Start of the assembly.
	header:       cstring,
}

// The commands and options are allocated.
@(private = "file")
Compiler :: struct {
	config:   ^Compiler_Config,
	// Starts of shell commands. objcopy may be nil.
	compiler: cstring,
	objcopy:  cstring,
	cflags:   cstring,
	ldflags:  cstring,
}

@(rodata, private = "file")
configs := [?]Compiler_Config {
	{
		triplet      = "ios-arm-32",
		compiler     = "xcrun --sdk iphoneos gcc -arch armv7 -miphoneos-version-min=0.0",
		cflags       = "-shared -c -pie -fomit-frame-pointer -fno-zero-initialized-in-bss",
		ldflags      = "-shared -c -pie",
		text_section = "0.__TEXT.__text",
		header       = "\n.text\nb _main\n",
	},
	{
		triplet      = "ios-arm-64",
		compiler     = "xcrun --sdk iphoneos gcc -arch arm64 -miphoneos-version-min=0.0",
		cflags       = "-shared -c -pie -fomit-frame-pointer -fno-zero-initialized-in-bss",
		ldflags      = "-shared -c -pie",
		text_section = "0.__TEXT.__text",
		header       = "\n.text\nb _main\n",
	},
	{
		triplet      = "darwin-arm-64",
		cflags       = "-O1 -fomit-frame-pointer -fno-zero-initialized-in-bss",
		ldflags      = "-shared -c -pie",
		text_section = "0..__text",
		header       = "\n.text\nb _main\n",
	},
	{
		triplet      = "darwin-x86-32",
		cflags       = "-arch i386 -fomit-frame-pointer -fno-zero-initialized-in-bss",
		ldflags      = "-arch i386 -shared -c -pie",
		text_section = "0..__text",
		header       = "\n.text\njmp _main\n",
	},
	{
		triplet      = "darwin-x86-64",
		cflags       = "-arch x86_64 -fomit-frame-pointer -fno-zero-initialized-in-bss",
		ldflags      = "-arch x86_64 -shared -c -pie",
		text_section = "0..__text",
		header       = "\n.text\njmp _main\n",
	},
	{
		triplet      = "linux-arm-32",
		cflags       = "-pie -fpic -nostartfiles -z execstack -fomit-frame-pointer -finline-functions -fno-zero-initialized-in-bss",
		ldflags      = "-pie -fpic -nostartfiles",
		text_section = ".text",
		header       = "\n.section .text\n.globl  main\nb main\n",
	},
	{
		triplet      = "linux-arm-64",
		cflags       = "-pie -fpic -nostartfiles -z execstack -fomit-frame-pointer -finline-functions -fno-zero-initialized-in-bss",
		ldflags      = "-pie -fpic -nostartfiles",
		text_section = ".text",
		header       = "\n.section .text\n.globl  main\nb main\n",
	},
	{
		triplet      = "linux-x86-32",
		cflags       = "-pie -fpic -m32 -z execstack -fomit-frame-pointer -finline-functions -fno-zero-initialized-in-bss",
		ldflags      = "-pie -fpic -m32",
		text_section = ".text",
		header       = "\n.section .text\n.globl  main\njmp main\n",
	},
	{
		triplet      = "linux-x86-64",
		cflags       = "-pie -fpic -m64 -z execstack -fomit-frame-pointer -finline-functions -fno-zero-initialized-in-bss",
		ldflags      = "-pie -fpic -m64",
		text_section = ".text",
		header       = "\n.section .text\n.globl  main\njmp main\n",
	},
}

@(rodata, private = "file")
compiler_names := [?]cstring{"llvm-gcc", "clang", "gcc"}

@(rodata, private = "file")
objcopy_names := [?]cstring{"objcopy", "gobjcopy"}

// Lines with one of these words are removed from the assembly.
@(rodata, private = "file")
removed_words := [?]string{".cstring", "size", "___main", "section", "__alloca", "zero", "cfi"}

@(private = "file")
or_empty :: proc "contextless" (text: cstring) -> cstring {
	return text if text != nil else ""
}

// Returns the path quoted for the shell, and such that no program takes it for an
// option or a response file.
@(private = "file")
quote_path :: proc "contextless" (path: cstring) -> cstring {
	escaped := util.rz_str_escape_sh(path)
	if escaped == nil {
		return nil
	}
	defer util.free(escaped)
	first := ([^]u8)(path)[0]
	prefix: cstring = "./" if first == '-' || first == '@' else ""
	return util.rz_str_newf("\"%s%s\"", prefix, escaped)
}

// Returns the start of a shell command, or nil. The environment variable has
// priority. It is the path of the program, or the program and its arguments.
@(private = "file")
find_program :: proc "contextless" (variable: cstring, names: []cstring) -> cstring {
	value := util.rz_sys_getenv(variable)
	if !util.str_is_empty(cstring(value)) {
		if util.rz_file_exists(cstring(value)) {
			defer util.free(value)
			return quote_path(cstring(value))
		}
		util.rz_str_sanitize(value)
		return cstring(value)
	}
	util.free(value)

	for name in names {
		path := util.rz_file_path(name)
		defer util.free(path)
		// The name itself means that it is not in PATH.
		if path != nil && util.strcmp(cstring(path), name) != 0 {
			return quote_path(cstring(path))
		}
	}
	return nil
}

@(private = "file")
find_compiler :: proc "contextless" (config: ^Compiler_Config) -> cstring {
	if config.compiler != nil {
		return util.rz_str_dup(config.compiler)
	}
	found := find_program("CC", compiler_names[:])
	if found == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"egg: Couldn't find a compiler! Please, set the 'CC' environment variable.\n",
		)
	}
	return found
}

@(private = "file")
find_objcopy :: proc "contextless" () -> cstring {
	found := find_program("OBJCOPY", objcopy_names[:])
	if found == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"egg: Couldn't find a objcopy! You can set the 'OBJCOPY' environment variable.\n",
		)
	}
	return found
}

// Returns the path of the header with the system calls.
@(private = "file")
find_sflib :: proc "contextless" (system_path: ^util.Path, triplet: cstring) -> cstring {
	value := util.rz_sys_getenv("SFLIBPATH")
	if !util.str_is_empty(cstring(value)) {
		return cstring(value)
	}
	util.free(value)
	directory := util.rz_path_incdir(system_path)
	defer util.free(directory)
	return util.rz_str_newf("%s/sflib/%s/sflib.h", directory, triplet)
}

@(private = "file")
new_cflags :: proc "contextless" (config: ^Compiler_Config, system_path: ^util.Path) -> cstring {
	sflib := find_sflib(system_path, config.triplet)
	defer util.free(rawptr(sflib))
	quoted := quote_path(or_empty(sflib))
	defer util.free(rawptr(quoted))
	value := util.rz_sys_getenv("CFLAGS")
	defer util.free(value)
	return util.rz_str_newf(
		"%s %s -fno-stack-protector -nostdinc -fPIC -fPIE -include %s -S",
		or_empty(cstring(value)),
		config.cflags,
		or_empty(quoted),
	)
}

@(private = "file")
new_ldflags :: proc "contextless" (config: ^Compiler_Config) -> cstring {
	value := util.rz_sys_getenv("LDFLAGS")
	defer util.free(value)
	return util.rz_str_newf(
		"%s %s -fno-stack-protector -nostdlib -fPIC -fPIE",
		or_empty(cstring(value)),
		config.ldflags,
	)
}

@(private = "file")
find_config :: proc "contextless" (os, arch: cstring, bits: c.int) -> ^Compiler_Config {
	triplet := util.rz_str_newf("%s-%s-%d", os, arch, bits)
	if triplet == nil {
		return nil
	}
	defer util.free(rawptr(triplet))
	for &config in configs {
		if util.strcmp(config.triplet, triplet) == 0 {
			return &config
		}
	}
	return nil
}

@(private = "file")
compiler_init :: proc "contextless" (os, arch: cstring, bits: c.int, system_path: ^util.Path) -> (compiler: Compiler, ok: bool) {
	compiler.config = find_config(os, arch, bits)
	if compiler.config == nil {
		return
	}
	compiler.objcopy = find_objcopy()
	compiler.compiler = find_compiler(compiler.config)
	compiler.cflags = new_cflags(compiler.config, system_path)
	compiler.ldflags = new_ldflags(compiler.config)
	ok = compiler.compiler != nil && compiler.cflags != nil && compiler.ldflags != nil
	return
}

@(private = "file")
compiler_fini :: proc "contextless" (compiler: Compiler) {
	util.free(rawptr(compiler.objcopy))
	util.free(rawptr(compiler.compiler))
	util.free(rawptr(compiler.cflags))
	util.free(rawptr(compiler.ldflags))
}

// Runs `<program> <options> "<input>" <output_option> "<output>"` in the shell.
@(private = "file")
run_program :: proc "contextless" (program, options, input, output_option, output: cstring) -> bool {
	quoted_input := quote_path(input)
	defer util.free(rawptr(quoted_input))
	quoted_output := quote_path(output)
	defer util.free(rawptr(quoted_output))
	if quoted_input == nil || quoted_output == nil {
		return false
	}
	command := util.rz_str_newf("%s %s %s %s %s", program, options, quoted_input, output_option, quoted_output)
	if command == nil {
		return false
	}
	defer util.free(rawptr(command))
	util.rz_log(#procedure, #file, #line, .Info, nil, "egg: executing command: %s\n", command)
	return libc.system(command) == 0
}

@(private = "file")
contains :: proc "contextless" (line: []u8, word: string) -> bool {
	return util.rz_mem_mem(raw_data(line), c.int(len(line)), raw_data(word), c.int(len(word))) != nil
}

// Replaces the lines which are not usable without a linker by spaces.
@(private = "file")
remove_lines :: proc "contextless" (assembly: []u8) {
	rest := assembly
	for len(rest) > 0 {
		length := 0
		for length < len(rest) && rest[length] != '\n' {
			length += 1
		}
		line := rest[:length]
		for word in removed_words {
			if contains(line, word) {
				for &character in line {
					character = ' '
				}
				break
			}
		}
		rest = rest[min(length + 1, len(rest)):]
	}
}

// Appends the output of the compiler to the header in the assembly file.
@(private = "file")
append_assembly :: proc "contextless" (compiled_path, assembly_path: cstring) -> bool {
	text := util.rz_file_slurp(compiled_path, nil)
	if text == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "egg: Could not open '%s'.\n", compiled_path)
		return false
	}
	// The new words are shorter, so this does not fail.
	text = util.rz_str_replace(text, "rdata", "text", 0)
	text = util.rz_str_replace(text, "rodata", "text", 0)
	text = util.rz_str_replace(text, "get_pc_thunk.bx", "__getesp__", 1)
	defer util.free(text)
	length := int(util.strlen(cstring(text)))
	remove_lines(text[:length])
	if !util.rz_file_dump(assembly_path, text, c.int(length), true) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "egg: Error while opening %s\n", assembly_path)
		return false
	}
	return true
}

// Writes the bytes of the section with the machine code. Returns false if it is
// missing, empty or cut short by the end of the file.
@(private = "file")
dump_section :: proc "contextless" (section_name, object_path, output_path: cstring) -> bool {
	bin := binary.rz_bin_new()
	defer binary.rz_bin_free(bin)
	buffer := util.rz_buf_new_slurp(object_path)
	defer util.rz_buf_free(buffer)
	if bin == nil || buffer == nil {
		return false
	}
	// rz_bin_open_buf() does not keep the address.
	options: binary.Bin_Options
	binary.rz_bin_options_init((^binary.Bin_Options)(rawptr(&options)), -1, 0, 0, false)
	options.filename = object_path
	file := binary.rz_bin_open_buf(bin, buffer, (^binary.Bin_Options)(rawptr(&options)))
	if file == nil {
		return false
	}
	sections := binary.rz_bin_object_get_sections_all(file.o)
	if sections == nil {
		return false
	}
	for element in util.pointers(sections) {
		section := (^binary.Bin_Section)(element)
		if section.name == nil || util.strcmp(section.name, section_name) != 0 {
			continue
		}
		// It ends with the file.
		text := util.rz_buf_new_slice(file.buf, section.paddr, section.size)
		if text == nil {
			return false
		}
		defer util.rz_buf_free(text)
		return section.size != 0 && util.rz_buf_size(text) == section.size && bool(util.rz_buf_dump(text, output_path))
	}
	return false
}

@(private = "file")
extract_code :: proc "contextless" (compiler: Compiler, object_path, output_path: cstring) -> bool {
	if dump_section(compiler.config.text_section, object_path, output_path) {
		return true
	}
	if util.str_is_empty(compiler.objcopy) {
		return false
	}
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Warn,
		nil,
		"egg: cannot dump the '%s' section of %s, using objcopy instead.\n",
		compiler.config.text_section,
		object_path,
	)
	return run_program(compiler.objcopy, "-j .text -O binary", object_path, "", output_path)
}

// Creates a new directory in which only the current user can create files.
@(private = "file")
new_temporary_directory :: proc "contextless" () -> cstring {
	ATTEMPTS :: 16
	for _ in 0 ..< ATTEMPTS {
		directory := cstring(util.rz_file_temp("rz_egg"))
		// Fails if anything with this name exists, also a link.
		if directory == nil || util.rz_sys_mkdir(directory) {
			return directory
		}
		is_used := util.rz_file_exists(directory)
		util.free(rawptr(directory))
		if !is_used {
			return nil
		}
	}
	return nil
}

@(private = "file")
Intermediate :: enum {
	Compiled,
	Assembly,
	Object,
	Code,
}

@(rodata, private = "file")
intermediate_names := [Intermediate]cstring {
	.Compiled = "egg.tmp",
	.Assembly = "egg.s",
	.Object   = "egg.o",
	.Code     = "egg.text",
}

@(private = "file")
run_steps :: proc "contextless" (compiler: Compiler, source_path, output_path: cstring, paths: [Intermediate]cstring) -> bool {
	fail :: #force_no_inline proc "contextless" (format, path: cstring, second: cstring = nil) -> bool {
		util.rz_log("rz_egg_compile_c_source", #file, #line, .Error, nil, format, path, second)
		return false
	}
	header := compiler.config.header
	if !util.rz_file_dump(paths[.Assembly], ([^]u8)(header), c.int(util.strlen(header)), false) {
		return fail("egg: Error while opening %s\n", paths[.Assembly])
	}
	if !run_program(compiler.compiler, compiler.cflags, source_path, "-o", paths[.Compiled]) {
		return fail("egg: failed to compile source file: %s\n", source_path)
	}
	if !append_assembly(paths[.Compiled], paths[.Assembly]) {
		return fail("egg: failed to append '%s' to %s\n", paths[.Compiled], paths[.Assembly])
	}
	if !run_program(compiler.compiler, compiler.ldflags, paths[.Assembly], "-o", paths[.Object]) {
		return fail("egg: failed to compile to object file: %s\n", paths[.Assembly])
	}
	if !extract_code(compiler, paths[.Object], paths[.Code]) || !util.rz_file_copy(paths[.Code], output_path) {
		return fail("egg: failed to link object: %s\n", paths[.Object])
	}
	return true
}

// Writes the machine code of the source to the new file at output_path. Creates
// its other files in directory.
@(private = "file")
compile :: proc "contextless" (compiler: Compiler, source_path, directory, output_path: cstring) -> (ok: bool) {
	paths: [Intermediate]cstring
	is_complete := true
	for name, file in intermediate_names {
		paths[file] = cstring(util.rz_file_path_join(directory, name))
		is_complete &&= paths[file] != nil
	}
	if is_complete {
		ok = run_steps(compiler, source_path, output_path, paths)
	} else {
		util.rz_log(#procedure, #file, #line, .Error, nil, "egg: failed to allocate memory\n")
	}
	for path in paths {
		util.rz_file_rm(path)
		util.free(rawptr(path))
	}
	return
}

// Returns the path of a new temporary file with the raw bytes of the machine code,
// which the caller has to remove, or nil on failure. No file is created next to
// the source.
@(export)
rz_egg_compile_c_source :: proc "c" (
	source_path, arch, os: cstring,
	bits: c.int,
	system_path: ^util.Path,
) -> cstring {
	if !util.precondition(system_path != nil && source_path != nil && arch != nil && os != nil) {
		return nil
	}
	compiler, is_ready := compiler_init(os, arch, bits, system_path)
	defer compiler_fini(compiler)
	if !is_ready {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"egg: failed to initialize C environment for '%s-%s-%d'\n",
			os,
			arch,
			bits,
		)
		return nil
	}

	directory := new_temporary_directory()
	defer {
		util.rz_file_rm(directory)
		util.free(rawptr(directory))
	}
	output_path: [^]u8
	fd: c.int = -1
	if directory != nil {
		fd = util.rz_file_mkstemp("egg", (^[^]u8)(rawptr(&output_path)))
	}
	if fd < 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "egg: failed to create the temporary files\n")
		return nil
	}
	posix.close(posix.FD(fd))
	if !compile(compiler, source_path, directory, cstring(output_path)) {
		util.rz_file_rm(cstring(output_path))
		util.free(output_path)
		return nil
	}
	return cstring(output_path)
}
