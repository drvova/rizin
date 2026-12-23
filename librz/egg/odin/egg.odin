// SPDX-FileCopyrightText: 2011-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_egg

import "base:intrinsics"
import "core:c"
import syscall "rz:syscall/odin"
import util "rz:util/odin"

// The table in egg_plugins.c, declared as its first element.
@(private = "file")
foreign _ {
	rz_egg_static_plugins: ^Plugin
	rz_egg_static_plugins_count: c.size_t
}

// The emitters and the compiler of the language.
@(private = "file", default_calling_convention = "c")
foreign _ {
	emit_arm: Emit
	emit_trace: Emit
	emit_x64: Emit
	emit_x86: Emit

	rz_egg_lang_free :: proc(egg: ^Egg) ---
	rz_egg_lang_include_init :: proc(egg: ^Egg) ---
	rz_egg_lang_init :: proc(egg: ^Egg) ---
	rz_egg_lang_parsechar :: proc(egg: ^Egg, character: i8) -> c.int ---
}

// Selects an assembler for an emitter of the caller's choice, see rz_egg_assemble_asm().
Assembler_Choice :: struct {
	arch:      cstring,
	assembler: cstring,
}

@(export)
rz_egg_os_as_string :: proc "c" (os: c.int) -> cstring {
	switch u32(os) {
	case OS_OSX:
		return "osx"
	case OS_DARWIN:
		return "darwin"
	case OS_WATCHOS:
		return "watchos"
	case OS_IOS:
		return "ios"
	case OS_MACOS:
		return "macos"
	case OS_W32:
		return "win32"
	case OS_WINDOWS:
		return "windows"
	case OS_BEOS:
		return "beos"
	case OS_FREEBSD:
		return "freebsd"
	}
	return "linux"
}

@(private = "file")
init_emitter :: proc "contextless" (egg: ^Egg) {
	if egg.remit != nil && egg.remit.init != nil {
		egg.remit.init(egg, &egg.emit_context)
	}
}

@(private = "file")
fini_emitter :: proc "contextless" (egg: ^Egg) {
	if egg.remit != nil && egg.remit.fini != nil {
		egg.remit.fini(egg, egg.emit_context)
	}
}

@(private = "file")
new_buffers :: proc "contextless" (egg: ^Egg) -> bool {
	egg.src = util.rz_buf_new_with_bytes(nil, 0)
	egg.buf = util.rz_buf_new_with_bytes(nil, 0)
	egg.bin = util.rz_buf_new_with_bytes(nil, 0)
	return egg.src != nil && egg.buf != nil && egg.bin != nil
}

@(private = "file")
free_buffers :: proc "contextless" (egg: ^Egg) {
	util.rz_buf_free(egg.src)
	util.rz_buf_free(egg.buf)
	util.rz_buf_free(egg.bin)
}

@(private = "file")
fill :: proc "contextless" (egg: ^Egg) -> bool {
	new_buffers(egg) or_return
	egg.remit = &emit_x86
	init_emitter(egg)
	egg.syscall = syscall.rz_syscall_new()
	egg.rasm = rz_asm_new()
	egg.db = util.sdb_new(nil, nil, 0)
	egg.patches = util.rz_list_newf(free_patch)
	egg.plugins = util.ht_sp_new(.Duplicate, nil, nil)
	if egg.syscall == nil || egg.rasm == nil || egg.db == nil || egg.patches == nil || egg.plugins == nil {
		return false
	}
	for plugin in ([^]^Plugin)(&rz_egg_static_plugins)[:rz_egg_static_plugins_count] {
		rz_egg_plugin_add(egg, plugin)
	}
	egg.sys_path = util.rz_path_new()
	return true
}

@(export)
rz_egg_new :: proc "c" () -> ^Egg {
	egg := (^Egg)(util.calloc(1, size_of(Egg)))
	if egg != nil && !fill(egg) {
		rz_egg_free(egg)
		return nil
	}
	return egg
}

@(export)
rz_egg_free :: proc "c" (egg: ^Egg) {
	if egg == nil {
		return
	}
	fini_emitter(egg)
	util.rz_path_free(egg.sys_path)
	free_buffers(egg)
	rz_asm_free(egg.rasm)
	syscall.rz_syscall_free(egg.syscall)
	util.sdb_free(egg.db)
	util.ht_sp_free(egg.plugins)
	util.rz_list_free(egg.patches)
	rz_egg_lang_free(egg)
	util.free(egg)
}

// The plugin must exist as long as the egg.
@(export)
rz_egg_plugin_add :: proc "c" (egg: ^Egg, plugin: ^Plugin) -> c.bool {
	if !util.precondition(egg != nil && plugin != nil && plugin.name != nil) {
		return false
	}
	if !util.ht_sp_insert(egg.plugins, plugin.name, plugin) {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "Plugin '%s' was already added.\n", plugin.name)
	}
	return true
}

@(export)
rz_egg_plugin_del :: proc "c" (egg: ^Egg, plugin: ^Plugin) -> c.bool {
	if !util.precondition(egg != nil && plugin != nil) {
		return false
	}
	return util.ht_sp_delete(egg.plugins, plugin.name)
}

// Removes the source, the code and the patches, but not the options.
@(export)
rz_egg_reset :: proc "c" (egg: ^Egg) {
	rz_egg_lang_free(egg)
	egg.context_ = 0
	rz_egg_lang_include_init(egg)
	free_buffers(egg)
	new_buffers(egg)
	util.rz_list_purge(egg.patches)
}

// Selects the emitter for an architecture. Returns false if it is not known. An
// unsupported number of bits only leaves the egg without an emitter.
@(export)
rz_egg_setup :: proc "c" (egg: ^Egg, arch: cstring, bits, endian: c.int, os: cstring) -> c.bool {
	fini_emitter(egg)
	egg.remit = nil
	egg.os = u32(util.rz_str_djb2_hash(os)) if os != nil else OS_DEFAULT

	is_supported := bits == 32 || bits == 64
	switch string(arch) {
	case "x86":
		egg.arch = ARCH_X86
		if is_supported {
			egg.remit = &emit_x86 if bits == 32 else &emit_x64
		}
	case "arm":
		egg.arch = ARCH_ARM
		is_supported ||= bits == 16
		if is_supported {
			egg.remit = &emit_arm
			egg.endian = endian
		}
	case "mips":
		egg.arch = ARCH_MIPS
		is_supported ||= bits == 16
		if is_supported {
			egg.endian = endian
		}
	case "trace":
		egg.remit = &emit_trace
		egg.bits = bits
		egg.endian = endian
		is_supported = false
	case:
		return false
	}
	if is_supported {
		syscall.rz_syscall_setup(egg.syscall, egg.sys_path, arch, bits, nil, os)
		egg.bits = bits
	}
	init_emitter(egg)
	return true
}

@(export)
rz_egg_option_set :: proc "c" (egg: ^Egg, key, value: cstring) {
	util.sdb_set(egg.db, key, value)
}

// Returns a new string, or nil if the option is not set.
@(export)
rz_egg_option_get :: proc "c" (egg: ^Egg, key: cstring) -> cstring {
	return util.sdb_get(egg.db, key)
}

// The egg keeps the ownership of the buffer.
@(export)
rz_egg_get_bin :: proc "c" (egg: ^Egg) -> ^util.Buffer {
	return egg.bin
}

@(export)
rz_egg_get_source :: proc "c" (egg: ^Egg) -> cstring {
	return cstring(util.rz_buf_to_string(egg.src))
}

@(export)
rz_egg_get_assembly :: proc "c" (egg: ^Egg) -> cstring {
	return cstring(util.rz_buf_to_string(egg.buf))
}

@(export)
rz_egg_to_string :: proc "c" (egg: ^Egg) -> cstring {
	return rz_egg_get_assembly(egg)
}

@(private = "file")
append_text :: proc "contextless" (buffer: ^util.Buffer, text: cstring) {
	util.rz_buf_append_bytes(buffer, ([^]u8)(text), u64(util.strlen(text)))
}

@(export)
rz_egg_append :: proc "c" (egg: ^Egg, source: cstring) {
	append_text(egg.src, source)
}

// Appends to the assembly.
@(export)
rz_egg_printf :: proc "c" (egg: ^Egg, format: cstring, #c_vararg args: ..any) {
	// The callees do not keep the address.
	text: util.String_Buffer
	buffer := (^util.String_Buffer)(rawptr(&text))
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	if util.rz_strbuf_vappendf(buffer, format, util.va_list_argument(&arguments)) {
		util.rz_buf_append_bytes(egg.buf, util.rz_strbuf_get(buffer), u64(text.length))
	}
	intrinsics.c_va_end(&arguments)
	util.rz_strbuf_fini(buffer)
}

@(export)
rz_egg_label :: proc "c" (egg: ^Egg, name: cstring) {
	rz_egg_printf(egg, "%s:\n", name)
}

// Lets the emitter create the code of a system call. Does nothing if there is no
// emitter.
@(export)
rz_egg_syscall :: proc "c" (egg: ^Egg, name: cstring, #c_vararg _: ..any) {
	number: c.int
	if egg.remit == nil || !syscall.rz_syscall_get_num(egg.syscall, name, (^c.int)(rawptr(&number))) {
		return
	}
	item := syscall.rz_syscall_get(egg.syscall, number, -1)
	if item == nil {
		return
	}
	util.free(rawptr(egg.remit.syscall(egg, item.num)))
	syscall.rz_syscall_item_free(item)
}

@(export)
rz_egg_load :: proc "c" (egg: ^Egg, code: cstring, format: c.int) {
	if util.precondition(code != nil) {
		append_text(egg.buf if format == 'a' else egg.src, code)
	}
}

// Adds a file with raw bytes ('r'), assembly ('a') or source. Returns 0 if it
// can't be read.
@(export)
rz_egg_include :: proc "c" (egg: ^Egg, path: cstring, format: c.int) -> c.int {
	size: c.size_t
	data := util.rz_file_slurp(path, (^c.size_t)(rawptr(&size)))
	if data == nil {
		return 0
	}
	defer util.free(data)
	switch format {
	case 'r':
		rz_egg_raw(egg, data, c.int(size))
	case 'a':
		util.rz_buf_append_bytes(egg.buf, data, u64(size))
	case:
		util.rz_buf_append_bytes(egg.src, data, u64(size))
	}
	return 1
}

@(private = "file")
load_c_source :: proc "contextless" (egg: ^Egg, path: cstring) -> bool {
	arch := util.rz_sys_arch_str(egg.arch)
	os := rz_egg_os_as_string(c.int(egg.os))
	code_path := rz_egg_compile_c_source(path, arch, os, egg.bits, egg.sys_path)
	if code_path == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "egg: failure while parsing '%s'\n", path)
		return false
	}
	defer util.free(rawptr(code_path))
	size: c.size_t
	code := util.rz_file_slurp(code_path, (^c.size_t)(rawptr(&size)))
	defer util.free(code)
	if code != nil && size > 0 {
		rz_egg_raw(egg, code, c.int(size))
	} else {
		util.rz_log(#procedure, #file, #line, .Error, nil, "egg: error loading '%s'\n", code_path)
	}
	util.rz_file_rm(code_path)
	return true
}

// Resets the egg and loads a file. The end of its name selects C, assembly or
// the language of rz_egg.
@(export)
rz_egg_load_file :: proc "c" (egg: ^Egg, path: cstring) -> c.bool {
	if !util.precondition(path != nil) {
		return false
	}
	rz_egg_reset(egg)
	if util.rz_str_endswith(path, ".c") {
		return c.bool(load_c_source(egg, path))
	}
	is_assembly := util.rz_str_endswith(path, ".s") || util.rz_str_endswith(path, ".asm")
	if rz_egg_include(egg, path, 'a' if is_assembly else 0) == 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "egg: cannot open '%s'\n", path)
		return false
	}
	return true
}

// Compiles the source to assembly.
@(export)
rz_egg_compile :: proc "c" (egg: ^Egg) -> c.int {
	// The parser may append to the source, so it is not read at once.
	next :: #force_inline proc "contextless" (source: ^util.Buffer) -> (character: u8, ok: bool) {
		ok = util.rz_buf_read(source, ([^]u8)(rawptr(&character)), 1) == 1
		return
	}
	util.rz_buf_seek(egg.src, 0, util.BUFFER_SEEK_SET)
	character, ok := next(egg.src)
	if !ok || egg.remit == nil {
		return 1
	}
	rz_egg_lang_init(egg)
	for ok && character != 0 {
		rz_egg_lang_parsechar(egg, i8(character))
		// Also true for a negative number.
		if u32(egg.lang.elem_n) >= len(egg.lang.elem) {
			util.rz_log(#procedure, #file, #line, .Error, nil, "egg: elem too large.\n")
			break
		}
		character, ok = next(egg.src)
	}
	if egg.context_ > 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"egg: expected '}' at the end of the file. %d left\n",
			egg.context_,
		)
		return 0
	}
	return 1
}

@(private = "file")
default_assembler :: proc "contextless" (egg: ^Egg) -> cstring {
	switch egg.remit {
	case &emit_x86, &emit_x64:
		return "x86.nz"
	case &emit_arm:
		return "arm"
	}
	return nil
}

// Appends the machine code of the assembly. choices ends with a nil arch and
// can be nil. Without an assembler for the emitter, nothing happens.
@(export)
rz_egg_assemble_asm :: proc "c" (egg: ^Egg, choices: [^]Assembler_Choice) -> c.bool {
	assembler: cstring
	if choices != nil && egg.remit != nil {
		for i := 0; choices[i].arch != nil; i += 1 {
			if util.strcmp(egg.remit.arch, choices[i].arch) == 0 {
				assembler = choices[i].assembler
				break
			}
		}
	}
	if assembler == nil {
		assembler = default_assembler(egg)
	}
	if assembler == nil {
		return true
	}
	if !rz_asm_use(egg.rasm, assembler) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "egg: cannot use the assembler '%s'\n", assembler)
		return false
	}
	rz_asm_set_bits(egg.rasm, egg.bits)
	rz_asm_set_big_endian(egg.rasm, egg.endian != 0)
	rz_asm_set_syntax(egg.rasm, ASM_SYNTAX_INTEL)
	text := util.rz_buf_to_string(egg.buf)
	defer util.free(text)
	code := rz_asm_massemble(egg.rasm, cstring(text))
	if code == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "egg: fail assembling\n")
		return text == nil
	}
	if code.len > 0 {
		util.rz_buf_append_bytes(egg.bin, code.bytes, u64(code.len))
	}
	rz_asm_code_free(code)
	return true
}

@(export)
rz_egg_assemble :: proc "c" (egg: ^Egg) -> c.bool {
	return rz_egg_assemble_asm(egg, nil)
}

// Runs the machine code in this process, see rz_sys_run().
@(export)
rz_egg_run :: proc "c" (egg: ^Egg) -> c.int {
	size: u64
	code := util.rz_buf_data(egg.bin, (^u64)(rawptr(&size)))
	return c.int(util.rz_sys_run(code, c.int(size)) != 0)
}

@(export)
rz_egg_run_rop :: proc "c" (egg: ^Egg) -> c.int {
	size: u64
	chain := util.rz_buf_data(egg.bin, (^u64)(rawptr(&size)))
	return util.rz_sys_run_rop(chain, c.int(size))
}
