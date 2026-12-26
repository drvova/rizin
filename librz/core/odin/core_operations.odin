// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_core

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import "core:sys/posix"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import egg "rz:egg/odin"
import io "rz:io/odin"
import syscall "rz:syscall/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cmd_state_output_array_start :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_array_end :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_set_columnsf :: proc(state: ^Command_Output, format: cstring, #c_vararg args: ..any) ---
}

// Permissions of files which the editor creates
@(private = "file")
FILE_MODE :: 0o644

// The size of the data which is read to decode one instruction
@(private = "file")
INSTRUCTION_BUFFER_SIZE :: 64

// Changes the size of the block and reads it again. Sizes over the maximum are refused.
@(export)
rz_core_block_size :: proc "c" (core: ^Core, size: u32) -> c.bool {
	size := size
	if size == core.blocksize {
		return true
	}
	if core.blocksize_max != 0 && size > core.blocksize_max {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"block size is bigger than its max 0x%x (check `bm` command)\n",
			core.blocksize_max,
		)
		return false
	}
	size = max(size, 1)
	block := ([^]u8)(util.realloc(core.block, c.size_t(size + 1)))
	if block == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Oops. cannot allocate that much (%u)\n", size)
		return false
	}
	core.block = block
	core.blocksize = size
	libc.memset(block, 0xff, c.size_t(size))
	rz_core_seek(core, core.offset, true)
	return true
}

// Disassembles the instruction at the address. Owned, nil if it is invalid.
@(export)
rz_core_op_str :: proc "c" (core: ^Core, addr: u64) -> cstring {
	data: [INSTRUCTION_BUFFER_SIZE]u8
	op: arch.Asm_Op
	arch.rz_asm_set_pc(core.rasm, addr)
	io.rz_io_read_at_mapped(core.io, addr, raw_data(&data), len(data))
	size := arch.rz_asm_disassemble(core.rasm, &op, raw_data(&data), len(data))
	text := util.rz_str_dup(cstring(util.rz_strbuf_get(&op.buf_asm))) if size > 0 else nil
	arch.rz_asm_op_fini(&op)
	return text
}

// Analyzes the instruction at the address. mask is of arch.ANALYSIS_OP_MASK_*.
@(export)
rz_core_op_analysis :: proc "c" (core: ^Core, addr: u64, mask: c.uint) -> ^arch.Analysis_Op {
	data: [INSTRUCTION_BUFFER_SIZE]u8
	op := arch.rz_analysis_op_new()
	io.rz_io_read_at_mapped(core.io, addr, raw_data(&data), len(data))
	arch.rz_analysis_op(core.analysis, op, addr, raw_data(&data), len(data), mask)
	return op
}

// Calls the callback with the data of each block. It gets the address of the block, and returns
// how many bytes it handled, or 0 to stop, which makes the result 0.
@(export)
rz_core_search_cb :: proc "c" (
	core: ^Core,
	from, to: u64,
	callback: proc "c" (core: ^Core, from: u64, data: [^]u8, length: c.int) -> c.int,
) -> c.int {
	from := from
	length := c.int(core.blocksize)
	buffer := ([^]u8)(util.malloc(c.size_t(length)))
	if buffer == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: cannot allocate blocksize\n")
		return 0
	}
	defer util.free(buffer)
	for from < to {
		length = c.int(min(to - from, u64(length)))
		if !io.rz_io_read_at_mapped(core.io, from, buffer, c.size_t(length)) {
			util.rz_log(#procedure, #file, #line, .Error, nil, "core: cannot read at 0x%llx\n", from)
			break
		}
		for done: c.int = 0; done < length; {
			count := callback(core, from, buffer[done:], length - done)
			if count < 1 {
				return 0
			}
			done += count
		}
		from += u64(length)
	}
	return 1
}

// Opens the file to edit, which is a new temporary one if its name is nil or starts with '*'.
@(private = "file")
open_for_editor :: proc "contextless" (
	file: cstring,
	is_temporary: bool,
) -> (
	name: cstring,
	fd: c.int,
	is_read_only: bool,
) {
	if is_temporary {
		fd = util.rz_file_mkstemp(file, (^[^]u8)(&name))
		return
	}
	name = util.rz_str_dup(file)
	fd = util.rz_sys_open(file, c.int(posix.O_RDWR), FILE_MODE)
	if fd == -1 {
		fd = util.rz_sys_open(file, c.int(posix.O_RDWR | posix.O_CREAT), FILE_MODE)
	}
	if fd == -1 {
		fd = util.rz_sys_open(file, c.int(posix.O_RDONLY), FILE_MODE)
		is_read_only = true
	}
	return
}

// Edits a file, which starts with the text if that is not nil, in cfg.editor. Returns the owned
// new content without the last newline, or nil if this fails or the console is not interactive.
@(export)
rz_core_editor :: proc "c" (core: ^Core, file, text: cstring) -> cstring {
	if !cons.rz_cons_is_interactive(core.cons) {
		return nil
	}
	editor := config.rz_config_get(core.config, "cfg.editor")
	if util.str_is_empty(editor) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: please set \"cfg.editor\" to run the editor\n",
		)
		return nil
	}
	is_temporary := file == nil || ([^]u8)(file)[0] == '*'
	name, fd, is_read_only := open_for_editor(file, is_temporary)
	defer util.free(rawptr(name))
	if fd == -1 {
		return nil
	}
	is_written := true
	if is_read_only {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "core: opening in read-only\n")
	} else if text != nil {
		is_written = posix.write(posix.FD(fd), ([^]u8)(text), len(text)) == len(text)
	}
	posix.close(posix.FD(fd))
	if name == nil {
		return nil
	}
	defer if is_temporary {
		util.rz_file_rm(name)
	}
	if !is_written {
		return nil
	}

	escaped := cstring(util.rz_str_escape_sh(name))
	util.rz_sys_cmdf("%s \"%s\"", editor, escaped)
	util.free(rawptr(escaped))
	size: c.size_t
	content := util.rz_file_slurp(name, &size)
	if content != nil && size > 0 && content[size - 1] == '\n' {
		content[size - 1] = 0
	}
	return cstring(content)
}

// Assembles a call of a system call with the arguments in the syntax of rz-gg.
@(export)
rz_core_syscall :: proc "c" (core: ^Core, name, arguments: cstring) -> ^util.Buffer {
	if !arch.rz_asm_is_arch(core.rasm, "x86") {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"architecture '%s' is not yet supported!\n",
			rz_core_get_arch(core),
		)
		return nil
	}
	number: c.int
	if !syscall.rz_syscall_get_num(arch.rz_analysis_get_syscall(core.analysis), name, &number) {
		return nil
	}
	// Only one system call has the number 0.
	first: cstring
	switch arch.rz_asm_get_bits(core.rasm) {
	case 32:
		first = "setup"
	case 64:
		first = "read"
	}
	if first == nil || (number == 0 && name != first) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: syscall not found!\n")
		return nil
	}

	code: [1024]u8
	libc.snprintf(
		raw_data(&code),
		len(code),
		"sc@syscall(%d);\nmain@global(0) { sc(%s);\n:int3\n}\n",
		number,
		arguments,
	)
	egg.rz_egg_reset(core.egg)
	egg.rz_egg_load(core.egg, cstring(raw_data(&code)), 0)
	if egg.rz_egg_compile(core.egg) == 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: cannot compile.\n")
	}
	if !egg.rz_egg_assemble(core.egg) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: rz_egg_assemble: invalid assembly\n")
	}
	return egg.rz_egg_get_bin(core.egg)
}

@(export)
rz_core_syscallf :: proc "c" (core: ^Core, name, format: cstring, #c_vararg args: ..any) -> ^util.Buffer {
	text: [1024]u8
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	libc.vsnprintf(raw_data(&text), len(text), format, &arguments)
	intrinsics.c_va_end(&arguments)
	return rz_core_syscall(core, name, cstring(raw_data(&text)))
}

// Returns a table which uses the characters that the console can show.
@(export)
rz_core_table :: proc "c" (core: ^Core) -> ^util.Table {
	table := util.rz_table_new()
	if table == nil || core.cons == nil {
		return table
	}
	if core.cons.use_utf8_curvy {
		util.rz_table_set_char_mode(table, .UTF8_Curvy)
	} else if core.cons.use_utf8 {
		util.rz_table_set_char_mode(table, .UTF8)
	}
	return table
}

@(private = "file")
print_plugin :: proc "contextless" (
	console: ^cons.Cons,
	plugin: ^Core_Plugin,
	state: ^Command_Output,
) -> Command_Status {
	name := text_or_empty(plugin.name)
	description := text_or_empty(plugin.desc)
	author := text_or_empty(plugin.author)
	version := text_or_empty(plugin.version)
	license := text_or_empty(plugin.license)
	#partial switch state.mode {
	case .Table:
		util.rz_table_add_rowf(state.d.t, "sssss", name, license, author, version, description)
	case .Json:
		pj := state.d.pj
		util.pj_o(pj)
		util.pj_ks(pj, "name", name)
		util.pj_ks(pj, "description", description)
		util.pj_ks(pj, "author", author)
		util.pj_ks(pj, "version", version)
		util.pj_ks(pj, "license", license)
		util.pj_end(pj)
	case .Standard:
		cons.rz_cons_printf(
			console,
			"%s: %s (Made by %s, v%s, %s)\n",
			name,
			description,
			author,
			version,
			license,
		)
	case .Quiet:
		cons.rz_cons_println(console, name)
	case:
		util.warn_if_reached()
		return .Nonexisting_Cmd
	}
	return .Ok
}

@(export)
rz_core_core_plugins_print :: proc "c" (core: ^Core, state: ^Command_Output) -> Command_Status {
	if core == nil {
		return .Error
	}
	iterator: util.Iterator
	if !util.ht_sp_as_iter(core.plugins, &iterator) {
		return .Error
	}
	defer util.rz_iterator_fini(&iterator)
	rz_cmd_state_output_array_start(state)
	rz_cmd_state_output_set_columnsf(
		state,
		"sssss",
		cstring("name"),
		cstring("license"),
		cstring("author"),
		cstring("version"),
		cstring("description"),
	)
	for element := (^^Core_Plugin)(util.rz_iterator_next(&iterator));
	    element != nil;
	    element = (^^Core_Plugin)(util.rz_iterator_next(&iterator)) {
		status := print_plugin(core.cons, element^, state)
		if status != .Ok {
			return status
		}
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}
