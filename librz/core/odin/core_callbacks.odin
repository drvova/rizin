// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The callbacks which other libraries call with a core: of the printer, the analysis, the
// breakpoints and of events.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import mark "rz:mark/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_core_cmd0 :: proc(core: ^Core, command: cstring) -> c.int ---
	rz_core_get_section_name :: proc(core: ^Core, addr: u64) -> cstring ---
	rz_core_print_disasm_instructions :: proc(core: ^Core, byte_count, op_count: c.int) -> c.int ---
}

// The longest instruction of x86 has 15 bytes.
@(private = "file")
BREAKPOINT_DATA_SIZE :: 16

// Mirrors RZ_FLAGS_FS_*.
@(private = "file")
SPACE_CLASSES :: cstring("classes")
@(private = "file")
SPACE_FUNCTIONS :: cstring("functions")

set_print_callbacks :: proc "contextless" (core: ^Core, print: ^util.Print) {
	print.user = core
	print.offname = names_at
	print.offsize = flag_size_at
	print.cb_printf = (util.Printf_Callback)(rawptr(cons.rz_cons_printf))
	print.cb_color = rawptr(color_cb)
	print.write = write_to_console
	print.exists_var = rawptr(has_variable)
	print.disasm = rawptr(disassemble_at)
	print.colorfor = color_for
	print.hasrefs = references_of
	print.get_comments = comments_at
	print.get_section_name = section_name_at
	print.use_comments = false
}

// Adds the marks which start or end at the address.
@(private = "file")
append_marks :: proc "contextless" (names: ^util.String_Buffer, marks: ^util.List, addr: u64, is_start: bool) {
	format := cstring("[s] %s [0x%llx-0x%llx]") if is_start else cstring("[e] %s [0x%llx-0x%llx]")
	is_first := util.rz_strbuf_length(names) == 0
	for node := marks.head if marks != nil else nil; node != nil; node = node.next {
		item := (^mark.Mark_Item)(node.val)
		if addr != (item.from if is_start else item.to) {
			continue
		}
		if !is_first {
			util.rz_strbuf_append(names, "  ; ")
		}
		util.rz_strbuf_appendf(names, format, item.name, item.from, item.to)
		is_first = false
	}
}

// The marks at the address, or else the flag. The core owns the result until the next call.
@(private = "file")
names_at :: proc "c" (user: rawptr, addr: u64) -> cstring {
	core := (^Core)(user)
	util.free(rawptr(core.offname_cache))
	names := util.rz_strbuf_new("")
	marks := mark.rz_mark_get_all_off(core.marks, addr)
	append_marks(names, marks, addr, true)
	append_marks(names, marks, addr, false)
	util.rz_list_free(marks)
	if util.rz_strbuf_length(names) == 0 {
		if item := flag.rz_flag_get_i(core.flags, addr); item != nil {
			util.rz_strbuf_set(names, item.name)
		}
	}
	core.offname_cache = cstring(util.rz_strbuf_drain(names))
	return core.offname_cache
}

@(private = "file")
flag_size_at :: proc "c" (user: rawptr, addr: u64) -> c.int {
	item := flag.rz_flag_get_i((^Core)(user).flags, addr)
	return c.int(item.size) if item != nil else -1
}

// Color number index of count as an owned escape sequence, see rz_cons_rainbow_get().
@(export)
color_cb :: proc "c" (user: rawptr, index, count: c.int, is_background: c.bool) -> cstring {
	return cons.rz_cons_rainbow_get((^Core)(user).cons, index, count, is_background)
}

@(private = "file")
write_to_console :: proc "c" (console: rawptr, data: [^]u8, length: c.int) -> c.int {
	return cons.rz_cons_memcat((^cons.Cons)(console), data, length)
}

@(private = "file")
has_variable :: proc "c" (print: ^util.Print, function_addr: u64, name: cstring) -> c.bool {
	core := (^Core)(print.user)
	function := arch.rz_analysis_get_function_at(core.analysis, function_addr)
	return function != nil && arch.rz_analysis_function_get_var_byname(function, name) != nil
}

// Prints one instruction and returns its size.
@(private = "file")
disassemble_at :: proc "c" (user: rawptr, addr: u64) -> c.int {
	core := (^Core)(user)
	previous := core.offset
	rz_core_seek(core, addr, true)
	size := rz_core_print_disasm_instructions(core, 0, 1)
	rz_core_seek(core, previous, true)
	return size
}

@(private = "file")
color_for :: proc "c" (user: rawptr, addr: u64, is_verbose: c.bool) -> cstring {
	return rz_core_analysis_optype_colorfor((^Core)(user), addr, is_verbose)
}

@(private = "file")
references_of :: proc "c" (user: rawptr, addr: u64, mode: c.int) -> cstring {
	return rz_core_analysis_hasrefs((^Core)(user), addr, mode)
}

@(private = "file")
comments_at :: proc "c" (user: rawptr, addr: u64) -> cstring {
	return rz_core_analysis_get_comments((^Core)(user), addr)
}

@(private = "file")
section_name_at :: proc "c" (user: rawptr, addr: u64) -> cstring {
	return rz_core_get_section_name((^Core)(user), addr)
}

set_analysis_callbacks :: proc "contextless" (callbacks: ^arch.Analysis_Callbacks) {
	callbacks.flg_class_set = set_class_flag
	callbacks.flg_class_get = get_class_flag
	callbacks.flg_fcn_set = set_function_flag
	callbacks.read_at = read_for_analysis
	callbacks.flag_get = rz_core_flag_get_by_spaces
	callbacks.on_fcn_new = function_created
	callbacks.on_fcn_delete = function_deleted
	callbacks.on_fcn_rename = function_renamed
}

@(private = "file")
set_flag_in_space :: proc "contextless" (
	flags: ^flag.Flag,
	space, name: cstring,
	addr: u64,
	size: u32,
) -> ^flag.Flag_Item {
	util.rz_spaces_push(&flags.spaces, space)
	item := flag.rz_flag_set(flags, name, addr, size)
	util.rz_spaces_pop(&flags.spaces)
	return item
}

@(private = "file")
set_class_flag :: proc "c" (flags: ^flag.Flag, name: cstring, addr: u64, size: u32) -> ^flag.Flag_Item {
	return set_flag_in_space(flags, SPACE_CLASSES, name, addr, size)
}

@(private = "file")
set_function_flag :: proc "c" (flags: ^flag.Flag, name: cstring, addr: u64, size: u32) -> ^flag.Flag_Item {
	return set_flag_in_space(flags, SPACE_FUNCTIONS, name, addr, size)
}

@(private = "file")
get_class_flag :: proc "c" (flags: ^flag.Flag, name: cstring) -> ^flag.Flag_Item {
	util.rz_spaces_push(&flags.spaces, SPACE_CLASSES)
	item := flag.rz_flag_get(flags, name)
	util.rz_spaces_pop(&flags.spaces)
	return item
}

// The most interesting flag at the address: the first one in the order of these spaces.
@(export)
rz_core_flag_get_by_spaces :: proc "c" (flags: ^flag.Flag, addr: u64) -> ^flag.Flag_Item {
	return flag.rz_flag_get_by_spaces(
		flags,
		addr,
		SPACE_FUNCTIONS,
		cstring("sign"),
		SPACE_CLASSES,
		cstring("symbols"),
		cstring("imports"),
		cstring("relocs"),
		cstring("strings"),
		cstring("resources"),
		cstring("symbols.sections"),
		cstring("sections"),
		cstring("segments"),
		rawptr(nil),
	)
}

// Includes the cache, and pads the areas which are not mapped.
@(private = "file")
read_for_analysis :: proc "c" (analysis: ^arch.Analysis, addr: u64, data: [^]u8, length: c.int) -> c.bool {
	return io.rz_io_read_at_mapped(arch.rz_analysis_get_io_bind(analysis).io, addr, data, c.size_t(length))
}

// Runs the command of a variable at the function.
@(private = "file")
run_function_command :: proc "contextless" (user: rawptr, variable: cstring, function: ^arch.Analysis_Function) {
	core := (^Core)(user)
	command := config.rz_config_get(core.config, variable)
	if util.str_is_empty(command) {
		return
	}
	previous := core.offset
	rz_core_seek(core, function.addr, true)
	rz_core_cmd0(core, command)
	rz_core_seek(core, previous, true)
}

@(private = "file")
function_created :: proc "c" (analysis: ^arch.Analysis, user: rawptr, function: ^arch.Analysis_Function) -> c.int {
	run_function_command(user, "cmd.fcn.new", function)
	return 0
}

@(private = "file")
function_deleted :: proc "c" (analysis: ^arch.Analysis, user: rawptr, function: ^arch.Analysis_Function) -> c.int {
	run_function_command(user, "cmd.fcn.delete", function)
	return 0
}

@(private = "file")
function_renamed :: proc "c" (
	analysis: ^arch.Analysis,
	user: rawptr,
	function: ^arch.Analysis_Function,
	old_name: cstring,
) -> c.int {
	run_function_command(user, "cmd.fcn.rename", function)
	return 0
}

breakpoint_context :: proc "contextless" (core: ^Core) -> debug.Breakpoint_Context {
	return {
		user = core,
		is_mapped = is_breakpoint_mapped,
		maps_sync = sync_breakpoint_maps,
		get_sw_breakpoint_at = software_breakpoint_at,
		get_sw_breakpoint_size_at = software_breakpoint_size_at,
	}
}

@(private = "file")
is_breakpoint_mapped :: proc "c" (addr: u64, permissions: c.int, user: rawptr) -> c.bool {
	core := (^Core)(user)
	if !rz_core_is_debug(core) {
		return io.rz_io_map_is_mapped(core.io, addr)
	}
	for node := core.dbg.maps.head if core.dbg.maps != nil else nil; node != nil; node = node.next {
		mapped := (^debug.Debug_Map)(node.val)
		is_inside := addr >= mapped.addr && addr < mapped.addr_end
		if is_inside && (permissions <= 0 || mapped.perm & permissions != 0) {
			return true
		}
	}
	return false
}

@(private = "file")
sync_breakpoint_maps :: proc "c" (user: rawptr) {
	core := (^Core)(user)
	if rz_core_is_debug(core) {
		debug.rz_debug_map_sync(core.dbg)
	}
}

// Assembles the breakpoint for the instruction at the address, with the architecture which the
// hints there give. The caller has to finish op in any case.
@(private = "file")
assemble_breakpoint :: proc "contextless" (core: ^Core, addr: u64, op: ^arch.Asm_Op) -> bool {
	data: [BREAKPOINT_DATA_SIZE]u8
	io.rz_io_read_at_mapped(core.io, addr, raw_data(&data), len(data))
	bits: c.int
	name: cstring
	rz_core_arch_bits_at(core, addr, &bits, &name)
	arch.rz_asm_set_arch(core.rasm, name, bits)

	original: arch.Asm_Op
	arch.rz_asm_op_init(op)
	arch.rz_asm_op_init(&original)
	arch.rz_asm_disassemble(core.rasm, &original, raw_data(&data), len(data))
	is_assembled := bool(arch.rz_asm_software_breakpoint(core.rasm, addr, &original, op))
	arch.rz_asm_op_fini(&original)

	name = config.rz_config_get(core.config, "asm.arch")
	arch.rz_asm_set_arch(core.rasm, name, c.int(config.rz_config_get_i(core.config, "asm.bits")))
	return is_assembled
}

@(private = "file")
software_breakpoint_at :: proc "c" (addr: u64, user: rawptr) -> ^util.String_Buffer {
	op: arch.Asm_Op
	is_assembled := assemble_breakpoint((^Core)(user), addr, &op)
	code := util.rz_strbuf_new(nil) if is_assembled else nil
	if code != nil {
		util.rz_strbuf_copy(code, &op.buf)
	}
	arch.rz_asm_op_fini(&op)
	return code
}

@(private = "file")
software_breakpoint_size_at :: proc "c" (addr: u64, user: rawptr) -> c.size_t {
	op: arch.Asm_Op
	is_assembled := assemble_breakpoint((^Core)(user), addr, &op)
	size := util.rz_strbuf_length(&op.buf) if is_assembled else 0
	arch.rz_asm_op_fini(&op)
	return size
}

hook_bin_events :: proc "contextless" (core: ^Core) {
	util.rz_event_hook(core.bin.event, binary.EVENT_BIN_FILE_DEL, bin_file_deleted, core)
	util.rz_event_hook(core.bin.event, binary.EVENT_BIN_OBJECT_REPLACED, bin_object_replaced, core)
}

hook_io_events :: proc "contextless" (core: ^Core) {
	util.rz_event_hook(core.io.event, io.EVENT_IO_WRITE, data_written, core)
	util.rz_event_hook(core.io.event, io.EVENT_IO_DESC_CLOSE, descriptor_closed, core)
	util.rz_event_hook(core.io.event, io.EVENT_IO_MAP_DEL, map_deleted, core)
}

@(private = "file")
data_written :: proc "c" (event: ^util.Event, type: c.int, user, data: rawptr) {
	core := (^Core)(user)
	written := (^io.Event_Write)(data)
	if config.rz_config_get_i(core.config, "analysis.detectwrites") == 0 {
		return
	}
	arch.rz_analysis_update_analysis_range(core.analysis, written.addr, c.int(written.length))
	if core.cons.event_resize != nil && core.cons.event_data != nil {
		// Reloads the graph.
		core.cons.event_resize(core.cons.event_data)
	}
}

@(private = "file")
descriptor_closed :: proc "c" (event: ^util.Event, type: c.int, user, data: rawptr) {
	rz_core_file_io_desc_closed((^Core)(user), (^io.Event_Descriptor_Close)(data).descriptor)
}

@(private = "file")
map_deleted :: proc "c" (event: ^util.Event, type: c.int, user, data: rawptr) {
	rz_core_file_io_map_deleted((^Core)(user), (^io.Event_Map_Delete)(data).mapped)
}

@(private = "file")
bin_file_deleted :: proc "c" (event: ^util.Event, type: c.int, user, data: rawptr) {
	file := (^binary.Event_Bin_File)(data).bf
	rz_core_file_bin_file_deleted((^Core)(user), file)
	rz_core_vfile_bin_file_deleted((^Core)(user), file)
}

@(private = "file")
bin_object_replaced :: proc "c" (event: ^util.Event, type: c.int, user, data: rawptr) {
	rz_core_vfile_bin_object_replaced((^Core)(user), (^binary.Event_Bin_File)(data).bf)
}
