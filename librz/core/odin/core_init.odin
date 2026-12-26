// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Creation and release of a core, and the prompt independent parts of its start.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import crypto "rz:crypto/odin"
import debug "rz:debug/odin"
import egg "rz:egg/odin"
import flag "rz:flag/odin"
import hash "rz:hash/odin"
import io "rz:io/odin"
import lang "rz:lang/odin"
import mark "rz:mark/odin"
import search "rz:search/odin"
import syscall "rz:syscall/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_agraph_free :: proc(graph: rawptr) ---
	rz_agraph_new :: proc(canvas: ^cons.Canvas, console: ^cons.Cons) -> rawptr ---
	rz_cmd_free :: proc(registry: ^Command_Registry) -> ^Command_Registry ---
	rz_core_cmd_init :: proc(core: ^Core) ---
	rz_core_cmd_str :: proc(core: ^Core, command: cstring) -> cstring ---
	rz_core_cmdf :: proc(core: ^Core, format: cstring, #c_vararg args: ..any) -> c.int ---
	rz_core_config_init :: proc(core: ^Core) -> c.int ---
	rz_core_rtr_init :: proc(core: ^Core) -> c.bool ---
	rz_core_run_script :: proc(core: ^Core, file: cstring) -> c.bool ---
	rz_core_visual_free :: proc(visual: rawptr) ---
	rz_core_visual_new :: proc() -> rawptr ---
	rz_core_wait :: proc(core: ^Core) ---
}

// Mirrors RZ_CORE_BLOCKSIZE*.
@(private = "file")
BLOCK_SIZE :: 0x100
@(private = "file")
BLOCK_SIZE_MAX :: 0x3200000

// Mirrors RZ_CONS_CMD_DEPTH.
@(private = "file")
COMMAND_DEPTH :: 100

// Mirrors RZ_FLAGS in rz_userconf.h.
@(private = "file")
FLAGS_DIRECTORY :: #config(RZ_FLAGS, "share/rizin/flag")

@(private = "file")
TYPES_DIRECTORY :: arch.RZ_SDB + "/types"

// Mirrors the members of RzAGraph which the core sets.
@(private = "file")
Graph :: struct {
	_:                 [112]u8,
	need_reload_nodes: c.bool,
	_:                 [183]u8,
	intr:              ^util.Interrupt,
}

#assert(offset_of(Graph, need_reload_nodes) == 112)
#assert(offset_of(Graph, intr) == 296)

@(export)
rz_core_version :: proc "c" () -> cstring {
	return util.RZ_VERSION
}

// Returns nil if there is not enough memory.
@(export)
rz_core_new :: proc "c" () -> ^Core {
	core := (^Core)(util.calloc(1, size_of(Core)))
	if core != nil && !rz_core_init(core) {
		util.free(core)
		return nil
	}
	return core
}

@(private = "file")
free_config :: proc "c" (settings: rawptr) {
	config.rz_config_free((^config.Config)(settings))
}

@(private = "file")
free_watcher :: proc "c" (watcher: rawptr) {
	rz_core_cmpwatch_free(watcher)
}

@(private = "file")
free_file :: proc "c" (file: rawptr) {
	rz_core_file_free((^Core_File)(file))
}

@(private = "file")
begin_sleep :: proc "c" (user: rawptr) -> rawptr {
	task := rz_core_task_self(&(^Core)(user).tasks)
	if task != nil {
		rz_core_task_sleep_begin(task)
	}
	return task
}

@(private = "file")
end_sleep :: proc "c" (user, task: rawptr) {
	if task != nil {
		rz_core_task_sleep_end((^Task)(task))
	}
}

@(private = "file")
ignore_break :: proc "c" (user: rawptr) {}

@(private = "file")
edit_line :: proc "c" (user: rawptr, line: cstring) -> cstring {
	return rz_core_editor((^Core)(user), nil, line)
}

// The callback for output to the console, whose user is the console.
@(private = "file")
print_to_console :: proc "contextless" () -> util.Printf_Callback {
	return (util.Printf_Callback)(rawptr(cons.rz_cons_printf))
}

@(private = "file")
init_state :: proc "contextless" (core: ^Core) {
	core.offset, core.prompt_offset = 0, 0
	core.file = nil
	core.config = nil
	core.lastsearch, core.lastcmd, core.cmdlog, core.cmdqueue = nil, nil, nil, nil
	core.stkcmd, core.cmdremote = nil, nil
	core.switch_file_view = 0
	core.incomment, core.http_up = 0, 0
	core.vmode, core.fixedarch, core.fixedbits = false, false, false
	core.ev = util.rz_event_new(core)
	core.max_cmd_depth = COMMAND_DEPTH + 1
	core.sdb = util.sdb_new(nil, "rzkv.sdb", 0)
	rz_core_seek_reset(core)
	core.curtheme = util.rz_str_dup("default")
	core.plugin_configs = util.ht_sp_new(.Duplicate, nil, free_config)
	core.root_cmd_descriptor = {}
	core.print = util.rz_print_new()
	core.ropchain = util.rz_list_newf(util.free)
	rz_core_bind(core, &core.print.coreb)
	set_print_callbacks(core, core.print)
	rz_core_rtr_init(core)
	core.rtr_n = 0
	core.blocksize_max = BLOCK_SIZE_MAX
	rz_core_task_scheduler_init(&core.tasks, switch_task_context, core, break_task_context, nil)
	core.watchers = util.rz_list_newf(free_watcher)
	core.scriptstack = util.rz_list_newf(util.free)
	core.times = (^Core_Times)(util.calloc(1, size_of(Core_Times)))
	core.cmdrepeat = 1
	core.yank_buf = util.rz_buf_new_with_bytes(nil, 0)
	core.num = util.rz_num_new(number_of_name, name_of_number, core)
	core.print.num = core.num
	core.egg = egg.rz_egg_new()
	egg.rz_egg_setup(core.egg, syscall.SYSTEM_ARCH, debug.SYSTEM_BITS, 0, SYSTEM_OS)
	core.crypto = crypto.rz_crypto_new()
	core.warnings_after = util.rz_list_newf(util.free)
}

@(private = "file")
init_console :: proc "contextless" (core: ^Core) {
	core.cons = cons.rz_cons_new()
	if line := core.cons.line; line != nil {
		line.user = core
		line.cb_editor = edit_line
		line.cb_fkey = core.cons.cb_fkey
		line.cons = core.cons
		core.cons.user_fgets = rz_core_fgets
		core.cons.user_fgets_user = core
		history := util.rz_path_home_history()
		cons.rz_line_hist_load(line, cstring(history))
		remove_unsafe_history(line)
		util.free(history)
	}
	core.print.cons = (^util.Cons)(core.cons)
	core.print.cb_printf_user = core.cons
	cons.rz_cons_bind((^cons.Bind)(&core.print.consbind))

	core.intr = util.rz_interrupt_new()
	if core.intr != nil {
		core.intr.user = core
		core.intr.sleep_begin = begin_sleep
		core.intr.sleep_end = end_sleep
		core.intr.break_callback = ignore_break
		core.intr.hook_signals = true
	}
	core.cons.intr = core.intr
}

@(private = "file")
init_lang :: proc "contextless" (core: ^Core) {
	core.lang = lang.rz_lang_new()
	core.lang.cmd_str = (type_of(core.lang.cmd_str))(rawptr(rz_core_cmd_str))
	core.lang.cmdf = (type_of(core.lang.cmdf))(rawptr(rz_core_cmdf))
	rz_core_bind_cons(core)
	core.lang.printf = print_to_console()
	core.lang.interrupt = core.intr
	lang.rz_lang_define(core.lang, "RzCore", "core", core)
	lang.rz_lang_set_user_ptr(core.lang, core)
}

@(private = "file")
init_analysis :: proc "contextless" (core: ^Core) {
	core.rasm = arch.rz_asm_new()
	arch.rz_asm_set_core(core.rasm, core)
	core.sys_path = util.rz_path_new()
	types := util.rz_path_system(core.sys_path, TYPES_DIRECTORY)
	core.analysis = arch.rz_analysis_new(cstring(types))
	util.free(types)
	arch.rz_analysis_set_core(core.analysis, core)
	arch.rz_analysis_set_event(core.analysis, core.ev)
	arch.rz_analysis_set_interrupt(core.analysis, core.intr)
	set_analysis_callbacks(arch.rz_analysis_get_callbacks(core.analysis))
	calls := arch.rz_analysis_get_syscall(core.analysis)
	arch.rz_asm_set_syscall(core.rasm, syscall.rz_syscall_ref(calls))

	core.parser = arch.rz_parse_new()
	arch.rz_analysis_bind(core.analysis, &core.parser.analb)
	core.parser.var_expr_for_reg_access = arch.rz_analysis_function_var_expr_for_reg_access_at
	core.parser.flag_get = rz_core_flag_get_by_spaces
	core.parser.label_get = arch.rz_analysis_function_get_label_at
	arch.rz_parse_set_user_ptr(core.parser, core)
}

@(private = "file")
init_files :: proc "contextless" (core: ^Core) {
	core.bin = binary.rz_bin_new()
	hook_bin_events(core)
	cons.rz_cons_bind((^cons.Bind)(&core.bin.consb))
	core.bin.cb_printf = print_to_console()
	core.bin.cb_printf_user = core.cons
	binary.rz_bin_set_user_ptr(core.bin, core)

	core.io = io.rz_io_new()
	io.rz_io_plugin_add(core.io, &rz_core_io_plugin_vfile)
	hook_io_events(core)
	core.io.ff = 1
	core.io.interrupt = core.intr
	core.io.cb_printf = print_to_console()
	core.io.cb_printf_user = core.cons
	core.files = util.rz_list_newf(free_file)
}

@(private = "file")
init_jump_shortcuts :: proc "contextless" (core: ^Core) {
	core.asmqjmps_count, core.asmqjmps_size = 0, ASMQJMPS_NUM
	core.asmqjmps = ([^]u64)(util.malloc(ASMQJMPS_NUM * size_of(u64)))
	if core.asmqjmps != nil {
		for &address in core.asmqjmps[:ASMQJMPS_NUM] {
			address = max(u64)
		}
	}
}

@(private = "file")
bind_libraries :: proc "contextless" (core: ^Core) {
	binary.rz_bin_bind(core.bin, arch.rz_asm_get_bin_bind(core.rasm))
	binary.rz_bin_bind(core.bin, arch.rz_analysis_get_bin_bind(core.analysis))

	io.rz_io_bind(core.io, (^io.Io_Bind)(&core.search.io))
	io.rz_io_bind(core.io, (^io.Io_Bind)(&core.print.iob))
	io.rz_io_bind(core.io, arch.rz_analysis_get_io_bind(core.analysis))
	io.rz_io_bind(core.io, (^io.Io_Bind)(&arch.rz_analysis_get_type_db(core.analysis).iob))
	io.rz_io_bind(core.io, &core.bin.iob)
	flag.rz_flag_bind(core.flags, arch.rz_analysis_get_flag_bind(core.analysis))
	rz_core_bind(core, arch.rz_analysis_get_core_bind(core.analysis))
}

@(private = "file")
init_debug :: proc "contextless" (core: ^Core) {
	bp_context := breakpoint_context(core)
	core.dbg = debug.rz_debug_new(&bp_context)
	io.rz_io_bind(core.io, &core.dbg.iob)
	io.rz_io_bind(core.io, &core.dbg.bp.iob)
	rz_core_bind(core, &core.dbg.corebind)
	rz_core_bind(core, &core.io.corebind)
	core.dbg.analysis = (^debug.Analysis)(core.analysis)
	core.dbg.cb_printf = print_to_console()
	core.dbg.cb_printf_user = core.cons
	core.dbg.bp.cb_printf = print_to_console()
	core.dbg.cons = core.cons
	core.dbg.intr = core.intr
	core.dbg.ev = core.ev
}

// Starts with the architecture of this system.
@(private = "file")
use_system_arch :: proc "contextless" (core: ^Core) {
	arch.rz_asm_use(core.rasm, syscall.SYSTEM_ARCH)
	arch.rz_analysis_use(core.analysis, syscall.SYSTEM_ARCH)
	bits: u64 = 64 if debug.SYSTEM_BITS & debug.BITS_64 != 0 else 32
	config.rz_config_set_i(core.config, "asm.bits", bits)
	config.rz_config_set(core.config, "asm.arch", syscall.SYSTEM_ARCH)
}

// Makes the databases of the libraries available for the command `k`.
@(private = "file")
init_database :: proc "contextless" (core: ^Core) {
	if core.analysis != nil {
		if root := arch.rz_analysis_get_sdb_root(core.analysis); root != nil {
			util.sdb_ns_set(core.sdb, "analysis", root)
		}
	}
	if core.bin != nil && core.bin.sdb != nil {
		util.sdb_ns_set(core.sdb, "bin", core.bin.sdb)
	}
	if object := binary.rz_bin_cur_object(core.bin); object != nil {
		util.sdb_ns_set(util.sdb_ns(core.sdb, "bin", 1), "info", object.kv)
	}
	if calls := arch.rz_asm_get_syscall(core.rasm); calls != nil && calls.db != nil {
		util.sdb_ns_set(core.sdb, "syscall", calls.db)
	}
	debug_database := util.sdb_ns(core.sdb, "debug", 1)
	if core.dbg.sgnls != nil {
		util.sdb_ns_set(debug_database, "signals", core.dbg.sgnls)
	}
}

@(private = "file")
run_tags_script :: proc "contextless" (core: ^Core) {
	directory := util.rz_path_system(core.sys_path, FLAGS_DIRECTORY)
	if directory == nil {
		return
	}
	file := util.rz_file_path_join(cstring(directory), "tags.rz")
	rz_core_run_script(core, cstring(file))
	util.free(file)
	util.free(directory)
}

// Initializes a core which is filled with zeros or was released with rz_core_fini(). Returns false if there is not enough memory.
@(export)
rz_core_init :: proc "c" (core: ^Core) -> c.bool {
	core.blocksize = BLOCK_SIZE
	core.block = ([^]u8)(util.calloc(BLOCK_SIZE + 1, 1))
	if core.block == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: cannot allocate %d byte(s)\n",
			c.int(BLOCK_SIZE),
		)
		return false
	}
	init_state(core)
	init_console(core)
	init_lang(core)
	init_analysis(core)
	init_files(core)
	core.search = search.rz_search_new(.Keyword)
	core.flags = flag.rz_flag_new()
	core.marks = mark.rz_mark_new()
	core.graph = rz_agraph_new(cons.rz_cons_canvas_new(1, 1, core.cons), core.cons)
	graph := (^Graph)(core.graph)
	graph.need_reload_nodes = false
	graph.intr = core.intr
	init_jump_shortcuts(core)
	core.hash = hash.rz_hash_new()
	bind_libraries(core)

	rz_core_cmd_init(core)
	rz_core_plugin_init(core)
	init_debug(core)
	core.visual = rz_core_visual_new()
	rz_core_config_init(core)
	rz_core_loadlibs_init(core)
	use_system_arch(core)
	init_database(core)
	run_tags_script(core)
	rz_core_analysis_type_init(core)
	// No command of the user ran yet, but tags.rz sets it too.
	core.last_cmd_status = .Invalid
	return true
}

// The callbacks of members which are released later can use others, so these are nil afterwards.
@(private = "file")
free_text :: proc "contextless" (text: ^cstring) {
	util.free(rawptr(text^))
	text^ = nil
}

@(private = "file")
free_list :: proc "contextless" (list: ^^util.List) {
	util.rz_list_free(list^)
	list^ = nil
}

@(export)
rz_core_fini :: proc "c" (core: ^Core) {
	if core == nil {
		return
	}
	util.rz_lib_free(core.lib)
	core.lib = nil
	rz_core_plugin_fini(core)
	rz_core_task_break_all(&core.tasks)
	rz_core_task_join(&core.tasks, nil, -1)
	rz_core_wait(core)
	fini_state(core)
	fini_libraries(core)

	util.rz_buf_free(core.yank_buf)
	core.yank_buf = nil
	rz_agraph_free(core.graph)
	core.graph = nil
	util.free(core.asmqjmps)
	core.asmqjmps = nil
	util.sdb_free(core.sdb)
	core.sdb = nil
	arch.rz_parse_free(core.parser)
	core.parser = nil
	util.free(core.times)
	core.times = nil
	rz_core_seek_free(core)
	util.free(core.rtr_host)
	core.rtr_host = nil
	free_text(&core.curtheme)
	rz_core_visual_free(core.visual)
	core.visual = nil
	free_list(&core.warnings_after)
	util.rz_path_free(core.sys_path)
	core.sys_path = nil
	mark.rz_mark_free(core.marks)
	core.marks = nil
}

@(private = "file")
fini_state :: proc "contextless" (core: ^Core) {
	hash.rz_hash_free(core.hash)
	core.hash = nil
	free_list(&core.ropchain)
	util.rz_event_free(core.ev)
	core.ev = nil
	util.rz_interrupt_free(core.intr)
	core.intr = nil
	free_text(&core.cmdlog)
	free_text(&core.lastsearch)
	free_text(&core.cons.pager)
	free_text(&core.cmdqueue)
	free_text(&core.lastcmd)
	free_text(&core.stkcmd)
	free_text(&core.offname_cache)
	util.free(core.block)
	core.block = nil
	util.rz_num_free(core.num)
	core.num = nil
	free_text(&core.table_query)
}

@(private = "file")
fini_libraries :: proc "contextless" (core: ^Core) {
	io.rz_io_free(core.io)
	core.io = nil
	free_list(&core.files)
	free_list(&core.watchers)
	free_list(&core.scriptstack)
	rz_core_task_scheduler_fini(&core.tasks)
	rz_cmd_free(core.rcmd)
	core.rcmd = nil
	free_list(&core.cmd_descriptors)
	arch.rz_analysis_free(core.analysis)
	core.analysis = nil
	arch.rz_asm_free(core.rasm)
	core.rasm = nil
	util.rz_print_free(core.print)
	core.print = nil
	binary.rz_bin_free(core.bin)
	core.bin = nil
	lang.rz_lang_free(core.lang)
	core.lang = nil
	debug.rz_debug_free(core.dbg)
	core.dbg = nil
	config.rz_config_free(core.config)
	core.config = nil
	// It belonged to the configuration.
	core.cons.teefile = nil
	cons.rz_cons_free(core.cons)
	search.rz_search_free(core.search)
	core.search = nil
	flag.rz_flag_free(core.flags)
	core.flags = nil
	egg.rz_egg_free(core.egg)
	core.egg = nil
	crypto.rz_crypto_free(core.crypto)
	core.crypto = nil
}

@(export)
rz_core_free :: proc "c" (core: ^Core) {
	rz_core_fini(core)
	util.free(core)
}
