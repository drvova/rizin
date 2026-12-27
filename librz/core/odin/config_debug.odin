// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The variables dbg.* and stack.*.
package rz_core

import "core:c"
import "core:c/libc"
import config "rz:config/odin"
import debug "rz:debug/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// Whether the debugger is built, which makes it the default backend.
@(private = "file")
DEBUGGER :: #config(DEBUGGER, true)

// Whether the C library is glibc, whose heap is the default one then, and whether it has a cache for
// each thread, which it has since version 2.26.
@(private = "file")
HAVE_GLIBC :: #config(HAVE_GLIBC, true)
@(private = "file")
HAVE_GLIBC_TCACHE :: #config(HAVE_GLIBC_TCACHE, HAVE_GLIBC)

@(private = "file")
MIN_GDB_PACKET_SIZE :: 64

// How far the program counter can move in the visual mode before the screen follows it
@(private = "file")
FOLLOW_DISTANCE :: 32
@(private = "file")
FOLLOW_DISTANCE_LARGE_SCREEN :: 64
@(private = "file")
LARGE_SCREEN_ROWS :: 30

@(rodata, private)
HEAP_SETTINGS := [?]Setting {
	{
		name = "dbg.malloc",
		value = "glibc" when HAVE_GLIBC else "jemalloc",
		set = set_dbg_malloc,
		description = "Choose malloc structure parser",
	},
	{
		kind = .Boolean,
		name = "dbg.glibc.tcache",
		value = "true" when HAVE_GLIBC_TCACHE else "false",
		description = "Set glib tcache parsing",
	},
	{
		kind = .Integer,
		name = "dbg.glibc.ma_offset",
		number = 0 when ODIN_ARCH == .amd64 else 0x1bb000,
		description = "Main_arena offset from his symbol",
	},
	{
		kind = .Integer,
		name = "dbg.glibc.fc_offset",
		number = 0x280 when ODIN_ARCH == .amd64 else 0x148,
		description = "First chunk offset from brk_start",
	},
	{
		kind = .Integer,
		name = "dbg.glibc.fastbinmax",
		number = 10,
		description = "Upper bound on the number of fastbins printed",
	},
	{
		name = "dbg.glibc.version",
		value = "auto",
		description = "Set glibc version for heap parsing (auto-detected if 'auto')",
		options = "auto,2.23,2.26,2.27,2.29,2.30,2.31,2.32,2.33,2.34,2.35,2.36,2.37,2.38,2.39",
	},
	{
		name = "dbg.jemalloc.version",
		value = "auto",
		description = "Select jemalloc version for heap parsing (auto-detected if 'auto')",
		options = "auto,4.5.0,5.3.0",
	},
	{
		name = "dbg.jemalloc.page_size",
		value = "auto",
		description = "Select page size for jemalloc heap parsing (auto-detected if 'auto')",
		options = "auto,4k,16k,64k",
	},
	{
		name = "dbg.windows.version",
		value = "auto",
		description = "Set Windows 10 version for heap parsing (default '1511' if 'auto')",
		options = "auto,1511,1607,1703,1709,1803,1809,1903,1909,2004,20H2,21H1,21H2,22H2",
	},
}

@(rodata, private = "file")
DEBUG_SETTINGS := [?]Setting {
	{name = "stack.reg", value = "SP", description = "Which register to use as stack pointer in the visual debug"},
	{kind = .Boolean, name = "stack.bytes", value = "true", description = "Show bytes instead of words in stack"},
	{kind = .Boolean, name = "stack.anotated", value = "false", description = "Show anotated hexdump in visual debug"},
	{kind = .Integer, name = "stack.size", number = 64, description = "Size in bytes of stack hexdump in visual debug"},
	{kind = .Integer, name = "stack.delta", description = "Delta for the stack dump"},
	{name = "dbg.libs", value = "", set = set_dbg_libs, description = "If set stop when loading matching libname"},
	{
		kind = .Boolean,
		name = "dbg.skipover",
		value = "false",
		description = "Make dso perform a dss (same goes for esil and visual/graph",
	},
	{
		kind = .Plain_Boolean,
		name = "dbg.hwbp",
		value = "false",
		description = "Use hardware instead of software breakpoints by default",
	},
	{
		name = "dbg.unlibs",
		value = "",
		set = set_dbg_unlibs,
		description = "If set stop when unloading matching libname",
	},
	{name = "dbg.verbose", value = "false", set = set_dbg_verbose, description = "Verbose debug output"},
	{
		kind = .Boolean,
		name = "dbg.slow",
		value = "false",
		description = "Show stack and regs in visual mode in a slow but verbose mode",
	},
	{
		kind = .Boolean,
		name = "dbg.funcarg",
		value = "false",
		description = "Display arguments to function call in visual mode",
	},
	{
		name = "dbg.bpinmaps",
		value = "true",
		set = set_dbg_bpinmaps,
		description = "Activate breakpoints only if they are inside a valid map",
	},
	{
		name = "dbg.forks",
		value = "false",
		set = set_dbg_forks,
		description = "Stop execution if fork() is done (see dbg.threads)",
	},
	{
		name = "dbg.btalgo",
		value = "fuzzy",
		set = set_dbg_btalgo,
		description = "Select backtrace algorithm",
		options = "default,fuzzy,analysis,trace",
	},
	{
		name = "dbg.threads",
		value = "false",
		set = set_dbg_threads,
		description = "Stop all threads when debugger breaks (see dbg.forks)",
	},
	{name = "dbg.clone", value = "false", set = set_dbg_clone, description = "Stop execution if new thread is created"},
	{
		name = "dbg.aftersyscall",
		value = "true",
		set = set_dbg_aftersyscall,
		description = "Stop execution before the syscall is executed (see dcs)",
	},
	{name = "dbg.profile", value = "", set = set_dbg_profile, description = "Path to RzRunProfile file"},
	{name = "dbg.args", value = "", set = set_dbg_args, description = "Set the args of the program to debug"},
	{
		name = "dbg.follow.child",
		value = "false",
		set = set_dbg_follow_child,
		description = "Continue tracing the child process on fork. By default the parent process is traced",
	},
	{
		name = "dbg.trace_continue",
		value = "true",
		set = set_dbg_trace_continue,
		description = "Trace every instruction between the initial PC position and the PC position at the end of continue's execution",
	},
	{
		name = "dbg.create_new_console",
		value = "true",
		set = set_dbg_create_new_console,
		description = "Create a new console window for the debugee on debug start",
	},
	{
		kind = .Boolean,
		name = "dbg.status",
		value = "false",
		description = "Set cmd.prompt to '.dr*' or '.dr*;drd;sr PC;pi 1;shu'",
	},
	{
		name = "dbg.backend",
		value = "native" when DEBUGGER else "esil",
		set = set_dbg_backend,
		description = "Select the debugger backend",
	},
	{
		name = "dbg.bep",
		value = "loader",
		set = set_or_print_options,
		description = "Break on entrypoint",
		options = "loader,entry,constructor,main",
	},
}

@(rodata, private = "file")
DEBUG_FOLLOW_SETTINGS := [?]Setting {
	{
		kind = .Boolean,
		name = "dbg.rebase",
		value = "true",
		description = "Rebase analysis/meta/comments/flags when reopening file in debugger",
	},
}

@(rodata, private = "file")
DEBUG_TRACE_SETTINGS := [?]Setting {
	{
		kind = .Boolean,
		name = "dbg.trace.inrange",
		value = "false",
		description = "While tracing, avoid following calls outside specified range",
	},
	{kind = .Boolean, name = "dbg.trace.libs", value = "true", description = "Trace library code too"},
	{kind = .Boolean, name = "dbg.exitkills", value = "true", description = "Kill process on exit"},
	{name = "dbg.exe.path", value = "", description = "Path to binary being debugged"},
	{name = "dbg.execs", value = "false", set = set_dbg_execs, description = "Stop execution if new thread is created"},
	{
		kind = .Integer,
		name = "dbg.gdb.page_size",
		number = 4096,
		set = set_dbg_gdb_page_size,
		description = "Page size on gdb target (useful for QEMU)",
	},
	{
		kind = .Integer,
		name = "dbg.gdb.retries",
		number = 10,
		set = set_dbg_gdb_retries,
		description = "Number of retries before gdb packet read times out",
	},
	{name = "dbg.consbreak", value = "false", set = set_dbg_consbreak, description = "Kill process on ^C"},
	{kind = .Boolean, name = "dbg.bpsysign", value = "false", description = "Ignore system breakpoints"},
	{kind = .Integer, name = "dbg.btdepth", number = 128, set = set_dbg_btdepth, description = "Depth of backtrace"},
	{name = "dbg.trace", value = "false", set = set_dbg_trace, description = "Trace program execution (see asm.trace)"},
	{kind = .Integer, name = "dbg.trace.tag", set = set_dbg_trace_tag, description = "Trace tag"},
}

@(private)
add_debug_settings :: proc "contextless" (core: ^Core) -> bool {
	add_settings(core, DEBUG_SETTINGS[:]) or_return
	distance := u64(FOLLOW_DISTANCE_LARGE_SCREEN if core.cons.rows > LARGE_SCREEN_ROWS else FOLLOW_DISTANCE)
	config.rz_config_set_i(core.config, "dbg.follow", distance)
	config.rz_config_desc(
		core.config,
		"dbg.follow",
		"Follow program counter when pc >= core->offset + dbg.follow",
	)
	add_settings(core, DEBUG_FOLLOW_SETTINGS[:]) or_return
	config.rz_config_add_bind(
		core.config,
		"dbg.swstep",
		"Force use of software steps (code analysis+breakpoint)",
		u32(config.Type.Boolean),
		get_dbg_swstep,
		set_dbg_swstep,
		nil,
		core,
	) or_return
	return add_settings(core, DEBUG_TRACE_SETTINGS[:])
}

@(private = "file")
get_dbg_swstep :: proc "c" (user, value: rawptr) -> c.bool {
	(^c.bool)(value)^ = (^Core)(user).dbg.swstep
	return true
}

@(private = "file")
set_dbg_swstep :: proc "c" (user, value: rawptr) -> c.bool {
	(^Core)(user).dbg.swstep = (^c.bool)(value)^
	return true
}

// Attaches again, because the plugins pass these options to the system then.
@(private = "file")
update_tracing :: proc "contextless" (core: ^Core) {
	if core.bin.is_debugger != 0 {
		debug.rz_debug_attach(core.dbg, core.dbg.pid)
	}
}

@(private)
set_dbg_forks :: proc "c" (user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	core.dbg.trace_forks = node_integer(data)
	update_tracing(core)
	return true
}

@(private)
set_dbg_execs :: proc "c" (user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	core.dbg.trace_execs = node_integer(data)
	update_tracing(core)
	return true
}

@(private)
set_dbg_clone :: proc "c" (user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	core.dbg.trace_clone = node_integer(data)
	update_tracing(core)
	return true
}

@(private)
set_dbg_aftersyscall :: proc "c" (user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	core.dbg.trace_aftersyscall = node_integer(data)
	update_tracing(core)
	return true
}

// Other values are accepted, but do not change the parser of the debugger.
@(private)
set_dbg_malloc :: proc "c" (user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	if core.dbg == nil {
		return true
	}
	switch node_text(data) {
	case "jemalloc":
		core.dbg.malloc = "jemalloc"
	case "glibc":
		core.dbg.malloc = "glibc"
	}
	return true
}

@(private)
set_dbg_btalgo :: proc "c" (user, data: rawptr) -> c.bool {
	if asks_for_options(user, data) {
		return false
	}
	replace_text(&(^Core)(user).dbg.btalgo, node_text(data))
	return true
}

@(private)
set_dbg_libs :: proc "c" (user, data: rawptr) -> c.bool {
	replace_text(&(^Core)(user).dbg.glob_libs, node_text(data))
	return true
}

@(private)
set_dbg_unlibs :: proc "c" (user, data: rawptr) -> c.bool {
	replace_text(&(^Core)(user).dbg.glob_unlibs, node_text(data))
	return true
}

@(private)
set_dbg_profile :: proc "c" (user, data: rawptr) -> c.bool {
	replace_text(&(^Core)(user).io.runprofile, text_or_nil(node_text(data)))
	return true
}

@(private)
set_dbg_args :: proc "c" (user, data: rawptr) -> c.bool {
	replace_text(&(^Core)(user).io.args, text_or_nil(node_text(data)))
	return true
}

@(private)
set_dbg_backend :: proc "c" (user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	backend := node_text(data)
	if backend == "?" {
		state: Command_Output
		rz_cmd_state_output_init(&state, .Quiet, core)
		rz_core_debug_plugins_print(core, &state)
		rz_cmd_state_output_print(&state, core.cons)
		rz_cmd_state_output_fini(&state)
		return false
	}
	if backend == "bf" {
		config.rz_config_set(core.config, "asm.arch", "bf")
	}
	debug.rz_debug_use(core.dbg, backend)
	return true
}

// Passes an option to the server if the current file is a connection to gdb.
@(private = "file")
configure_gdb :: proc "contextless" (core: ^Core, option: cstring, value: u64) {
	descriptor := core.io.descriptor
	if descriptor == nil || descriptor.plugin == nil || descriptor.plugin.name == nil || descriptor.plugin.name != "gdb" {
		return
	}
	command: [64]u8
	libc.snprintf(raw_data(&command), len(command), "%s %lld", option, value)
	util.free(rawptr(io.rz_io_system(core.io, cstring(raw_data(&command)))))
}

@(private)
set_dbg_gdb_page_size :: proc "c" (user, data: rawptr) -> c.bool {
	size := (^config.Node)(data).i_value
	if size < MIN_GDB_PACKET_SIZE {
		return false
	}
	configure_gdb((^Core)(user), "page_size", size)
	return true
}

@(private)
set_dbg_gdb_retries :: proc "c" (user, data: rawptr) -> c.bool {
	count := (^config.Node)(data).i_value
	if count == 0 {
		return false
	}
	configure_gdb((^Core)(user), "retries", count)
	return true
}

@(private)
set_dbg_verbose :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).dbg.verbose = node_boolean(data)
	return true
}

@(private)
set_dbg_bpinmaps :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).dbg.bp.bpinmaps = node_boolean(data)
	return true
}

@(private)
set_dbg_threads :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).dbg.stop_all_threads = node_integer(data)
	return true
}

@(private)
set_dbg_follow_child :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).dbg.follow_child = node_integer(data)
	return true
}

@(private)
set_dbg_trace_continue :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).dbg.trace_continue = node_boolean(data)
	return true
}

@(private)
set_dbg_create_new_console :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).dbg.create_new_console = node_boolean(data)
	return true
}

@(private)
set_dbg_consbreak :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).dbg.consbreak = node_boolean(data)
	return true
}

@(private)
set_dbg_btdepth :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).dbg.btdepth = node_integer(data)
	return true
}

@(private)
set_dbg_trace :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).dbg.trace.enabled = node_integer(data)
	return true
}

@(private)
set_dbg_trace_tag :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).dbg.trace.tag = node_integer(data)
	return true
}
