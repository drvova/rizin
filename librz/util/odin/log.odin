// SPDX-FileCopyrightText: 2024 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2007-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2007-2018 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import "core:sys/posix"

when ODIN_OS != .Linux {
	#panic("The lock of the log relies on a mutex whose initial value is zero")
}

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_sys_fopen :: proc(path, mode: cstring) -> ^libc.FILE ---
	fputs :: proc(text: cstring, file: ^libc.FILE) -> c.int ---
	pthread_mutex_lock :: proc(mutex: ^posix.pthread_mutex_t) -> c.int ---
	pthread_mutex_unlock :: proc(mutex: ^posix.pthread_mutex_t) -> c.int ---
}

@(private = "file")
BUILD_DEBUG :: #config(RZ_BUILD_DEBUG, false)

// The last argument is the va_list of the message.
Log_Callback :: proc "c" (
	output, function, file: cstring,
	line: u32,
	level: Log_Level,
	tag, format: cstring,
	#c_vararg args: ..any,
)

// The tags of the levels from Debug to Fatal, without and with colors.
@(private = "file", rodata)
level_tags := [2][6]cstring {
	{"DEBUG", "VERBOSE", "INFO", "WARNING", "ERROR", "FATAL"},
	{
		"\x1b[34mDEBUG\x1b[0m",
		"\x1b[32mVERBOSE\x1b[0m",
		"\x1b[36mINFO\x1b[0m",
		"\x1b[33mWARNING\x1b[0m",
		"\x1b[31mERROR\x1b[0m",
		"\x1b[35mFATAL\x1b[0m",
	},
}

@(private = "file")
Log_Config :: struct {
	callbacks:    ^List,
	level:        Log_Level,
	// Only used if BUILD_DEBUG is set.
	abort_level:  Log_Level,
	show_sources: bool,
	show_colors:  bool,
	file:         ^libc.FILE,
}

@(private = "file")
config := Log_Config {
	level       = .Warn,
	abort_level = .Fatal,
}

// Protects config and the output. Not recursive, so nothing may log while it is
// held, which includes the callbacks. Zero is PTHREAD_MUTEX_INITIALIZER.
@(private = "file")
log_lock: posix.pthread_mutex_t

@(private = "file")
is_below :: #force_inline proc "contextless" (level, limit: Log_Level) -> bool {
	return u32(level) < u32(limit)
}

@(private = "file")
is_quiet :: #force_inline proc "contextless" (level: Log_Level) -> bool {
	when BUILD_DEBUG {
		return is_below(level, config.level) && is_below(level, config.abort_level)
	} else {
		return is_below(level, config.level)
	}
}

// Counterpart of rz_sys_breakpoint(), which is a macro.
sys_breakpoint :: #force_inline proc "contextless" () {
	intrinsics.debug_trap()
}

@(export)
rz_log_set_level :: proc "c" (level: Log_Level) {
	pthread_mutex_lock(&log_lock)
	config.level = level
	pthread_mutex_unlock(&log_lock)
}

@(export)
rz_log_get_level :: proc "c" () -> Log_Level {
	return config.level
}

// Messages of this level or above stop the program. Has no effect in release
// builds.
@(export)
rz_log_set_abortlevel :: proc "c" (level: Log_Level) {
	when BUILD_DEBUG {
		pthread_mutex_lock(&log_lock)
		config.abort_level = level
		pthread_mutex_unlock(&log_lock)
	}
}

// Append all messages to the file as well, or to no file if name is nil or empty.
@(export)
rz_log_set_file :: proc "c" (name: cstring) -> c.bool {
	pthread_mutex_lock(&log_lock)
	defer pthread_mutex_unlock(&log_lock)
	if config.file != nil {
		libc.fclose(config.file)
		config.file = nil
	}
	if name == nil || ([^]u8)(name)[0] == 0 {
		return true
	}
	config.file = rz_sys_fopen(name, "a+")
	if config.file == nil {
		config.file = rz_sys_fopen(name, "w+")
	}
	return config.file != nil
}

// Show the function and the line which logged a message.
@(export)
rz_log_set_show_sources :: proc "c" (show_sources: c.bool) {
	pthread_mutex_lock(&log_lock)
	config.show_sources = show_sources
	pthread_mutex_unlock(&log_lock)
}

@(export)
rz_log_set_colors :: proc "c" (show_colors: c.bool) {
	pthread_mutex_lock(&log_lock)
	config.show_colors = show_colors
	pthread_mutex_unlock(&log_lock)
}

// Pass messages to the callback instead of printing them. It is only added once.
@(export)
rz_log_add_callback :: proc "c" (callback: Log_Callback) {
	if callback == nil {
		return
	}
	pthread_mutex_lock(&log_lock)
	defer pthread_mutex_unlock(&log_lock)
	if config.callbacks == nil {
		config.callbacks = rz_list_new()
		if config.callbacks == nil {
			return
		}
	}
	if !rz_list_contains(config.callbacks, rawptr(callback)) {
		rz_list_append(config.callbacks, rawptr(callback))
	}
}

@(export)
rz_log_del_callback :: proc "c" (callback: Log_Callback) {
	if callback == nil {
		return
	}
	pthread_mutex_lock(&log_lock)
	defer pthread_mutex_unlock(&log_lock)
	if config.callbacks != nil {
		rz_list_delete_val(config.callbacks, rawptr(callback))
	}
}

// Returns nil if there is not enough memory.
@(private = "file")
format_message :: proc "contextless" (
	function, file: cstring,
	line: u32,
	level: Log_Level,
	tag, format: cstring,
	arguments: ^c.va_list,
) -> cstring {
	tag := tag
	if tag == nil {
		tags := &level_tags[int(config.show_colors)]
		tag = tags[level] if u32(level) < len(tags) else ""
	}
	message: String_Buffer
	rz_strbuf_append(&message, tag)
	if ([^]u8)(tag)[0] != 0 {
		rz_strbuf_append(&message, ": ")
	}
	if config.show_sources {
		rz_strbuf_appendf(&message, "%s in %s:%i: ", function, file, c.int(line))
	}
	rz_strbuf_vappendf(&message, format, va_list_argument(arguments))
	return cstring(rz_strbuf_drain_nofree(&message))
}

// Log a message, unless its level is below the current one. It goes to out if
// that is set, where the caller has to free it, otherwise to the callbacks, or
// to stderr if there are none. If tag is nil, the one of the level is used.
@(export)
rz_vlog :: proc "c" (
	function, file: cstring,
	line: u32,
	level: Log_Level,
	tag: cstring,
	out: ^cstring,
	format: cstring,
	arguments: Va_List_Argument,
) {
	if is_quiet(level) {
		return
	}
	arguments := arguments
	list := va_list_pointer(&arguments)
	again: c.va_list
	intrinsics.c_va_copy(&again, list)
	defer intrinsics.c_va_end(&again)

	message := format_message(function, file, line, level, tag, format, list)
	if message == nil {
		return
	}
	defer free(rawptr(message))

	pthread_mutex_lock(&log_lock)
	defer pthread_mutex_unlock(&log_lock)
	if out != nil {
		out^ = rz_str_dup(message)
	} else if config.callbacks != nil && config.callbacks.length > 0 {
		for node := config.callbacks.head; node != nil; node = node.next {
			callback := (Log_Callback)(node.val)
			callback(message, function, file, line, level, nil, format, va_list_argument(&again))
		}
	} else {
		fputs(message, libc.stderr)
	}
	if config.file != nil {
		fputs(message, config.file)
		libc.fflush(config.file)
	}
	when BUILD_DEBUG {
		if !is_below(level, config.abort_level) && level != .None {
			libc.fflush(libc.stdout)
			libc.fflush(libc.stderr)
			sys_breakpoint()
		}
	}
}

@(export)
rz_log :: proc "c" (
	function, file: cstring,
	line: u32,
	level: Log_Level,
	tag, format: cstring,
	#c_vararg args: ..any,
) {
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	defer intrinsics.c_va_end(&arguments)
	rz_vlog(function, file, line, level, tag, nil, format, va_list_argument(&arguments))
}

// Like rz_log(), but the message is not a format.
@(export)
rz_log_str :: proc "c" (function, file: cstring, line: u32, level: Log_Level, tag, message: cstring) {
	rz_log(function, file, line, level, tag, "%s", message)
}
