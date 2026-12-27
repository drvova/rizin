// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The variables cfg.*, prj.*, time.*, log.*, diff.*, dir.*, and http.*.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import config "rz:config/odin"
import debug "rz:debug/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private)
DATA_DIRECTORY :: #config(RZ_SDB, "share/rizin")
@(private = "file")
MAGIC_DIRECTORY :: DATA_DIRECTORY + "/magic"
@(private = "file")
PROJECTS_DIRECTORY :: DATA_DIRECTORY + "/projects"
@(private = "file")
PLUGINS_DIRECTORY :: #config(RZ_PLUGINS, "lib/rizin/plugins")
@(private = "file")
WWW_DIRECTORY :: #config(RZ_WWWROOT, "share/rizin/www")

@(private = "file")
LOG_LEVELS :: "0:DEBUG, 1:VERBOSE, 2:INFO, 3:WARN, 4:ERROR, 5:FATAL)"
@(private = "file")
RELEASE_LOG_LEVELS :: "1:VERBOSE, 2:INFO, 3:WARN, 4:ERROR, 5:FATAL)"
@(private = "file")
LOG_LEVEL_DESCRIPTION :: "Target log level/severity (" + (LOG_LEVELS when LOG_DEBUG_MESSAGES else RELEASE_LOG_LEVELS)

@(rodata, private)
GENERAL_SETTINGS := [?]Setting {
	{name = "prj.file", value = "", description = "Path of the currently opened project"},
	{kind = .Boolean, name = "prj.compress", value = "false", description = "Compress the project file while saving"},
	{kind = .Boolean, name = "cfg.plugins", value = "true", description = "Load plugins at startup"},
	{
		name = "time.fmt",
		value = "%Y-%m-%d %H:%M:%S %z",
		set = set_time_fmt,
		description = "Date format (%Y-%m-%d %H:%M:%S %z)",
	},
	{
		kind = .Integer,
		name = "time.zone",
		set = set_time_zone,
		description = "Time zone, in hours relative to GMT: +2, -1,..",
	},
	{name = "cfg.debug", value = "false", set = set_cfg_debug, description = "Debugger mode"},
	{name = "cfg.editor", value = "vi", environment = "EDITOR", description = "Select default editor program"},
	{name = "cfg.user", compute = user_name, description = "Set current username/pid"},
	{name = "cfg.fortunes", value = "true", set = set_cfg_fortunes, description = "If enabled show tips at start"},
	{
		name = "cfg.fortunes.file",
		value = "tips",
		set = set_cfg_fortunes_file,
		description = "Type of fortunes to show (tips, fun)",
	},
	{kind = .Boolean, name = "cfg.fortunes.clippy", value = "false", description = "Use 'clippy' instead of 'echo'"},
	{name = "cfg.prefixdump", value = "dump", description = "Filename prefix for automated dumps"},
	{kind = .Boolean, name = "cfg.wseek", value = "false", description = "Seek after write"},
	{
		kind = .Boolean,
		name = "cfg.exit.errorcode",
		value = "false",
		description = "Exit with code 1 in batch mode (-q) if a -c command or an -i/-I script failed",
	},
	{
		kind = .Boolean,
		name = "cfg.json.status",
		value = "false",
		description = "Print a status line (see _sj) after the JSON output of each command, unless it is captured, redirected, piped or grepped",
	},
	{kind = .Integer, name = "cfg.seek.histsize", number = 63, description = "Maximum size of the seek history"},
	{
		name = "cfg.seek.silent",
		value = "false",
		description = "When true, seek movements are not logged in seek history",
	},
	{
		name = "cfg.bigendian",
		value = "true" when ODIN_ENDIAN == .Big else "false",
		set = set_cfg_bigendian,
		description = "Use little (false) or big (true) endianness",
	},
	{kind = .Integer, name = "cfg.cpuaffinity", description = "Run on cpuid"},
}

@(rodata, private)
LOG_LEVEL_SETTINGS := [?]Setting {
	{
		kind = .Integer,
		name = "log.level",
		number = i64(util.Log_Level.Warn),
		environment = "RZ_LOGLEVEL",
		set = set_log_level,
		description = LOG_LEVEL_DESCRIPTION,
	},
}

when LOG_DEBUG_MESSAGES {
	@(rodata, private)
	ABORT_LEVEL_SETTINGS := [?]Setting {
		{
			kind = .Integer,
			name = "log.abortlevel",
			number = i64(util.Log_Level.Fatal),
			environment = "RZ_ABORTLEVEL",
			set = set_log_abortlevel,
			description = "Target log level/severity when to abort. (" + LOG_LEVELS,
		},
	}
} else {
	@(rodata, private)
	ABORT_LEVEL_SETTINGS := [0]Setting{}
}

@(rodata, private)
LOG_SETTINGS := [?]Setting {
	{
		name = "log.file",
		value = "",
		environment = "RZ_LOGFILE",
		set = set_log_file,
		description = "Logging output filename / path",
	},
	{
		name = "log.show.sources",
		value = "false",
		environment = "RZ_LOGSHOWSOURCES",
		set = set_log_show_sources,
		description = "Should the log output contain src info (filename:lineno)",
	},
	{
		name = "log.colors",
		value = "false",
		environment = "RZ_LOGCOLORS",
		set = set_log_colors,
		description = "Should the log output use colors (TODO)",
	},
	{
		name = "log.events",
		value = "false",
		set = set_log_events,
		description = "Remote HTTP server to sync events with",
	},
}

@(rodata, private)
DIFF_SETTINGS := [?]Setting {
	{
		name = "diff.sort",
		value = "addr",
		set = set_diff_sort,
		description = "Specify function diff sorting column",
		options = "name,namelen,addr,size",
	},
	{kind = .Integer, name = "diff.from", description = "Set source diffing address for px (uses cc command)"},
	{kind = .Integer, name = "diff.to", description = "Set destination diffing address for px (uses cc command)"},
	{kind = .Boolean, name = "diff.bare", value = "false", description = "Never show function names in diff output"},
}

@(rodata, private)
DIRECTORY_SETTINGS := [?]Setting {
	{
		kind = .Integer,
		name = "dir.depth",
		number = 10,
		description = "Maximum depth when searching recursively for files",
	},
	{name = "dir.magic", compute = magic_directory, description = "Path to rz_magic files"},
	{name = "dir.plugins", compute = plugins_directory, description = "Path to plugin files to be loaded at startup"},
	{name = "dir.source", value = "", set = set_dir_source, description = "Path to find source files"},
	{name = "dir.types", value = "/usr/include", description = "Default path to look for cparse type files"},
	{name = "dir.libs", value = "", description = "Specify path to find libraries to load when bin.libs=true"},
	{
		name = "dir.home",
		value = "/",
		environment = "HOME",
		set = set_dir_home,
		description = "Path for the home directory",
	},
	{
		name = "dir.tmp",
		value = "",
		environment = "TMPDIR",
		set = set_dir_tmp,
		description = "Path of the tmp directory",
	},
	{name = "dir.projects", compute = projects_directory, description = "Default path for projects"},
}

@(rodata, private)
HTTP_SETTINGS := [?]Setting {
	{kind = .Boolean, name = "http.log", value = "true", description = "Show HTTP requests processed"},
	{kind = .Boolean, name = "http.colon", value = "false", description = "Only accept the : command"},
	{name = "http.logfile", value = "", description = "Specify a log file instead of stderr for http requests"},
	{kind = .Boolean, name = "http.cors", value = "false", description = "Enable CORS"},
	{name = "http.referer", value = "", description = "CSFR protection if set"},
	{kind = .Boolean, name = "http.dirlist", value = "false", description = "Enable directory listing"},
	{name = "http.allow", value = "", description = "Only accept clients from the comma separated IP list"},
	{name = "http.browser", compute = web_browser, description = "Command to open HTTP URLs"},
	{kind = .Integer, name = "http.maxsize", description = "Maximum file size for upload"},
	{name = "http.index", value = "index.html", description = "Main html file to check in directory"},
	{name = "http.bind", value = "localhost", description = "Server address"},
	{name = "http.homeroot", compute = home_www_directory, description = "http home root directory"},
	{name = "http.root", compute = www_directory, description = "http root directory"},
	{name = "http.port", value = "9090", description = "HTTP server port"},
	{
		kind = .Integer,
		name = "http.timeout",
		number = 3,
		description = "Disconnect clients after N seconds of inactivity",
	},
	{
		kind = .Integer,
		name = "http.stop.after",
		description = "Stops the http server after N seconds if there are no client connected",
	},
	{kind = .Boolean, name = "http.verbose", value = "false", description = "Output server logs to stdout"},
	{
		kind = .Boolean,
		name = "http.upget",
		value = "false",
		description = "/up/ answers GET requests, in addition to POST",
	},
	{kind = .Boolean, name = "http.upload", value = "false", description = "Enable file uploads to /up/<filename>"},
	{name = "http.uri", value = "", description = "Address of HTTP proxy"},
	{kind = .Boolean, name = "http.auth", value = "false", description = "Enable/Disable HTTP Authentification"},
	{
		name = "http.authfile",
		value = "",
		environment = "RZ_HTTP_AUTHFILE",
		description = "HTTP Authentification user file",
	},
	{name = "http.uproot", compute = temporary_directory, description = "Path where files are uploaded"},
}

@(private = "file")
Web_Browser :: struct {
	path, command: cstring,
}

@(rodata, private = "file")
WEB_BROWSERS := [?]Web_Browser {
	{"/usr/bin/openURL", "/usr/bin/openURL"},
	{"/system/bin/toolbox", "LD_LIBRARY_PATH=/system/lib am start -a android.intent.action.VIEW -d"},
	{"/usr/bin/xdg-open", "xdg-open"},
	{"/usr/bin/open", "open"},
}

@(private = "file")
web_browser :: proc "contextless" (core: ^Core) -> cstring {
	for browser in WEB_BROWSERS {
		if util.rz_file_exists(browser.path) {
			return util.rz_str_dup(browser.command)
		}
	}
	return util.rz_str_dup("firefox")
}

@(private = "file")
user_name :: proc "contextless" (core: ^Core) -> cstring {
	return cstring(util.rz_sys_whoami(nil))
}

@(private = "file")
magic_directory :: proc "contextless" (core: ^Core) -> cstring {
	return cstring(util.rz_path_system(core.sys_path, MAGIC_DIRECTORY))
}

@(private = "file")
plugins_directory :: proc "contextless" (core: ^Core) -> cstring {
	return cstring(util.rz_path_system(core.sys_path, PLUGINS_DIRECTORY))
}

@(private = "file")
projects_directory :: proc "contextless" (core: ^Core) -> cstring {
	return cstring(util.rz_path_home_prefix(PROJECTS_DIRECTORY))
}

@(private = "file")
home_www_directory :: proc "contextless" (core: ^Core) -> cstring {
	return cstring(util.rz_path_home_prefix(WWW_DIRECTORY))
}

@(private = "file")
www_directory :: proc "contextless" (core: ^Core) -> cstring {
	return cstring(util.rz_path_system(core.sys_path, WWW_DIRECTORY))
}

@(private = "file")
temporary_directory :: proc "contextless" (core: ^Core) -> cstring {
	return cstring(util.rz_file_tmpdir())
}

@(private)
set_time_fmt :: proc "c" (user, data: rawptr) -> c.bool {
	format := &(^Core)(user).print.datefmt
	libc.snprintf(raw_data(format), len(format), "%s", node_text(data))
	return true
}

@(private)
set_cfg_debug :: proc "c" (user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	is_debug := node_boolean(data)
	if core.io != nil {
		config.rz_config_set_b(core.config, "io.va", !is_debug)
	}
	core.bin.is_debugger = c.int(core.dbg != nil && is_debug)
	if core.bin.is_debugger == 0 {
		debug.rz_debug_use(core.dbg, nil)
		return true
	}
	backend := config.rz_config_get(core.config, "dbg.backend")
	debug.rz_debug_use(core.dbg, backend)
	if backend == "bf" {
		config.rz_config_set(core.config, "asm.arch", "bf")
	}
	if core.file != nil {
		pid := io.rz_io_fd_get_pid(core.io, core.file.fd)
		tid := io.rz_io_fd_get_tid(core.io, core.file.fd)
		debug.rz_debug_select(core.dbg, pid, tid)
	}
	return true
}

@(private)
set_cfg_fortunes :: proc "c" (user, data: rawptr) -> c.bool {
	if node_text(data) == "?" {
		rz_core_fortune_list((^Core)(user))
		return false
	}
	return true
}

@(private)
set_cfg_fortunes_file :: proc "c" (user, data: rawptr) -> c.bool {
	if node_text(data) == "?" {
		rz_core_fortune_list_types((^Core)(user).cons)
		return false
	}
	return true
}

@(private)
set_cfg_bigendian :: proc "c" (user, data: rawptr) -> c.bool {
	return rz_core_set_endianness((^Core)(user), node_boolean(data))
}

@(private)
set_log_level :: proc "c" (user, data: rawptr) -> c.bool {
	util.rz_log_set_level(util.Log_Level(node_integer(data)))
	return true
}

when LOG_DEBUG_MESSAGES {
	@(private)
	set_log_abortlevel :: proc "c" (user, data: rawptr) -> c.bool {
		util.rz_log_set_abortlevel(util.Log_Level(node_integer(data)))
		return true
	}
}

@(private)
set_log_file :: proc "c" (user, data: rawptr) -> c.bool {
	if util.rz_log_set_file(node_text(data)) {
		return true
	}
	util.rz_log(#procedure, #file, #line, .Error, nil, "log.file: cannot open '%s'\n", node_text(data))
	return false
}

// Numbers are not accepted as booleans.
@(private = "file")
parse_boolean :: proc "contextless" (text: cstring) -> (value: c.bool, ok: c.bool) {
	value = util.rz_str_is_true(text)
	return value, value || util.rz_str_is_false(text)
}

@(private)
set_log_show_sources :: proc "c" (user, data: rawptr) -> c.bool {
	value, ok := parse_boolean(node_text(data))
	if ok {
		util.rz_log_set_show_sources(value)
	}
	return ok
}

@(private)
set_log_colors :: proc "c" (user, data: rawptr) -> c.bool {
	value, ok := parse_boolean(node_text(data))
	if ok {
		util.rz_log_set_colors(value)
	}
	return ok
}

@(private = "file")
compare_function_names :: proc "c" (value, other, user: rawptr) -> c.int {
	a, b := (^arch.Analysis_Function)(value), (^arch.Analysis_Function)(other)
	return libc.strcmp(a.name, b.name) if a.name != nil && b.name != nil else 0
}

@(private = "file")
compare_function_name_lengths :: proc "c" (value, other, user: rawptr) -> c.int {
	a, b := (^arch.Analysis_Function)(value), (^arch.Analysis_Function)(other)
	if a.name == nil || b.name == nil {
		return 0
	}
	return compare_addresses(u64(libc.strlen(a.name)), u64(libc.strlen(b.name)))
}

@(private = "file")
compare_function_addresses :: proc "c" (value, other, user: rawptr) -> c.int {
	return compare_addresses((^arch.Analysis_Function)(value).addr, (^arch.Analysis_Function)(other).addr)
}

@(private = "file")
compare_function_sizes :: proc "c" (value, other, user: rawptr) -> c.int {
	size := arch.rz_analysis_function_realsize((^arch.Analysis_Function)(value))
	other_size := arch.rz_analysis_function_realsize((^arch.Analysis_Function)(other))
	return compare_addresses(size, other_size)
}

@(private)
set_diff_sort :: proc "c" (user, data: rawptr) -> c.bool {
	analysis := (^Core)(user).analysis
	switch column := node_text(data); column {
	case "name":
		arch.rz_analysis_set_column_sort(analysis, compare_function_names)
	case "namelen":
		arch.rz_analysis_set_column_sort(analysis, compare_function_name_lengths)
	case "addr":
		arch.rz_analysis_set_column_sort(analysis, compare_function_addresses)
	case "size":
		arch.rz_analysis_set_column_sort(analysis, compare_function_sizes)
	case:
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: diff.sort: invalid value (%s), supported only `name, namelen, addr, size`\n",
			column,
		)
		return false
	}
	return true
}

@(private)
set_dir_source :: proc "c" (user, data: rawptr) -> c.bool {
	replace_text(&(^Core)(user).bin.srcdir, node_text(data))
	return true
}

@(private)
set_dir_home :: proc "c" (user, data: rawptr) -> c.bool {
	util.rz_sys_setenv("HOME", node_text(data))
	return true
}

@(private)
set_dir_tmp :: proc "c" (user, data: rawptr) -> c.bool {
	util.rz_sys_setenv("TMPDIR", text_or_nil(node_text(data)))
	return true
}

@(private)
set_time_zone :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).print.datezone = node_integer(data)
	return true
}

@(private)
set_log_events :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).log_events = node_boolean(data)
	return true
}
