// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Runs scripts: files with commands of Rizin, and programs which use it through a pipe.
package rz_core

import "core:c"
import "core:strings"
import "core:sys/posix"
import arch "rz:arch/odin"
import config "rz:config/odin"
import lang "rz:lang/odin"
import types "rz:type/odin"
import util "rz:util/odin"

when ODIN_OS != .Linux {
	#panic("the way to start programs with a script on Windows is missing")
}

@(private = "file")
Interpreter :: struct {
	extension: string,
	program:   cstring,
}

@(rodata, private = "file")
INTERPRETERS := [?]Interpreter {
	{"js", "node"},
	{"exe", "wine"},
	{"zig", "zig run"},
	{"d", "dmd -run"},
	{"go", "go run"},
	{"rb", "ruby"},
	{"pl", "perl"},
	{"py", "python"},
}

@(private = "file")
run_with_language :: proc "contextless" (core: ^Core, file: cstring) -> bool {
	rz_core_sysenv_begin(core)
	return lang.rz_lang_run_file(core.lang, file) != 0
}

@(private = "file")
run_with_program :: proc "contextless" (core: ^Core, program, file: cstring) {
	command := util.rz_str_newf("%s '%s'", program, file)
	defer util.free(rawptr(command))
	lang.rz_lang_use(core.lang, "pipe")
	run_with_language(core, command)
}

// The path of the program in the first line of a file, or nil
@(private = "file")
hashbang_program :: proc "contextless" (file: cstring) -> cstring {
	fd := util.rz_sys_open(file, c.int(posix.O_RDONLY), 0)
	if fd == -1 {
		return nil
	}
	defer posix.close(posix.FD(fd))
	line: [128]u8
	if posix.read(posix.FD(fd), raw_data(&line), len(line) - 1) < 1 {
		return nil
	}
	text := string(cstring(raw_data(&line)))
	if len(text) < 3 || text[:3] != "#!/" {
		return nil
	}
	path := text[2:]
	if end := strings.index_byte(path, '\n'); end >= 0 {
		path = path[:end]
	}
	if end := strings.index_byte(path, ' '); end >= 0 {
		path = path[:end]
	}
	return util.rz_str_ndup(raw_data(path), len(path))
}

// Runs a file by its extension or the program in its first line. Returns false if neither is known.
@(private = "file")
run_foreign_script :: proc "contextless" (core: ^Core, file: cstring) -> bool {
	dot := util.rz_str_lchr(file, '.')
	if dot == nil {
		program := hashbang_program(file)
		if program == nil {
			return false
		}
		run_with_program(core, program, file)
		util.free(rawptr(program))
		return true
	}
	extension := string(cstring(([^]u8)(dot)[1:]))
	for interpreter in INTERPRETERS {
		if interpreter.extension == extension {
			run_with_program(core, interpreter.program, file)
			return true
		}
	}
	switch extension {
	case "vala":
		lang.rz_lang_use(core.lang, "vala")
		run_with_language(core, file)
		return true
	case "sh":
		shell := util.rz_sys_getenv("SHELL")
		run_with_program(core, cstring(shell) if shell != nil else "sh", file)
		util.free(shell)
		return true
	}
	return false
}

@(private = "file")
run_editor :: proc "contextless" (core: ^Core) -> bool {
	text := rz_core_editor(core, nil, nil)
	if text == nil {
		return false
	}
	defer util.free(rawptr(text))
	return rz_core_cmd_lines(core, text) != 0
}

// Starts the web server with a page as its index.
@(private = "file")
run_page :: proc "contextless" (core: ^Core, file: cstring) {
	index := util.rz_str_dup(config.rz_config_get(core.config, "http.index"))
	defer util.free(rawptr(index))
	path := util.rz_file_abspath(file)
	config.rz_config_set(core.config, "http.index", cstring(path))
	util.free(path)
	rz_core_rtr_http(core, true)
	config.rz_config_set(core.config, "http.index", index)
}

@(private = "file")
run_c_file :: proc "contextless" (core: ^Core, file: cstring) {
	if !lang.rz_lang_use(core.lang, "c") {
		util.rz_log(#procedure, #file, #line, .Error, nil, "No interpreter with name 'c'\n")
		return
	}
	arguments := [1]cstring{file}
	lang.rz_lang_set_argv(core.lang, 1, raw_data(&arguments))
	lang.rz_lang_run_file(core.lang, file)
}

@(private = "file")
load_types :: proc "contextless" (core: ^Core, file: cstring) -> bool {
	directory := config.rz_config_get(core.config, "dir.types")
	message: cstring
	result := types.rz_type_parse_file(arch.rz_analysis_get_type_db(core.analysis), file, directory, &message)
	if message != nil {
		util.rz_str_trim_tail(([^]u8)(message))
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: %s\n", message)
		util.free(rawptr(message))
	}
	return result == 0
}

@(private = "file")
run_file :: proc "contextless" (core: ^Core, file: cstring) -> bool {
	switch {
	case file == "-":
		return run_editor(core)
	case bool(util.rz_str_endswith(file, ".html")):
		run_page(core, file)
		return true
	case bool(util.rz_str_endswith(file, ".c")):
		run_c_file(core, file)
		return true
	case bool(util.rz_file_is_c(file)):
		return load_types(core, file)
	}
	if plugin := lang.rz_lang_get_by_extension(core.lang, file); plugin != nil {
		lang.rz_lang_use(core.lang, plugin.name)
		return run_with_language(core, file)
	}
	return run_foreign_script(core, file) || rz_core_cmd_file(core, file) != 0
}

// Runs a script of Rizin or of any language that is known by its extension, a header with types,
// or the text which the user writes in an editor for `-`. A script can not run itself.
@(export)
rz_core_run_script :: proc "c" (core: ^Core, file: cstring) -> c.bool {
	if !util.precondition(file != nil) {
		return false
	}
	next := core.scriptstack.head
	for running in next_list_value(&next, cstring) {
		if running == file {
			util.rz_log(#procedure, #file, #line, .Warn, nil, "Ignored nested source: '%s'\n", file)
			return false
		}
	}
	util.rz_list_push(core.scriptstack, rawptr(util.rz_str_dup(file)))
	defer util.free(util.rz_list_pop(core.scriptstack))
	return c.bool(run_file(core, file))
}
