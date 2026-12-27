// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The command which runs scripts of other languages (#!), with a prompt for them.
package rz_core

import "core:c"
import "core:c/libc"
import cons "rz:cons/odin"
import lang "rz:lang/odin"
import util "rz:util/odin"

// Returns the installed interpreters. The caller owns the result.
@(export)
rz_hash_bang_details_cb :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> [^]Detail {
	details := ([^]Detail)(util.calloc(2, size_of(Detail)))
	if details == nil {
		return nil
	}
	plugins := core.lang.plugins
	details[0].name = util.rz_str_dup("Available interpreters")
	details[0].entries = ([^]Detail_Entry)(util.calloc(c.size_t(list_length(plugins)) + 1, size_of(Detail_Entry)))
	if details[0].name == nil || details[0].entries == nil {
		rz_cmd_desc_details_free(details)
		return nil
	}
	i := 0
	node := plugins.head
	for plugin in next_list_value(&node, ^lang.Plugin) {
		entry := &details[0].entries[i]
		entry.text = util.rz_str_dup("#!")
		entry.arg_str = util.rz_str_dup(plugin.name)
		entry.comment = util.rz_str_newf("%s (%s)", plugin.description, plugin.license)
		if entry.text == nil || entry.arg_str == nil || entry.comment == nil {
			rz_cmd_desc_details_free(details)
			return nil
		}
		i += 1
	}
	return details
}

@(private = "file")
print_prompt_help :: proc "contextless" (language: ^lang.Lang) {
	libc.fprintf(
		libc.stderr,
		"  ?        - show this help message\n" +
		"  !command - run system command\n" +
		"  . file   - interpret file\n" +
		"  q        - quit prompt\n",
	)
	libc.fprintf(libc.stderr, "%s example:\n", language.current.name)
	if language.current.help != nil {
		libc.fprintf(libc.stderr, "%s", language.current.help^)
	}
	if list_is_empty(language.definitions) {
		return
	}
	libc.fprintf(libc.stderr, "variables:\n")
	node := language.definitions.head
	for definition in next_list_value(&node, ^lang.Definition) {
		libc.fprintf(libc.stderr, "  %s %s\n", definition.type, definition.name)
	}
}

// Reads and runs lines until the end of the input or the command "q".
@(private = "file")
run_prompt :: proc "contextless" (language: ^lang.Lang, console: ^cons.Cons) {
	buffer: [1024]u8 = ---
	line := console.line
	for {
		cons.rz_cons_flush(console)
		libc.snprintf(raw_data(&buffer), len(buffer) - 1, "%s> ", language.current.name)
		cons.rz_line_set_prompt(line, cstring(raw_data(&buffer)))
		input := cons.rz_line_readline(line)
		if input == nil {
			libc.clearerr(libc.stdin)
			libc.printf("\n")
			return
		}
		cons.rz_line_hist_add(line, input)
		// The input belongs to the line, which a script can change
		util.rz_str_ncpy(raw_data(&buffer), input, len(buffer))
		code := cstring(raw_data(&buffer))
		switch {
		case buffer[0] == '!':
			if buffer[1] != 0 && libc.system(cstring(raw_data(buffer[1:]))) == -1 {
				util.rz_log(
					#procedure,
					#file,
					#line,
					.Warn,
					nil,
					"rz_sys_system(buf + 1) at %s:%d failed: %s\n",
					cstring(#file),
					c.int(#line),
					cstring(libc.strerror(libc.errno()^)),
				)
			}
		case util.rz_str_startswith(code, ". "):
			file := util.rz_file_abspath(cstring(raw_data(buffer[2:])))
			if file != nil {
				lang.rz_lang_run_file(language, cstring(file))
				util.free(file)
			}
		case code == "q":
			return
		case code == "?":
			print_prompt_help(language)
		case:
			lang.rz_lang_run(language, code, c.int(len(code)))
		}
	}
}

// The prompt has an own history and no completion.
@(private = "file")
open_prompt :: proc "contextless" (language: ^lang.Lang, console: ^cons.Cons) {
	if language == nil || language.current == nil {
		return
	}
	if language.current.prompt != nil && language.current.prompt(language) != 0 {
		return
	}
	line := console.line
	history := line.history
	completion := line.completion
	sdbshell_hist := line.sdbshell_hist
	sdbshell_hist_iter := line.sdbshell_hist_iter
	prompt := cons.rz_line_get_prompt(line)
	line.completion = {}
	line.history = {}
	line.sdbshell_hist = nil

	run_prompt(language, console)

	cons.rz_line_hist_free(line)
	line.sdbshell_hist = sdbshell_hist
	line.sdbshell_hist_iter = sdbshell_hist_iter
	cons.rz_line_set_prompt(line, text_or_empty(prompt))
	line.completion = completion
	line.history = history
	util.free(rawptr(prompt))
}

@(export)
rz_hash_bang_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	plugin := lang.rz_lang_get_by_name(core.lang, argv[1])
	if plugin == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "No interpreter with name '%s'\n", argv[1])
		return .Error
	}
	core.lang.current = plugin
	if argc <= 2 {
		if !cons.rz_cons_is_interactive(core.cons) {
			report_error("scr.interactive required to run the rlang prompt\n")
			return .Error
		}
		open_prompt(core.lang, core.cons)
		return .Ok
	}
	if lang.rz_lang_set_argv(core.lang, argc - 2, argv[2:]) {
		lang.rz_lang_run_file(core.lang, argv[2])
	} else {
		// The plugin does not support arguments
		file := util.rz_str_array_join(argv[2:], c.size_t(argc - 2), " ")
		lang.rz_lang_run_file(core.lang, cstring(file))
		util.free(file)
	}
	return .Ok
}
