// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands k, for the sdb of the session.
package rz_core

import "core:c"
import "core:c/libc"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file")
print_pair :: proc "c" (user: rawptr, pair: ^util.SdbKv) -> c.bool {
	cons.rz_cons_printf((^cons.Cons)(user), "%s=%s\n", pair.key, pair.value)
	return true
}

@(export)
rz_query_sdb_get_set_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if core.sdb == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "SDB is NULL.\n")
		return .Error
	}
	if argc == 1 {
		util.sdb_foreach(core.sdb, print_pair, core.cons)
	} else {
		rz_core_kuery_print(core, argv[1])
	}
	return .Ok
}

// Opens or creates the namespace behind a path like "analysis/meta".
@(private = "file")
open_namespace :: proc "contextless" (sdb: ^util.Sdb, path: cstring) -> ^util.Sdb {
	names := util.rz_str_dup(path)
	defer util.free(rawptr(names))
	namespace := sdb
	for name := names; name != nil; {
		separator := libc.strchr(name, '/')
		if separator != nil {
			separator[0] = 0
		}
		namespace = util.sdb_ns(namespace, name, 1)
		name = cstring(separator[1:]) if separator != nil else nil
	}
	return namespace
}

// The first entry of the history is the line that is being edited.
@(private = "file")
remember_query :: proc "contextless" (line: ^cons.Line, query: cstring) {
	history := line.sdbshell_hist
	if history == nil {
		return
	}
	if history.length == 1 || history.length > 1 && cstring(util.rz_list_get_n(history, 1)) != query {
		util.rz_list_insert(history, 1, rawptr(util.rz_str_dup(query)))
	}
	line.sdbshell_hist_iter = history.head
}

@(export)
rz_query_shell_sdb_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if core.sdb == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "SDB is NULL.\n")
		return .Error
	}
	if core.http_up != 0 || !cons.rz_cons_is_interactive(core.cons) {
		return .Error
	}
	sdb := core.sdb
	if argc > 1 {
		if namespace := open_namespace(sdb, argv[1]); namespace != nil {
			sdb = namespace
		}
	}
	line := core.cons.line
	if line.sdbshell_hist == nil {
		line.sdbshell_hist = util.rz_list_newf(util.free)
	}
	cons.rz_line_set_hist_callback(line, rz_line_hist_sdb_up, rz_line_hist_sdb_down)
	defer cons.rz_line_set_hist_callback(line, cons.rz_line_hist_cmd_up, cons.rz_line_hist_cmd_down)
	for {
		query: [1024]u8
		cons.rz_line_set_prompt(line, "[sdb]> ")
		if cons.rz_cons_fgets(core.cons, raw_data(&query), len(query), 0, nil) < 1 || query[0] == 0 {
			break
		}
		remember_query(line, cstring(raw_data(&query)))
		result := util.sdb_querys(sdb, nil, 0, cstring(raw_data(&query)))
		if result != nil {
			cons.rz_cons_println(core.cons, cstring(result))
			cons.rz_cons_flush(core.cons)
			util.free(result)
		}
	}
	return .Ok
}

@(export)
rz_sdb_namespace_dump_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	namespace := util.sdb_ns_path(core.sdb, argv[2], 0)
	if namespace == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Cannot find sdb '%s'\n", argv[2])
		return .Error
	}
	util.sdb_file(namespace, argv[1])
	util.sdb_sync(namespace)
	return .Ok
}

@(export)
rz_sdb_namespace_load_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	file, name := argv[1], argv[2]
	if !util.rz_file_exists(file) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot open file\n")
		return .Error
	}
	namespace := util.sdb_ns_path(core.sdb, name, 1)
	if namespace == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot find sdb '%s'\n", name)
		return .Error
	}
	loaded := util.sdb_new(nil, file, 0)
	if loaded == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot open sdb '%s'\n", file)
		return .Error
	}
	util.sdb_drain(namespace, loaded)
	return .Ok
}

// Appends each line of the result of a query, without an unterminated rest.
// on_line is called after each of them.
@(private = "file")
append_query_lines :: proc "contextless" (
	sdb: ^util.Sdb,
	pj: ^util.Pj,
	query: cstring,
	on_line: proc "contextless" (sdb: ^util.Sdb, pj: ^util.Pj, line: cstring) = nil,
) {
	result := util.sdb_querys(sdb, nil, 0, query)
	if result == nil {
		return
	}
	defer util.free(result)
	line := cstring(result)
	for {
		end := libc.strchr(line, '\n')
		if end == nil {
			break
		}
		end[0] = 0
		util.pj_s(pj, line)
		if on_line != nil {
			on_line(sdb, pj, line)
		}
		line = cstring(end[1:])
	}
}

@(private = "file")
append_analysis_namespace :: proc "contextless" (sdb: ^util.Sdb, pj: ^util.Pj, name: cstring) {
	query := util.rz_str_newf("analysis/%s/*", name)
	if query != nil {
		append_query_lines(sdb, pj, query)
		util.free(rawptr(query))
	}
}

@(export)
rz_query_dump_json_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	namespaces := util.sdb_querys(core.sdb, nil, 0, "analysis/**")
	if namespaces == nil {
		cons.rz_cons_println(core.cons, "No Output from sdb")
		return .Error
	}
	util.free(namespaces)
	pj := util.pj_new()
	if pj == nil {
		return .Error
	}
	defer util.pj_free(pj)
	util.pj_o(pj)
	util.pj_ko(pj, "analysis")
	util.pj_ka(pj, "cur_cmd")
	append_query_lines(core.sdb, pj, "analysis/**", append_analysis_namespace)
	util.pj_end(pj)
	util.pj_end(pj)
	util.pj_end(pj)
	cons.rz_cons_println(core.cons, cstring(util.pj_string(pj)))
	return .Ok
}
