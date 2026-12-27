// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Small procedures which the files analysis_*_commands.odin share.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import types "rz:type/odin"
import util "rz:util/odin"

// Mirrors bool2status().
@(private)
status_of :: proc "contextless" (ok: bool) -> Command_Status {
	return .Ok if ok else .Error
}

// Mirrors rz_num_math().
@(private)
evaluate :: proc "contextless" (core: ^Core, expression: cstring) -> u64 {
	return util.rz_num_math_ut64(core.num, expression)
}

// The value of an optional argument.
@(private)
evaluate_argument :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	index: c.int,
	fallback: u64,
) -> u64 {
	return evaluate(core, argv[index]) if argc > index else fallback
}

// Logs an error. The format has one conversion for each value.
@(private)
log_failure :: proc {
	log_failure_message,
	log_failure_text,
	log_failure_address,
	log_failure_text_and_address,
}

@(private)
log_failure_message :: proc "contextless" (message: cstring) {
	util.rz_log(#procedure, #file, #line, .Error, nil, "%s", message)
}

@(private)
log_failure_text :: proc "contextless" (format, text: cstring) {
	util.rz_log(#procedure, #file, #line, .Error, nil, format, text)
}

@(private)
log_failure_address :: proc "contextless" (format: cstring, addr: u64) {
	util.rz_log(#procedure, #file, #line, .Error, nil, format, addr)
}

@(private)
log_failure_text_and_address :: proc "contextless" (format, text: cstring, addr: u64) {
	util.rz_log(#procedure, #file, #line, .Error, nil, format, text, addr)
}

@(private)
buffer_text :: proc "contextless" (buffer: ^util.String_Buffer) -> cstring {
	return text_or_empty(cstring(util.rz_strbuf_get(buffer)))
}

// Prints and frees the text, which can be nil.
@(private)
print_owned :: proc "contextless" (console: ^cons.Cons, text: cstring) {
	if text != nil {
		cons.rz_cons_strcat(console, text)
		util.free(rawptr(text))
	}
}

// Prints the document with a newline and frees it.
@(private)
print_json_document :: proc "contextless" (console: ^cons.Cons, pj: ^util.Pj) {
	cons.rz_cons_println(console, cstring(util.pj_string(pj)))
	util.pj_free(pj)
}

// Whether the colors of the palette are used in the output of the analysis.
@(private)
prints_colors :: proc "contextless" (core: ^Core) -> bool {
	return .Color in core.print.flags
}

// The function which starts at the address or else the only one which contains it.
@(private)
function_containing :: proc "contextless" (analysis: ^arch.Analysis, addr: u64) -> ^arch.Analysis_Function {
	if function := arch.rz_analysis_get_function_at(analysis, addr); function != nil {
		return function
	}
	list := arch.rz_analysis_get_functions_in(analysis, addr)
	defer util.rz_list_free(list)
	switch list_length(list) {
	case 0:
		log_failure("No function found in 0x%08llx.\n", addr)
		return nil
	case 1:
		return (^arch.Analysis_Function)(list_first(list))
	}
	log_failure(
		"Multiple overlapping functions found at 0x%08llx. " +
		"Re-run this command at the entrypoint of one of them to disambiguate.\n",
		addr,
	)
	return nil
}

// Same for the current address.
@(private)
current_function :: proc "contextless" (core: ^Core) -> ^arch.Analysis_Function {
	return function_containing(core.analysis, core.offset)
}

// Parses a type for a command. The format of the message about an error has a conversion for the
// text of the type and one for the reason. The caller owns the type.
@(private)
parse_type_argument :: proc "contextless" (core: ^Core, text, format: cstring) -> ^types.Type {
	reason: cstring
	type := types.rz_type_parse_string_single(arch.rz_analysis_get_type_db(core.analysis).parser, text, &reason)
	if type != nil && reason == nil {
		return type
	}
	util.rz_log(#procedure, #file, #line, .Error, nil, format, text, text_or_empty(reason))
	util.free(rawptr(reason))
	types.rz_type_free(type)
	return nil
}
