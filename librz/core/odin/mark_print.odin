// SPDX-FileCopyrightText: 2025 PremadeS <emadsohail001@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_core

import "core:c"
import cons "rz:cons/odin"
import mark "rz:mark/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cmd_state_output_set_columnsf :: proc(state: ^Command_Output, format: cstring, #c_vararg args: ..any) ---
}

@(private = "file")
Request :: struct {
	state:      ^Command_Output,
	console:    ^cons.Cons,
	is_limited: bool,
	from:       u64,
	// Included
	to:         u64,
}

// Whether the mark and the range have a common address.
@(private = "file")
is_requested :: proc "contextless" (request: ^Request, item: ^mark.Mark_Item) -> bool {
	if !request.is_limited {
		return true
	}
	return(
		request.from <= item.from && item.from <= request.to ||
		request.from <= item.to && item.to <= request.to ||
		item.from <= request.from && request.from <= item.to ||
		item.from <= request.to && request.to <= item.to \
	)
}

@(private = "file")
real_name :: proc "contextless" (item: ^mark.Mark_Item) -> cstring {
	return item.name if util.str_is_empty(item.real_name) else item.real_name
}

@(private = "file")
print_name :: proc "c" (item: ^mark.Mark_Item, user: rawptr) -> c.bool {
	request := (^Request)(user)
	if is_requested(request, item) {
		cons.rz_cons_printf(request.console, "%s\n", item.name)
	}
	return true
}

@(private = "file")
print_range :: proc "c" (item: ^mark.Mark_Item, user: rawptr) -> c.bool {
	request := (^Request)(user)
	if is_requested(request, item) {
		cons.rz_cons_printf(request.console, "[0x%08llx - 0x%08llx] %s\n", item.from, item.to, item.name)
	}
	return true
}

@(private = "file")
print_json :: proc "c" (item: ^mark.Mark_Item, user: rawptr) -> c.bool {
	request := (^Request)(user)
	if !is_requested(request, item) {
		return true
	}
	pj := request.state.d.pj
	util.pj_o(pj)
	util.pj_kn(pj, "from", item.from)
	util.pj_kn(pj, "to", item.to)
	util.pj_ks(pj, "name", item.name)
	util.pj_ks(pj, "realname", real_name(item))
	size := item.to - item.from if item.to >= item.from else 0
	util.pj_ki(pj, "size", c.int(size))
	if item.comment != nil {
		util.pj_ks(pj, "comment", item.comment)
	}
	util.pj_end(pj)
	return true
}

@(private = "file")
add_row :: proc "c" (item: ^mark.Mark_Item, user: rawptr) -> c.bool {
	request := (^Request)(user)
	if is_requested(request, item) && !util.str_is_empty(item.name) {
		util.rz_table_add_rowf(request.state.d.t, "XXss", item.from, item.to, item.name, real_name(item))
	}
	return true
}

@(private = "file")
print_marks :: proc "contextless" (marks: ^mark.Mark, request: ^Request) {
	if !util.precondition(marks != nil && request.console != nil) {
		return
	}
	#partial switch request.state.mode {
	case .Quiet:
		mark.rz_mark_foreach(marks, print_name, request)
	case .Standard:
		mark.rz_mark_foreach(marks, print_range, request)
	case .Json:
		util.pj_a(request.state.d.pj)
		mark.rz_mark_foreach(marks, print_json, request)
		util.pj_end(request.state.d.pj)
	case .Table:
		rz_cmd_state_output_set_columnsf(
			request.state,
			"XXss",
			cstring("from"),
			cstring("to"),
			cstring("name"),
			cstring("realname"),
		)
		mark.rz_mark_foreach(marks, add_row, request)
	case:
		util.warn_if_reached()
	}
}

@(export)
rz_core_mark_print :: proc "c" (marks: ^mark.Mark, state: ^Command_Output, console: ^cons.Cons) {
	request := Request {
		state   = state,
		console = console,
	}
	print_marks(marks, &request)
}

@(export)
rz_core_mark_range_print :: proc "c" (
	marks: ^mark.Mark,
	state: ^Command_Output,
	from, to: u64,
	console: ^cons.Cons,
) {
	request := Request {
		state      = state,
		console    = console,
		is_limited = true,
		from       = from,
		to         = to,
	}
	print_marks(marks, &request)
}
