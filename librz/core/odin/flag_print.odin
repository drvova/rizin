// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2007-2020 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_core

import "core:c"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cmd_state_output_set_columnsf :: proc(state: ^Command_Output, format: cstring, #c_vararg args: ..any) ---
}

@(private = "file")
Request :: struct {
	flags:         ^flag.Flag,
	state:         ^Command_Output,
	console:       ^cons.Cons,
	is_limited:    bool,
	from:          u64,
	to:            u64,
	use_real_name: bool,
}

@(private = "file")
is_requested :: proc "contextless" (request: ^Request, item: ^flag.Flag_Item) -> bool {
	return !request.is_limited || request.from <= item.offset && item.offset < request.to
}

@(private = "file")
real_name :: proc "contextless" (item: ^flag.Flag_Item) -> cstring {
	return item.name if util.str_is_empty(item.realname) else item.realname
}

@(private = "file")
print_name :: proc "c" (item: ^flag.Flag_Item, user: rawptr) -> c.bool {
	request := (^Request)(user)
	if is_requested(request, item) {
		cons.rz_cons_printf(request.console, "%s\n", item.name)
	}
	return true
}

@(private = "file")
print_line :: proc "c" (item: ^flag.Flag_Item, user: rawptr) -> c.bool {
	request := (^Request)(user)
	if !is_requested(request, item) {
		return true
	}
	if item.alias != nil {
		name := item.realname if request.use_real_name else item.name
		cons.rz_cons_printf(request.console, "%s %lld %s\n", item.alias, item.size, name)
		return true
	}
	name := item.realname if request.use_real_name || request.flags.realnames else item.name
	cons.rz_cons_printf(request.console, "0x%08llx %lld %s\n", item.offset, item.size, name)
	return true
}

@(private = "file")
print_json :: proc "c" (item: ^flag.Flag_Item, user: rawptr) -> c.bool {
	request := (^Request)(user)
	if !is_requested(request, item) {
		return true
	}
	pj := request.state.d.pj
	util.pj_o(pj)
	util.pj_ks(pj, "name", item.name)
	util.pj_ks(pj, "realname", real_name(item))
	util.pj_ki(pj, "size", c.int(item.size))
	if item.alias != nil {
		util.pj_ks(pj, "alias", item.alias)
	} else {
		util.pj_kn(pj, "offset", item.offset)
	}
	if item.comment != nil {
		util.pj_ks(pj, "comment", item.comment)
	}
	util.pj_end(pj)
	return true
}

@(private = "file")
add_row :: proc "c" (item: ^flag.Flag_Item, user: rawptr) -> c.bool {
	request := (^Request)(user)
	if !is_requested(request, item) || util.str_is_empty(item.name) {
		return true
	}
	space := cstring("")
	if item.space != nil && item.space.name != nil {
		space = item.space.name
	}
	util.rz_table_add_rowf(request.state.d.t, "Xdsss", item.offset, item.size, space, item.name, real_name(item))
	return true
}

@(private = "file")
print_flags :: proc "contextless" (request: ^Request) {
	if !util.precondition(request.flags != nil && request.console != nil) {
		return
	}
	space := request.flags.spaces.current
	#partial switch request.state.mode {
	case .Quiet:
		flag.rz_flag_foreach_space(request.flags, space, print_name, request)
	case .Standard:
		flag.rz_flag_foreach_space(request.flags, space, print_line, request)
	case .Json:
		util.pj_a(request.state.d.pj)
		flag.rz_flag_foreach_space(request.flags, space, print_json, request)
		util.pj_end(request.state.d.pj)
	case .Table:
		rz_cmd_state_output_set_columnsf(
			request.state,
			"Xdsss",
			cstring("addr"),
			cstring("size"),
			cstring("space"),
			cstring("name"),
			cstring("realname"),
		)
		flag.rz_flag_foreach_space(request.flags, space, add_row, request)
	case:
		util.warn_if_reached()
	}
}

@(export)
rz_core_flag_print :: proc "c" (flags: ^flag.Flag, state: ^Command_Output, console: ^cons.Cons) {
	request := Request {
		flags   = flags,
		state   = state,
		console = console,
	}
	print_flags(&request)
}

@(export)
rz_core_flag_real_name_print :: proc "c" (flags: ^flag.Flag, state: ^Command_Output, console: ^cons.Cons) {
	request := Request {
		flags         = flags,
		state         = state,
		console       = console,
		use_real_name = true,
	}
	flag.rz_flag_foreach_space(flags, flags.spaces.current, print_line, &request)
}

@(export)
rz_core_flag_range_print :: proc "c" (
	flags: ^flag.Flag,
	state: ^Command_Output,
	from, to: u64,
	console: ^cons.Cons,
) {
	request := Request {
		flags      = flags,
		state      = state,
		console    = console,
		is_limited = true,
		from       = from,
		to         = to,
	}
	print_flags(&request)
}
