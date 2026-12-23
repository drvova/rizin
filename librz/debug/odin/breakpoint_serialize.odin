// SPDX-FileCopyrightText: 2021 Dhruv Maroo <dhruvmaru007@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_debug

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// The key of a breakpoint is its address in hexadecimal digits. The value is a
// JSON object with the names below as keys.

@(private = "file")
Field :: enum uintptr {
	Name,
	Module_Name,
	Module_Delta,
	Delta,
	Size,
	Swstep,
	Perm,
	Hw,
	Trace,
	Internal,
	Enabled,
	Togglehits,
	Hits,
	Pids,
	Data,
	Cond,
	Expr,
}

@(rodata, private = "file")
field_names := [Field]cstring {
	.Name         = "name",
	.Module_Name  = "module_name",
	.Module_Delta = "module_delta",
	.Delta        = "delta",
	.Size         = "size",
	.Swstep       = "swstep",
	.Perm         = "perm",
	.Hw           = "hw",
	.Trace        = "trace",
	.Internal     = "internal",
	.Enabled      = "enabled",
	.Togglehits   = "togglehits",
	.Hits         = "hits",
	.Pids         = "pids",
	.Data         = "data",
	.Cond         = "cond",
	.Expr         = "expr",
}

@(private = "file")
save_text :: proc "contextless" (j: ^util.Pj, field: Field, text: cstring) {
	if text != nil {
		util.pj_ks(j, field_names[field], text)
	}
}

@(private = "file")
save_int :: proc "contextless" (j: ^util.Pj, field: Field, value: c.int) {
	util.pj_ki(j, field_names[field], value)
}

@(export)
rz_serialize_bp_save :: proc "c" (db: ^util.Sdb, bp: ^Breakpoint) {
	if !util.precondition(db != nil && bp != nil) {
		return
	}
	node := first_node(bp.bps)
	for item in next_value(&node, ^Breakpoint_Item) {
		j := util.pj_new()
		if j == nil {
			return
		}
		util.pj_o(j)
		save_text(j, .Cond, item.cond)
		save_text(j, .Data, item.data)
		util.pj_kn(j, "delta", item.delta)
		save_int(j, .Enabled, item.enabled)
		save_text(j, .Expr, item.expr)
		save_int(j, .Hits, item.hits)
		save_int(j, .Hw, item.hw)
		save_int(j, .Internal, item.internal)
		util.pj_kN(j, "module_delta", item.module_delta)
		save_text(j, .Module_Name, item.module_name)
		save_text(j, .Name, item.name)
		save_int(j, .Perm, item.perm)
		util.pj_ka(j, "pids")
		for pid in item.pids {
			util.pj_i(j, pid)
		}
		util.pj_end(j)
		save_int(j, .Size, item.size)
		util.pj_kb(j, "swstep", item.swstep)
		save_int(j, .Togglehits, item.togglehits)
		save_int(j, .Trace, item.trace)
		util.pj_end(j)

		key: [19]u8
		util.snprintf(raw_data(&key), len(key), "0x%llx", c.ulonglong(item.addr))
		util.sdb_set(db, cstring(raw_data(&key)), cstring(util.pj_string(j)))
		util.pj_free(j)
	}
}

// Returns a map from the name of a field to its Field, which the caller releases
// with ht_sp_free().
@(export)
rz_serialize_bp_parser_new :: proc "c" () -> ^util.HtSP {
	parser := util.ht_sp_new(.Duplicate, nil, nil)
	if parser == nil {
		return nil
	}
	for name, field in field_names {
		util.ht_sp_insert(parser, name, rawptr(uintptr(field)))
	}
	return parser
}

@(private = "file")
load_int :: proc "contextless" (value: ^util.Json, output: ^c.int) {
	if value.type == .Integer {
		output^ = c.int(value.number.signed)
	}
}

@(private = "file")
load_text :: proc "contextless" (value: ^util.Json, output: ^cstring) {
	if value.type == .String {
		output^ = value.text
	}
}

// Fields with an unexpected type or name are ignored. The strings of the result
// belong to json.
@(private = "file")
parse_item :: proc "contextless" (parser: ^util.HtSP, json: ^util.Json) -> (item: Breakpoint_Item) {
	for value := json.children.first; value != nil; value = value.next {
		found: c.bool
		field := Field(uintptr(util.ht_sp_find(parser, value.key, &found)))
		if !found {
			continue
		}
		switch field {
		case .Name:
			load_text(value, &item.name)
		case .Module_Name:
			load_text(value, &item.module_name)
		case .Module_Delta:
			if value.type == .Integer {
				item.module_delta = value.number.signed
			}
		case .Delta:
			if value.type == .Integer {
				item.delta = value.number.unsigned
			}
		case .Size:
			load_int(value, &item.size)
		case .Swstep:
			if value.type == .Boolean {
				item.swstep = value.number.unsigned != 0
			}
		case .Perm:
			load_int(value, &item.perm)
		case .Hw:
			load_int(value, &item.hw)
		case .Trace:
			load_int(value, &item.trace)
		case .Internal:
			load_int(value, &item.internal)
		case .Enabled:
			load_int(value, &item.enabled)
		case .Togglehits:
			load_int(value, &item.togglehits)
		case .Hits:
			load_int(value, &item.hits)
		case .Pids:
			if value.type != .Array {
				break
			}
			pid := value.children.first
			for &output in item.pids {
				if pid == nil {
					break
				}
				load_int(pid, &output)
				pid = pid.next
			}
		case .Data:
			load_text(value, &item.data)
		case .Cond:
			load_text(value, &item.cond)
		case .Expr:
			load_text(value, &item.expr)
		}
	}
	return
}

@(private = "file")
Load_Context :: struct {
	bp:     ^Breakpoint,
	parser: ^util.HtSP,
}

@(private = "file")
load_item :: proc "c" (user: rawptr, pair: ^util.SdbKv) -> c.bool {
	ctx := (^Load_Context)(user)
	text := util.sdbkv_dup_value(pair)
	if text == nil {
		return true
	}
	defer util.free(text)
	json := util.rz_json_parse(text)
	defer util.rz_json_free(json)
	if json == nil || json.type != .Object {
		return false
	}
	saved := parse_item(ctx.parser, json)
	addr := u64(libc.strtoull(pair.key, nil, 0))
	item := add_saved_breakpoint(ctx.bp, addr, saved.size, saved.hw, saved.perm)
	if item == nil {
		return false
	}
	item.name = util.rz_str_dup(saved.name)
	item.module_name = util.rz_str_dup(saved.module_name)
	item.module_delta = saved.module_delta
	item.delta = saved.delta
	item.swstep = saved.swstep
	item.trace = saved.trace
	item.internal = saved.internal
	item.enabled = saved.enabled
	item.togglehits = saved.togglehits
	item.hits = saved.hits
	item.pids = saved.pids
	item.data = util.rz_str_dup(saved.data)
	item.cond = util.rz_str_dup(saved.cond)
	item.expr = util.rz_str_dup(saved.expr)
	return true
}

@(private = "file")
report :: proc "contextless" (result: ^util.List, message: cstring) {
	if result != nil {
		util.rz_list_push(result, rawptr(util.rz_str_dup(message)))
	}
}

// Replaces all breakpoints of bp. result can be nil, otherwise it gets a message
// on failure. The breakpoints which were loaded before the failure stay.
@(export)
rz_serialize_bp_load :: proc "c" (db: ^util.Sdb, bp: ^Breakpoint, result: ^util.List) -> c.bool {
	if !util.precondition(db != nil && bp != nil) {
		return false
	}
	ctx := Load_Context{bp, rz_serialize_bp_parser_new()}
	if ctx.parser == nil {
		return false
	}
	defer util.ht_sp_free(ctx.parser)
	rz_bp_del_all(bp)
	if !util.sdb_foreach(db, load_item, &ctx) {
		report(result, "failed to parse a breakpoint json")
		return false
	}
	return true
}

// The breakpoints are all that is saved of a debugger.
@(export)
rz_serialize_debug_save :: proc "c" (db: ^util.Sdb, debug: ^Debug) {
	if util.precondition(db != nil && debug != nil) {
		rz_serialize_bp_save(util.sdb_ns(db, "breakpoints", 1), debug.bp)
	}
}

@(export)
rz_serialize_debug_load :: proc "c" (db: ^util.Sdb, debug: ^Debug, result: ^util.List) -> c.bool {
	if !util.precondition(db != nil && debug != nil) {
		return false
	}
	breakpoints := util.sdb_ns(db, "breakpoints", 0)
	if breakpoints == nil {
		report(result, "missing breakpoints namespace")
		return false
	}
	return rz_serialize_bp_load(breakpoints, debug.bp, result)
}
