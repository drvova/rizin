// SPDX-FileCopyrightText: 2020-2021 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_analysis_add_function :: proc(analysis: ^Analysis, function: ^Analysis_Function) -> c.bool ---
	rz_analysis_function_add_block :: proc(function: ^Analysis_Function, block: ^Analysis_Block) ---
	rz_analysis_function_free :: proc(function: rawptr) ---
	rz_analysis_function_new :: proc(analysis: ^Analysis) -> ^Analysis_Function ---
	rz_analysis_function_set_label :: proc(function: ^Analysis_Function, name: cstring, addr: u64) -> c.bool ---
	rz_analysis_get_block_at :: proc(analysis: ^Analysis, addr: u64) -> ^Analysis_Block ---
}

@(private = "file")
save_label :: proc "c" (j: rawptr, addr: u64, name: rawptr) -> c.bool {
	util.pj_kn((^util.Pj)(j), cstring(name), addr)
	return true
}

@(private = "file")
save_function :: proc "contextless" (db: ^util.Sdb, function: ^Analysis_Function) {
	j := util.pj_new()
	if j == nil {
		return
	}
	util.pj_o(j)
	util.pj_ks(j, "name", function.name)
	if function.bits != 0 {
		util.pj_ki(j, "bits", function.bits)
	}
	util.pj_ki(j, "type", function.type)
	if function.cc != nil {
		util.pj_ks(j, "cc", function.cc)
	}
	util.pj_ki(j, "stack", c.int(function.stack))
	util.pj_ki(j, "maxstack", function.maxstack)
	util.pj_ki(j, "ninstr", function.ninstr)
	if function.bp_frame {
		util.pj_kb(j, "bp_frame", true)
	}
	if function.bp_off != 0 {
		util.pj_kN(j, "bp_off", function.bp_off)
	}
	if function.is_pure {
		util.pj_kb(j, "pure", true)
	}
	if function.is_noreturn {
		util.pj_kb(j, "noreturn", true)
	}

	util.pj_ka(j, "bbs")
	for block in util.pointers(function.bbs) {
		util.pj_n(j, (^Analysis_Block)(block).addr)
	}
	util.pj_end(j)

	if function.imports != nil && function.imports.length != 0 {
		util.pj_ka(j, "imports")
		for node := function.imports.head; node != nil; node = node.next {
			util.pj_s(j, cstring(node.val))
		}
		util.pj_end(j)
	}
	if function.vars.v.len != 0 {
		util.pj_ka(j, "vars")
		for var in util.pointers(&function.vars) {
			rz_serialize_analysis_var_save(j, (^Analysis_Var)(var))
		}
		util.pj_end(j)
	}
	if util.ht_up_size(function.labels) != 0 {
		util.pj_ko(j, "labels")
		util.ht_up_foreach(function.labels, save_label, j)
		util.pj_end(j)
	}
	util.pj_end(j)
	key: [32]u8 = ---
	serialize_store(db, serialize_address_key(&key, function.addr), j)
}

@(export)
rz_serialize_analysis_functions_save :: proc "c" (db: ^util.Sdb, analysis: ^Analysis) {
	for node := analysis.fcns.head if analysis.fcns != nil else nil; node != nil; node = node.next {
		save_function(db, (^Analysis_Function)(node.val))
	}
}

@(private = "file")
load_blocks :: proc "contextless" (function: ^Analysis_Function, json: ^util.Json) {
	for element := json.children.first; element != nil; element = element.next {
		if element.type != .Integer {
			continue
		}
		block := rz_analysis_get_block_at(function.analysis, element.number.unsigned)
		if block != nil {
			rz_analysis_function_add_block(function, block)
		}
	}
}

@(private = "file")
load_imports :: proc "contextless" (function: ^Analysis_Function, json: ^util.Json) {
	for element := json.children.first; element != nil; element = element.next {
		if element.type != .String {
			continue
		}
		if function.imports == nil {
			function.imports = util.rz_list_newf(util.free)
			if function.imports == nil {
				return
			}
		}
		name := util.rz_str_dup(element.text)
		if name == nil {
			return
		}
		util.rz_list_push(function.imports, rawptr(name))
	}
}

@(private = "file")
load_labels :: proc "contextless" (function: ^Analysis_Function, json: ^util.Json) {
	for child := json.children.first; child != nil; child = child.next {
		if child.type == .Integer {
			rz_analysis_function_set_label(function, child.key, child.number.unsigned)
		}
	}
}

// What can only be set after the function is added
@(private = "file")
Deferred :: struct {
	vars:        ^util.Json,
	is_noreturn: bool,
}

// Hot: called for each function of the project.
@(private = "file")
load_fields :: proc "contextless" (
	function: ^Analysis_Function,
	json: ^util.Json,
) -> (
	remaining: Deferred,
) {
	for child := json.children.first; child != nil; child = child.next {
		key := string(child.key)
		#partial switch child.type {
		case .Integer:
			switch key {
			case "bits":
				function.bits = c.int(child.number.signed)
			case "type":
				function.type = c.int(child.number.signed)
			case "stack":
				function.stack = i64(c.int(child.number.signed))
			case "maxstack":
				function.maxstack = c.int(child.number.signed)
			case "ninstr":
				function.ninstr = c.int(child.number.signed)
			case "bp_off":
				function.bp_off = child.number.signed
			}
		case .Boolean:
			value := child.number.unsigned != 0
			switch key {
			case "pure":
				function.is_pure = value
			case "bp_frame":
				function.bp_frame = value
			case "noreturn":
				remaining.is_noreturn = value
			}
		case .String:
			switch key {
			case "name":
				util.free(rawptr(function.name))
				function.name = util.rz_str_dup(child.text)
			case "cc":
				function.cc = util.rz_str_constpool_get(&function.analysis.constpool, child.text)
			}
		case .Array:
			switch key {
			case "bbs":
				load_blocks(function, child)
			case "imports":
				load_imports(function, child)
			case "vars":
				remaining.vars = child
			}
		case .Object:
			if key == "labels" {
				load_labels(function, child)
			}
		}
	}
	return
}

@(private = "file")
load_function :: proc "c" (user: rawptr, pair: ^util.SdbKv) -> c.bool {
	ctx := (^Serialize_Analysis_Function_Load_Ctx)(user)
	document, is_valid := serialize_open(pair, .Object)
	defer serialize_close(&document)
	if !is_valid {
		return document.text == nil
	}
	addr, has_addr := serialize_parse_address(pair.key)
	if !has_addr {
		return false
	}
	function := rz_analysis_function_new(ctx.analysis)
	if function == nil {
		return false
	}
	function.addr = addr
	function.bits = 0
	function.bp_frame = false
	function.bp_off = 0
	remaining := load_fields(function, document.json)
	if function.name == nil || !rz_analysis_add_function(ctx.analysis, function) {
		rz_analysis_function_free(function)
		return false
	}
	function.is_noreturn = remaining.is_noreturn
	if remaining.vars != nil {
		for element := remaining.vars.children.first; element != nil; element = element.next {
			rz_serialize_analysis_var_load(ctx, function, element)
		}
	}
	return true
}

@(export)
rz_serialize_analysis_functions_load :: proc "c" (
	db: ^util.Sdb,
	analysis: ^Analysis,
	result: ^util.List,
) -> c.bool {
	ctx := Serialize_Analysis_Function_Load_Ctx {
		analysis       = analysis,
		var_parser     = rz_serialize_analysis_var_parser_new(),
		storage_parser = (^util.HtSP)(rz_serialize_analysis_var_storage_parser_new()),
		piece_parser   = serialize_piece_parser_new(),
	}
	defer {
		rz_serialize_analysis_var_parser_free(ctx.var_parser)
		util.ht_sp_free(ctx.storage_parser)
		util.ht_sp_free(ctx.piece_parser)
	}
	if ctx.var_parser == nil || ctx.storage_parser == nil || ctx.piece_parser == nil {
		serialize_report(result, "parser init failed")
		return false
	}
	if !util.sdb_foreach(db, load_function, &ctx) {
		serialize_report(result, "functions parsing failed")
		return false
	}
	return true
}
