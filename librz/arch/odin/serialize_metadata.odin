// SPDX-FileCopyrightText: 2020-2021 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// Saves and loads references, meta items and hints.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file")
save_xref :: proc "c" (user: rawptr, to: u64, value: rawptr) -> c.bool {
	j := (^util.Pj)(user)
	xref := (^Xref)(value)
	util.pj_o(j)
	util.pj_kn(j, "to", to)
	if xref.type != .Null {
		type := [2]u8{u8(xref.type), 0}
		util.pj_ks(j, "type", cstring(raw_data(&type)))
	}
	util.pj_end(j)
	return true
}

@(private = "file")
save_xrefs_from :: proc "c" (user: rawptr, from: u64, value: rawptr) -> c.bool {
	j := util.pj_new()
	if j == nil {
		return false
	}
	util.pj_a(j)
	util.ht_up_foreach((^util.HtUP)(value), save_xref, j)
	util.pj_end(j)
	key: [32]u8 = ---
	serialize_store((^util.Sdb)(user), serialize_address_key(&key, from), j)
	return true
}

@(export)
rz_serialize_analysis_xrefs_save :: proc "c" (db: ^util.Sdb, analysis: ^Analysis) {
	util.ht_up_foreach(analysis.ht_xrefs_from, save_xrefs_from, db)
}

@(private = "file")
load_xref :: proc "contextless" (json: ^util.Json) -> (to: u64, type: Xref_Type, ok: bool) {
	if json.type != .Object {
		return
	}
	address := util.rz_json_get(json, "to")
	if address == nil || address.type != .Integer {
		return
	}
	to = address.number.unsigned
	name := util.rz_json_get(json, "type")
	if name == nil {
		return to, .Null, true
	}
	if name.type != .String {
		return
	}
	switch string(name.text) {
	case "c":
		type = .Code
	case "C":
		type = .Call
	case "d":
		type = .Data
	case "w":
		type = .Mem_Write
	case "s":
		type = .String
	case:
		return
	}
	return to, type, true
}

// Hot: called for each address with references of the project.
@(private = "file")
load_xrefs_from :: proc "c" (user: rawptr, pair: ^util.SdbKv) -> c.bool {
	from, has_addr := serialize_parse_address(pair.key)
	if !has_addr {
		return false
	}
	document, is_valid := serialize_open(pair, .Array)
	defer serialize_close(&document)
	if !is_valid {
		return document.text == nil
	}
	for element := document.json.children.first; element != nil; element = element.next {
		to, type, ok := load_xref(element)
		if !ok {
			return false
		}
		xrefs_set_raw((^Analysis)(user), from, to, type)
	}
	return true
}

@(export)
rz_serialize_analysis_xrefs_load :: proc "c" (
	db: ^util.Sdb,
	analysis: ^Analysis,
	result: ^util.List,
) -> c.bool {
	if !util.sdb_foreach(db, load_xrefs_from, analysis) {
		serialize_report(result, "xrefs parsing failed")
		return false
	}
	return true
}

@(private = "file")
save_meta_item :: proc "contextless" (j: ^util.Pj, item: ^Analysis_Meta_Item, node: ^util.Interval_Node) {
	util.pj_o(j)
	size := node.end - node.start + 1
	if size != 1 {
		util.pj_kn(j, "size", size)
	}
	type := [2]u8{u8(rz_meta_type_as_char(item.type)), 0}
	util.pj_ks(j, "type", cstring(raw_data(&type)))
	if item.subtype != 0 {
		util.pj_ki(j, "subtype", item.subtype)
	}
	if item.str != nil {
		util.pj_ks(j, "str", item.str)
	}
	if item.space != nil {
		util.pj_ks(j, "space", item.space.name)
	}
	util.pj_end(j)
}

@(export)
rz_serialize_analysis_meta_save :: proc "c" (db: ^util.Sdb, analysis: ^Analysis) {
	util.rz_serialize_spaces_save(util.sdb_ns(db, "spaces", 1), &analysis.meta_spaces)
	if analysis.meta.root == nil {
		return
	}
	j := util.pj_new()
	if j == nil {
		return
	}
	defer util.pj_free(j)

	key: [32]u8 = ---
	iterator := meta_iterate(&analysis.meta)
	item, node, ok := meta_next(&iterator)
	for ok {
		// All items with the same address share one document
		start := node.start
		util.pj_a(j)
		for ok && node.start == start {
			save_meta_item(j, item, node)
			item, node, ok = meta_next(&iterator)
		}
		util.pj_end(j)
		util.sdb_set(db, serialize_address_key(&key, start), cstring(util.pj_string(j)))
		util.pj_reset(j)
	}
}

// Counterpart of rz_meta_type_as_char(). Returns .Any for unknown types.
@(private = "file")
parse_meta_type :: proc "contextless" (text: cstring) -> Analysis_Meta_Type {
	switch string(text) {
	case "d":
		return .Data
	case "c":
		return .Code
	case "s":
		return .String
	case "f":
		return .Format
	case "m":
		return .Magic
	case "h":
		return .Hide
	case "C":
		return .Comment
	case "H":
		return .Highlight
	case "t":
		return .Vartype
	}
	return .Any
}

@(private = "file")
load_meta_item :: proc "contextless" (analysis: ^Analysis, addr: u64, json: ^util.Json) {
	size := u64(1)
	type := Analysis_Meta_Type.Any
	subtype: c.int
	text, space: cstring
	for child := json.children.first; child != nil; child = child.next {
		#partial switch child.type {
		case .Integer:
			switch string(child.key) {
			case "size":
				size = child.number.unsigned
			case "subtype":
				subtype = c.int(child.number.signed)
			}
		case .String:
			switch string(child.key) {
			case "type":
				// Unknown types do not replace a previous one
				parsed := parse_meta_type(child.text)
				type = parsed if parsed != .Any else type
			case "str":
				text = child.text
			case "space":
				space = child.text
			}
		}
	}
	if type == .Any || type == .Comment && text == nil {
		return
	}
	item := (^Analysis_Meta_Item)(util.calloc(1, size_of(Analysis_Meta_Item)))
	if item == nil {
		return
	}
	end := meta_last_address(addr, size)
	item.type = type
	item.subtype = subtype
	item.space = util.rz_spaces_get(&analysis.meta_spaces, space) if space != nil else nil
	item.str = util.rz_str_dup(text)
	if text != nil && item.str == nil {
		util.free(item)
		return
	}
	item.size = c.size_t(end - addr + 1)
	util.rz_interval_tree_insert(&analysis.meta, addr, end, item)
}

// Hot: called for each address with meta items of the project.
@(private = "file")
load_meta_at :: proc "c" (user: rawptr, pair: ^util.SdbKv) -> c.bool {
	addr, has_addr := serialize_parse_address(pair.key)
	if !has_addr {
		return false
	}
	document, is_valid := serialize_open(pair, .Array)
	defer serialize_close(&document)
	if !is_valid {
		return document.text == nil
	}
	for element := document.json.children.first; element != nil; element = element.next {
		if element.type != .Object {
			return false
		}
		load_meta_item((^Analysis)(user), addr, element)
	}
	return true
}

@(export)
rz_serialize_analysis_meta_load :: proc "c" (
	db: ^util.Sdb,
	analysis: ^Analysis,
	result: ^util.List,
) -> c.bool {
	spaces := util.sdb_ns(db, "spaces", 0)
	if spaces == nil {
		serialize_report(result, "missing meta spaces namespace")
		return false
	}
	if !util.rz_serialize_spaces_load(spaces, &analysis.meta_spaces, false, result) {
		return false
	}
	if !util.sdb_foreach(db, load_meta_at, analysis) {
		serialize_report(result, "meta parsing failed")
		return false
	}
	return true
}

// All hints of an address, whose kinds are stored separately.
@(private = "file")
Hints_At :: struct {
	// Of Analysis_Addr_Hint_Record
	records:  ^util.Vector,
	arch:     cstring,
	bits:     c.int,
	has_arch: bool,
	has_bits: bool,
}

@(private = "file")
hints_at :: proc "contextless" (user: rawptr, addr: u64) -> ^Hints_At {
	table := (^util.HtUP)(user)
	hints := (^Hints_At)(util.ht_up_find(table, addr, nil))
	if hints == nil {
		hints = (^Hints_At)(util.calloc(1, size_of(Hints_At)))
		if hints != nil {
			util.ht_up_insert(table, addr, hints)
		}
	}
	return hints
}

@(private = "file")
collect_records :: proc "c" (addr: u64, records: ^util.Vector, user: rawptr) -> c.bool {
	hints := hints_at(user, addr)
	if hints == nil {
		return false
	}
	hints.records = records
	return true
}

@(private = "file")
collect_arch :: proc "c" (addr: u64, arch: cstring, user: rawptr) -> c.bool {
	hints := hints_at(user, addr)
	if hints == nil {
		return false
	}
	hints.arch, hints.has_arch = arch, true
	return true
}

@(private = "file")
collect_bits :: proc "c" (addr: u64, bits: c.int, user: rawptr) -> c.bool {
	hints := hints_at(user, addr)
	if hints == nil {
		return false
	}
	hints.bits, hints.has_bits = bits, true
	return true
}

@(private = "file")
save_record :: proc "contextless" (j: ^util.Pj, record: ^Analysis_Addr_Hint_Record) {
	switch record.type {
	case .Immbase:
		util.pj_ki(j, "immbase", record.immbase)
	case .Jump:
		util.pj_kn(j, "jump", record.jump)
	case .Fail:
		util.pj_kn(j, "fail", record.fail)
	case .Stackframe:
		util.pj_kn(j, "frame", record.stackframe)
	case .Ptr:
		util.pj_kn(j, "ptr", record.ptr)
	case .Nword:
		util.pj_ki(j, "nword", record.nword)
	case .Ret:
		util.pj_kn(j, "ret", record.retval)
	case .New_Bits:
		util.pj_ki(j, "newbits", record.newbits)
	case .Size:
		util.pj_kn(j, "size", record.size)
	case .Syntax:
		util.pj_ks(j, "syntax", record.syntax)
	case .Optype:
		util.pj_ki(j, "optype", record.optype)
	case .Opcode:
		util.pj_ks(j, "opcode", record.opcode)
	case .Type_Offset:
		util.pj_ks(j, "toff", record.type_offset)
	case .Esil:
		util.pj_ks(j, "esil", record.esil)
	case .High:
		util.pj_kb(j, "high", true)
	case .Val:
		util.pj_kn(j, "val", record.val)
	case .Enum:
		if !util.str_is_empty(record.enum_name) {
			util.pj_ks(j, "enum", record.enum_name)
		}
	}
}

@(private = "file")
save_hints_at :: proc "c" (user: rawptr, addr: u64, value: rawptr) -> c.bool {
	hints := (^Hints_At)(value)
	j := util.pj_new()
	if j == nil {
		return false
	}
	util.pj_o(j)
	if hints.has_arch {
		util.pj_k(j, "arch")
		if hints.arch != nil {
			util.pj_s(j, hints.arch)
		} else {
			util.pj_null(j)
		}
	}
	if hints.has_bits {
		util.pj_ki(j, "bits", hints.bits)
	}
	if records := hints.records; records != nil {
		for &record in ([^]Analysis_Addr_Hint_Record)(records.a)[:records.len] {
			save_record(j, &record)
		}
	}
	util.pj_end(j)
	key: [32]u8 = ---
	serialize_store((^util.Sdb)(user), serialize_address_key(&key, addr), j)
	return true
}

@(export)
rz_serialize_analysis_hints_save :: proc "c" (db: ^util.Sdb, analysis: ^Analysis) {
	table := util.ht_up_new(nil, util.free)
	if table == nil {
		return
	}
	rz_analysis_addr_hints_foreach(analysis, collect_records, table)
	rz_analysis_arch_hints_foreach(analysis, collect_arch, table)
	rz_analysis_bits_hints_foreach(analysis, collect_bits, table)
	util.ht_up_foreach(table, save_hints_at, db)
	util.ht_up_free(table)
}

@(private = "file")
load_hint :: proc "contextless" (analysis: ^Analysis, addr: u64, json: ^util.Json) {
	key := string(json.key)
	// Any other type than the expected one resets these two
	switch key {
	case "arch":
		rz_analysis_hint_set_arch(analysis, addr, json.text if json.type == .String else nil)
		return
	case "bits":
		rz_analysis_hint_set_bits(analysis, addr, c.int(json.number.signed) if json.type == .Integer else 0)
		return
	}
	#partial switch json.type {
	case .Integer:
		number := json.number.unsigned
		small := c.int(json.number.signed)
		switch key {
		case "immbase":
			rz_analysis_hint_set_immbase(analysis, addr, small)
		case "jump":
			rz_analysis_hint_set_jump(analysis, addr, number)
		case "fail":
			rz_analysis_hint_set_fail(analysis, addr, number)
		case "frame":
			rz_analysis_hint_set_stackframe(analysis, addr, number)
		case "ptr":
			rz_analysis_hint_set_pointer(analysis, addr, number)
		case "nword":
			rz_analysis_hint_set_nword(analysis, addr, small)
		case "ret":
			rz_analysis_hint_set_ret(analysis, addr, number)
		case "newbits":
			rz_analysis_hint_set_newbits(analysis, addr, small)
		case "size":
			rz_analysis_hint_set_size(analysis, addr, number)
		case "optype":
			rz_analysis_hint_set_type(analysis, addr, small)
		case "val":
			rz_analysis_hint_set_val(analysis, addr, number)
		}
	case .String:
		switch key {
		case "syntax":
			rz_analysis_hint_set_syntax(analysis, addr, json.text)
		case "opcode":
			rz_analysis_hint_set_opcode(analysis, addr, json.text)
		case "toff":
			rz_analysis_hint_set_offset(analysis, addr, json.text)
		case "esil":
			rz_analysis_hint_set_esil(analysis, addr, json.text)
		case "enum":
			rz_analysis_hint_set_enum(analysis, addr, json.text)
		}
	case .Boolean:
		if key == "high" && json.number.unsigned != 0 {
			rz_analysis_hint_set_high(analysis, addr)
		}
	}
}

@(private = "file")
load_hints_at :: proc "c" (user: rawptr, pair: ^util.SdbKv) -> c.bool {
	addr, has_addr := serialize_parse_address(pair.key)
	if !has_addr {
		return false
	}
	document, is_valid := serialize_open(pair, .Object)
	defer serialize_close(&document)
	if !is_valid {
		return document.text == nil
	}
	for child := document.json.children.first; child != nil; child = child.next {
		load_hint((^Analysis)(user), addr, child)
	}
	return true
}

@(export)
rz_serialize_analysis_hints_load :: proc "c" (
	db: ^util.Sdb,
	analysis: ^Analysis,
	result: ^util.List,
) -> c.bool {
	if !util.sdb_foreach(db, load_hints_at, analysis) {
		serialize_report(result, "hints parsing failed")
		return false
	}
	return true
}
