// SPDX-FileCopyrightText: 2025 PremadeS <emadsohail001@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The marks are saved in this format:
//
//   /marks
//     <name>={"realname":<str>,"from":<uint>,"to":<uint>,"color":<str>,"comment":<str>}
package rz_mark

import "core:c"
import util "rz:util/odin"

// The strings are borrowed.
@(private = "file")
Saved_Mark :: struct {
	from:      Maybe(u64),
	to:        Maybe(u64),
	real_name: cstring,
	color:     cstring,
	comment:   cstring,
}

@(private = "file")
save_mark :: proc "c" (item: ^Mark_Item, user: rawptr) -> c.bool {
	writer := util.pj_new()
	if writer == nil {
		return false
	}
	util.pj_o(writer)
	if item.real_name != nil {
		util.pj_ks(writer, "realname", item.real_name)
	}
	util.pj_kn(writer, "from", item.from)
	util.pj_kn(writer, "to", item.to)
	if item.color != nil {
		util.pj_ks(writer, "color", item.color)
	}
	if item.comment != nil {
		util.pj_ks(writer, "comment", item.comment)
	}
	util.pj_end(writer)
	util.sdb_set((^util.Sdb)(user), item.name, cstring(util.pj_string(writer)))
	util.pj_free(writer)
	return true
}

// Saves the marks into the namespace "marks" of the database.
@(export)
rz_serialize_mark_save :: proc "c" (db: ^util.Sdb, mark: ^Mark) {
	if !util.precondition(db != nil && mark != nil) {
		return
	}
	rz_mark_foreach(mark, save_mark, util.sdb_ns(db, "marks", 1))
}

@(private = "file")
set_text :: proc "contextless" (field: ^cstring, json: ^util.Json) {
	if json.type == .String {
		field^ = json.text
	}
}

@(private = "file")
set_offset :: proc "contextless" (field: ^Maybe(u64), json: ^util.Json) {
	if json.type == .Integer {
		field^ = json.number.unsigned
	}
}

// Ignores unknown members and those of another type.
@(private = "file")
parse_mark :: proc "contextless" (json: ^util.Json) -> (saved: Saved_Mark) {
	for child := json.children.first; child != nil; child = child.next {
		switch string(child.key) {
		case "realname":
			set_text(&saved.real_name, child)
		case "from":
			set_offset(&saved.from, child)
		case "to":
			set_offset(&saved.to, child)
		case "color":
			set_text(&saved.color, child)
		case "comment":
			set_text(&saved.comment, child)
		}
	}
	return saved
}

@(private = "file")
load_mark :: proc "c" (user: rawptr, pair: ^util.SdbKv) -> c.bool {
	text := util.sdbkv_dup_value(pair)
	if text == nil {
		return true
	}
	// The strings of the JSON point into the text.
	defer util.free(text)
	json := util.rz_json_parse(text)
	if json == nil {
		return false
	}
	defer util.rz_json_free(json)
	if json.type != .Object {
		return false
	}
	saved := parse_mark(json)
	from, has_from := saved.from.?
	to, has_to := saved.to.?
	if !has_from || !has_to {
		return false
	}
	item: ^Mark_Item
	if len(string(pair.key)) > 0 {
		item = rz_mark_set((^Mark)(user), pair.key, from, to)
	}
	if item == nil {
		// Marks with a blank name were saved by older versions.
		return true
	}
	if saved.real_name != nil {
		rz_mark_item_set_realname(item, saved.real_name)
	}
	if saved.color != nil {
		rz_mark_item_set_color(item, saved.color)
	}
	if saved.comment != nil {
		rz_mark_item_set_comment(item, saved.comment)
	}
	return true
}

// Replaces all marks with those in the namespace "marks" of the database. There
// are none if it does not exist, which is no error. Returns false and appends a
// message to errors, which may be nil, if the data is invalid. The marks before
// the invalid one are loaded then.
@(export)
rz_serialize_mark_load :: proc "c" (db: ^util.Sdb, mark: ^Mark, errors: ^util.List) -> c.bool {
	if !util.precondition(db != nil && mark != nil) {
		return false
	}
	rz_mark_unset_all(mark)
	marks := util.sdb_ns(db, "marks", 0)
	if marks == nil {
		return true
	}
	if !util.sdb_foreach(marks, load_mark, mark) {
		if errors != nil {
			util.rz_list_push(errors, rawptr(util.rz_str_dup("failed to parse mark json")))
		}
		return false
	}
	return true
}
