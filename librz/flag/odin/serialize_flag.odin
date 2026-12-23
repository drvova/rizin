// SPDX-FileCopyrightText: 2020 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_flag

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// The keys of the database are:
//
// /
//   realnames=<realnames?"1":"0">
//   /spaces
//     see serialize_spaces.odin
//   /tags
//     like Flag.tags
//   /zones
//     <zone name>={"from":<from>,"to":<to>}
//   /flags
//     <flag name>={"realname":<str>,"demangled":<bool>,"offset":<uint>,"size":<uint>,"space":<str>,"color":<str>,"comment":<str>,"alias":<str>}

@(export)
rz_serialize_flag_zones_save :: proc "c" (db: ^util.Sdb, zones: ^util.List) {
	if zones == nil {
		return
	}
	for node := zones.head; node != nil; node = node.next {
		zone := (^Zone)(node.val)
		json := util.pj_new()
		if json == nil {
			return
		}
		util.pj_o(json)
		util.pj_kn(json, "from", zone.from)
		util.pj_kn(json, "to", zone.to)
		util.pj_end(json)
		util.sdb_set(db, zone.name, cstring(util.pj_string(json)))
		util.pj_free(json)
	}
}

// Parses the value of a pair. The text must be released with free() after the
// JSON, which borrows from it.
@(private = "file")
parse_value :: proc "contextless" (pair: ^util.SdbKv) -> (text: [^]u8, json: ^util.Json) {
	text = util.sdbkv_dup_value(pair)
	if text != nil {
		json = util.rz_json_parse(text)
	}
	return
}

// Invalid zones are ignored.
@(private = "file")
load_zone :: proc "c" (zones: rawptr, pair: ^util.SdbKv) -> c.bool {
	text, json := parse_value(pair)
	defer util.free(text)
	defer util.rz_json_free(json)
	if json == nil || json.type != .Object {
		return true
	}
	zone := (^Zone)(util.calloc(1, size_of(Zone)))
	if zone == nil {
		return true
	}
	zone.name = util.rz_str_dup(pair.key)
	if zone.name == nil {
		util.free(zone)
		return true
	}
	for child := json.children.first; child != nil; child = child.next {
		if child.type != .Integer {
			continue
		}
		switch string(child.key) {
		case "from":
			zone.from = child.number.unsigned
		case "to":
			zone.to = child.number.unsigned
		}
	}
	util.rz_list_append((^util.List)(zones), zone)
	return true
}

@(private = "file")
report :: proc "contextless" (result: ^util.List, message: cstring) {
	if result != nil {
		util.rz_list_push(result, rawptr(util.rz_str_dup(message)))
	}
}

// Replace the elements of zones. Errors are added to result, which may be nil.
@(export)
rz_serialize_flag_zones_load :: proc "c" (db: ^util.Sdb, zones, result: ^util.List) -> c.bool {
	if !util.precondition(zones != nil) {
		return false
	}
	util.rz_list_purge(zones)
	loaded := util.sdb_foreach(db, load_zone, zones)
	if !loaded {
		report(result, "failed to parse a flag zone json")
	}
	return loaded
}

@(private = "file")
save_item :: proc "c" (item: ^Flag_Item, user: rawptr) -> c.bool {
	json := util.pj_new()
	if json == nil {
		return false
	}
	defer util.pj_free(json)
	util.pj_o(json)
	if item.realname != nil {
		util.pj_ks(json, "realname", item.realname)
	}
	util.pj_kb(json, "demangled", item.demangled)
	util.pj_kn(json, "offset", item.offset)
	util.pj_kn(json, "size", item.size)
	if item.space != nil {
		util.pj_ks(json, "space", item.space.name)
	}
	if item.color != nil {
		util.pj_ks(json, "color", item.color)
	}
	if item.comment != nil {
		util.pj_ks(json, "comment", item.comment)
	}
	if item.alias != nil {
		util.pj_ks(json, "alias", item.alias)
	}
	util.pj_end(json)
	util.sdb_set((^util.Sdb)(user), item.name, cstring(util.pj_string(json)))
	return true
}

@(export)
rz_serialize_flag_save :: proc "c" (db: ^util.Sdb, flag: ^Flag) {
	util.rz_serialize_spaces_save(util.sdb_ns(db, "spaces", 1), &flag.spaces)
	util.sdb_set(db, "realnames", flag.realnames ? "1" : "0")
	util.sdb_copy(flag.tags, util.sdb_ns(db, "tags", 1))
	rz_serialize_flag_zones_save(util.sdb_ns(db, "zones", 1), flag.zones)
	rz_flag_foreach(flag, save_item, util.sdb_ns(db, "flags", 1))
}

@(private = "file")
load_item :: proc "c" (user: rawptr, pair: ^util.SdbKv) -> c.bool {
	flag := (^Flag)(user)
	text, json := parse_value(pair)
	if text == nil {
		return true
	}
	defer util.free(text)
	defer util.rz_json_free(json)
	if json == nil || json.type != .Object {
		return false
	}

	// Borrows the strings from the JSON.
	loaded: Flag_Item
	has_offset, has_size: bool
	for child := json.children.first; child != nil; child = child.next {
		#partial switch child.type {
		case .String:
			switch string(child.key) {
			case "realname":
				loaded.realname = child.text
			case "space":
				loaded.space = util.rz_spaces_get(&flag.spaces, child.text)
			case "color":
				loaded.color = child.text
			case "comment":
				loaded.comment = child.text
			case "alias":
				loaded.alias = child.text
			}
		case .Integer:
			switch string(child.key) {
			case "offset":
				loaded.offset = child.number.unsigned
				has_offset = true
			case "size":
				loaded.size = child.number.unsigned
				has_size = true
			}
		case .Boolean:
			if string(child.key) == "demangled" {
				loaded.demangled = child.number.unsigned != 0
			}
		}
	}
	if !has_offset || !has_size || is_empty(pair.key) {
		return false
	}

	item := rz_flag_set(flag, pair.key, loaded.offset, u32(loaded.size))
	if item == nil {
		return false
	}
	// rz_flag_set() only takes 32 bits of the size.
	item.size = loaded.size
	if loaded.realname != nil {
		rz_flag_item_set_realname(flag, item, loaded.realname)
	}
	item.demangled = loaded.demangled
	item.space = loaded.space
	if loaded.color != nil {
		rz_flag_item_set_color(item, loaded.color)
	}
	if loaded.comment != nil {
		rz_flag_item_set_comment(item, loaded.comment)
	}
	if loaded.alias != nil {
		rz_flag_item_set_alias(item, loaded.alias)
	}
	return true
}

// Replace everything except for the tags, which are added. If this fails, flag has
// the parts which were loaded before. Errors are added to result, which may be nil.
@(export)
rz_serialize_flag_load :: proc "c" (db: ^util.Sdb, flag: ^Flag, result: ^util.List) -> c.bool {
	rz_flag_unset_all(flag)

	realnames := util.sdb_const_get(db, "realnames")
	if realnames == nil {
		report(result, "flag realnames key is missing")
		return false
	}
	flag.realnames = libc.strtoul(realnames, nil, 0) != 0

	spaces := util.sdb_ns(db, "spaces", 0)
	if spaces == nil {
		report(result, "missing spaces namespace")
		return false
	}
	if !util.rz_serialize_spaces_load(spaces, &flag.spaces, false, result) {
		return false
	}

	tags := util.sdb_ns(db, "tags", 0)
	if tags == nil {
		report(result, "missing tags namespace")
		return false
	}
	util.sdb_copy(tags, flag.tags)

	zones := util.sdb_ns(db, "zones", 0)
	if zones == nil {
		report(result, "missing zones namespace")
		return false
	}
	rz_flag_zone_reset(flag)
	if !rz_serialize_flag_zones_load(zones, flag.zones, result) {
		return false
	}

	flags := util.sdb_ns(db, "flags", 0)
	if flags == nil {
		report(result, "missing flags sub-namespace")
		return false
	}
	if !util.sdb_foreach(flags, load_item, flag) {
		report(result, "failed to parse a flag json")
		return false
	}
	return true
}
