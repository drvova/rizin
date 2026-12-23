// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_cons

import util "rz:util/odin"

// The part between the braces of ".[] | {key, key}". The bar can be escaped.
@(private = "file")
PROJECTION_PATTERN :: `^[[:space:]]*\.[[:space:]]*\[[[:space:]]*\][[:space:]]*\\?\|[[:space:]]*\{[[:space:]]*\K[^{}|]+?(?=[[:space:]]*\}[[:space:]]*$)`

@(private = "file")
is_field_name :: proc "contextless" (name: string) -> bool {
	for i in 0 ..< len(name) {
		switch name[i] {
		case '.', '[', ']', '{', '}', '|', ',':
			return false
		}
	}
	return name != ""
}

// Returns the fields which the path ".[] | {key, key}" selects, or nil if it is
// another path or not valid.
@(private = "file")
projection_fields :: proc "contextless" (path: cstring) -> ^util.List {
	match := util.rz_regex_full_match_str(PROJECTION_PATTERN, path, util.REGEX_ZERO_TERMINATED, 0, 0, ",")
	fields := util.rz_str_split_duplist(cstring(util.rz_strbuf_get(match)), ",", true)
	util.rz_strbuf_free(match)
	if fields == nil {
		return nil
	}
	for node := fields.head; node != nil; node = node.next {
		if !is_field_name(string(cstring(node.val))) {
			util.rz_list_free(fields)
			return nil
		}
	}
	return fields
}

// Returns an array of the objects in json with only the given fields.
@(private = "file")
project_array :: proc "contextless" (json: ^util.Json, fields: ^util.List) -> [^]u8 {
	if json.type != .Array {
		return ([^]u8)(util.rz_str_dup("[]"))
	}
	output := util.pj_new()
	if output == nil {
		return nil
	}
	util.pj_a(output)
	for item := json.children.first; item != nil; item = item.next {
		if item.type != .Object {
			continue
		}
		util.pj_o(output)
		for node := fields.head; node != nil; node = node.next {
			value := util.rz_json_get(item, cstring(node.val))
			if value == nil {
				continue
			}
			text := util.rz_json_as_string(value, true)
			if text == nil {
				util.pj_free(output)
				return nil
			}
			util.pj_j(output, cstring(text))
			util.free(text)
		}
		util.pj_end(output)
	}
	util.pj_end(output)
	return util.pj_drain(output)
}

// Returns the value of path in the JSON text, or nil if there is none. The caller
// must free it.
@(private)
evaluate_json_path :: proc "contextless" (source, path: cstring) -> [^]u8 {
	// The nodes refer to the text.
	text := ([^]u8)(util.rz_str_dup(source))
	defer util.free(text)
	if text == nil {
		return nil
	}
	json := util.rz_json_parse(text)
	if json == nil {
		return nil
	}
	defer util.rz_json_free(json)
	if fields := projection_fields(path); fields != nil {
		defer util.rz_list_free(fields)
		if output := project_array(json, fields); output != nil {
			return output
		}
	}
	first := ([^]u8)(path)[0]
	value: ^util.Json
	if first == '[' || first == '.' {
		value = util.rz_json_get_path(json, path)
	} else {
		// The brackets can be omitted.
		full_path := util.rz_str_newf("[%s]", path)
		value = util.rz_json_get_path(json, full_path)
		util.free(rawptr(full_path))
	}
	return util.rz_json_as_string(value, false) if value != nil else nil
}
