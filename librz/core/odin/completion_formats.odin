// SPDX-FileCopyrightText: 2020 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The options for the formats of the pf commands: names, paths of fields, and files.
package rz_core

import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file")
FORMATS_DIRECTORY :: DATA_DIRECTORY + "/format"

@(private)
complete_format_name :: proc "contextless" (completion: Completion) {
	formats := types.rz_type_db_format_all(type_database(completion.core))
	for item := first_item(formats); item != nil; item = item.next {
		propose(completion, (^types.Type_Format)(item.val).name)
	}
	util.rz_list_free(formats)
}

// Completes a name, or the last field in "name.field[1].field". Only formats with a name have
// fields which can be completed, and nothing is proposed inside or after an index.
@(private)
complete_format_path :: proc "contextless" (completion: Completion) {
	text := completion_text(completion)
	field := 0
	#reverse for character, i in transmute([]u8)text {
		if character == '.' {
			field = i + 1
			break
		}
	}
	if field == 0 {
		completion.result.end_string = ""
		complete_format_name(completion)
		return
	}
	if find_byte(text[field:], '[') >= 0 || find_byte(text[field:], ']') >= 0 {
		return
	}
	format := find_format(type_database(completion.core), text[:field])
	if format == nil {
		return
	}
	defer types.rz_pf_format_free(format)
	fields := skip_text(completion, uint(field))
	fields.result.end_string = ""
	for i in 0 ..< int(format.nfields) {
		propose(fields, format.fields[i].name)
	}
}

// Returns the format of the last field in a path, each part of which ends with a dot. Nil if a part
// is not valid or its format has no name.
@(private = "file")
find_format :: proc "contextless" (database: ^types.Type_DB, path: string) -> ^types.Pf_Format {
	name, length := parse_path_part(path)
	if length == 0 {
		return nil
	}
	key := util.rz_str_ndup(raw_data(name), len(name))
	format := parse_named_format(database, key)
	util.free(rawptr(key))

	for rest := path[length:]; format != nil && len(rest) > 0; rest = rest[length:] {
		name, length = parse_path_part(rest)
		child: ^types.Pf_Format
		if field := find_field(format, name); length > 0 && field != nil && field.type == .Struct {
			child = parse_named_format(database, field.type_name)
		}
		types.rz_pf_format_free(format)
		format = child
	}
	return format
}

@(private = "file")
find_field :: proc "contextless" (format: ^types.Pf_Format, name: string) -> ^types.Pf_Field {
	for &field in format.fields[:format.nfields] {
		if field.name != nil && string(field.name) == name {
			return &field
		}
	}
	return nil
}

@(private = "file")
parse_named_format :: proc "contextless" (database: ^types.Type_DB, name: cstring) -> ^types.Pf_Format {
	if util.str_is_empty(name) {
		return nil
	}
	body := types.rz_type_db_format_get(database, name)
	return types.rz_pf_parse(body) if !util.str_is_empty(body) else nil
}

// Parses "name", "name.", "name[1]" or "name[1]." at the start of the path. The length is that of
// all this, and 0 if it is not valid.
@(private = "file")
parse_path_part :: proc "contextless" (path: string) -> (name: string, length: int) {
	for length < len(path) && path[length] != '.' && path[length] != '[' {
		length += 1
	}
	if length == 0 {
		return
	}
	name = path[:length]
	if length < len(path) && path[length] == '[' {
		digits := path[length + 1:]
		index_length := find_byte(digits, ']')
		if index_length <= 0 {
			return name, 0
		}
		for digit in transmute([]u8)digits[:index_length] {
			if digit < '0' || digit > '9' {
				return name, 0
			}
		}
		length += index_length + 2
	}
	if length < len(path) && path[length] == '.' {
		length += 1
	}
	return
}

// Proposes the files with formats which `pfo` finds, those of the user first.
@(private)
complete_format_file :: proc "contextless" (completion: Completion) {
	directories := [2]cstring {
		cstring(util.rz_path_home_prefix(FORMATS_DIRECTORY)),
		cstring(util.rz_path_system(completion.core.sys_path, FORMATS_DIRECTORY)),
	}
	for directory in directories {
		if directory == nil {
			continue
		}
		names := util.rz_sys_dir(directory)
		for item := first_item(names); item != nil; item = item.next {
			// Not the hidden ones. The same name is only added once.
			if ([^]u8)(item.val)[0] != 0 && ([^]u8)(item.val)[0] != '.' {
				propose(completion, cstring(item.val))
			}
		}
		util.rz_list_free(names)
		util.free(rawptr(directory))
	}
}
