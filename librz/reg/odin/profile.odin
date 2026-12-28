// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_reg

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

BUILD_DEBUG :: #config(RZ_BUILD_DEBUG, false)

// Mirrors RZ_LIB_ENV and RZ_SYS_DIR.
LIB_ENV :: "RZ_LIB_PLUGINS"

when ODIN_OS == .Linux {
	DIRECTORY_SEPARATOR :: "/"
} else {
	#panic("RZ_SYS_DIR is only known for Linux")
}

@(private = "file")
MAX_BITS :: u32(max(i32))

// The fields of a profile line, which refer to the text of the line.
@(private = "file")
Fields :: struct {
	// Can be larger than the number of items.
	count: c.int,
	items: [6]string,
}

is_space :: #force_inline proc "contextless" (character: u8) -> bool {
	return character == ' ' || (character >= '\t' && character <= '\r')
}

@(private = "file")
is_letter :: #force_inline proc "contextless" (character: u8) -> bool {
	return character | 0x20 >= 'a' && character | 0x20 <= 'z'
}

// The first '#' starts the last field, which is the rest of the line.
@(private = "file")
split_fields :: proc "contextless" (line: string) -> (fields: Fields) {
	for position := 0; position < len(line); {
		start := position
		if line[start] == '#' {
			position = len(line)
		} else {
			for position < len(line) && line[position] != '#' && !is_space(line[position]) {
				position += 1
			}
		}
		if position == start {
			position += 1
			continue
		}
		if int(fields.count) < len(fields.items) {
			fields.items[fields.count] = line[start:position]
		}
		fields.count += 1
	}
	return
}

@(private = "file")
index_of :: proc "contextless" (text: string, character: u8) -> int {
	for i in 0 ..< len(text) {
		if text[i] == character {
			return i
		}
	}
	return -1
}

@(private = "file")
clone :: #force_inline proc "contextless" (text: string) -> cstring {
	return util.rz_str_ndup(raw_data(text), len(text)) if len(text) > 0 else util.rz_str_dup("")
}

// Parses the number at the start of a part of a field.
@(private = "file")
parse_number :: proc "contextless" (text: string) -> u64 {
	// strtoul() stops at the end of the field, but would skip spaces to the next one.
	if len(text) == 0 {
		return 0
	}
	return u64(libc.strtoul(cstring(raw_data(text)), nil, 0))
}

// Returns the bits of a size, which is in bits after a '.', and in bytes otherwise.
@(private = "file")
parse_size :: proc "contextless" (text: string) -> u32 {
	if text[0] == '.' {
		return u32(parse_number(text[1:]))
	}
	return u32(parse_number(text) * 8)
}

// Returns the bits of an offset "<byte>", "<byte>.<bit>" or ".<bit>". It is -1
// as a signed number for "?", an unknown offset.
@(private = "file")
parse_offset :: proc "contextless" (text: string) -> u32 {
	switch text[0] {
	case '?':
		return max(u32)
	case '.':
		return u32(parse_number(text[1:]))
	}
	offset := u32(parse_number(text) * 8)
	if dot := index_of(text, '.'); dot >= 0 {
		offset += u32(u8(parse_number(text[dot + 1:])))
	}
	return offset
}

@(private = "file")
parse_type_name :: proc "contextless" (name: string) -> Register_Type {
	type := type_by_name(name)
	if type == .Any {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"No register type for type abbreviation \"%.*s\".\n",
			c.int(len(name)),
			raw_data(name),
		)
	}
	return type
}

// Parses "<type>" or "<type>@<type of the arena>".
@(private = "file")
parse_types :: proc "contextless" (text: string) -> (type, arena_type: Register_Type, ok: bool) {
	name := text
	if at := index_of(text, '@'); at >= 0 {
		arena_type = parse_type_name(text[at + 1:])
		name = text[:at]
		type = parse_type_name(name)
	} else {
		type = parse_type_name(name)
		// Flags are a part of a general purpose register.
		arena_type = type if type != .Flg else .Gpr
	}
	if type == .Any || arena_type == .Any {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Illegal type abbreviation \"%.*s\"\n",
			c.int(len(name)),
			raw_data(name),
		)
		return
	}
	return type, arena_type, true
}

@(private = "file")
release_alias :: proc "c" (data: rawptr) {
	alias := (^Profile_Alias)(data)
	util.free(rawptr(alias.reg_name))
	util.free(rawptr(alias.alias))
	util.free(alias)
}

// Parses "=<role>  <register>".
@(private = "file")
parse_alias :: proc "contextless" (aliases: ^util.List, fields: ^Fields) -> bool {
	alias := (^Profile_Alias)(util.calloc(1, size_of(Profile_Alias)))
	if alias == nil {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "Unable to allocate memory.\n")
		return false
	}
	alias.alias = clone(fields.items[0])
	role := role_index(cstring(([^]u8)(alias.alias)[1:])) if alias.alias != nil else -1
	if role == -1 {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "Invalid alias\n")
		release_alias(alias)
		return false
	}
	alias.role = u32(role)
	alias.reg_name = clone(fields.items[1])
	util.rz_list_append(aliases, alias)
	return true
}

@(private = "file")
release_definition :: proc "c" (data: rawptr) {
	definition := (^Profile_Definition)(data)
	util.free(rawptr(definition.name))
	util.free(rawptr(definition.comment))
	util.free(rawptr(definition.flags))
	util.free(definition)
}

@(private = "file")
warn_invalid :: #force_no_inline proc "contextless" (what: cstring) {
	util.rz_log(#procedure, #file, #line, .Warn, nil, "Invalid register %s.\n", what)
}

// Parses "<types>  <name>  <size>  <offset>  <packed size>  [# <comment> | <flags>]".
@(private = "file")
parse_definition :: proc "contextless" (definitions: ^util.List, fields: ^Fields) -> bool {
	parsed: Profile_Definition
	ok: bool
	if parsed.type, parsed.arena_type, ok = parse_types(fields.items[0]); !ok {
		warn_invalid("type")
		return false
	}
	parsed.size = parse_size(fields.items[2])
	if parsed.size > MAX_BITS || parsed.size == 0 {
		warn_invalid("size")
		return false
	}
	parsed.packed = parse_size(fields.items[4])
	if parsed.packed == max(u32) {
		warn_invalid("packed size")
		return false
	}
	parsed.offset = parse_offset(fields.items[3])
	// A negative offset means that the register is not in the arena. The end of
	// the others must fit into the numbers of an Item.
	if parsed.offset <= MAX_BITS && parsed.offset > MAX_BITS - parsed.size {
		warn_invalid("offset")
		return false
	}

	definition := (^Profile_Definition)(util.calloc(1, size_of(Profile_Definition)))
	if definition == nil {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "Unable to allocate memory.\n")
		return false
	}
	definition^ = parsed
	definition.name = clone(fields.items[1])
	if fields.count == 6 {
		text := fields.items[5]
		if text[0] == '#' {
			text = text[1:]
			for len(text) > 0 && is_space(text[0]) {
				text = text[1:]
			}
			definition.comment = clone(text)
		} else {
			definition.flags = clone(text)
		}
	}
	when BUILD_DEBUG {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Debug,
			nil,
			"profile: register def: %s %d %d %s\n",
			definition.name,
			definition.size,
			definition.offset,
			definition.flags,
		)
	}
	util.rz_list_append(definitions, definition)
	return true
}

// Parses a line which is neither empty nor a comment. Lines with a wrong number
// of columns are ignored with a warning.
@(private = "file")
parse_line :: proc "contextless" (profile: ^Profile, line: cstring, number: c.int) -> bool {
	fields := split_fields(string(line))
	if fields.count == 0 {
		return true
	}
	ok: bool
	first := fields.items[0][0]
	switch {
	case first == '=':
		if fields.count != 2 {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Warn,
				nil,
				"Invalid number of %d columns in alias \"%s\" at line %d. 2 needed.\n",
				fields.count,
				line,
				number,
			)
			return true
		}
		ok = parse_alias(profile.aliases, &fields)
	case is_letter(first):
		if fields.count != 5 && fields.count != 6 {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Warn,
				nil,
				"Invalid number of %d columns in definition \"%s\" at line %d. 5 or 6 needed.\n",
				fields.count,
				line,
				number,
			)
			return true
		}
		ok = parse_definition(profile.definitions, &fields)
	case:
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"Invalid line \"%s\" at register profiles line %d.\n",
			line,
			number,
		)
		return true
	}
	if !ok {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "Parsing error in \"%s\" at line %d.\n", line, number)
	}
	return ok
}

// Appends the lines which are comments to comments.
@(private = "file")
parse_profile :: proc "contextless" (profile: ^Profile, text: cstring, comments: ^util.String_Buffer) -> bool {
	lines := util.rz_str_split_duplist_n(text, "\n", 0, true)
	if !util.precondition(lines != nil) {
		return false
	}
	defer util.rz_list_free(lines)
	number: c.int
	node := first_node(lines)
	for line in next_value(&node, cstring) {
		number += 1
		switch ([^]u8)(line)[0] {
		case 0:
			continue
		case '#':
			if !util.rz_strbuf_append(comments, line) || !util.rz_strbuf_append(comments, "\n") {
				return false
			}
		case:
			if !parse_line(profile, line, number) {
				return false
			}
		}
	}
	return true
}

@(private = "file")
add_item :: proc "contextless" (reg: ^Reg, item: ^Item) {
	set := &reg.sets[item.arena]
	if set.regs == nil {
		set.regs = new_item_list()
	}
	if set.by_name == nil {
		set.by_name = util.ht_sp_new(.Duplicate, nil, nil)
	}
	reg.bits |= item.size
	util.rz_list_append(set.regs, item)
	util.ht_sp_insert(set.by_name, item.name, item)
	set.types |= 1 << u32(item.type) if item.type != .Any else max(u32)
}

// Fills the empty register sets and the roles from reg.reg_profile.
@(export)
rz_reg_set_reg_profile :: proc "c" (reg: ^Reg) -> c.bool {
	if !util.precondition(reg != nil) {
		return false
	}
	if !util.precondition(reg.reg_profile.aliases != nil && reg.reg_profile.definitions != nil) {
		return false
	}
	node := first_node(reg.reg_profile.definitions)
	for definition in next_value(&node, ^Profile_Definition) {
		item := (^Item)(util.calloc(1, size_of(Item)))
		if item == nil {
			util.rz_log(#procedure, #file, #line, .Warn, nil, "Unable to allocate memory.\n")
			return false
		}
		item.name = util.rz_str_dup(definition.name)
		item.type = definition.type
		item.arena = c.int(definition.arena_type)
		item.size = c.int(definition.size)
		item.offset = c.int(definition.offset)
		item.packed_size = c.int(definition.packed)
		item.comment = util.rz_str_dup(definition.comment)
		item.flags = util.rz_str_dup(definition.flags)
		reg.size = max(reg.size, item.offset + item.size)
		add_item(reg, item)
	}
	node = first_node(reg.reg_profile.aliases)
	for alias in next_value(&node, ^Profile_Alias) {
		item := rz_reg_get(reg, alias.reg_name, c.int(Register_Type.Any))
		if item == nil {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Warn,
				nil,
				"Invalid alias given in register profile: %s.\n",
				alias.reg_name,
			)
		}
		reg.by_role[alias.role] = item
	}
	return true
}

// Parses the profile into the empty reg.
@(private = "file")
load_profile :: proc "contextless" (reg: ^Reg, text: cstring) -> bool {
	reg.reg_profile.definitions = util.rz_list_newf(release_definition)
	reg.reg_profile.aliases = util.rz_list_newf(release_alias)
	if !util.precondition(reg.reg_profile.definitions != nil && reg.reg_profile.aliases != nil) {
		return false
	}

	comments: util.String_Buffer
	// The functions of the buffer do not keep its address.
	comments_pointer := (^util.String_Buffer)(rawptr(&comments))
	defer util.rz_strbuf_fini(comments_pointer)
	is_parsed := parse_profile(&reg.reg_profile, text, comments_pointer)
	if is_parsed && comments.length > 0 {
		reg.reg_profile_comment = cstring(util.rz_strbuf_drain_nofree(comments_pointer))
		is_parsed = reg.reg_profile_comment != nil
	}
	if !is_parsed {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "Could not parse register profile string.\n")
		// Leave the same state as an empty profile, so that another one can be loaded.
		clear_registers(reg)
		rz_reg_fit_arena(reg)
		rz_reg_arena_push(reg)
		return false
	}

	if !rz_reg_set_reg_profile(reg) {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "Could not set reg profile.\n")
		return false
	}
	return true
}

// Replaces the registers. If the profile is not valid, there are none afterwards. The old
// registers stay valid until rz_reg_free(), and are used again when their profile is loaded again.
@(export)
rz_reg_set_profile_string :: proc "c" (reg: ^Reg, text: cstring) -> c.bool {
	if !util.precondition(reg != nil && text != nil) {
		return false
	}
	if reg.reg_profile_text != nil && util.strcmp(reg.reg_profile_text, text) == 0 {
		return true
	}
	rz_reg_arena_pop(reg)
	// There can be pointers to the old registers
	keep_profile(reg)
	clear_registers(reg)
	rz_reg_arena_shrink(reg)

	reg.reg_profile_text = util.rz_str_dup(text)
	if !restore_profile(reg, text) && !load_profile(reg, text) {
		return false
	}

	// The sizes before fitting the arenas. rz_debug_reg_sync() uses their sum as
	// the size of the buffer for the registers of a type.
	reg.size = 0
	for &set in reg.sets {
		if set.arena != nil {
			reg.size += set.arena.size
		}
	}
	rz_reg_fit_arena(reg)
	// The copy of the arenas is used to find changed registers.
	rz_reg_arena_push(reg)
	rz_reg_reindex(reg)
	return true
}

// Reads a file, which can also be in the directory of the plugins.
@(private = "file")
read_file :: proc "contextless" (path: cstring) -> [^]u8 {
	if text := util.rz_file_slurp(path, nil); text != nil {
		return text
	}
	directory := util.rz_sys_getenv(LIB_ENV)
	if directory == nil {
		return nil
	}
	// The directory is released or becomes a part of the result.
	complete := util.rz_str_appendf(directory, DIRECTORY_SEPARATOR + "%s", path)
	if complete == nil {
		return nil
	}
	defer util.free(complete)
	return util.rz_file_slurp(cstring(complete), nil)
}

// Loads the profile from a file.
@(export)
rz_reg_set_profile :: proc "c" (reg: ^Reg, path: cstring) -> c.bool {
	if !util.precondition(reg != nil && path != nil) {
		return false
	}
	text := read_file(path)
	if text == nil {
		libc.fprintf(libc.stderr, "rz_reg_set_profile: Cannot find '%s'\n", path)
		return false
	}
	defer util.free(text)
	return rz_reg_set_profile_string(reg, cstring(text))
}

// Returns the profile for the output of "maint print registers" of GDB in a file.
@(export)
rz_reg_parse_gdb_profile :: proc "c" (path: cstring) -> cstring {
	text := read_file(path)
	if text == nil {
		libc.fprintf(libc.stderr, "rz_reg_parse_gdb_profile: Cannot find '%s'\n", path)
		return nil
	}
	defer util.free(text)
	return convert_gdb_profile(text)
}

// Returns the description of a calling convention with the roles for arguments
// and the return value.
@(export)
rz_reg_profile_to_cc :: proc "c" (reg: ^Reg) -> cstring {
	first := rz_reg_get_name_by_type(reg, "A0")
	if first == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"It is mandatory to have at least one argument register defined in the register profile.\n",
		)
		return nil
	}
	result := rz_reg_get_name_by_type(reg, "R0")
	if result == nil {
		result = first
	}
	buffer: util.String_Buffer
	// The functions of the buffer do not keep its address.
	pointer := (^util.String_Buffer)(rawptr(&buffer))
	util.rz_strbuf_appendf(pointer, "%s reg(%s", result, first)
	@(static, rodata)
	roles := [9]cstring{"A1", "A2", "A3", "A4", "A5", "A6", "A7", "A8", "A9"}
	for role in roles {
		name := rz_reg_get_name_by_type(reg, role)
		if name == nil {
			break
		}
		util.rz_strbuf_appendf(pointer, ", %s", name)
	}
	util.rz_strbuf_append(pointer, ")")
	return cstring(util.rz_strbuf_drain_nofree(pointer))
}
