// SPDX-FileCopyrightText: 2024 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Aliases of commands and `$`. A value which starts with a dollar is a text, others are commands.
package rz_core

import "base:intrinsics"
import "core:c"
import "core:strings"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import util "rz:util/odin"

@(private = "file")
find_alias :: proc "contextless" (aliases: ^Command_Aliases, name: cstring) -> (index: int, ok: bool) {
	for key, i in aliases.keys[:aliases.count] {
		if key == name {
			return i, true
		}
	}
	return
}

@(export)
rz_cmd_alias_init :: proc "c" (registry: ^Command_Registry) {
	registry.aliases = {}
}

@(export)
rz_cmd_alias_free :: proc "c" (registry: ^Command_Registry) {
	aliases := &registry.aliases
	for i in 0 ..< aliases.count {
		util.free(rawptr(aliases.keys[i]))
		util.free(rawptr(aliases.values[i]))
	}
	util.free(aliases.keys)
	util.free(aliases.values)
	util.free(aliases.remote)
	aliases^ = {}
}

// The names, which the registry owns.
@(export)
rz_cmd_alias_keys :: proc "c" (registry: ^Command_Registry, count: ^c.int) -> [^]cstring {
	if count != nil {
		count^ = registry.aliases.count
	}
	return registry.aliases.keys
}

// Removes the first element of an array and puts it in the place of another one.
@(private = "file")
remove_element :: proc "contextless" (elements: [^]$T, index, count: int) {
	elements[index] = elements[0]
	intrinsics.mem_copy(elements, elements[1:], (count - 1) * size_of(T))
}

// Without a name, the first alias is removed.
@(export)
rz_cmd_alias_del :: proc "c" (registry: ^Command_Registry, name: cstring) -> c.bool {
	aliases := &registry.aliases
	index: int
	if name != nil {
		index = find_alias(aliases, name) or_return
	}
	count := int(aliases.count)
	if count == 0 {
		return false
	}
	util.free(rawptr(aliases.keys[index]))
	util.free(rawptr(aliases.values[index]))
	remove_element(aliases.keys, index, count)
	remove_element(aliases.values, index, count)
	remove_element(aliases.remote, index, count)
	aliases.count -= 1
	return true
}

@(private = "file")
grow :: proc "contextless" (elements: ^[^]$T, count: c.int) -> bool {
	grown := ([^]T)(util.realloc(elements^, c.size_t(count) * size_of(T)))
	if grown == nil {
		return false
	}
	elements^ = grown
	return true
}

// Sets the value, which can be in Base64 after `base64:`. Returns 1 if the alias existed.
@(export)
rz_cmd_alias_set :: proc "c" (registry: ^Command_Registry, name, value: cstring, is_remote: c.int) -> c.int {
	ENCODED_PREFIX :: "base64:"
	value := value
	decoded: [^]u8
	defer util.free(decoded)
	if util.rz_str_startswith(value, ENCODED_PREFIX) {
		decoded = util.rz_base64_decode_dyn(([^]u8)(value)[len(ENCODED_PREFIX):], -1)
		if decoded != nil {
			value = cstring(decoded)
		}
	}
	aliases := &registry.aliases
	if index, ok := find_alias(aliases, name); ok {
		util.free(rawptr(aliases.values[index]))
		aliases.values[index] = util.rz_str_dup(value)
		return 1
	}
	count := aliases.count + 1
	if grow(&aliases.keys, count) && grow(&aliases.remote, count) && grow(&aliases.values, count) {
		aliases.keys[count - 1] = util.rz_str_dup(name)
		aliases.values[count - 1] = util.rz_str_dup(value)
		aliases.remote[count - 1] = is_remote
		aliases.count = count
	}
	return 0
}

// If is_remote is set, finds only remote aliases, with a name which the text starts with.
@(export)
rz_cmd_alias_get :: proc "c" (registry: ^Command_Registry, name: cstring, is_remote: c.int) -> cstring {
	if registry == nil || name == nil {
		return nil
	}
	aliases := &registry.aliases
	if is_remote == 0 {
		index, ok := find_alias(aliases, name)
		return aliases.values[index] if ok else nil
	}
	for i in 0 ..< aliases.count {
		if aliases.remote[i] != 0 && util.rz_str_startswith(name, aliases.keys[i]) {
			return aliases.values[i]
		}
	}
	return nil
}

@(private = "file")
offset_in :: #force_inline proc "contextless" (text: cstring, char: u8) -> int {
	return strings.index_byte(string(text), char)
}

// `$name:=x`, `$name+=x` and `$name-=x`: sets or moves the flag with the name.
@(private = "file")
set_flag :: proc "contextless" (core: ^Core, operator: u8, name, expression: cstring) {
	addr := util.rz_num_math_ut64(core.num, expression)
	switch operator {
	case '+':
		addr = util.rz_num_get(core.num, name) + addr
	case '-':
		addr = util.rz_num_get(core.num, name) - addr
	}
	flag.rz_flag_set(core.flags, name, addr, 1)
}

// `$name=value`: an empty value removes the alias, `-` opens the editor.
@(private = "file")
define_alias :: proc "contextless" (core: ^Core, name, value: cstring) {
	switch value {
	case "":
		rz_cmd_alias_del(core.rcmd, name)
	case "-":
		text := rz_core_editor(core, nil, rz_cmd_alias_get(core.rcmd, name, 0))
		if text != nil {
			rz_cmd_alias_set(core.rcmd, name, text, 0)
			util.free(rawptr(text))
		}
	case:
		rz_cmd_alias_set(core.rcmd, name, value, 0)
	}
}

// Prints a text, runs a command with more arguments, or seeks to a flag with the name.
@(private = "file")
use_alias :: proc "contextless" (core: ^Core, name, arguments: cstring) -> Command_Status {
	value := rz_cmd_alias_get(core.rcmd, name, 0)
	if value == nil {
		flag_name := cstring(([^]u8)(name)[1:])
		item := flag.rz_flag_get(core.flags, flag_name)
		if item == nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "core: unknown alias '%s'\n", flag_name)
			return .Error
		}
		rz_core_seek(core, item.offset, true)
		return .Ok
	}
	if ([^]u8)(value)[0] == '$' {
		cons.rz_cons_strcat(core.cons, cstring(([^]u8)(value)[1:]))
		cons.rz_cons_newline(core.cons)
		return .Ok
	}
	if arguments == nil {
		rz_core_cmd0(core, value)
		return .Ok
	}
	command := util.rz_str_newf("%s %s", value, arguments)
	defer util.free(rawptr(command))
	rz_core_cmd0(core, command)
	return .Ok
}

// `$`, `$name`, `$name?`, `$name=value` and the operators for flags, in one argument.
@(export)
rz_alias_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	name := util.rz_str_newf("$%s", argv[1] if argc > 1 else cstring(""))
	if name == nil {
		return .Error
	}
	defer util.free(rawptr(name))
	bytes := ([^]u8)(name)
	space := offset_in(name, ' ')
	equals := offset_in(name, '=')
	question := offset_in(name, '?')

	operator: u8
	if equals > 0 {
		switch previous := bytes[equals - 1]; previous {
		case ':', '+', '-':
			operator = previous
			bytes[equals - 1] = 0
		}
	}

	switch {
	case equals >= 0 && (space < 0 || equals < space):
		bytes[equals] = 0
		start := equals + 1
		if operator != 0 {
			set_flag(core, operator, cstring(bytes[1:]), cstring(bytes[start:]))
			return .Ok
		}
		end := start + len(cstring(bytes[start:]))
		if end > start && bytes[start] == '\'' && bytes[end - 1] == '\'' {
			bytes[end - 1] = 0
			start += 1
		}
		// `$name= value` does nothing.
		if space < 0 || space > start {
			define_alias(core, name, cstring(bytes[start:]))
		}
	case question >= 0 && space < 0:
		bytes[question] = 0
		value := rz_cmd_alias_get(core.rcmd, name, 0)
		if value == nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "core: unknown key '%s'\n", name)
			return .Error
		}
		cons.rz_cons_strcat(core.cons, value)
		if bytes[question + 1] != 'n' {
			cons.rz_cons_newline(core.cons)
		}
	case bytes[1] == 0:
		for key in core.rcmd.aliases.keys[:core.rcmd.aliases.count] {
			cons.rz_cons_println(core.cons, key)
		}
	case:
		arguments: cstring
		if space >= 0 {
			bytes[space] = 0
			arguments = cstring(bytes[space + 1:])
		}
		return use_alias(core, name, arguments)
	}
	return .Ok
}

@(private = "file")
list_aliases :: proc "contextless" (core: ^Core, is_encoded: bool) {
	aliases := &core.rcmd.aliases
	for i in 0 ..< aliases.count {
		name, value := aliases.keys[i], aliases.values[i]
		if !is_encoded {
			cons.rz_cons_printf(core.cons, "%s=%s\n", name, value)
			continue
		}
		encoded := util.rz_base64_encode_dyn(([^]u8)(value), c.size_t(len(value)))
		cons.rz_cons_printf(core.cons, "%s=base64:%s\n", name, cstring(encoded))
		util.free(encoded)
	}
}

@(export)
rz_alias_list_cmd_base64_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	list_aliases(core, true)
	return .Ok
}

@(export)
rz_alias_list_cmd_plain_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	list_aliases(core, false)
	return .Ok
}
