// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The parsers which convert the text of instructions, and their plugins.
package rz_arch

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(export)
rz_parse_new :: proc "c" () -> ^Parse {
	p := (^Parse)(util.calloc(1, size_of(Parse)))
	if p == nil {
		return nil
	}
	p.parsers = util.rz_list_new()
	if p.parsers == nil {
		util.free(p)
		return nil
	}
	p.minval = 0x100
	count := rz_arch_get_n_plugins()
	for index in 0 ..< count {
		if plugin := rz_arch_get_parse_plugin(index); plugin != nil {
			rz_parse_plugin_add(p, plugin)
		}
	}
	return p
}

@(export)
rz_parse_free :: proc "c" (p: ^Parse) {
	if p == nil {
		return
	}
	for node := p.parsers.head; node != nil; {
		next := node.next
		if plugin := (^Parse_Plugin)(node.val); plugin.fini != nil {
			plugin.fini(p, p.user)
		}
		node = next
	}
	util.rz_list_free(p.parsers)
	util.free(rawptr(p.retleave_asm))
	util.free(p)
}

// Add plugin, which must outlive p. It is ignored if it cannot be initialized.
@(export)
rz_parse_plugin_add :: proc "c" (p: ^Parse, plugin: ^Parse_Plugin) -> c.bool {
	if !util.precondition(p != nil && plugin != nil) {
		return false
	}
	if plugin.init == nil || plugin.init(p, p.user) {
		util.rz_list_append(p.parsers, plugin)
	}
	return true
}

@(export)
rz_parse_plugin_del :: proc "c" (p: ^Parse, plugin: ^Parse_Plugin) -> c.bool {
	if !util.precondition(p != nil && plugin != nil) {
		return false
	}
	if p.cur == plugin {
		if plugin.fini != nil && plugin.fini(p, p.user) == 0 {
			return false
		}
		p.cur = nil
	}
	return util.rz_list_delete_val(p.parsers, plugin)
}

// Use the plugin called name, or none if it does not exist.
@(export)
rz_parse_use :: proc "c" (p: ^Parse, name: cstring) -> c.bool {
	if !util.precondition(p != nil && name != nil) {
		return false
	}
	p.cur = nil
	for node := p.parsers.head; node != nil; node = node.next {
		plugin := (^Parse_Plugin)(node.val)
		if plugin.name == name {
			p.cur = plugin
			return true
		}
	}
	return false
}

// Let the plugin convert each part of source, which ';' separates, and write the
// results to output, separated by line ends. source is cut at each ';'. output
// has no size, so the caller must know how long the results are.
@(export)
rz_parse_assemble :: proc "c" (p: ^Parse, output, source: [^]u8) -> c.bool {
	output[0] = 0
	if p.cur == nil || p.cur.assemble == nil {
		return false
	}
	output, source := output, source
	for {
		separator := ([^]u8)(libc.strchr(cstring(source), ';'))
		if separator != nil {
			separator[0] = 0
		}
		if !p.cur.assemble(p, cstring(output), cstring(source)) {
			return false
		}
		if separator == nil {
			return true
		}
		source = separator[1:]
		output = output[util.strlen(cstring(output)):]
		output[0] = '\n'
		output[1] = 0
		output = output[1:]
	}
}

// Returns the pseudo code of an instruction, or nil if the plugin has none.
@(export)
rz_parse_pseudocode :: proc "c" (p: ^Parse, assembly: cstring) -> cstring {
	if !util.precondition(p != nil) {
		return nil
	}
	if util.str_is_empty(assembly) || p.cur == nil || p.cur.parse == nil {
		return nil
	}
	text := util.rz_strbuf_new("")
	if text == nil {
		return nil
	}
	util.rz_strbuf_reserve(text, 128)
	if !p.cur.parse(p, assembly, text) {
		util.rz_strbuf_free(text)
		return nil
	}
	return cstring(util.rz_strbuf_drain(text))
}

// Remove the first hexadecimal number from an operand, and the operator which
// has no operand then. operand is on the heap, and may be allocated again.
@(export)
rz_parse_immtrim :: proc "c" (operand: [^]u8) -> cstring {
	if util.str_is_empty(cstring(operand)) {
		return nil
	}
	if number := ([^]u8)(util.strstr(cstring(operand), "0x")); number != nil {
		rest := number[2 + int(libc.strspn(cstring(number[2:]), "0123456789abcdefABCDEF")):]
		libc.memmove(number, rest, util.strlen(cstring(rest)) + 1)
	}
	replacements := [?][2]cstring{{" - ]", "]"}, {" + ]", "]"}, {", ]", "]"}, {" - ", "-"}, {" + ", "+"}}
	result := operand
	for replacement in replacements {
		result = util.rz_str_replace(result, replacement[0], replacement[1], 1)
	}
	return cstring(result)
}

// Replace the accesses relative to registers in data by the names of the
// variables of function, which may be nil. The result is written to output.
@(export)
rz_parse_subvar :: proc "c" (
	p: ^Parse,
	function: ^Analysis_Function,
	op: ^Analysis_Op,
	data, output: cstring,
	size: c.int,
) -> c.bool {
	if !util.precondition(op != nil && data != nil && output != nil) {
		return false
	}
	if p.cur == nil || p.cur.subvar == nil {
		return false
	}
	return p.cur.subvar(p, function, op, data, output, size)
}

// Set the argument of the functions of plugins which are added later.
@(export)
rz_parse_set_user_ptr :: proc "c" (p: ^Parse, user: rawptr) {
	p.user = user
}
