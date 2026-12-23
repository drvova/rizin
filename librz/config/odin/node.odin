// SPDX-FileCopyrightText: 2006-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The deprecated interface of rz_config. Most functions also accept the name of
// a variable, but only return nodes.
package rz_config

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// Large enough for every formatted integer.
@(private = "file")
INTEGER_LENGTH :: 32

node_fini :: proc "contextless" (node: ^Node) {
	util.free(rawptr(node.name))
	util.free(rawptr(node.desc))
	util.free(rawptr(node.value))
	util.rz_set_s_free(node.options)
}

@(private = "file")
has_flag :: #force_inline proc "contextless" (node: ^Node, flag: c.int) -> bool {
	return node.flags & flag != 0
}

@(private = "file")
is_digit :: #force_inline proc "contextless" (character: u8) -> bool {
	return character >= '0' && character <= '9'
}

// Only evaluates strings which start with a number, because others may cause
// messages.
@(private = "file")
parse_integer :: proc "contextless" (value: cstring) -> u64 {
	text := ([^]u8)(value)
	if text == nil || !is_digit(text[0]) && !(text[0] == '-' && is_digit(text[1])) {
		return 0
	}
	return util.rz_num_get(nil, value)
}

@(private = "file")
bool_text :: #force_inline proc "contextless" (value: bool) -> cstring {
	return "true" if value else "false"
}

// Add a node and return it, or nil on failure.
@(private = "file")
add_node :: proc "contextless" (config: ^Config, name, value: cstring, flags: c.int, integer: u64) -> ^Node {
	if is_empty(name) || value == nil {
		return nil
	}
	entry: Entry
	node := &entry.node
	node.name = util.rz_str_dup(name)
	node.value = util.rz_str_dup(value)
	node.flags = flags
	node.i_value = integer
	node.options = util.rz_set_s_new(.Duplicate)
	if node.name == nil || node.value == nil || node.options == nil {
		node_fini(node)
		return nil
	}
	add_entry(config, name, &entry)
	return rz_config_node_get(config, name)
}

// Returns nil if the entry does not exist or is a variable. The node is only
// valid until an entry is added.
@(export)
rz_config_node_get :: proc "c" (config: ^Config, name: cstring) -> ^Node {
	if !util.precondition(config != nil && !is_empty(name)) {
		return nil
	}
	entry := find_entry(config, name)
	if entry == nil || entry.is_variable {
		return nil
	}
	return &entry.node
}

node_get_string :: proc "contextless" (node: ^Node) -> cstring {
	if has_flag(node, NODE_BOOLEAN) {
		return bool_text(util.rz_str_is_true(node.value))
	}
	return node.value
}

node_get_integer :: proc "contextless" (node: ^Node) -> u64 {
	if node.i_value != 0 || util.strcmp(node.value, "false") == 0 {
		return node.i_value
	}
	// Booleans are still read as integers.
	if util.strcmp(node.value, "true") == 0 {
		return 1
	}
	return util.rz_num_get(nil, node.value)
}

node_get_bool :: proc "contextless" (node: ^Node) -> bool {
	if !has_flag(node, NODE_BOOLEAN) {
		log_debug("error: '%s' is not a boolean variable\n", node.name, #procedure)
		return false
	}
	return util.rz_str_is_true(node.value)
}

node_is_readonly :: proc "contextless" (node: ^Node) -> bool {
	return has_flag(node, NODE_READONLY)
}

node_set_readonly :: proc "contextless" (node: ^Node, read_only: bool) {
	if read_only {
		node.flags |= NODE_READONLY
	} else {
		node.flags &~= NODE_READONLY
	}
}

// Call the setter, if any, and restore the old value if it fails. Takes the
// ownership of old_value. The setter may add entries, so the node is not valid
// any more afterwards.
@(private = "file")
call_setter :: proc "contextless" (config: ^Config, node: ^Node, old_value: cstring, old_integer: u64) -> bool {
	name := node.name
	if node.setter == nil || node.setter(config.user, node) {
		util.free(rawptr(old_value))
		return true
	}
	current := rz_config_node_get(config, name)
	if current == nil {
		util.free(rawptr(old_value))
		return false
	}
	util.free(rawptr(current.value))
	current.value = old_value if old_value != nil else util.rz_str_dup("")
	current.i_value = old_integer
	return false
}

node_set_bool :: proc "contextless" (config: ^Config, node: ^Node, value: bool) -> bool {
	if has_flag(node, NODE_READONLY) {
		log_error("error: '%s' config key is read only\n", node.name, #procedure)
		return false
	}
	if !has_flag(node, NODE_BOOLEAN) {
		log_error("error: '%s' is not a boolean variable\n", node.name, #procedure)
		return false
	}
	old_value, old_integer := node.value, node.i_value
	node.value = util.rz_str_dup(bool_text(value))
	node.i_value = u64(value)
	return call_setter(config, node, old_value, old_integer)
}

node_set_integer :: proc "contextless" (config: ^Config, node: ^Node, value: u64) -> bool {
	if has_flag(node, NODE_READONLY) {
		return false
	}
	text: [INTEGER_LENGTH]u8
	rz_config_node_value_format_i(raw_data(&text), size_of(text), value, nil)
	copy := util.rz_str_dup(cstring(raw_data(&text)))
	if copy == nil {
		return false
	}
	old_value, old_integer := node.value, node.i_value
	node.value = copy
	node.i_value = value
	return call_setter(config, node, old_value, old_integer)
}

// The value is copied, and may be a part of the current one.
node_set_string :: proc "contextless" (config: ^Config, node: ^Node, value: cstring) -> bool {
	if has_flag(node, NODE_READONLY) {
		log_error("error: '%s' config key is read only\n", node.name, #procedure)
		return false
	}
	if rawptr(node.value) == rawptr(value) {
		return true
	}
	old_value, old_integer := node.value, node.i_value
	switch {
	case has_flag(node, NODE_BOOLEAN):
		is_true := util.rz_str_is_true(value)
		node.value = util.rz_str_dup(bool_text(is_true))
		node.i_value = u64(is_true)
	case has_flag(node, NODE_STRING):
		node.value = util.rz_str_dup(text_or_empty(value))
		if old_value == nil || node.value == nil || util.strcmp(old_value, node.value) != 0 {
			node.i_value = parse_integer(node.value)
		}
	case value == nil:
		node.value = util.rz_str_dup("0")
		node.i_value = 0
	case:
		node.value = util.rz_str_dup(value)
		node.i_value = parse_integer(node.value)
	}
	return call_setter(config, node, old_value, old_integer)
}

// Returns a string of the configuration, or nil if the entry does not exist.
@(export)
rz_config_get :: proc "c" (config: ^Config, name: cstring) -> cstring {
	if !util.precondition(config != nil && !is_empty(name)) {
		return nil
	}
	entry := find_entry(config, name)
	if entry == nil {
		log_debug("config: variable '%s' not found\n", name, #procedure)
		return nil
	}
	return rz_config_var_get_string(&entry.variable) if entry.is_variable else node_get_string(&entry.node)
}

@(export)
rz_config_get_i :: proc "c" (config: ^Config, name: cstring) -> u64 {
	if !util.precondition(config != nil && !is_empty(name)) {
		return 0
	}
	entry := find_entry(config, name)
	if entry == nil {
		log_debug("config: variable '%s' not found\n", name, #procedure)
		return 0
	}
	return rz_config_var_get_integer(&entry.variable) if entry.is_variable else node_get_integer(&entry.node)
}

@(export)
rz_config_get_b :: proc "c" (config: ^Config, name: cstring) -> c.bool {
	if !util.precondition(config != nil && !is_empty(name)) {
		return false
	}
	entry := find_entry(config, name)
	if entry == nil {
		log_debug("config: variable '%s' not found\n", name, #procedure)
		return false
	}
	return rz_config_var_get_bool(&entry.variable) if entry.is_variable else node_get_bool(&entry.node)
}

// Invert a boolean. Returns false if the value is not changed.
@(export)
rz_config_toggle :: proc "c" (config: ^Config, name: cstring) -> c.bool {
	if !util.precondition(config != nil && !is_empty(name)) {
		return false
	}
	entry := find_entry(config, name)
	if entry == nil {
		return false
	}
	if entry.is_variable {
		return variable_toggle(&entry.variable)
	}
	node := &entry.node
	if !has_flag(node, NODE_BOOLEAN) {
		log_debug("error: '%s' is not a boolean variable\n", node.name, #procedure)
		return false
	}
	if has_flag(node, NODE_READONLY) {
		log_debug("error: '%s' config key is read only\n", node.name, #procedure)
		return false
	}
	return node_set_integer(config, node, u64(node.i_value == 0))
}

@(export)
rz_config_node_type :: proc "c" (node: ^Node) -> cstring {
	if !util.precondition(node != nil) {
		return ""
	}
	switch {
	case has_flag(node, NODE_BOOLEAN):
		return "bool"
	case has_flag(node, NODE_STRING):
		return "str"
	case has_flag(node, NODE_INTEGER):
		return "int"
	}
	return ""
}

// Set a value and create the node if there is no entry of this name. This and
// the similar functions return the node, or nil on failure and for variables.
@(export)
rz_config_set :: proc "c" (config: ^Config, name, value: cstring) -> ^Node {
	if !util.precondition(config != nil && !is_empty(name)) {
		return nil
	}
	entry := find_entry(config, name)
	node: ^Node
	switch {
	case entry == nil && value == nil:
		return nil
	case entry == nil:
		if util.rz_str_casecmp(value, "true") == 0 || util.rz_str_casecmp(value, "false") == 0 {
			node = add_node(config, name, value, NODE_BOOLEAN, u64(util.rz_str_is_true(value)))
		} else {
			node = add_node(config, name, value, NODE_STRING, util.rz_num_get(nil, value))
		}
	case entry.is_variable:
		variable_parse(&entry.variable, value)
		return nil
	case:
		node = &entry.node
	}
	if node == nil || !node_set_string(config, node, value) {
		return nil
	}
	return rz_config_node_get(config, name)
}

@(export)
rz_config_set_b :: proc "c" (config: ^Config, name: cstring, value: c.bool) -> ^Node {
	if !util.precondition(config != nil && !is_empty(name)) {
		return nil
	}
	entry := find_entry(config, name)
	node: ^Node
	switch {
	case entry == nil:
		node = add_node(config, name, bool_text(value), NODE_BOOLEAN, u64(value))
	case entry.is_variable:
		variable_set_bool(&entry.variable, value)
		return nil
	case:
		node = &entry.node
	}
	if node == nil || !node_set_bool(config, node, value) {
		return nil
	}
	return rz_config_node_get(config, name)
}

@(export)
rz_config_set_i :: proc "c" (config: ^Config, name: cstring, value: u64) -> ^Node {
	if !util.precondition(config != nil && !is_empty(name)) {
		return nil
	}
	entry := find_entry(config, name)
	node: ^Node
	switch {
	case entry == nil:
		text: [INTEGER_LENGTH]u8
		rz_config_node_value_format_i(raw_data(&text), size_of(text), value, nil)
		node = add_node(config, name, cstring(raw_data(&text)), NODE_INTEGER, value)
	case entry.is_variable:
		variable_set_integer(&entry.variable, value)
		return nil
	case:
		node = &entry.node
	}
	if node == nil || !node_set_integer(config, node, value) {
		return nil
	}
	return rz_config_node_get(config, name)
}

// Replace the setter of the node and call it, even if it is the old one.
@(private = "file")
attach_setter :: proc "contextless" (config: ^Config, name: cstring, node: ^Node, setter: Node_Setter) -> ^Node {
	if node != nil {
		node.setter = setter
		if setter != nil {
			setter(config.user, node)
		}
	}
	// The setter may have moved the node.
	return rz_config_node_get(config, name)
}

@(export)
rz_config_set_cb :: proc "c" (config: ^Config, name, value: cstring, setter: Node_Setter) -> ^Node {
	return attach_setter(config, name, rz_config_set(config, name, value), setter)
}

@(export)
rz_config_set_i_cb :: proc "c" (config: ^Config, name: cstring, value: i64, setter: Node_Setter) -> ^Node {
	return attach_setter(config, name, rz_config_set_i(config, name, u64(value)), setter)
}

// Returns the description of a node, after replacing it unless desc is nil.
@(export)
rz_config_desc :: proc "c" (config: ^Config, name, desc: cstring) -> cstring {
	if !util.precondition(!is_empty(name)) {
		return nil
	}
	return rz_config_node_desc(rz_config_node_get(config, name), desc)
}

@(export)
rz_config_node_desc :: proc "c" (node: ^Node, desc: cstring) -> cstring {
	if !util.precondition(node != nil) {
		return nil
	}
	if desc != nil {
		copy := util.rz_str_dup(desc)
		util.free(rawptr(node.desc))
		node.desc = copy
	}
	return node.desc
}

// Write the value as it is shown for the node, which may be nil.
@(export)
rz_config_node_value_format_i :: proc "c" (output: [^]u8, size: c.size_t, value: u64, node: ^Node) {
	switch {
	case node != nil && has_flag(node, NODE_BOOLEAN):
		util.rz_str_ncpy(output, util.rz_str_bool(c.int(value)), size)
	case value < 1024:
		util.snprintf(output, size, "%llu", value)
	case:
		util.snprintf(output, size, "0x%08llx", value)
	}
}

// Only exists for external plugins which use the old interface.
@(export)
rz_config_lock :: proc "c" (config: ^Config, lock: c.int) {}

@(export)
rz_config_visual_hit_i :: proc "c" (config: ^Config, name: cstring, delta: c.int) {
	node := rz_config_node_get(config, name)
	if node != nil && has_flag(node, NODE_INTEGER) {
		rz_config_set_i(config, name, node_get_integer(node) + u64(i64(delta)))
	}
}

// Execute an assignment such as "asm.arch=x86". Returns false if there is none,
// but not if it fails.
@(export)
rz_config_eval :: proc "c" (config: ^Config, assignment: cstring) -> c.bool {
	if !util.precondition(assignment != nil) {
		return false
	}
	name := util.rz_str_trim_dup(assignment)
	defer util.free(name)
	separator := libc.strchr(cstring(name), '=')
	if separator == nil {
		return false
	}
	separator[0] = 0
	rz_config_set(config, cstring(name), cstring(separator[1:]))
	return true
}

// Returns the flags which a variable with these properties would have.
@(export)
rz_config_node_get_var_flags :: proc "c" (node: ^Node) -> u32 {
	if !util.precondition(node != nil) {
		return 0
	}
	flags: u32
	if !has_flag(node, NODE_READONLY) {
		flags |= FLAG_WRITABLE
	}
	if has_flag(node, NODE_BOOLEAN) {
		flags |= u32(Type.Boolean)
	}
	if has_flag(node, NODE_INTEGER) {
		flags |= u32(Type.Integer)
	}
	if has_flag(node, NODE_STRING) {
		flags |= u32(Type.String)
	}
	if node.setter != nil {
		flags |= FLAG_BIND
	}
	return flags
}
