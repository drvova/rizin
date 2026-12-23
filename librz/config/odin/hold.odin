// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_config

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// A saved value. The name is the one of the entry, the value is a copy.
@(private = "file")
Held_Value :: struct {
	name:        cstring,
	type:        Type,
	using value: Value,
}

// RzConfigHold, which is opaque for C.
Hold :: struct {
	config: ^Config,
	// Held_Value by value
	values: util.Vector,
}

@(private = "file")
release_value :: proc "c" (element, user: rawptr) {
	held := (^Held_Value)(element)
	#partial switch held.type {
	case .String:
		util.free(rawptr(held.text))
	case .Set:
		util.rz_set_s_free(held.set)
	}
}

@(private = "file")
copy_variable :: proc "contextless" (variable: ^Variable) -> Held_Value {
	held := Held_Value {
		name = variable.name,
		type = type_of_flags(variable.flags),
	}
	#partial switch held.type {
	case .Boolean:
		held.boolean = rz_config_var_get_bool(variable)
	case .Integer:
		held.integer = rz_config_var_get_integer(variable)
	case .String:
		held.text = util.rz_str_dup(rz_config_var_get_string(variable))
	case .Set:
		held.set = rz_config_var_get_set(variable)
	case:
		held.interval = rz_config_var_get_interval(variable)
	}
	return held
}

@(private = "file")
copy_node :: proc "contextless" (node: ^Node) -> Held_Value {
	held := Held_Value {
		name = node.name,
	}
	switch {
	case node.flags & NODE_BOOLEAN != 0:
		held.type = .Boolean
		held.boolean = util.rz_str_is_true(node.value)
	case node.flags & NODE_INTEGER != 0:
		held.type = .Integer
		held.integer = node.i_value
	case:
		held.type = .String
		held.text = util.rz_str_dup(node.value)
	}
	return held
}

// Save the values of a list of names, which ends with nil. Read-only entries are
// skipped.
@(private = "file")
hold_all :: proc "contextless" (hold: ^Hold, names: ^c.va_list) {
	for {
		name := intrinsics.c_va_arg(names, cstring)
		if name == nil {
			return
		}
		entry := find_entry(hold.config, name)
		if entry == nil {
			util.rz_log(#procedure, #file, #line, .Warn, nil, "config-hold: failed to get '%s'\n", name)
			continue
		}
		if entry_is_readonly(entry) {
			continue
		}
		held := copy_variable(&entry.variable) if entry.is_variable else copy_node(&entry.node)
		util.rz_vector_push(&hold.values, &held)
	}
}

// Save the values of the names in the list, which ends with nil. Returns true if
// the object holds any value.
@(export)
rz_config_hold_var :: proc "c" (hold: ^Hold, #c_vararg args: ..any) -> c.bool {
	if !util.precondition(hold != nil) {
		return false
	}
	names: c.va_list
	intrinsics.c_va_start(&names, args)
	hold_all(hold, &names)
	intrinsics.c_va_end(&names)
	return hold.values.len > 0
}

// The configuration has to exist longer than the returned object.
@(export)
rz_config_hold_new :: proc "c" (config: ^Config) -> ^Hold {
	if !util.precondition(config != nil) {
		return nil
	}
	hold := (^Hold)(util.calloc(1, size_of(Hold)))
	if hold == nil {
		return nil
	}
	hold.config = config
	util.rz_vector_init(&hold.values, size_of(Held_Value), release_value, nil)
	return hold
}

// Same as rz_config_hold_new() and rz_config_hold_var(), but returns nil if no
// value was saved.
@(export)
rz_config_hold_new2 :: proc "c" (config: ^Config, #c_vararg args: ..any) -> ^Hold {
	if !util.precondition(config != nil) {
		return nil
	}
	hold := rz_config_hold_new(config)
	if hold == nil {
		return nil
	}
	names: c.va_list
	intrinsics.c_va_start(&names, args)
	hold_all(hold, &names)
	intrinsics.c_va_end(&names)
	if hold.values.len == 0 {
		rz_config_hold_free(hold)
		return nil
	}
	return hold
}

@(private = "file")
restore_value :: proc "contextless" (config: ^Config, entry: ^Entry, held: ^Held_Value) {
	if !entry.is_variable {
		#partial switch held.type {
		case .Boolean:
			node_set_bool(config, &entry.node, held.boolean)
		case .Integer:
			node_set_integer(config, &entry.node, held.integer)
		case .String:
			node_set_string(config, &entry.node, held.text)
		}
		return
	}
	#partial switch held.type {
	case .Boolean:
		variable_set_bool(&entry.variable, held.boolean)
	case .Integer:
		variable_set_integer(&entry.variable, held.integer)
	case .String:
		variable_set_string(&entry.variable, held.text)
	case .Set:
		variable_take_set(&entry.variable, held.set)
		held.set = nil
	case:
		variable_set_interval(&entry.variable, held.interval)
	}
}

// Restore the values in the reverse order, because setting one entry can depend
// on another one. Must only be called once, as it moves the sets.
@(export)
rz_config_hold_restore :: proc "c" (hold: ^Hold) {
	if hold == nil {
		return
	}
	#reverse for &held in ([^]Held_Value)(hold.values.a)[:hold.values.len] {
		if held.name == nil {
			continue
		}
		entry := find_entry(hold.config, held.name)
		if entry == nil {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Warn,
				nil,
				"config-hold: failed to get node named '%s'\n",
				held.name,
			)
			continue
		}
		restore_value(hold.config, entry, &held)
	}
}

@(export)
rz_config_hold_free :: proc "c" (hold: ^Hold) {
	if hold == nil {
		return
	}
	util.rz_vector_fini(&hold.values)
	util.free(hold)
}

@(export)
rz_config_hold_restore_and_free :: proc "c" (hold: ^Hold) {
	rz_config_hold_restore(hold)
	rz_config_hold_free(hold)
}
