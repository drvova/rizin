// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_config

import "base:runtime"
import "core:c"
import util "rz:util/odin"

variable_fini :: proc "contextless" (variable: ^Variable) {
	util.free(rawptr(variable.name))
	util.free(rawptr(variable.desc))
	util.rz_set_s_free(variable.options)
	if is_bound(variable) {
		return
	}
	#partial switch type_of_flags(variable.flags) {
	case .String:
		util.free(rawptr(variable.owned.text))
	case .Set:
		util.rz_set_s_free(variable.owned.set)
	}
}

@(private = "file")
is_bound :: #force_inline proc "contextless" (variable: ^Variable) -> bool {
	return variable.flags & FLAG_BIND != 0
}

// Report an access with the wrong type. Unlike a precondition, this does not
// depend on the checks level and has the name of the variable.
@(private = "file")
expect_type :: #force_inline proc "contextless" (
	variable: ^Variable,
	ok: bool,
	expression := #caller_expression(ok),
	location := #caller_location,
) -> bool {
	if !ok {
		report_type(variable, expression, location)
	}
	return ok
}

@(private = "file")
report_type :: #force_no_inline proc "contextless" (
	variable: ^Variable,
	expression: string,
	location: runtime.Source_Code_Location,
) {
	util.rz_log(
		#procedure,
		#file,
		u32(location.line),
		.Warn,
		nil,
		"%.*s: assertion '%.*s' failed (line %d); variable %s\n",
		c.int(len(location.procedure)),
		raw_data(location.procedure),
		c.int(len(expression)),
		raw_data(expression),
		c.int(location.line),
		variable.name if variable != nil else "(null)",
	)
}

variable_set_readonly :: proc "contextless" (variable: ^Variable, read_only: bool) -> bool {
	if read_only {
		variable.flags &~= FLAG_WRITABLE
		return true
	}
	if is_bound(variable) && variable.bind.set_value == nil {
		log_error(
			"config: cannot unset '%s' as is an hardcoded read-only variable\n",
			variable.name,
			#procedure,
		)
		return false
	}
	variable.flags |= FLAG_WRITABLE
	return true
}

@(export)
rz_config_var_is_readonly :: proc "c" (variable: ^Variable) -> c.bool {
	if !util.precondition(variable != nil) {
		return false
	}
	return variable.flags & FLAG_WRITABLE == 0 || is_bound(variable) && variable.bind.set_value == nil
}

@(private = "file")
is_writable :: proc "contextless" (variable: ^Variable, procedure: cstring) -> bool {
	if rz_config_var_is_readonly(variable) {
		log_error("config: '%s' is a read only variable\n", variable.name, procedure)
		return false
	}
	return true
}

// Fill value, which must be zero, with the one of a bound variable.
@(private = "file")
get_bound :: #force_inline proc "contextless" (variable: ^Variable, value: ^$T) -> bool {
	return variable.bind.get_value(variable.bind.user, value)
}

// Pass the value to the setter of a bound variable, or to the validator.
// Returns true if the caller has to store the value.
@(private = "file")
accept_value :: proc "contextless" (variable: ^Variable, value: rawptr) -> (store, result: bool) {
	if is_bound(variable) {
		return false, variable.bind.set_value(variable.bind.user, value)
	}
	if variable.owned.validator != nil && !variable.owned.validator(variable.owned.validator_user, value) {
		return false, false
	}
	return true, true
}

@(export)
rz_config_var_get_bool :: proc "c" (variable: ^Variable) -> c.bool {
	if !expect_type(variable, variable != nil && type_of_flags(variable.flags) == .Boolean) {
		return false
	}
	if !is_bound(variable) {
		return variable.owned.boolean
	}
	value: c.bool
	return get_bound(variable, (^c.bool)(rawptr(&value))) && value
}

@(export)
rz_config_var_get_integer :: proc "c" (variable: ^Variable) -> u64 {
	if !expect_type(variable, variable != nil && type_of_flags(variable.flags) == .Integer) {
		return 0
	}
	if !is_bound(variable) {
		return variable.owned.integer
	}
	value: u64
	return value if get_bound(variable, (^u64)(rawptr(&value))) else 0
}

// Returns a string of the variable. It is never nil if the type is right.
@(export)
rz_config_var_get_string :: proc "c" (variable: ^Variable) -> cstring {
	if !expect_type(variable, variable != nil && type_of_flags(variable.flags) == .String) {
		return nil
	}
	if !is_bound(variable) {
		return text_or_empty(variable.owned.text)
	}
	value: cstring
	return text_or_empty(value) if get_bound(variable, (^cstring)(rawptr(&value))) else ""
}

// The caller owns the returned set.
@(export)
rz_config_var_get_set :: proc "c" (variable: ^Variable) -> ^util.String_Set {
	if !expect_type(variable, variable != nil && type_of_flags(variable.flags) == .Set) {
		return nil
	}
	if !is_bound(variable) {
		return copy_set(variable.owned.set)
	}
	value: ^util.String_Set
	if !get_bound(variable, (^^util.String_Set)(rawptr(&value))) || value == nil {
		return util.rz_set_s_new(.Duplicate)
	}
	return value
}

@(export)
rz_config_var_get_interval :: proc "c" (variable: ^Variable) -> Interval {
	if !expect_type(variable, variable != nil && type_of_flags(variable.flags) == .Interval) {
		return {}
	}
	if !is_bound(variable) {
		return variable.owned.interval
	}
	value: Interval
	return value if get_bound(variable, (^Interval)(rawptr(&value))) else {}
}

variable_set_bool :: proc "contextless" (variable: ^Variable, value: bool) -> bool {
	if !expect_type(variable, type_of_flags(variable.flags) == .Boolean) || !is_writable(variable, #procedure) {
		return false
	}
	value := value
	store, result := accept_value(variable, rawptr(&value))
	if store {
		variable.owned.boolean = value
	}
	return result
}

variable_set_integer :: proc "contextless" (variable: ^Variable, value: u64) -> bool {
	if !expect_type(variable, type_of_flags(variable.flags) == .Integer) || !is_writable(variable, #procedure) {
		return false
	}
	value := value
	store, result := accept_value(variable, rawptr(&value))
	if store {
		variable.owned.integer = value
	}
	return result
}

variable_set_interval :: proc "contextless" (variable: ^Variable, value: Interval) -> bool {
	if !expect_type(variable, type_of_flags(variable.flags) == .Interval) || !is_writable(variable, #procedure) {
		return false
	}
	value := value
	store, result := accept_value(variable, rawptr(&value))
	if store {
		variable.owned.interval = value
	}
	return result
}

// The value is copied, and may be a part of the current one.
variable_set_string :: proc "contextless" (variable: ^Variable, value: cstring) -> bool {
	if !expect_type(variable, type_of_flags(variable.flags) == .String) || !is_writable(variable, #procedure) {
		return false
	}
	if util.rz_set_s_size(variable.options) > 0 &&
	   !util.rz_set_s_contains(variable.options, text_or_empty(value)) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"config: '%s' does not support option '%s'\n",
			variable.name,
			text_or_empty(value),
		)
		return false
	}
	store, result := accept_value(variable, rawptr(value))
	if store {
		text := util.rz_str_dup(value)
		util.free(rawptr(variable.owned.text))
		variable.owned.text = text
	}
	return result
}

// The value is copied, and may be the current one.
variable_set_set :: proc "contextless" (variable: ^Variable, value: ^util.String_Set) -> bool {
	if !expect_type(variable, type_of_flags(variable.flags) == .Set) || !is_writable(variable, #procedure) {
		return false
	}
	store, result := accept_value(variable, value)
	if store {
		set := copy_set(value)
		util.rz_set_s_free(variable.owned.set)
		variable.owned.set = set
	}
	return result
}

// Same as variable_set_set(), but takes the ownership of the value, also on
// failure.
variable_take_set :: proc "contextless" (variable: ^Variable, value: ^util.String_Set) -> bool {
	if !expect_type(variable, type_of_flags(variable.flags) == .Set) || !is_writable(variable, #procedure) {
		util.rz_set_s_free(value)
		return false
	}
	store, result := accept_value(variable, value)
	if store {
		util.rz_set_s_free(variable.owned.set)
		variable.owned.set = value
	} else {
		util.rz_set_s_free(value)
	}
	return result
}

variable_parse_set :: proc "contextless" (variable: ^Variable, value: cstring) -> bool {
	if !expect_type(variable, type_of_flags(variable.flags) == .Set) {
		return false
	}
	set := util.rz_str_split_dupset(value, ",", true) if value != nil else util.rz_set_s_new(.Duplicate)
	return variable_take_set(variable, set)
}

// A value which does not have two parts is taken as 0,0.
variable_parse_interval :: proc "contextless" (variable: ^Variable, value: cstring) -> bool {
	if !expect_type(variable, type_of_flags(variable.flags) == .Interval) {
		return false
	}
	interval: Interval
	if value != nil {
		parts := util.rz_str_split_duplist(value, ",", true)
		defer util.rz_list_free(parts)
		if parts != nil && parts.length == 2 {
			from := util.rz_num_get(nil, cstring(parts.head.val))
			to := util.rz_num_get(nil, cstring(parts.tail.val))
			interval = make_interval(variable.name, from, to, #procedure) or_return
		}
	}
	return variable_set_interval(variable, interval)
}

variable_parse :: proc "contextless" (variable: ^Variable, value: cstring) -> bool {
	switch type_of_flags(variable.flags) {
	case .Boolean:
		return variable_set_bool(variable, util.rz_str_is_true(value))
	case .Integer:
		return variable_set_integer(variable, util.rz_num_get(nil, value) if value != nil else 0)
	case .String:
		return variable_set_string(variable, value)
	case .Set:
		return variable_parse_set(variable, value)
	case .Interval:
		return variable_parse_interval(variable, value)
	case .None:
	}
	return false
}

variable_toggle :: proc "contextless" (variable: ^Variable) -> bool {
	if type_of_flags(variable.flags) != .Boolean {
		log_error("config: variable '%s' is not a boolean.\n", variable.name, #procedure)
		return false
	}
	return variable_set_bool(variable, !rz_config_var_get_bool(variable))
}

// Write the value as a member of the current object. Nothing is written for an
// unknown type.
@(export)
rz_config_var_as_json :: proc "c" (variable: ^Variable, json: ^util.Pj, key: cstring) -> c.bool {
	if !util.precondition(variable != nil && json != nil && key != nil) {
		return false
	}
	switch type_of_flags(variable.flags) {
	case .Boolean:
		util.pj_kb(json, key, rz_config_var_get_bool(variable))
	case .Integer:
		util.pj_kn(json, key, rz_config_var_get_integer(variable))
	case .String:
		util.pj_ks(json, key, rz_config_var_get_string(variable))
	case .Set:
		set := rz_config_var_get_set(variable)
		defer util.rz_set_s_free(set)
		elements: util.Iterator
		if !util.rz_set_s_as_iter(set, &elements) {
			return false
		}
		defer util.rz_iterator_fini(&elements)
		util.pj_ka(json, key)
		for element in next_element(&elements) {
			util.pj_s(json, element)
		}
		util.pj_end(json)
	case .Interval:
		interval := rz_config_var_get_interval(variable)
		util.pj_ko(json, key)
		util.pj_kn(json, "addr", interval.addr)
		util.pj_kn(json, "size", interval.size)
		util.pj_end(json)
	case .None:
	}
	return true
}

// Returns the value in the format which rz_config_set_any() accepts, or nil for
// an unknown type. The caller owns the string.
@(export)
rz_config_var_as_string :: proc "c" (variable: ^Variable) -> cstring {
	if !util.precondition(variable != nil) {
		return nil
	}
	switch type_of_flags(variable.flags) {
	case .Boolean:
		return util.rz_str_dup("true" if rz_config_var_get_bool(variable) else "false")
	case .Integer:
		return util.rz_str_newf("%llu", rz_config_var_get_integer(variable))
	case .String:
		return util.rz_str_dup(rz_config_var_get_string(variable))
	case .Set:
		set := rz_config_var_get_set(variable)
		defer util.rz_set_s_free(set)
		elements: util.Iterator
		if !util.rz_set_s_as_iter(set, &elements) {
			return nil
		}
		defer util.rz_iterator_fini(&elements)
		text: util.String_Buffer
		util.rz_strbuf_init(&text)
		for element in next_element(&elements) {
			if text.length > 0 {
				util.rz_strbuf_append(&text, ",")
			}
			util.rz_strbuf_append(&text, element)
		}
		return cstring(util.rz_strbuf_drain_nofree(&text))
	case .Interval:
		interval := rz_config_var_get_interval(variable)
		return util.rz_str_newf("0x%08llx,0x%08llx", interval.addr, interval.addr + interval.size)
	case .None:
	}
	return nil
}

@(export)
rz_config_var_has_type :: proc "c" (variable: ^Variable, type: u32) -> c.bool {
	if !util.precondition(variable != nil) {
		return false
	}
	return variable.flags & TYPE_MASK == type
}

@(export)
rz_config_var_has_flags :: proc "c" (variable: ^Variable, flags: u32) -> c.bool {
	if !util.precondition(variable != nil) {
		return false
	}
	return variable.flags &~ TYPE_MASK & flags == flags
}

@(export)
rz_config_var_get_flags :: proc "c" (variable: ^Variable) -> u32 {
	if !util.precondition(variable != nil) {
		return 0
	}
	return variable.flags
}

@(export)
rz_config_var_get_name :: proc "c" (variable: ^Variable) -> cstring {
	if !util.precondition(variable != nil) {
		return ""
	}
	return text_or_empty(variable.name)
}

@(export)
rz_config_var_get_desc :: proc "c" (variable: ^Variable) -> cstring {
	if !util.precondition(variable != nil) {
		return ""
	}
	return text_or_empty(variable.desc)
}

@(export)
rz_config_var_get_options :: proc "c" (variable: ^Variable) -> ^util.String_Set {
	if !util.precondition(variable != nil) {
		return nil
	}
	return variable.options
}

// Returns the type and the flags as a list which is separated by commas. The
// caller owns the string.
@(export)
rz_config_var_flags_as_string :: proc "c" (flags: u32) -> cstring {
	text: util.String_Buffer
	util.rz_strbuf_init(&text)
	switch type_of_flags(flags) {
	case .Boolean:
		util.rz_strbuf_append(&text, "bool")
	case .Integer:
		util.rz_strbuf_append(&text, "integer")
	case .String:
		util.rz_strbuf_append(&text, "string")
	case .Set:
		util.rz_strbuf_append(&text, "set")
	case .Interval:
		util.rz_strbuf_append(&text, "interval")
	case .None:
		fallthrough
	case:
		util.rz_strbuf_appendf(&text, "type_%u", flags & TYPE_MASK)
	}
	if flags & FLAG_BIND != 0 {
		util.rz_strbuf_append(&text, ",bind")
	}
	if flags & FLAG_WRITABLE == 0 {
		util.rz_strbuf_append(&text, ",readonly")
	}
	return cstring(util.rz_strbuf_drain_nofree(&text))
}
