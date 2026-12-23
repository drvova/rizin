// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_config

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

entries :: #force_inline proc "contextless" (config: ^Config) -> []Entry {
	return ([^]Entry)(config.sorted_vars.a)[:config.sorted_vars.len]
}

entry_name :: #force_inline proc "contextless" (entry: ^Entry) -> cstring {
	return text_or_empty(entry.variable.name if entry.is_variable else entry.node.name)
}

// Returns the index of the entry, or the one where it belongs.
@(private = "file")
search :: proc "contextless" (config: ^Config, name: cstring) -> (index: int, found: bool) {
	entries := entries(config)
	low, high := 0, len(entries)
	for low < high {
		middle := low + (high - low) / 2
		order := util.strcmp(name, entry_name(&entries[middle]))
		if order == 0 {
			return middle, true
		}
		if order > 0 {
			low = middle + 1
		} else {
			high = middle
		}
	}
	return low, false
}

find_entry :: proc "contextless" (config: ^Config, name: cstring) -> ^Entry {
	index, found := search(config, name)
	return &entries(config)[index] if found else nil
}

// Move entry into the configuration, which must not have one of this name.
// Invalidates the pointers to all entries.
add_entry :: proc "contextless" (config: ^Config, name: cstring, entry: ^Entry) {
	index, _ := search(config, name)
	util.rz_vector_insert(&config.sorted_vars, c.size_t(index), entry)
}

@(private = "file")
find_or_report :: proc "contextless" (config: ^Config, name, procedure: cstring) -> ^Entry {
	entry := find_entry(config, name)
	if entry == nil {
		log_error("config: variable '%s' does not exist.\n", name, procedure)
	}
	return entry
}

@(private = "file")
release_entry :: proc "c" (element, user: rawptr) {
	entry := (^Entry)(element)
	if entry.is_variable {
		variable_fini(&entry.variable)
	} else {
		node_fini(&entry.node)
	}
}

// The user pointer is passed to the setters of the nodes, and is not owned.
@(export)
rz_config_new :: proc "c" (user: rawptr) -> ^Config {
	config := (^Config)(util.calloc(1, size_of(Config)))
	if config == nil {
		return nil
	}
	util.rz_vector_init(&config.sorted_vars, size_of(Entry), release_entry, nil)
	config.user = user
	return config
}

@(export)
rz_config_free :: proc "c" (config: ^Config) {
	if config == nil {
		return
	}
	util.rz_vector_fini(&config.sorted_vars)
	util.free(config)
}

// Returns false if the variable does not exist, or can't become writable.
@(export)
rz_config_set_readonly :: proc "c" (config: ^Config, name: cstring, read_only: c.bool) -> c.bool {
	if !util.precondition(config != nil && !is_empty(name)) {
		return false
	}
	entry := find_or_report(config, name, #procedure)
	if entry == nil {
		return false
	}
	if entry.is_variable {
		return variable_set_readonly(&entry.variable, read_only)
	}
	node_set_readonly(&entry.node, read_only)
	return true
}

@(export)
rz_config_is_readonly :: proc "c" (config: ^Config, name: cstring) -> c.bool {
	if !util.precondition(config != nil && !is_empty(name)) {
		return false
	}
	entry := find_or_report(config, name, #procedure)
	if entry == nil {
		return false
	}
	return entry_is_readonly(entry)
}

entry_is_readonly :: proc "contextless" (entry: ^Entry) -> bool {
	if entry.is_variable {
		return rz_config_var_is_readonly(&entry.variable)
	}
	return node_is_readonly(&entry.node)
}

// Call iterator for every entry, sorted by name, until it returns false.
@(export)
rz_config_iterate_over :: proc "c" (config: ^Config, iterator: Entry_Callback, user: rawptr) {
	if !util.precondition(config != nil && iterator != nil) {
		return
	}
	for index := 0; index < int(config.sorted_vars.len); index += 1 {
		if !iterator(&entries(config)[index], user) {
			return
		}
	}
}

@(private = "file")
is_new :: proc "contextless" (config: ^Config, name, procedure: cstring) -> bool {
	if find_entry(config, name) != nil {
		log_error("config: variable '%s' already exists.\n", name, procedure)
		return false
	}
	return true
}

// Returns a writable variable with copies of the strings. The name is nil on
// failure.
@(private = "file")
variable_init :: proc "contextless" (name, desc: cstring, type: u32) -> Variable {
	return {name = util.rz_str_dup(name), desc = util.rz_str_dup(desc), flags = FLAG_WRITABLE | type}
}

// Move the variable into the configuration, or release it if it is not complete.
@(private = "file")
add_variable :: proc "contextless" (
	config: ^Config,
	name: cstring,
	variable: Variable,
	is_complete: bool,
	procedure: cstring,
) -> c.bool {
	entry: Entry
	entry.is_variable = true
	entry.variable = variable
	if variable.name == nil || !is_complete {
		log_error("config: failed to initialize '%s'.\n", name, procedure)
		variable_fini(&entry.variable)
		return false
	}
	add_entry(config, name, &entry)
	return true
}

@(export)
rz_config_add_bool :: proc "c" (config: ^Config, name, desc: cstring, value: c.bool) -> c.bool {
	if !util.precondition(config != nil && !is_empty(name)) || !is_new(config, name, #procedure) {
		return false
	}
	variable := variable_init(name, desc, u32(Type.Boolean))
	variable.owned.boolean = value
	return add_variable(config, name, variable, true, #procedure)
}

@(export)
rz_config_add_integer :: proc "c" (config: ^Config, name, desc: cstring, value: u64) -> c.bool {
	if !util.precondition(config != nil && !is_empty(name)) || !is_new(config, name, #procedure) {
		return false
	}
	variable := variable_init(name, desc, u32(Type.Integer))
	variable.owned.integer = value
	return add_variable(config, name, variable, true, #procedure)
}

@(export)
rz_config_add_string :: proc "c" (config: ^Config, name, desc, value: cstring) -> c.bool {
	if !util.precondition(config != nil && !is_empty(name)) || !is_new(config, name, #procedure) {
		return false
	}
	variable := variable_init(name, desc, u32(Type.String))
	variable.owned.text = util.rz_str_dup(value)
	return add_variable(config, name, variable, value == nil || variable.owned.text != nil, #procedure)
}

// Add a string variable which only accepts the values of the list, which ends
// with nil. The first one is the default.
@(export)
rz_config_add_options :: proc "c" (config: ^Config, name, desc: cstring, #c_vararg args: ..any) -> c.bool {
	if !util.precondition(config != nil && !is_empty(name)) || !is_new(config, name, #procedure) {
		return false
	}
	options := util.rz_set_s_new(.Duplicate)
	if options == nil {
		log_error("config: failed to initialize options set for '%s'.\n", name, #procedure)
		return false
	}
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	first := intrinsics.c_va_arg(&arguments, cstring)
	if first != nil {
		util.rz_set_s_add(options, first)
		add_arguments(options, &arguments)
	}
	intrinsics.c_va_end(&arguments)

	variable := variable_init(name, desc, u32(Type.String))
	variable.options = options
	variable.owned.text = util.rz_str_dup(first)
	return add_variable(config, name, variable, first == nil || variable.owned.text != nil, #procedure)
}

// The list of the elements ends with nil.
@(export)
rz_config_add_set :: proc "c" (config: ^Config, name, desc: cstring, #c_vararg args: ..any) -> c.bool {
	if !util.precondition(config != nil && !is_empty(name)) || !is_new(config, name, #procedure) {
		return false
	}
	set := util.rz_set_s_new(.Duplicate)
	if set == nil {
		return false
	}
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	add_arguments(set, &arguments)
	intrinsics.c_va_end(&arguments)

	variable := variable_init(name, desc, u32(Type.Set))
	variable.owned.set = set
	return add_variable(config, name, variable, true, #procedure)
}

@(private = "file")
report_interval :: proc "contextless" (format, name: cstring, from, to: u64, procedure: cstring) {
	util.rz_log(procedure, #file, #line, .Error, nil, format, name, from, to)
}

@(export)
rz_config_add_interval :: proc "c" (config: ^Config, name, desc: cstring, from, to: u64) -> c.bool {
	if !util.precondition(config != nil && !is_empty(name)) || !is_new(config, name, #procedure) {
		return false
	}
	if from > to {
		report_interval(
			"config: cannot add '%s' when from > to (0x%08llx > 0x%08llx).\n",
			name,
			from,
			to,
			#procedure,
		)
		return add_variable(config, name, {}, false, #procedure)
	}
	variable := variable_init(name, desc, u32(Type.Interval))
	variable.owned.interval = {from, to - from}
	return add_variable(config, name, variable, true, #procedure)
}

// Add a variable whose value is kept by the caller and accessed with callbacks.
// Without set, the variable is read-only.
@(export)
rz_config_add_bind :: proc "c" (
	config: ^Config,
	name, desc: cstring,
	type: u32,
	get: Bind_Get,
	set: Bind_Set,
	options: Bind_Options,
	user: rawptr,
) -> c.bool {
	if !util.precondition(config != nil && !is_empty(name) && get != nil && type & TYPE_MASK > 0) ||
	   !is_new(config, name, #procedure) {
		return false
	}
	variable := variable_init(name, desc, FLAG_BIND | type & TYPE_MASK)
	variable.bind = {user, get, set, options}
	is_complete := true
	if variable.name != nil && options != nil {
		// The callback fills the pointer before it returns.
		choices: ^util.String_Set
		is_complete = options(user, (^^util.String_Set)(rawptr(&choices)))
		if is_complete {
			variable.options = choices
		}
	}
	return add_variable(config, name, variable, is_complete, #procedure)
}

// Invert a boolean.
@(export)
rz_config_toggle_bool :: proc "c" (config: ^Config, name: cstring) -> c.bool {
	if !util.precondition(config != nil && !is_empty(name)) {
		return false
	}
	entry := find_or_report(config, name, #procedure)
	if entry == nil {
		return false
	}
	if !entry.is_variable {
		return rz_config_toggle(config, name)
	}
	return variable_toggle(&entry.variable)
}

@(export)
rz_config_set_string :: proc "c" (config: ^Config, name, value: cstring) -> c.bool {
	if !util.precondition(config != nil && !is_empty(name)) {
		return false
	}
	entry := find_or_report(config, name, #procedure)
	if entry == nil {
		return false
	}
	if !entry.is_variable {
		return rz_config_set(config, name, value) != nil
	}
	return variable_set_string(&entry.variable, value)
}

@(export)
rz_config_set_integer :: proc "c" (config: ^Config, name: cstring, value: u64) -> c.bool {
	if !util.precondition(config != nil && !is_empty(name)) {
		return false
	}
	entry := find_or_report(config, name, #procedure)
	if entry == nil {
		return false
	}
	if !entry.is_variable {
		return rz_config_set_i(config, name, value) != nil
	}
	return variable_set_integer(&entry.variable, value)
}

@(export)
rz_config_set_bool :: proc "c" (config: ^Config, name: cstring, value: c.bool) -> c.bool {
	if !util.precondition(config != nil && !is_empty(name)) {
		return false
	}
	entry := find_or_report(config, name, #procedure)
	if entry == nil {
		return false
	}
	if !entry.is_variable {
		return rz_config_set_b(config, name, value) != nil
	}
	return variable_set_bool(&entry.variable, value)
}

// The value is copied, nil means an empty set.
@(export)
rz_config_set_set :: proc "c" (config: ^Config, name: cstring, value: ^util.String_Set) -> c.bool {
	if !util.precondition(config != nil && !is_empty(name)) {
		return false
	}
	entry := find_or_report(config, name, #procedure)
	if entry == nil || !entry.is_variable {
		return false
	}
	return variable_set_set(&entry.variable, value)
}

// The list of the elements ends with nil.
@(export)
rz_config_set_set2 :: proc "c" (config: ^Config, name: cstring, #c_vararg args: ..any) -> c.bool {
	if !util.precondition(config != nil && !is_empty(name)) {
		return false
	}
	entry := find_or_report(config, name, #procedure)
	if entry == nil || !entry.is_variable {
		return false
	}
	set := util.rz_set_s_new(.Duplicate)
	if set == nil {
		return false
	}
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	add_arguments(set, &arguments)
	intrinsics.c_va_end(&arguments)
	return variable_take_set(&entry.variable, set)
}

// The elements are separated by commas.
@(export)
rz_config_set_set3 :: proc "c" (config: ^Config, name, elements: cstring) -> c.bool {
	if !util.precondition(config != nil && !is_empty(name)) {
		return false
	}
	entry := find_or_report(config, name, #procedure)
	if entry == nil || !entry.is_variable {
		return false
	}
	return variable_parse_set(&entry.variable, elements)
}

@(export)
rz_config_set_interval :: proc "c" (config: ^Config, name: cstring, value: Interval) -> c.bool {
	if !util.precondition(config != nil && !is_empty(name)) {
		return false
	}
	entry := find_or_report(config, name, #procedure)
	if entry == nil || !entry.is_variable {
		return false
	}
	return variable_set_interval(&entry.variable, value)
}

@(export)
rz_config_set_interval2 :: proc "c" (config: ^Config, name: cstring, from, to: u64) -> c.bool {
	if !util.precondition(config != nil && !is_empty(name)) {
		return false
	}
	entry := find_or_report(config, name, #procedure)
	if entry == nil || !entry.is_variable {
		return false
	}
	interval, ok := make_interval(name, from, to, #procedure)
	return ok && variable_set_interval(&entry.variable, interval)
}

// The value is "<from>,<to>", or nil for 0,0.
@(export)
rz_config_set_interval3 :: proc "c" (config: ^Config, name, value: cstring) -> c.bool {
	if !util.precondition(config != nil && !is_empty(name)) {
		return false
	}
	entry := find_or_report(config, name, #procedure)
	if entry == nil || !entry.is_variable {
		return false
	}
	return variable_parse_interval(&entry.variable, value)
}

make_interval :: proc "contextless" (
	name: cstring,
	from, to: u64,
	procedure: cstring,
) -> (
	interval: Interval,
	ok: bool,
) {
	if to < from {
		report_interval(
			"config: cannot set '%s' when from > to (0x%08llx > 0x%08llx).\n",
			name,
			from,
			to,
			procedure,
		)
		return {}, false
	}
	return {from, to - from}, true
}

// Convert the string to the type of the variable and set it. The other setters
// describe the formats, nil is the zero value of each type.
@(export)
rz_config_set_any :: proc "c" (config: ^Config, name, value: cstring) -> c.bool {
	if !util.precondition(config != nil && !is_empty(name)) {
		return false
	}
	entry := find_or_report(config, name, #procedure)
	if entry == nil {
		return false
	}
	if !entry.is_variable {
		return rz_config_set(config, name, value) != nil
	}
	return variable_parse(&entry.variable, value)
}

@(export)
rz_config_get_bool :: proc "c" (config: ^Config, name: cstring) -> c.bool {
	if !util.precondition(config != nil && !is_empty(name)) {
		return false
	}
	entry := find_or_report(config, name, #procedure)
	if entry == nil {
		return false
	}
	return rz_config_var_get_bool(&entry.variable) if entry.is_variable else node_get_bool(&entry.node)
}

@(export)
rz_config_get_integer :: proc "c" (config: ^Config, name: cstring) -> u64 {
	if !util.precondition(config != nil && !is_empty(name)) {
		return 0
	}
	entry := find_or_report(config, name, #procedure)
	if entry == nil {
		return 0
	}
	return rz_config_var_get_integer(&entry.variable) if entry.is_variable else node_get_integer(&entry.node)
}

// Returns a string of the configuration, or nil if the variable does not exist.
@(export)
rz_config_get_string :: proc "c" (config: ^Config, name: cstring) -> cstring {
	if !util.precondition(config != nil && !is_empty(name)) {
		return nil
	}
	entry := find_or_report(config, name, #procedure)
	if entry == nil {
		return nil
	}
	return rz_config_var_get_string(&entry.variable) if entry.is_variable else node_get_string(&entry.node)
}

// The caller owns the returned set.
@(export)
rz_config_get_set :: proc "c" (config: ^Config, name: cstring) -> ^util.String_Set {
	if !util.precondition(config != nil && !is_empty(name)) {
		return nil
	}
	entry := find_or_report(config, name, #procedure)
	if entry == nil {
		return nil
	}
	if !entry.is_variable {
		util.warn_if_reached()
		return nil
	}
	return rz_config_var_get_set(&entry.variable)
}

@(export)
rz_config_get_interval :: proc "c" (config: ^Config, name: cstring) -> Interval {
	if !util.precondition(config != nil && !is_empty(name)) {
		return {}
	}
	entry := find_or_report(config, name, #procedure)
	if entry == nil {
		return {}
	}
	if !entry.is_variable {
		util.warn_if_reached()
		return {}
	}
	return rz_config_var_get_interval(&entry.variable)
}

// The caller owns the returned string, which is nil if the variable does not
// exist or has an unknown type.
@(export)
rz_config_get_as_string :: proc "c" (config: ^Config, name: cstring) -> cstring {
	if !util.precondition(config != nil && !is_empty(name)) {
		return nil
	}
	entry := find_or_report(config, name, #procedure)
	if entry == nil {
		return nil
	}
	if entry.is_variable {
		return rz_config_var_as_string(&entry.variable)
	}
	return util.rz_str_dup(node_get_string(&entry.node))
}

@(export)
rz_config_get_options :: proc "c" (config: ^Config, name: cstring) -> ^util.String_Set {
	if !util.precondition(config != nil && !is_empty(name)) {
		return nil
	}
	entry := find_or_report(config, name, #procedure)
	if entry == nil {
		return nil
	}
	return entry.variable.options if entry.is_variable else entry.node.options
}

@(private = "file")
entry_flags :: proc "contextless" (entry: ^Entry) -> u32 {
	return entry.variable.flags if entry.is_variable else rz_config_node_get_var_flags(&entry.node)
}

// Returns the type and the flags, or 0 if the variable does not exist.
@(export)
rz_config_get_flags :: proc "c" (config: ^Config, name: cstring) -> u32 {
	if !util.precondition(config != nil && !is_empty(name)) {
		return 0
	}
	entry := find_or_report(config, name, #procedure)
	return entry_flags(entry) if entry != nil else 0
}

// Takes the ownership of the options, also on failure.
@(private = "file")
entry_set_options :: proc "contextless" (entry: ^Entry, options: ^util.String_Set) -> c.bool {
	if type_of_flags(entry_flags(entry)) != .String {
		log_error("config: variable '%s' is not a string.\n", entry_name(entry), #procedure)
		util.rz_set_s_free(options)
		return false
	}
	target := &entry.variable.options if entry.is_variable else &entry.node.options
	util.rz_set_s_free(target^)
	target^ = options
	return true
}

// Takes the ownership of the options, also on failure. An empty set or nil
// allows every value.
@(export)
rz_config_set_options :: proc "c" (config: ^Config, name: cstring, options: ^util.String_Set) -> c.bool {
	if !util.precondition(config != nil && !is_empty(name)) {
		return false
	}
	entry := find_or_report(config, name, #procedure)
	if entry == nil {
		util.rz_set_s_free(options)
		return false
	}
	return entry_set_options(entry, options)
}

// The list of the options ends with nil.
@(export)
rz_config_set_options2 :: proc "c" (config: ^Config, name: cstring, #c_vararg args: ..any) -> c.bool {
	if !util.precondition(config != nil && !is_empty(name)) {
		return false
	}
	entry := find_or_report(config, name, #procedure)
	if entry == nil {
		return false
	}
	options := util.rz_set_s_new(.Duplicate)
	if options == nil {
		return false
	}
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	add_arguments(options, &arguments)
	intrinsics.c_va_end(&arguments)
	return entry_set_options(entry, options)
}

// Set a callback which can reject new values of a variable, or remove it. Not
// supported for bound variables and for those with options.
// The callback must not add variables, because that moves the one which changes.
@(export)
rz_config_set_validator :: proc "c" (config: ^Config, name: cstring, validator: Bind_Set, user: rawptr) -> c.bool {
	if !util.precondition(config != nil && !is_empty(name)) {
		return false
	}
	entry := find_or_report(config, name, #procedure)
	switch {
	case entry == nil:
		return false
	case !entry.is_variable:
		log_error("config: variable '%s' is not an RzConfigVar.\n", name, #procedure)
		return false
	case entry.variable.flags & FLAG_BIND != 0:
		log_error("config: cannot set validator when variable '%s' is a bind.\n", name, #procedure)
		return false
	case entry.variable.options != nil:
		log_error("config: cannot set validator for '%s' when options are set.\n", name, #procedure)
		return false
	}
	entry.variable.owned.validator = validator
	entry.variable.owned.validator_user = user
	return true
}

@(export)
rz_config_entry_get_name :: proc "c" (entry: ^Entry) -> cstring {
	if !util.precondition(entry != nil) {
		return ""
	}
	return entry_name(entry)
}

@(export)
rz_config_entry_get_desc :: proc "c" (entry: ^Entry) -> cstring {
	if !util.precondition(entry != nil) {
		return ""
	}
	return text_or_empty(entry.variable.desc if entry.is_variable else entry.node.desc)
}

@(export)
rz_config_entry_get_integer :: proc "c" (entry: ^Entry) -> u64 {
	if !util.precondition(entry != nil) {
		return 0
	}
	return rz_config_var_get_integer(&entry.variable) if entry.is_variable else entry.node.i_value
}

@(export)
rz_config_entry_get_bool :: proc "c" (entry: ^Entry) -> c.bool {
	if !util.precondition(entry != nil) {
		return false
	}
	return rz_config_var_get_bool(&entry.variable) if entry.is_variable else util.rz_str_is_true(entry.node.value)
}

@(export)
rz_config_entry_get_string :: proc "c" (entry: ^Entry) -> cstring {
	if !util.precondition(entry != nil) {
		return nil
	}
	return rz_config_var_get_string(&entry.variable) if entry.is_variable else text_or_empty(entry.node.value)
}

// The caller owns the returned string.
@(export)
rz_config_entry_get_as_string :: proc "c" (entry: ^Entry) -> cstring {
	if !util.precondition(entry != nil) {
		return nil
	}
	if entry.is_variable {
		return rz_config_var_as_string(&entry.variable)
	}
	return util.rz_str_dup(text_or_empty(entry.node.value))
}
