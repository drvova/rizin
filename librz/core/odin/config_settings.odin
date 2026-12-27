// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Creates the configuration of a core. The variables are described by tables in the files
// config_*.odin, which have the procedures that apply the values as well.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

Setting_Kind :: enum u8 {
	// A string, or a boolean if its value is "true" or "false"
	Text,
	// Its value becomes "true" or "false" whatever is assigned.
	Boolean,
	// Without a setter, so its value is kept as it was assigned
	Plain_Boolean,
	Integer,
	// These are config.Variable, all others are config.Node.
	Variable_Text,
	Variable_Boolean,
	Variable_Integer,
	Variable_Set,
}

// Describes a variable and its default.
Setting :: struct {
	kind:            Setting_Kind,
	name:            cstring,
	// Also "true" or "false" for a boolean
	value:           cstring,
	// The value of an integer
	number:          i64,
	// Creates the value if value is nil. The result is owned. If it is nil, a config.Variable is left out.
	compute:         proc "contextless" (core: ^Core) -> cstring,
	// The variable of the environment which overrides the default, if any
	environment:     cstring,
	// Applies a value and can refuse it. The arguments are the ^Core and the ^config.Node.
	set:             config.Node_Setter,
	description:     cstring,
	// Separated by commas, or nil
	options:         cstring,
	// Sets the options which depend on the core.
	refresh_options: Options_Refresh,
}

Options_Refresh :: proc "contextless" (core: ^Core, node: ^config.Node)

// The regions which are proposed for search.in and zoom.in
@(private)
SEARCH_REGIONS ::
	"raw,block,bin.section,bin.sections,bin.sections.rwx,bin.sections.r,bin.sections.rw," +
	"bin.sections.rx,bin.sections.wx,bin.sections.x,io.map,io.maps,io.maps.rwx,io.maps.r," +
	"io.maps.rw,io.maps.rx,io.maps.wx,io.maps.x,dbg.stack,dbg.heap,dbg.map,dbg.maps," +
	"dbg.maps.rwx,dbg.maps.r,dbg.maps.rw,dbg.maps.rx,dbg.maps.wx,dbg.maps.x,analysis.fcn," +
	"analysis.bb"

@(private = "file")
Region_Description :: struct {
	name, description: cstring,
}

@(rodata, private = "file")
REGION_DESCRIPTIONS := [?]Region_Description {
	{"raw", "all raw memory (behaves as 'file')"},
	{"file", "all the file"},
	{"block", "current read block"},
	{"range", "search only within the range"},
	{"analysis.bb", "current basic-block"},
	{"analysis.fcn", "current function"},
	{"bin.section", "current section"},
	{"bin.sections[.rwx]", "all bin sections (with matching perm)"},
	{"bin.segment", "current segment"},
	{"bin.segments[.rwx]", "all bin segments (with matching perm)"},
	{"dbg.heap", "debugger heap"},
	{"dbg.stack", "debugger stack"},
	{"dbg.program", "debugger program (exec only)"},
	{"dbg.map", "current debugger memory map"},
	{"dbg.maps[.rwx]", "all debugger memory maps (with matching perm)"},
	{"io.map", "current io map"},
	{"io.maps[.rwx]", "all io maps (with matching perm)"},
	{"io.sky[.rwx]", "all skyline segments (with matching perm)"},
}

// Other modules use dir.prefix, so it is the first one.
@(rodata, private = "file")
FIRST_SETTINGS := [?]Setting {
	{
		name = "dir.prefix",
		compute = installation_prefix,
		environment = "RZ_PREFIX",
		description = "Default prefix rizin was compiled for",
	},
	{
		name = "cmd.times",
		value = "",
		set = set_cmd_times,
		description = "Run when a command is repeated (number prefix)",
	},
}

// Returns 0 if a variable cannot be created.
@(export)
rz_core_config_init :: proc "c" (core: ^Core) -> c.int {
	core.config = config.rz_config_new(core)
	if core.config == nil {
		return 0
	}
	is_complete :=
		add_settings(core, FIRST_SETTINGS[:]) &&
		add_settings(core, PDB_SETTINGS[:]) &&
		add_settings(core, ELF_SETTINGS[:]) &&
		add_settings(core, ANALYSIS_SETTINGS[:]) &&
		add_settings(core, HEAP_SETTINGS[:]) &&
		add_esil_settings(core) &&
		add_settings(core, ASM_SETTINGS[:]) &&
		add_settings(core, BIN_SETTINGS[:]) &&
		add_settings(core, GENERAL_SETTINGS[:]) &&
		add_settings(core, LOG_LEVEL_SETTINGS[:]) &&
		add_settings(core, ABORT_LEVEL_SETTINGS[:]) &&
		add_settings(core, LOG_SETTINGS[:]) &&
		add_settings(core, DIFF_SETTINGS[:]) &&
		add_settings(core, DIRECTORY_SETTINGS[:]) &&
		add_debug_settings(core) &&
		add_settings(core, COMMAND_SETTINGS[:]) &&
		add_settings(core, HEX_SETTINGS[:]) &&
		add_settings(core, HTTP_SETTINGS[:]) &&
		add_settings(core, GRAPH_SETTINGS[:]) &&
		add_screen_settings(core) &&
		add_settings(core, STRING_SETTINGS[:]) &&
		add_settings(core, SEARCH_SETTINGS[:]) &&
		add_settings(core, IO_SETTINGS[:]) &&
		add_settings(core, BASEFIND_SETTINGS[:]) &&
		add_key_settings(core) &&
		add_settings(core, ZOOM_SETTINGS[:]) &&
		add_settings(core, RZIL_SETTINGS[:]) &&
		add_settings(core, FLIRT_SETTINGS[:]) &&
		add_inquiry_settings(core)
	return c.int(is_complete)
}

// Creates the variables in order. Returns whether all config.Variable could be added.
@(private)
add_settings :: proc "contextless" (core: ^Core, settings: []Setting) -> bool {
	for &setting in settings {
		add_setting(core, &setting) or_return
	}
	return true
}

@(private = "file")
add_setting :: proc "contextless" (core: ^Core, setting: ^Setting) -> bool {
	overridden := cstring(util.rz_sys_getenv(setting.environment)) if setting.environment != nil else nil
	defer util.free(rawptr(overridden))
	computed := setting.compute(core) if setting.compute != nil && overridden == nil else nil
	defer util.free(rawptr(computed))

	value := setting.value
	if overridden != nil {
		value = overridden
	} else if computed != nil {
		value = computed
	}
	number := i64(libc.atoi(overridden)) if overridden != nil else setting.number
	name, description := setting.name, setting.description

	node: ^config.Node
	switch setting.kind {
	case .Text:
		node = config.rz_config_set_cb(core.config, name, value, setting.set)
	case .Boolean:
		node = config.rz_config_set_cb(core.config, name, value, normalize_boolean)
	case .Plain_Boolean:
		node = config.rz_config_set_b(core.config, name, value == "true")
	case .Integer:
		node = config.rz_config_set_i_cb(core.config, name, number, setting.set)
	case .Variable_Text:
		return value != nil && bool(config.rz_config_add_string(core.config, name, description, value))
	case .Variable_Boolean:
		return bool(config.rz_config_add_bool(core.config, name, description, value == "true"))
	case .Variable_Integer:
		return bool(config.rz_config_add_integer(core.config, name, description, u64(number)))
	case .Variable_Set:
		return bool(config.rz_config_add_set(core.config, name, description, rawptr(nil)))
	}
	// nil if the default was refused
	config.rz_config_node_desc(node, description)
	if node == nil {
		return true
	}
	if setting.options != nil {
		set_options_from_list(node, setting.options)
	}
	if setting.refresh_options != nil {
		setting.refresh_options(core, node)
	}
	return true
}

@(private = "file")
installation_prefix :: proc "contextless" (core: ^Core) -> cstring {
	return util.rz_str_dup(util.rz_path_prefix(core.sys_path))
}

// Replaces "1", "yes" and similar by "true", and numbers by whether they are not 0.
@(private)
normalize_boolean :: proc "c" (user, data: rawptr) -> c.bool {
	node := (^config.Node)(data)
	if node.i_value != 0 || util.rz_str_is_false(node.value) {
		replace_value(node, util.rz_str_bool(c.int(node.i_value)))
	}
	return true
}

@(private)
replace_value :: proc "contextless" (node: ^config.Node, value: cstring) {
	copy := util.rz_str_dup(value)
	util.free(rawptr(node.value))
	node.value = copy
}

// Accepts everything, but "?" prints the options.
@(private)
set_or_print_options :: proc "c" (user, data: rawptr) -> c.bool {
	return !c.bool(asks_for_options(user, data))
}

// Prints the options of the variable if its new value is "?".
@(private)
asks_for_options :: proc "contextless" (user, data: rawptr) -> bool {
	node := (^config.Node)(data)
	if node.value != "?" {
		return false
	}
	print_options((^Core)(user).cons, node)
	return true
}

@(private)
print_options :: proc "contextless" (console: ^cons.Cons, node: ^config.Node) {
	iterator: util.Iterator
	if !util.rz_set_s_as_iter(node.options, &iterator) {
		return
	}
	defer util.rz_iterator_fini(&iterator)
	for option := next_string(&iterator); option != nil; option = next_string(&iterator) {
		cons.rz_cons_printf(console, "%s\n", option)
	}
}

// The next element of an iterator over a set of strings, or nil
@(private)
next_string :: proc "contextless" (iterator: ^util.Iterator) -> cstring {
	element := (^cstring)(util.rz_iterator_next(iterator))
	return element^ if element != nil else nil
}

@(private)
print_regions :: proc "contextless" (console: ^cons.Cons, variable: cstring) {
	cons.rz_cons_printf(console, "Valid values for %s (depends on .from/.to and io.va):\n", variable)
	for region in REGION_DESCRIPTIONS {
		cons.rz_cons_printf(console, "%-18s - %s\n", region.name, region.description)
	}
}

// Sets the options to the elements of a list which is separated by commas. It can be nil.
@(private)
set_options_from_list :: proc "contextless" (node: ^config.Node, list: cstring) {
	if util.str_is_empty(list) {
		util.rz_set_s_clear(node.options)
		return
	}
	util.rz_set_s_free(node.options)
	node.options = util.rz_str_split_dupset(list, ",", true)
}

@(private)
node_integer :: #force_inline proc "contextless" (data: rawptr) -> c.int {
	return c.int((^config.Node)(data).i_value)
}

@(private)
node_boolean :: #force_inline proc "contextless" (data: rawptr) -> c.bool {
	return (^config.Node)(data).i_value != 0
}

@(private)
node_text :: #force_inline proc "contextless" (data: rawptr) -> cstring {
	return (^config.Node)(data).value
}

@(private)
analysis_options :: #force_inline proc "contextless" (user: rawptr) -> ^arch.Analysis_Options {
	return arch.rz_analysis_get_options((^Core)(user).analysis)
}

@(private)
set_print_flag :: proc "contextless" (user, data: rawptr, flag: util.Print_Flag, inverted := false) -> bool {
	flags := &(^Core)(user).print.flags
	if bool(node_boolean(data)) != inverted {
		flags^ += {flag}
	} else {
		flags^ -= {flag}
	}
	return true
}

// Replaces a string which is owned by a structure by a copy of the value.
@(private)
replace_text :: proc "contextless" (field: ^cstring, value: cstring) {
	copy := util.rz_str_dup(value)
	util.free(rawptr(field^))
	field^ = copy
}

@(private)
text_or_nil :: proc "contextless" (text: cstring) -> cstring {
	return text if !util.str_is_empty(text) else nil
}
