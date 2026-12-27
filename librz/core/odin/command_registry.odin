// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The tree of the commands and the search in it. A name can have the suffix of an output mode,
// which is not in the tree.
package rz_core

import "core:c"
import "core:strings"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(rodata, private = "file")
undefined_help := Descriptor_Help {
	summary     = "Help summary not defined",
	description = "Help description not defined.",
	usage       = "Usage not defined",
}

@(rodata, private = "file")
root_help := Descriptor_Help {
	description      = "",
	usage            = "[.][times][cmd][~grep][@[@iter]addr][|>pipe] ; ...",
	sort_subcommands = true,
}

@(export)
rz_cmd_version :: proc "c" () -> cstring {
	return util.RZ_VERSION
}

children_of :: #force_inline proc "contextless" (descriptor: ^Command_Descriptor) -> []^Command_Descriptor {
	return pointers_of(&descriptor.children, ^Command_Descriptor)
}

@(private = "file")
compare_names :: proc "c" (a, b: rawptr, user: rawptr) -> c.int {
	return util.rz_str_casecmp((^Command_Descriptor)(a).name, (^Command_Descriptor)(b).name)
}

@(private = "file")
can_have_children :: proc "contextless" (descriptor: ^Command_Descriptor) -> bool {
	return descriptor.type == .Group || descriptor.type == .Inner
}

@(private = "file")
set_parent :: proc "contextless" (registry: ^Command_Registry, descriptor, parent: ^Command_Descriptor) {
	if parent == nil {
		return
	}
	if !can_have_children(parent) {
		util.warn_if_reached()
		return
	}
	descriptor.parent = parent
	child := descriptor
	util.rz_vector_push(&parent.children.v, &child)
	if !registry.batch && parent.help.sort_subcommands {
		util.rz_pvector_sort(&parent.children, compare_names, nil)
	}
	parent.n_children += 1
}

@(private = "file")
free_descriptor :: proc "c" (descriptor: rawptr) {
	if descriptor == nil {
		return
	}
	descriptor := (^Command_Descriptor)(descriptor)
	util.rz_pvector_clear(&descriptor.children)
	util.free(rawptr(descriptor.name))
	util.free(descriptor)
}

// Only a listed descriptor can be found by its name.
@(private = "file")
create_descriptor :: proc "contextless" (
	registry: ^Command_Registry,
	parent: ^Command_Descriptor,
	type: Descriptor_Type,
	name: cstring,
	help: ^Descriptor_Help,
	is_listed: bool,
) -> ^Command_Descriptor {
	descriptor := new_zeroed(Command_Descriptor)
	if descriptor == nil {
		return nil
	}
	descriptor.type = type
	descriptor.help = help if help != nil else &undefined_help
	util.rz_pvector_init(&descriptor.children, free_descriptor)
	descriptor.name = util.rz_str_dup(name)
	if descriptor.name == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to duplicate cmd name.\n")
		free_descriptor(descriptor)
		return nil
	}
	if is_listed && !util.ht_sp_insert(registry.ht_cmds, name, descriptor) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"Command already in hash table. Previous command has been replaced.\n",
		)
		free_descriptor(descriptor)
		return nil
	}
	set_parent(registry, descriptor, parent)
	return descriptor
}

// Without a console, nothing is printed and the core may be nil.
@(export)
rz_cmd_new :: proc "c" (core: ^Core, has_cons: c.bool) -> ^Command_Registry {
	registry := new_zeroed(Command_Registry)
	if registry == nil {
		return nil
	}
	registry.core = core
	registry.has_cons = has_cons
	registry.macros = util.ht_sp_new(.Duplicate, nil, free_macro)
	registry.ht_cmds = util.ht_sp_new(.Duplicate, nil, nil)
	registry.root_cmd_desc = create_descriptor(registry, nil, .Group, "", &root_help, true)
	return registry
}

// Always returns nil.
@(export)
rz_cmd_free :: proc "c" (registry: ^Command_Registry) -> ^Command_Registry {
	if registry == nil {
		return nil
	}
	util.ht_up_free(registry.ts_symbols_ht)
	rz_cmd_alias_free(registry)
	util.ht_sp_free(registry.ht_cmds)
	for command in registry.cmds {
		util.free(command)
	}
	util.ht_sp_free(registry.macros)
	free_descriptor(registry.root_cmd_desc)
	util.free(registry)
	return nil
}

@(export)
rz_cmd_get_root :: proc "c" (registry: ^Command_Registry) -> ^Command_Descriptor {
	return registry.root_cmd_desc
}

// Commands which are added until rz_cmd_batch_end() are sorted only once.
@(export)
rz_cmd_batch_start :: proc "c" (registry: ^Command_Registry) {
	registry.batch = true
}

@(private = "file")
sort_groups :: proc "contextless" (group: ^Command_Descriptor) {
	if group.help.sort_subcommands {
		util.rz_pvector_sort(&group.children, compare_names, nil)
	}
	for child in children_of(group) {
		if child.n_children != 0 {
			sort_groups(child)
		}
	}
}

@(export)
rz_cmd_batch_end :: proc "c" (registry: ^Command_Registry) {
	registry.batch = false
	sort_groups(registry.root_cmd_desc)
}

has_output_modes :: proc "contextless" (descriptor: ^Command_Descriptor) -> bool {
	return descriptor.type == .Argv_Modes || descriptor.type == .Argv_State
}

output_modes_of :: proc "contextless" (descriptor: ^Command_Descriptor) -> c.int {
	#partial switch descriptor.type {
	case .Argv_Modes:
		return descriptor.d.argv_modes_data.modes
	case .Argv_State:
		return descriptor.d.argv_state_data.modes
	}
	return 0
}

default_mode_of :: proc "contextless" (descriptor: ^Command_Descriptor) -> Output_Mode {
	#partial switch descriptor.type {
	case .Argv_Modes:
		return descriptor.d.argv_modes_data.default_mode
	case .Argv_State:
		return descriptor.d.argv_state_data.default_mode
	}
	return .Standard
}

// The mode which the name of a command selects after the name of its descriptor
selected_mode :: proc "contextless" (
	descriptor: ^Command_Descriptor,
	name: cstring,
) -> (
	mode: Output_Mode,
	ok: bool,
) {
	if !has_output_modes(descriptor) {
		return
	}
	mode = mode_of_suffix(string(name)[len(descriptor.name):]) or_return
	return default_mode_of(descriptor) if mode == .Standard else mode, true
}

// The descriptor with the handler: a group can have one for the command with its name.
@(export)
rz_cmd_desc_get_exec :: proc "c" (descriptor: ^Command_Descriptor) -> ^Command_Descriptor {
	if descriptor != nil && descriptor.type == .Group {
		return descriptor.d.group_data.exec_cd
	}
	return descriptor
}

@(private = "file")
supports_suffix :: proc "contextless" (descriptor: ^Command_Descriptor, suffix: string) -> bool {
	if descriptor == nil || !has_output_modes(descriptor) || suffix == "" {
		return false
	}
	mode, ok := mode_of_suffix(suffix)
	return ok && includes_mode(output_modes_of(descriptor), mode)
}

// Finds the longest listed name which the text starts with. If the best match is not wanted, only
// the suffix of an output mode may follow.
@(private = "file")
find_descriptor :: proc "contextless" (
	registry: ^Command_Registry,
	name: cstring,
	is_best_match: bool,
) -> ^Command_Descriptor {
	if !util.precondition(registry != nil && name != nil) {
		return nil
	}
	prefix := util.rz_str_dup(name)
	defer util.free(rawptr(prefix))
	bytes := ([^]u8)(prefix)
	total := len(prefix)
	for length := total; length > 0; length -= 1 {
		bytes[length] = 0
		descriptor := (^Command_Descriptor)(util.ht_sp_find(registry.ht_cmds, prefix, nil))
		if descriptor == nil || descriptor.type == .Inner {
			continue
		}
		if is_best_match || length == total {
			return descriptor
		}
		if length == total - 1 && supports_suffix(rz_cmd_desc_get_exec(descriptor), string(name)[length:]) {
			return descriptor
		}
	}
	return nil
}

// Finds the command with the longest name which the text starts with.
@(export)
rz_cmd_get_desc_best :: proc "c" (registry: ^Command_Registry, name: cstring) -> ^Command_Descriptor {
	return find_descriptor(registry, name, true)
}

// Finds the command with exactly this name, which can include the suffix of an output mode.
@(export)
rz_cmd_get_desc :: proc "c" (registry: ^Command_Registry, name: cstring) -> ^Command_Descriptor {
	return find_descriptor(registry, name, false)
}

// Sets the mode of the command without a suffix. Fails if it has the standard mode.
@(export)
rz_cmd_desc_set_default_mode :: proc "c" (descriptor: ^Command_Descriptor, mode: Output_Mode) -> c.bool {
	if !util.precondition(descriptor != nil) {
		return false
	}
	target := rz_cmd_desc_get_exec(descriptor)
	if target == nil || !has_output_modes(target) || includes_mode(output_modes_of(target), .Standard) {
		return false
	}
	if target.type == .Argv_Modes {
		target.d.argv_modes_data.default_mode = mode
	} else {
		target.d.argv_state_data.default_mode = mode
	}
	return true
}

// The number of arguments which a command takes, with its name
@(private = "file")
argument_limits :: proc "contextless" (help: ^Descriptor_Help) -> (low, high: c.int) {
	low, high = 1, 1
	if help.args == nil {
		return
	}
	is_required := true
	for argument := help.args; argument[0].name != nil; argument = argument[1:] {
		is_required = is_required && !argument[0].optional
		if argument[0].type == .Fake {
			continue
		}
		high += 1
		if is_required {
			low += 1
			if argument[0].flags & ARG_FLAG_LAST != 0 {
				return
			}
		}
		if argument[0].flags & ARG_FLAG_ARRAY != 0 {
			return low, max(c.int)
		}
	}
	return
}

@(private = "file")
new_command :: proc "contextless" (
	registry: ^Command_Registry,
	parent: ^Command_Descriptor,
	name: cstring,
	callback: Argv_Callback,
	help: ^Descriptor_Help,
	is_listed: bool,
) -> ^Command_Descriptor {
	descriptor := create_descriptor(registry, parent, .Argv, name, help, is_listed)
	if descriptor != nil {
		data := &descriptor.d.argv_data
		data.cb = callback
		data.min_argc, data.max_argc = argument_limits(descriptor.help)
	}
	return descriptor
}

@(private = "file")
new_modes_command :: proc "contextless" (
	registry: ^Command_Registry,
	parent: ^Command_Descriptor,
	name: cstring,
	modes: c.int,
	callback: Argv_Modes_Callback,
	help: ^Descriptor_Help,
	is_listed: bool,
) -> ^Command_Descriptor {
	descriptor := create_descriptor(registry, parent, .Argv_Modes, name, help, is_listed)
	if descriptor != nil {
		data := &descriptor.d.argv_modes_data
		data.cb = callback
		data.modes = modes
		data.default_mode = .Standard
		data.min_argc, data.max_argc = argument_limits(descriptor.help)
	}
	return descriptor
}

@(private = "file")
new_state_command :: proc "contextless" (
	registry: ^Command_Registry,
	parent: ^Command_Descriptor,
	name: cstring,
	modes: c.int,
	callback: Argv_State_Callback,
	help: ^Descriptor_Help,
	is_listed: bool,
) -> ^Command_Descriptor {
	descriptor := create_descriptor(registry, parent, .Argv_State, name, help, is_listed)
	if descriptor != nil {
		data := &descriptor.d.argv_state_data
		data.cb = callback
		data.modes = modes
		data.default_mode = .Standard
		data.min_argc, data.max_argc = argument_limits(descriptor.help)
	}
	return descriptor
}

// Adds a command. The tree owns the descriptor, but not the help.
@(export)
rz_cmd_desc_argv_new :: proc "c" (
	registry: ^Command_Registry,
	parent: ^Command_Descriptor,
	name: cstring,
	callback: Argv_Callback,
	help: ^Descriptor_Help,
) -> ^Command_Descriptor {
	if !util.precondition(registry != nil && parent != nil && name != nil && help != nil && help.args != nil) {
		return nil
	}
	return new_command(registry, parent, name, callback, help, true)
}

// Adds a command with output modes, which are combined values of Output_Mode.
@(export)
rz_cmd_desc_argv_modes_new :: proc "c" (
	registry: ^Command_Registry,
	parent: ^Command_Descriptor,
	name: cstring,
	modes: c.int,
	callback: Argv_Modes_Callback,
	help: ^Descriptor_Help,
) -> ^Command_Descriptor {
	if !util.precondition(
		registry != nil && parent != nil && name != nil && help != nil && help.args != nil && modes != 0,
	) {
		return nil
	}
	return new_modes_command(registry, parent, name, modes, callback, help, true)
}

// Like rz_cmd_desc_argv_modes_new(), but RzCmd collects and prints JSON and tables.
@(export)
rz_cmd_desc_argv_state_new :: proc "c" (
	registry: ^Command_Registry,
	parent: ^Command_Descriptor,
	name: cstring,
	modes: c.int,
	callback: Argv_State_Callback,
	help: ^Descriptor_Help,
) -> ^Command_Descriptor {
	if !util.precondition(
		registry != nil && parent != nil && name != nil && help != nil && help.args != nil && modes != 0,
	) {
		return nil
	}
	return new_state_command(registry, parent, name, modes, callback, help, true)
}

// Adds a node which only groups commands in the help. It can not be found by its name.
@(export)
rz_cmd_desc_inner_new :: proc "c" (
	registry: ^Command_Registry,
	parent: ^Command_Descriptor,
	name: cstring,
	help: ^Descriptor_Help,
) -> ^Command_Descriptor {
	if !util.precondition(registry != nil && parent != nil && name != nil && help != nil) {
		return nil
	}
	return create_descriptor(registry, parent, .Inner, name, help, false)
}

// Adds an entry which has only a help.
@(export)
rz_cmd_desc_fake_new :: proc "c" (
	registry: ^Command_Registry,
	parent: ^Command_Descriptor,
	name: cstring,
	help: ^Descriptor_Help,
) -> ^Command_Descriptor {
	if !util.precondition(registry != nil && parent != nil && name != nil && help != nil) {
		return nil
	}
	return create_descriptor(registry, parent, .Fake, name, help, true)
}

@(private = "file")
set_group_command :: proc "contextless" (
	registry: ^Command_Registry,
	group, command: ^Command_Descriptor,
) -> ^Command_Descriptor {
	if command == nil {
		rz_cmd_desc_remove(registry, group)
		return nil
	}
	group.d.group_data.exec_cd = command
	return group
}

// Adds a group of commands. With a callback and a help, its name is a command as well.
@(export)
rz_cmd_desc_group_new :: proc "c" (
	registry: ^Command_Registry,
	parent: ^Command_Descriptor,
	name: cstring,
	callback: Argv_Callback,
	help, group_help: ^Descriptor_Help,
) -> ^Command_Descriptor {
	if !util.precondition(registry != nil && parent != nil && name != nil && group_help != nil) {
		return nil
	}
	group := create_descriptor(registry, parent, .Group, name, group_help, true)
	if group == nil || callback == nil || help == nil {
		return group
	}
	if !util.precondition(help.args != nil) {
		return nil
	}
	return set_group_command(registry, group, new_command(registry, group, name, callback, help, false))
}

@(export)
rz_cmd_desc_group_modes_new :: proc "c" (
	registry: ^Command_Registry,
	parent: ^Command_Descriptor,
	name: cstring,
	modes: c.int,
	callback: Argv_Modes_Callback,
	help, group_help: ^Descriptor_Help,
) -> ^Command_Descriptor {
	if !util.precondition(
		registry != nil && parent != nil && name != nil && group_help != nil && modes != 0 && callback != nil,
	) ||
	   !util.precondition(help != nil && help.args != nil) {
		return nil
	}
	group := create_descriptor(registry, parent, .Group, name, group_help, true)
	if group == nil {
		return nil
	}
	return set_group_command(registry, group, new_modes_command(registry, group, name, modes, callback, help, false))
}

@(export)
rz_cmd_desc_group_state_new :: proc "c" (
	registry: ^Command_Registry,
	parent: ^Command_Descriptor,
	name: cstring,
	modes: c.int,
	callback: Argv_State_Callback,
	help, group_help: ^Descriptor_Help,
) -> ^Command_Descriptor {
	if !util.precondition(
		registry != nil && parent != nil && name != nil && group_help != nil && modes != 0 && callback != nil,
	) ||
	   !util.precondition(help != nil && help.args != nil) {
		return nil
	}
	group := create_descriptor(registry, parent, .Group, name, group_help, true)
	if group == nil {
		return nil
	}
	return set_group_command(registry, group, new_state_command(registry, group, name, modes, callback, help, false))
}

@(export)
rz_cmd_desc_parent :: proc "c" (descriptor: ^Command_Descriptor) -> ^Command_Descriptor {
	return descriptor.parent if util.precondition(descriptor != nil) else nil
}

@(export)
rz_cmd_desc_has_handler :: proc "c" (descriptor: ^Command_Descriptor) -> c.bool {
	if !util.precondition(descriptor != nil) {
		return false
	}
	switch descriptor.type {
	case .Argv:
		return descriptor.d.argv_data.cb != nil
	case .Argv_Modes:
		return descriptor.d.argv_modes_data.cb != nil
	case .Argv_State:
		return descriptor.d.argv_state_data.cb != nil
	case .Group:
		command := descriptor.d.group_data.exec_cd
		return command != nil && rz_cmd_desc_has_handler(command)
	case .Fake, .Inner:
	}
	return false
}

@(private = "file")
unlist :: proc "contextless" (registry: ^Command_Registry, descriptor: ^Command_Descriptor) {
	util.ht_sp_delete(registry.ht_cmds, descriptor.name)
	for child in children_of(descriptor) {
		unlist(registry, child)
	}
}

// Removes and frees a descriptor with everything below it.
@(export)
rz_cmd_desc_remove :: proc "c" (registry: ^Command_Registry, descriptor: ^Command_Descriptor) -> c.bool {
	if !util.precondition(registry != nil && descriptor != nil) {
		return false
	}
	if parent := descriptor.parent; parent != nil {
		util.rz_pvector_remove_data(&parent.children, descriptor)
		parent.n_children -= 1
		descriptor.parent = nil
	}
	unlist(registry, descriptor)
	free_descriptor(descriptor)
	return true
}

// The description of the argument with an index. The last one can describe all arguments after it.
@(export)
rz_cmd_desc_get_arg :: proc "c" (descriptor: ^Command_Descriptor, index: c.size_t) -> ^Descriptor_Argument {
	if descriptor.help.args == nil {
		return nil
	}
	i: c.size_t
	for argument := descriptor.help.args; argument[0].name != nil; argument = argument[1:] {
		if argument[0].type == .Fake {
			continue
		}
		if i == index || argument[0].flags & (ARG_FLAG_LAST | ARG_FLAG_ARRAY) != 0 {
			return argument
		}
		i += 1
	}
	return nil
}

// Mirrors RzCmdForeachNameCb.
Command_Name_Callback :: proc "c" (
	registry: ^Command_Registry,
	descriptor: ^Command_Descriptor,
	user: rawptr,
) -> c.bool

// The descriptor has the name and the summary of the mode while the callback runs.
@(private = "file")
visit_mode_names :: proc "contextless" (
	registry: ^Command_Registry,
	descriptor: ^Command_Descriptor,
	callback: Command_Name_Callback,
	user: rawptr,
) {
	name, help := descriptor.name, descriptor.help
	for entry in MODE_SUFFIXES {
		if !includes_mode(output_modes_of(descriptor), entry.mode) {
			continue
		}
		mode_help := Descriptor_Help {
			summary     = util.rz_str_newf("%s%s", help.summary, entry.summary),
			description = help.description,
			args_str    = help.args_str,
			usage       = help.usage,
			options     = help.options,
			details     = help.details,
			args        = help.args,
		}
		descriptor.help = &mode_help
		descriptor.name = util.rz_str_newf("%s%s", name, entry.suffix)
		callback(registry, descriptor, user)
		util.free(rawptr(descriptor.name))
		util.free(rawptr(mode_help.summary))
		descriptor.name, descriptor.help = name, help
	}
}

// Calls the callback for each command which can run, once for each of its modes. Starts at the
// root if there is no other descriptor. The result of the callback is ignored.
@(export)
rz_cmd_foreach_cmdname :: proc "c" (
	registry: ^Command_Registry,
	begin: ^Command_Descriptor,
	callback: Command_Name_Callback,
	user: rawptr,
) {
	descriptor := begin if begin != nil else registry.root_cmd_desc
	switch descriptor.type {
	case .Argv:
		if descriptor.d.argv_data.cb != nil {
			callback(registry, descriptor, user)
		}
	case .Argv_Modes, .Argv_State:
		visit_mode_names(registry, descriptor, callback, user)
	case .Inner, .Group:
		for child in children_of(descriptor) {
			rz_cmd_foreach_cmdname(registry, child, callback, user)
		}
	case .Fake:
	}
}

// Mirrors RzCmdDescVisitCb.
Descriptor_Callback :: proc "c" (registry: ^Command_Registry, descriptor: ^Command_Descriptor, user: rawptr)

// Calls the optional callbacks before and after the children of each descriptor of a subtree.
@(export)
rz_cmd_desc_foreach_tree_from :: proc "c" (
	registry: ^Command_Registry,
	begin: ^Command_Descriptor,
	before, after: Descriptor_Callback,
	user: rawptr,
) {
	if !util.precondition(registry != nil && begin != nil) {
		return
	}
	if before != nil {
		before(registry, begin, user)
	}
	for child in children_of(begin) {
		rz_cmd_desc_foreach_tree_from(registry, child, before, after, user)
	}
	if after != nil {
		after(registry, begin, user)
	}
}

@(export)
rz_cmd_desc_foreach_tree :: proc "c" (
	registry: ^Command_Registry,
	before, after: Descriptor_Callback,
	user: rawptr,
) {
	if util.precondition(registry != nil) {
		rz_cmd_desc_foreach_tree_from(registry, registry.root_cmd_desc, before, after, user)
	}
}

// Commands of one letter, which are not in the tree. No command of Rizin uses them.

@(export)
rz_cmd_add :: proc "c" (
	registry: ^Command_Registry,
	name: cstring,
	callback: proc "c" (user: rawptr, input: cstring) -> c.int,
) -> c.int {
	index := int(([^]u8)(name)[0])
	if index >= len(registry.cmds) {
		return 0
	}
	command := registry.cmds[index]
	if command == nil {
		command = new_zeroed(Legacy_Command)
		if command == nil {
			return 0
		}
		registry.cmds[index] = command
	}
	command.cmd = {}
	copy(command.cmd[:len(command.cmd) - 1], string(name))
	command.callback = callback
	return 1
}

@(export)
rz_cmd_del :: proc "c" (registry: ^Command_Registry, name: cstring) -> c.int {
	index := int(([^]u8)(name)[0])
	if index < len(registry.cmds) {
		util.free(registry.cmds[index])
		registry.cmds[index] = nil
	}
	return 0
}

// Runs a command of one letter, or prints a remote alias. Returns -1 if there is none.
@(export)
rz_cmd_call :: proc "c" (registry: ^Command_Registry, input: cstring) -> c.int {
	if !util.precondition(registry != nil && input != nil) {
		return -1
	}
	if util.str_is_empty(input) {
		return registry.nullcallback(registry.core) if registry.nullcallback != nil else -1
	}
	input := input
	remote: cstring
	defer util.free(rawptr(remote))
	if value := rz_cmd_alias_get(registry, input, 1); value != nil {
		if strings.index_byte(string(value), '$') == 0 {
			if registry.has_cons {
				cons.rz_cons_strcat(registry.core.cons, cstring(([^]u8)(value)[1:]))
			}
			return 1
		}
		remote = util.rz_str_newf("R! %s", input)
		input = remote
	}
	bytes := ([^]u8)(input)
	index := int(bytes[0])
	command := registry.cmds[index] if index < len(registry.cmds) else nil
	if command == nil || command.callback == nil {
		return -1
	}
	return command.callback(registry.core, cstring(bytes[1:]))
}
