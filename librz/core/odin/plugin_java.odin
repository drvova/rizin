// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_core

import "core:c"
import binary "rz:bin/odin"
import cons "rz:cons/odin"
import demangler "rz:demangler/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cmd_desc_argv_new :: proc(registry: ^Command_Registry, parent: ^Command_Descriptor, name: cstring, cb: Argv_Callback, help: ^Descriptor_Help) -> ^Command_Descriptor ---
	rz_cmd_desc_argv_modes_new :: proc(registry: ^Command_Registry, parent: ^Command_Descriptor, name: cstring, modes: c.int, cb: Argv_Modes_Callback, help: ^Descriptor_Help) -> ^Command_Descriptor ---
}

// The state of a plugin which has a group of commands.
Command_Plugin_State :: struct {
	group: ^Command_Descriptor,
}

// Registers an empty group of commands and allocates the state. Returns nil on failure.
new_command_plugin_state :: proc "contextless" (
	core: ^Core,
	name: cstring,
	help: ^Descriptor_Help,
) -> ^Command_Plugin_State {
	state := (^Command_Plugin_State)(util.calloc(1, size_of(Command_Plugin_State)))
	if state == nil {
		return nil
	}
	state.group = rz_core_plugin_cmd_desc_group_new(core, name, nil, nil, help)
	if state.group == nil {
		util.warn_if_reached()
		util.free(state)
		return nil
	}
	return state
}

// Mirrors the fini callback of a plugin with a Command_Plugin_State.
command_plugin_fini :: proc "c" (core: ^Core, user: rawptr) -> c.bool {
	state := (^Command_Plugin_State)(user)
	if !util.precondition(state != nil && state.group != nil) {
		return false
	}
	removed := rz_core_plugin_cmd_desc_remove(core, state.group)
	util.free(state)
	return removed
}

// The object of the opened file if the plugin loaded it, otherwise nil.
loaded_object_of_plugin :: proc "contextless" (core: ^Core, plugin_name: cstring) -> rawptr {
	if core == nil || core.bin == nil || core.bin.cur == nil || core.bin.cur.o == nil {
		return nil
	}
	object := core.bin.cur.o
	if object.plugin == nil || object.plugin.name != plugin_name {
		return nil
	}
	return object.bin_obj
}

@(private = "file")
java_class :: proc "contextless" (core: ^Core) -> ^binary.Java_Class {
	return (^binary.Java_Class)(loaded_object_of_plugin(core, "java"))
}

@(private = "file")
Print_Text :: proc "c" (class: ^binary.Java_Class, output: ^util.String_Buffer)

@(private = "file")
Print_Json :: proc "c" (class: ^binary.Java_Class, json: ^util.Pj)

@(private = "file")
print_class_text :: proc "contextless" (core: ^Core, argc: c.int, print_text: Print_Text) -> Command_Status {
	if argc != 1 {
		return .Wrong_Args
	}
	class := java_class(core)
	if class == nil {
		return .Error
	}
	buffer := util.rz_strbuf_new("")
	if buffer == nil {
		return .Error
	}
	print_text(class, buffer)
	cons.rz_cons_strcat(core.cons, cstring(util.rz_strbuf_get(buffer)))
	util.rz_strbuf_free(buffer)
	return .Ok
}

@(private = "file")
print_class :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	mode: Output_Mode,
	print_text: Print_Text,
	print_json: Print_Json,
) -> Command_Status {
	if c.int(mode) & c.int(Output_Mode.Json) == 0 {
		return print_class_text(core, argc, print_text)
	}
	if argc != 1 {
		return .Wrong_Args
	}
	class := java_class(core)
	if class == nil {
		return .Error
	}
	pj := util.pj_new()
	if pj == nil {
		return .Error
	}
	print_json(class, pj)
	cons.rz_cons_println(core.cons, cstring(util.pj_string(pj)))
	util.pj_free(pj)
	return .Ok
}

@(private = "file")
javac_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status {
	return print_class(core, argc, mode, binary.rz_bin_java_class_as_text, binary.rz_bin_java_class_as_json)
}

@(private = "file")
javaf_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status {
	return print_class(
		core,
		argc,
		mode,
		binary.rz_bin_java_class_fields_as_text,
		binary.rz_bin_java_class_fields_as_json,
	)
}

@(private = "file")
javai_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status {
	return print_class(
		core,
		argc,
		mode,
		binary.rz_bin_java_class_interfaces_as_text,
		binary.rz_bin_java_class_interfaces_as_json,
	)
}

@(private = "file")
javam_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status {
	return print_class(
		core,
		argc,
		mode,
		binary.rz_bin_java_class_methods_as_text,
		binary.rz_bin_java_class_methods_as_json,
	)
}

@(private = "file")
javap_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status {
	return print_class(
		core,
		argc,
		mode,
		binary.rz_bin_java_class_const_pool_as_text,
		binary.rz_bin_java_class_const_pool_as_json,
	)
}

@(private = "file")
javas_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_class_text(core, argc, binary.rz_bin_java_class_as_source_code)
}

@(private = "file")
javar_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if argc != 2 {
		return .Wrong_Args
	}
	class := java_class(core)
	if class == nil {
		return .Error
	}
	index := i32(util.rz_num_math_ut64(core.num, argv[1]))
	resolved: cstring
	if index >= 1 {
		resolved = binary.rz_bin_java_class_const_pool_resolve_index(class, index)
	}
	if resolved == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "can't resolve constant pool index %d\n", index)
		return .Invalid
	}
	flags := demangler.rz_demangler_get_flags(core.bin.demangler)
	demangled := demangler.rz_demangler_java(resolved, flags)
	cons.rz_cons_println(core.cons, demangled if demangled != nil else resolved)
	util.free(rawptr(resolved))
	util.free(rawptr(demangled))
	return .Ok
}

@(private = "file")
java_help := Descriptor_Help {
	summary = "Core plugin to visualize java class information",
}

// The arguments of a command without any.
no_arguments: [1]Descriptor_Argument

@(private = "file")
javar_arguments := [2]Descriptor_Argument{{name = "index", type = .Num}, {}}

@(private = "file")
Java_Command :: struct {
	name: cstring,
	// Only one of the callbacks is set.
	modes: Argv_Modes_Callback,
	plain: Argv_Callback,
}

@(private = "file", rodata)
java_commands := [?]Java_Command {
	{name = "javac", modes = javac_handler},
	{name = "javaf", modes = javaf_handler},
	{name = "javai", modes = javai_handler},
	{name = "javam", modes = javam_handler},
	{name = "javap", modes = javap_handler},
	{name = "javas", plain = javas_handler},
	{name = "javar", plain = javar_handler},
}

// The descriptors keep pointers to them. The arguments are set by java_init(),
// because a constant cannot have the address of a variable.
@(private = "file")
java_command_helps := [len(java_commands)]Descriptor_Help {
	{summary = "prints the class structure"},
	{summary = "prints the class fields"},
	{summary = "prints the class interfaces"},
	{summary = "prints the class methods"},
	{summary = "prints the class constant pool"},
	{summary = "prints the class like a java source code"},
	{summary = "resolves the class constant pool value at a given index"},
}

@(private = "file")
java_init :: proc "c" (core: ^Core, user: ^rawptr) -> c.bool {
	state := new_command_plugin_state(core, "java", &java_help)
	if state == nil {
		return false
	}
	MODES :: c.int(Output_Mode.Standard) | c.int(Output_Mode.Json)
	for &command, i in java_commands {
		help := &java_command_helps[i]
		help.args = raw_data(&javar_arguments) if command.plain == javar_handler else raw_data(&no_arguments)
		descriptor: ^Command_Descriptor
		if command.modes != nil {
			descriptor = rz_cmd_desc_argv_modes_new(core.rcmd, state.group, command.name, MODES, command.modes, help)
		} else {
			descriptor = rz_cmd_desc_argv_new(core.rcmd, state.group, command.name, command.plain, help)
		}
		_ = util.precondition(descriptor != nil)
	}
	user^ = state
	return true
}

@(export)
rz_core_plugin_java: Core_Plugin = {
	name    = "java",
	desc    = "Suite of java commands, type `java` for more info",
	license = "LGPL-3.0-only",
	author  = "deroad",
	version = "1.0",
	init    = java_init,
	fini    = command_plugin_fini,
}
