// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The types of librz/include/rz_cmd.h, see abi.odin.
package rz_core

import "core:c"
import util "rz:util/odin"

// Mirrors RzCmdStatus.
Command_Status :: enum c.int {
	Ok,
	Wrong_Args,
	Error,
	Invalid,
	Nonexisting_Cmd,
	Exit,
}

// Mirrors RzCmdArgType.
Argument_Type :: enum c.int {
	Fake,
	Num,
	Rz_Num,
	String,
	Raw,
	Env,
	Choices,
	Fcn,
	File,
	Option,
	Cmd,
	Macro,
	Eval_Key,
	Eval_Full,
	Fcn_Var,
	Flag,
	Enum_Type,
	Struct_Type,
	Union_Type,
	Alias_Type,
	Class_Type,
	Any_Type,
	Global_Var,
	Reg_Filter,
	Reg_Type,
	Folder,
	Pf_Format_Name,
	Pf_Format_Path,
	Pf_Fdf_File,
}

// Mirrors RZ_CMD_ARG_FLAG_*.
ARG_FLAG_LAST :: 1 << 0
ARG_FLAG_ARRAY :: 1 << 1
ARG_FLAG_OPTION :: 1 << 2

// Mirrors RzCmdEscape.
Command_Escape :: enum c.int {
	One_Arg,
	Multi_Arg,
	Pf_Arg,
	Double_Quoted_Arg,
	Single_Quoted_Arg,
}

// Mirrors RzOutputMode. Descriptors combine the values.
Output_Mode :: enum c.int {
	Standard  = 1 << 0,
	Json      = 1 << 1,
	Quiet     = 1 << 2,
	Sdb       = 1 << 3,
	Long      = 1 << 4,
	Long_Json = 1 << 5,
	Table     = 1 << 6,
	Quietest  = 1 << 7,
	Graph     = 1 << 8,
	Str_Buf   = 1 << 9,
}

// Mirrors RzCmdStateOutput. The member of d for the mode is initialized by the caller.
Command_Output :: struct {
	mode: Output_Mode,
	d:    struct #raw_union {
		pj:   ^util.Pj,
		t:    ^util.Table,
		sbuf: ^util.String_Buffer,
	},
}

#assert(offset_of(Command_Output, d) == 8)
#assert(size_of(Command_Output) == 16)

// Mirrors RzCmdArgvCb, RzCmdArgvModesCb and RzCmdArgvStateCb.
Argv_Callback :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status
Argv_Modes_Callback :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status
Argv_State_Callback :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status

// Mirrors RzCmdParsedArgs.
Parsed_Args :: struct {
	argc:                c.int,
	argv:                [^]cstring,
	has_space_after_cmd: c.bool,
	// Modifiers, table queries and so on
	extra:               cstring,
}

#assert(offset_of(Parsed_Args, extra) == 24)
#assert(size_of(Parsed_Args) == 32)

// Mirrors RzCmdMacro.
Command_Macro :: struct {
	name:  cstring,
	args:  [^]cstring,
	nargs: c.size_t,
	code:  cstring,
}

#assert(offset_of(Command_Macro, code) == 24)
#assert(size_of(Command_Macro) == 32)

// Mirrors RzCmdItem.
Legacy_Command :: struct {
	cmd:      [64]u8,
	callback: proc "c" (user: rawptr, input: cstring) -> c.int,
}

#assert(offset_of(Legacy_Command, callback) == 64)
#assert(size_of(Legacy_Command) == 72)

// Mirrors RzCmdAlias.
Command_Aliases :: struct {
	count:  c.int,
	keys:   [^]cstring,
	values: [^]cstring,
	remote: [^]c.int,
}

#assert(offset_of(Command_Aliases, remote) == 24)
#assert(size_of(Command_Aliases) == 32)

// Mirrors RzCmdDescDetailEntry.
Detail_Entry :: struct {
	text:    cstring,
	comment: cstring,
	arg_str: cstring,
}

#assert(offset_of(Detail_Entry, arg_str) == 16)
#assert(size_of(Detail_Entry) == 24)

// Mirrors RzCmdDescDetail. The last entry has no text.
Detail :: struct {
	name:    cstring,
	entries: [^]Detail_Entry,
}

#assert(offset_of(Detail, entries) == 8)
#assert(size_of(Detail) == 16)

// Mirrors RzCmdDescArg.
Descriptor_Argument :: struct {
	name:          cstring,
	optional:      c.bool,
	no_space:      c.bool,
	type:          Argument_Type,
	// ARG_FLAG_*
	flags:         c.int,
	default_value: cstring,
	// Only for the type Choices. The callback takes precedence, the caller owns its result.
	choices:       [^]cstring,
	choices_cb:    proc "c" (core: ^Core) -> [^]cstring,
}

#assert(offset_of(Descriptor_Argument, choices_cb) == 40)
#assert(size_of(Descriptor_Argument) == 48)

// Mirrors RzCmdDescHelp.
Descriptor_Help :: struct {
	summary:          cstring,
	description:      cstring,
	args_str:         cstring,
	usage:            cstring,
	options:          cstring,
	sort_subcommands: c.bool,
	details:          [^]Detail,
	// The caller owns the result with all its strings.
	details_cb:       proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> [^]Detail,
	args:             [^]Descriptor_Argument,
}

#assert(offset_of(Descriptor_Help, args) == 64)
#assert(size_of(Descriptor_Help) == 72)

// Mirrors RzCmdDescType.
Descriptor_Type :: enum c.int {
	Argv,
	Group,
	Inner,
	Fake,
	Argv_Modes,
	Argv_State,
}

// Mirrors RzCmdDesc.
Command_Descriptor :: struct {
	type:       Descriptor_Type,
	name:       cstring,
	parent:     ^Command_Descriptor,
	n_children: c.int,
	// Of ^Command_Descriptor
	children:   util.Pointer_Vector,
	help:       ^Descriptor_Help,
	d:          struct #raw_union {
		argv_data:       struct {
			cb:       Argv_Callback,
			min_argc: c.int,
			max_argc: c.int,
		},
		group_data:      struct {
			exec_cd: ^Command_Descriptor,
		},
		argv_modes_data: struct {
			cb:           Argv_Modes_Callback,
			modes:        c.int,
			default_mode: Output_Mode,
			min_argc:     c.int,
			max_argc:     c.int,
		},
		argv_state_data: struct {
			cb:           Argv_State_Callback,
			modes:        c.int,
			default_mode: Output_Mode,
			min_argc:     c.int,
			max_argc:     c.int,
		},
	},
}

#assert(offset_of(Command_Descriptor, children) == 32)
#assert(offset_of(Command_Descriptor, d) == 96)
#assert(size_of(Command_Descriptor) == 120)

// Mirrors RzCmd.
Command_Registry :: struct {
	core:          ^Core,
	nullcallback:  proc "c" (user: rawptr) -> c.int,
	cmds:          [255]^Legacy_Command,
	aliases:       Command_Aliases,
	// Name => ^Command_Macro
	macros:        ^util.HtSP,
	// TSLanguage
	language:      rawptr,
	ts_symbols_ht: ^util.HtUP,
	root_cmd_desc: ^Command_Descriptor,
	// Name => ^Command_Descriptor
	ht_cmds:       ^util.HtSP,
	has_cons:      c.bool,
	// Sort the commands of the groups only once at the end
	batch:         c.bool,
}

#assert(offset_of(Command_Registry, aliases) == 2056)
#assert(offset_of(Command_Registry, batch) == 2129)
#assert(size_of(Command_Registry) == 2136)

// Mirrors RzCmdDescriptor.
Legacy_Command_Descriptor :: struct {
	cmd:          cstring,
	help_msg:     [^]cstring,
	help_detail:  [^]cstring,
	help_detail2: [^]cstring,
	sub:          [127]^Legacy_Command_Descriptor,
}

#assert(offset_of(Legacy_Command_Descriptor, sub) == 32)
#assert(size_of(Legacy_Command_Descriptor) == 1048)
