// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The access of other libraries to the core.
package rz_core

import "core:c"
import "core:c/libc"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import flag "rz:flag/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_core_cmd0 :: proc(core: ^Core, command: cstring) -> c.int ---
	rz_core_cmd_str :: proc(core: ^Core, command: cstring) -> cstring ---
	rz_core_cmd_strf :: proc(core: ^Core, format: cstring, #c_vararg args: ..any) -> cstring ---
	rz_core_cmdf :: proc(core: ^Core, format: cstring, #c_vararg args: ..any) -> c.int ---
}

// Runs cmd.bp and the command of the breakpoint and shows their output immediately.
@(private = "file")
breakpoint_hit :: proc "c" (user, item: rawptr) -> c.int {
	core := (^Core)(user)
	item_command := (^debug.Breakpoint_Item)(item).data
	command := config.rz_config_get(core.config, "cmd.bp")
	if util.str_is_empty(command) && util.str_is_empty(item_command) {
		return 0
	}
	cons.rz_cons_push(core.cons)
	if !util.str_is_empty(command) {
		rz_core_cmd0(core, command)
	}
	if !util.str_is_empty(item_command) {
		rz_core_cmd0(core, item_command)
	}
	cons.rz_cons_set_flush(core.cons, true)
	cons.rz_cons_flush(core.cons)
	cons.rz_cons_pop(core.cons)
	return 0
}

@(private = "file")
syscall_hit :: proc "c" (user: rawptr) {
	core := (^Core)(user)
	command := config.rz_config_get(core.config, "cmd.onsyscall")
	if !util.str_is_empty(command) {
		rz_core_cmd0(core, command)
		cons.rz_cons_flush(core.cons)
	}
}

@(private = "file")
set_arch_and_bits :: proc "c" (user: rawptr, arch: cstring, bits: c.int) {
	core := (^Core)(user)
	if arch != nil {
		config.rz_config_set(core.config, "asm.arch", arch)
	}
	if bits > 0 {
		config.rz_config_set_i(core.config, "asm.bits", u64(bits))
	}
}

@(private = "file")
flag_name_at :: proc "c" (user: rawptr, addr: u64) -> cstring {
	core := (^Core)(user)
	item := flag.rz_flag_get_i(core.flags, addr)
	if item == nil {
		return nil
	}
	return item.realname if core.flags.realnames && item.realname != nil else item.name
}

@(private = "file")
flag_and_delta_at :: proc "c" (user: rawptr, addr: u64) -> cstring {
	return rz_core_addr_get_flag_offset((^Core)(user).flags, addr)
}

@(private = "file")
use_arch_at :: proc "c" (user: rawptr, addr: u64) {
	rz_core_seek_arch_bits((^Core)(user), addr)
}

@(private = "file")
evaluate :: proc "c" (user: rawptr, expression: cstring) -> u64 {
	return util.rz_num_math_ut64((^Core)(user).num, expression)
}

@(private = "file")
flags_at :: proc "c" (user: rawptr, addr: u64) -> ^util.List {
	return flag.rz_flag_get_list((^Core)(user).flags, addr)
}

@(private = "file")
apply_bin_info :: proc "c" (user, file: rawptr, mask: u32) -> c.bool {
	return rz_core_bin_apply_info((^Core)(user), (^binary.Bin_File)(file), mask)
}

@(private = "file")
push_console :: proc "c" (user: rawptr) {
	cons.rz_cons_push((^Core)(user).cons)
}

@(private = "file")
pop_console :: proc "c" (user: rawptr) {
	cons.rz_cons_pop((^Core)(user).cons)
}

@(private = "file")
get_number :: proc "c" (user: rawptr, key: cstring) -> u64 {
	return config.rz_config_get_i((^Core)(user).config, key)
}

@(private = "file")
get_text :: proc "c" (user: rawptr, key: cstring) -> cstring {
	return config.rz_config_get((^Core)(user).config, key)
}

@(private = "file")
set_number :: proc "c" (user: rawptr, key: cstring, value: u64) -> c.bool {
	return config.rz_config_set_i((^Core)(user).config, key, value) != nil
}

@(private = "file")
set_text :: proc "c" (user: rawptr, key, value: cstring) -> c.bool {
	return config.rz_config_set((^Core)(user).config, key, value) != nil
}

@(private = "file")
config_get_integer :: proc "c" (user: rawptr, key: cstring) -> u64 {
	return config.rz_config_get_integer((^Core)(user).config, key)
}

@(private = "file")
config_get_bool :: proc "c" (user: rawptr, key: cstring) -> c.bool {
	return config.rz_config_get_bool((^Core)(user).config, key)
}

@(private = "file")
config_get_string :: proc "c" (user: rawptr, key: cstring) -> cstring {
	return config.rz_config_get_string((^Core)(user).config, key)
}

@(private = "file")
config_set_integer :: proc "c" (user: rawptr, key: cstring, value: u64) -> c.bool {
	return config.rz_config_set_integer((^Core)(user).config, key, value)
}

@(private = "file")
config_set_bool :: proc "c" (user: rawptr, key: cstring, value: c.bool) -> c.bool {
	return config.rz_config_set_bool((^Core)(user).config, key, value)
}

@(private = "file")
config_set_string :: proc "c" (user: rawptr, key, value: cstring) -> c.bool {
	return config.rz_config_set_string((^Core)(user).config, key, value)
}

@(export)
rz_core_bind :: proc "c" (core: ^Core, bind: ^util.Core_Bind) -> c.int {
	bind^ = {
		core               = core,
		cmd                = (proc "c" (_: rawptr, _: cstring) -> c.int)(rawptr(rz_core_cmd0)),
		cmdf               = (util.Printf_Callback)(rawptr(rz_core_cmdf)),
		cmdstr             = (proc "c" (_: rawptr, _: cstring) -> cstring)(rawptr(rz_core_cmd_str)),
		cmdstrf            = (type_of(bind.cmdstrf))(rawptr(rz_core_cmd_strf)),
		// Users only check whether it is set. They could not pass the console.
		puts               = (proc "c" (_: cstring))(rawptr(cons.rz_cons_strcat)),
		bphit              = breakpoint_hit,
		syshit             = syscall_hit,
		setab              = set_arch_and_bits,
		getName            = flag_name_at,
		getNameDelta       = flag_and_delta_at,
		archbits           = use_arch_at,
		cfggeti            = get_number,
		cfgGet             = get_text,
		cfgSet             = set_text,
		cfgSetI            = set_number,
		config_get_integer = config_get_integer,
		config_get_bool    = config_get_bool,
		config_get_string  = config_get_string,
		config_set_string  = config_set_string,
		config_set_bool    = config_set_bool,
		config_set_integer = config_set_integer,
		numGet             = evaluate,
		flagsGet           = flags_at,
		applyBinInfo       = apply_bin_info,
		consPush           = push_console,
		consPop            = pop_console,
	}
	return 1
}

// Shows and runs the command of a function key.
@(export)
__cons_cb_fkey :: proc "c" (core: ^Core, key: c.int) {
	name: [32]u8
	libc.snprintf(raw_data(&name), len(name), "key.f%d", key)
	command := config.rz_config_get(core.config, cstring(raw_data(&name)))
	if !util.str_is_empty(command) {
		cons.rz_cons_printf(core.cons, "%s\n", command)
		rz_core_cmd0(core, command)
		cons.rz_cons_flush(core.cons)
	}
}

@(export)
rz_core_bind_cons :: proc "c" (core: ^Core) {
	core.cons.num = core.num
	core.cons.cb_fkey = (cons.Function_Key_Callback)(rawptr(__cons_cb_fkey))
	core.cons.cb_editor = (cons.Editor_Callback)(rawptr(rz_core_editor))
	core.cons.cb_task_oneshot = (cons.Task_Callback)(rawptr(rz_core_task_enqueue_oneshot))
	core.cons.user = core
}

@(export)
rz_core_ncast :: proc "c" (address: u64) -> ^Core {
	return (^Core)(uintptr(address))
}

@(export)
rz_core_cast :: proc "c" (pointer: rawptr) -> ^Core {
	return (^Core)(pointer)
}

@(export)
rz_core_get_cons :: proc "c" (core: ^Core) -> ^cons.Cons {
	return core.cons
}

@(export)
rz_core_get_config :: proc "c" (core: ^Core) -> ^config.Config {
	return core.config
}

@(export)
rz_core_get_bin :: proc "c" (core: ^Core) -> ^binary.Bin {
	return core.bin
}
