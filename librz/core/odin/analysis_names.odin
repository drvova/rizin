// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The names of functions.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import flag "rz:flag/odin"
import regs "rz:reg/odin"
import util "rz:util/odin"

// The name of the method or of the flag at the address, or nil. The caller owns it.
@(private)
known_function_name :: proc "contextless" (core: ^Core, addr: u64) -> cstring {
	file := binary.rz_bin_cur(core.bin)
	if file != nil && file.o != nil {
		symbol := binary.rz_bin_object_find_method_by_vaddr(file.o, addr)
		if symbol != nil && symbol.classname != nil && symbol.name != nil {
			return util.rz_str_newf("method.%s.%s", symbol.classname, symbol.name)
		}
	}
	item := rz_core_flag_get_by_spaces(core.flags, addr)
	return util.rz_str_dup(item.name) if item != nil && item.name != nil else nil
}

// A function with the name of a register would shadow the register in expressions.
@(private = "file")
usable_function_name :: proc "contextless" (core: ^Core, addr: u64, name: cstring) -> cstring {
	reg := arch.rz_analysis_get_reg(core.analysis)
	if regs.rz_reg_get(reg, name, REGISTER_TYPE_ANY) != nil {
		return util.rz_str_newf("fcn.%08llx", addr)
	}
	return util.rz_str_dup(name)
}

// Renames the functions whose names start with fcn. or sym.func.
@(export)
rz_core_analysis_autoname_all_fcns :: proc "c" (core: ^Core) {
	fcns := arch.rz_analysis_function_list(core.analysis)
	for node := fcns.head if fcns != nil else nil; node != nil; node = node.next {
		fcn := (^arch.Analysis_Function)(node.val)
		if !has_prefix(fcn.name, "fcn.") && !has_prefix(fcn.name, "sym.func.") {
			continue
		}
		item := flag.rz_flag_get(core.flags, fcn.name)
		if item == nil {
			// There should always be a flag for a function
			util.warn_if_reached()
			continue
		}
		name := rz_core_analysis_function_autoname(core, fcn)
		if name == nil {
			continue
		}
		if unique := arch.rz_analysis_function_force_rename(fcn, name); unique != nil {
			flag.rz_flag_rename(core.flags, item, unique)
		}
		util.free(rawptr(name))
	}
}

// Parts of names which say nothing about the function which uses them.
@(private = "file", rodata)
IGNORED_NAMES := [?]cstring {
	"__stack_chk_guard",
	"__stderrp",
	"__stdinp",
	"__stdoutp",
	"_DefaultRuneLocale",
}

// Flags whose names, without the prefix, name the function which refers to them.
@(private = "file", rodata)
NAMING_PREFIXES := [?]cstring{"method.", "str.", "sym.imp.", "reloc."}

@(private = "file")
is_ignored_name :: proc "contextless" (name: cstring) -> bool {
	for ignored in IGNORED_NAMES {
		if libc.strstr(name, ignored) != nil {
			return true
		}
	}
	return false
}

@(private = "file")
Used_Names :: struct {
	// Owned, or nil
	target:      cstring,
	uses_getopt: bool,
	uses_isatty: bool,
}

@(private = "file")
find_used_names :: proc "contextless" (core: ^Core, fcn: ^arch.Analysis_Function) -> (used: Used_Names) {
	xrefs := arch.rz_analysis_function_get_xrefs_from(fcn)
	defer util.rz_list_free(xrefs)
	for node := xrefs.head if xrefs != nil else nil; node != nil; node = node.next {
		item := flag.rz_flag_get_i(core.flags, xref_of(node).to)
		if item == nil || is_ignored_name(item.name) {
			continue
		}
		used.uses_isatty ||= libc.strstr(item.name, ".isatty") != nil
		used.uses_getopt ||= libc.strstr(item.name, ".getopt") != nil
		for prefix in NAMING_PREFIXES {
			if has_prefix(item.name, prefix) {
				used.target = util.rz_str_dup(text_after(item.name, len(prefix)))
				return
			}
		}
	}
	return
}

// Suggests a name for the function, or returns nil. The caller owns the name.
@(export)
rz_core_analysis_function_autoname :: proc "c" (
	core: ^Core,
	fcn: ^arch.Analysis_Function,
) -> cstring {
	if !util.precondition(core != nil && fcn != nil) {
		return nil
	}
	used := find_used_names(core, fcn)
	defer util.free(rawptr(used.target))
	if used.uses_getopt {
		item := flag.rz_flag_get(core.flags, "main")
		is_main := item != nil && item.offset == fcn.addr
		return util.rz_str_dup("main" if is_main else "parse_args")
	}
	if used.uses_isatty {
		if used.target == nil {
			return util.rz_str_newf("sub.setup_tty_%llx", fcn.addr)
		}
		return util.rz_str_newf("sub.setup_tty_%s_%llx", used.target, fcn.addr)
	}
	if used.target == nil {
		return nil
	}
	return util.rz_str_newf("sub.%s_%llx", used.target, fcn.addr)
}

// The flag with the name, as flags spell it.
@(private = "file")
flag_with_name :: proc "contextless" (flags: ^flag.Flag, name: cstring) -> ^flag.Flag_Item {
	filtered := ([^]u8)(util.rz_str_dup(name))
	if filtered == nil {
		return nil
	}
	defer util.free(filtered)
	util.rz_str_trim(filtered)
	util.rz_name_filter(filtered, 0, true)
	return flag.rz_flag_get(flags, cstring(filtered))
}

@(export)
rz_core_analysis_function_rename :: proc "c" (core: ^Core, addr: u64, _name: cstring) -> c.bool {
	if !util.precondition(core != nil && _name != nil) {
		return false
	}
	fcn := arch.rz_analysis_get_function_at(core.analysis, addr)
	if fcn == nil {
		return false
	}
	name := usable_function_name(core, addr, util.rz_str_trim_head_ro(_name))
	defer util.free(rawptr(name))
	other := arch.rz_analysis_get_function_byname(core.analysis, name)
	if other != nil && other != fcn {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: cannot rename the function at 0x%08llx, another one has the name '%s'\n",
			addr,
			name,
		)
		return false
	}
	existing := flag_with_name(core.flags, name)
	if existing != nil && existing.offset != addr {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: cannot rename the function at 0x%08llx, the flag '%s' is at 0x%08llx\n",
			addr,
			existing.name,
			existing.offset,
		)
		return false
	}
	item := flag_with_name(core.flags, fcn.name)
	if !arch.rz_analysis_function_rename(fcn, name) {
		return false
	}
	switch {
	case item == nil || item.offset != addr || !flag_is_in_space(item, FLAG_SPACE_FUNCTIONS):
		// The flag of a symbol keeps its name
		set_function_flag(core.flags, name, fcn.addr, arch.rz_analysis_function_size_from_entry(fcn))
	case existing != nil && existing != item:
		// The address has a flag with the new name, so the old one must not remain
		flag.rz_flag_unset(core.flags, item)
	case:
		flag.rz_flag_rename(core.flags, item, name)
	}
	callbacks := arch.rz_analysis_get_callbacks(core.analysis)
	if callbacks.on_fcn_rename != nil {
		callbacks.on_fcn_rename(core.analysis, core, fcn, name)
	}
	return true
}
