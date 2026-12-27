// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The variables bin.*, elf.* and pdb.*.
package rz_core

import "core:c"
import "core:c/libc"
import binary "rz:bin/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file")
PDB_DIRECTORY :: DATA_DIRECTORY + "/pdb"

@(rodata, private)
PDB_SETTINGS := [?]Setting {
	{
		kind = .Variable_Text,
		name = "pdb.server",
		value = "https://msdl.microsoft.com/download/symbols",
		description = "Semi-colon separated list of base URLs for Microsoft symbol servers",
	},
	{
		kind = .Variable_Text,
		name = "pdb.symstore",
		compute = symbol_store,
		description = "Path to downstream symbol store",
	},
	{
		kind = .Variable_Boolean,
		name = "pdb.extract",
		value = "true",
		description = "Avoid extract of the pdb file, just download",
	},
	{
		kind = .Variable_Boolean,
		name = "pdb.autoload",
		value = "false",
		description = "Automatically load the required pdb files for loaded DLLs",
	},
}

@(rodata, private)
ELF_SETTINGS := [?]Setting {
	{
		kind = .Variable_Boolean,
		name = "elf.checks.sections",
		value = "true",
		description = "Check elf sections during loading",
	},
	{
		kind = .Variable_Boolean,
		name = "elf.checks.segments",
		value = "true",
		description = "Check elf segments during loading",
	},
	{
		kind = .Variable_Boolean,
		name = "elf.load.sections",
		value = "true",
		description = "Automatically load elf sections",
	},
}

@(rodata, private)
BIN_SETTINGS := [?]Setting {
	{
		name = "bin.hashlimit",
		value = "10M",
		description = "Only compute hash when opening a file if smaller than this size",
	},
	{name = "bin.usextr", value = "true", set = set_bin_usextr, description = "Use extract plugins when loading files"},
	{
		name = "bin.str.purge",
		value = "",
		set = set_bin_str_purge,
		description = "Purge strings (e bin.str.purge=? provides more detail)",
	},
	{kind = .Boolean, name = "bin.b64str", value = "false", description = "Try to debase64 the strings"},
	{
		kind = .Boolean,
		name = "bin.show.blocks",
		value = "true",
		description = "When true, appends the block type information to the string.",
	},
	{name = "bin.at", value = "false", set = set_bin_at, description = "RzBin.cur depends on RzCore.offset"},
	{
		kind = .Boolean,
		name = "bin.libs",
		value = "false",
		description = "Try to load libraries after loading main binary",
	},
	{
		name = "bin.str.filter",
		value = "",
		set = set_bin_str_filter,
		description = "Filter strings",
		options = "a,8,p,e,u,i,U,f",
	},
	{
		name = "bin.filter",
		value = "true",
		set = set_bin_filter,
		description = "Filter symbol names to fix dupped names",
	},
	{name = "bin.force", value = "", set = set_bin_force, description = "Force that rbin plugin"},
	{name = "bin.lang", value = "", description = "Language for bin.demangle"},
	{
		name = "bin.demangle",
		value = "true",
		set = set_bin_demangle,
		description = "Demangles all symbols parsed via RzBin",
	},
	{
		kind = .Boolean,
		name = "bin.demangle.libs",
		value = "false",
		description = "Show library name on demangled symbols names",
	},
	{
		name = "bin.demangle.flags",
		value = "base",
		set = set_bin_demangle_flags,
		description = "Sets the flags of the parsed symbols via RzBin",
		options = "base,simplify,all",
	},
	{kind = .Integer, name = "bin.baddr", number = -1, description = "Base address of the binary"},
	{kind = .Integer, name = "bin.laddr", description = "Base address for loading library ('*.so')"},
	{
		name = "bin.dbginfo",
		value = "true",
		set = set_bin_dbginfo,
		description = "Load debug information at startup if available",
	},
	{
		name = "bin.dbginfo.dwo_path",
		value = "",
		set = set_bin_dbginfo_dwo_path,
		description = "Load separate debug information (DWARF) file if available",
	},
	{
		name = "bin.dbginfo.debug_file_directory",
		value = "/usr/lib/debug",
		description = "Set the directories which searches for separate debugging information files to directory",
	},
	{
		name = "bin.dbginfo.debuginfod",
		value = "false",
		description = "Load debug file from bin.dbginfo.debuginfod_urls or DEBUGINFOD_URLS environment variable",
	},
	{
		name = "bin.dbginfo.debuginfod_urls",
		value = "http://debuginfod.elfutils.org/",
		description = "Looks for debug symbols on the debuginfod servers, the value is a string of a space separated URLs",
	},
	{
		kind = .Boolean,
		name = "bin.relocs",
		value = "true",
		description = "Load relocs information at startup if available",
	},
	{
		name = "bin.prefix",
		value = "",
		set = set_bin_prefix,
		description = "Prefix all symbols/sections/relocs with a specific string",
	},
	{name = "bin.strings", value = "true", set = set_bin_strings, description = "Load strings from rbin on startup"},
	{kind = .Boolean, name = "bin.classes", value = "true", description = "Load classes from rbin on startup"},
	{
		name = "bin.verbose",
		value = "false",
		set = set_bin_verbose,
		description = "Show RzBin warnings when loading binaries",
	},
	{
		name = "bin.hashes.default",
		value = "md5,sha1,sha256,crc32,entropy,temperature",
		set = set_bin_hashes_default,
		description = "Select hash algorithms",
	},
}

@(private = "file")
symbol_store :: proc "contextless" (core: ^Core) -> cstring {
	return cstring(util.rz_path_home_prefix(PDB_DIRECTORY))
}

@(private)
set_bin_str_purge :: proc "c" (user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	value := node_text(data)
	if value == "?" {
		cons.rz_cons_printf(
			core.cons,
			"There can be multiple entries separated by commas. No whitespace before/after entries.\n" +
			"Possible entries:\n" +
			"  all          : purge all strings\n" +
			"  true         : use the false_positive() classifier in cbin.c\n" +
			"  addr         : purge string at addr\n" +
			"  addr1-addr2  : purge all strings in the range addr1-addr2 inclusive\n" +
			"  !addr        : prevent purge of string at addr by prev entries\n" +
			"  !addr1-addr2 : prevent purge of strings in range addr1-addr2 inclusive by prev entries\n" +
			"Neither !true nor !false is supported.\n" +
			"\n" +
			"Examples:\n" +
			"  e bin.str.purge=true,0-0xff,!0x1a\n" +
			"    -- purge strings using the false_positive() classifier in cbin.c and also strings \n" +
			"       with addresses in the range 0-0xff, but not the string at 0x1a.\n" +
			"  e bin.str.purge=all,!0x1000-0x1fff\n" +
			"    -- purge all strings except the strings with addresses in the range 0x1000-0x1fff.\n",
		)
		return false
	}
	replace_text(&core.bin.strpurge, nil if value == "" || value == "false" else value)
	return true
}

@(private)
set_bin_str_filter :: proc "c" (user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	if node_text(data) == "?" {
		cons.rz_cons_printf(
			core.cons,
			"Valid values for bin.str.filter:\n" +
			"a  only alphanumeric printable\n" +
			"8  only strings with utf8 chars\n" +
			"p  file/directory paths\n" +
			"e  email-like addresses\n" +
			"u  urls\n" +
			"i  IPv4 address-like strings\n" +
			"U  only uppercase strings\n" +
			"f  format-strings\n",
		)
		return false
	}
	core.bin.strfilter = i8(([^]u8)(node_text(data))[0])
	return true
}

@(private)
set_bin_force :: proc "c" (user, data: rawptr) -> c.bool {
	binary.rz_bin_force_plugin((^Core)(user).bin, node_text(data))
	return true
}

@(private)
set_bin_demangle_flags :: proc "c" (user, data: rawptr) -> c.bool {
	if asks_for_options(user, data) {
		return false
	}
	core := (^Core)(user)
	switch node_text(data) {
	case "all", "simplify":
		binary.rz_bin_demangle_with_flags(core.bin, .Simplify)
	case "base":
		binary.rz_bin_demangle_with_flags(core.bin, .Base)
	case:
		util.rz_log(#procedure, #file, #line, .Error, nil, "config: invalid option for bin.demangle.flags\n")
		return false
	}
	return true
}

@(private)
set_bin_dbginfo :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).bin.want_dbginfo = node_boolean(data)
	return true
}

@(private)
set_bin_dbginfo_dwo_path :: proc "c" (user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	file := binary.rz_bin_cur(core.bin)
	if !util.str_is_empty(node_text(data)) && file != nil {
		rz_core_bin_apply_dwarf(core, file)
	}
	return true
}

@(private)
set_bin_prefix :: proc "c" (user, data: rawptr) -> c.bool {
	bin := (^Core)(user).bin
	value := node_text(data)
	if value != "auto" {
		replace_text(&bin.prefix, nil if util.str_is_empty(value) else value)
		return true
	}
	if bin.file == nil {
		return false
	}
	name := util.rz_str_dup(util.rz_file_basename(bin.file))
	if name == nil {
		return false
	}
	util.rz_name_filter(([^]u8)(name), c.int(libc.strlen(name)), true)
	util.rz_str_filter(([^]u8)(name))
	util.free(rawptr(bin.prefix))
	bin.prefix = name
	return true
}

@(private)
set_bin_strings :: proc "c" (user, data: rawptr) -> c.bool {
	rules := &(^Core)(user).bin.filter_rules
	if node_boolean(data) {
		rules^ |= binary.BIN_REQ_STRINGS
	} else {
		rules^ &= ~u64(binary.BIN_REQ_STRINGS)
	}
	return true
}

@(private)
set_bin_hashes_default :: proc "c" (user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	if asks_for_options(user, data) {
		cons.rz_cons_printf(
			core.cons,
			"Multiple algorithms can be specified in a comma-separated list (no spaces).\n",
		)
		return false
	}
	util.rz_list_free(core.bin.default_hashes)
	core.bin.default_hashes = util.rz_str_split_duplist(node_text(data), ",", true)
	if core.bin.default_hashes == nil {
		core.bin.default_hashes = util.rz_list_new()
	}
	return true
}

@(private)
set_bin_usextr :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).bin.use_xtr = node_boolean(data)
	return true
}

@(private)
set_bin_at :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).binat = node_boolean(data)
	return true
}

@(private)
set_bin_filter :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).bin.filter = node_integer(data)
	return true
}

@(private)
set_bin_demangle :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).bin.demangle = node_boolean(data)
	return true
}

@(private)
set_bin_verbose :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).bin.verbose = node_boolean(data)
	return true
}
