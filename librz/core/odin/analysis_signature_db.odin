// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Lists and applies the FLIRT signatures of the database.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import sign "rz:sign/odin"
import util "rz:util/odin"

// Mirrors RZ_SIGDB.
@(private = "file")
SIGNATURE_DIRECTORY :: #config(RZ_SIGDB, "share/rizin/sigdb")

@(private = "file")
add_signatures :: proc "contextless" (
	database: ^sign.Signature_Database,
	path: cstring,
	with_details: c.bool,
) {
	if util.str_is_empty(path) || !util.rz_file_is_directory(path) {
		return
	}
	if added := sign.rz_sign_sigdb_load_database(path, with_details); added != nil {
		sign.rz_sign_sigdb_merge(database, added)
		sign.rz_sign_sigdb_free(added)
	}
}

// Returns a list of ^sign.Signature_Entry from the directories of the user, the system, the
// extra prefix and flirt.sigdb.path.
@(export)
rz_core_analysis_sigdb_list :: proc "c" (core: ^Core, with_details: c.bool) -> ^util.List {
	if !util.precondition(core != nil) {
		return nil
	}
	database := sign.rz_sign_sigdb_new()
	if database == nil {
		return nil
	}
	defer sign.rz_sign_sigdb_free(database)
	settings := core.config
	if config.rz_config_get_b(settings, "flirt.sigdb.load.home") {
		path := util.rz_path_home_prefix(SIGNATURE_DIRECTORY)
		add_signatures(database, cstring(path), with_details)
		util.free(path)
	}
	if config.rz_config_get_b(settings, "flirt.sigdb.load.system") {
		path := util.rz_path_system(core.sys_path, SIGNATURE_DIRECTORY)
		if path == nil {
			return util.rz_list_new()
		}
		add_signatures(database, cstring(path), with_details)
		util.free(path)
	}
	if config.rz_config_get_b(settings, "flirt.sigdb.load.extra") {
		path := util.rz_path_extra(SIGNATURE_DIRECTORY)
		add_signatures(database, cstring(path), with_details)
		util.free(path)
	}
	add_signatures(
		database,
		config.rz_config_get(settings, "flirt.sigdb.path"),
		with_details,
	)
	list := sign.rz_sign_sigdb_list(database)
	// The list owns the entries now
	database.entries.options.finalize = nil
	return list
}

// Adds a row for each signature file.
@(export)
rz_core_analysis_sigdb_print :: proc "c" (core: ^Core, table: ^util.Table) {
	if !util.precondition(core != nil && table != nil) {
		return
	}
	list := rz_core_analysis_sigdb_list(core, true)
	if list == nil {
		return
	}
	util.rz_table_set_columnsf(
		table,
		"ssnsns",
		cstring("bin"),
		cstring("arch"),
		cstring("bits"),
		cstring("name"),
		cstring("modules"),
		cstring("details"),
	)
	for node := list.head; node != nil; node = node.next {
		entry := (^sign.Signature_Entry)(node.val)
		util.rz_table_add_rowf(
			table,
			"ssnsns",
			entry.bin_name,
			entry.arch_name,
			u64(entry.arch_bits),
			entry.base_name,
			u64(entry.n_modules),
			entry.details,
		)
	}
	util.rz_list_free(list)
}

// What the signatures have to be for.
@(private = "file")
Signature_Target :: struct {
	// Part of the path, or empty to use the other fields
	filter:       cstring,
	format:       cstring,
	architecture: cstring,
	bits:         u64,
	// Whether the signatures for C++ do not lead to many wrong names
	allows_cxx:   bool,
}

// The name of the format in the database.
@(private = "file")
signature_format :: proc "contextless" (plugin: cstring) -> cstring {
	switch plugin {
	case "elf64":
		return "elf"
	case "pe64", "coff":
		// Objects of PE files are COFF
		return "pe"
	}
	return plugin
}

@(private = "file")
is_signature_for :: proc "contextless" (
	entry: ^sign.Signature_Entry,
	target: ^Signature_Target,
) -> bool {
	if !util.str_is_empty(target.filter) {
		return libc.strstr(entry.short_path, target.filter) != nil
	}
	return(
		entry.bin_name == target.format &&
		entry.arch_name == target.architecture &&
		u64(entry.arch_bits) == target.bits \
	)
}

// Applies the matching files.
@(private = "file")
apply_signatures :: proc "contextless" (
	core: ^Core,
	target: ^Signature_Target,
	architecture: u8,
) -> (
	is_found: bool,
	is_failed: bool,
) {
	is_filtered := !util.str_is_empty(target.filter)
	list := rz_core_analysis_sigdb_list(core, false)
	if list == nil {
		return true, true
	}
	defer util.rz_list_free(list)
	for node := list.head; node != nil; node = node.next {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		entry := (^sign.Signature_Entry)(node.val)
		if !is_signature_for(entry, target) {
			continue
		}
		is_found = true
		if is_filtered {
			cons.rz_cons_printf(
				core.cons,
				"Applying %s/%s/%u/%s signature file\n",
				entry.bin_name,
				entry.arch_name,
				entry.arch_bits,
				entry.base_name,
			)
		} else {
			if !target.allows_cxx && libc.strstr(entry.base_name, "c++") != nil {
				continue
			}
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Info,
				nil,
				"Applying %s signature file\n",
				entry.short_path,
			)
		}
		// The other files are applied also after an error
		if !sign.rz_sign_flirt_apply((^sign.Analysis)(core.analysis), entry.file_path, architecture) {
			is_failed = true
		}
	}
	return
}

// Applies the signatures to the functions. The level is the one of the messages which say why
// nothing is applied.
@(private)
apply_signature_db :: proc "contextless" (
	core: ^Core,
	n_applied: ^c.int,
	filter: cstring,
	level: util.Log_Level,
) -> bool {
	if n_applied != nil {
		n_applied^ = 0
	}
	is_filtered := !util.str_is_empty(filter)
	target := Signature_Target {
		filter = filter,
	}
	if !is_filtered {
		object := binary.rz_bin_cur_object(core.bin) if core.bin != nil else nil
		if object == nil || object.plugin == nil {
			util.rz_log(
				#procedure,
				#file,
				#line,
				level,
				nil,
				"core: Cannot apply signatures due to unknown bin type\n",
			)
			return false
		}
		target.format = signature_format(object.plugin.name)
		target.allows_cxx = object.lang == .Cxx || object.lang == .Rust
	}
	target.architecture = config.rz_config_get(core.config, "asm.arch")
	target.bits = config.rz_config_get_i(core.config, "asm.bits")
	architecture := rz_core_flirt_arch_from_name(target.architecture)
	if !is_filtered && architecture >= sign.FLIRT_ARCH_ANY {
		util.rz_log(
			#procedure,
			#file,
			#line,
			level,
			nil,
			"core: Cannot apply signatures due to unknown FLIRT arch (%s)\n",
			target.architecture,
		)
		return false
	}
	// Once here instead of for each file
	if arch.rz_analysis_function_list_size(core.analysis) < 1 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			level,
			nil,
			"FLIRT: There are no analyzed functions. Have you run 'aa'?\n",
		)
		return false
	}
	flags_before := flag.rz_flag_count(core.flags, "flirt")
	is_found, is_failed := apply_signatures(core, &target, architecture)
	if n_applied != nil {
		n_applied^ = flag.rz_flag_count(core.flags, "flirt") - flags_before
	}
	if is_found || util.rz_interrupt_is_breaked(core.intr) {
		return !is_failed
	}
	if is_filtered {
		util.rz_log(
			#procedure,
			#file,
			#line,
			level,
			nil,
			"core: No signature file found in the sigdb for '%s'\n",
			filter,
		)
	} else {
		util.rz_log(
			#procedure,
			#file,
			#line,
			level,
			nil,
			"core: No signature file found in the sigdb for %s/%s/%llu\n",
			target.format,
			target.architecture,
			target.bits,
		)
	}
	return false
}

// Applies the signatures whose path contains the filter, or without one those for the format,
// architecture and bits of the file. Returns false and logs why if that does not work.
@(export)
rz_core_analysis_sigdb_apply :: proc "c" (
	core: ^Core,
	n_applied: ^c.int,
	filter: cstring,
) -> c.bool {
	if !util.precondition(core != nil) {
		return false
	}
	return c.bool(apply_signature_db(core, n_applied, filter, .Error))
}
