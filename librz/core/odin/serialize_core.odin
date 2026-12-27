// SPDX-FileCopyrightText: 2020 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// Saves and loads the namespace "core" of a project, which has:
//   /config, /flags, /marks, /analysis, /debug: written by the libraries
//   /file: the names and the addresses of the binary
//   /seek: the history of seeks
//   offset=<offset>
//   blocksize=<blocksize>
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import debug "rz:debug/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import mark "rz:mark/odin"
import util "rz:util/odin"

// Options which are neither saved nor loaded, because they are experimental and would need
// migrations.
@(rodata, private = "file")
OPTIONS_NOT_SAVED := [?]cstring{"inquiry.comment", "inquiry.trace", "inquiry.threads"}

// Options which are saved for information, but not loaded.
@(rodata, private = "file")
OPTIONS_NOT_LOADED := [?]cstring {
	// Exclude command hooks, external programs, symbol/library loaders, and HTTP server
	// settings from project loading to prevent arbitrary execution and unintended I/O.
	"bin.dbginfo.debug_file_directory",
	"bin.dbginfo.debuginfod",
	"bin.dbginfo.debuginfod_urls",
	"bin.dbginfo.dwo_path",
	"bin.libs",
	"cfg.cpuaffinity", // host/session preference
	"cfg.editor", // host/session preference
	"cfg.exit.errorcode", // session-level batch exit code setting
	"cfg.fortunes", // host/session preference
	"cfg.fortunes.clippy",
	"cfg.fortunes.file",
	"cfg.json.status", // session-level JSON status envelope for rzpipe/batch consumers
	"cfg.user", // host/session preference
	"cmd.bp",
	"cmd.cprompt",
	"cmd.esil.intr",
	"cmd.esil.ioer",
	"cmd.esil.mdev",
	"cmd.esil.step",
	"cmd.esil.stepout",
	"cmd.esil.todo",
	"cmd.esil.trap",
	"cmd.fcn.delete",
	"cmd.fcn.new",
	"cmd.fcn.rename",
	"cmd.gprompt",
	"cmd.hexcursor",
	"cmd.hit",
	"cmd.load",
	"cmd.onsyscall",
	"cmd.open",
	"cmd.prompt",
	"cmd.repeat",
	"cmd.stack",
	"cmd.times",
	"cmd.visual",
	"cmd.vprompt",
	"dbg.profile",
	"dir.home",
	"dir.libs",
	"dir.magic",
	"dir.plugins",
	"dir.prefix",
	"dir.projects",
	"dir.source",
	"dir.tmp",
	"dir.types",
	"http.allow",
	"http.auth",
	"http.authfile",
	"http.bind",
	"http.browser",
	"http.cors",
	"http.dirlist",
	"http.homeroot",
	"http.logfile",
	"http.port",
	"http.root",
	"http.upget",
	"http.upload",
	"http.uri",
	"log.abortlevel", // host/session logging config
	"log.colors",
	"log.events",
	"log.file", // loading log.file from an external project would redirect host log writes
	"log.level",
	"log.show.sources",
	"pdb.autoload",
	"pdb.server",
	"pdb.symstore",
	"prj.compress", // user save-compression preference
	"scr.color",
	"scr.color.args",
	"scr.color.bytes",
	"scr.color.grep",
	"scr.color.ops",
	"scr.color.pipe",
	"scr.html", // session output format; loading true would corrupt plain/pipe output
	"scr.interactive", // especially relevant for Cutter since it needs this to be false
	"scr.null", // loading true would silently suppress all subsequent output
	"scr.pager",
	"scr.prompt", // especially relevant for rzpipe, otherwise loading a project might break the pipe
	"scr.rainbow",
	"scr.tee",
	"scr.utf8",
	"scr.utf8.curvy",
	"ghidra.sleighhome", // also important for Cutter
	"inquiry.comment", // experimental
	"inquiry.trace", // experimental
	"inquiry.threads", // experimental
}

// Like strtoull() with the base 0 in C, which accepts the prefix 0b.
parse_unsigned :: proc "contextless" (text: cstring) -> u64 {
	if digits, is_negative := util.binary_digits(text); digits != nil {
		value := u64(libc.strtoull(digits, nil, 2))
		return -value if is_negative && value != max(u64) else value
	}
	return u64(libc.strtoull(text, nil, 0))
}

@(private = "file")
set_hexadecimal :: proc "contextless" (db: ^util.Sdb, key: cstring, value: u64) {
	text: [32]u8
	util.snprintf(raw_data(&text), size_of(text), "0x%llx", value)
	util.sdb_set(db, key, cstring(raw_data(&text)))
}

// project_file is optional. It is only used to save the path of the binary relative to it.
@(export)
rz_serialize_core_save :: proc "c" (db: ^util.Sdb, core: ^Core, project_file: cstring) {
	save_file(util.sdb_ns(db, "file", 1), core, project_file)
	excluded: [len(OPTIONS_NOT_SAVED) + 1]cstring
	copy(excluded[:], OPTIONS_NOT_SAVED[:])
	config.rz_serialize_config_save(util.sdb_ns(db, "config", 1), core.config, raw_data(&excluded))
	flag.rz_serialize_flag_save(util.sdb_ns(db, "flags", 1), core.flags)
	mark.rz_serialize_mark_save(util.sdb_ns(db, "marks", 1), core.marks)
	arch.rz_serialize_analysis_save(util.sdb_ns(db, "analysis", 1), core.analysis)
	debug.rz_serialize_debug_save(util.sdb_ns(db, "debug", 1), core.dbg)
	rz_serialize_core_seek_save(util.sdb_ns(db, "seek", 1), core)
	set_hexadecimal(db, "offset", core.offset)
	set_hexadecimal(db, "blocksize", u64(core.blocksize))
}

@(private = "file")
load_namespaces :: proc "contextless" (db: ^util.Sdb, core: ^Core, result: ^util.List) -> bool {
	excluded: [len(OPTIONS_NOT_LOADED) + 1]cstring
	copy(excluded[:], OPTIONS_NOT_LOADED[:])
	config_db := find_namespace(db, "config", result)
	if config_db == nil || !config.rz_serialize_config_load(config_db, core.config, raw_data(&excluded)) {
		return false
	}
	flags_db := find_namespace(db, "flags", result)
	if flags_db == nil || !flag.rz_serialize_flag_load(flags_db, core.flags, result) {
		return false
	}
	marks_db := find_namespace(db, "marks", result)
	if marks_db == nil || !mark.rz_serialize_mark_load(marks_db, core.marks, result) {
		return false
	}
	analysis_db := find_namespace(db, "analysis", result)
	if analysis_db == nil || !arch.rz_serialize_analysis_load(analysis_db, core.analysis, result) {
		return false
	}
	debug_db := find_namespace(db, "debug", result)
	if debug_db == nil || !debug.rz_serialize_debug_load(debug_db, core.dbg, result) {
		return false
	}
	seek_db := find_namespace(db, "seek", result)
	return seek_db != nil && bool(rz_serialize_core_seek_load(seek_db, core, result))
}

@(private = "file")
load_number :: proc "contextless" (db: ^util.Sdb, key: cstring, result: ^util.List) -> (value: u64, ok: bool) {
	text := util.sdb_const_get(db, key)
	if util.str_is_empty(text) {
		add_message(result, util.rz_str_newf("missing %s in core", key))
		return 0, false
	}
	return parse_unsigned(text), true
}

// project_file is where the project comes from. It is only used to find the binary.
@(export)
rz_serialize_core_load :: proc "c" (
	db: ^util.Sdb,
	core: ^Core,
	load_bin_io: c.bool,
	project_file: cstring,
	result: ^util.List,
) -> c.bool {
	if load_bin_io {
		file_db := find_namespace(db, "file", result)
		if file_db == nil || !load_file(file_db, core, project_file, result) {
			return false
		}
	}
	load_namespaces(db, core, result) or_return
	core.offset = load_number(db, "offset", result) or_return
	size := load_number(db, "blocksize", result) or_return
	rz_core_block_size(core, u32(size))
	// also when the size did not change, because the offset and the content did
	rz_core_seek(core, core.offset, true)
	return true
}

// Only a single regular file is supported, without the cache and the maps of rz_io. The namespace
// has:
//   raw=<file name as passed to rizin>
//   absolute=<absolute file name>
//   relative=<file name relative to the project file, with slashes>
//   baddr=<base address of the binary>
//   laddr=<address where the file is mapped at (rizin -m)>
@(private = "file")
save_file :: proc "contextless" (db: ^util.Sdb, core: ^Core, project_file: cstring) {
	if !util.precondition(db != nil && core != nil) || core.file == nil {
		return
	}
	descriptor := io.rz_io_desc_get(core.io, core.file.fd)
	if descriptor == nil {
		return
	}
	if descriptor.plugin == nil || descriptor.plugin.name != "default" {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"core: The current file is not loaded as a regular file. This is not supported in projects yet and it will be necessary to manually re-load to use the project.\n",
		)
		return
	}
	if descriptor.uri == nil {
		return
	}
	util.sdb_set(db, "raw", descriptor.uri)
	set_hexadecimal(db, "baddr", binary.rz_bin_get_baddr(core.bin))
	set_hexadecimal(db, "laddr", core.file.loadaddr)
	absolute := cstring(util.rz_file_abspath(descriptor.uri))
	if absolute == nil {
		return
	}
	defer util.free(rawptr(absolute))
	util.sdb_set(db, "absolute", absolute)
	if project_file == nil {
		return
	}
	directory := project_directory(project_file)
	if directory == nil {
		return
	}
	defer util.free(rawptr(directory))
	if relative := cstring(util.rz_file_relpath(directory, absolute)); relative != nil {
		// Only this path makes sense on another machine, so it has a common format.
		portable := cstring(util.rz_file_path_local_to_unix(relative))
		util.free(rawptr(relative))
		if portable != nil {
			util.sdb_set(db, "relative", portable)
			util.free(rawptr(portable))
		}
	}
}

@(private = "file")
project_directory :: proc "contextless" (project_file: cstring) -> cstring {
	absolute := util.rz_file_abspath(project_file)
	if absolute == nil {
		return nil
	}
	defer util.free(absolute)
	return cstring(util.rz_file_dirname(cstring(absolute)))
}

@(private = "file")
restore_relative_path :: proc "contextless" (project_file, relative: cstring) -> cstring {
	directory := project_directory(project_file)
	if directory == nil {
		return nil
	}
	defer util.free(rawptr(directory))
	local := util.rz_file_path_unix_to_local(relative)
	if local == nil {
		return nil
	}
	defer util.free(local)
	return cstring(util.rz_file_abspath_rel(directory, cstring(local)))
}

// Opens the file if it exists. is_loaded is only valid if it does.
@(private = "file")
try_load_file :: proc "contextless" (
	core: ^Core,
	file: cstring,
	base_address, load_address: u64,
	result: ^util.List,
) -> (
	exists, is_loaded: bool,
) {
	if file == nil || !util.rz_file_is_regular(file) {
		return false, false
	}
	if rz_core_file_open(core, file, io.PERM_RX, load_address) == nil {
		add_message(
			result,
			util.rz_str_newf("failed re-open file \"%s\" referenced by project", file),
		)
		return true, false
	}
	rz_core_bin_load(core, file, base_address)
	return true, true
}

@(private = "file")
load_file :: proc "contextless" (
	db: ^util.Sdb,
	core: ^Core,
	project_file: cstring,
	result: ^util.List,
) -> bool {
	rz_core_file_close_fd(core, -1)
	io.rz_io_close_all(core.io)
	binary.rz_bin_file_delete_all(core.bin)

	base_address, load_address := max(u64), u64(0)
	if text := util.sdb_const_get(db, "baddr"); text != nil {
		base_address = parse_unsigned(text)
	}
	if text := util.sdb_const_get(db, "laddr"); text != nil {
		load_address = parse_unsigned(text)
	}
	if relative := util.sdb_const_get(db, "relative"); relative != nil && project_file != nil {
		file := restore_relative_path(project_file, relative)
		exists, is_loaded := try_load_file(core, file, base_address, load_address, result)
		util.free(rawptr(file))
		if exists {
			return is_loaded
		}
	}
	for key in ([2]cstring{"absolute", "raw"}) {
		file := util.sdb_const_get(db, key)
		if exists, is_loaded := try_load_file(core, file, base_address, load_address, result); exists {
			return is_loaded
		}
	}
	add_message(result, util.rz_str_dup("failed to re-locate file referenced by project"))
	return false
}

// Saves an object for each item, the keys are the indices of rz_core_seek_list().
@(export)
rz_serialize_core_seek_save :: proc "c" (db: ^util.Sdb, core: ^Core) {
	if !util.precondition(db != nil && core != nil) {
		return
	}
	list := rz_core_seek_list(core)
	if list == nil {
		return
	}
	defer util.rz_list_free(list)
	for node := list.head; node != nil; node = node.next {
		item := (^Seek_Item)(node.val)
		pj := util.pj_new()
		if pj == nil {
			return
		}
		util.pj_o(pj)
		util.pj_kn(pj, "offset", item.offset)
		util.pj_kn(pj, "cursor", u64(i64(item.cursor)))
		util.pj_kb(pj, "current", item.is_current)
		util.pj_end(pj)
		key: [12]u8
		util.snprintf(raw_data(&key), size_of(key), "%d", item.idx)
		util.sdb_set(db, cstring(raw_data(&key)), cstring(util.pj_string(pj)))
		util.pj_free(pj)
	}
}

@(private = "file")
Seek_Loader :: struct {
	core:        ^Core,
	// Key of the current state, nil before it was found
	current_key: cstring,
	// The undos before the current state, the redos behind it
	items:       ^util.Vector,
}

@(private = "file")
read_seek_item :: proc "contextless" (json: ^util.Json) -> (item: Seek_Item) {
	for child := json.children.first; child != nil; child = child.next {
		switch {
		case child.type == .Integer && child.key == "offset":
			item.offset = child.number.unsigned
		case child.type == .Integer && child.key == "cursor":
			item.cursor = c.int(child.number.signed)
		case child.type == .Boolean && child.key == "current":
			item.is_current = child.number.unsigned != 0
		}
	}
	return item
}

@(private = "file")
load_seek_item :: proc "contextless" (loader: ^Seek_Loader, pair: ^util.SdbKv) -> bool {
	text := util.rz_str_dup(pair.value)
	if text == nil {
		return true
	}
	defer util.free(rawptr(text))
	json := util.rz_json_parse(([^]u8)(text))
	defer util.rz_json_free(json)
	if json == nil || json.type != .Object {
		return false
	}
	item := read_seek_item(json)
	if item.is_current && loader.current_key == nil {
		// The core loads the offset, but not the position of the cursor.
		loader.core.print.cur = item.cursor
		loader.items = &loader.core.seek_history.redos
		loader.current_key = util.rz_str_dup(pair.key)
		return true
	}
	if item.is_current {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"Seek history item \"%s\" marked as current, but current already found at \"%s\"!\n",
			pair.key,
			loader.current_key,
		)
	}
	util.rz_vector_push(loader.items, &item)
	return true
}

@(private = "file")
compare_keys :: proc "c" (a, b, user: rawptr) -> c.int {
	first := libc.strtol((^util.SdbKv)(a).key, nil, 10)
	second := libc.strtol((^util.SdbKv)(b).key, nil, 10)
	return c.int(first > second) - c.int(first < second)
}

// The redos are saved from the closest one to the last one, but kept the other way round.
@(private = "file")
reverse_redos :: proc "contextless" (core: ^Core) {
	redos := &core.seek_history.redos
	items := ([^]Seek_Item)(redos.a)[:redos.len]
	for i in 0 ..< len(items) / 2 {
		other := len(items) - 1 - i
		items[i], items[other] = items[other], items[i]
	}
}

@(private = "file")
raise_history_limit :: proc "contextless" (core: ^Core) {
	count := u64(core.seek_history.undos.len) + u64(core.seek_history.redos.len)
	limit := config.rz_config_get_i(core.config, "cfg.seek.histsize")
	if limit != 0 && limit < count {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"Loaded project seek history exceeds cfg.seek.histsize, increasing that limit.\n",
		)
		config.rz_config_set_i(core.config, "cfg.seek.histsize", count)
	}
}

// Replaces the history. If some items are invalid, the others are loaded.
@(export)
rz_serialize_core_seek_load :: proc "c" (db: ^util.Sdb, core: ^Core, result: ^util.List) -> c.bool {
	if !util.precondition(db != nil && core != nil) {
		return false
	}
	pairs := util.sdb_get_items(db, false)
	if pairs == nil {
		return false
	}
	defer util.rz_pvector_free(pairs)
	util.rz_pvector_sort(pairs, compare_keys, nil)

	rz_core_seek_reset(core)
	core.seek_history.saved_set = false
	loader := Seek_Loader {
		core  = core,
		items = &core.seek_history.undos,
	}
	is_loaded := true
	for pair in ([^]^util.SdbKv)(pairs.v.a)[:pairs.v.len] {
		if !load_seek_item(&loader, pair) {
			is_loaded = false
		}
	}
	util.free(rawptr(loader.current_key))
	if !is_loaded {
		add_message(result, util.rz_str_dup("failed to parse seek history offset from json"))
	}
	reverse_redos(core)
	raise_history_limit(core)
	return c.bool(is_loaded)
}
