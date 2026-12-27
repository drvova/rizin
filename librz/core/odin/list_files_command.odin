// SPDX-FileCopyrightText: 2021 Dhruv Maroo <dhruvmaru007@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The command ls.
package rz_core

import "core:c"
import "core:c/libc"
import "core:sys/posix"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file")
Listing_Format :: enum {
	Columns,
	Long,
	Json,
	Quiet,
	Emoji,
}

@(private = "file")
COLUMNS :: 4

@(private = "file")
Listing :: struct {
	format: Listing_Format,
	output: util.String_Buffer,
	// Only for Json
	pj:     ^util.Pj,
	count:  int,
}

@(private = "file")
File_Details :: struct {
	is_directory: bool,
	size:         u64,
	uid, gid:     c.int,
	permissions:  c.int,
	// Like in the output of ls -l
	kind:         u8,
	// Of the owner
	access:       cstring,
	is_link:      bool,
	is_set_uid:   bool,
}

@(private = "file")
kind_of :: proc "contextless" (mode: posix.mode_t) -> u8 {
	switch {
	case posix.S_ISCHR(mode):
		return 'c'
	case posix.S_ISBLK(mode):
		return 'b'
	case posix.S_ISLNK(mode):
		return 'l'
	case posix.S_ISFIFO(mode):
		return 'p'
	case posix.S_ISSOCK(mode):
		return 's'
	}
	return '-'
}

@(private = "file")
owner_access :: proc "contextless" (mode: posix.mode_t, permissions: c.int) -> cstring {
	if .ISUID not_in mode {
		return util.rz_str_rwx_i(permissions >> 6)
	}
	@(static, rodata)
	SET_UID := [8]cstring{"--S", "--s", "-wS", "-ws", "r-S", "r-s", "rwS", "rws"}
	return SET_UID[(permissions >> 6) & 7]
}

@(private = "file")
file_details :: proc "contextless" (path: cstring) -> File_Details {
	is_directory := bool(util.rz_file_is_directory(path))
	details := File_Details {
		is_directory = is_directory,
		size         = util.rz_file_size(path),
		permissions  = 0o755 if is_directory else 0o644,
		kind         = 'd' if is_directory else '-',
		access       = "-",
	}
	status: posix.stat_t
	if posix.lstat(path, &status) != .OK {
		return details
	}
	details.uid = c.int(status.st_uid)
	details.gid = c.int(status.st_gid)
	details.permissions = c.int(transmute(posix._mode_t)status.st_mode) & 0o777
	details.access = owner_access(status.st_mode, details.permissions)
	details.is_link = bool(posix.S_ISLNK(status.st_mode))
	details.is_set_uid = .ISUID in status.st_mode
	if !is_directory {
		details.kind = kind_of(status.st_mode)
	}
	return details
}

@(private = "file")
emoji_of :: proc "contextless" (name: cstring, details: ^File_Details) -> cstring {
	switch {
	case details.is_directory:
		return "📁"
	case details.is_link:
		return "📎"
	case details.is_set_uid:
		return "🔼"
	case util.rz_str_casestr(name, ".jpg") != nil,
	     util.rz_str_casestr(name, ".png") != nil,
	     util.rz_str_casestr(name, ".gif") != nil:
		return "🌅"
	case ([^]u8)(name)[0] == '.':
		return "👀"
	}
	return "  "
}

// path is printed without "./" at its start, name only in JSON.
@(private = "file")
list_file :: proc "contextless" (listing: ^Listing, path, name: cstring) {
	shown := path
	if util.rz_str_startswith(path, "./") {
		shown = cstring(([^]u8)(path)[2:])
	}
	details := file_details(path)
	suffix: cstring = "/" if details.is_directory else ""
	index := listing.count
	listing.count += 1
	if ([^]u8)(shown)[0] == 0 && !details.is_directory {
		return
	}
	output := &listing.output
	switch listing.format {
	case .Columns:
		full_name := util.rz_str_newf("%s%s", shown, suffix)
		separator: cstring = "\n" if (index + 1) % COLUMNS == 0 else "  "
		util.rz_strbuf_appendf(output, "%18s%s", full_name, separator)
		util.free(rawptr(full_name))
	case .Quiet:
		util.rz_strbuf_appendf(output, "%s%s\n", shown, suffix)
	case .Emoji:
		util.rz_strbuf_appendf(output, "%s %s%s\n", emoji_of(shown, &details), shown, suffix)
	case .Long:
		util.rz_strbuf_appendf(
			output,
			"%c%s%s%s  1 %4d:%-4d  %-10llu  %s%s\n",
			c.int(details.kind),
			details.access,
			util.rz_str_rwx_i((details.permissions >> 3) & 7),
			util.rz_str_rwx_i(details.permissions & 7),
			details.uid,
			details.gid,
			details.size,
			shown,
			suffix,
		)
	case .Json:
		pj := listing.pj
		util.pj_o(pj)
		util.pj_ks(pj, "name", name)
		util.pj_kn(pj, "size", details.size)
		util.pj_ki(pj, "uid", details.uid)
		util.pj_ki(pj, "gid", details.gid)
		util.pj_ki(pj, "perm", details.permissions)
		util.pj_kb(pj, "isdir", c.bool(details.is_directory))
		util.pj_end(pj)
	}
}

// Lists the files in the directory whose names match the pattern.
@(private = "file")
list_directory :: proc "contextless" (listing: ^Listing, directory, pattern: cstring) {
	if listing.format == .Json {
		util.pj_a(listing.pj)
	}
	defer if listing.format == .Json {
		util.pj_end(listing.pj)
	}
	files := util.rz_sys_dir(directory)
	if files == nil {
		return
	}
	defer util.rz_list_free(files)
	separator: cstring = "" if util.rz_str_endswith(directory, "/") else "/"
	for node := files.head; node != nil; node = node.next {
		name := cstring(node.val)
		if !util.rz_str_glob(name, pattern) {
			continue
		}
		path := util.rz_str_newf("%s%s%s", directory, separator, name)
		if path == nil {
			return
		}
		list_file(listing, path, name)
		util.free(rawptr(path))
	}
}

// path is a directory, a file or a directory with a pattern for the names.
@(private = "file")
list_path :: proc "contextless" (listing: ^Listing, path: cstring) {
	if util.rz_file_is_directory(path) {
		list_directory(listing, path, "*")
		return
	}
	slash := libc.strrchr(([^]u8)(path), '/')
	if slash == nil {
		list_directory(listing, ".", path)
		return
	}
	// The directory of `/name` is the root
	length := max(int(uintptr(slash) - uintptr(rawptr(path))), 1)
	directory := util.rz_str_ndup(([^]u8)(path), length)
	defer util.free(rawptr(directory))
	if util.rz_file_is_regular(directory) {
		list_file(listing, directory, directory)
		return
	}
	list_directory(listing, directory, cstring(slash[1:]))
}

// Replaces the home directory at the start of the path. The caller owns the result, which is
// nil if there is nothing to replace.
@(private = "file")
expand_home :: proc "contextless" (path: cstring) -> cstring {
	switch {
	case util.rz_str_startswith(path, "~"):
		return cstring(util.rz_path_home_expand(path))
	case util.rz_str_startswith(path, "$home"), util.rz_str_startswith(path, "$HOME"):
		rest := cstring(([^]u8)(path)[len("$home/"):]) if len(path) > len("$home") else nil
		return cstring(util.rz_str_home(rest))
	}
	return nil
}

@(private = "file")
option_format :: proc "contextless" (option: cstring) -> (format: Listing_Format, ok: bool) {
	switch {
	case util.rz_str_startswith(option, "-e"):
		return .Emoji, true
	case util.rz_str_startswith(option, "-q"):
		return .Quiet, true
	case util.rz_str_startswith(option, "-l"):
		return .Long, true
	case util.rz_str_startswith(option, "-j"):
		return .Json, true
	}
	return .Columns, false
}

@(export)
rz_cmd_shell_ls_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	option := data_argument(argc, argv, 1)
	if option != nil && util.rz_str_startswith(option, "-h") {
		libc.fprintf(libc.stderr, "Usage: ls ([-e,-l,-j,-q]) ([path]) # long, json, quiet\n")
		return .Error
	}
	listing: Listing
	path := option
	if option != nil {
		is_option: bool
		listing.format, is_option = option_format(option)
		if is_option {
			path = data_argument(argc, argv, 2)
		}
	}
	if util.str_is_empty(path) {
		path = "."
	}
	expanded := expand_home(path)
	defer util.free(rawptr(expanded))
	if expanded != nil {
		path = expanded
	}

	if listing.format == .Json {
		listing.pj = util.pj_new()
		if listing.pj == nil {
			return .Error
		}
		list_path(&listing, path)
		cons.rz_cons_strcat(core.cons, cstring(util.pj_string(listing.pj)))
		util.pj_free(listing.pj)
		return .Ok
	}

	util.rz_strbuf_init(&listing.output)
	defer util.rz_strbuf_fini(&listing.output)
	list_path(&listing, path)
	if listing.format == .Columns && listing.count % COLUMNS != 0 {
		util.rz_strbuf_append(&listing.output, "\n")
	}
	if listing.count == 0 {
		return .Error
	}
	cons.rz_cons_strcat(core.cons, cstring(util.rz_strbuf_get(&listing.output)))
	return .Ok
}
