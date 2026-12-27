// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// rz-ar: lists and extracts the members of an archive.
package rz_main

import "core:c"
import "core:c/libc"
import "core:sys/posix"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
EXTRACT_CHUNK_SIZE :: 0x10000

@(private = "file")
Options :: struct {
	// All texts belong to the command line.
	archive:   cstring,
	directory: cstring,
	// Names of members. All of them are selected if it is empty.
	names:     []cstring,
	list_only: bool,
	is_quiet:  bool,
}

@(private = "file")
Statistics :: struct {
	matched, extracted, failed: c.int,
}

@(rodata, private = "file")
OPTIONS := [?]cstring {
	"-h", "", "Show this help",
	"-l", "", "List matching members",
	"-o", "dir", "Set output directory (default .)",
	"-q", "", "Quiet mode",
	"-v", "", "Show version information",
}

@(private = "file")
print_help :: proc "contextless" () {
	libc.printf(TITLE_COLOR + "Usage: " + TITLE_RESET + "rz-ar [-hlqv] [-o outdir] archive [member ...]\n")
	util.rz_print_colored_help(&OPTIONS[0], len(OPTIONS), false)
}

// Returns false if the program ends here, with exit_code.
@(private = "file")
parse_options :: proc "contextless" (options: ^Options, argc: c.int, argv: [^]cstring) -> (exit_code: c.int, ok: bool) {
	state: util.Getopt
	util.rz_getopt_init(&state, argc, argv, raw_data(string("hlo:qv")))
	for {
		letter := util.rz_getopt_next(&state)
		switch letter {
		case -1:
			if state.ind >= argc {
				log_tool_error("rz-ar: missing archive path\n")
				print_help()
				return 1, false
			}
			options.archive = argv[state.ind]
			options.names = argv[state.ind + 1:argc]
			return 0, true
		case 'h':
			print_help()
			return 0, false
		case 'l':
			options.list_only = true
		case 'o':
			options.directory = state.arg
		case 'q':
			options.is_quiet = true
		case 'v':
			return print_tool_version("rz-ar"), false
		case:
			log_tool_error("rz-ar: invalid option -%c\n", letter)
			print_help()
			return 1, false
		}
	}
}

// The path of a member below the output directory, which it cannot leave: without empty
// parts, "." and "..", and '_' for characters which are not safe. Allocated, nil if nothing
// is left.
@(private = "file")
safe_member_path :: proc "contextless" (name: cstring) -> cstring {
	path := util.rz_file_path_local_to_unix(name)
	if path == nil {
		return nil
	}
	defer util.free(path)
	util.rz_str_replace_char(path, '\\', '/')

	// The result is never longer than its source, so it is written into the same buffer.
	source := string(cstring(path))
	length := 0
	for part_start := 0; part_start < len(source); {
		part_end := part_start
		for part_end < len(source) && source[part_end] != '/' {
			part_end += 1
		}
		part := source[part_start:part_end]
		part_start = part_end + 1
		switch part {
		case "", ".":
		case "..":
			for length > 0 {
				length -= 1
				if path[length] == '/' {
					break
				}
			}
		case:
			if length > 0 {
				path[length] = '/'
				length += 1
			}
			for i in 0 ..< len(part) {
				character := part[i]
				is_safe := character >= ' ' && character <= '~' && character != ':'
				path[length] = character if is_safe else '_'
				length += 1
			}
		}
	}
	return util.rz_str_ndup(path, length) if length > 0 else nil
}

@(private = "file")
is_selected :: proc "contextless" (names: []cstring, member_name, path: cstring) -> bool {
	member_base := util.rz_file_basename(member_name)
	base := util.rz_file_basename(path)
	for name in names {
		if name == member_name || name == path || name == member_base || name == base {
			return true
		}
	}
	return len(names) == 0
}

// Returns path, with a number at the end if it exists. Allocated.
@(private = "file")
unused_path :: proc "contextless" (path: cstring) -> cstring {
	is_unused :: proc "contextless" (path: cstring) -> bool {
		return !util.rz_file_exists(path) && !util.rz_file_is_directory(path)
	}
	if is_unused(path) {
		return util.rz_str_dup(path)
	}
	for i: c.int = 1;; i += 1 {
		candidate := util.rz_str_newf("%s.%d", path, i)
		if candidate == nil || is_unused(candidate) {
			return candidate
		}
		util.free(rawptr(candidate))
	}
}

@(private = "file")
write_member :: proc "contextless" (member: ^io.Archive_Member, path: cstring) -> bool {
	size := member.end - member.start
	if size == 0 {
		return bool(util.rz_file_dump(path, nil, 0, false))
	}
	chunk := ([^]u8)(libc.malloc(EXTRACT_CHUNK_SIZE))
	if chunk == nil {
		return false
	}
	defer util.free(chunk)
	for offset: u64 = 0; offset < size; {
		length := io.ar_read_at(member, offset, chunk, c.int(min(size - offset, EXTRACT_CHUNK_SIZE)))
		if length <= 0 || !util.rz_file_dump(path, chunk, length, offset > 0) {
			return false
		}
		offset += u64(length)
	}
	return true
}

// path is relative to the output directory.
@(private = "file")
extract_member :: proc "contextless" (options: Options, member: ^io.Archive_Member, path: cstring) -> bool {
	wanted := util.rz_file_path_join(options.directory, path)
	defer util.free(wanted)
	output := unused_path(cstring(wanted)) if wanted != nil else nil
	if output == nil {
		return false
	}
	defer util.free(rawptr(output))
	directory := util.rz_file_dirname(output)
	defer util.free(directory)
	if directory == nil || !util.rz_sys_mkdirp(cstring(directory)) {
		return false
	}
	if !write_member(member, output) {
		log_tool_error("rz-ar: failed to extract '%s'\n", output)
		return false
	}
	if !options.is_quiet {
		libc.printf("%s\n", output)
	}
	return true
}

@(private = "file")
process_member :: proc "contextless" (options: Options, member: ^io.Archive_Member, statistics: ^Statistics) {
	path := safe_member_path(member.name)
	if path == nil {
		statistics.failed += 1
		return
	}
	defer util.free(rawptr(path))
	switch {
	case !is_selected(options.names, member.name, path):
		return
	case options.list_only:
		libc.printf("%s\n", path)
	case extract_member(options, member, path):
		statistics.extracted += 1
	case:
		statistics.failed += 1
	}
	statistics.matched += 1
}

@(export)
rz_main_rz_ar :: proc "c" (argc: c.int, argv: [^]cstring) -> c.int {
	options := Options {
		directory = ".",
	}
	if exit_code, ok := parse_options(&options, argc, argv); !ok {
		return exit_code
	}
	members := io.ar_open_all(options.archive, c.int(posix.O_RDONLY))
	if members == nil {
		log_tool_error("rz-ar: cannot open archive '%s'\n", options.archive)
		return 1
	}
	defer util.rz_list_free(members)
	if !options.list_only && !util.rz_sys_mkdirp(options.directory) {
		log_tool_error("rz-ar: cannot create output directory '%s'\n", options.directory)
		return 1
	}

	statistics: Statistics
	for node := members.head; node != nil; node = node.next {
		process_member(options, (^io.Archive_Member)(node.val), &statistics)
	}
	if statistics.matched == 0 {
		log_tool_error("rz-ar: no matching members\n")
		return 1
	}
	if !options.list_only && !options.is_quiet {
		suffix: cstring = " with failures" if statistics.failed > 0 else ""
		libc.printf("extracted %d file(s)%s\n", statistics.extracted, suffix)
	}
	return 1 if statistics.failed > 0 else 0
}
