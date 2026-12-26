// SPDX-FileCopyrightText: 2021-2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

// rz-diff: unified diffs of bytes, lines, lists and the output of commands.
package rz_main

import "core:c"
import "core:c/libc"
import binary "rz:bin/odin"
import core "rz:core/odin"
import diff "rz:diff/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_core_free :: proc(core: ^core.Core) ---
	rz_core_cmd_str :: proc(core: ^core.Core, command: cstring) -> [^]u8 ---
}

// Frees diff, which can borrow what it compares. A failure to create it is nil.
@(private = "file")
print_diff :: proc "contextless" (options: ^Diff_Options, difference: ^diff.Diff) -> bool {
	if difference == nil {
		return false
	}
	defer diff.rz_diff_free(difference)
	if options.mode == .JSON {
		json := diff.rz_diff_unified_json(
			difference,
			options.files[0],
			options.files[1],
			options.show_time,
		)
		if json == nil {
			return false
		}
		defer util.pj_free(json)
		libc.printf("%s\n", util.pj_string(json))
		return true
	}
	text := diff.rz_diff_unified_text(
		difference,
		options.files[0],
		options.files[1],
		options.show_time,
		options.colors,
	)
	if text == nil {
		return false
	}
	defer util.free(text)
	libc.puts(cstring(text))
	return true
}

@(private = "file")
diff_contents :: proc "contextless" (options: ^Diff_Options) -> bool {
	a := read_whole_file(options.files[0]) or_return
	defer util.free(raw_data(a))
	b := read_whole_file(options.files[1]) or_return
	defer util.free(raw_data(b))
	if options.type == .Lines {
		return print_diff(options, diff.rz_diff_lines_new(cstring(raw_data(a)), cstring(raw_data(b)), nil))
	}
	return print_diff(
		options,
		diff.rz_diff_bytes_new(raw_data(a), u32(len(a)), raw_data(b), u32(len(b))),
	)
}

@(private = "file")
run_command :: proc "contextless" (options: ^Diff_Options, command, path: cstring) -> (output: [^]u8, ok: bool) {
	if state, is_open := open_core(options, path); is_open {
		defer rz_core_free(state)
		if options.analyze_all {
			// The command can also be useful without the functions.
			analyze_core(options, state, path)
		}
		output = rz_core_cmd_str(state, command)
	}
	if output == nil {
		log_tool_error("rz-diff: error, cannot execute command '%s' on file '%s'\n", command, path)
		return
	}
	return output, true
}

@(private = "file")
diff_commands :: proc "contextless" (options: ^Diff_Options) -> bool {
	a := run_command(options, options.inputs[0], options.files[0]) or_return
	defer util.free(a)
	b := run_command(options, options.inputs[1], options.files[1]) or_return
	defer util.free(b)
	return print_diff(options, diff.rz_diff_lines_new(cstring(a), cstring(b), nil))
}

@(private = "file")
list_of :: proc "contextless" (object: ^binary.Bin_Object, type: Diff_Type) -> ^util.Pointer_Vector {
	#partial switch type {
	case .Classes:
		return object.classes
	case .Entries:
		return object.entries
	case .Fields:
		return object.fields
	case .Imports:
		return object.imports
	case .Libraries:
		return object.libs
	case .Sections:
		return object.sections
	case .Strings:
		return binary.rz_bin_object_get_strings(object)
	case .Symbols:
		return object.symbols
	}
	return nil
}

// user is the diff.Compare.
@(private = "file")
compare_for_sort :: proc "c" (a, b, user: rawptr) -> c.int {
	return (diff.Compare)(user)(a, b)
}

@(private = "file")
list_element :: proc "c" (array: rawptr, index: u32) -> rawptr {
	return util.pointers((^util.Pointer_Vector)(array))[index]
}

// The lists are sorted first, because their order in a file has no meaning.
@(private = "file")
diff_lists :: proc "contextless" (options: ^Diff_Options) -> bool {
	kind := DIFF_LIST_KINDS[options.type]
	methods := kind.methods
	order := methods.compare
	if options.compare_addresses && kind.addressed.compare != nil {
		methods = kind.addressed
		if kind.sort_addressed {
			order = methods.compare
		}
	}

	files: [2]Parsed_File
	defer for file in files {
		close_parsed_file(file)
	}
	for path, i in options.files {
		files[i] = open_parsed_file(path) or_return
	}
	lists: [2]^util.Pointer_Vector
	for file, i in files {
		lists[i] = list_of(file.object, options.type)
		if lists[i] == nil {
			log_tool_error("rz-diff: error, cannot get %s from '%s'\n", kind.name, file.path)
			return false
		}
	}
	for list in lists {
		util.rz_pvector_sort(list, compare_for_sort, rawptr(order))
	}

	callbacks := diff.Methods {
		elem_at   = list_element,
		elem_hash = methods.hash,
		compare   = methods.compare,
		stringify = methods.stringify,
	}
	return print_diff(
		options,
		diff.rz_diff_generic_new(
			lists[0],
			u32(len(util.pointers(lists[0]))),
			lists[1],
			u32(len(util.pointers(lists[1]))),
			&callbacks,
		),
	)
}

diff_unified :: proc "contextless" (options: ^Diff_Options) -> bool {
	#partial switch options.type {
	case .Bytes, .Lines:
		return diff_contents(options)
	case .Command:
		return diff_commands(options)
	}
	return diff_lists(options)
}
