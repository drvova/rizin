// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The command `fg`, which shows the names of the flags as a tree of common prefixes.
package rz_core

import "core:c"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import util "rz:util/odin"

@(private = "file")
common_length :: proc "contextless" (first, second: string) -> int {
	length := min(len(first), len(second))
	for index in 0 ..< length {
		if first[index] != second[index] {
			return index
		}
	}
	return length
}

@(private = "file")
starts_with :: proc "contextless" (name, prefix: string) -> bool {
	return len(name) >= len(prefix) && name[:len(prefix)] == prefix
}

// The number of characters after which the name differs from the others with the prefix. The search
// ends at the first name which has more in common with it than the ones before.
@(private = "file")
branch_length :: proc "contextless" (names: []string, name, prefix: string) -> int {
	length := len(name)
	for other in names {
		if !starts_with(other, prefix) {
			continue
		}
		common := common_length(name, other)
		if common > length {
			break
		}
		length = common
	}
	return length
}

// The longest common start of all names with the prefix. At least one name must have it.
@(private = "file")
longest_common_start :: proc "contextless" (names: []string, prefix: string) -> string {
	start: string
	for name in names {
		if !starts_with(name, prefix) {
			continue
		}
		start = name if start == "" else start[:common_length(start, name)]
	}
	return start
}

@(private = "file")
contains_name :: proc "contextless" (names: []string, name: string) -> bool {
	for other in names {
		if other == name {
			return true
		}
	}
	return false
}

// Writes the nodes below the prefix to children, which has space for all names. They are slices of
// the names.
@(private = "file")
find_children :: proc "contextless" (
	core: ^Core,
	names: []string,
	prefix: string,
	children: []string,
) -> []string {
	count := 0
	for name in names {
		if !starts_with(name, prefix) {
			continue
		}
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		branch := name[:min(branch_length(names, name, prefix) + 1, len(name))]
		child := longest_common_start(names, branch)
		if child != prefix && !contains_name(children[:count], child) {
			children[count] = child
			count += 1
		}
	}
	return children[:count]
}

@(private = "file")
print_children :: proc "contextless" (core: ^Core, names: []string, prefix: string) {
	name := util.rz_str_ndup(raw_data(prefix), len(prefix))
	is_flag := flag.rz_flag_get(core.flags, name) != nil
	util.free(rawptr(name))
	if is_flag {
		return
	}
	buffer := ([^]string)(util.calloc(len(names) + 1, size_of(string)))
	if buffer == nil {
		return
	}
	defer util.free(buffer)
	for child in find_children(core, names, prefix, buffer[:len(names)]) {
		rest := child[len(prefix):]
		cons.rz_cons_printf(
			core.cons,
			"%*s %.*s\n",
			c.int(len(prefix)),
			cstring(""),
			c.int(len(rest)),
			raw_data(rest),
		)
		print_children(core, names, child)
	}
}

@(private = "file")
append_flag :: proc "c" (item: ^flag.Flag_Item, user: rawptr) -> c.bool {
	util.rz_list_append((^util.List)(user), item)
	return true
}

@(export)
rz_flag_graph_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	items := util.rz_list_newf(nil)
	if items == nil {
		return .Error
	}
	defer util.rz_list_free(items)
	flag.rz_flag_foreach_space(core.flags, core.flags.spaces.current, append_flag, items)
	names := ([^]string)(util.calloc(c.size_t(items.length) + 1, size_of(string)))
	if names == nil {
		return .Error
	}
	defer util.free(names)
	count := 0
	for node := items.head; node != nil; node = node.next {
		names[count] = string((^flag.Flag_Item)(node.val).name)
		count += 1
	}
	print_children(core, names[:count], string(text_or_empty(argv[1])))
	return .Ok
}
