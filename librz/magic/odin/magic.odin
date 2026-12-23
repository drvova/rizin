// SPDX-FileCopyrightText: 2011-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_magic

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(export)
rz_magic_version :: proc "c" () -> cstring {
	return util.RZ_VERSION
}

@(export)
rz_magic_new :: proc "c" () -> ^Magic {
	return (^Magic)(util.calloc(1, size_of(Magic)))
}

@(private = "file")
free_node :: proc "c" (node: ^util.RB_Node, user: rawptr) {
	free_rule((^Rule)(node))
}

@(export)
rz_magic_free :: proc "c" (magic: ^Magic) {
	if magic == nil {
		return
	}
	util.free(rawptr(magic.path))
	util.rz_rbtree_free(magic.rules, free_node, nil)
	util.rz_rbtree_free(magic.named_rules, free_node, nil)
	util.rz_regex_free(magic.format_short)
	util.rz_regex_free(magic.format_long)
	util.rz_regex_free(magic.format_quad)
	util.rz_regex_free(magic.format_float)
	util.rz_regex_free(magic.format_string)
	util.free(magic)
}

@(private = "file")
load_path :: proc "contextless" (magic: ^Magic, path: cstring) -> bool {
	file := libc.fopen(path, "r")
	if file == nil {
		return false
	}
	defer libc.fclose(file)
	return load_file(magic, file)
}

// Add the rules of a file, or of all files in a directory, to those which magic
// already has. Returns false if a file cannot be opened. Invalid rules are
// skipped.
@(export)
rz_magic_load :: proc "c" (magic: ^Magic, path: cstring) -> c.bool {
	if !util.precondition(magic != nil && path != nil) {
		return false
	}
	// path may be the current path.
	copied := util.rz_str_dup(path)
	util.free(rawptr(magic.path))
	magic.path = copied
	if copied == nil {
		return false
	}
	if !util.rz_file_is_directory(copied) {
		return c.bool(load_path(magic, copied))
	}
	files := util.rz_sys_dir(copied)
	if files == nil {
		return false
	}
	defer util.rz_list_free(files)
	for item := files.head; item != nil; item = item.next {
		name := cstring(item.val)
		if name == "." || name == ".." {
			continue
		}
		file := cstring(util.rz_file_path_join(copied, name))
		defer util.free(rawptr(file))
		if !load_path(magic, file) {
			util.rz_log(#procedure, #file, #line, .Warn, nil, "Failed to load magic file '%s'.\n", file)
			return false
		}
	}
	return true
}

// Returns the description of the data, which the caller frees, or nil if no
// rule matches.
@(export)
rz_magic_buffer :: proc "c" (magic: ^Magic, data: [^]u8, size: c.size_t) -> cstring {
	if !util.precondition(magic != nil && data != nil) {
		return nil
	}
	if size == 0 {
		return nil
	}
	output := match_data(magic, data[:size], is_text = true)
	if output == nil {
		output = match_data(magic, data[:size], is_text = false)
	}
	return output
}

new_rule :: proc "contextless" () -> ^Rule {
	rule := (^Rule)(util.calloc(1, size_of(Rule)))
	if rule == nil {
		return nil
	}
	rule.children = util.rz_list_new()
	if rule.children == nil {
		util.free(rule)
		return nil
	}
	return rule
}

free_rule :: proc "contextless" (rule: ^Rule) {
	for item := rule.children.head; item != nil; item = item.next {
		free_rule((^Rule)(item.val))
	}
	util.rz_list_free(rule.children)
	util.free(rawptr(rule.type_string))
	util.free(rawptr(rule.result))
	util.free(rawptr(rule.mimetype))
	util.free(rawptr(rule.name))
	util.free(rule.test_string)
	util.free(rule)
}
