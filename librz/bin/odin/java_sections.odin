// SPDX-FileCopyrightText: 2021-2023 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2023 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import io "rz:io/odin"
import util "rz:util/odin"

// Longer names of fields and methods are cut.
@(private = "file")
MAX_MEMBER_NAME :: 470
@(private = "file")
NAME_SIZE :: 512

// The names of the sections of fields and methods, which must be unique.
@(private = "file")
Names :: struct {
	used:       ^util.String_Set,
	// For names with duplicates, all smaller indices are used.
	next_index: ^util.HtSU,
}

@(private = "file")
add_section :: proc "contextless" (sections: ^util.Pointer_Vector, name: cstring, start, end: u64, permissions: u32) {
	section := new_zeroed(Bin_Section)
	if section == nil {
		util.warn_if_reached()
		return
	}
	section.name = util.rz_str_dup(name)
	section.paddr = start
	section.vaddr = start
	section.size = end - start
	section.vsize = end - start
	section.perm = permissions
	append_pointer(sections, section)
}

// Returns whether there is a section for a member with this name, and the first
// index whose name with this index is unused. kind is "fields" or "methods".
@(private = "file")
find_index :: proc "contextless" (names: ^Names, kind, name: cstring) -> (index: u32, is_used: bool) {
	base, candidate: [NAME_SIZE]u8
	util.snprintf(&base[0], len(base), "class.%s.%s.attr", kind, name)
	if !util.rz_set_s_contains(names.used, cstring(&base[0])) {
		return 0, false
	}
	index = u32(util.ht_su_find(names.next_index, cstring(&base[0]), nil))
	for {
		util.snprintf(&candidate[0], len(candidate), "class.%s.%s_%u.attr", kind, name, index)
		if !util.rz_set_s_contains(names.used, cstring(&candidate[0])) {
			break
		}
		index += 1
	}
	util.ht_su_update(names.next_index, cstring(&base[0]), u64(index))
	return index, true
}

// Returns the name of a member for the caller to free, or nil.
@(private = "file")
member_name :: proc "contextless" (class: ^Java_Class, member: ^Java_Member) -> cstring {
	name := java_text_at(class, member.name_index)
	if name == nil {
		util.warn_if_reached()
		return nil
	}
	if util.strlen(name) > MAX_MEMBER_NAME {
		([^]u8)(name)[MAX_MEMBER_NAME] = 0
	}
	return name
}

// Returns the start of the next member, or the end of the table.
@(private = "file")
member_end :: proc "contextless" (members: []^Java_Member, index: int, end: u64) -> u64 {
	next := index + 1
	return members[next].offset if next < len(members) && members[next] != nil else end
}

@(private = "file")
add_fields :: proc "contextless" (sections: ^util.Pointer_Vector, class: ^Java_Class, names: ^Names) {
	fields := class.fields[:class.fields_count]
	for field, i in fields {
		name := member_name(class, field) if field != nil else nil
		if name == nil {
			continue
		}
		defer util.free(rawptr(name))
		section: [NAME_SIZE]u8
		if index, is_used := find_index(names, "fields", name); is_used {
			util.snprintf(&section[0], len(section), "class.fields.%s_%u.attr", name, index)
		} else {
			util.snprintf(&section[0], len(section), "class.fields.%s.attr", name)
		}
		util.rz_set_s_add(names.used, cstring(&section[0]))
		end := member_end(fields, i, class.methods_offset)
		add_section(sections, cstring(&section[0]), field.offset, end, io.PERM_R)
	}
	add_section(sections, "class.fields", class.fields_offset, class.methods_offset, io.PERM_R)
}

@(private = "file")
add_methods :: proc "contextless" (sections: ^util.Pointer_Vector, class: ^Java_Class, names: ^Names) {
	add_section(sections, "class.methods", class.methods_offset, class.attributes_offset, io.PERM_R)
	methods := class.methods[:class.methods_count]
	for method, i in methods {
		if method == nil || method.attributes_count == 0 {
			continue
		}
		name := member_name(class, method)
		if name == nil {
			continue
		}
		defer util.free(rawptr(name))
		// The index of a method is the one behind the first unused index, 0 is none.
		index, is_used := find_index(names, "methods", name)
		suffix: [16]u8
		if is_used {
			index += 1
			util.snprintf(&suffix[0], len(suffix), "_%u", index)
		}
		section: [NAME_SIZE]u8
		util.snprintf(&section[0], len(section), "class.methods.%s%s.attr", name, cstring(&suffix[0]))
		util.rz_set_s_add(names.used, cstring(&section[0]))
		end := member_end(methods, i, class.attributes_offset)
		add_section(sections, cstring(&section[0]), method.offset, end, io.PERM_R)

		attribute, code, code_index := java_code_of(method)
		if code == nil {
			continue
		}
		util.snprintf(
			&section[0],
			len(section),
			"class.methods.%s%s.attr.%u.code",
			name,
			cstring(&suffix[0]),
			code_index,
		)
		start := u64(code.code_offset)
		// The sum of the offset and the size has 32 bits.
		code_end := u64(code.code_offset + attribute.attribute_length)
		add_section(sections, cstring(&section[0]), start, code_end, io.PERM_R | io.PERM_X)
	}
}

// Returns a vector of ^Bin_Section for the caller to free, or nil.
@(export)
rz_bin_java_class_as_sections :: proc "c" (class: ^Java_Class) -> ^util.Pointer_Vector {
	if !util.precondition(class != nil) {
		return nil
	}
	free_section :: proc "c" (value: rawptr) {
		rz_bin_section_free((^Bin_Section)(value))
	}
	sections := util.rz_pvector_new(free_section)
	names := Names{util.rz_set_s_new(.Duplicate), util.ht_su_new(.Duplicate)}
	defer util.rz_set_s_free(names.used)
	defer util.ht_su_free(names.next_index)
	if sections == nil || names.used == nil || names.next_index == nil {
		util.rz_pvector_free(sections)
		return nil
	}
	if class.constant_pool != nil {
		add_section(sections, "class.constant_pool", class.constant_pool_offset, class.interfaces_offset, io.PERM_R)
	}
	if class.interfaces != nil {
		add_section(sections, "class.interfaces", class.interfaces_offset, class.fields_offset, io.PERM_R)
	}
	if class.fields != nil {
		add_fields(sections, class, &names)
	}
	if class.methods != nil {
		add_methods(sections, class, &names)
	}
	if class.attributes != nil {
		add_section(sections, "class.attr", class.attributes_offset, class.class_end_offset, io.PERM_R)
	}
	return sections
}
