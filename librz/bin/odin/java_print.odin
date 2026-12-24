// SPDX-FileCopyrightText: 2021-2023 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2023 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// The commands of rz_core which print a class as text, JSON or source code.

@(private = "file")
Member_Kind :: enum {
	Field,
	Method,
}

@(private = "file")
members_of :: #force_inline proc "contextless" (class: ^Java_Class, kind: Member_Kind) -> []^Java_Member {
	if kind == .Field {
		return class.fields[:class.fields_count] if class.fields != nil else nil
	}
	return class.methods[:class.methods_count] if class.methods != nil else nil
}

@(private = "file")
flags_of :: #force_inline proc "contextless" (member: ^Java_Member, kind: Member_Kind) -> cstring {
	return java_field_flags(member) if kind == .Field else java_method_flags(member)
}

// Returns the width of the column with "#index".
@(private = "file")
index_width :: proc "contextless" (count: u16) -> c.int {
	switch {
	case count > 9999:
		return 6
	case count > 999:
		return 5
	case count > 99:
		return 4
	}
	return 3
}

@(private = "file")
index_text :: #force_inline proc "contextless" (output: ^[16]u8, index: int) -> cstring {
	util.snprintf(&output[0], len(output), "#%u", u32(index))
	return cstring(&output[0])
}

// Write a key and a text, which is freed.
@(private = "file")
put_text :: proc "contextless" (json: ^util.Pj, key, text: cstring) {
	util.pj_ks(json, key, text if text != nil else "")
	util.free(rawptr(text))
}

@(private = "file")
print_attributes :: proc "contextless" (
	class: ^Java_Class,
	attributes: [^]^Java_Attribute,
	count: u16,
	format: cstring,
	output: ^util.String_Buffer,
) {
	if attributes == nil {
		return
	}
	width := index_width(count)
	for attribute, i in attributes[:count] {
		if attribute == nil {
			continue
		}
		number: [16]u8
		name := java_text_at(class, attribute.attribute_name_index)
		util.rz_strbuf_appendf(
			output,
			format,
			width,
			index_text(&number, i),
			u32(attribute.attribute_name_index),
			attribute.attribute_length,
			name,
		)
		util.free(rawptr(name))
	}
}

// Attributes which can't be read are ignored, with a warning if they are not
// expected.
@(private = "file")
attributes_as_json :: proc "contextless" (
	class: ^Java_Class,
	attributes: []^Java_Attribute,
	json: ^util.Pj,
	is_unexpected := false,
) {
	util.pj_ka(json, "attributes")
	for attribute in attributes {
		if attribute == nil {
			if is_unexpected {
				util.warn_if_reached()
			}
			continue
		}
		util.pj_o(json)
		util.pj_kn(json, "offset", attribute.offset)
		util.pj_kn(json, "size", u64(attribute.attribute_length))
		util.pj_kn(json, "name_n", u64(attribute.attribute_name_index))
		put_text(json, "name_s", java_text_at(class, attribute.attribute_name_index))
		util.pj_end(json)
	}
	util.pj_end(json)
}

@(private = "file")
members_as_text :: proc "contextless" (class: ^Java_Class, kind: Member_Kind, output: ^util.String_Buffer) {
	for member in members_of(class, kind) {
		if member == nil {
			util.warn_if_reached()
			continue
		}
		flags := flags_of(member, kind)
		name := java_text_at(class, member.name_index)
		descriptor := java_text_at(class, member.descriptor_index)
		if flags != nil {
			util.rz_strbuf_appendf(output, "  %s %s%s;\n", flags, name, descriptor)
		} else {
			util.rz_strbuf_appendf(output, "  %s%s;\n", name, descriptor)
		}
		util.rz_strbuf_appendf(output, "    name: %s\n", name)
		util.rz_strbuf_appendf(output, "    descriptor: %s\n", descriptor)
		// Fields without flags show "(null)".
		shown := "" if flags == nil && kind == .Method else flags
		util.rz_strbuf_appendf(output, "    flags: (0x%04x) %s\n", u32(member.access_flags), shown)
		util.free(rawptr(flags))
		util.free(rawptr(name))
		util.free(rawptr(descriptor))
		util.rz_strbuf_appendf(output, "    attributes: %u\n", u32(member.attributes_count))
		format: cstring = "      %*s = #%-5u size: %-5u %s\n" if kind == .Field else "      %-*s = #%-5u size: %-5u %s\n"
		print_attributes(class, member.attributes, member.attributes_count, format, output)
	}
}

@(private = "file")
members_as_json :: proc "contextless" (class: ^Java_Class, kind: Member_Kind, json: ^util.Pj) {
	util.pj_a(json)
	for member in members_of(class, kind) {
		if member == nil {
			util.warn_if_reached()
			continue
		}
		util.pj_o(json)
		util.pj_kn(json, "offset", member.offset)
		util.pj_kn(json, "access_flags_n", u64(member.access_flags))
		put_text(json, "access_flags_s", flags_of(member, kind))
		util.pj_kn(json, "name_n", u64(member.name_index))
		put_text(json, "name_s", java_text_at(class, member.name_index))
		util.pj_kn(json, "descriptor_n", u64(member.descriptor_index))
		put_text(json, "descriptor_s", java_text_at(class, member.descriptor_index))
		util.pj_kn(json, "attributes_count", u64(member.attributes_count))
		attributes_as_json(class, member.attributes[:member.attributes_count], json, kind == .Method)
		util.pj_end(json)
	}
	util.pj_end(json)
}

@(export)
rz_bin_java_class_methods_as_text :: proc "c" (class: ^Java_Class, output: ^util.String_Buffer) {
	if util.precondition(class != nil && output != nil) {
		util.rz_strbuf_appendf(output, "Methods: %u\n", u32(class.methods_count))
		members_as_text(class, .Method, output)
	}
}

@(export)
rz_bin_java_class_methods_as_json :: proc "c" (class: ^Java_Class, json: ^util.Pj) {
	if util.precondition(class != nil && json != nil) {
		members_as_json(class, .Method, json)
	}
}

@(export)
rz_bin_java_class_fields_as_text :: proc "c" (class: ^Java_Class, output: ^util.String_Buffer) {
	if util.precondition(class != nil && output != nil) {
		util.rz_strbuf_appendf(output, "Fields: %u\n", u32(class.fields_count))
		members_as_text(class, .Field, output)
	}
}

@(export)
rz_bin_java_class_fields_as_json :: proc "c" (class: ^Java_Class, json: ^util.Pj) {
	if util.precondition(class != nil && json != nil) {
		members_as_json(class, .Field, json)
	}
}

// Whether a constant refers to others, so that its text is only indices.
@(private = "file")
has_references :: #force_inline proc "contextless" (constant: ^Java_Constant, index: int) -> bool {
	return index > 0 && !java_constant_is_string(constant) && !java_constant_is_number(constant)
}

@(export)
rz_bin_java_class_const_pool_as_text :: proc "c" (class: ^Java_Class, output: ^util.String_Buffer) {
	if !util.precondition(class != nil && output != nil) {
		return
	}
	util.rz_strbuf_appendf(output, "Constant pool: %u\n", u32(class.constant_pool_count))
	if class.constant_pool == nil {
		return
	}
	width := index_width(class.constant_pool_count)
	for constant, i in class.constant_pool[:class.constant_pool_count] {
		if constant == nil {
			continue
		}
		number: [16]u8
		text := java_constant_text(constant)
		defer util.free(rawptr(text))
		resolved: cstring
		defer util.free(rawptr(resolved))
		if has_references(constant, i) {
			resolved = rz_bin_java_class_const_pool_resolve_index(class, i32(i))
		}
		if resolved == nil {
			util.rz_strbuf_appendf(
				output,
				"  %*s = %-19s %s\n",
				width,
				index_text(&number, i),
				java_constant_name(constant),
				text,
			)
			continue
		}
		if demangled := java_demangle(resolved); demangled != nil {
			util.free(rawptr(resolved))
			resolved = demangled
		}
		util.rz_strbuf_appendf(
			output,
			"  %*s = %-19s %-14s // %s\n",
			width,
			index_text(&number, i),
			java_constant_name(constant),
			text,
			resolved,
		)
	}
}

@(export)
rz_bin_java_class_const_pool_as_json :: proc "c" (class: ^Java_Class, json: ^util.Pj) {
	if !util.precondition(class != nil && json != nil) {
		return
	}
	util.pj_a(json)
	if class.constant_pool != nil {
		for constant, i in class.constant_pool[:class.constant_pool_count] {
			if constant == nil {
				continue
			}
			util.pj_o(json)
			util.pj_kn(json, "index", u64(i))
			util.pj_kn(json, "tag_n", u64(constant.tag))
			util.pj_ks(json, "tag_s", java_constant_name(constant))
			put_text(json, "value", java_constant_text(constant))
			if has_references(constant, i) {
				put_text(json, "resolved", rz_bin_java_class_const_pool_resolve_index(class, i32(i)))
			}
			util.pj_end(json)
		}
	}
	util.pj_end(json)
}

@(private = "file")
replace_slashes :: #force_inline proc "contextless" (text: cstring) {
	util.rz_str_replace_char(([^]u8)(text), '/', '.')
}

@(export)
rz_bin_java_class_interfaces_as_text :: proc "c" (class: ^Java_Class, output: ^util.String_Buffer) {
	if !util.precondition(class != nil && output != nil) {
		return
	}
	util.rz_strbuf_appendf(output, "Interfaces: %u\n", u32(class.interfaces_count))
	if class.interfaces == nil {
		return
	}
	width := index_width(class.constant_pool_count)
	for entry, i in class.interfaces[:class.interfaces_count] {
		if entry == nil {
			continue
		}
		index, ok := java_reference_at(class, entry.index)
		if !ok {
			java_log_index(
				"java bin: can't resolve interface with constant pool index %u\n",
				u32(i),
				"rz_bin_java_class_interfaces_as_text",
			)
			break
		}
		number: [16]u8
		name := java_text_at(class, index)
		replace_slashes(name)
		util.rz_strbuf_appendf(output, "  %*s = #%-5u %s\n", width, index_text(&number, i), u32(index), name)
		util.free(rawptr(name))
	}
}

@(export)
rz_bin_java_class_interfaces_as_json :: proc "c" (class: ^Java_Class, json: ^util.Pj) {
	if !util.precondition(class != nil && json != nil) {
		return
	}
	util.pj_a(json)
	if class.interfaces != nil {
		for entry, i in class.interfaces[:class.interfaces_count] {
			if entry == nil {
				continue
			}
			index, ok := java_reference_at(class, entry.index)
			if !ok {
				java_log_index(
					"java bin: can't resolve interface with constant pool index %u\n",
					u32(i),
					"rz_bin_java_class_interfaces_as_json",
				)
				continue
			}
			util.pj_o(json)
			util.pj_kn(json, "offset", entry.offset)
			util.pj_kn(json, "name_n", u64(entry.index))
			name := java_text_at(class, index)
			replace_slashes(name)
			put_text(json, "name_s", name)
			util.pj_end(json)
		}
	}
	util.pj_end(json)
}

@(export)
rz_bin_java_class_as_json :: proc "c" (class: ^Java_Class, json: ^util.Pj) {
	if !util.precondition(class != nil && json != nil) {
		return
	}
	util.pj_o(json)
	util.pj_ko(json, "version")
	util.pj_kn(json, "minor", u64(class.minor_version))
	util.pj_kn(json, "major", u64(class.major_version))
	put_text(json, "version", rz_bin_java_class_version(class))
	util.pj_end(json)

	util.pj_kn(json, "constant_pool_count", u64(class.constant_pool_count))
	util.pj_k(json, "constant_pool")
	rz_bin_java_class_const_pool_as_json(class, json)

	util.pj_kn(json, "access_flags_n", u64(class.access_flags))
	put_text(json, "access_flags_s", rz_bin_java_class_access_flags_readable(class, max(u16)))
	util.pj_kn(json, "class_n", u64(class.this_class))
	put_text(json, "class_s", rz_bin_java_class_name(class))
	util.pj_kn(json, "super_n", u64(class.super_class))
	put_text(json, "super_s", rz_bin_java_class_super(class))

	util.pj_kn(json, "interfaces_count", u64(class.interfaces_count))
	util.pj_k(json, "interfaces")
	rz_bin_java_class_interfaces_as_json(class, json)
	util.pj_kn(json, "methods_count", u64(class.methods_count))
	util.pj_k(json, "methods")
	rz_bin_java_class_methods_as_json(class, json)
	util.pj_kn(json, "fields_count", u64(class.fields_count))
	util.pj_k(json, "fields")
	rz_bin_java_class_fields_as_json(class, json)
	util.pj_kn(json, "attributes_count", u64(class.attributes_count))
	attributes_as_json(class, class.attributes[:class.attributes_count], json)
	util.pj_end(json)
}

// Append a line with two values and a text, which is freed.
@(private = "file")
print_line :: proc "contextless" (output: ^util.String_Buffer, format: cstring, value: u16, text: cstring) {
	util.rz_strbuf_appendf(output, format, u32(value), text)
	util.free(rawptr(text))
}

@(export)
rz_bin_java_class_as_text :: proc "c" (class: ^Java_Class, output: ^util.String_Buffer) {
	if !util.precondition(class != nil && output != nil) {
		return
	}
	util.rz_strbuf_appendf(output, "Version: (%u.", u32(class.major_version))
	print_line(output, "%u) %s\n", class.minor_version, rz_bin_java_class_version(class))
	flags := rz_bin_java_class_access_flags_readable(class, max(u16))
	print_line(output, "Flags: (0x%04x) %s\n", class.access_flags, flags)
	print_line(output, "Class: (#%u) %s\n", class.this_class, rz_bin_java_class_name(class))
	print_line(output, "Super: (#%u) %s\n", class.super_class, rz_bin_java_class_super(class))

	rz_bin_java_class_const_pool_as_text(class, output)
	rz_bin_java_class_interfaces_as_text(class, output)
	rz_bin_java_class_methods_as_text(class, output)
	rz_bin_java_class_fields_as_text(class, output)

	util.rz_strbuf_appendf(output, "Attributes: %u\n", u32(class.attributes_count))
	print_attributes(class, class.attributes, class.attributes_count, "  %-*s = #%-5u size: %-5u %s\n", output)
}

// Append a text between two others, both are freed. The demangled text is used if
// there is one.
@(private = "file")
print_demangled :: proc "contextless" (output: ^util.String_Buffer, prefix, text, suffix: cstring) {
	demangled := java_demangle(text)
	util.rz_strbuf_appendf(output, "%s%s%s", prefix, demangled if demangled != nil else text, suffix)
	util.free(rawptr(demangled))
	util.free(rawptr(text))
}

@(private = "file")
print_interfaces :: proc "contextless" (class: ^Java_Class, output: ^util.String_Buffer) {
	if class.interfaces_count == 0 {
		return
	}
	util.rz_strbuf_append(output, " implements ")
	is_first := true
	for entry in class.interfaces[:class.interfaces_count] {
		if entry == nil {
			continue
		}
		index, ok := java_reference_at(class, entry.index)
		if !ok {
			java_log_index(
				"java bin: can't resolve constant pool index %u\n",
				u32(entry.index),
				"rz_bin_java_class_as_source_code",
			)
			break
		}
		name := java_text_at(class, index)
		if name == nil {
			name = util.rz_str_dup("?")
		}
		print_demangled(output, "" if is_first else ", ", name, "")
		is_first = false
	}
	if is_first {
		util.rz_strbuf_append(output, "?")
	}
}

// Append "  flags " for a field or method.
@(private = "file")
print_flags :: proc "contextless" (output: ^util.String_Buffer, flags: cstring) {
	util.rz_strbuf_append(output, "  ")
	if flags != nil {
		util.rz_strbuf_appendf(output, "%s ", flags)
		util.free(rawptr(flags))
	}
}

// Append the declarations of a class, which are similar to source code.
@(export)
rz_bin_java_class_as_source_code :: proc "c" (class: ^Java_Class, output: ^util.String_Buffer) {
	if !util.precondition(class != nil && output != nil) {
		return
	}
	libraries := rz_bin_java_class_as_libraries(class)
	if vector_length(libraries) > 0 {
		for library in util.pointers(libraries) {
			replace_slashes(cstring(library))
			util.rz_strbuf_appendf(output, "import %s;\n", cstring(library))
		}
		util.rz_strbuf_append(output, "\n")
	}
	util.rz_pvector_free(libraries)

	util.rz_strbuf_append(output, "class")
	VISIBLE :: ACCESS_FLAG_PUBLIC | ACCESS_FLAG_PRIVATE | ACCESS_FLAG_PROTECTED | ACCESS_FLAG_STATIC | ACCESS_FLAG_FINAL
	if flags := rz_bin_java_class_access_flags_readable(class, VISIBLE); flags != nil {
		util.rz_strbuf_appendf(output, " %s", flags)
		util.free(rawptr(flags))
	}
	print_demangled(output, " ", rz_bin_java_class_name(class), "")
	if class.access_flags & JAVA_ACCESS_FLAG_SUPER != 0 {
		super := rz_bin_java_class_super(class)
		if super != nil && string(super) != "Ljava/lang/Object;" {
			replace_slashes(super)
			util.rz_strbuf_appendf(output, " extends %s", super)
		}
		util.free(rawptr(super))
	}
	print_interfaces(class, output)
	util.rz_strbuf_append(output, " {\n")

	for method in members_of(class, .Method) {
		if method == nil {
			continue
		}
		print_flags(output, java_method_flags(method))
		name := java_text_at(class, method.name_index)
		descriptor := java_text_at(class, method.descriptor_index)
		shown_name: cstring = name if name != nil else "?"
		shown_descriptor: cstring = descriptor if descriptor != nil else "(?)V"
		if ([^]u8)(shown_descriptor)[0] != '(' {
			shown_descriptor = ""
		}
		print_demangled(output, "", util.rz_str_newf("%s%s", shown_name, shown_descriptor), ";\n")
		util.free(rawptr(name))
		util.free(rawptr(descriptor))
	}
	if class.methods_count > 0 && class.fields_count > 0 {
		util.rz_strbuf_append(output, "\n")
	}
	for field in members_of(class, .Field) {
		if field == nil {
			continue
		}
		print_flags(output, java_field_flags(field))
		if name := java_text_at(class, field.name_index); name != nil {
			replace_slashes(name)
			util.rz_strbuf_appendf(output, "%s ", name)
			util.free(rawptr(name))
		}
		if type := java_text_at(class, field.descriptor_index); type != nil {
			replace_slashes(type)
			util.rz_strbuf_append(output, type)
			util.free(rawptr(type))
		}
		util.rz_strbuf_append(output, "\n")
	}
	util.rz_strbuf_append(output, "}\n")
}
