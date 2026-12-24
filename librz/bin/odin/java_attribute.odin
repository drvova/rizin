// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// Bytes of the name and the length before the content.
@(private = "file")
HEADER_SIZE :: 6

// Counterpart of rz_warn_if_fail().
@(private = "file")
warn_unless :: proc "contextless" (ok: bool, expression := #caller_expression(ok), location := #caller_location) {
	if ok {
		return
	}
	util.rz_assert_log(
		.Warn,
		"(%.*s:%d):%.*s: runtime check failed: (%.*s)\n",
		c.int(len(location.file_path)),
		raw_data(location.file_path),
		c.int(location.line),
		c.int(len(location.procedure)),
		raw_data(location.procedure),
		c.int(len(expression)),
		raw_data(expression),
	)
}

@(private = "file")
read_value :: #force_inline proc "contextless" (buffer: ^util.Buffer, value: ^$T) -> bool {
	return java_read_values(buffer, ([^]T)(value)[:1])
}

// Read an array of structures, which consist of 16 bit values.
@(private = "file")
read_structures :: proc "contextless" (buffer: ^util.Buffer, $T: typeid, count: u16) -> (table: [^]T, ok: bool) {
	table = new_zeroed_array(T, u64(count))
	if table == nil {
		util.warn_if_reached()
		return nil, false
	}
	if !java_read_values(buffer, ([^]u16)(table)[:int(count) * (size_of(T) / size_of(u16))]) {
		util.free(table)
		return nil, false
	}
	return table, true
}

// Read an attribute with a single index.
@(private = "file")
read_index :: proc "contextless" (attribute: ^Java_Attribute, buffer: ^util.Buffer, type: Java_Attribute_Type) -> bool {
	warn_unless(attribute.attribute_length == size_of(u16))
	value: Java_Index
	read_value(buffer, &value.index) or_return
	info := new_zeroed(Java_Index)
	if info == nil {
		util.warn_if_reached()
		return false
	}
	info^ = value
	attribute.type = type
	attribute.info = info
	return true
}

// Read an attribute with a table, whose entries have the type T.
@(private = "file")
read_table :: proc "contextless" (
	attribute: ^Java_Attribute,
	buffer: ^util.Buffer,
	type: Java_Attribute_Type,
	$T: typeid,
) -> bool {
	warn_unless(attribute.attribute_length >= size_of(u16))
	value: Java_Table
	read_value(buffer, &value.table_length) or_return
	if value.table_length > 0 {
		value.table = read_structures(buffer, T, value.table_length) or_return
	}
	info := new_zeroed(Java_Table)
	if info == nil {
		util.free(value.table)
		util.warn_if_reached()
		return false
	}
	info^ = value
	attribute.type = type
	attribute.info = info
	return true
}

@(private = "file")
read_code_content :: proc "contextless" (
	code: ^Java_Code,
	pool: []^Java_Constant,
	attribute: ^Java_Attribute,
	buffer: ^util.Buffer,
	is_oak: bool,
) -> bool {
	if is_oak {
		stack_and_locals: [2]u8
		for &value in stack_and_locals {
			util.rz_buf_read8(buffer, &value) or_return
		}
		length: u16
		read_value(buffer, &length) or_return
		code.max_stack = u16(stack_and_locals[0])
		code.max_locals = u16(stack_and_locals[1])
		code.code_length = u32(length)
	} else {
		read_value(buffer, &code.max_stack) or_return
		read_value(buffer, &code.max_locals) or_return
		read_value(buffer, &code.code_length) or_return
	}
	code.code_offset = u32(attribute.offset) + HEADER_SIZE + (4 if is_oak else 8)
	util.rz_buf_seek(buffer, i64(code.code_length), util.BUFFER_SEEK_CURRENT)
	read_value(buffer, &code.exceptions_count) or_return
	if code.exceptions_count > 0 {
		code.exceptions = read_structures(buffer, Java_Exception, code.exceptions_count) or_return
	}
	read_value(buffer, &code.attributes_count) or_return
	if code.attributes_count > 0 {
		code.attributes = new_zeroed_array(^Java_Attribute, u64(code.attributes_count))
		if code.attributes == nil {
			util.warn_if_reached()
			return false
		}
		for &entry in code.attributes[:code.attributes_count] {
			entry = attribute_new(buffer, pool, max(u64), false, true)
			if entry == nil {
				break
			}
		}
	}
	return true
}

@(private = "file")
free_code :: proc "contextless" (code: ^Java_Code) {
	util.free(code.exceptions)
	java_free_attributes(code.attributes, code.attributes_count)
	util.free(code)
}

@(private = "file")
read_code :: proc "contextless" (
	pool: []^Java_Constant,
	attribute: ^Java_Attribute,
	buffer: ^util.Buffer,
	is_oak: bool,
) -> bool {
	code := new_zeroed(Java_Code)
	if code == nil {
		util.warn_if_reached()
		return false
	}
	if !read_code_content(code, pool, attribute, buffer, is_oak) {
		free_code(code)
		return false
	}
	attribute.type = .Code
	attribute.info = code
	return true
}

// Read the UTF-8 string of an attribute, which has no NUL byte at its end.
@(private = "file")
read_debug_extension :: proc "contextless" (attribute: ^Java_Attribute, buffer: ^util.Buffer) -> bool {
	attribute.type = .Source_Debug_Extension
	size := u64(attribute.attribute_length)
	if size == 0 {
		return true
	}
	if i64(size) < i64(util.rz_buf_size(buffer)) {
		text := ([^]u8)(util.malloc(c.size_t(size + 1)))
		if text != nil && util.rz_buf_read(buffer, text, size) == i64(size) {
			text[size] = 0
			attribute.info = text
			return true
		}
		util.free(text)
		util.warn_if_reached()
	}
	util.warn_if_reached()
	return false
}

// Read the array of an entry of a module.
@(private = "file")
read_indices :: proc "contextless" (buffer: ^util.Buffer, indices: ^[^]u16, count: u16) -> bool {
	indices^ = new_zeroed_array(u16, u64(count))
	return indices^ != nil && java_read_values(buffer, indices[:count])
}

@(private = "file")
read_exports :: proc "contextless" (buffer: ^util.Buffer, exports: ^[^]Java_Module_Export, count: ^u16) -> bool {
	read_value(buffer, count) or_return
	if count^ == 0 {
		return true
	}
	exports^ = new_zeroed_array(Java_Module_Export, u64(count^))
	if exports^ == nil {
		return false
	}
	for &entry in exports[:count^] {
		values: [3]u16
		java_read_values(buffer, values[:]) or_return
		entry.index, entry.flags, entry.to_count = values[0], values[1], values[2]
		read_indices(buffer, &entry.to_indices, entry.to_count) or_return
	}
	return true
}

@(private = "file")
read_module_content :: proc "contextless" (module: ^Java_Module, buffer: ^util.Buffer) -> bool {
	read_value(buffer, &module.module_name_index) or_return
	read_value(buffer, &module.module_flags) or_return
	read_value(buffer, &module.module_version_index) or_return

	read_value(buffer, &module.requires_count) or_return
	if module.requires_count > 0 {
		module.requires = read_structures(buffer, Java_Module_Require, module.requires_count) or_return
	}
	read_exports(buffer, &module.exports, &module.exports_count) or_return
	read_exports(buffer, &module.opens, &module.opens_count) or_return

	read_value(buffer, &module.uses_count) or_return
	if module.uses_count > 0 {
		read_indices(buffer, &module.uses_index, module.uses_count) or_return
	}
	read_value(buffer, &module.provides_count) or_return
	if module.provides_count == 0 {
		return true
	}
	module.provides = new_zeroed_array(Java_Module_Provide, u64(module.provides_count))
	if module.provides == nil {
		return false
	}
	for &entry in module.provides[:module.provides_count] {
		values: [2]u16
		java_read_values(buffer, values[:]) or_return
		entry.index, entry.with_count = values[0], values[1]
		read_indices(buffer, &entry.with_indices, entry.with_count) or_return
	}
	return true
}

@(private = "file")
free_module :: proc "contextless" (module: ^Java_Module) {
	if module.exports != nil {
		for entry in module.exports[:module.exports_count] {
			util.free(entry.to_indices)
		}
	}
	if module.opens != nil {
		for entry in module.opens[:module.opens_count] {
			util.free(entry.to_indices)
		}
	}
	if module.provides != nil {
		for entry in module.provides[:module.provides_count] {
			util.free(entry.with_indices)
		}
	}
	util.free(module.requires)
	util.free(module.exports)
	util.free(module.opens)
	util.free(module.uses_index)
	util.free(module.provides)
	util.free(module)
}

@(private = "file")
read_module :: proc "contextless" (attribute: ^Java_Attribute, buffer: ^util.Buffer) -> bool {
	warn_unless(attribute.attribute_length >= 16)
	module := new_zeroed(Java_Module)
	if module == nil {
		util.warn_if_reached()
		return false
	}
	if !read_module_content(module, buffer) {
		free_module(module)
		return false
	}
	attribute.type = .Module
	attribute.info = module
	return true
}

@(private = "file")
read_packages :: proc "contextless" (attribute: ^Java_Attribute, buffer: ^util.Buffer) -> bool {
	warn_unless(attribute.attribute_length >= size_of(u16))
	value: Java_Packages
	read_value(buffer, &value.package_count) or_return
	if value.package_count > 0 && !read_indices(buffer, &value.package_index, value.package_count) {
		util.free(value.package_index)
		return false
	}
	info := new_zeroed(Java_Packages)
	if info == nil {
		util.free(value.package_index)
		util.warn_if_reached()
		return false
	}
	info^ = value
	attribute.type = .Module_Packages
	attribute.info = info
	return true
}

// Read the content of an attribute with a known name. A Code attribute has no
// other Code attribute.
@(private = "file")
read_content :: proc "contextless" (
	pool: []^Java_Constant,
	attribute: ^Java_Attribute,
	buffer: ^util.Buffer,
	name: string,
	is_oak, in_code: bool,
) -> bool {
	switch name {
	case "ConstantValue":
		return read_index(attribute, buffer, .Constant_Value)
	case "Code":
		return !in_code && read_code(pool, attribute, buffer, is_oak)
	case "SourceFile":
		return read_index(attribute, buffer, .Source_File)
	case "SourceDebugExtension":
		return read_debug_extension(attribute, buffer)
	case "LineNumberTable":
		return read_table(attribute, buffer, .Line_Number_Table, Java_Line_Number)
	case "LocalVariableTable":
		return read_table(attribute, buffer, .Local_Variable_Table, Java_Local_Variable)
	case "LocalVariableTypeTable":
		return read_table(attribute, buffer, .Local_Variable_Type_Table, Java_Local_Variable)
	case "Module":
		return read_module(attribute, buffer)
	case "ModulePackages":
		return read_packages(attribute, buffer)
	case "ModuleMainClass":
		return read_index(attribute, buffer, .Module_Main_Class)
	}
	return false
}

// Read the attribute at the cursor. The content of an unknown or malformed one is
// skipped from the position of the failure. Returns nil if it has no name.
@(private = "file")
attribute_new :: proc "contextless" (
	buffer: ^util.Buffer,
	pool: []^Java_Constant,
	offset: u64,
	is_oak, in_code: bool,
) -> ^Java_Attribute {
	name_index: u16
	length: u32
	if !read_value(buffer, &name_index) || !read_value(buffer, &length) {
		return nil
	}
	if int(name_index) >= len(pool) || pool[name_index] == nil {
		return nil
	}
	name := java_constant_text(pool[name_index])
	if name == nil {
		return nil
	}
	defer util.free(rawptr(name))
	attribute := new_zeroed(Java_Attribute)
	if attribute == nil {
		return nil
	}
	attribute.offset = offset
	attribute.attribute_name_index = name_index
	attribute.attribute_length = length
	if !read_content(pool, attribute, buffer, string(name), is_oak, in_code) {
		attribute.type = .Unknown
		if length > 0 {
			util.rz_buf_seek(buffer, i64(length), util.BUFFER_SEEK_CURRENT)
		}
	}
	return attribute
}

@(private = "file")
attribute_free :: proc "contextless" (attribute: ^Java_Attribute) {
	if attribute == nil {
		return
	}
	defer util.free(attribute)
	if attribute.info == nil {
		return
	}
	#partial switch attribute.type {
	case .Code:
		free_code((^Java_Code)(attribute.info))
		return
	case .Module:
		free_module((^Java_Module)(attribute.info))
		return
	case .Line_Number_Table, .Local_Variable_Table, .Local_Variable_Type_Table:
		util.free((^Java_Table)(attribute.info).table)
	case .Module_Packages:
		util.free((^Java_Packages)(attribute.info).package_index)
	}
	util.free(attribute.info)
}

// Read count attributes at the cursor. Elements behind a malformed attribute are
// nil. Returns nil if there is not enough memory.
java_read_attributes :: proc "contextless" (
	buffer: ^util.Buffer,
	pool: []^Java_Constant,
	base: u64,
	count: u16,
	is_oak: bool,
) -> [^]^Java_Attribute {
	attributes := new_zeroed_array(^Java_Attribute, u64(count))
	if attributes == nil {
		return nil
	}
	for &entry in attributes[:count] {
		entry = attribute_new(buffer, pool, util.rz_buf_tell(buffer) + base, is_oak, false)
		if entry == nil {
			break
		}
	}
	return attributes
}

java_free_attributes :: proc "contextless" (attributes: [^]^Java_Attribute, count: u16) {
	if attributes == nil {
		return
	}
	for attribute in attributes[:count] {
		attribute_free(attribute)
	}
	util.free(attributes)
}

// Returns the first Code attribute and its index, or nil.
java_code_of :: proc "contextless" (member: ^Java_Member) -> (attribute: ^Java_Attribute, code: ^Java_Code, index: u32) {
	for i in 0 ..< u32(member.attributes_count) {
		entry := member.attributes[i]
		if entry != nil && entry.type == .Code {
			return entry, (^Java_Code)(entry.info), i
		}
	}
	return
}
