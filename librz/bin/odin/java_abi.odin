// SPDX-FileCopyrightText: 2021-2023 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2023 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"

// Mirrors the headers in librz/bin/format/java. rz_core and rz_arch read these
// structures directly. test_java_layout checks the C side of all layouts in this
// file. All values are in native byte order.

// Mirrors ACCESS_FLAG_SUPER of a class. All other flags of classes, fields and
// methods which are used have the values of ACCESS_FLAG_*.
JAVA_ACCESS_FLAG_SUPER :: 0x0020

// Mirrors ConstPoolTag.
Java_Tag :: enum u8 {
	Zero                = 0,
	Utf8                = 1,
	Unicode             = 2,
	Integer             = 3,
	Float               = 4,
	Long                = 5,
	Double              = 6,
	Class               = 7,
	String              = 8,
	Field_Ref           = 9,
	Method_Ref          = 10,
	Interface_Method    = 11,
	Name_And_Type       = 12,
	Method_Handle       = 15,
	Method_Type         = 16,
	Dynamic             = 17,
	Invoke_Dynamic      = 18,
	Module              = 19,
	Package             = 20,
}

// Mirrors AttributeType. The other values are never set.
Java_Attribute_Type :: enum c.int {
	Invalid                   = 0,
	Unknown                   = 1,
	Constant_Value            = 2,
	Code                      = 3,
	Source_File               = 10,
	Source_Debug_Extension    = 11,
	Line_Number_Table         = 12,
	Local_Variable_Table      = 13,
	Local_Variable_Type_Table = 14,
	Module                    = 25,
	Module_Packages           = 26,
	Module_Main_Class         = 27,
}

// Mirrors ConstPool.
Java_Constant :: struct {
	offset: u64,
	tag:    Java_Tag,
	size:   u32,
	// The big endian data behind the tag, without the size of a string.
	buffer: [^]u8,
}

// Mirrors Interface.
Java_Interface :: struct {
	offset: u64,
	index:  u16,
}

// Mirrors Field and Method, which have the same members.
Java_Member :: struct {
	offset:           u64,
	access_flags:     u16,
	name_index:       u16,
	descriptor_index: u16,
	attributes_count: u16,
	// Elements behind a malformed attribute are nil.
	attributes:       [^]^Java_Attribute,
}

// Mirrors Attribute.
Java_Attribute :: struct {
	offset:               u64,
	type:                 Java_Attribute_Type,
	attribute_name_index: u16,
	attribute_length:     u32,
	// Depends on the type: ^Java_Index, ^Java_Code, ^Java_Table, ^Java_Module,
	// ^Java_Packages or a string.
	info:                 rawptr,
}

// Mirrors AttributeConstantValue, AttributeSourceFile and
// AttributeModuleMainClass.
Java_Index :: struct {
	index: u16,
}

// Mirrors AttributeCode.
Java_Code :: struct {
	max_stack:        u16,
	max_locals:       u16,
	code_length:      u32,
	code_offset:      u32,
	exceptions_count: u16,
	exceptions:       [^]Java_Exception,
	attributes_count: u16,
	attributes:       [^]^Java_Attribute,
}

// Mirrors ExceptionTable.
Java_Exception :: struct {
	start_pc, end_pc, handler_pc, catch_type: u16,
}

// Mirrors AttributeLineNumberTable, AttributeLocalVariableTable and
// AttributeLocalVariableTypeTable.
Java_Table :: struct {
	table_length: u16,
	table:        rawptr,
}

// Mirrors LineNumberTable.
Java_Line_Number :: struct {
	start_pc, line_number: u16,
}

// Mirrors LocalVariableTable and LocalVariableTypeTable, whose type is a signature.
Java_Local_Variable :: struct {
	start_pc, length, name_index, type_index, index: u16,
}

// Mirrors ModuleRequire.
Java_Module_Require :: struct {
	index, flags, version_index: u16,
}

// Mirrors ModuleExport and ModuleOpen.
Java_Module_Export :: struct {
	index, flags, to_count: u16,
	to_indices:             [^]u16,
}

// Mirrors ModuleProvide.
Java_Module_Provide :: struct {
	index, with_count: u16,
	with_indices:      [^]u16,
}

// Mirrors AttributeModule.
Java_Module :: struct {
	module_name_index, module_flags, module_version_index: u16,
	requires_count:                                        u16,
	requires:                                              [^]Java_Module_Require,
	exports_count:                                         u16,
	exports:                                               [^]Java_Module_Export,
	opens_count:                                           u16,
	opens:                                                 [^]Java_Module_Export,
	uses_count:                                            u16,
	uses_index:                                            [^]u16,
	provides_count:                                        u16,
	provides:                                              [^]Java_Module_Provide,
}

// Mirrors AttributeModulePackages.
Java_Packages :: struct {
	package_count: u16,
	package_index: [^]u16,
}

// Mirrors RzBinJavaClass.
Java_Class :: struct {
	magic:                u32,
	minor_version:        u16,
	major_version:        u16,
	constant_pool_count:  u16,
	// The first element is nil, and all behind a malformed constant.
	constant_pool:        [^]^Java_Constant,
	access_flags:         u16,
	this_class:           u16,
	super_class:          u16,
	interfaces_count:     u16,
	interfaces:           [^]^Java_Interface,
	fields_count:         u16,
	fields:               [^]^Java_Member,
	methods_count:        u16,
	methods:              [^]^Java_Member,
	attributes_count:     u16,
	attributes:           [^]^Java_Attribute,
	constant_pool_offset: u64,
	interfaces_offset:    u64,
	fields_offset:        u64,
	methods_offset:       u64,
	attributes_offset:    u64,
	class_end_offset:     u64,
}

#assert(size_of(Java_Constant) == 24)
#assert(offset_of(Java_Constant, tag) == 8)
#assert(offset_of(Java_Constant, size) == 12)
#assert(offset_of(Java_Constant, buffer) == 16)
#assert(size_of(Java_Interface) == 16)
#assert(offset_of(Java_Interface, index) == 8)
#assert(size_of(Java_Member) == 24)
#assert(offset_of(Java_Member, access_flags) == 8)
#assert(offset_of(Java_Member, name_index) == 10)
#assert(offset_of(Java_Member, descriptor_index) == 12)
#assert(offset_of(Java_Member, attributes_count) == 14)
#assert(offset_of(Java_Member, attributes) == 16)
#assert(size_of(Java_Attribute) == 32)
#assert(offset_of(Java_Attribute, type) == 8)
#assert(offset_of(Java_Attribute, attribute_name_index) == 12)
#assert(offset_of(Java_Attribute, attribute_length) == 16)
#assert(offset_of(Java_Attribute, info) == 24)
#assert(size_of(Java_Index) == 2)
#assert(size_of(Java_Code) == 40)
#assert(offset_of(Java_Code, code_length) == 4)
#assert(offset_of(Java_Code, code_offset) == 8)
#assert(offset_of(Java_Code, exceptions_count) == 12)
#assert(offset_of(Java_Code, exceptions) == 16)
#assert(offset_of(Java_Code, attributes_count) == 24)
#assert(offset_of(Java_Code, attributes) == 32)
#assert(size_of(Java_Exception) == 8)
#assert(size_of(Java_Table) == 16)
#assert(offset_of(Java_Table, table) == 8)
#assert(size_of(Java_Line_Number) == 4)
#assert(size_of(Java_Local_Variable) == 10)
#assert(size_of(Java_Module_Require) == 6)
#assert(size_of(Java_Module_Export) == 16)
#assert(offset_of(Java_Module_Export, to_indices) == 8)
#assert(size_of(Java_Module_Provide) == 16)
#assert(offset_of(Java_Module_Provide, with_indices) == 8)
#assert(size_of(Java_Module) == 80)
#assert(offset_of(Java_Module, requires) == 8)
#assert(offset_of(Java_Module, exports) == 24)
#assert(offset_of(Java_Module, opens) == 40)
#assert(offset_of(Java_Module, uses_index) == 56)
#assert(offset_of(Java_Module, provides) == 72)
#assert(size_of(Java_Packages) == 16)
#assert(offset_of(Java_Packages, package_index) == 8)
#assert(size_of(Java_Class) == 136)
#assert(offset_of(Java_Class, minor_version) == 4)
#assert(offset_of(Java_Class, major_version) == 6)
#assert(offset_of(Java_Class, constant_pool_count) == 8)
#assert(offset_of(Java_Class, constant_pool) == 16)
#assert(offset_of(Java_Class, access_flags) == 24)
#assert(offset_of(Java_Class, this_class) == 26)
#assert(offset_of(Java_Class, super_class) == 28)
#assert(offset_of(Java_Class, interfaces_count) == 30)
#assert(offset_of(Java_Class, interfaces) == 32)
#assert(offset_of(Java_Class, fields) == 48)
#assert(offset_of(Java_Class, methods) == 64)
#assert(offset_of(Java_Class, attributes) == 80)
#assert(offset_of(Java_Class, constant_pool_offset) == 88)
#assert(offset_of(Java_Class, class_end_offset) == 128)
