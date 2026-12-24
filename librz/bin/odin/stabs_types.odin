// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import "core:c/libc"
import types "rz:type/odin"
import util "rz:util/odin"

// Symbols, types and variables are in the strings of the records, in the form
// "name:letter type". The letter is the kind of the symbol. Types nest:
//
//     type    := [ number [ "=" ] ] definition | number
//     number  := "(" int "," int ")" | int
//     range   := "r" number ";" int ";" int ";"
//     pointer := "*" type
//     array   := "a" [ "r" ] type ";" int ";" int ";" type
//     struct  := "s" size { member } ";"
//     union   := "u" size { member } ";"
//     member  := name ":" type "," bit offset "," bit size ";"
//     enum    := "e" { name ":" int "," } ";"
//     tag     := "x" ( "s" | "u" | "e" ) name ":"
//     func    := "f" type
//
// All numbers are decimal, except for bounds of a range with a leading 0.

// Upper bound of the nested types, including those which a number refers to:
// every record could nest the type of the previous one otherwise, and each has
// a copy of all nested types.
@(private = "file")
MAX_TYPE_DEPTH :: 64

@(private = "file")
Type_Parser :: struct {
	// The rest of the string of a record. It ends with a NUL byte, which is never
	// skipped.
	rest:            [^]u8,
	typedb:          ^types.Type_DB,
	// type_key() to the owned ^types.Type.
	known_types:     ^util.HtUP,
	// Number in the name of the next struct, union or enum without a name.
	anonymous_count: u32,
	depth:           u32,
}

@(private = "file")
type_key :: proc "contextless" (file, number: c.long) -> u64 {
	return u64(u32(file)) << 32 | u64(u32(number))
}

@(private = "file")
is_digit :: proc "contextless" (char: u8) -> bool {
	return char >= '0' && char <= '9'
}

@(private = "file")
skip :: proc "contextless" (parser: ^Type_Parser, char: u8) -> bool {
	if parser.rest[0] != char {
		return false
	}
	parser.rest = parser.rest[1:]
	return true
}

// Returns the text up to the character, which is skipped, or up to the end.
@(private = "file")
take_until :: proc "contextless" (parser: ^Type_Parser, char: u8) -> []u8 {
	length := 0
	for parser.rest[length] != 0 && parser.rest[length] != char {
		length += 1
	}
	text := parser.rest[:length]
	parser.rest = parser.rest[length:]
	skip(parser, char)
	return text
}

@(private = "file")
take_name :: proc "contextless" (parser: ^Type_Parser) -> cstring {
	name := take_until(parser, ':')
	return util.rz_str_ndup(raw_data(name), len(name))
}

// Returns 0 and skips nothing if there is no number, like the next one.
@(private = "file")
take_unsigned :: proc "contextless" (parser: ^Type_Parser) -> u64 {
	return u64(libc.strtoull(cstring(parser.rest), &parser.rest, 10))
}

@(private = "file")
take_signed :: proc "contextless" (parser: ^Type_Parser) -> i64 {
	return i64(libc.strtoll(cstring(parser.rest), &parser.rest, 10))
}

// Skips nothing if there is no valid number.
@(private = "file")
take_type_number :: proc "contextless" (parser: ^Type_Parser) -> (key: u64, ok: bool) {
	take_part :: proc "contextless" (text: [^]u8, delimiter: u8) -> (value: c.long, rest: [^]u8, ok: bool) {
		end: [^]u8
		value = libc.strtol(cstring(text), &end, 10)
		if end == text || end[0] != delimiter {
			return 0, nil, false
		}
		return value, end[1:], true
	}

	if parser.rest[0] == '(' {
		file, rest := take_part(parser.rest[1:], ',') or_return
		number: c.long
		number, rest = take_part(rest, ')') or_return
		parser.rest = rest
		return type_key(file, number), true
	}
	if !is_digit(parser.rest[0]) {
		return 0, false
	}
	return type_key(0, libc.strtol(cstring(parser.rest), &parser.rest, 10)), true
}

@(private = "file")
new_type :: proc "contextless" (kind: types.Type_Kind) -> ^types.Type {
	type := (^types.Type)(util.calloc(1, size_of(types.Type)))
	if type != nil {
		type.kind = kind
	}
	return type
}

@(private = "file")
new_identifier :: proc "contextless" (name: cstring, kind := types.Identifier_Kind.Unspecified) -> ^types.Type {
	type := new_type(.Identifier)
	if type != nil {
		type.identifier.kind = kind
		type.identifier.name = util.rz_str_dup(name)
	}
	return type
}

// Returns the number of nested types, including the type itself.
@(private = "file")
type_depth :: proc "contextless" (type: ^types.Type) -> (depth: u32) {
	for type := type; type != nil; {
		depth += 1
		#partial switch type.kind {
		case .Pointer:
			type = type.pointer.type
		case .Array:
			type = type.array.type
		case:
			return depth
		}
	}
	return depth
}

@(private = "file")
Range :: struct {
	bits:              u64,
	is_signed, is_float: bool,
}

// The bounds of a range determine the type.
@(private = "file")
take_range :: proc "contextless" (parser: ^Type_Parser) -> Range {
	is_zero :: proc "contextless" (text: []u8) -> bool {
		return len(text) == 1 && text[0] == '0'
	}
	is_negative :: proc "contextless" (text: []u8) -> bool {
		return len(text) != 0 && text[0] == '-'
	}

	take_type_number(parser)
	skip(parser, ';')
	low := take_until(parser, ';')
	high := take_until(parser, ';')
	is_signed := is_negative(low)
	if is_zero(high) && !is_signed && len(low) != 0 && !is_zero(low) {
		// The lower bound of a floating point type is its size in bytes.
		bytes := u64(libc.strtoull(cstring(raw_data(low)), nil, 10))
		return {bits = bytes * 8, is_signed = true, is_float = true}
	}
	if is_zero(low) && is_negative(high) {
		// An unsigned type without upper bound of GCC.
		return {bits = 32}
	}
	limit: u64
	if !is_negative(high) {
		// The text is empty only at a ';' or at the end of the string.
		base: c.int = 8 if len(high) != 0 && high[0] == '0' else 10
		limit = u64(libc.strtoull(cstring(raw_data(high)), nil, base))
	}
	sign_bits: uint = 1 if is_signed else 0
	bits: u64 = 64
	for size in ([?]uint{8, 16, 32}) {
		if limit <= 1 << (size - sign_bits) - 1 {
			bits = u64(size)
			break
		}
	}
	return {bits = bits, is_signed = is_signed}
}

@(private = "file")
range_name :: proc "contextless" (range: Range) -> cstring {
	if range.is_float {
		switch range.bits {
		case 32:
			return "float"
		case 64:
			return "double"
		}
		return "long double"
	}
	switch range.bits {
	case 8:
		return "char" if range.is_signed else "unsigned char"
	case 16:
		return "short" if range.is_signed else "unsigned short"
	case 32:
		return "int" if range.is_signed else "unsigned int"
	}
	return "long" if range.is_signed else "unsigned long"
}

// Returns a type with the name for the database, or nil if it has one already
// or there is no memory. It is given to rz_type_db_save_base_type().
@(private = "file")
new_base_type :: proc "contextless" (
	parser: ^Type_Parser,
	name: cstring,
	kind: types.Base_Type_Kind,
	bits: u64,
) -> ^types.Base_Type {
	if types.rz_type_db_get_base_type(parser.typedb, name) != nil {
		return nil
	}
	base := types.rz_type_base_type_new(kind)
	if base != nil {
		base.name = util.rz_str_dup(name)
		base.size = bits
	}
	return base
}

@(private = "file")
define_atomic :: proc "contextless" (parser: ^Type_Parser, name: cstring, bits: u64) -> ^types.Type {
	if base := new_base_type(parser, name, .Atomic, bits); base != nil {
		base.type = new_identifier(name)
		types.rz_type_db_save_base_type(parser.typedb, base)
	}
	return new_identifier(name)
}

@(private = "file")
define_typedef :: proc "contextless" (parser: ^Type_Parser, name: cstring, target: ^types.Type) -> ^types.Type {
	if base := new_base_type(parser, name, .Typedef, 0); base != nil {
		base.type = types.rz_type_clone(target) if target != nil else new_identifier("void")
		types.rz_type_db_save_base_type(parser.typedb, base)
	}
	return new_identifier(name)
}

@(private = "file")
Name_Buffer :: [64]u8

// Returns the name, or a new one in the buffer if it is nil.
@(private = "file")
name_or_anonymous :: proc "contextless" (
	parser: ^Type_Parser,
	name, keyword: cstring,
	buffer: ^Name_Buffer,
) -> cstring {
	if name != nil {
		return name
	}
	util.snprintf(raw_data(buffer), size_of(Name_Buffer), "anonymous %s %u", keyword, parser.anonymous_count)
	parser.anonymous_count += 1
	return cstring(raw_data(buffer))
}

@(private = "file")
take_member :: proc "contextless" (parser: ^Type_Parser) -> types.Member {
	name := take_name(parser)
	type := take_type(parser)
	bit_offset: u64
	if skip(parser, ',') {
		bit_offset = take_unsigned(parser)
	}
	if skip(parser, ',') {
		// The size in bits is only needed for bit fields.
		take_unsigned(parser)
	}
	skip(parser, ';')
	return {name = name, type = type, offset = c.size_t(bit_offset / 8)}
}

@(private = "file")
take_struct_or_union :: proc "contextless" (parser: ^Type_Parser, name: cstring, is_struct: bool) -> ^types.Type {
	bytes := take_unsigned(parser)
	buffer: Name_Buffer
	type_name := name_or_anonymous(parser, name, "struct" if is_struct else "union", &buffer)
	kind: types.Identifier_Kind = .Struct if is_struct else .Union
	if types.rz_type_db_get_base_type(parser.typedb, type_name) != nil {
		take_until(parser, ';')
		return new_identifier(type_name, kind)
	}
	base := new_base_type(parser, type_name, .Struct if is_struct else .Union, bytes * 8)
	if base == nil {
		return nil
	}
	for parser.rest[0] != 0 && parser.rest[0] != ';' {
		member := take_member(parser)
		util.rz_vector_push(&base.members, &member)
	}
	skip(parser, ';')
	type := new_identifier(base.name, kind)
	types.rz_type_db_save_base_type(parser.typedb, base)
	return type
}

@(private = "file")
take_enum :: proc "contextless" (parser: ^Type_Parser, name: cstring) -> ^types.Type {
	buffer: Name_Buffer
	type_name := name_or_anonymous(parser, name, "enum", &buffer)
	if types.rz_type_db_get_base_type(parser.typedb, type_name) != nil {
		take_until(parser, ';')
		return new_identifier(type_name, .Enum)
	}
	base := new_base_type(parser, type_name, .Enum, 32)
	if base == nil {
		return nil
	}
	base.type = new_identifier("int")
	for parser.rest[0] != 0 && parser.rest[0] != ';' {
		enum_case := types.Enum_Case {
			name = take_name(parser),
		}
		enum_case.val = take_signed(parser)
		skip(parser, ',')
		util.rz_vector_push(&base.cases, &enum_case)
	}
	skip(parser, ';')
	type := new_identifier(base.name, .Enum)
	types.rz_type_db_save_base_type(parser.typedb, base)
	return type
}

@(private = "file")
take_array :: proc "contextless" (parser: ^Type_Parser) -> ^types.Type {
	skip(parser, 'r')
	types.rz_type_free(take_type(parser)) // The type of the index.
	skip(parser, ';')
	low := take_signed(parser)
	skip(parser, ';')
	high := take_signed(parser)
	skip(parser, ';')
	element := take_type(parser)
	type := new_type(.Array)
	if type == nil {
		types.rz_type_free(element)
		return nil
	}
	type.array.type = element
	type.array.count = u64(high) - u64(low) + 1 if high >= low else 0
	return type
}

@(private = "file")
take_pointer :: proc "contextless" (parser: ^Type_Parser) -> ^types.Type {
	target := take_type(parser)
	type := new_type(.Pointer)
	if type == nil {
		types.rz_type_free(target)
		return nil
	}
	type.pointer.type = target
	return type
}

// The tag of a type which is defined elsewhere.
@(private = "file")
take_reference :: proc "contextless" (parser: ^Type_Parser) -> ^types.Type {
	kind: types.Identifier_Kind
	switch parser.rest[0] {
	case 's':
		kind = .Struct
	case 'u':
		kind = .Union
	case 'e':
		kind = .Enum
	}
	if parser.rest[0] != 0 {
		parser.rest = parser.rest[1:]
	}
	name := take_name(parser)
	defer util.free(rawptr(name))
	return new_identifier(name, kind)
}

// Returns the owned type of a definition. It is added to the database if it has
// a name, and remembered for the key unless that is 0.
@(private = "file")
take_definition :: proc "contextless" (parser: ^Type_Parser, key: u64, name: cstring) -> ^types.Type {
	type: ^types.Type
	descriptor := parser.rest[0]
	switch {
	case descriptor == '(' || descriptor == '-' || is_digit(descriptor):
		type = take_type(parser)
		if name != nil {
			target := type
			type = define_typedef(parser, name, target)
			types.rz_type_free(target)
		}
	case descriptor == 0:
		type = new_identifier("void")
	case:
		parser.rest = parser.rest[1:]
		switch descriptor {
		case 'r':
			range := take_range(parser)
			type = define_atomic(parser, name if name != nil else range_name(range), range.bits)
		case '*':
			type = take_pointer(parser)
		case 'a':
			type = take_array(parser)
		case 's', 'u':
			type = take_struct_or_union(parser, name, descriptor == 's')
		case 'e':
			type = take_enum(parser, name)
		case 'x':
			type = take_reference(parser)
		case 'f':
			// A function, for which the type of its result is used.
			type = take_type(parser)
		case:
			type = new_identifier("void")
		}
	}
	if type != nil && key != 0 {
		util.ht_up_update(parser.known_types, key, types.rz_type_clone(type))
	}
	return type
}

// Returns an owned type. It is void if it is unknown or nested too deeply.
@(private = "file")
take_type :: proc "contextless" (parser: ^Type_Parser) -> ^types.Type {
	if parser.depth >= MAX_TYPE_DEPTH {
		return new_identifier("void")
	}
	key, has_number := take_type_number(parser)
	if has_number && !skip(parser, '=') {
		known := (^types.Type)(util.ht_up_find(parser.known_types, key, nil))
		if known == nil || parser.depth + type_depth(known) > MAX_TYPE_DEPTH {
			return new_identifier("void")
		}
		return types.rz_type_clone(known)
	}
	parser.depth += 1
	defer parser.depth -= 1
	return take_definition(parser, key, nil)
}

@(private = "file")
Symbol_Parser :: struct {
	using types_parser: Type_Parser,
	symbols:            ^util.Pointer_Vector,
	// Address and prototype of the current function. The prototype is nil if there
	// is none.
	function:           u64,
	callable:           ^types.Callable,
}

// Takes ownership of the type.
@(private = "file")
add_symbol :: proc "contextless" (
	parser: ^Symbol_Parser,
	kind: Stabs_Symbol_Kind,
	name: cstring,
	type: ^types.Type,
	value: u64 = 0,
	function: u64 = 0,
) {
	if name == nil {
		types.rz_type_free(type)
		return
	}
	symbol := (^Stabs_Symbol)(util.calloc(1, size_of(Stabs_Symbol)))
	if symbol == nil {
		types.rz_type_free(type)
		return
	}
	symbol^ = {util.rz_str_dup(name), kind, type, value, function}
	util.rz_vector_push(&parser.symbols.v, &symbol)
}

// Adds the prototype to the database.
@(private = "file")
finish_function :: proc "contextless" (parser: ^Symbol_Parser) {
	if parser.callable == nil {
		return
	}
	if !types.rz_type_func_save(parser.typedb, parser.callable) {
		types.rz_type_callable_free(parser.callable)
	}
	parser.callable = nil
}

@(private = "file")
start_function :: proc "contextless" (parser: ^Symbol_Parser, name: cstring, address: u64) {
	finish_function(parser)
	result := take_type(parser)
	parser.function = address
	if name == nil {
		types.rz_type_free(result)
		return
	}
	add_symbol(parser, .Function, name, types.rz_type_clone(result), address)
	parser.callable = types.rz_type_callable_new(name)
	if parser.callable == nil {
		types.rz_type_free(result)
		return
	}
	parser.callable.ret = result
}

@(private = "file")
add_parameter :: proc "contextless" (parser: ^Symbol_Parser, name: cstring, offset: u64) {
	type := take_type(parser)
	if name == nil || parser.callable == nil {
		add_symbol(parser, .Parameter, name, type, offset, parser.function)
		return
	}
	add_symbol(parser, .Parameter, name, types.rz_type_clone(type), offset, parser.function)
	if argument := types.rz_type_callable_arg_new(parser.typedb, name, type); argument != nil {
		types.rz_type_callable_arg_add(parser.callable, argument)
	}
}

// Adds a type with a name, or a tag, to the database.
@(private = "file")
define_type :: proc "contextless" (parser: ^Symbol_Parser, name: cstring, is_tag: bool) {
	key, has_number := take_type_number(parser)
	if !has_number {
		return
	}
	if skip(parser, '=') {
		types.rz_type_free(take_definition(parser, key, name))
		return
	}
	target := (^types.Type)(util.ht_up_find(parser.known_types, key, nil))
	if !is_tag && name != nil && target != nil {
		types.rz_type_free(define_typedef(parser, name, target))
	}
}

@(private = "file")
parse_symbol :: proc "contextless" (parser: ^Symbol_Parser, entry: ^Stabs_Entry) {
	text := ([^]u8)(entry.string)
	length := 0
	for text[length] != ':' {
		if text[length] == 0 {
			return
		}
		length += 1
	}
	name := util.rz_str_ndup(text, length) if length != 0 else nil
	defer util.free(rawptr(name))
	parser.rest = text[length + 1:]

	letter := parser.rest[0]
	if letter == 0 {
		return
	}
	if letter == '(' || letter == '-' || is_digit(letter) {
		// A local variable has no letter.
		add_symbol(parser, .Local, name, take_type(parser), entry.value, parser.function)
		return
	}
	parser.rest = parser.rest[1:]
	switch letter {
	case 't', 'T':
		define_type(parser, name, letter == 'T')
	case 'G':
		// The address is only in the symbol table.
		add_symbol(parser, .Global, name, take_type(parser))
	case 'S', 'V':
		add_symbol(parser, .Static, name, take_type(parser), entry.value)
	case 'F', 'f':
		start_function(parser, name, entry.value)
	case 'p', 'P':
		add_parameter(parser, name, entry.value)
	case 'r':
		add_symbol(parser, .Local, name, take_type(parser), entry.value, parser.function)
	}
}

@(private = "file")
free_symbol :: proc "c" (element: rawptr) {
	symbol := (^Stabs_Symbol)(element)
	if symbol == nil {
		return
	}
	util.free(rawptr(symbol.name))
	types.rz_type_free(symbol.type)
	util.free(symbol)
}

@(private = "file")
free_type :: proc "c" (type: rawptr) {
	types.rz_type_free((^types.Type)(type))
}

// Adds the types and prototypes of the records to the database, and returns the
// new symbols. Returns nil if there is no memory.
@(export)
rz_bin_stabs_debug_info :: proc "c" (stabs: ^Stabs, typedb: ^types.Type_DB) -> ^Stabs_Debug_Info {
	if !util.precondition(stabs != nil && typedb != nil) {
		return nil
	}
	info := (^Stabs_Debug_Info)(util.calloc(1, size_of(Stabs_Debug_Info)))
	if info == nil {
		return nil
	}
	util.rz_pvector_init(&info.symbols, free_symbol)
	parser := Symbol_Parser {
		typedb      = typedb,
		symbols     = &info.symbols,
		known_types = util.ht_up_new(nil, free_type),
	}
	if parser.known_types == nil {
		rz_bin_stabs_debug_info_free(info)
		return nil
	}
	for &entry in stabs_entries(stabs) {
		if util.str_is_empty(entry.string) {
			continue
		}
		#partial switch entry.type {
		case .Global, .Static_Data, .Static_Bss, .Function, .Local, .Parameter, .Register:
			parse_symbol(&parser, &entry)
		}
	}
	finish_function(&parser)
	util.ht_up_free(parser.known_types)
	return info
}

@(export)
rz_bin_stabs_debug_info_free :: proc "c" (info: ^Stabs_Debug_Info) {
	if info == nil {
		return
	}
	util.rz_pvector_fini(&info.symbols)
	util.free(info)
}
