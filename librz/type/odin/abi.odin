// SPDX-FileCopyrightText: 2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Odin implementation of rz_type, exported through the C ABI declared in
// librz/include/rz_type.h. See doc/odin.md for the porting rules.
//
// This file has the types of rz_type.h and parser/types_parser.h, which all
// files of the package share. test_type_layout in test_type.c checks the C side
// of all layouts.
package rz_type

import "core:c"
import util "rz:util/odin"

// Mirrors RzTypeTarget, which owns its strings.
Target :: struct {
	cpu:          cstring,
	bits:         c.int,
	// Size of a pointer if > 0, otherwise bits is used.
	addr_bits:    c.int,
	os:           cstring,
	big_endian:   c.bool,
	default_type: cstring,
}

// Mirrors RzFormatDataInternal, which is deprecated.
Format_Data :: struct {
	slide:    c.int,
	oldslide: c.int,
	ident:    c.int,
}

// Mirrors RzTypeDB.
Type_DB :: struct {
	user:                 rawptr,
	// Name to ^Base_Type
	types:                ^util.HtSP,
	// Name to `pf` format
	formats:              ^util.HtSS,
	// Name to ^Callable
	callables:            ^util.HtSP,
	target:               ^Target,
	parser:               ^Type_Parser,
	num:                  ^util.Num,
	iob:                  util.Print_Io_Bind,
	format_internal_data: ^Format_Data,
	// Calls of rz_type_db_init() which are not applied yet, see
	// rz_type_db_load_pending(). Nil if there are none.
	pending_loads:        ^util.Vector,
	// Owns the names set by rz_type_func_cc_set(), which the callables borrow.
	cc_names:             util.String_Const_Pool,
	// ^Callable. They are not in the database anymore, but types of function
	// pointers may still refer to them.
	removed_callables:    ^util.Pointer_Vector,
}

// Mirrors RzTypeAttribute. The lowest bits are the typeclass.
Attributes :: u64

ATTRIBUTE_TYPECLASS_MASK :: 0xf

// Mirrors RzTypeTypeclass.
Typeclass :: enum c.uint {
	None,
	Num,
	Integral,
	Floating,
	// Integers for pointers.
	Address,
	Integral_Signed,
	Integral_Unsigned,
	Invalid,
}

// Mirrors RzBaseTypeKind.
Base_Type_Kind :: enum c.uint {
	Struct,
	Union,
	Enum,
	Typedef,
	Atomic,
}

// Mirrors RzTypeEnumCase.
Enum_Case :: struct {
	name: cstring,
	val:  i64,
}

// Mirrors RzTypeStructMember and RzTypeUnionMember, which are identical.
Member :: struct {
	name:   cstring,
	type:   ^Type,
	// In bytes.
	offset: c.size_t,
	// Width of a bitfield in bits, or 0 if the member is not a bitfield.
	size:   c.size_t,
}

// Mirrors RzBaseType, which owns its name, type and elements.
Base_Type :: struct {
	name:  cstring,
	// The type of a typedef, atomic type or enum.
	type:  ^Type,
	// Size of the whole type in bits.
	size:  u64,
	kind:  Base_Type_Kind,
	attrs: Attributes,
	using data: struct #raw_union {
		// ^Member, for structs and unions.
		members: util.Vector,
		// ^Enum_Case
		cases:   util.Vector,
	},
}

// Mirrors RzTypeKind.
Type_Kind :: enum c.uint {
	Identifier,
	Pointer,
	Array,
	Callable,
}

// Mirrors RzTypeIdentifierKind.
Identifier_Kind :: enum c.uint {
	Unspecified,
	Struct,
	Union,
	Enum,
}

// Mirrors struct rz_type_t. The kind selects the member of the union. A type
// owns its name and the type which it points to, but not the callable.
Type :: struct {
	kind: Type_Kind,
	using data: struct #raw_union {
		identifier: struct {
			kind:     Identifier_Kind,
			name:     cstring,
			is_const: c.bool,
		},
		pointer:    struct {
			type:     ^Type,
			is_const: c.bool,
		},
		array:      struct {
			type:  ^Type,
			count: u64,
		},
		callable:   ^Callable,
	},
}

// Mirrors RzCallableArg.
Callable_Arg :: struct {
	name: cstring,
	type: ^Type,
}

// The bit fields of RzCallable in the order of their bits.
Callable_Flag :: enum u8 {
	// Does not return.
	Noret,
	Has_Unspecified_Parameters,
}

// Mirrors RzCallable.
Callable :: struct {
	name:  cstring,
	ret:   ^Type,
	// ^Callable_Arg
	args:  ^util.Pointer_Vector,
	// Borrowed.
	cc:    cstring,
	flags: bit_set[Callable_Flag;u8],
}

// Mirrors RzCallableArgSuffixCb.
Callable_Arg_Suffix :: proc "c" (buffer: ^util.String_Buffer, argument: ^Callable_Arg, user: rawptr)

// Mirrors RzTypePath.
Type_Path :: struct {
	typ:  ^Type,
	path: cstring,
}

// Mirrors RzTypePathTuple.
Type_Path_Tuple :: struct {
	path: ^Type_Path,
	root: ^Type,
}

// Mirrors RzTypeCond.
Condition :: enum c.uint {
	Al,
	Eq,
	Ne,
	Ge,
	Gt,
	Le,
	Lt,
	Nv,
	Hs,
	Lo,
	Mi,
	Pl,
	Vs,
	Vc,
	Hi,
	Ls,
	Hex_Scl_True,
	Hex_Scl_False,
	Hex_Vec_True,
	Hex_Vec_False,
	Exception,
}

// Mirrors RzTypeConstraint.
Constraint :: struct {
	cond: Condition,
	val:  u64,
}

// The bits of RzTypePrintOpts, which is documented in rz_type.h.
Print_Option :: enum {
	Multiline                    = 0,
	Unfold_Anon_Only             = 1,
	Unfold_Anon_Only_Strict      = 2,
	Zero_Vla                     = 3,
	No_End_Semicolon             = 4,
	Anonymous                    = 5,
	End_Newline                  = 6,
	Show_Typedef                 = 7,
	Allow_Non_Existent_Base_Type = 8,
}

Print_Options :: distinct bit_set[Print_Option;c.uint]

// Mirrors RzTypeFormat.
Type_Format :: struct {
	name: cstring,
	body: cstring,
}

// Mirrors struct rz_type_parser_t in parser/c_cpp_parser.c, which is opaque for
// all other C files.
Type_Parser :: struct {
	state:    ^Parser_State,
	// Owner of the tables in state, whose pending loads are applied before
	// parsing. Nil if there is none.
	typedb:   ^Type_DB,
	// Whether the tables of state belong to the parser.
	owns_hts: c.bool,
}

// Mirrors CParserAnonymousTypesState, the numbers for the next names.
Parser_Anonymous_Types :: struct {
	unions:    c.size_t,
	structs:   c.size_t,
	enums:     c.size_t,
	callables: c.size_t,
}

// Mirrors CParserState.
Parser_State :: struct {
	verbose:   c.bool,
	// Name to ^Base_Type
	types:     ^util.HtSP,
	// Name to ^Callable
	callables: ^util.HtSP,
	forward:   ^util.HtSP,
	errors:    ^util.String_Buffer,
	warnings:  ^util.String_Buffer,
	debug:     ^util.String_Buffer,
	anon:      Parser_Anonymous_Types,
}

// Mirrors ParserTypePair.
Parser_Type_Pair :: struct {
	btype: ^Base_Type,
	type:  ^Type,
}

// Mirrors TSNode in tree_sitter/api.h.
TS_Node :: struct {
	context_: [4]u32,
	id:       rawptr,
	tree:     rawptr,
}

#assert(offset_of(Target, bits) == size_of(rawptr))
#assert(offset_of(Target, addr_bits) == size_of(rawptr) + 4)
#assert(offset_of(Target, os) == size_of(rawptr) + 8)
#assert(offset_of(Target, big_endian) == 2 * size_of(rawptr) + 8)
#assert(offset_of(Target, default_type) == 3 * size_of(rawptr) + 8)
#assert(size_of(Target) == 4 * size_of(rawptr) + 8)

#assert(offset_of(Format_Data, oldslide) == 4)
#assert(offset_of(Format_Data, ident) == 8)
#assert(size_of(Format_Data) == 12)

#assert(offset_of(Type_DB, types) == size_of(rawptr))
#assert(offset_of(Type_DB, formats) == 2 * size_of(rawptr))
#assert(offset_of(Type_DB, callables) == 3 * size_of(rawptr))
#assert(offset_of(Type_DB, target) == 4 * size_of(rawptr))
#assert(offset_of(Type_DB, parser) == 5 * size_of(rawptr))
#assert(offset_of(Type_DB, num) == 6 * size_of(rawptr))
#assert(offset_of(Type_DB, iob) == 7 * size_of(rawptr))
#assert(offset_of(Type_DB, format_internal_data) == 7 * size_of(rawptr) + size_of(util.Print_Io_Bind))
#assert(offset_of(Type_DB, pending_loads) == 8 * size_of(rawptr) + size_of(util.Print_Io_Bind))
#assert(offset_of(Type_DB, cc_names) == 9 * size_of(rawptr) + size_of(util.Print_Io_Bind))
#assert(offset_of(Type_DB, removed_callables) == 10 * size_of(rawptr) + size_of(util.Print_Io_Bind))
#assert(size_of(Type_DB) == 11 * size_of(rawptr) + size_of(util.Print_Io_Bind))

#assert(offset_of(Member, type) == size_of(rawptr))
#assert(offset_of(Member, offset) == 2 * size_of(rawptr))
#assert(offset_of(Member, size) == 3 * size_of(rawptr))
#assert(size_of(Member) == 4 * size_of(rawptr))

#assert(offset_of(Callable, ret) == size_of(rawptr))
#assert(offset_of(Callable, args) == 2 * size_of(rawptr))
#assert(offset_of(Callable, cc) == 3 * size_of(rawptr))
#assert(offset_of(Callable, flags) == 4 * size_of(rawptr))
#assert(size_of(Callable) == 5 * size_of(rawptr))

#assert(offset_of(Callable_Arg, type) == size_of(rawptr))
#assert(size_of(Callable_Arg) == 2 * size_of(rawptr))
#assert(offset_of(Type_Path, path) == size_of(rawptr))
#assert(size_of(Type_Path) == 2 * size_of(rawptr))
#assert(offset_of(Type_Path_Tuple, root) == size_of(rawptr))
#assert(size_of(Type_Path_Tuple) == 2 * size_of(rawptr))
#assert(offset_of(Type_Format, body) == size_of(rawptr))
#assert(size_of(Type_Format) == 2 * size_of(rawptr))

#assert(offset_of(Parser_Anonymous_Types, structs) == size_of(rawptr))
#assert(offset_of(Parser_Anonymous_Types, enums) == 2 * size_of(rawptr))
#assert(offset_of(Parser_Anonymous_Types, callables) == 3 * size_of(rawptr))
#assert(offset_of(Parser_State, types) == size_of(rawptr))
#assert(offset_of(Parser_State, callables) == 2 * size_of(rawptr))
#assert(offset_of(Parser_State, forward) == 3 * size_of(rawptr))
#assert(offset_of(Parser_State, errors) == 4 * size_of(rawptr))
#assert(offset_of(Parser_State, warnings) == 5 * size_of(rawptr))
#assert(offset_of(Parser_State, debug) == 6 * size_of(rawptr))
#assert(offset_of(Parser_State, anon) == 7 * size_of(rawptr))
#assert(size_of(Parser_State) == 11 * size_of(rawptr))
#assert(offset_of(Parser_Type_Pair, type) == size_of(rawptr))
#assert(size_of(Parser_Type_Pair) == 2 * size_of(rawptr))
#assert(offset_of(Type_Parser, typedb) == size_of(rawptr))
#assert(offset_of(Type_Parser, owns_hts) == 2 * size_of(rawptr))
#assert(size_of(Type_Parser) == 3 * size_of(rawptr))
#assert(offset_of(TS_Node, id) == 16)
#assert(offset_of(TS_Node, tree) == 16 + size_of(rawptr))
#assert(size_of(TS_Node) == 16 + 2 * size_of(rawptr))

when size_of(rawptr) == 8 {
	#assert(offset_of(Enum_Case, val) == 8)
	#assert(size_of(Enum_Case) == 16)
	#assert(offset_of(Constraint, val) == 8)
	#assert(size_of(Constraint) == 16)

	#assert(offset_of(Base_Type, type) == 8)
	#assert(offset_of(Base_Type, size) == 16)
	#assert(offset_of(Base_Type, kind) == 24)
	#assert(offset_of(Base_Type, attrs) == 32)
	#assert(offset_of(Base_Type, data) == 40)
	#assert(size_of(Base_Type) == 96)

	#assert(offset_of(Type, data) == 8)
	#assert(offset_of(type_of(Type{}.identifier), name) == 8)
	#assert(offset_of(type_of(Type{}.identifier), is_const) == 16)
	#assert(offset_of(type_of(Type{}.pointer), is_const) == 8)
	#assert(offset_of(type_of(Type{}.array), count) == 8)
	#assert(size_of(Type) == 32)
}

// The members of a struct or union.
members_of :: #force_inline proc "contextless" (type: ^Base_Type) -> []Member {
	return ([^]Member)(type.members.a)[:type.members.len]
}

// The cases of an enum.
cases_of :: #force_inline proc "contextless" (type: ^Base_Type) -> []Enum_Case {
	return ([^]Enum_Case)(type.cases.a)[:type.cases.len]
}

is_empty :: #force_inline proc "contextless" (text: cstring) -> bool {
	return text == nil || ([^]u8)(text)[0] == 0
}

// Counterpart of RZ_STR_EQ(). Nil is only equal to nil.
is_equal :: #force_inline proc "contextless" (a, b: cstring) -> bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return util.strcmp(a, b) == 0
}

// Counterpart of rz_str_get(), which is inline in C.
text_or_empty :: #force_inline proc "contextless" (text: cstring) -> cstring {
	return text if text != nil else ""
}
