// SPDX-FileCopyrightText: 2011-2014 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2015 Nicholas Marriott <nicm@openbsd.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Odin implementation of rz_magic, exported through the C ABI declared in
// librz/include/rz_magic.h. See doc/odin.md for the porting rules.
package rz_magic

import "core:c"
import util "rz:util/odin"

when ODIN_OS != .Linux {
	#panic("the Odin version of rz_magic supports only Linux")
}

// Mirrors RZ_BUILD_DEBUG in rz_userconf.h.
BUILD_DEBUG :: #config(RZ_BUILD_DEBUG, false)

// Mirrors enum magic_type. A leading U is for unsigned, L for local time, Q for
// quad and BE, LE and ME are byte orders.
Rule_Type :: enum c.int {
	// An invalid rule, which never matches.
	None,
	Byte,
	Short,
	Long,
	Quad,
	U_Byte,
	U_Short,
	U_Long,
	U_Quad,
	Float,
	Double,
	String,
	Pstring,
	Date,
	Q_Date,
	L_Date,
	QL_Date,
	U_Date,
	UQ_Date,
	UL_Date,
	UQL_Date,
	BE_Short,
	BE_Long,
	BE_Quad,
	UBE_Short,
	UBE_Long,
	UBE_Quad,
	BE_Float,
	BE_Double,
	BE_Date,
	BE_Q_Date,
	BE_L_Date,
	BE_QL_Date,
	UBE_Date,
	UBE_Q_Date,
	UBE_L_Date,
	UBE_QL_Date,
	BE_String16,
	LE_Short,
	LE_Long,
	LE_Quad,
	ULE_Short,
	ULE_Long,
	ULE_Quad,
	LE_Float,
	LE_Double,
	LE_Date,
	LE_Q_Date,
	LE_L_Date,
	LE_QL_Date,
	ULE_Date,
	ULE_Q_Date,
	ULE_L_Date,
	ULE_QL_Date,
	LE_String16,
	ME_Long,
	ME_Date,
	ME_L_Date,
	Regex,
	Search,
	Default,
	Clear,
	Name,
	Use,
}

// Mirrors RzMagicLine, one rule of a magic file. test_rz_magic_layout checks
// the C side of the layouts in this file.
Rule :: struct {
	node:              util.RB_Node,
	root:              ^Magic,
	line:              u32,
	strength:          u32,
	parent:            ^Rule,
	strength_operator: u8,
	strength_value:    u32,
	// The rule is tested in the pass for text, which is the first one.
	text:              c.int,
	offset:            i64,
	offset_relative:   c.int,
	// ' ' if offset is not read from the data.
	indirect_type:     u8,
	indirect_relative: c.int,
	indirect_offset:   i64,
	indirect_operator: u8,
	indirect_operand:  i64,
	name:              cstring,
	type:              Rule_Type,
	type_string:       cstring,
	type_operator:     u8,
	type_operand:      i64,
	// '[' is "<=" and ']' is ">=".
	test_operator:     u8,
	test_not:          c.int,
	// Has test_string_size bytes, which may be NULs, and a NUL.
	test_string:       [^]u8,
	test_string_size:  c.size_t,
	test_unsigned:     u64,
	test_signed:       i64,
	test_double:       f64,
	// The value is formatted for its type first, because result has a "%s".
	stringify:         c.int,
	// A format with at most one conversion, which fits to the type. It is not
	// checked for rules of the type None.
	result:            cstring,
	mimetype:          cstring,
	// Values are ^Rule
	children:          ^util.List,
}

#assert(offset_of(Rule, root) == 3 * size_of(rawptr))
#assert(offset_of(Rule, line) == 4 * size_of(rawptr))
when size_of(rawptr) == 8 {
	#assert(offset_of(Rule, parent) == 40)
	#assert(offset_of(Rule, strength_value) == 52)
	#assert(offset_of(Rule, offset) == 64)
	#assert(offset_of(Rule, indirect_type) == 76)
	#assert(offset_of(Rule, indirect_relative) == 80)
	#assert(offset_of(Rule, indirect_offset) == 88)
	#assert(offset_of(Rule, indirect_operand) == 104)
	#assert(offset_of(Rule, name) == 112)
	#assert(offset_of(Rule, type) == 120)
	#assert(offset_of(Rule, type_string) == 128)
	#assert(offset_of(Rule, type_operand) == 144)
	#assert(offset_of(Rule, test_not) == 156)
	#assert(offset_of(Rule, test_string) == 160)
	#assert(offset_of(Rule, test_double) == 192)
	#assert(offset_of(Rule, stringify) == 200)
	#assert(offset_of(Rule, result) == 208)
	#assert(offset_of(Rule, children) == 224)
	#assert(size_of(Rule) == 232)
}

// Mirrors RzMagic. The regular expressions check the formats of results, and
// are compiled when the first one is loaded.
Magic :: struct {
	path:          cstring,
	// The rules without a parent, by descending strength.
	rules:         ^util.RB_Node,
	named_rules:   ^util.RB_Node,
	compiled:      c.int,
	format_short:  rawptr,
	format_long:   rawptr,
	format_quad:   rawptr,
	format_float:  rawptr,
	format_string: rawptr,
}

#assert(offset_of(Magic, rules) == size_of(rawptr))
#assert(offset_of(Magic, compiled) == 3 * size_of(rawptr))
#assert(offset_of(Magic, format_short) == 4 * size_of(rawptr))
#assert(offset_of(Magic, format_string) == 8 * size_of(rawptr))
#assert(size_of(Magic) == 9 * size_of(rawptr))

Family :: enum u8 {
	None,
	Signed,
	Unsigned,
	Float,
	Signed_Date,
	Unsigned_Date,
	String,
	Pstring,
	Regex,
	Search,
	Default,
	Clear,
	Name,
	Use,
	// Known types whose test is not implemented.
	Unsupported,
}

Byte_Order :: enum u8 {
	Native,
	Big,
	Little,
}

// The conversions which are allowed in the result of a rule.
Format_Class :: enum u8 {
	// The result is not used.
	None,
	Short,
	Long,
	Quad,
	Float,
	String,
}

Type_Info :: struct {
	family:   Family,
	order:    Byte_Order,
	// Size of the value in bytes.
	size:     u8,
	// How much the type adds to the strength of a rule.
	weight:   u8,
	format:   Format_Class,
	// "%s" gets the text of the value, not a value formatted for the type.
	is_text:  bool,
	// Dates are in local time.
	is_local: bool,
}

@(rodata)
type_infos := [Rule_Type]Type_Info {
	.None        = {},
	.Byte        = {.Signed, .Native, 1, 1, .Short, false, false},
	.Short       = {.Signed, .Native, 2, 2, .Short, false, false},
	.Long        = {.Signed, .Native, 4, 4, .Long, false, false},
	.Quad        = {.Signed, .Native, 8, 8, .Quad, false, false},
	.U_Byte      = {.Unsigned, .Native, 1, 1, .Short, false, false},
	.U_Short     = {.Unsigned, .Native, 2, 2, .Short, false, false},
	.U_Long      = {.Unsigned, .Native, 4, 4, .Long, false, false},
	.U_Quad      = {.Unsigned, .Native, 8, 8, .Quad, false, false},
	.Float       = {.Float, .Native, 4, 4, .Float, false, false},
	.Double      = {.Float, .Native, 8, 8, .Float, false, false},
	.String      = {.String, .Native, 0, 0, .String, true, false},
	.Pstring     = {.Pstring, .Native, 0, 0, .String, true, false},
	.Date        = {.Signed_Date, .Native, 4, 4, .String, true, false},
	.Q_Date      = {.Signed_Date, .Native, 8, 8, .String, true, false},
	.L_Date      = {.Signed_Date, .Native, 4, 4, .String, true, true},
	.QL_Date     = {.Signed_Date, .Native, 8, 8, .String, true, true},
	.U_Date      = {.Unsigned_Date, .Native, 4, 4, .String, true, false},
	.UQ_Date     = {.Unsigned_Date, .Native, 8, 8, .String, true, false},
	.UL_Date     = {.Unsigned_Date, .Native, 4, 4, .String, true, true},
	.UQL_Date    = {.Unsigned_Date, .Native, 8, 8, .String, true, true},
	.BE_Short    = {.Signed, .Big, 2, 2, .Short, false, false},
	.BE_Long     = {.Signed, .Big, 4, 4, .Long, false, false},
	.BE_Quad     = {.Signed, .Big, 8, 8, .Quad, false, false},
	.UBE_Short   = {.Unsigned, .Big, 2, 2, .Short, false, false},
	.UBE_Long    = {.Unsigned, .Big, 4, 4, .Long, false, false},
	.UBE_Quad    = {.Unsigned, .Big, 8, 8, .Quad, false, false},
	.BE_Float    = {.Float, .Big, 4, 4, .Float, false, false},
	.BE_Double   = {.Float, .Big, 8, 8, .Float, false, false},
	.BE_Date     = {.Signed_Date, .Big, 4, 4, .String, true, false},
	.BE_Q_Date   = {.Signed_Date, .Big, 8, 8, .String, true, false},
	.BE_L_Date   = {.Signed_Date, .Big, 4, 4, .String, true, true},
	.BE_QL_Date  = {.Signed_Date, .Big, 8, 8, .String, true, true},
	.UBE_Date    = {.Unsigned_Date, .Big, 4, 4, .String, true, false},
	.UBE_Q_Date  = {.Unsigned_Date, .Big, 8, 8, .String, true, false},
	.UBE_L_Date  = {.Unsigned_Date, .Big, 4, 4, .String, true, true},
	.UBE_QL_Date = {.Unsigned_Date, .Big, 8, 8, .String, true, true},
	.BE_String16 = {.Unsupported, .Big, 0, 0, .None, true, false},
	.LE_Short    = {.Signed, .Little, 2, 2, .Short, false, false},
	.LE_Long     = {.Signed, .Little, 4, 8, .Long, false, false},
	.LE_Quad     = {.Signed, .Little, 8, 8, .Quad, false, false},
	.ULE_Short   = {.Unsigned, .Little, 2, 2, .Short, false, false},
	.ULE_Long    = {.Unsigned, .Little, 4, 8, .Long, false, false},
	.ULE_Quad    = {.Unsigned, .Little, 8, 8, .Quad, false, false},
	.LE_Float    = {.Float, .Little, 4, 8, .Float, false, false},
	.LE_Double   = {.Float, .Little, 8, 8, .Float, false, false},
	.LE_Date     = {.Signed_Date, .Little, 4, 8, .String, true, false},
	.LE_Q_Date   = {.Signed_Date, .Little, 8, 8, .String, true, false},
	.LE_L_Date   = {.Signed_Date, .Little, 4, 8, .String, true, true},
	.LE_QL_Date  = {.Signed_Date, .Little, 8, 8, .String, true, true},
	.ULE_Date    = {.Unsigned_Date, .Little, 4, 8, .String, true, false},
	.ULE_Q_Date  = {.Unsigned_Date, .Little, 8, 8, .String, true, false},
	.ULE_L_Date  = {.Unsigned_Date, .Little, 4, 8, .String, true, true},
	.ULE_QL_Date = {.Unsigned_Date, .Little, 8, 8, .String, true, true},
	.LE_String16 = {.Unsupported, .Little, 0, 0, .None, true, false},
	.ME_Long     = {.Unsupported, .Native, 4, 8, .Long, false, false},
	.ME_Date     = {.Unsupported, .Native, 4, 8, .String, true, false},
	.ME_L_Date   = {.Unsupported, .Native, 4, 8, .String, true, true},
	.Regex       = {.Regex, .Native, 0, 0, .String, true, false},
	.Search      = {.Search, .Native, 0, 0, .String, true, false},
	.Default     = {.Default, .Native, 0, 0, .String, false, false},
	.Clear       = {.Clear, .Native, 0, 0, .String, false, false},
	.Name        = {.Name, .Native, 0, 0, .None, false, false},
	.Use         = {.Use, .Native, 0, 0, .None, false, false},
}

// Orders the rules by descending strength, then by their line.
compare_strength :: proc "c" (incoming: rawptr, in_tree: ^util.RB_Node, user: rawptr) -> c.int {
	a, b := (^Rule)(incoming), (^Rule)(in_tree)
	switch {
	case a.strength < b.strength:
		return 1
	case a.strength > b.strength:
		return -1
	case a.line < b.line:
		return -1
	case a.line > b.line:
		return 1
	}
	return 0
}

compare_name :: proc "c" (incoming: rawptr, in_tree: ^util.RB_Node, user: rawptr) -> c.int {
	return util.strcmp((^Rule)(incoming).name, (^Rule)(in_tree).name)
}
