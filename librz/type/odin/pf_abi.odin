// SPDX-FileCopyrightText: 2026 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The types of the pf engine, which reads binary data with a format string.
// They mirror librz/include/rz_pf.h and the private headers in librz/type/pf.
// test_rz_pf_layout in test_pf.c checks the C side of all layouts.
package rz_type

import "core:c"
import util "rz:util/odin"

// Mirrors RzPfMode.
Pf_Mode :: enum c.uint {
	Text,
	Json,
	C_Struct,
	Quiet,
	Write,
	Dot,
}

// Mirrors RzPfErrSeverity.
Pf_Severity :: enum c.uint {
	Warning,
	Error,
}

// Mirrors RzPfErrCategory.
Pf_Error_Category :: enum c.uint {
	Syntax,
	Semantic,
	Range,
	Deprecated,
	Data,
	Depth,
}

// Mirrors RzPfError.
Pf_Error :: struct {
	severity: Pf_Severity,
	category: Pf_Error_Category,
	// Offset into the format string, or -1.
	pos:      c.int,
	// Owned.
	message:  cstring,
}

// Mirrors RzPfPalette. Colors which are nil are not printed.
Pf_Palette :: struct {
	offset:      cstring,
	name:        cstring,
	endian:      cstring,
	hex_literal: cstring,
	label:       cstring,
	reset:       cstring,
}

// Mirrors RzPfRenderOpts. All pointers are borrowed and may be nil.
Pf_Render_Options :: struct {
	field_filter:  cstring,
	graph_label:   cstring,
	palette:       ^Pf_Palette,
	typedb:        ^Type_DB,
	short_offsets: c.bool,
}

// Mirrors RzPfEndian.
Pf_Endian :: enum c.uint {
	// The byte order of the context.
	Context,
	Little,
	Big,
}

// Mirrors RzPfTimeFmt.
Pf_Time_Format :: enum c.uint {
	Unix32,
	Unix64,
	Unix_Ms,
	Unix_Us,
	Unix_Ns,
	Filetime,
	Dos,
	Hfs,
	Oletime,
	Webkit,
	Cocoa,
}

// Mirrors RzPfFieldType.
Pf_Field_Type :: enum c.uint {
	Hex8,
	Hex16,
	Hex32,
	Hex64,
	Dec_S8,
	Dec_S16,
	Dec_S32,
	Dec_S64,
	Dec_U8,
	Dec_U16,
	Dec_U32,
	Dec_U64,
	Oct8,
	Oct16,
	Oct32,
	Oct64,
	Bin8,
	Bin16,
	Bin32,
	Bin64,
	Float16,
	Float32,
	Float64,
	Char,
	Uint128,
	Timestamp,
	// Inline string.
	Z_String,
	// Pointer to a string.
	Str_Ptr,
	Pointer,
	Hexdump,
	Uleb128,
	Sleb128,
	Enum,
	Bitfield,
	Struct,
	Skip,
	Align,
	// Bits of a packed bitstream.
	Bits,
	// Whole bytes unpacked to an array of single bits.
	Bitvec,
	Guid,
	Tlv,
}

// Mirrors RzPfBitOrder.
Pf_Bit_Order :: enum c.uint {
	Msb,
	Lsb,
}

// Mirrors RzPfGuidLayout.
Pf_Guid_Layout :: enum c.uint {
	// Mixed-endian.
	Ms,
	Big,
	Little,
}

// Mirrors RzPfBitflag.
Pf_Bitflag :: struct {
	// Owned.
	name:  cstring,
	value: u64,
}

// Mirrors RzPfTlvSpec.
Pf_Tlv_Spec :: struct {
	tag_size:            c.int,
	len_size:            c.int,
	tag_endian:          Pf_Endian,
	len_endian:          Pf_Endian,
	len_includes_header: c.bool,
	// Owned, may be nil.
	dispatch_name:       cstring,
}

// Mirrors RzPfField. All pointers are owned and may be nil.
Pf_Field :: struct {
	type:             Pf_Field_Type,
	endian:           Pf_Endian,
	name:             cstring,
	type_name:        cstring,
	encoding:         util.String_Encoding,
	timefmt:          Pf_Time_Format,
	// -1 for a scalar.
	array_count:      c.int,
	is_pointer:       c.bool,
	// Name of the field with the array count.
	length_ref:       cstring,
	// Size of the length in front of a string, or 0.
	str_len_prefix:   c.int,
	str_len_in_bytes: c.bool,
	// Size of a string of fixed size, or 0.
	str_fixed_len:    c.int,
	align_to:         c.int,
	// The number of bits for Bits and Bitvec, a number of bytes or 0 for Enum,
	// Bitfield and Pointer.
	bit_width:        c.int,
	bit_order:        Pf_Bit_Order,
	guid_layout:      Pf_Guid_Layout,
	bitflags:         [^]Pf_Bitflag,
	bitflag_count:    c.int,
	bitfield_size:    c.int,
	tlv_spec:         ^Pf_Tlv_Spec,
}

// Mirrors RzPfFormat.
Pf_Format :: struct {
	fields:   [^]Pf_Field,
	nfields:  c.int,
	repeat:   c.int,
	is_union: c.bool,
	errors:   [^]Pf_Error,
	nerrors:  c.int,
	// Copy of the format string.
	source:   cstring,
}

// Mirrors RzPfScalar.
Pf_Scalar :: struct #raw_union {
	v_u8:  u8,
	v_s8:  i8,
	v_u16: u16,
	v_s16: i16,
	v_u32: u32,
	v_s32: i32,
	v_u64: u64,
	v_s64: i64,
	v_f32: f32,
	v_f64: f64,
	// Owned, UTF-8.
	v_str: cstring,
	// Owned.
	v_raw: [^]u8,
}

// Mirrors RzPfValue.
Pf_Value :: struct {
	type:          Pf_Field_Type,
	endian:        Pf_Endian,
	// Owned, may be nil.
	name:          cstring,
	// Owned, may be nil.
	type_name:     cstring,
	encoding:      util.String_Encoding,
	timefmt:       Pf_Time_Format,
	offset:        u64,
	is_pointer:    c.bool,
	// The string has no NUL before the end of the buffer.
	overflow:      c.bool,
	ptr_addr:      u64,
	count:         c.int,
	// Owned array with count elements, or nil.
	scalars:       [^]Pf_Scalar,
	// Length of the bytes in v_raw.
	raw_len:       c.int,
	bit_width:     c.int,
	bit_offset:    c.int,
	guid_layout:   Pf_Guid_Layout,
	bitflags:      [^]Pf_Bitflag,
	bitflag_count: c.int,
	tlv_tag:       u64,
	tlv_length:    u64,
	// Owned.
	children:      [^]Pf_Value,
	nchildren:     c.int,
}

// Mirrors RzPfReadAtCb.
Pf_Read_At :: proc "c" (user: rawptr, address: u64, buffer: [^]u8, length: c.int) -> c.int

// Mirrors RzPfCtx.
Pf_Context :: struct {
	typedb:       ^Type_DB,
	big_endian:   c.bool,
	// Size of a pointer: 16, 32 or 64.
	bits:         c.int,
	read_at:      Pf_Read_At,
	read_at_user: rawptr,
	max_depth:    c.int,
}

when size_of(rawptr) == 8 {
	#assert(offset_of(Pf_Error, category) == 4)
	#assert(offset_of(Pf_Error, pos) == 8)
	#assert(offset_of(Pf_Error, message) == 16)
	#assert(size_of(Pf_Error) == 24)
	#assert(offset_of(Pf_Palette, reset) == 40)
	#assert(size_of(Pf_Palette) == 48)
	#assert(offset_of(Pf_Render_Options, palette) == 16)
	#assert(offset_of(Pf_Render_Options, typedb) == 24)
	#assert(offset_of(Pf_Render_Options, short_offsets) == 32)
	#assert(size_of(Pf_Render_Options) == 40)
	#assert(offset_of(Pf_Bitflag, value) == 8)
	#assert(size_of(Pf_Bitflag) == 16)
	#assert(offset_of(Pf_Tlv_Spec, len_includes_header) == 16)
	#assert(offset_of(Pf_Tlv_Spec, dispatch_name) == 24)
	#assert(size_of(Pf_Tlv_Spec) == 32)
	#assert(offset_of(Pf_Field, name) == 8)
	#assert(offset_of(Pf_Field, encoding) == 24)
	#assert(offset_of(Pf_Field, array_count) == 32)
	#assert(offset_of(Pf_Field, is_pointer) == 36)
	#assert(offset_of(Pf_Field, length_ref) == 40)
	#assert(offset_of(Pf_Field, str_len_in_bytes) == 52)
	#assert(offset_of(Pf_Field, str_fixed_len) == 56)
	#assert(offset_of(Pf_Field, bit_width) == 64)
	#assert(offset_of(Pf_Field, guid_layout) == 72)
	#assert(offset_of(Pf_Field, bitflags) == 80)
	#assert(offset_of(Pf_Field, bitfield_size) == 92)
	#assert(offset_of(Pf_Field, tlv_spec) == 96)
	#assert(size_of(Pf_Field) == 104)
	#assert(offset_of(Pf_Format, nfields) == 8)
	#assert(offset_of(Pf_Format, is_union) == 16)
	#assert(offset_of(Pf_Format, errors) == 24)
	#assert(offset_of(Pf_Format, nerrors) == 32)
	#assert(offset_of(Pf_Format, source) == 40)
	#assert(size_of(Pf_Format) == 48)
	#assert(size_of(Pf_Scalar) == 8)
	#assert(offset_of(Pf_Value, name) == 8)
	#assert(offset_of(Pf_Value, encoding) == 24)
	#assert(offset_of(Pf_Value, offset) == 32)
	#assert(offset_of(Pf_Value, overflow) == 41)
	#assert(offset_of(Pf_Value, ptr_addr) == 48)
	#assert(offset_of(Pf_Value, count) == 56)
	#assert(offset_of(Pf_Value, scalars) == 64)
	#assert(offset_of(Pf_Value, raw_len) == 72)
	#assert(offset_of(Pf_Value, bit_offset) == 80)
	#assert(offset_of(Pf_Value, guid_layout) == 84)
	#assert(offset_of(Pf_Value, bitflags) == 88)
	#assert(offset_of(Pf_Value, bitflag_count) == 96)
	#assert(offset_of(Pf_Value, tlv_tag) == 104)
	#assert(offset_of(Pf_Value, tlv_length) == 112)
	#assert(offset_of(Pf_Value, children) == 120)
	#assert(offset_of(Pf_Value, nchildren) == 128)
	#assert(size_of(Pf_Value) == 136)
	#assert(offset_of(Pf_Context, big_endian) == 8)
	#assert(offset_of(Pf_Context, bits) == 12)
	#assert(offset_of(Pf_Context, read_at) == 16)
	#assert(offset_of(Pf_Context, read_at_user) == 24)
	#assert(offset_of(Pf_Context, max_depth) == 32)
	#assert(size_of(Pf_Context) == 40)
}

// Whether the scalars own a string.
is_string_type :: #force_inline proc "contextless" (type: Pf_Field_Type) -> bool {
	return type == .Z_String || type == .Str_Ptr
}

// Whether the scalars own raw bytes.
is_raw_type :: #force_inline proc "contextless" (type: Pf_Field_Type) -> bool {
	return type == .Hexdump || type == .Uint128 || type == .Guid || type == .Tlv
}

// The byte order as it is named in JSON.
endian_name :: #force_inline proc "contextless" (endian: Pf_Endian) -> cstring {
	#partial switch endian {
	case .Little:
		return "little"
	case .Big:
		return "big"
	}
	return "context"
}
