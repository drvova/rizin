// SPDX-FileCopyrightText: 2026 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Reads binary data with a parsed format of the pf engine. The data is untrusted:
// it has pointers, counts of arrays and nested records.
package rz_type

import "base:intrinsics"
import "core:c"
import "core:mem"
import util "rz:util/odin"

// Number of structs that a single rz_pf_read() reads in addition to two for each
// byte. Each repetition is one, because it may not consume any data. The depth
// does not limit the work: a struct with two pointers to itself, like the node of
// a cyclic doubly linked list, doubles it on each level.
PF_MAX_STRUCTS :: 65536

// The number of bytes which are read at a pointer to a struct.
@(private = "file")
STRUCT_SIZE_MAX :: 4096

// The data that is read. Nested data at another place has its own reader, which
// shares structs_left.
Pf_Reader :: struct {
	ctx:          ^Pf_Context,
	data:         []u8,
	// The address of the first byte of the data.
	base:         u64,
	depth:        int,
	structs_left: ^int,
}

// One instance of a struct.
@(private = "file")
Scope :: struct {
	// The fields which were read already, for `[@name]`.
	siblings: []Pf_Value,
	// Position in the current byte of a packed bitstream, 0 to 7.
	cursor:   c.int,
}

@(export)
rz_pf_ctx_new :: proc "c" () -> ^Pf_Context {
	ctx := (^Pf_Context)(util.calloc(1, size_of(Pf_Context)))
	if ctx != nil {
		ctx.bits = 64
		ctx.max_depth = 32
	}
	return ctx
}

@(export)
rz_pf_ctx_setup :: proc "c" (
	ctx: ^Pf_Context,
	typedb: ^Type_DB,
	big_endian: c.bool,
	bits: c.int,
	read_at: Pf_Read_At,
	user: rawptr,
) {
	if !util.precondition(ctx != nil) {
		return
	}
	ctx.typedb = typedb
	ctx.big_endian = big_endian
	ctx.bits = bits if bits == 16 || bits == 32 else 64
	ctx.read_at = read_at
	ctx.read_at_user = user
}

@(export)
rz_pf_ctx_free :: proc "c" (ctx: ^Pf_Context) {
	util.free(ctx)
}

// An integer of 1 to 8 bytes.
pf_load :: proc "contextless" (data: []u8, is_big: bool) -> u64 {
	load :: #force_inline proc "contextless" (data: []u8, $T: typeid, is_big: bool) -> u64 {
		value := intrinsics.unaligned_load((^T)(raw_data(data)))
		swap := is_big != (ODIN_ENDIAN == .Big)
		return u64(intrinsics.byte_swap(value) if swap else value)
	}
	switch len(data) {
	case 1:
		return u64(data[0])
	case 2:
		return load(data, u16, is_big)
	case 4:
		return load(data, u32, is_big)
	case 8:
		return load(data, u64, is_big)
	}
	value: u64
	if is_big {
		for byte in data {
			value = value << 8 | u64(byte)
		}
	} else {
		#reverse for byte in data {
			value = value << 8 | u64(byte)
		}
	}
	return value
}

// Stores an integer or float in the member of the scalar with the size of the
// data. All members of the same size have the same bits.
pf_store :: #force_inline proc "contextless" (scalar: ^Pf_Scalar, data: []u8, is_big: bool) {
	value := pf_load(data, is_big)
	switch len(data) {
	case 1:
		scalar.v_u8 = u8(value)
	case 2:
		scalar.v_u16 = u16(value)
	case 4:
		scalar.v_u32 = u32(value)
	case:
		scalar.v_u64 = value
	}
}

// A copy which is released with free(). Nil if it is empty.
pf_clone_bytes :: proc "contextless" (data: []u8) -> [^]u8 {
	if len(data) == 0 {
		return nil
	}
	copied := ([^]u8)(util.malloc(c.size_t(len(data))))
	if copied != nil {
		mem.copy_non_overlapping(copied, raw_data(data), len(data))
	}
	return copied
}

// Halves have fewer bits than any other float, so the conversion is exact. The
// payload of a NaN is dropped.
@(private = "file")
half_to_float :: proc "contextless" (half: u16) -> f32 {
	sign := u32(half >> 15) << 31
	exponent := u32(half >> 10) & 0x1f
	mantissa := u32(half) & 0x3ff
	switch exponent {
	case 0:
		return transmute(f32)(sign | transmute(u32)(f32(mantissa) / (1 << 24)))
	case 31:
		return transmute(f32)(sign | (0x7f800000 if mantissa == 0 else 0x7fc00000))
	}
	return transmute(f32)(sign | (exponent + 127 - 15) << 23 | mantissa << 13)
}

// Reads all elements which are in the data completely.
@(private = "file")
read_elements :: proc "contextless" (
	type: Pf_Field_Type,
	data: []u8,
	size: int,
	is_big: bool,
	destination: []Pf_Scalar,
) {
	scalars := destination[:min(len(destination), len(data) / size)]
	#partial switch type {
	case .Float16:
		for &scalar, index in scalars {
			scalar.v_f32 = half_to_float(u16(pf_load(data[index * size:][:size], is_big)))
		}
	case .Enum, .Bitfield:
		for &scalar, index in scalars {
			scalar.v_u32 = u32(pf_load(data[index * size:][:size], is_big))
		}
	case .Uint128, .Guid:
		// Stored as raw bytes, never as an array.
	case:
		switch size {
		case 1:
			for &scalar, index in scalars {
				scalar.v_u8 = data[index]
			}
		case 2:
			for &scalar, index in scalars {
				pf_store(&scalar, data[index * 2:][:2], is_big)
			}
		case 4:
			for &scalar, index in scalars {
				pf_store(&scalar, data[index * 4:][:4], is_big)
			}
		case 8:
			for &scalar, index in scalars {
				pf_store(&scalar, data[index * 8:][:8], is_big)
			}
		}
	}
}

// Decodes a LEB128 number, which ends after 64 bits at the latest.
@(private = "file")
decode_leb128 :: proc "contextless" (data: []u8, is_signed: bool) -> (value: u64, size: int) {
	shift: uint
	byte: u8
	for size < len(data) && shift < 64 {
		byte = data[size]
		size += 1
		value |= u64(byte & 0x7f) << shift
		shift += 7
		if byte & 0x80 == 0 {
			break
		}
	}
	if is_signed && shift < 64 && byte & 0x40 != 0 {
		value |= max(u64) << shift
	}
	return
}

// The number in the last field with this name that has one, which is 0 if there
// is none.
@(private = "file")
find_count :: proc "contextless" (siblings: []Pf_Value, name: cstring) -> u64 {
	#reverse for &value in siblings {
		if value.name == nil || util.strcmp(value.name, name) != 0 {
			continue
		}
		if value.count < 1 || value.scalars == nil {
			continue
		}
		scalar := value.scalars[0]
		#partial switch value.type {
		case .Hex8, .Dec_U8, .Oct8, .Bin8, .Char:
			return u64(scalar.v_u8)
		case .Dec_S8:
			return u64(scalar.v_s8)
		case .Hex16, .Dec_U16, .Oct16, .Bin16:
			return u64(scalar.v_u16)
		case .Dec_S16:
			return u64(scalar.v_s16)
		case .Hex32, .Dec_U32, .Oct32, .Bin32, .Enum, .Bitfield:
			return u64(scalar.v_u32)
		case .Dec_S32:
			return u64(scalar.v_s32)
		case .Hex64, .Dec_U64, .Oct64, .Bin64, .Dec_S64, .Pointer, .Uleb128, .Sleb128, .Bits:
			return scalar.v_u64
		}
		return 0
	}
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Warn,
		nil,
		"pf: [@%s] no earlier field with that name\n",
		name,
	)
	return 0
}

// The length of the array, which is 1 for a single value.
@(private = "file")
array_count :: proc "contextless" (field: ^Pf_Field, scope: ^Scope) -> int {
	if field.length_ref == nil {
		return max(1, int(field.array_count))
	}
	count := find_count(scope.siblings, field.length_ref)
	if count > u64(max(i32)) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"pf: [@%s] count %llu too large, clamping\n",
			field.length_ref,
			count,
		)
		return int(max(i32))
	}
	return max(1, int(count))
}

// Limits the number of elements which are created for an array. The count can come
// from the data, so beyond the largest literal one only elements which fit into the
// data are created.
@(private = "file")
limit_count :: proc "contextless" (count, available, size: int) -> int {
	return min(count, max(PF_MAX_ARRAY, available / size))
}

// Creates the scalars of the value.
@(private = "file")
new_scalars :: proc "contextless" (value: ^Pf_Value, count: int) -> []Pf_Scalar {
	value.scalars = pf_new_array(Pf_Scalar, count)
	if value.scalars == nil {
		return nil
	}
	value.count = c.int(count)
	return value.scalars[:count]
}

// The values can outlive the format of a nested struct, so they own their flags.
@(private = "file")
copy_bitflags :: proc "contextless" (field: ^Pf_Field, value: ^Pf_Value) {
	if field.bitflags == nil || field.bitflag_count < 1 {
		return
	}
	value.bitflags = pf_new_array(Pf_Bitflag, int(field.bitflag_count))
	if value.bitflags == nil {
		return
	}
	value.bitflag_count = field.bitflag_count
	for &flag, index in value.bitflags[:value.bitflag_count] {
		flag = {util.rz_str_dup(field.bitflags[index].name), field.bitflags[index].value}
	}
}

// Counts one struct. Returns false after a warning if there were too many of them
// already.
pf_take_struct :: proc "contextless" (reader: ^Pf_Reader, name: cstring) -> bool {
	if reader.structs_left^ < 0 {
		return false
	}
	reader.structs_left^ -= 1
	if reader.structs_left^ >= 0 {
		return true
	}
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Warn,
		nil,
		"pf: too many nested structs, stopping at '%s'\n",
		name,
	)
	return false
}

// Reads the format repeatedly until the end of the data and returns the fields of
// all repetitions. name is only used for a warning.
@(private = "file")
read_repeated :: proc "contextless" (
	reader: ^Pf_Reader,
	format: ^Pf_Format,
	start, repeat: int,
	name: cstring,
) -> (
	values: [^]Pf_Value,
	repetitions: int,
	size: int,
) {
	fields := format.fields[:format.nfields]
	capacity := 0
	for repetitions < repeat && start + size < len(reader.data) {
		if repetitions > 0 && !pf_take_struct(reader, name) {
			break
		}
		first := repetitions * len(fields)
		if capacity - first < len(fields) {
			capacity = clamp(capacity * 2, len(fields), len(fields) * repeat)
			grown := ([^]Pf_Value)(util.realloc(values, c.size_t(capacity) * size_of(Pf_Value)))
			if grown == nil {
				break
			}
			values = grown
		}
		instance := values[first:]
		scope: Scope
		offset, end: int
		for &field, index in fields {
			if format.is_union {
				offset = 0
				scope.cursor = 0
			}
			scope.siblings = instance[:index]
			offset += read_field(reader, &field, start + size + offset, &scope, &instance[index])
			// A byte of which only some bits were read is used.
			end = max(end, offset + int(scope.cursor != 0))
		}
		size += end
		repetitions += 1
	}
	return
}

// Reads all fields of the data. The result is owned by the caller.
pf_read_values :: proc "contextless" (reader: ^Pf_Reader, format: ^Pf_Format) -> ([^]Pf_Value, c.int) {
	values, repetitions, _ := read_repeated(reader, format, 0, int(format.repeat), format.source)
	return values, c.int(repetitions) * format.nfields
}

// Reads a struct or an array of them at the offset, whose fields become children
// of the value. Returns the size.
@(private = "file")
read_struct :: proc "contextless" (
	reader: ^Pf_Reader,
	field: ^Pf_Field,
	offset: int,
	scope: ^Scope,
	value: ^Pf_Value,
) -> int {
	typedb := reader.ctx.typedb
	name := field.type_name
	if typedb == nil || name == nil {
		return 0
	}
	if reader.depth >= int(reader.ctx.max_depth) {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "pf: max depth for '%s'\n", name)
		return 0
	}
	text := rz_pf_resolve_name(typedb, name)
	if is_empty(text) {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "pf: unknown format '%s'\n", name)
		return 0
	}
	if !pf_take_struct(reader, name) {
		return 0
	}
	format := rz_pf_parse(text)
	if format == nil {
		return 0
	}
	defer rz_pf_format_free(format)

	repeat := int(format.repeat)
	if field.length_ref != nil || field.array_count > 0 {
		repeat = limit_count(array_count(field, scope), len(reader.data) - offset, 1)
	}
	nested := reader^
	nested.depth += 1
	repetitions, size: int
	value.children, repetitions, size = read_repeated(&nested, format, offset, repeat, name)
	value.nchildren = c.int(repetitions) * format.nfields
	value.count = c.int(repetitions)
	return size
}

// Reads the string, struct or number which the value points to. Nothing is read if
// the callback fails.
@(private = "file")
read_target :: proc "contextless" (
	reader: ^Pf_Reader,
	field: ^Pf_Field,
	is_big: bool,
	scope: ^Scope,
	value: ^Pf_Value,
) {
	ctx := reader.ctx
	if ctx.read_at == nil {
		return
	}
	#partial switch field.type {
	case .Z_String:
		if scalars := new_scalars(value, 1); scalars != nil {
			scalars[0].v_str = pf_dereference_string(ctx, value.ptr_addr, field.encoding)
		}
	case .Struct:
		if field.type_name == nil || value.ptr_addr == 0 || reader.depth >= int(ctx.max_depth) - 1 {
			return
		}
		buffer := pf_new_array(u8, STRUCT_SIZE_MAX)
		if buffer == nil {
			return
		}
		defer util.free(buffer)
		size := ctx.read_at(ctx.read_at_user, value.ptr_addr, buffer, STRUCT_SIZE_MAX)
		if size > 0 {
			target := reader^
			target.data = buffer[:min(int(size), STRUCT_SIZE_MAX)]
			target.base = value.ptr_addr
			target.depth += 1
			read_struct(&target, field, 0, scope, value)
		}
	case .Uint128, .Guid:
	case:
		size := pf_element_size(field)
		if size <= 0 {
			return
		}
		buffer: [8]u8
		if ctx.read_at(ctx.read_at_user, value.ptr_addr, raw_data(&buffer), c.int(size)) == c.int(size) {
			read_elements(field.type, buffer[:size], size, is_big, new_scalars(value, 1))
		}
	}
}

// Reads 16 bytes, which are zero if there are fewer of them.
@(private = "file")
read_16_bytes :: proc "contextless" (data: []u8, value: ^Pf_Value) -> int {
	scalars := new_scalars(value, 1)
	if scalars == nil {
		return 0
	}
	scalars[0].v_raw = pf_new_array(u8, 16)
	if len(data) >= 16 && scalars[0].v_raw != nil {
		mem.copy_non_overlapping(scalars[0].v_raw, raw_data(data), 16)
	}
	value.raw_len = c.int(min(16, len(data)))
	return int(value.raw_len)
}

// Reads the field at the offset into the value, which is not initialized. Returns
// the number of bytes, which can be more than the data has. The offset stays in the
// range of an int.
@(private = "file")
read_field :: proc "contextless" (
	reader: ^Pf_Reader,
	field: ^Pf_Field,
	start: int,
	scope: ^Scope,
	value: ^Pf_Value,
) -> int {
	value^ = {
		type        = field.type,
		endian      = field.endian,
		name        = util.rz_str_dup(field.name),
		type_name   = util.rz_str_dup(field.type_name),
		encoding    = field.encoding,
		timefmt     = field.timefmt,
		is_pointer  = field.is_pointer,
		guid_layout = field.guid_layout,
	}
	copy_bitflags(field, value)

	// Only bits can begin in the middle of a byte.
	offset := start
	if scope.cursor != 0 && field.type != .Bits {
		scope.cursor = 0
		offset += 1
	}
	value.offset = reader.base + u64(offset)
	skipped := offset - start
	if offset >= len(reader.data) {
		return skipped
	}
	data := reader.data[offset:]
	ctx := reader.ctx
	is_big := field.endian == .Big || (field.endian == .Context && bool(ctx.big_endian))

	#partial switch field.type {
	case .Align:
		alignment := int(field.align_to)
		padding := (alignment - offset % alignment) % alignment
		return skipped + min(padding, len(data))
	}
	if field.is_pointer {
		size := pf_pointer_size(field, ctx.bits)
		if len(data) < size {
			return skipped
		}
		value.ptr_addr = pf_load(data[:size], bool(ctx.big_endian))
		read_target(reader, field, is_big, scope, value)
		return skipped + size
	}

	#partial switch field.type {
	case .Struct:
		return skipped + read_struct(reader, field, offset, scope, value)
	case .Skip:
		return skipped + min(array_count(field, scope), len(data))
	case .Bits:
		return pf_read_bits(field, data, &scope.cursor, value)
	case .Bitvec:
		return skipped + pf_read_bitvec(field, data, value)
	case .Guid, .Uint128:
		return skipped + read_16_bytes(data, value)
	case .Tlv:
		return skipped + pf_read_tlv(reader, field, offset, value)
	case .Hexdump:
		size := min(array_count(field, scope), len(data))
		value.raw_len = c.int(size)
		if scalars := new_scalars(value, 1); scalars != nil {
			scalars[0].v_raw = pf_clone_bytes(data[:size])
		}
		return skipped + size

	case .Z_String:
		scalars := new_scalars(value, 1)
		if scalars == nil {
			return skipped
		}
		size: int
		overflow: bool
		if field.str_fixed_len > 0 {
			scalars[0].v_str, size, overflow = pf_read_fixed_string(data, int(field.str_fixed_len))
		} else if field.str_len_prefix > 0 {
			scalars[0].v_str, size = pf_read_prefixed_string(data, field, is_big)
		} else {
			scalars[0].v_str, size, overflow = pf_read_inline_string(data, field.encoding)
		}
		value.overflow = c.bool(overflow)
		return skipped + size

	case .Str_Ptr, .Pointer:
		size := pf_pointer_size(field, ctx.bits)
		address := pf_load(data[:size], bool(ctx.big_endian)) if len(data) >= size else 0
		if scalars := new_scalars(value, 1); scalars == nil {
			return skipped
		} else if field.type == .Pointer {
			scalars[0].v_u64 = address
		} else {
			value.ptr_addr = address
			scalars[0].v_str = pf_dereference_string(ctx, address, field.encoding)
		}
		return skipped + size

	case .Uleb128, .Sleb128:
		size := 0
		for &scalar in new_scalars(value, limit_count(array_count(field, scope), len(data), 1)) {
			length: int
			scalar.v_u64, length = decode_leb128(data[size:], field.type == .Sleb128)
			size += length
		}
		return skipped + size

	case .Timestamp:
		size := int(rz_pf_timefmt_size(field.timefmt))
		count := limit_count(array_count(field, scope), len(data), size)
		scalars := new_scalars(value, count)
		read_count := min(len(scalars), len(data) / size)
		for &scalar, index in scalars[:read_count] {
			pf_store(&scalar, data[index * size:][:size], is_big)
		}
		return skipped + read_count * size
	}

	size := pf_element_size(field)
	if size <= 0 {
		return skipped
	}
	if field.type == .Enum || field.type == .Bitfield {
		value.bit_width = c.int(size * 8)
	}
	count := array_count(field, scope)
	scalars := new_scalars(value, limit_count(count, len(data), size))
	if scalars == nil {
		return skipped
	}
	read_elements(field.type, data, size, is_big, scalars)
	return skipped + min(count * size, int(max(c.int)) - offset)
}

@(export)
rz_pf_read :: proc "c" (
	format: ^Pf_Format,
	buffer: [^]u8,
	length: c.int,
	base: u64,
	ctx: ^Pf_Context,
	out_count: ^c.int,
) -> [^]Pf_Value {
	if !util.precondition(format != nil && buffer != nil) {
		return nil
	}
	default_context := Pf_Context {
		bits      = 64,
		max_depth = 32,
	}
	size := max(0, int(length))
	structs_left := min(PF_MAX_STRUCTS + 2 * size, int(max(c.int)))
	reader := Pf_Reader {
		ctx          = ctx if ctx != nil else &default_context,
		data         = buffer[:size],
		base         = base,
		structs_left = &structs_left,
	}
	values, count := pf_read_values(&reader, format)
	if values == nil {
		// Without any value, the result is still not nil.
		values = pf_new_array(Pf_Value, 1)
	}
	if out_count != nil {
		out_count^ = count
	}
	return values
}

@(export)
rz_pf_values_free :: proc "c" (values: [^]Pf_Value, count: c.int) {
	if values == nil {
		return
	}
	for index in 0 ..< count {
		value := &values[index]
		util.free(rawptr(value.name))
		util.free(rawptr(value.type_name))
		if value.scalars != nil {
			if is_string_type(value.type) || is_raw_type(value.type) {
				for &scalar in value.scalars[:max(value.count, 0)] {
					util.free(scalar.v_raw)
				}
			}
			util.free(value.scalars)
		}
		pf_free_bitflags(value.bitflags, value.bitflag_count)
		rz_pf_values_free(value.children, value.nchildren)
	}
	util.free(values)
}
