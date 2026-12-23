// SPDX-FileCopyrightText: 2017-2019 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"
import stdio "core:c/libc"

@(private = "file")
MAX_DEPTH :: 64

@(private = "file")
WIRE_TYPE_BITS :: 3
@(private = "file")
WIRE_TYPE_MASK :: 1 << WIRE_TYPE_BITS - 1

@(private = "file")
Wire_Type :: enum u32 {
	Varint      = 0, // int32, int64, uint32, uint64, sint32, sint64, bool, enum
	Fixed_64    = 1, // fixed64, sfixed64, double
	Delimited   = 2, // string, bytes, embedded messages, packed repeated fields
	Start_Group = 3, // deprecated
	End_Group   = 4, // deprecated
	Fixed_32    = 5, // fixed32, sfixed32, float
}

@(private = "file", rodata)
wire_type_names := [Wire_Type]cstring {
	.Varint      = "[VARINT]",
	.Fixed_64    = "[64_BIT]",
	.Delimited   = "[LEN_DELIM]",
	.Start_Group = "[START_GROUP]",
	.End_Group   = "[END_GROUP]",
	.Fixed_32    = "[32_BIT]",
}

@(private = "file")
indent :: proc "contextless" (output: ^String_Buffer, depth: u32) {
	for _ in 0 ..< depth {
		rz_strbuf_append_n(output, raw_data(string("    ")), 4)
	}
}

// Remove a varint from the start of data. ok is false if it is truncated or too
// long, and data is not changed.
@(private = "file")
take_varint :: proc "contextless" (data: ^[]u8, $T: typeid) -> (value: T, ok: bool) {
	start := raw_data(data^)
	end := start[len(data):]
	when T == u32 {
		length := read_u32_leb128(start, end, &value)
	} else {
		length := read_u64_leb128(start, end, &value)
	}
	data^ = data[length:]
	return value, length != 0
}

// Remove a little-endian integer from the start of data.
@(private = "file")
take_fixed :: proc "contextless" (data: ^[]u8, $T: typeid) -> (value: T, ok: bool) {
	if len(data) < size_of(T) {
		return 0, false
	}
	for index in 0 ..< uint(size_of(T)) {
		value |= T(data[index]) << (8 * index)
	}
	data^ = data[size_of(T):]
	return value, true
}

@(private = "file")
is_text :: proc "contextless" (data: []u8) -> bool {
	for character in data {
		if character < ' ' || character > '~' {
			return false
		}
	}
	return true
}

@(private = "file")
log_depth_exceeded :: proc "contextless" () {
	rz_log(
		#procedure,
		#file,
		#line,
		.Error,
		nil,
		"protobuf: maximum nesting depth (%u) exceeded.\n",
		c.uint(MAX_DEPTH),
	)
}

// Append the fields of a message until the end, the first invalid field or a
// zero byte, which pads messages in larger blocks.
@(private = "file")
decode_message :: proc "contextless" (output: ^String_Buffer, message: []u8, message_depth: u32, debug: bool) {
	if message_depth >= MAX_DEPTH {
		log_depth_exceeded()
		return
	}
	// Groups are closed in the message which contains them.
	depth := message_depth
	rest := message
	for len(rest) > 0 && rest[0] != 0 {
		tag, tag_ok := take_varint(&rest, u32)
		wire := Wire_Type(tag & WIRE_TYPE_MASK)
		// Only the end of a group has no data after its tag.
		if !tag_ok || (len(rest) == 0 && wire != .End_Group) {
			stdio.fprintf(stdio.stderr, "\ninvalid buffer pointer.\n")
			return
		}
		if wire > max(Wire_Type) {
			stdio.fprintf(stdio.stderr, "\nunknown wire id (%u).\n", c.uint(wire))
			return
		}
		if wire != .End_Group {
			indent(output, depth)
			number := c.uint(tag >> WIRE_TYPE_BITS)
			if debug {
				rz_strbuf_appendf(output, "%u %-13s", number, wire_type_names[wire])
			} else {
				rz_strbuf_appendf(output, "%u", number)
			}
		}
		switch wire {
		case .Varint:
			value, ok := take_varint(&rest, u64)
			if !ok {
				return
			}
			rz_strbuf_appendf(output, ": %llu | %lld\n", c.ulonglong(value), c.longlong(value))
		case .Fixed_64:
			value, ok := take_fixed(&rest, u64)
			if !ok {
				return
			}
			rz_strbuf_appendf(
				output,
				": %llu | %lld | %f\n",
				c.ulonglong(value),
				c.longlong(value),
				transmute(f64)value,
			)
		case .Fixed_32:
			value, ok := take_fixed(&rest, u32)
			if !ok {
				return
			}
			rz_strbuf_appendf(output, ": %u | %d | %f\n", c.uint(value), c.int(value), f64(transmute(f32)value))
		case .Delimited:
			length, ok := take_varint(&rest, u64)
			if !ok {
				rz_log(#procedure, #file, #line, .Error, nil, "protobuf: invalid delimited length.\n")
				return
			}
			if length > u64(len(rest)) {
				rz_log(
					#procedure,
					#file,
					#line,
					.Error,
					nil,
					"protobuf: invalid delimited length (%llu).\n",
					c.ulonglong(length),
				)
				return
			}
			content := rest[:length]
			rest = rest[length:]
			if is_text(content) {
				rz_strbuf_append(output, ": \"")
				rz_strbuf_append_n(output, raw_data(content), len(content))
				rz_strbuf_append(output, "\"\n")
			} else {
				rz_strbuf_append(output, " {\n")
				decode_message(output, content, depth + 1, debug)
				indent(output, depth)
				rz_strbuf_append(output, "}\n")
			}
		case .Start_Group:
			if depth >= MAX_DEPTH {
				log_depth_exceeded()
				return
			}
			rz_strbuf_append(output, " {\n")
			depth += 1
		case .End_Group:
			if depth > message_depth {
				depth -= 1
			}
			indent(output, depth)
			rz_strbuf_append(output, "}\n")
		}
	}
}

// Decode an encoded message to a readable string, which the caller releases
// with free(). debug adds the wire types. Returns nil if there is no data.
@(export)
rz_protobuf_decode :: proc "c" (buffer: [^]u8, size: u64, debug: c.bool) -> [^]u8 {
	if buffer == nil || size == 0 {
		stdio.fprintf(stdio.stderr, "Invalid buffer pointer or size.\n")
		return nil
	}
	output := rz_strbuf_new("")
	decode_message(output, buffer[:size], 0, debug)
	return rz_strbuf_drain(output)
}
