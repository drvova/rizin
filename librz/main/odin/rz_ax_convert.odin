// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The conversions of rz-ax which an option selects. Those which evaluate an expression
// print an error and return false if it is not valid.
package rz_main

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file")
write_stdout :: proc "contextless" (bytes: []u8) {
	libc.fwrite(raw_data(bytes), len(bytes), 1, libc.stdout)
	libc.fflush(libc.stdout)
}

ax_print_raw :: proc "contextless" (hex_digits: cstring) {
	buffer := ([^]u8)(util.calloc(1, len(hex_digits) / 2 + 1))
	if buffer == nil {
		return
	}
	defer util.free(buffer)
	length := int(util.rz_hex_str2bin(([^]u8)(hex_digits), buffer))
	write_stdout(buffer[:max(length, 0)])
}

ax_print_hex :: proc "contextless" (bytes: []u8) {
	for byte in bytes {
		libc.printf("%02x", c.uint(byte))
	}
	libc.printf("\n")
}

ax_print_bits_as_text :: proc "contextless" (bits: cstring) {
	buffer: [4096]u8
	length := int(util.rz_str_binstr2bin(bits, &buffer[0], size_of(buffer)))
	for i in 0 ..< length {
		libc.putchar(c.int(buffer[i]))
	}
}

ax_print_bits :: proc "contextless" (bytes: []u8) {
	for byte in bytes {
		for bit := uint(8); bit > 0; bit -= 1 {
			libc.putchar('1' if byte >> (bit - 1) & 1 != 0 else '0')
		}
	}
}

// Prints the bytes of the number in little endian, 4 if they suffice, else 8.
ax_print_hex_pairs :: proc "contextless" (num: ^util.Num, expression: cstring) -> bool {
	number := ax_evaluate_u64(num, expression) or_return
	bytes := transmute([8]u8)u64le(number)
	ax_print_hex(bytes[:8 if number >> 32 != 0 else 4])
	return true
}

// The bits of a value, which has more than 64 only as a bit vector.
@(private = "file")
Value_Bits :: struct {
	vector: ^util.Bit_Vector,
	number: u64,
	width:  u32,
}

@(private = "file")
value_bits :: proc "contextless" (value: ^util.Num_Value) -> Value_Bits {
	if value.kind == .Bit_Vector && value.val.bit_vector != nil {
		return {vector = value.val.bit_vector, width = value.val.bit_vector.len}
	}
	return {number = util.num_value_to_u64(value), width = 64}
}

@(private = "file")
is_bit_set :: proc "contextless" (bits: Value_Bits, position: u32) -> bool {
	if position >= bits.width {
		return false
	}
	return bool(util.rz_bv_get(bits.vector, position)) if bits.vector != nil else bits.number >> position & 1 != 0
}

ax_print_set_bits :: proc "contextless" (num: ^util.Num, expression: cstring) -> bool {
	value := ax_evaluate(num, expression) or_return
	defer util.num_value_fini(&value)
	bits := value_bits(&value)
	has_bits := false
	for position: u32 = 0; position < bits.width; position += 1 {
		if !is_bit_set(bits, position) {
			continue
		}
		first := position
		for is_bit_set(bits, position + 1) {
			position += 1
		}
		if first == position {
			libc.printf("[%u]: 1\n", first)
		} else {
			libc.printf("[%u-%u]: 1\n", first, position)
		}
		has_bits = true
	}
	if !has_bits {
		libc.printf("no bits set\n")
	}
	return true
}

// Extends the sign of the smallest word which holds the number.
ax_print_signed_word :: proc "contextless" (num: ^util.Num, expression: cstring) -> bool {
	number := ax_evaluate_u64(num, expression) or_return
	word := i64(number)
	switch {
	case number <= u64(max(u8)):
		word = i64(i8(number))
	case number <= u64(max(u16)):
		word = i64(i16(number))
	case number <= u64(max(u32)):
		word = i64(i32(number))
	}
	libc.printf("%lld\n", word)
	return true
}

// Prints as many bytes as a bit vector has, else 4 or 8 like ax_print_hex_pairs().
ax_print_escaped_bytes :: proc "contextless" (num: ^util.Num, expression: cstring) -> bool {
	value := ax_evaluate(num, expression) or_return
	defer util.num_value_fini(&value)
	bits := value_bits(&value)
	if bits.vector == nil && bits.number >> 32 == 0 {
		bits.width = 32
	}
	for i in 0 ..< util.bv_byte_count(bits.width) {
		byte: u32
		for bit in u32(0) ..< 8 {
			byte |= u32(is_bit_set(bits, i * 8 + bit)) << bit
		}
		libc.printf("\\x%02x", byte)
	}
	libc.printf("\n")
	return true
}

ax_print_units :: proc "contextless" (num: ^util.Num, expression: cstring) -> bool {
	number := ax_evaluate_u64(num, expression) or_return
	buffer: [8]u8
	libc.printf("%s\n", util.rz_num_units(&buffer[0], size_of(buffer), number))
	return true
}

Ax_Time_Format :: enum {
	Unix,
	Dos,
	Windows,
}

// text is a timestamp and optionally "GMT" with the offset of the time zone in hours. It
// is changed.
ax_print_time :: proc "contextless" (num: ^util.Num, text: [^]u8, format: Ax_Time_Format) -> bool {
	SECONDS_PER_HOUR :: 60 * 60
	parts := util.rz_str_split_list(text, "GMT", 0)
	defer util.rz_list_free(parts)
	if !util.precondition(parts != nil && parts.head != nil) {
		return false
	}
	timestamp := ax_evaluate_u64(num, cstring(parts.head.val)) or_return
	if zone := parts.head.next; zone != nil && len(cstring(zone.val)) >= 2 {
		hours := ax_evaluate_u64(num, cstring(zone.val)) or_return
		timestamp += u64(i64(i32(hours)) * SECONDS_PER_HOUR)
	}
	date: cstring
	switch format {
	case .Unix:
		date = util.rz_time_stamp_to_str(u32(timestamp))
	case .Dos:
		date = util.rz_time_date_dos_to_string(u32(timestamp))
	case .Windows:
		date = util.rz_time_date_w32_to_string(timestamp)
	}
	if date == nil {
		return false
	}
	libc.printf("%s\n", date)
	libc.fflush(libc.stdout)
	util.free(rawptr(date))
	return true
}

ax_print_base64 :: proc "contextless" (bytes: []u8) {
	encoded := ([^]u8)(util.calloc(1, c.size_t((len(bytes) + 2) / 3 * 4 + 1)))
	if encoded == nil {
		return
	}
	util.rz_base64_encode(encoded, raw_data(bytes), len(bytes))
	libc.printf("%s", encoded)
	libc.fflush(libc.stdout)
	util.free(encoded)
}

ax_print_decoded_base64 :: proc "contextless" (text: cstring) {
	length := len(text)
	// The last group can have less than 4 characters.
	decoded := ([^]u8)(util.calloc(1, c.size_t((length + 3) / 4 * 3 + 1)))
	if decoded == nil {
		return
	}
	defer util.free(decoded)
	count := util.rz_base64_decode(decoded, ([^]u8)(text), i64(length))
	if count >= 0 {
		write_stdout(decoded[:count])
	}
}

// Prints the bytes of an array in the source code of C, Python or JavaScript.
ax_print_code_from_stdin :: proc "contextless" () {
	source := util.rz_stdin_slurp(nil)
	if source == nil {
		return
	}
	defer util.free(source)
	digits := util.rz_hex_from_code(source)
	if digits == nil {
		libc.fprintf(libc.stderr, "Invalid input.\n")
		return
	}
	libc.printf("%s\n", digits)
	libc.fflush(libc.stdout)
	util.free(digits)
}

@(private = "file")
evaluate_without_division_by_zero :: proc "contextless" (
	num: ^util.Num,
	expression: cstring,
) -> (
	number: u64,
	ok: bool,
) {
	number = ax_evaluate_u64(num, expression) or_return
	if num.dbz != 0 {
		libc.fprintf(libc.stderr, "RzNum ERROR: Division by Zero\n")
		return
	}
	return number, true
}

ax_print_all_formats :: proc "contextless" (num: ^util.Num, expression: cstring) -> bool {
	number := evaluate_without_division_by_zero(num, expression) or_return
	// Holds the 64 binary digits, the longest of all.
	digits: [128]u8
	libc.printf("hex     0x%llx\n", number)
	libc.printf("octal   0%llo\n", number)
	libc.printf("unit    %s\n", util.rz_num_units(&digits[0], 8, number))
	// The address in real mode.
	libc.printf("segment %04x:%04x\n", u32(number >> 16 << 12), u32(number & 0xfff))
	if number >> 32 != 0 {
		libc.printf("int64   %lld\n", i64(number))
	} else {
		libc.printf("int32   %d\n", i32(number))
	}
	if text := util.rz_num_as_string(nil, number, false); text != nil {
		libc.printf("string  \"%s\"\n", text)
		util.free(rawptr(text))
	}
	util.rz_str_bits64(&digits[0], number)
	libc.printf("binary  0b%s\n", &digits[0])
	libc.printf("float:  %ff\n", f64(transmute(f32)u32(number)))
	libc.printf("double: %lf\n", transmute(f64)number)
	util.rz_num_to_trits(&digits[0], number)
	libc.printf("trits   0t%s\n", &digits[0])
	return true
}

// Prints any number of binary digits as one hexadecimal number.
ax_print_bits_as_hex :: proc "contextless" (bits: cstring) {
	digits := string(bits)
	for i in 0 ..< len(digits) {
		if digits[i] != '0' && digits[i] != '1' {
			libc.fprintf(
				libc.stderr,
				"invalid base2 number %c at char %d\n",
				c.int(digits[i]),
				c.int(i),
			)
			return
		}
	}
	if len(digits) == 0 {
		return
	}
	libc.printf("0x")
	byte: u32
	is_first := true
	for i in 0 ..< len(digits) {
		byte = byte << 1 | u32(digits[i] - '0')
		remaining := len(digits) - 1 - i
		if remaining % 8 != 0 {
			continue
		}
		if !is_first {
			libc.printf("%02x", byte)
		} else if byte != 0 || remaining == 0 {
			libc.printf("%x", byte)
			is_first = false
		}
		byte = 0
	}
	libc.printf("\n")
}

ax_print_c_array :: proc "contextless" (bytes: []u8) {
	BYTES_PER_LINE :: 12
	libc.printf("unsigned char buf[] = {")
	for byte, i in bytes {
		if i % BYTES_PER_LINE == 0 {
			libc.printf("\n  ")
		}
		libc.printf("0x%02x", c.uint(byte))
		if i < len(bytes) - 1 {
			libc.printf(", ")
		}
	}
	libc.printf("\n};\nunsigned int buf_len = %d;\n", c.int(len(bytes)))
}

ax_print_octal_as_text :: proc "contextless" (num: ^util.Num, digits: cstring) -> bool {
	octal := util.rz_str_newf("%s%s", cstring("" if ([^]u8)(digits)[0] == '0' else "0"), digits)
	defer util.free(rawptr(octal))
	number := evaluate_without_division_by_zero(num, octal) or_return
	text := util.rz_num_as_string(nil, number, false)
	if text == nil {
		libc.fprintf(libc.stderr, "No String Possible\n")
		return false
	}
	libc.printf("%s", text)
	util.free(rawptr(text))
	return true
}

// Converts an address with dots to a number, whose lowest byte is the first part, or a
// number to an address.
ax_print_ip_address :: proc "contextless" (num: ^util.Num, address: cstring) -> bool {
	if libc.strchr(address, '.') == nil {
		number := ax_evaluate_u64(num, address) or_return
		parts := transmute([4]u8)u32le(number)
		libc.printf("%d.%d.%d.%d\n", c.int(parts[0]), c.int(parts[1]), c.int(parts[2]), c.int(parts[3]))
		return true
	}
	parts: [4]c.uint
	count := libc.sscanf(address, "%u.%u.%u.%u", &parts[0], &parts[1], &parts[2], &parts[3])
	number: u32
	for part, i in parts {
		if count != len(parts) || part > c.uint(max(u8)) {
			libc.fprintf(libc.stderr, "rz-ax: invalid IPv4 address '%s'\n", address)
			return false
		}
		number |= part << uint(i * 8)
	}
	libc.printf("0x%08x\n", number)
	return true
}
