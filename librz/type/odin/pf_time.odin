// SPDX-FileCopyrightText: 2026 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Timestamps of the pf engine: the specifiers `t(format)` and `T(format)`, and
// the conversion of all formats to a time in UTC.
package rz_type

import "core:c"
import "core:c/libc"
import "core:math"
import util "rz:util/odin"

when ODIN_OS != .Linux {
	#panic("The Odin version of rz_type supports Linux only")
}

// Seconds from the epoch of the format to 1970-01-01.
@(private = "file")
EPOCH_1601 :: -11644473600
@(private = "file")
EPOCH_1904 :: -2082844800
@(private = "file")
EPOCH_2001 :: 978307200
// Days from 1899-12-30 to 1970-01-01.
@(private = "file")
OLE_DAYS :: 25569.0

@(private = "file")
NANOSECONDS :: 1_000_000_000

@(private = "file")
Time_Format_Info :: struct {
	name:      cstring,
	size:      c.int,
	// Digits of the fraction of a second which are printed.
	precision: c.int,
	c_type:    cstring,
}

@(rodata, private = "file")
TIME_FORMATS := [Pf_Time_Format]Time_Format_Info {
	.Unix32   = {"unix32", 4, 0, "uint32_t /* unix32 */"},
	.Unix64   = {"unix64", 8, 0, "int64_t /* unix64 */"},
	.Unix_Ms  = {"unixms", 8, 3, "int64_t /* unixms */"},
	.Unix_Us  = {"unixus", 8, 6, "int64_t /* unixus */"},
	.Unix_Ns  = {"unixns", 8, 9, "int64_t /* unixns */"},
	.Filetime = {"filetime", 8, 9, "uint64_t /* FILETIME */"},
	.Dos      = {"dos", 4, 0, "uint32_t /* DOS time */"},
	.Hfs      = {"hfs", 4, 0, "uint32_t /* HFS+ */"},
	.Oletime  = {"oletime", 8, 3, "double /* OLE time */"},
	.Webkit   = {"webkit", 8, 6, "int64_t /* WebKit */"},
	.Cocoa    = {"cocoa", 8, 3, "double /* Cocoa */"},
}

@(rodata, private = "file")
UNKNOWN_TIME_FORMAT := Time_Format_Info{"unknown", 4, 0, "uint32_t /* time */"}

// C callers can pass values which are not in the enum.
@(private = "file")
info_of :: #force_inline proc "contextless" (format: Pf_Time_Format) -> ^Time_Format_Info {
	return &TIME_FORMATS[format] if format <= max(Pf_Time_Format) else &UNKNOWN_TIME_FORMAT
}

@(private = "file")
find_time_format :: proc "contextless" (name: string) -> (format: Pf_Time_Format, found: bool) {
	for &info, candidate in TIME_FORMATS {
		if pf_equal_fold(name, string(info.name)) {
			return candidate, true
		}
	}
	if pf_equal_fold(name, "ntfs") {
		return .Filetime, true
	}
	return .Unix32, false
}

@(export)
rz_pf_timefmt_from_string :: proc "c" (name: cstring) -> Pf_Time_Format {
	if is_empty(name) {
		return .Unix32
	}
	format, found := find_time_format(string(name))
	if !found {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"pf: unknown timestamp format '%s', defaulting to unix32\n",
			name,
		)
	}
	return format
}

@(export)
rz_pf_timefmt_as_string :: proc "c" (format: Pf_Time_Format) -> cstring {
	return info_of(format).name
}

@(export)
rz_pf_timefmt_size :: proc "c" (format: Pf_Time_Format) -> c.int {
	return info_of(format).size
}

@(export)
rz_pf_timefmt_is_float :: proc "c" (format: Pf_Time_Format) -> c.bool {
	return format == .Oletime || format == .Cocoa
}

@(export)
rz_pf_timefmt_ctype :: proc "c" (format: Pf_Time_Format) -> cstring {
	return info_of(format).c_type
}

// `t(name)` or `T(name)`, and the deprecated `t`, `t4` and `t8`.
pf_parse_timestamp :: proc "contextless" (parser: ^Pf_Parser, start: int, field: ^Pf_Field) -> int {
	leader := pf_peek(parser, start)
	field.type = .Timestamp
	field.endian = .Big if leader == 'T' else .Little
	if text, length := pf_parse_annotation(parser, start + 1); length > 0 {
		name := pf_clone(text)
		field.timefmt = rz_pf_timefmt_from_string(name)
		util.free(rawptr(name))
		if _, found := find_time_format(text); !found {
			message := util.rz_str_newf(
				"pf: unknown timestamp format '%.*s', defaulting to unix32\n",
				c.int(len(text)),
				raw_data(text),
			)
			pf_diagnose(parser, .Warning, .Semantic, start, message)
		}
		return 1 + length
	}

	message: cstring
	length := 2
	switch pf_peek(parser, start + 1) {
	case '4':
		field.timefmt = .Unix32
		message = "pf: '%c4' deprecated, use '%c(unix32)'\n"
	case '8':
		field.timefmt = .Unix64
		message = "pf: '%c8' deprecated, use '%c(unix64)'\n"
	case:
		field.timefmt = .Unix32
		message = "pf: bare '%c' deprecated, use '%c(unix32)'\n"
		length = 1
	}
	message = util.rz_str_newf(message, c.int(leader), c.int(leader))
	pf_diagnose(parser, .Warning, .Deprecated, start, message)
	return length
}

// The packed local time of MS-DOS, with a resolution of 2 seconds.
@(private = "file")
Dos_Time :: bit_field u32 {
	half_second: u32 | 5,
	minute:      u32 | 6,
	hour:        u32 | 5,
	day:         u32 | 5,
	// 1 to 12
	month:       u32 | 4,
	// Since 1980
	year:        u32 | 7,
}

@(private = "file")
unpack_dos_time :: proc "contextless" (packed: Dos_Time) -> (time: libc.tm, ok: bool) {
	if packed.month < 1 ||
	   packed.month > 12 ||
	   packed.day < 1 ||
	   packed.hour > 23 ||
	   packed.minute > 59 ||
	   packed.half_second > 29 {
		return
	}
	time.tm_sec = c.int(packed.half_second * 2)
	time.tm_min = c.int(packed.minute)
	time.tm_hour = c.int(packed.hour)
	time.tm_mday = c.int(packed.day)
	time.tm_mon = c.int(packed.month) - 1
	time.tm_year = c.int(packed.year) + 80
	return time, true
}

// A point in time, which is before the epoch if seconds is negative. The
// nanoseconds are always counted forwards.
@(private = "file")
Instant :: struct {
	seconds:     i64,
	nanoseconds: c.int,
}

@(private = "file")
from_ticks :: proc "contextless" (ticks, per_second, epoch: i64) -> Instant {
	seconds, rest := math.floor_div(ticks, per_second), math.floor_mod(ticks, per_second)
	return {seconds + epoch, c.int(rest * (NANOSECONDS / per_second))}
}

// Fails if the seconds are not finite or out of range.
@(private = "file")
from_float :: proc "contextless" (value: f64) -> (instant: Instant, ok: bool) {
	LIMIT :: 1 << 63
	if !(value >= -LIMIT && value < LIMIT) {
		return
	}
	whole := libc.floor(value)
	// The difference is rounded up to 1 for a tiny negative number.
	fraction := min((value - whole) * NANOSECONDS, NANOSECONDS - 1)
	return {i64(whole), c.int(fraction)}, true
}

@(export)
rz_pf_timestamp_to_tm :: proc "c" (
	format: Pf_Time_Format,
	raw: ^Pf_Scalar,
	out_time: ^libc.tm,
	out_nanoseconds: ^c.int,
) -> c.bool {
	if !util.precondition(raw != nil && out_time != nil) {
		return false
	}
	out_time^ = {}
	if out_nanoseconds != nil {
		out_nanoseconds^ = 0
	}

	instant: Instant
	ok := true
	switch format {
	case .Unix32:
		instant.seconds = i64(raw.v_s32)
	case .Unix64:
		instant.seconds = raw.v_s64
	case .Unix_Ms:
		instant = from_ticks(raw.v_s64, 1000, 0)
	case .Unix_Us:
		instant = from_ticks(raw.v_s64, 1_000_000, 0)
	case .Unix_Ns:
		instant = from_ticks(raw.v_s64, NANOSECONDS, 0)
	case .Filetime:
		instant = from_ticks(raw.v_s64, 10_000_000, EPOCH_1601)
	case .Webkit:
		instant = from_ticks(raw.v_s64, 1_000_000, EPOCH_1601)
	case .Hfs:
		instant.seconds = i64(raw.v_u32) + EPOCH_1904
	case .Oletime:
		instant, ok = from_float((raw.v_f64 - OLE_DAYS) * 86400)
	case .Cocoa:
		instant, ok = from_float(raw.v_f64 + EPOCH_2001)
	case .Dos:
		out_time^, ok = unpack_dos_time(Dos_Time(raw.v_u32))
		return c.bool(ok)
	case:
		ok = false
	}
	if !ok {
		return false
	}
	seconds := libc.time_t(instant.seconds)
	time := libc.gmtime(&seconds)
	if time == nil {
		return false
	}
	out_time^ = time^
	if out_nanoseconds != nil {
		out_nanoseconds^ = instant.nanoseconds
	}
	return true
}

@(export)
rz_pf_timestamp_read :: proc "c" (
	buffer: [^]u8,
	offset, available: c.int,
	format: Pf_Time_Format,
	is_big: c.bool,
	out: ^Pf_Scalar,
) -> c.int {
	out^ = {}
	size := rz_pf_timefmt_size(format)
	if available < size {
		return 0
	}
	pf_store(out, buffer[offset:][:size], bool(is_big))
	return size
}

@(export)
rz_pf_timestamp_format_str :: proc "c" (
	buffer: ^util.String_Buffer,
	format: Pf_Time_Format,
	raw: ^Pf_Scalar,
) {
	time: libc.tm
	nanoseconds: c.int
	if !rz_pf_timestamp_to_tm(format, raw, &time, &nanoseconds) {
		util.rz_strbuf_append(buffer, "(invalid timestamp)")
		return
	}
	text: [64]u8
	libc.strftime(raw_data(&text), len(text), "%Y-%m-%d %H:%M:%S", &time)
	util.rz_strbuf_append(buffer, cstring(raw_data(&text)))
	switch precision := info_of(format).precision; precision {
	case 3:
		util.rz_strbuf_appendf(buffer, ".%03d", nanoseconds / 1_000_000)
	case 6:
		util.rz_strbuf_appendf(buffer, ".%06d", nanoseconds / 1000)
	case 9:
		util.rz_strbuf_appendf(buffer, ".%09d", nanoseconds)
	}
	util.rz_strbuf_append(buffer, " UTC")
}
