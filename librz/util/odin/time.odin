// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2007-2020 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"
import "core:c/libc"

when ODIN_OS != .Linux {
	#panic("the Odin version of time.c supports only Linux, build time.c")
}

@(private = "file")
MICROSECONDS_PER_SECOND :: 1_000_000

@(private = "file")
SECONDS_PER_DAY :: 24 * 60 * 60

// The Unix epoch in the seconds of HFS, which start in 1904.
@(private = "file")
HFS_UNIX_EPOCH :: 2_082_844_800

// The Unix epoch in the seconds of Windows, which start in 1601.
@(private = "file")
W32_UNIX_EPOCH :: 11_644_473_600

// The size of ASCTIME_BUF_MINLEN in rz_time.h.
@(private = "file")
DATE_SIZE :: 26

// The type of time_t in the C library, unlike in core:c/libc.
@(private = "file")
Time :: c.long

// Mirrors struct timeval and struct timespec.
@(private = "file")
Seconds_And_Fraction :: struct {
	seconds:  Time,
	fraction: c.long,
}

@(private = "file", default_calling_convention = "c")
foreign _ {
	asctime_r :: proc(date: ^libc.tm, text: [^]u8) -> [^]u8 ---
	clock_gettime :: proc(clock: c.int, now: ^Seconds_And_Fraction) -> c.int ---
	ctime_r :: proc(time: ^Time, text: [^]u8) -> [^]u8 ---
	gettimeofday :: proc(now: ^Seconds_And_Fraction, zone: rawptr) -> c.int ---
	gmtime_r :: proc(time: ^Time, date: ^libc.tm) -> ^libc.tm ---
	localtime_r :: proc(time: ^Time, date: ^libc.tm) -> ^libc.tm ---
	mktime :: proc(date: ^libc.tm) -> Time ---
	tzset :: proc() ---
}

@(export)
rz_time_gettimeofday :: proc "c" (now: ^Seconds_And_Fraction) -> c.int {
	return gettimeofday(now, nil)
}

// Returns the current time in microseconds. It can jump and go backwards, use
// rz_time_now_mono() to measure durations.
@(export)
rz_time_now :: proc "c" () -> u64 {
	now: Seconds_And_Fraction
	gettimeofday(&now, nil)
	return u64(now.seconds) * MICROSECONDS_PER_SECOND + u64(now.fraction)
}

// Returns the microseconds since some point in the past.
@(export)
rz_time_now_mono :: proc "c" () -> u64 {
	CLOCK_MONOTONIC :: 1
	now: Seconds_And_Fraction
	clock_gettime(CLOCK_MONOTONIC, &now)
	return u64(now.seconds) * MICROSECONDS_PER_SECOND + u64(now.fraction) / 1000
}

// Returns the local date and time with the offset of the time zone. The caller
// releases it with free().
@(export)
rz_time_stamp_to_str :: proc "c" (timestamp: u32) -> cstring {
	time := Time(timestamp)
	// localtime_r() may miss a change of the time zone.
	tzset()
	date: libc.tm
	text: [DATE_SIZE]u8 = ---
	if localtime_r(&time, &date) == nil || asctime_r(&date, raw_data(&text)) == nil {
		return nil
	}
	line := cstring(raw_data(&text))
	// Drop the newline.
	text[strlen(line) - 1] = 0

	offset := i64(date.tm_gmtoff)
	// The C version can't express this either.
	if timestamp < SECONDS_PER_DAY && i64(timestamp) + offset < -SECONDS_PER_DAY {
		return rz_str_newf("%s ERR", line)
	}
	sign := c.int('-' if offset < 0 else '+')
	offset = abs(offset)
	hours, minutes, seconds := c.long(offset / 3600), c.long(offset / 60 % 60), c.long(offset % 60)
	switch {
	case seconds != 0:
		return rz_str_newf("%s UTC%c%ld:%ld:%ld", line, sign, hours, minutes, seconds)
	case minutes != 0:
		return rz_str_newf("%s UTC%c%ld:%ld", line, sign, hours, minutes)
	case hours != 0:
		return rz_str_newf("%s UTC%c%ld", line, sign, hours)
	}
	return rz_str_newf("%s UTC", line)
}

// Mirrors the date and time of MS-DOS, which has a resolution of 2 seconds.
@(private = "file")
Dos_Time :: bit_field u32 {
	half_seconds: u32 | 5,
	minute:       u32 | 6,
	hour:         u32 | 5,
	day:          u32 | 5,
	month:        u32 | 4,
	year:         u32 | 7,
}

// The DOS time is local time.
@(export)
rz_time_dos_time_stamp_to_posix :: proc "c" (timestamp: u32) -> u32 {
	dos := transmute(Dos_Time)timestamp
	date := libc.tm {
		tm_year  = c.int(dos.year) + 80,
		tm_mon   = c.int(max(dos.month, 1)) - 1,
		tm_mday  = c.int(max(dos.day, 1)),
		tm_hour  = c.int(dos.hour),
		tm_min   = c.int(dos.minute),
		tm_sec   = c.int(dos.half_seconds) * 2,
		tm_isdst = -1,
	}
	return u32(mktime(&date))
}

// Assumes that two POSIX times are close to each other.
@(export)
rz_time_stamp_is_dos_format :: proc "c" (posix_time, posix_or_dos_time: u32) -> c.bool {
	return posix_time >> 16 != posix_or_dos_time >> 16
}

@(export)
rz_time_date_dos_to_string :: proc "c" (timestamp: u32) -> cstring {
	return rz_time_stamp_to_str(rz_time_dos_time_stamp_to_posix(timestamp))
}

// Dates before 1970 are not supported and shown as 1970.
@(export)
rz_time_date_hfs_to_string :: proc "c" (timestamp: u32) -> cstring {
	return rz_time_stamp_to_str(max(timestamp, HFS_UNIX_EPOCH) - HFS_UNIX_EPOCH)
}

// timestamp counts units of 100 ns. Dates before 1970 are not supported and
// shown as 1970.
@(export)
rz_time_date_w32_to_string :: proc "c" (timestamp: u64) -> cstring {
	seconds := timestamp / 10_000_000
	return rz_time_stamp_to_str(u32(max(seconds, W32_UNIX_EPOCH) - W32_UNIX_EPOCH))
}

@(export)
rz_time_date_now_to_string :: proc "c" () -> cstring {
	return rz_time_stamp_to_str(u32(rz_time_now() / MICROSECONDS_PER_SECOND))
}

@(export)
rz_localtime_r :: proc "c" (time: ^Time, date: ^libc.tm) -> ^libc.tm {
	if !precondition(time != nil && date != nil) {
		return nil
	}
	return localtime_r(time, date)
}

@(export)
rz_gmtime_r :: proc "c" (time: ^Time, date: ^libc.tm) -> ^libc.tm {
	if !precondition(time != nil && date != nil) {
		return nil
	}
	return gmtime_r(time, date)
}

@(export)
rz_asctime_r :: proc "c" (date: ^libc.tm, text: [^]u8) -> [^]u8 {
	if !precondition(date != nil && text != nil) {
		return nil
	}
	return asctime_r(date, text)
}

@(export)
rz_ctime_r :: proc "c" (time: ^Time, text: [^]u8) -> [^]u8 {
	if !precondition(time != nil && text != nil) {
		return nil
	}
	return ctime_r(time, text)
}
