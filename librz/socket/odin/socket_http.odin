// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_socket

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import "core:sys/posix"
import util "rz:util/odin"

when ODIN_OS == .Windows {
	#panic("the HTTP client for Windows was not ported")
}

when #config(HAVE_OPENSSL, false) {
	#panic("the HTTP client was only ported without OpenSSL")
}

// The headers and the part of the body which is read with them.
@(private = "file")
MAX_HEADER_LENGTH :: 0x2000
@(private = "file")
MAX_REDIRECTS :: 5

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_socket_new :: proc(is_ssl: c.bool) -> ^Socket ---
	rz_socket_close :: proc(s: ^Socket) -> c.int ---
	rz_socket_free :: proc(s: ^Socket) -> c.int ---
	rz_socket_connect :: proc(s: ^Socket, host, port: cstring, proto: c.int, timeout: c.uint) -> c.bool ---
	rz_socket_block_time :: proc(s: ^Socket, block: c.bool, seconds, microseconds: c.int) -> c.bool ---
	rz_socket_ready :: proc(s: ^Socket, seconds, microseconds: c.int) -> c.int ---
	rz_socket_read_block :: proc(s: ^Socket, buffer: [^]u8, length: c.int) -> c.int ---
	rz_socket_slurp :: proc(s: ^Socket, length: ^c.int) -> [^]u8 ---
	rz_socket_write :: proc(s: ^Socket, data: [^]u8, length: c.int) -> c.int ---
	rz_socket_printf :: proc(s: ^Socket, format: cstring, #c_vararg args: ..any) ---
}

@(private = "file")
Uri :: struct {
	host: cstring,
	port: cstring,
	// Without the leading slash.
	path: cstring,
}

// Split the URI, which is modified. The result points into it.
@(private = "file")
parse_uri :: proc "contextless" (uri: cstring, ssl: bool) -> (result: Uri, ok: bool) {
	separator := util.strstr(uri, "://")
	if separator == nil {
		return
	}
	result.host = cstring(([^]u8)(separator)[3:])
	result.port = ssl ? "443" : "80"
	result.path = ""
	path := libc.strchr(result.host, '/')
	if path != nil {
		path[0] = 0
		result.path = cstring(path[1:])
	}
	port := libc.strchr(result.host, ':')
	if port != nil {
		port[0] = 0
		result.port = cstring(port[1:])
	}
	return result, true
}

// Returns the value of a header, whose name includes the colon, or nil. The
// first line is not a header.
@(private = "file")
find_header :: proc "contextless" (headers: cstring, name: cstring) -> [^]u8 {
	for line := libc.strchr(headers, '\n'); line != nil; line = libc.strchr(cstring(line), '\n') {
		line = line[1:]
		if util.rz_str_ncasecmp(cstring(line), name, len(name)) == 0 {
			return line[len(name):]
		}
	}
	return nil
}

@(private = "file")
parse_status :: proc "contextless" (headers: cstring) -> c.int {
	space := libc.strchr(headers, ' ')
	if space == nil || !util.rz_str_startswith(headers, "HTTP/") {
		return 0
	}
	return libc.atoi(cstring(space[1:]))
}

// Read the headers and the start of the body, until the connection ends or the
// buffer is full. One byte after them is set to zero.
@(private = "file")
read_start :: proc "contextless" (s: ^Socket, buffer: ^[MAX_HEADER_LENGTH + 1]u8) -> int {
	length := 0
	if rz_socket_ready(s, 1, 0) == 1 {
		rz_socket_block_time(s, true, 10, 0)
		// The bytes are read one by one because an error discards the bytes
		// which a longer read had received before.
		for length < MAX_HEADER_LENGTH && rz_socket_read_block(s, &buffer[length], 1) == 1 {
			length += 1
		}
	}
	buffer[length] = 0
	return length
}

// Returns the end of the headers and the start of the body.
@(private = "file")
find_body :: proc "contextless" (text: cstring) -> (end, body: int, ok: bool) {
	short := util.strstr(text, "\n\n")
	long := util.strstr(text, "\r\n\r\n")
	if long != nil && (short == nil || uintptr(rawptr(long)) < uintptr(rawptr(short))) {
		end = int(uintptr(rawptr(long)) - uintptr(rawptr(text)))
		return end, end + 4, true
	}
	if short != nil {
		end = int(uintptr(rawptr(short)) - uintptr(rawptr(text)))
		return end, end + 2, true
	}
	return
}

@(private = "file")
copy_bytes :: #force_inline proc "contextless" (destination: [^]u8, source: []u8) {
	intrinsics.mem_copy_non_overlapping(destination, raw_data(source), len(source))
}

// Returns the body, whose start is known, as a new string.
@(private = "file")
read_body :: proc "contextless" (s: ^Socket, start: []u8, length: int) -> ([^]u8, c.int) {
	result := ([^]u8)(util.malloc(c.size_t(length) + 1))
	if result == nil {
		return nil, 0
	}
	received := min(len(start), length)
	copy_bytes(result, start[:received])
	for received < length {
		count := rz_socket_read_block(s, result[received:], c.int(length - received))
		if count < 1 {
			break
		}
		received += int(count)
	}
	result[received] = 0
	return result, c.int(received)
}

// Same for a body without a length, which ends with the connection.
@(private = "file")
read_unlimited_body :: proc "contextless" (s: ^Socket, start: []u8) -> ([^]u8, c.int) {
	count: c.int
	rest := rz_socket_slurp(s, &count)
	defer util.free(rest)
	if rest == nil || int(count) > int(max(c.int)) - 1 - len(start) {
		return read_body(s, start, len(start))
	}
	result := ([^]u8)(util.malloc(c.size_t(len(start)) + c.size_t(count) + 1))
	if result == nil {
		return nil, 0
	}
	length := len(start) + int(count)
	copy_bytes(result, start)
	copy_bytes(result[len(start):], rest[:count])
	result[length] = 0
	return result, c.int(length)
}

// Returns the body of the response, following redirects. The connection is
// closed.
@(private = "file")
read_response :: proc "contextless" (s: ^Socket, code: ^c.int, redirects: u32) -> (response: [^]u8, length: c.int) {
	defer rz_socket_close(s)
	buffer: [MAX_HEADER_LENGTH + 1]u8 = ---
	received := read_start(s, &buffer)
	headers := cstring(raw_data(&buffer))
	end, body, found := find_body(headers)
	if !found {
		return nil, 0
	}
	buffer[end] = 0
	if code != nil {
		code^ = parse_status(headers)
	}

	location := find_header(headers, "Location:")
	if location != nil {
		if redirects == 0 {
			libc.fprintf(libc.stderr, "Too many redirects\n")
			return nil, 0
		}
		line_end := libc.strchr(cstring(location), '\n')
		if line_end != nil {
			line_end[0] = 0
		}
		url := util.rz_str_dup(cstring(location))
		util.rz_str_trim(([^]u8)(url))
		response, length = get(url, code, redirects - 1)
		util.free(rawptr(url))
		return
	}

	start := buffer[body:received]
	size := find_header(headers, "Content-Length:")
	if size != nil {
		return read_body(s, start, int(max(libc.atoi(cstring(size)), 0)))
	}
	if received == MAX_HEADER_LENGTH {
		return read_unlimited_body(s, start)
	}
	return read_body(s, start, len(start))
}

// Download with the program curl, for protocols which are not supported here.
@(private = "file")
get_with_curl :: proc "contextless" (url: cstring, code: ^c.int) -> ([^]u8, c.int) {
	escaped := util.rz_str_escape_sh(url)
	command := util.rz_str_newf("curl -sSfL -o - \"%s\"", cstring(escaped))
	response, error: [^]u8
	length: c.int
	started := util.rz_sys_cmd_str_full(command, nil, &response, &length, &error)
	util.free(escaped)
	util.free(rawptr(command))
	if error != nil {
		libc.fprintf(libc.stderr, "%s", cstring(error))
		util.free(error)
	}
	if started == 0 || response == nil {
		return nil, 0
	}
	if code != nil {
		code^ = 200
	}
	return response, length
}

@(private = "file")
is_curl_enabled :: proc "contextless" () -> bool {
	value := util.rz_sys_getenv("RZ_CURL")
	defer util.free(value)
	return value != nil && libc.atoi(cstring(value)) != 0
}

@(private = "file")
get :: proc "contextless" (url: cstring, code: ^c.int, redirects: u32) -> (response: [^]u8, length: c.int) {
	if code != nil {
		code^ = 0
	}
	if is_curl_enabled() {
		return get_with_curl(url, code)
	}
	if util.rz_str_startswith(url, "https://") {
		libc.fprintf(libc.stderr, "Tried to get '%s', but SSL support is disabled, set RZ_CURL=1 to use curl\n", url)
		return nil, 0
	}
	copy := util.rz_str_dup(url)
	if copy == nil {
		return nil, 0
	}
	defer util.free(rawptr(copy))
	uri, ok := parse_uri(copy, false)
	if !ok {
		libc.fprintf(libc.stderr, "rz_socket_http_get: Invalid URI")
		return nil, 0
	}
	s := rz_socket_new(false)
	if s == nil {
		libc.fprintf(libc.stderr, "rz_socket_http_get: Cannot create socket\n")
		return nil, 0
	}
	defer rz_socket_free(s)
	if !rz_socket_connect(s, uri.host, uri.port, c.int(posix.Protocol.TCP), 0) {
		libc.fprintf(libc.stderr, "Cannot connect to %s:%s\n", uri.host, uri.port)
		return nil, 0
	}
	rz_socket_printf(
		s,
		"GET /%s HTTP/1.1\r\n" +
		"User-Agent: rizin " +
		util.RZ_VERSION +
		"\r\n" +
		"Accept: */*\r\n" +
		"Host: %s:%s\r\n" +
		"\r\n",
		uri.path,
		uri.host,
		uri.port,
	)
	return read_response(s, code, redirects)
}

// Returns the body of the response, or nil. It is terminated by a zero which is
// not part of the length. code receives the HTTP status, or 0 without a
// response.
@(export)
rz_socket_http_get :: proc "c" (url: cstring, code, length: ^c.int) -> [^]u8 {
	response, size := get(url, code, MAX_REDIRECTS)
	if length != nil {
		length^ = size
	}
	return response
}

// Same as rz_socket_http_get() for a form. Redirects are not followed.
@(export)
rz_socket_http_post :: proc "c" (url, data: cstring, code, length: ^c.int) -> [^]u8 {
	if code != nil {
		code^ = 0
	}
	if length != nil {
		length^ = 0
	}
	ssl := util.rz_str_startswith(url, "https://")
	copy := util.rz_str_dup(url)
	if copy == nil {
		return nil
	}
	defer util.free(rawptr(copy))
	uri, ok := parse_uri(copy, bool(ssl))
	if !ok {
		libc.printf("Invalid URI")
		return nil
	}
	s := rz_socket_new(ssl)
	if s == nil {
		libc.printf("Cannot create socket\n")
		return nil
	}
	defer rz_socket_free(s)
	if !rz_socket_connect(s, uri.host, uri.port, c.int(posix.Protocol.TCP), 0) {
		libc.fprintf(libc.stderr, "Cannot connect to %s:%s\n", uri.host, uri.port)
		return nil
	}
	size := c.int(len(data))
	rz_socket_printf(
		s,
		"POST /%s HTTP/1.0\r\n" +
		"User-Agent: rizin " +
		util.RZ_VERSION +
		"\r\n" +
		"Accept: */*\r\n" +
		"Host: %s\r\n" +
		"Content-Length: %i\r\n" +
		"Content-Type: application/x-www-form-urlencoded\r\n" +
		"\r\n",
		uri.path,
		uri.host,
		size,
	)
	rz_socket_write(s, ([^]u8)(data), size)
	response, received := read_response(s, code, 0)
	if length != nil {
		length^ = received
	}
	return response
}
