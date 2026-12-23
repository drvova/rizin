// SPDX-FileCopyrightText: 2012-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_socket

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import util "rz:util/odin"

when ODIN_OS == .Windows {
	#panic("the interruption of the HTTP server on Windows was not ported")
}

// Longer lines are split.
@(private = "file")
LINE_SIZE :: 1500

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_socket_accept :: proc(s: ^Socket) -> ^Socket ---
	rz_socket_accept_timeout :: proc(s: ^Socket, timeout: c.uint) -> ^Socket ---
	rz_socket_block_time :: proc(s: ^Socket, block: c.bool, seconds, microseconds: c.int) -> c.bool ---
	rz_socket_free :: proc(s: ^Socket) -> c.int ---
	rz_socket_gets :: proc(s: ^Socket, buffer: [^]u8, size: c.int) -> c.int ---
	rz_socket_printf :: proc(s: ^Socket, format: cstring, #c_vararg args: ..any) ---
	rz_socket_read_block :: proc(s: ^Socket, buffer: [^]u8, length: c.int) -> c.int ---
	rz_socket_ready :: proc(s: ^Socket, seconds, microseconds: c.int) -> c.int ---
	rz_socket_write :: proc(s: ^Socket, data: [^]u8, length: c.int) -> c.int ---
}

// Mirrors RzSocketHTTPRequest. test_socket_http_layout checks the C side of the
// same layout.
Socket_HTTP_Request :: struct {
	s:           ^Socket,
	path:        cstring,
	host:        cstring,
	agent:       cstring,
	method:      cstring,
	referer:     cstring,
	data:        [^]u8,
	data_length: c.int,
	auth:        c.bool,
}

#assert(offset_of(Socket_HTTP_Request, data_length) == 7 * size_of(rawptr))
#assert(size_of(Socket_HTTP_Request) == 7 * size_of(rawptr) + 8)

@(private = "file")
is_authorized :: proc "contextless" (request: ^Socket_HTTP_Request, token: cstring, options: ^Socket_HTTP_Options) -> bool {
	decoded := ([^]u8)(util.calloc(4, len(token) + 1))
	if decoded == nil {
		libc.fprintf(libc.stderr, "Could not allocate decoding buffer\n")
		return false
	}
	defer util.free(decoded)
	if util.rz_base64_decode(decoded, ([^]u8)(token), i64(len(token))) == -1 {
		libc.fprintf(libc.stderr, "Could not decode authorization token\n")
	} else if options.authtokens != nil {
		for node := options.authtokens.head; node != nil; node = node.next {
			if util.strcmp(cstring(decoded), cstring(node.val)) == 0 {
				return true
			}
		}
	}
	return false
}

// Returns the text after the prefix, or nil.
@(private = "file")
after_prefix :: proc "contextless" (line, prefix: cstring) -> cstring {
	if !util.rz_str_startswith(line, prefix) {
		return nil
	}
	return cstring(([^]u8)(line)[len(prefix):])
}

@(private = "file")
parse_request_line :: proc "contextless" (request: ^Socket_HTTP_Request, line: cstring) {
	space := libc.strchr(line, ' ')
	if space != nil {
		space[0] = 0
		path := cstring(space[1:])
		// The path may contain spaces.
		protocol := util.strstr(path, " HTTP")
		if protocol != nil {
			([^]u8)(protocol)[0] = 0
		}
		request.path = util.rz_str_dup(path)
	}
	request.method = util.rz_str_dup(line)
}

// Store the value of a known header. The first one of a kind is used. Returns
// the length of the content.
@(private = "file")
parse_header :: proc "contextless" (
	request: ^Socket_HTTP_Request,
	line: cstring,
	options: ^Socket_HTTP_Options,
	content_length: c.int,
) -> c.int {
	Header :: struct {
		name:   cstring,
		member: ^cstring,
	}
	headers := [?]Header {
		{"Referer: ", &request.referer},
		{"User-Agent: ", &request.agent},
		{"Host: ", &request.host},
	}
	for header in headers {
		value := after_prefix(line, header.name)
		if value != nil {
			if header.member^ == nil {
				header.member^ = util.rz_str_dup(value)
			}
			return content_length
		}
	}
	length := after_prefix(line, "Content-Length: ")
	if length != nil {
		return libc.atoi(length)
	}
	token := after_prefix(line, "Authorization: Basic ")
	if options.httpauth && token != nil {
		if is_authorized(request, token, options) {
			request.auth = true
		}
		if !request.auth {
			libc.fprintf(libc.stderr, "Failed attempt login from '%s'\n", request.host)
		}
	}
	return content_length
}

@(private = "file")
read_content :: proc "contextless" (request: ^Socket_HTTP_Request, length: c.int) -> bool {
	// The line feed after the headers.
	missing: [1]u8
	rz_socket_read_block(request.s, raw_data(&missing), 1)
	if length < max(c.int) {
		request.data = ([^]u8)(util.calloc(1, c.size_t(length) + 1))
	}
	if request.data == nil {
		libc.fprintf(libc.stderr, "Could not allocate hr data\n")
		return false
	}
	received := rz_socket_read_block(request.s, request.data, length)
	if received < 0 {
		request.data[0] = 0
		received = 0
	}
	request.data_length = received
	return true
}

// Wait for a client and read its request. Returns nil without a request. An
// incomplete one has the members which were received.
@(export)
rz_socket_http_accept :: proc "c" (s: ^Socket, options: ^Socket_HTTP_Options) -> ^Socket_HTTP_Request {
	request := (^Socket_HTTP_Request)(util.calloc(1, size_of(Socket_HTTP_Request)))
	if request == nil {
		return nil
	}
	request.s = options.accept_timeout ? rz_socket_accept_timeout(s, 1) : rz_socket_accept(s)
	if request.s == nil {
		util.free(request)
		return nil
	}
	if options.timeout > 0 {
		rz_socket_block_time(request.s, true, options.timeout, 0)
	}
	request.auth = !options.httpauth

	content_length, previous: c.int = 0, 1
	is_first := true
	for {
		buffer: [LINE_SIZE]u8
		length := rz_socket_gets(request.s, raw_data(&buffer), size_of(buffer) - 1)
		// An empty line is received as two, because \r and \n end a line each.
		if rz_socket_ready(request.s, 0, 20 * 1000) == 0 || (length == 0 && previous == 0) {
			break
		}
		previous = length
		line := cstring(raw_data(&buffer))
		if is_first {
			if len(line) < 3 {
				rz_socket_http_close(request)
				return nil
			}
			is_first = false
			parse_request_line(request, line)
			continue
		}
		if length < 0 {
			// The connection was closed or timed out.
			break
		}
		content_length = parse_header(request, line, options, content_length)
	}
	if content_length > 0 && !read_content(request, content_length) {
		rz_socket_http_close(request)
		return nil
	}
	return request
}

@(private = "file")
status_text :: proc "contextless" (code: c.int) -> cstring {
	switch code {
	case 200:
		return "ok"
	case 301:
		return "Moved permanently"
	case 302:
		return "Found"
	case 401:
		return "Unauthorized"
	case 403:
		return "Permission denied"
	case 404:
		return "not found"
	}
	return "UNKNOWN"
}

// Send a response. A length below 1 stands for that of the string.
@(export)
rz_socket_http_response :: proc "c" (request: ^Socket_HTTP_Request, code: c.int, data: cstring, length: c.int, headers: cstring) {
	length, headers := length, headers
	if length < 1 {
		length = data != nil ? c.int(len(data)) : 0
	}
	if headers == nil {
		headers = code == 401 ? "WWW-Authenticate: Basic realm=\"R2 Web UI Access\"\n" : ""
	}
	rz_socket_printf(
		request.s,
		"HTTP/1.0 %d %s\r\n%s" + "Connection: close\r\nContent-Length: %d\r\n\r\n",
		code,
		status_text(code),
		headers,
		length,
	)
	if data != nil && length > 0 {
		rz_socket_write(request.s, ([^]u8)(data), length)
	}
}

// The length of the last line of a form which is not part of the data, without
// the hyphens and the line break before it.
@(private = "file")
FORM_TAIL_LENGTH :: 40

// Returns the file in a form with a single file as a new string, or nil. The
// form is terminated by a zero which is not part of the length.
@(export)
rz_socket_http_handle_upload :: proc "c" (form: [^]u8, length: c.int, data_length: ^c.int) -> [^]u8 {
	BOUNDARY :: "----------"
	if data_length != nil {
		data_length^ = 0
	}
	if form == nil || !util.rz_str_startswith(cstring(form), BOUNDARY) {
		return nil
	}
	line := libc.strchr(cstring(form[len(BOUNDARY):]), '\n')
	if line == nil {
		return nil
	}
	// The data follows the lines Content-Disposition and Content-Type.
	disposition := util.strstr(cstring(line), "Content-Disposition: form-data; ")
	if disposition == nil {
		return nil
	}
	line = libc.strchr(disposition, '\n')
	if line == nil {
		return nil
	}
	line = libc.strchr(cstring(line[1:]), '\n')
	if line == nil {
		return nil
	}
	start := int(uintptr(line) - uintptr(form))
	for form[start] == '\n' || form[start] == '\r' {
		start += 1
	}
	end := int(length) - FORM_TAIL_LENGTH
	if end < start {
		return nil
	}
	for end > start && form[end] == '-' {
		end -= 1
	}
	if end > start && (form[end] == '\n' || form[end] == '\r') {
		end -= 1
	}
	size := end - start
	result := ([^]u8)(util.malloc(c.size_t(size) + 1))
	if result == nil {
		return nil
	}
	intrinsics.mem_copy_non_overlapping(result, form[start:], size)
	result[size] = 0
	if data_length != nil {
		data_length^ = c.int(size)
	}
	return result
}

// Close the connection and release the request.
@(export)
rz_socket_http_close :: proc "c" (request: ^Socket_HTTP_Request) {
	rz_socket_free(request.s)
	util.free(rawptr(request.path))
	util.free(rawptr(request.host))
	util.free(rawptr(request.agent))
	util.free(rawptr(request.method))
	util.free(rawptr(request.referer))
	util.free(request.data)
	util.free(request)
}
