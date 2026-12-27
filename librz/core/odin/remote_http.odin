// SPDX-FileCopyrightText: 2012-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The HTTP server of `Rh`: files of http.root and http.homeroot, commands below /cmd/ and uploads.
// Without http.auth anyone who can connect can run commands.
package rz_core

import "core:c"
import "core:c/libc"
import "core:sys/posix"
import config "rz:config/odin"
import cons "rz:cons/odin"
import socket "rz:socket/odin"
import util "rz:util/odin"

@(private = "file")
Request :: socket.Socket_HTTP_Request

@(private = "file")
Outcome :: enum {
	Continue,
	// The handler has already closed the connection, which frees the request.
	Continue_Closed,
	Restart,
	Stop,
	Failure,
}

@(private = "file")
CORS_HEADERS: cstring : "Access-Control-Allow-Origin: *\nAccess-Control-Allow-Headers: Origin, X-Requested-With, Content-Type, Accept\n"

// Takes the ownership of the message.
@(private = "file")
log_owned :: proc "contextless" (core: ^Core, message: cstring) {
	defer util.free(rawptr(message))
	if config.rz_config_get_i(core.config, "http.log") == 0 {
		return
	}
	file := config.rz_config_get(core.config, "http.logfile")
	if util.str_is_empty(file) {
		libc.fprintf(libc.stderr, "%s", message)
	} else {
		util.rz_file_dump(file, ([^]u8)(message), -1, true)
	}
}

// The links are relative to a request which ends in a slash.
@(private = "file")
list_directory :: proc "contextless" (path: cstring) -> [^]u8 {
	page := ([^]u8)(util.rz_str_dup("<html><body>\n"))
	files := util.rz_sys_dir(path)
	defer util.rz_list_free(files)
	util.rz_log(#procedure, #file, #line, .Warn, nil, "core: listing directory %s\n", path)
	if files != nil {
		for node := files.head; node != nil; node = node.next {
			file := cstring(node.val)
			if ([^]u8)(file)[0] == '.' {
				continue
			}
			page = util.rz_str_appendf(page, "<a href=\"%s\">%s</a><br />\n", file, file)
		}
	}
	return util.rz_str_append(page, "</body></html>\n")
}

@(private = "file")
shows_directories :: proc "contextless" (core: ^Core) -> bool {
	return config.rz_config_get_i(core.config, "http.dirlist") != 0
}

@(private = "file")
send_text :: proc "contextless" (request: ^Request, code: c.int, text, headers: cstring) {
	socket.rz_socket_http_response(request, code, text, 0, headers)
}

@(private = "file")
send_missing_file :: proc "contextless" (core: ^Core, request: ^Request, path, headers: cstring) {
	log_owned(core, util.rz_str_newf("File '%s' not found\n", path))
	send_text(request, 404, "File not found\n", headers)
}

@(private = "file")
send_directory :: proc "contextless" (core: ^Core, request: ^Request, directory, headers: cstring) {
	page := list_directory(directory)
	defer util.free(page)
	log_owned(core, util.rz_str_newf("Dirlisting %s\n", directory))
	send_text(request, 200, cstring(page), headers)
}

// Relative links only work below a directory, whose path ends in a slash.
@(private = "file")
redirect_to_directory :: proc "contextless" (request: ^Request, headers: cstring) -> Outcome {
	location := util.rz_str_newf("Location: %s/\n%s", request.path, headers)
	defer util.free(rawptr(location))
	send_text(request, 302, nil, location)
	socket.rz_socket_http_close(request)
	return .Continue_Closed
}

@(private = "file")
send_file :: proc "contextless" (core: ^Core, request: ^Request, path, headers: cstring) {
	size: c.size_t
	data := util.rz_file_slurp(path, &size)
	if data == nil {
		send_text(request, 403, "Permission denied", headers)
		log_owned(core, util.rz_str_newf("http: Cannot open '%s'\n", path))
		return
	}
	defer util.free(data)
	socket.rz_socket_http_response(request, 200, cstring(data), c.int(size), headers)
}

@(private = "file")
handle_uploaded_file :: proc "contextless" (core: ^Core, request: ^Request, headers: cstring) -> Outcome {
	if config.rz_config_get_i(core.config, "http.upget") == 0 {
		send_text(request, 403, "", nil)
		return .Continue
	}
	root := config.rz_config_get(core.config, "http.uproot")
	if request.path == "/up/" {
		page := list_directory(root)
		defer util.free(page)
		send_text(request, 200, cstring(page), headers)
		return .Continue
	}
	path := cstring(util.rz_file_root(root, text_after(request.path, len("/up/"))))
	defer util.free(rawptr(path))
	switch {
	case util.rz_file_exists(path):
		send_file(core, request, path, headers)
	case shows_directories(core) && util.rz_file_is_directory(path):
		if !util.rz_str_endswith(request.path, "/") {
			return redirect_to_directory(request, headers)
		}
		send_directory(core, request, path, headers)
	case:
		send_missing_file(core, request, path, headers)
	}
	return .Continue
}

@(private = "file")
content_type :: proc "contextless" (path: cstring) -> cstring {
	switch {
	case libc.strstr(path, ".html") != nil:
		return "Content-Type: text/html\n"
	case libc.strstr(path, ".css") != nil:
		return "Content-Type: text/css\n"
	case libc.strstr(path, ".js") != nil:
		return "Content-Type: application/javascript\n"
	}
	return ""
}

// The file for the path of the request, owned by the caller. Files of http.homeroot are preferred.
// The path "/" of the request is replaced by the one of the index.
@(private = "file")
find_page :: proc "contextless" (core: ^Core, request: ^Request, index: cstring) -> [^]u8 {
	root := config.rz_config_get(core.config, "http.root")
	home := config.rz_config_get(core.config, "http.homeroot")
	if request.path == "/" {
		util.free(rawptr(request.path))
		if has_prefix(index, "/") {
			request.path = util.rz_str_dup(index)
			return ([^]u8)(util.rz_str_dup(index))
		}
		request.path = util.rz_str_newf("/%s", index)
	} else if !util.str_is_empty(home) {
		home_path := util.rz_file_abspath(home)
		defer util.free(home_path)
		path := util.rz_file_root(cstring(home_path), request.path)
		if util.rz_file_exists(cstring(path)) || util.rz_file_is_directory(cstring(path)) {
			return path
		}
		util.free(path)
	}
	return util.rz_file_root(root, request.path)
}

@(private = "file")
handle_page :: proc "contextless" (core: ^Core, request: ^Request, headers: cstring) -> Outcome {
	index := config.rz_config_get(core.config, "http.index")
	directory: cstring
	defer util.free(rawptr(directory))
	if shows_directories(core) && request.path == "/" {
		directory = util.rz_str_dup(config.rz_config_get(core.config, "http.root"))
	}
	page := find_page(core, request, index)
	defer util.free(page)
	if util.rz_str_endswith(request.path, "/") {
		if shows_directories(core) && directory == nil {
			directory = util.rz_str_dup(cstring(page))
		}
		if has_prefix(index, "/") {
			util.free(page)
			page = ([^]u8)(util.rz_str_dup(index))
		} else {
			page = util.rz_str_append(page, index)
		}
	} else if util.rz_file_is_directory(cstring(page)) {
		return redirect_to_directory(request, headers)
	}
	path := cstring(page)
	if util.rz_file_exists(path) {
		file_headers := util.rz_str_newf("%s%s", content_type(path), headers)
		defer util.free(rawptr(file_headers))
		size: c.size_t
		data := util.rz_file_slurp(path, &size)
		defer util.free(data)
		if data != nil {
			socket.rz_socket_http_response(request, 200, cstring(data), c.int(size), file_headers)
		} else {
			send_text(request, 403, "Permission denied", headers)
			log_owned(core, util.rz_str_newf("http: Cannot open '%s'\n", path))
		}
		return .Continue
	}
	if directory != nil && util.rz_file_is_directory(directory) {
		send_directory(core, request, directory, headers)
	} else {
		send_missing_file(core, request, path, headers)
	}
	return .Continue
}

// Runs a command and answers with its output. `Rh*` and `Rh--` close the connection.
@(private = "file")
run_command :: proc "contextless" (core: ^Core, request: ^Request, command, headers: cstring) -> Outcome {
	config.rz_config_set(core.config, "scr.interactive", "false")
	outcome := Outcome.Continue
	switch {
	case command == "Rh*":
		outcome = .Restart
	case command == "Rh--":
		outcome = .Stop
	case has_prefix(command, ":"):
		// the output is not wanted
		rz_core_cmd0(core, text_after(command, 1))
	case:
		if output := rz_core_cmd_str_pipe(core, command); output != nil {
			defer util.free(rawptr(output))
			text_headers := util.rz_str_newf("Content-Type: text/plain\n%s", headers)
			defer util.free(rawptr(text_headers))
			send_text(request, 200, output, text_headers)
			return .Continue
		}
	}
	send_text(request, 200, "", headers)
	if outcome != .Continue {
		socket.rz_socket_http_close(request)
	}
	return outcome
}

@(private = "file")
is_accepted_referer :: proc "contextless" (core: ^Core, request: ^Request) -> bool {
	wanted := config.rz_config_get(core.config, "http.referer")
	if util.str_is_empty(wanted) {
		return true
	}
	if request.referer == nil {
		return false
	}
	if libc.strstr(wanted, "http") != nil {
		return libc.strstr(request.referer, wanted) != nil
	}
	port := libc.atoi(config.rz_config_get(core.config, "http.port"))
	local := util.rz_str_newf("http://localhost:%d/", port)
	defer util.free(rawptr(local))
	return libc.strstr(request.referer, local) != nil
}

// Answers with the result of another server.
@(private = "file")
forward_command :: proc "contextless" (core: ^Core, request: ^Request, server, command, headers: cstring) {
	uri := util.rz_str_newf("%s/%s", server, command)
	defer util.free(rawptr(uri))
	length: c.int
	bed := begin_waiting(core)
	answer := socket.rz_socket_http_get(uri, nil, &length)
	end_waiting(core, bed)
	defer util.free(answer)
	if answer != nil {
		socket.rz_socket_http_response(request, 200, cstring(answer), length, headers)
	} else {
		send_text(request, 503, "", headers)
	}
}

@(private = "file")
handle_command_path :: proc "contextless" (core: ^Core, request: ^Request, headers: cstring) -> Outcome {
	command := ([^]u8)(request.path)[len("/cmd/"):]
	if config.rz_config_get_i(core.config, "http.colon") != 0 && command[0] != ':' {
		send_text(request, 403, "Permission denied", headers)
		return .Continue
	}
	if !is_accepted_referer(core, request) {
		send_text(request, 503, "", headers)
		return .Continue
	}
	if server := config.rz_config_get(core.config, "http.uri"); !util.str_is_empty(server) {
		for command[0] == '/' {
			command = command[1:]
		}
		forward_command(core, request, server, cstring(command), headers)
		return .Continue
	}
	util.rz_str_uri_decode(command)
	return run_command(core, request, cstring(command), headers)
}

@(private = "file")
handle_upload :: proc "contextless" (core: ^Core, request: ^Request, headers: cstring) {
	if config.rz_config_get_i(core.config, "http.upload") == 0 {
		send_text(request, 403, "403 Forbidden\n", headers)
		return
	}
	length: c.int
	data := socket.rz_socket_http_handle_upload(request.data, request.data_length, &length)
	if data == nil {
		send_text(request, 400, "400 Invalid upload\n", headers)
		return
	}
	defer util.free(data)
	size_max := config.rz_config_get_i(core.config, "http.maxsize")
	if size_max != 0 && u64(length) > size_max {
		send_text(request, 403, "403 File too big\n", headers)
		return
	}
	root := config.rz_config_get(core.config, "http.uproot")
	path := cstring(util.rz_file_root(root, text_after(request.path, len("/upload/"))))
	defer util.free(rawptr(path))
	if !util.rz_file_dump(path, data, length, false) {
		log_owned(core, util.rz_str_newf("http: Cannot write '%s'\n", path))
		send_text(request, 403, "403 Cannot write the file\n", headers)
		return
	}
	log_owned(core, util.rz_str_newf("UPLOADED '%s'\n", path))
	page := util.rz_str_newf("<html><body><h2>uploaded %d byte(s). Thanks</h2>\n", length)
	defer util.free(rawptr(page))
	send_text(request, 200, page, headers)
}

@(private = "file")
handle_request :: proc "contextless" (core: ^Core, request: ^Request, headers: cstring) -> Outcome {
	switch string(request.method) {
	case "OPTIONS":
		send_text(request, 200, "", headers)
	case "GET":
		if has_prefix(request.path, "/cmd/") {
			return handle_command_path(core, request, headers)
		}
		if !has_prefix(request.path, "/up/") {
			return handle_page(core, request, headers)
		}
		return handle_uploaded_file(core, request, headers)
	case "POST":
		if has_prefix(request.path, "/cmd/") {
			// there is no data without a Content-Length
			return run_command(core, request, text_or_empty(cstring(request.data)), headers)
		}
		if !has_prefix(request.path, "/upload/") {
			send_text(request, 404, "Invalid protocol", headers)
			break
		}
		handle_upload(core, request, headers)
	case:
		send_text(request, 404, "Invalid protocol", headers)
	}
	return .Continue
}

@(private = "file")
is_local_address :: proc "contextless" (address: cstring) -> bool {
	switch string(address) {
	case "::1", "localhost", "127.0.0.1", "local":
		return true
	}
	return false
}

// Ends the wait for a client.
@(private = "file")
connect_to_own_server :: proc "c" (user: rawptr) {
	core := (^Core)(user)
	s := socket.rz_socket_new(false)
	port := config.rz_config_get(core.config, "http.port")
	socket.rz_socket_connect(s, "localhost", port, c.int(posix.Protocol.TCP), 1)
	socket.rz_socket_free(s)
}

@(private = "file")
exit_on_alarm :: proc "c" (signal: c.int) {
	util.rz_log(#procedure, #file, #line, .Error, nil, "core: it's die time!\n")
	libc.exit(0)
}

@(private = "file")
restart_alarm :: proc "contextless" (core: ^Core) {
	seconds := c.int(config.rz_config_get_i(core.config, "http.stop.after"))
	if seconds > 0 {
		util.rz_sys_signal(c.int(posix.Signal.SIGALRM), exit_on_alarm)
		posix.alarm(c.uint(seconds))
	}
}

// http.allow is a list of addresses, everyone is accepted if it is empty.
@(private = "file")
is_allowed :: proc "contextless" (request: ^Request, allowed: cstring) -> bool {
	if util.str_is_empty(allowed) {
		return true
	}
	peer := socket.rz_socket_to_string(request.s)
	if peer == nil {
		// it has already closed the connection
		return false
	}
	defer util.free(rawptr(peer))
	if colon := libc.strchr(peer, ':'); colon != nil {
		colon[0] = 0
	}
	addresses := ([^]u8)(util.rz_str_dup(allowed))
	defer util.free(addresses)
	count := util.rz_str_split(addresses, ',')
	for index in 0 ..< c.int(count) {
		if util.rz_str_word_get0(cstring(addresses), index) == peer {
			return true
		}
	}
	return false
}

@(private = "file")
View :: struct {
	offset:     u64,
	block:      [^]u8,
	block_size: u32,
}

// The commands of clients have a seek and a block of their own, which are exchanged with those of
// the user while the server waits. The core keeps the ones of the clients when the server ends.
@(private = "file")
swap_view :: proc "contextless" (core: ^Core, view: ^View) {
	other := View{core.offset, core.block, core.blocksize}
	core.offset, core.block, core.blocksize = view.offset, view.block, view.block_size
	view^ = other
}

@(private = "file")
accept_request :: proc "contextless" (core: ^Core, listener: ^socket.Socket, options: ^socket.Socket_HTTP_Options) -> ^Request {
	restart_alarm(core)
	bed := begin_waiting(core)
	defer end_waiting(core, bed)
	for socket.rz_socket_ready(listener, 0, INTERRUPT_POLL_MS * 1000) == 0 {
		if util.rz_interrupt_is_breaked(core.intr) {
			return nil
		}
	}
	if util.rz_interrupt_is_breaked(core.intr) {
		return nil
	}
	return socket.rz_socket_http_accept(listener, options)
}

// Answers one request and closes its connection.
@(private = "file")
serve_request :: proc "contextless" (core: ^Core, request: ^Request, allowed: cstring, headers: ^cstring) -> Outcome {
	if !is_allowed(request, allowed) {
		socket.rz_socket_http_close(request)
		return .Continue
	}
	if request.method == nil || request.path == nil {
		log_owned(core, util.rz_str_dup("Invalid http headers received from client\n"))
		socket.rz_socket_http_close(request)
		return .Continue
	}
	if !request.auth {
		send_text(request, 401, "", nil)
		socket.rz_socket_http_close(request)
		return .Continue
	}
	if config.rz_config_get_i(core.config, "http.verbose") != 0 {
		peer := socket.rz_socket_to_string(request.s)
		log_owned(core, util.rz_str_newf("[HTTP] %s %s\n", text_or_empty(peer), request.path))
		util.free(rawptr(peer))
	}
	if config.rz_config_get_i(core.config, "http.cors") != 0 {
		headers^ = CORS_HEADERS
	}
	outcome := handle_request(core, request, headers^)
	if outcome == .Continue {
		socket.rz_socket_http_close(request)
	}
	return outcome
}

@(private = "file")
Users :: struct {
	text:   [^]u8,
	// Lines of the text
	tokens: ^util.List,
}

@(private = "file")
free_users :: proc "contextless" (users: Users) {
	util.rz_list_free(users.tokens)
	util.free(users.text)
}

@(private = "file")
load_users :: proc "contextless" (core: ^Core) -> (users: Users, ok: bool) {
	file := config.rz_config_get(core.config, "http.authfile")
	if file == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: user list was not set for HTTP Authentication\n")
		return
	}
	users.text = util.rz_file_slurp(file, nil)
	if users.text == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: the list of HTTP users is empty\n")
		return
	}
	users.tokens = util.rz_str_split_list(users.text, "\n", 0)
	return users, true
}

@(private = "file")
listen_for_requests :: proc "contextless" (core: ^Core, address, port: cstring) -> ^socket.Socket {
	listener := socket.rz_socket_new(false)
	if listener == nil {
		return nil
	}
	listener.local = c.int(is_local_address(address))
	if !socket.rz_socket_listen(listener, port, nil) {
		socket.rz_socket_free(listener)
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: cannot listen on http.port\n")
		return nil
	}
	return listener
}

// The settings under which commands of clients run, until the hold is restored.
@(private = "file")
apply_server_settings :: proc "contextless" (core: ^Core) -> ^config.Hold {
	hold := config.rz_config_hold_new(core.config)
	if hold == nil {
		return nil
	}
	config.rz_config_hold_var(
		hold,
		cstring("scr.color"),
		cstring("scr.html"),
		cstring("scr.interactive"),
		cstring("asm.cmt.right"),
		cstring("asm.bytes"),
		cstring(nil),
	)
	config.rz_config_set(core.config, "asm.cmt.right", "false")
	config.rz_config_set_i(core.config, "scr.color", u64(cons.Color_Mode.Disabled))
	config.rz_config_set(core.config, "asm.bytes", "false")
	config.rz_config_set(core.config, "scr.interactive", "false")
	return hold
}

@(private = "file")
run_server :: proc "contextless" (core: ^Core, open_browser: bool) -> Outcome {
	address := config.rz_config_get(core.config, "http.bind")
	port := config.rz_config_get(core.config, "http.port")
	allowed := config.rz_config_get(core.config, "http.allow")
	if !util.rz_file_is_directory(config.rz_config_get(core.config, "http.root")) &&
	   !util.rz_file_is_directory(config.rz_config_get(core.config, "http.homeroot")) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: cannot find http.root or http.homeroot\n")
	}
	listener := listen_for_requests(core, address, port)
	if listener == nil {
		return .Failure
	}
	defer socket.rz_socket_free(listener)
	if open_browser {
		browser := config.rz_config_get(core.config, "http.browser")
		util.rz_sys_cmdf("%s http://%s:%s/cmd/ &", browser, address, port)
	}

	options: socket.Socket_HTTP_Options
	users: Users
	if config.rz_config_get_i(core.config, "http.auth") != 0 {
		ok: bool
		if users, ok = load_users(core); !ok {
			return .Failure
		}
		options = {
			httpauth       = true,
			authtokens     = users.tokens,
			timeout        = c.int(config.rz_config_get_i(core.config, "http.timeout")),
			accept_timeout = true,
		}
	}
	defer free_users(users)

	hold := apply_server_settings(core)
	if hold == nil {
		return .Failure
	}
	defer config.rz_config_hold_free(hold)
	defer config.rz_config_hold_restore(hold)

	util.rz_log(
		#procedure,
		#file,
		#line,
		.Warn,
		nil,
		"core: Starting http server...\nTo open a remote session, please use `rizin -C http://%s:%s/cmd/`\n",
		address,
		port,
	)
	client_block := ([^]u8)(util.malloc(c.size_t(core.blocksize)))
	if client_block == nil {
		return .Failure
	}
	libc.memcpy(client_block, core.block, c.size_t(core.blocksize))
	user_view := View{core.offset, core.block, core.blocksize}
	core.block = client_block
	defer util.free(user_view.block)
	core.http_up = 1
	defer core.http_up = 0

	util.rz_interrupt_break_push(core.intr, connect_to_own_server, core)
	defer util.rz_interrupt_break_pop(core.intr)
	headers: cstring = ""
	outcome := Outcome.Continue
	for (outcome == .Continue || outcome == .Continue_Closed) && !util.rz_interrupt_is_breaked(core.intr) {
		// the visual mode is only refused during a request
		core.http_up = 0
		swap_view(core, &user_view)
		request := accept_request(core, listener, &options)
		swap_view(core, &user_view)
		core.http_up = 1
		if request == nil {
			bed := begin_waiting(core)
			util.rz_sys_usleep(100)
			end_waiting(core, bed)
		} else {
			outcome = serve_request(core, request, allowed, &headers)
		}
	}
	return outcome
}

// Returns false if the server could not be started.
@(export)
rz_core_rtr_http :: proc "c" (core: ^Core, open_browser: c.bool) -> c.bool {
	if core == nil {
		util.warn_if_reached()
		return true
	}
	if core.http_up != 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: http server is already running\n")
		return false
	}
	for {
		outcome := run_server(core, open_browser)
		if outcome != .Restart {
			return outcome != .Failure
		}
	}
}
