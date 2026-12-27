// SPDX-FileCopyrightText: 2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The shell of `R=`, whose lines are sent to a connection, and its visual mode for HTTP.
package rz_core

import "core:c"
import "core:c/libc"
import cons "rz:cons/odin"
import config "rz:config/odin"
import util "rz:util/odin"

@(private = "file")
LINE_SIZE :: 1024

@(private = "file")
VISUAL_HELP: cstring :
	"Remote Visual keys:\n" +
	" hjkl : move\n" +
	" HJKL : move faster\n" +
	" +-*/ : change block size\n" +
	" pP   : rotate print modes\n" +
	" T    : enter TextLog chat console\n" +
	" @    : enter auto-refresh mode\n" +
	" i    : insert hexpair\n" +
	" q    : quit this mode and go back to the shell\n" +
	" sS   : step / step over\n" +
	" .    : seek entry or pc\n"

@(private = "file")
DISASSEMBLY_VIEW :: 1

@(private = "file")
Session :: struct {
	core: ^Core,
	line: ^cons.Line,
	host: cstring,
	port: c.int,
}

// The caller owns the output, which is nil without an answer.
@(private = "file")
query :: proc "contextless" (session: ^Session, command: cstring) -> [^]u8 {
	return query_http_peer(session.host, session.port, command)
}

@(private = "file")
run_silently :: proc "contextless" (session: ^Session, command: cstring) {
	util.free(query(session, command))
}

@(private = "file")
print_output :: proc "contextless" (session: ^Session, command: cstring) {
	if output := query(session, command); output != nil {
		cons.rz_cons_println(session.core.cons, cstring(output))
		util.free(output)
	}
}

@(private = "file")
show_cursor :: proc "contextless" (core: ^Core, show: bool) {
	if core.vmode {
		cons.rz_cons_show_cursor(core.cons, c.int(show))
		cons.rz_cons_enable_mouse(core.cons, show && config.rz_config_get_i(core.config, "scr.wheel") != 0)
	} else {
		cons.rz_cons_enable_mouse(core.cons, false)
	}
	cons.rz_cons_flush(core.cons)
}

// Shows the output of the command again each second, until an interrupt.
@(private = "file")
watch_command :: proc "contextless" (session: ^Session, command: cstring) {
	core := session.core
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	for {
		cons.rz_cons_clear00(core.cons)
		output := query(session, command)
		cons.rz_cons_println(core.cons, cstring(output))
		util.free(output)
		cons.rz_cons_flush(core.cons)
		if util.rz_interrupt_is_breaked(core.intr) {
			return
		}
		util.rz_sys_sleep(1)
	}
}

@(private = "file")
command_of_key :: proc "contextless" (key: c.int, shows_disassembly: bool) -> cstring {
	switch key {
	case 's':
		return "ds"
	case 'S':
		return "dso"
	case '.':
		return "s entry0;sr PC"
	case 'j':
		return "so" if shows_disassembly else "sd +16"
	case 'k':
		return "sd -16"
	case 'h':
		return "sd -1"
	case 'l':
		return "sd +1"
	case 'J':
		return "4so" if shows_disassembly else "sd +32"
	case 'K':
		return "sd -32"
	case 'H':
		return "sd -2"
	case 'L':
		return "sd +2"
	case '+':
		return "b+ 1"
	case '*':
		return "b+ 16"
	case '-':
		return "b- 1"
	case '/':
		return "b- 16"
	}
	return nil
}

@(private = "file")
insert_bytes :: proc "contextless" (session: ^Session) {
	core := session.core
	PREFIX :: "wx "
	buffer: [LINE_SIZE]u8
	copy_from_string(buffer[:], PREFIX)
	cons.rz_line_set_prompt(session.line, cons.ANSI_RESET + ":> " if .Color in core.print.flags else ":> ")
	show_cursor(core, true)
	cons.rz_cons_fgets(core.cons, raw_data(buffer[len(PREFIX):]), len(buffer) - len(PREFIX), 0, nil)
	if buffer[len(PREFIX)] != 0 {
		print_output(session, cstring(raw_data(&buffer)))
		cons.rz_cons_flush(core.cons)
	}
}

@(private = "file")
run_visual_commands :: proc "contextless" (session: ^Session) {
	core := session.core
	libc.fprintf(libc.stderr, "Press <enter> to return to Visual mode.\n")
	for {
		buffer: [LINE_SIZE]u8
		cons.rz_line_set_prompt(session.line, cons.ANSI_RESET + ":> ")
		show_cursor(core, true)
		cons.rz_cons_fgets(core.cons, raw_data(&buffer), len(buffer), 0, nil)
		if buffer[0] == 0 {
			cons.rz_cons_clear00(core.cons)
			show_cursor(core, false)
			return
		}
		command := cstring(raw_data(&buffer))
		cons.rz_line_hist_add(session.line, command)
		print_output(session, command)
		cons.rz_cons_flush(core.cons)
	}
}

// Waits a second for an interrupt, which ends the refresh. Returns whether the refresh goes on.
@(private = "file")
wait_for_refresh :: proc "contextless" (core: ^Core) -> bool {
	cons.rz_cons_strcat(core.cons, "(auto-refresh)\n")
	cons.rz_cons_flush(core.cons)
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	util.rz_sys_sleep(1)
	return !util.rz_interrupt_is_breaked(core.intr)
}

@(private = "file")
run_visual_mode :: proc "contextless" (session: ^Session) {
	@(static, rodata)
	views := [?]cstring{"px", "pd", "pxa", "dr", "sr SP;pxa"}

	core := session.core
	view := 0
	is_refreshing := false
	run_silently(session, "e scr.color=true")
	run_silently(session, "e scr.html=false")
	for {
		cons.rz_cons_clear00(core.cons)
		print_output(session, views[view])
		cons.rz_cons_flush(core.cons)
		if is_refreshing {
			if wait_for_refresh(core) {
				continue
			}
			is_refreshing = false
		}
		switch key := cons.rz_cons_readchar(core.cons); key {
		case '?':
			cons.rz_cons_clear00(core.cons)
			cons.rz_cons_strcat(core.cons, VISUAL_HELP)
			cons.rz_cons_flush(core.cons)
			cons.rz_cons_any_key(core.cons, nil)
		case 'i':
			insert_bytes(session)
		case ':':
			run_visual_commands(session)
		case '@':
			is_refreshing = true
		case 'p':
			view = (view + 1) % len(views)
		case 'P':
			view = (view + len(views) - 1) % len(views)
		case 'q', -1:
			// or the input has ended
			return
		case:
			if command := command_of_key(key, view == DISASSEMBLY_VIEW); command != nil {
				run_silently(session, command)
			}
		}
	}
}

// Sends the lines as commands of the system to the peer.
@(private = "file")
run_system_shell :: proc "contextless" (session: ^Session) {
	prompt := util.rz_str_newf("[%s:%d]$ ", session.host, session.port)
	defer util.free(rawptr(prompt))
	for {
		cons.rz_line_set_prompt(session.line, prompt)
		text := cons.rz_line_readline(session.line)
		if util.str_is_empty(text) || text == "exit" {
			return
		}
		command := util.rz_str_newf("!%s", text)
		defer util.free(rawptr(command))
		cons.rz_line_hist_add(session.line, text)
		if output := query(session, command); output != nil {
			end: cstring = "" if util.rz_str_endswith(cstring(output), "\n") else "\n"
			libc.printf("%s%s", cstring(output), end)
			libc.fflush(libc.stdout)
			util.free(output)
		}
	}
}

// Reads lines for the connection with the number until an empty line, `q` or the end of the input.
@(private)
run_remote_shell :: proc "contextless" (core: ^Core, number: c.int) {
	hosts := remote_hosts(core)
	if number < 0 || int(number) >= len(hosts) || hosts[number].socket == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Unknown host\n")
		return
	}
	peer := &hosts[number]
	session := Session{core, core.cons.line, remote_text(peer.host[:]), peer.port}
	is_http := peer.protocol == .Http
	prompt := util.rz_str_newf(
		"[%s://%s:%d/%s]> ",
		remote_protocol_name(peer.protocol),
		session.host,
		session.port,
		remote_text(peer.file[:]),
	)
	defer util.free(rawptr(prompt))
	for {
		cons.rz_line_set_prompt(session.line, prompt)
		text := cons.rz_line_readline(session.line)
		if util.str_is_empty(text) {
			return
		}
		first := ([^]u8)(text)[0]
		switch {
		case first == 'q':
			return
		case is_http && text == "!sh":
			run_system_shell(&session)
		case is_http && (first == 'v' || first == 'V'):
			if ([^]u8)(text)[1] == ' ' {
				watch_command(&session, text_after(text, 1))
			} else {
				run_visual_mode(&session)
			}
		case:
			command := util.rz_str_newf("%d %s", number, text)
			defer util.free(rawptr(command))
			cons.rz_line_hist_add(session.line, text)
			rz_core_rtr_cmd(core, command)
			cons.rz_cons_flush(core.cons)
		}
	}
}
