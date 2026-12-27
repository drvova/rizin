// SPDX-FileCopyrightText: 2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

static bool rtr_visual(RzCore *core, TextLog T, const char *cmd) {
	RzLine *line = core->cons->line;
	bool autorefresh = false;
	if (cmd) {
		rz_interrupt_break_push(core->intr, NULL, NULL);
		for (;;) {
			char *ret;
			rz_cons_clear00(core->cons);
			ret = rtrcmd(T, cmd);
			rz_cons_println(core->cons, ret);
			free(ret);
			rz_cons_flush(core->cons);
			if (rz_interrupt_is_breaked(core->intr)) {
				break;
			}
			rz_sys_sleep(1);
		}
		rz_interrupt_break_pop(core->intr);
	} else {
		const char *cmds[] = { "px", "pd", "pxa", "dr", "sr SP;pxa", NULL };
		int cmdidx = 0;
		char *ret;
		int ch;
		free(rtrcmd(T, "e scr.color=true"));
		free(rtrcmd(T, "e scr.html=false"));
		for (;;) {
			rz_cons_clear00(core->cons);
			ret = rtrcmd(T, cmds[cmdidx]);
			if (ret) {
				rz_cons_println(core->cons, ret);
				free(ret);
			}
			rz_cons_flush(core->cons);
			if (autorefresh) {
				rz_cons_printf(core->cons, "(auto-refresh)\n");
				rz_cons_flush(core->cons);
				rz_interrupt_break_push(core->intr, NULL, NULL);
				rz_sys_sleep(1);
				if (rz_interrupt_is_breaked(core->intr)) {
					autorefresh = false;
					ch = rz_cons_readchar(core->cons);
				} else {
					rz_interrupt_break_pop(core->intr);
					continue;
				}
				rz_interrupt_break_pop(core->intr);
			} else {
				ch = rz_cons_readchar(core->cons);
			}
			// TODO:
			//  i   insert hex/string/asm
			//  0-9 follow jumps
			switch (ch) {
			case '?':
				rz_cons_clear00(core->cons);
				rz_cons_printf(core->cons, "Remote Visual keys:\n"
							   " hjkl : move\n"
							   " HJKL : move faster\n"
							   " +-*/ : change block size\n"
							   " pP   : rotate print modes\n"
							   " T    : enter TextLog chat console\n"
							   " @    : enter auto-refresh mode\n"
							   " i    : insert hexpair\n"
							   " q    : quit this mode and go back to the shell\n"
							   " sS   : step / step over\n"
							   " .    : seek entry or pc\n");
				rz_cons_flush(core->cons);
				rz_cons_any_key(core->cons, NULL);
				break;
			case 'i': {
#if __UNIX__
#define COLORFLAGS (core->print->flags & RZ_PRINT_FLAGS_COLOR)
#else
#define COLORFLAGS 0
#endif
				char buf[1024] = { 0 };
				if (COLORFLAGS) {
					rz_line_set_prompt(line, Color_RESET ":> ");
				} else {
					rz_line_set_prompt(line, ":> ");
				}
				showcursor(core, true);
				rz_cons_fgets(core->cons, buf + 3, sizeof(buf) - 3, 0, NULL);
				memcpy(buf, "wx ", 3);
				if (buf[3]) {
					char *res = rtrcmd(T, buf);
					if (res) {
						rz_cons_println(core->cons, res);
						free(res);
					}
					rz_cons_flush(core->cons);
				}
			} break;
			case 's':
				free(rtrcmd(T, "ds"));
				break;
			case 'S':
				free(rtrcmd(T, "dso"));
				break;
			case '.':
				free(rtrcmd(T, "s entry0;sr PC"));
				break;
			case ':': {
				int ret;
				eprintf("Press <enter> to return to Visual mode.\n");
				do {
					char buf[1024] = { 0 };
#if __UNIX__
					rz_line_set_prompt(line, Color_RESET ":> ");
#else
					rz_line_set_prompt(line, ":> ");
#endif
					showcursor(core, true);
					rz_cons_fgets(core->cons, buf, sizeof(buf), 0, NULL);
					if (*buf) {
						rz_line_hist_add(line, buf);
						char *res = rtrcmd(T, buf);
						if (res) {
							rz_cons_println(core->cons, res);
							free(res);
						}
						rz_cons_flush(core->cons);
						ret = true;
					} else {
						ret = false;
						// rz_cons_any_key ();
						rz_cons_clear00(core->cons);
						showcursor(core, false);
					}
				} while (ret);
			} break;
			case '@': autorefresh = true; break;
			case 'j':
				if (cmdidx == 1) {
					free(rtrcmd(T, "so"));
					break;
				} else {
					free(rtrcmd(T, "sd +16"));
					break;
				}
				break;
			case 'k': free(rtrcmd(T, "sd -16")); break;
			case 'h': free(rtrcmd(T, "sd -1")); break;
			case 'l': free(rtrcmd(T, "sd +1")); break;
			case 'J':
				if (cmdidx == 1) {
					free(rtrcmd(T, "4so"));
				} else {
					free(rtrcmd(T, "sd +32"));
				}
				break;
			case 'K': free(rtrcmd(T, "sd -32")); break;
			case 'H': free(rtrcmd(T, "sd -2")); break;
			case 'L': free(rtrcmd(T, "sd +2")); break;
			case '+': free(rtrcmd(T, "b+ 1")); break;
			case '*': free(rtrcmd(T, "b+ 16")); break;
			case '-': free(rtrcmd(T, "b- 1")); break;
			case '/': free(rtrcmd(T, "b- 16")); break;
			case 'p':
				cmdidx++;
				if (!cmds[cmdidx]) {
					cmdidx = 0;
				}
				break;
			case 'P':
				cmdidx--;
				if (cmdidx < 0) {
					cmdidx = RZ_ARRAY_SIZE(cmds) - 2;
				}
				break;
			case -1: // the input has ended
			case 'q':
				return false;
			}
		}
	}
	return true;
}

static const char *rtr_protocol_name(int proto) {
	switch (proto) {
	case RTR_PROTOCOL_TCP: return "tcp";
	case RTR_PROTOCOL_UDP: return "udp";
	case RTR_PROTOCOL_UNIX: return "unix";
	default: return "http";
	}
}

// XXX: this needs to be moved to use the standard shell like in !=! and support visual+panels
static void __rtr_shell(RzCore *core, int nth) {
	const char *res;
	RzLine *line = core->cons->line;

	if (nth < 0 || nth >= RTR_MAX_HOSTS || !rtr_host[nth].fd) {
		RZ_LOG_ERROR("core: Unknown host\n");
		return;
	}
	RzCoreRtrHost *rh = &rtr_host[nth];
	TextLog T = { rh->host, rh->port };
	const bool is_http = rh->proto == RTR_PROTOCOL_HTTP;
	char *prompt = rz_str_newf("[%s://%s:%d/%s]> ",
		rtr_protocol_name(rh->proto), rh->host, rh->port, rh->file);
	char *prompt2 = rz_str_newf("[%s:%d]$ ", rh->host, rh->port);
	for (;;) {
		rz_line_set_prompt(line, prompt);
		res = rz_line_readline(line);
		if (!res || !*res) {
			break;
		}
		if (*res == 'q') {
			break;
		}
		if (is_http && !strcmp(res, "!sh")) {
			for (;;) {
				rz_line_set_prompt(line, prompt2);
				res = rz_line_readline(line);
				if (!res || !*res || !strcmp(res, "exit")) {
					break;
				}
				char *cmd = rz_str_newf("!%s", res);
				rz_line_hist_add(line, res);
				char *str = rtrcmd(T, cmd);
				if (str) {
					printf("%s%s", str, rz_str_endswith(str, "\n") ? "" : "\n");
					fflush(stdout);
					free(str);
				}
				free(cmd);
			}
		} else if (is_http && (res[0] == 'v' || res[0] == 'V')) {
			if (res[1] == ' ') {
				rtr_visual(core, T, res + 1);
			} else {
				rtr_visual(core, T, NULL);
			}
		} else {
			char *cmdline = rz_str_newf("%d %s", nth, res);
			rz_line_hist_add(line, res);
			rz_core_rtr_cmd(core, cmdline);
			rz_cons_flush(core->cons);
			free(cmdline);
		}
	}
	free(prompt);
	free(prompt2);
}
