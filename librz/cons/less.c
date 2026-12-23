// SPDX-FileCopyrightText: 2014-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2019 Judge_Dredd <the.guard@mail.ru>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_cons.h>
#include <rz_util.h>
#include <rz_vector.h>
#include "pager_private.h"
#include "i/private.h"

/**
 * \brief Finds the matches of \p rx in each line, replacing the ones of the last search.
 *
 * \return true if there is any.
 */
static bool find_matches(const RzRegex *rx, const char *text, const int *lines, int lines_count, RzPVector /*<RzRegexMatch *>*/ **mla) {
	bool found = false;
	for (int i = 0; i < lines_count; i++) {
		rz_pvector_free(mla[i]);
		mla[i] = rz_regex_match_all_not_grouped(rx, text + lines[i], RZ_REGEX_ZERO_TERMINATED, 0, RZ_REGEX_DEFAULT);
		found |= !rz_pvector_empty(mla[i]);
	}
	return found;
}

RZ_API int rz_cons_less_str(RZ_NONNULL RZ_BORROW RzCons *cons, const char *str, const char *exitkeys) {
	rz_return_val_if_fail(cons && str && *str, 0);
	if (!rz_cons_is_interactive(cons)) {
		eprintf("Internal less requires scr.interactive=true.\n");
		return 0;
	}

	static int in_help = false;
	static const char *rz_cons_less_help =
		" u/space  - page up/down\n"
		" jk       - line down/up\n"
		" gG       - begin/end buffer\n"
		" /        - search in buffer\n"
		" _        - enter the hud mode\n"
		" n/p      - next/prev search result\n"
		" q        - quit\n"
		" ?        - show this help\n"
		"\n";
	int lines_count = 0;
	RzRegex *rx = NULL;
	int w, h, ch, to, ui = 1, from = 0, i, ret = 0;
	const char *sreg;
	RzPVector **mla;

	// rcons kills str after flushing the buffer, so we must keep a copy
	char *ostr = rz_str_dup(str);
	if (!ostr) {
		return 0;
	}
	char *p = rz_str_dup(str);
	if (!p) {
		free(ostr);
		return 0;
	}
	int *lines = pager_splitlines(p, &lines_count);
	if (lines_count < 1) {
		mla = NULL;
	} else {
		mla = calloc(lines_count, sizeof(RzPVector *));
		if (!mla) {
			free(p);
			free(ostr);
			free(lines);
			return 0;
		}
	}
	rz_cons_set_raw(cons, true);
	rz_cons_show_cursor(cons, false);
	rz_cons_reset(cons);
	h = 0;
	while (ui) {
		w = rz_cons_get_size(cons, &h);
		to = RZ_MIN(lines_count, from + h);
		if (from + 3 > lines_count) {
			from = lines_count - 3;
		}
		if (from < 0) {
			from = 0;
		}
		pager_printpage(cons, p, lines, mla, from, to, w);
		ch = rz_cons_readchar(cons);
		if (exitkeys && strchr(exitkeys, ch)) {
			ret = ch;
			goto out_free;
		}
		ch = rz_cons_arrow_to_hjkl(cons, ch);
		switch (ch) {
		case '_':
			free(rz_cons_hud_string(cons, ostr));
			break;
		case '?':
			if (!in_help) {
				in_help = true;
				(void)rz_cons_less_str(cons, rz_cons_less_help, NULL);
				in_help = false;
			}
			break;
		case 'u':
			from -= h;
			if (from < 0) {
				from = 0;
			}
			break;
		case ' ': from += h; break;
		case 'g': from = 0; break;
		case 'G': from = lines_count - h; break;
		case -1: // EOF
		case '\x03': // ^C
		case 'q': ui = 0; break;
		case '\r':
		case '\n':
		case 'j': from++; break;
		case 'J': from += h; break;
		case 'k':
			if (from > 0) {
				from--;
			}
			break;
		case 'K':
			from = (from >= h) ? from - h : 0;
			break;
		case '/': /* search */
			rz_cons_reset_colors(cons);
			rz_line_set_prompt(cons->line, "/");
			sreg = rz_line_readline(cons->line);
			if (!sreg) { // EOF
				break;
			}
			from = RZ_MIN(lines_count - 1, from);
			/* repeat last search if empty string is provided */
			if (sreg[0]) { /* prepare for a new search */
				rz_regex_free(rx);
				rx = rz_regex_new(sreg, RZ_REGEX_EXTENDED | RZ_REGEX_MULTILINE, 0, NULL);
			} else { /* we got an empty string */
				from = pager_next_match(from, mla, lines_count);
				break;
			}
			if (!rx) {
				break;
			}
			if (find_matches(rx, p, lines, lines_count, mla)) {
				from = pager_next_match(from, mla, lines_count);
			}
			break;
		case 'n': /* next match */
			/* search already performed */
			if (rx) {
				from = pager_next_match(from, mla, lines_count);
			}
			break;
		case 'N':
		case 'p': /* previous match */
			if (rx) {
				from = pager_prev_match(from, mla);
			}
			break;
		}
	}
	rz_cons_reset_colors(cons);
	rz_cons_set_raw(cons, false);
	rz_cons_show_cursor(cons, true);
out_free:
	for (i = 0; i < lines_count; i++) {
		rz_pvector_free(mla[i]);
	}
	free(mla);
	rz_regex_free(rx);
	free(lines);
	free(p);
	free(ostr);
	return ret;
}

RZ_API void rz_cons_less(RZ_NONNULL RZ_BORROW RzCons *cons) {
	(void)rz_cons_less_str(cons, cons->context->buffer, NULL);
}
