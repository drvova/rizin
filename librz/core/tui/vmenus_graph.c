// SPDX-FileCopyrightText: 2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>

#include "../core_private.h"

#define SORT_ADDRESS 0
#define SORT_NAME    1

// find a better name and move to rz_util or rz_cons?
RZ_API char *rz_str_widget_list(void *user, RzList /*<void *>*/ *list, int rows, int cur, PrintItemCallback cb) {
	void *item;
	RzStrBuf *sb = rz_strbuf_new("");
	RzListIter *iter;
	int count = 0;
	int skip = 0;
	if (cur > (rows / 2)) {
		skip = cur - (rows / 2);
	}
	rz_list_foreach (list, iter, item) {
		if (rows >= 0) {
			if (skip > 0) {
				skip--;
			} else {
				char *line = cb(user, item, cur == count);
				if (line) {
					rz_strbuf_append(sb, line);
					free(line);
				}
				rows--;
				if (rows == 0) {
					break;
				}
			}
		}
		count++;
	}
	return rz_strbuf_drain(sb);
}

typedef struct {
	ut64 addr;
	bool is_function; // addr is in a function, which starts at fcn_addr
	ut64 fcn_addr;
	int cur; // current row selected
	int cur_sort; // holds current sort
	RzCore *core;
	RzList /*<RzCoreVisualViewGraphItem *>*/ *mainCol;
	RzList /*<RzCoreVisualViewGraphItem *>*/ *xrefsCol;
	RzList /*<RzCoreVisualViewGraphItem *>*/ *refsCol;
} RzCoreVisualViewGraph;

// Owns its data: commands of the user can rename and delete functions and flags
typedef struct {
	ut64 addr;
	char *name;
	bool is_function;
	ut64 fcn_addr;
} RzCoreVisualViewGraphItem;

static void graph_item_free(void *_item) {
	RzCoreVisualViewGraphItem *item = _item;
	free(item->name);
	free(item);
}

static RzCoreVisualViewGraphItem *graph_item_new(RzCore *core, ut64 addr, RZ_NULLABLE RzAnalysisFunction *fcn) {
	RzCoreVisualViewGraphItem *item = RZ_NEW0(RzCoreVisualViewGraphItem);
	if (!item) {
		return NULL;
	}
	RzFlagItem *f = fcn ? NULL : rz_flag_get_at(core->flags, addr, 0);
	const char *name = fcn ? fcn->name : f ? f->name
					       : NULL;
	item->addr = addr;
	item->name = name ? rz_str_dup(name) : NULL;
	item->is_function = fcn != NULL;
	item->fcn_addr = fcn ? fcn->addr : 0;
	return item;
}

static char *print_item(void *_core, void *_item, bool selected) {
	RzCoreVisualViewGraphItem *item = _item;
	if (RZ_STR_ISNOTEMPTY(item->name)) {
		return rz_str_newf("%c %s\n", selected ? '>' : ' ', item->name);
	}
	return rz_str_newf("%c 0x%08" PFMT64x "\n", selected ? '>' : ' ', item->addr);
}

static RzList /*<RzCoreVisualViewGraphItem *>*/ *__xrefs(RzCore *core, ut64 addr) {
	RzList *r = rz_list_newf(graph_item_free);
	RzListIter *iter;
	RzAnalysisXRef *xref;
	RzList *xrefs = rz_analysis_xrefs_get_to(core->analysis, addr);
	rz_list_foreach (xrefs, iter, xref) {
		if (xref->type != RZ_ANALYSIS_XREF_TYPE_CALL) {
			continue;
		}
		RzAnalysisFunction *rf = rz_analysis_get_fcn_in(core->analysis, xref->from, 0);
		RzCoreVisualViewGraphItem *item = graph_item_new(core, xref->from, rf);
		if (item) {
			rz_list_append(r, item);
		}
	}
	rz_list_free(xrefs);
	return r;
}

static RzList /*<RzCoreVisualViewGraphItem *>*/ *__refs(RzCore *core, ut64 addr) {
	RzList *r = rz_list_newf(graph_item_free);
	RzListIter *iter;
	RzAnalysisXRef *xref;
	RzAnalysisFunction *fcn = rz_analysis_get_fcn_in(core->analysis, addr, 0);
	if (!fcn) {
		return r;
	}
	RzList *xrefs = rz_analysis_function_get_xrefs_from(fcn);
	rz_list_foreach (xrefs, iter, xref) {
		if (xref->type != RZ_ANALYSIS_XREF_TYPE_CALL) {
			continue;
		}
		RzAnalysisFunction *rf = rz_analysis_get_fcn_in(core->analysis, xref->to, 0);
		RzCoreVisualViewGraphItem *item = graph_item_new(core, xref->to, rf);
		if (item) {
			rz_list_append(r, item);
		}
	}
	rz_list_free(xrefs);
	return r;
}

static RzList /*<RzCoreVisualViewGraphItem *>*/ *__fcns(RzCore *core) {
	RzList *r = rz_list_newf(graph_item_free);
	RzListIter *iter;
	RzAnalysisFunction *fcn;
	RzList *fcns = rz_analysis_function_list(core->analysis);
	rz_list_foreach (fcns, iter, fcn) {
		RzCoreVisualViewGraphItem *item = graph_item_new(core, fcn->addr, fcn);
		if (item) {
			rz_list_append(r, item);
		}
	}
	return r;
}

static void __seek_cursor(RzCoreVisualViewGraph *status) {
	const ut64 target = status->is_function ? status->fcn_addr : status->addr;

	RzListIter *iter;
	RzCoreVisualViewGraphItem *item;
	int cur = 0;
	rz_list_foreach (status->mainCol, iter, item) {
		if (target == item->addr) {
			status->cur = cur;
		}
		cur++;
	}
	return;
}

static int cmpaddr(const void *_a, const void *_b, void *user) {
	const RzCoreVisualViewGraphItem *a = _a, *b = _b;
	return RZ_NUM_CMP(a->addr, b->addr);
}

static int cmpname(const void *_a, const void *_b, void *user) {
	const RzCoreVisualViewGraphItem *a = _a, *b = _b;
	if (!a || !b || !a->name || !b->name) {
		return 0;
	}
	return (int)strcmp(a->name, b->name);
}

static void __sort(RzCoreVisualViewGraph *status, RzList /*<RzCoreVisualViewGraphItem *>*/ *list) {
	rz_return_if_fail(status && list);
	RzListComparator cmp = (status->cur_sort == SORT_ADDRESS) ? cmpaddr : cmpname;
	rz_list_sort(list, cmp, NULL);
}

static void __toggleSort(RzCoreVisualViewGraph *status) {
	rz_return_if_fail(status);
	status->cur_sort = (status->cur_sort == SORT_ADDRESS) ? SORT_NAME : SORT_ADDRESS;
	__sort(status, status->mainCol);
	__sort(status, status->refsCol);
	__sort(status, status->xrefsCol);
	__seek_cursor(status);
}

// Shows all functions and selects the one at the current offset
static void __reset_status(RzCoreVisualViewGraph *status) {
	status->addr = status->core->offset;
	status->is_function = rz_analysis_get_function_at(status->core->analysis, status->addr);
	status->fcn_addr = status->is_function ? status->addr : 0;

	rz_list_free(status->mainCol);
	status->mainCol = __fcns(status->core);
	__sort(status, status->mainCol);
	__seek_cursor(status);

	return;
}

// Updates the xrefs and refs columns for the selected element of the main column
static void __sync_status_with_cursor(RzCoreVisualViewGraph *status) {
	const int length = rz_list_length(status->mainCol);
	status->cur = RZ_MAX(RZ_MIN(status->cur, length - 1), 0);
	RzCoreVisualViewGraphItem *item = length > 0 ? rz_list_get_n(status->mainCol, status->cur) : NULL;
	if (item) {
		status->addr = item->addr;
		status->is_function = item->is_function;
		status->fcn_addr = item->fcn_addr;
	}

	rz_list_free(status->xrefsCol);
	rz_list_free(status->refsCol);
	if (!item) {
		status->xrefsCol = rz_list_newf(graph_item_free);
		status->refsCol = rz_list_newf(graph_item_free);
		return;
	}
	if (status->is_function) {
		status->xrefsCol = __xrefs(status->core, status->fcn_addr);
		status->refsCol = __refs(status->core, status->fcn_addr);
	} else {
		status->xrefsCol = __xrefs(status->core, status->addr);
		status->refsCol = rz_list_newf(graph_item_free);
	}
	__sort(status, status->xrefsCol);
	__sort(status, status->refsCol);
}

// Moves a neighbour column to the middle
static void __enter_column(RzCoreVisualViewGraph *status, RzList /*<RzCoreVisualViewGraphItem *>*/ **column) {
	if (rz_list_empty(*column)) {
		return;
	}
	rz_list_free(status->mainCol);
	status->mainCol = *column;
	*column = NULL;
	status->cur = 0;
	__sync_status_with_cursor(status);
}

static void __move_cursor(RzCoreVisualViewGraph *status, int distance) {
	status->cur += distance;
	__sync_status_with_cursor(status);
}

static int __core_visual_view_graph_update(RzCore *core, RzCoreVisualViewGraph *status) {
	int h, w = rz_cons_get_size(core->cons, &h);
	const int colw = w / 4;
	const int colh = h / 2;
	const int colx = w / 3;
	rz_cons_clear00(core->cons);

	char *xrefsColstr = rz_str_widget_list(core, status->xrefsCol, colh, 0, print_item);
	char *mainColstr = rz_str_widget_list(core, status->mainCol, colh, status->cur, print_item);
	char *refsColstr = rz_str_widget_list(core, status->refsCol, colh, 0, print_item);

	char *title = rz_str_newf("[rz-visual-browser] addr=0x%08" PFMT64x " faddr=0x%08" PFMT64x, status->addr, status->fcn_addr);
	if (title) {
		rz_cons_strcat_at(core->cons, title, 0, 0, w - 1, 2);
		free(title);
	}
	rz_cons_strcat_at(core->cons, xrefsColstr, 0, 2, colw, colh);
	rz_cons_strcat_at(core->cons, mainColstr, colx, 2, colw * 2, colh);
	rz_cons_strcat_at(core->cons, refsColstr, colx * 2, 2, colw, colh);

	RzConfigHold *hc = rz_config_hold_new(core->config);
	if (!hc) {
		return 0;
	}
	rz_config_hold_var(hc, "asm.flags", NULL);
	rz_config_set_i(core->config, "asm.flags", 0);
	char *output1 = rz_core_print_cons_disassembly(core, status->addr, 32, 0);
	rz_config_hold_restore(hc);
	rz_config_hold_free(hc);

	ut64 oldoff = core->offset;
	rz_core_seek(core, status->addr, true);
	char *output2 = rz_core_print_disasm_strings(core, RZ_CORE_DISASM_STRINGS_MODE_BYTES, 256, NULL);
	rz_core_seek(core, oldoff, true);

	output1 = rz_str_append(output1, output2);
	int disy = colh + 2;
	rz_cons_strcat_at(core->cons, output1, 10, disy, w, h - disy);
	free(output1);
	free(output2);
	rz_cons_flush(core->cons);

	free(xrefsColstr);
	free(mainColstr);
	free(refsColstr);
	return 0;
}

RZ_IPI int rz_core_visual_view_graph(RzCore *core) {
	RzCoreVisualViewGraph status = { 0 };
	RzLine *line = core->cons->line;
	status.core = core;
	status.cur_sort = SORT_NAME;
	__reset_status(&status);
	__sync_status_with_cursor(&status);
	RzAnalysisFunction *fcn = rz_analysis_get_fcn_in(core->analysis, status.addr, 0);
	if (fcn) {
		status.addr = fcn->addr;
		status.is_function = true;
		status.fcn_addr = fcn->addr;
	}
	bool res = true;
	while (true) {
		__core_visual_view_graph_update(core, &status);
		int ch = rz_cons_readchar(core->cons);
		if (ch == -1 || ch == 4) {
			break;
		}
		ch = rz_cons_arrow_to_hjkl(core->cons, ch); // get ESC+char, return 'hjkl' char
		switch (ch) {
		case 'h':
			__enter_column(&status, &status.xrefsCol);
			break;
		case 'l':
			__enter_column(&status, &status.refsCol);
			break;
		case 'J':
			__move_cursor(&status, 10);
			break;
		case 'K':
			__move_cursor(&status, -10);
			break;
		case 'j':
			__move_cursor(&status, 1);
			break;
		case 'k':
			__move_cursor(&status, -1);
			break;
		case '.':
			// reset view and seek status->cur to current function
			__reset_status(&status);
			break;
		case 9:
		case ' ':
		case '\r':
		case '\n': {
			RzCoreVisualViewGraphItem *item = rz_list_get_n(status.mainCol, status.cur);
			if (!item) {
				break;
			}
			rz_core_seek(core, item->addr, true);
			goto beach;
		}
		case '_':
			rz_core_visual_hudstuff(core);
			// fall through
		case 'r':
			__reset_status(&status);
			__sync_status_with_cursor(&status);
			break;
		case '?':
			rz_cons_clear00(core->cons);
			rz_cons_printf(core->cons,
				"vbg: Visual Browser (Code) Graph:\n\n"
				" jkJK  - scroll up/down\n"
				" hl    - move to the left/right panel\n"
				" q     - quit this visual mode\n"
				" _     - enter the hud\n"
				" .     - go back to the initial function list view\n"
				" :     - enter command\n");
			rz_cons_flush(core->cons);
			rz_cons_any_key(core->cons, NULL);
			break;
		case '/': {
			char cmd[1024];
			rz_cons_show_cursor(core->cons, true);
			rz_cons_set_raw(core->cons, 0);
			cmd[0] = '\0';
			rz_line_set_prompt(line, ":> ");
			if (rz_cons_fgets(core->cons, cmd, sizeof(cmd), 0, NULL) < 0) {
				cmd[0] = '\0';
			}
			rz_cons_highlight(core->cons, cmd);
			rz_cons_set_raw(core->cons, 1);
			rz_cons_show_cursor(core->cons, false);
			rz_cons_clear(core->cons);
		} break;
		case 'q':
			res = false;
			goto beach;
		case ':': // TODO: move this into a separate helper function
		{
			char cmd[1024];
			rz_cons_show_cursor(core->cons, true);
			rz_cons_set_raw(core->cons, 0);
			cmd[0] = '\0';
			rz_line_set_prompt(line, ":> ");
			if (rz_cons_fgets(core->cons, cmd, sizeof(cmd), 0, NULL) < 0) {
				cmd[0] = '\0';
			}
			rz_core_cmd0(core, cmd);
			rz_cons_set_raw(core->cons, 1);
			rz_cons_show_cursor(core->cons, false);
			if (cmd[0]) {
				rz_cons_any_key(core->cons, NULL);
			}
			rz_cons_clear(core->cons);
		} break;
		case '!': {
			__toggleSort(&status);
		} break;
		}
	}
beach:
	rz_list_free(status.mainCol);
	rz_list_free(status.xrefsCol);
	rz_list_free(status.refsCol);
	return res;
}
