// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only
#include <stddef.h>
#include <rz_core.h>

typedef void (*DigestHandler)(const char *name, const ut8 *block, int len);

typedef struct {
	const char *name;
	DigestHandler handler;
	RzHashPlugin *plugin;
} MsgDigestCaller;

RZ_IPI RzCmdDescDetail *rz_hash_bang_details_cb(RzCore *core, int argc, const char **argv) {
	RzListIter *iter;
	RzLangPlugin *lp;
	RzCmdDescDetail *details = RZ_NEWS0(RzCmdDescDetail, 2);
	if (!details) {
		return NULL;
	}
	details[0].name = (const char *)rz_str_dup("Available interpreters");
	if (!details->name) {
		goto err;
	}
	RzCmdDescDetailEntry *entries = RZ_NEWS0(RzCmdDescDetailEntry, rz_list_length(core->lang->langs) + 1);
	details[0].entries = (const RzCmdDescDetailEntry *)entries;
	if (!entries) {
		goto err;
	}
	int i = 0;
	rz_list_foreach (core->lang->langs, iter, lp) {
		entries[i].text = (char *)rz_str_dup("#!");
		entries[i].arg_str = (char *)rz_str_dup(lp->name);
		entries[i].comment = (char *)rz_str_newf("%s (%s)", lp->desc, lp->license);
		if (!entries[i].text || !entries[i].arg_str || !entries[i].comment) {
			goto err;
		}
		i++;
	}
	details->entries = (const RzCmdDescDetailEntry *)entries;
	return details;
err:
	rz_cmd_desc_details_free(details);
	return NULL;
}

static void lang_prompt_help(RzLang *lang) {
	RzLangDef *def;
	RzListIter *iter;
	eprintf("  ?        - show this help message\n"
		"  !command - run system command\n"
		"  . file   - interpret file\n"
		"  q        - quit prompt\n");
	eprintf("%s example:\n", lang->cur->name);
	if (lang->cur->help) {
		eprintf("%s", *lang->cur->help);
	}
	if (!rz_list_empty(lang->defs)) {
		eprintf("variables:\n");
	}
	rz_list_foreach (lang->defs, iter, def) {
		eprintf("  %s %s\n", def->type, def->name);
	}
}

/**
 * \brief Read and run lines until the end of the input or the command `q`
 */
static void lang_prompt_loop(RzLang *lang, RzCons *cons) {
	char buf[1024];
	const char *p;
	RzLine *line = cons->line;

	for (;;) {
		rz_cons_flush(cons);
		snprintf(buf, sizeof(buf) - 1, "%s> ", lang->cur->name);
		rz_line_set_prompt(line, buf);
		p = rz_line_readline(line);
		if (!p) {
			clearerr(stdin);
			printf("\n");
			return;
		}
		rz_line_hist_add(line, p);
		rz_str_ncpy(buf, p, sizeof(buf));
		if (*buf == '!') {
			if (buf[1]) {
				rz_sys_xsystem(buf + 1);
			}
		} else if (rz_str_startswith(buf, ". ")) {
			char *file = rz_file_abspath(buf + 2);
			if (file) {
				rz_lang_run_file(lang, file);
				free(file);
			}
		} else if (!strcmp(buf, "q")) {
			return;
		} else if (!strcmp(buf, "?")) {
			lang_prompt_help(lang);
		} else {
			rz_lang_run(lang, buf, strlen(buf));
		}
	}
}

static void lang_prompt(RzLang *lang, RzCons *cons) {
	if (!lang || !lang->cur) {
		return;
	}

	if (lang->cur->prompt && lang->cur->prompt(lang)) {
		return;
	}
	// The prompt has an own history and no completion
	RzLine *line = cons->line;
	RzLineHistory hist = line->history;
	RzLineCompletion oc = line->completion;
	RzList *sdbshell_hist = line->sdbshell_hist;
	RzListIter *sdbshell_hist_iter = line->sdbshell_hist_iter;
	char *prompt = rz_line_get_prompt(line);
	line->completion = (RzLineCompletion){ 0 };
	line->history = (RzLineHistory){ 0 };
	line->sdbshell_hist = NULL;

	lang_prompt_loop(lang, cons);

	rz_line_hist_free(line);
	line->sdbshell_hist = sdbshell_hist;
	line->sdbshell_hist_iter = sdbshell_hist_iter;
	rz_line_set_prompt(line, rz_str_get(prompt));
	line->completion = oc;
	line->history = hist;
	free(prompt);
}

RZ_IPI RzCmdStatus rz_hash_bang_handler(RzCore *core, int argc, const char **argv) {
	RzLangPlugin *p = rz_lang_get_by_name(core->lang, argv[1]);
	if (!p) {
		RZ_LOG_ERROR("No interpreter with name '%s'\n", argv[1]);
		return RZ_CMD_STATUS_ERROR;
	}
	core->lang->cur = p;
	if (argc > 2) {
		if (rz_lang_set_argv(core->lang, argc - 2, (char **)&argv[2])) {
			rz_lang_run_file(core->lang, argv[2]);
		} else {
			char *run_str = rz_str_array_join(argv + 2, argc - 2, " ");
			rz_lang_run_file(core->lang, run_str);
			free(run_str);
		}
	} else {
		if (rz_cons_is_interactive(core->cons)) {
			lang_prompt(core->lang, core->cons);
		} else {
			RZ_LOG_ERROR("scr.interactive required to run the rlang prompt\n");
			return RZ_CMD_STATUS_ERROR;
		}
	}
	return RZ_CMD_STATUS_OK;
}
