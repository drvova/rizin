// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_cmd.h>
#include <rz_core.h>
#include <rz_util/rz_assert.h>
#include <rz_util/rz_num.h>
#include <rz_util/rz_graph_drawable.h>
#include <rz_util/rz_log.h>

#include "../core_private.h"

static bool callback_foreach_kv(void *user, const SdbKv *kv) {
	RzCons *cons = (RzCons *)user;
	rz_cons_printf(cons, "%s=%s\n", sdbkv_key(kv), sdbkv_value(kv));
	return true;
}

RZ_IPI RzCmdStatus rz_query_sdb_get_set_handler(RzCore *core, int argc, const char **argv) {
	Sdb *sdb = core->sdb;
	if (!sdb) {
		RZ_LOG_ERROR("SDB is NULL.\n");
		return RZ_CMD_STATUS_ERROR;
	}

	if (argc == 1) {
		sdb_foreach(sdb, callback_foreach_kv, core->cons);
		return RZ_CMD_STATUS_OK;
	}
	rz_core_kuery_print(core, argv[1]);
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_query_shell_sdb_handler(RzCore *core, int argc, const char **argv) {
	char buf[1024], *out;
	Sdb *sdb = core->sdb;
	if (!sdb) {
		RZ_LOG_ERROR("SDB is NULL.\n");
		return RZ_CMD_STATUS_ERROR;
	}
	if (core->http_up) {
		return RZ_CMD_STATUS_ERROR;
	}
	if (!rz_cons_is_interactive(core->cons)) {
		return RZ_CMD_STATUS_ERROR;
	}
	if (argc > 1) {
		char *n, *o, *p = rz_str_dup(argv[1]);
		// TODO: slash split here? or inside sdb_ns ?
		for (n = o = p; n; o = n) {
			n = strchr(o, '/'); // SDB_NS_SEPARATOR NAMESPACE
			if (n) {
				*n++ = 0;
			}
			sdb = sdb_ns(sdb, o, 1);
		}
		free(p);
	}
	if (!sdb) {
		sdb = core->sdb;
	}
	RzLine *line = core->cons->line;
	if (!line->sdbshell_hist) {
		line->sdbshell_hist = rz_list_newf(free);
	}
	RzList *sdb_hist = line->sdbshell_hist;
	rz_line_set_hist_callback(line, &rz_line_hist_sdb_up, &rz_line_hist_sdb_down);
	for (;;) {
		rz_line_set_prompt(line, "[sdb]> ");
		if (rz_cons_fgets(core->cons, buf, sizeof(buf), 0, NULL) < 1) {
			break;
		}
		if (!*buf) {
			break;
		}
		if (sdb_hist) {
			if ((rz_list_length(sdb_hist) == 1) || (rz_list_length(sdb_hist) > 1 && strcmp(rz_list_get_n(sdb_hist, 1), buf))) {
				rz_list_insert(sdb_hist, 1, rz_str_dup(buf));
			}
			line->sdbshell_hist_iter = sdb_hist->head;
		}
		out = sdb_querys(sdb, NULL, 0, buf);
		if (out) {
			rz_cons_println(core->cons, out);
			rz_cons_flush(core->cons);
			free(out);
		}
	}
	rz_line_set_hist_callback(core->cons->line, &rz_line_hist_cmd_up, &rz_line_hist_cmd_down);
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_sdb_namespace_dump_handler(RzCore *core, int argc, const char **argv) {
	const char *filename = argv[1];
	const char *namespace = argv[2];
	Sdb *db = sdb_ns_path(core->sdb, namespace, 0);
	if (!db) {
		RZ_LOG_ERROR("core: Cannot find sdb '%s'\n", namespace);
		return RZ_CMD_STATUS_ERROR;
	}
	sdb_file(db, filename);
	sdb_sync(db);
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_sdb_namespace_load_handler(RzCore *core, int argc, const char **argv) {
	const char *filename = argv[1];
	const char *namespace = argv[2];
	if (!rz_file_exists(filename)) {
		RZ_LOG_ERROR("Cannot open file\n");
		return RZ_CMD_STATUS_ERROR;
	}
	Sdb *db = sdb_ns_path(core->sdb, namespace, 1);
	if (!db) {
		RZ_LOG_ERROR("Cannot find sdb '%s'\n", namespace);
		return RZ_CMD_STATUS_ERROR;
	}
	Sdb *newdb = sdb_new(NULL, filename, 0);
	if (!newdb) {
		RZ_LOG_ERROR("Cannot open sdb '%s'\n", filename);
		return RZ_CMD_STATUS_ERROR;
	}
	sdb_drain(db, newdb);
	return RZ_CMD_STATUS_OK;
}

/**
 * \brief Appends each line of the result of an sdb query, without an unterminated rest.
 * \param callback Called after each line, or NULL
 */
static void query_lines_to_json(Sdb *sdb, PJ *pj, const char *query, void (*callback)(Sdb *sdb, PJ *pj, const char *line)) {
	char *result = sdb_querys(sdb, NULL, 0, query);
	if (!result) {
		return;
	}
	char *line = result;
	for (char *end; (end = strchr(line, '\n')); line = end + 1) {
		*end = 0;
		pj_s(pj, line);
		if (callback) {
			callback(sdb, pj, line);
		}
	}
	free(result);
}

static void analysis_namespace_to_json(Sdb *sdb, PJ *pj, const char *name) {
	char *query = rz_str_newf("analysis/%s/*", name);
	if (query) {
		query_lines_to_json(sdb, pj, query, NULL);
	}
	free(query);
}

RZ_IPI RzCmdStatus rz_query_dump_json_handler(RzCore *core, int argc, const char **argv) {
	Sdb *sdb = core->sdb;
	char *out = sdb_querys(sdb, NULL, 0, "analysis/**");
	if (!out) {
		rz_cons_println(core->cons, "No Output from sdb");
		return RZ_CMD_STATUS_ERROR;
	}
	free(out);
	PJ *pj = pj_new();
	if (!pj) {
		return RZ_CMD_STATUS_ERROR;
	}
	pj_o(pj);
	pj_ko(pj, "analysis");
	pj_ka(pj, "cur_cmd");
	query_lines_to_json(sdb, pj, "analysis/**", analysis_namespace_to_json);
	pj_end(pj);
	pj_end(pj);
	pj_end(pj);
	rz_cons_println(core->cons, pj_string(pj));
	pj_free(pj);
	return RZ_CMD_STATUS_OK;
}
