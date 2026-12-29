// SPDX-FileCopyrightText: 2019 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <rz_lib.h>
#include <rz_util.h>
#include <rz_flag.h>
#include <rz_analysis.h>
#include <rz_parse.h>

static char *get_fcn_name(RzAnalysis *analysis, ut32 fcn_id) {
	if (!analysis || !analysis->coreb.cmdstrf) {
		return NULL;
	}
	analysis->coreb.consPush(analysis->coreb.core);
	char *s = analysis->coreb.cmdstrf(analysis->coreb.core, "is~FUNC[6:%u]", fcn_id);
	analysis->coreb.consPop(analysis->coreb.core);
	if (RZ_STR_ISEMPTY(s)) {
		free(s);
		return NULL;
	}
	s[strlen(s) - 1] = 0;
	return s;
}

static bool subvar(RzParse *p, RzAnalysisFunction *f, RzAnalysisOp *op, char *data, char *str, int len) {
	char *fcn_name = NULL;
	str[0] = 0;
	const char *name = rz_str_startswith(data, "return_call ") ? "return_call" : "call";
	const size_t name_len = strlen(name);
	if (!strncmp(data, name, name_len) && data[name_len] == ' ') {
		ut32 fcn_id = (ut32)rz_num_get(NULL, data + name_len + 1);
		if (!(fcn_name = get_fcn_name(p->analb.analysis, fcn_id))) {
			return false;
		}
		snprintf(str, len, "%s sym.%s", name, fcn_name);
		free(fcn_name);
		return true;
	}
	return false;
}

RzParsePlugin rz_parse_plugin_wasm_pseudo = {
	.name = "wasm.pseudo",
	.desc = "WASM pseudo syntax",
	.subvar = &subvar,
};
