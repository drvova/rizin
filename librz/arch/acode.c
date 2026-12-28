// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include "asm_private.h"
#include <rz_asm.h>

RZ_API RzAsmCode *rz_asm_code_new(void) {
	return RZ_NEW0(RzAsmCode);
}

RZ_API void *rz_asm_code_free(RzAsmCode *acode) {
	if (acode) {
		rz_list_free(acode->equs);
		free(acode->bytes);
		free(acode->assembly);
		free(acode);
	}
	return NULL;
}

RZ_API void rz_asm_equ_item_free(RzAsmEqu *equ) {
	if (equ) {
		free(equ->key);
		free(equ->value);
		free(equ);
	}
}

static RzAsmEqu *__asm_equ_new(const char *key, const char *value) {
	RzAsmEqu *equ = RZ_NEW0(RzAsmEqu);
	if (equ) {
		equ->key = rz_str_dup(key);
		equ->value = rz_str_dup(value);
	}
	return equ;
}

RZ_API bool rz_asm_code_set_equ(RzAsmCode *code, const char *key, const char *value) {
	rz_return_val_if_fail(code && key && value, false);

	if (code->equs) {
		RzAsmEqu *equ;
		RzListIter *iter;
		rz_list_foreach (code->equs, iter, equ) {
			if (!strcmp(equ->key, key)) {
				free(equ->value);
				equ->value = rz_str_dup(value);
				return true;
			}
		}
	} else {
		code->equs = rz_list_newf((RzListFree)rz_asm_equ_item_free);
	}
	rz_list_append(code->equs, __asm_equ_new(key, value));
	return true;
}

static bool is_word_char(char c) {
	return isalnum((ut8)c) || c == '_';
}

/**
 * \brief Replace \p key in \p str, except for the places where it is a part of a longer name or number
 */
static char *replace_name(RZ_OWN char *str, const char *key, const char *value) {
	const size_t key_len = strlen(key);
	if (!key_len) {
		return str;
	}
	const size_t value_len = strlen(value);
	size_t from = 0;
	char *at;
	while ((at = strstr(str + from, key))) {
		const size_t pos = at - str;
		const char *behind = at + key_len;
		if ((pos && is_word_char(at[-1]) && is_word_char(*key)) || (is_word_char(*behind) && is_word_char(behind[-1]))) {
			from = pos + 1;
			continue;
		}
		const size_t behind_size = strlen(behind) + 1;
		if (value_len > key_len) {
			char *longer = realloc(str, pos + value_len + behind_size);
			if (!longer) {
				return str;
			}
			str = longer;
		}
		memmove(str + pos + value_len, str + pos + key_len, behind_size);
		memcpy(str + pos, value, value_len);
		from = pos + value_len;
	}
	return str;
}

/**
 * \brief Replace the names of all labels and constants in \p str, which can be allocated again
 */
RZ_API char *rz_asm_code_equ_replace(RzAsmCode *code, char *str) {
	rz_return_val_if_fail(code && str, NULL);
	RzAsmEqu *equ;
	RzListIter *iter;
	rz_list_foreach (code->equs, iter, equ) {
		str = replace_name(str, equ->key, equ->value);
	}
	return str;
}

RZ_API char *rz_asm_code_get_hex(RzAsmCode *acode) {
	rz_return_val_if_fail(acode, NULL);
	char *str = calloc(acode->len + 1, 2);
	if (str) {
		rz_hex_bin2str(acode->bytes, acode->len, str);
	}
	return str;
}