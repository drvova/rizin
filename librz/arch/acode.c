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

static bool is_word(const char *str) {
	if (!*str) {
		return false;
	}
	for (; *str; str++) {
		if (!is_word_char(*str)) {
			return false;
		}
	}
	return true;
}

/**
 * \brief Initialize the index of the names in \p code, which must have none yet
 */
RZ_IPI bool asm_equ_index_init(RZ_OUT AsmEquIndex *index, RZ_BORROW RzAsmCode *code) {
	index->code = code;
	rz_pvector_init(&index->equs, NULL);
	rz_vector_init(&index->others, sizeof(size_t), NULL, NULL);
	index->numbers = ht_su_new(HT_STR_DUP);
	return index->numbers;
}

RZ_IPI void asm_equ_index_fini(AsmEquIndex *index) {
	rz_pvector_fini(&index->equs);
	rz_vector_fini(&index->others);
	ht_su_free(index->numbers);
}

/**
 * \brief Same as rz_asm_code_set_equ(), without a search through all names
 */
RZ_IPI bool asm_equ_index_set(AsmEquIndex *index, const char *key, const char *value) {
	bool found = false;
	const size_t number = ht_su_find(index->numbers, key, &found);
	if (found) {
		RzAsmEqu *equ = rz_pvector_at(&index->equs, number);
		char *copy = rz_str_dup(value);
		if (!copy) {
			return false;
		}
		free(equ->value);
		equ->value = copy;
		return true;
	}
	if (!index->code->equs && !(index->code->equs = rz_list_newf((RzListFree)rz_asm_equ_item_free))) {
		return false;
	}
	RzAsmEqu *equ = __asm_equ_new(key, value);
	if (!equ || !equ->key || !equ->value || !rz_list_append(index->code->equs, equ)) {
		rz_asm_equ_item_free(equ);
		return false;
	}
	size_t new_number = rz_pvector_len(&index->equs);
	return rz_pvector_push(&index->equs, equ) &&
		(is_word(key) || rz_vector_push(&index->others, &new_number)) &&
		ht_su_insert(index->numbers, key, new_number);
}

/**
 * \brief Get the number of the first name in \p str which is not below \p from, or SIZE_MAX
 */
static size_t first_name(const AsmEquIndex *index, char *str, size_t from) {
	size_t first = SIZE_MAX;
	for (char *word = str; *word;) {
		if (!is_word_char(*word)) {
			word++;
			continue;
		}
		char *end = word;
		while (is_word_char(*end)) {
			end++;
		}
		const char behind = *end;
		*end = '\0';
		bool found = false;
		const size_t number = ht_su_find(index->numbers, word, &found);
		*end = behind;
		if (found && number >= from && number < first) {
			first = number;
		}
		word = end;
	}
	size_t *other;
	rz_vector_foreach (&index->others, other) {
		if (*other >= first) {
			break;
		}
		const RzAsmEqu *equ = rz_pvector_at(&index->equs, *other);
		if (*other >= from && strstr(str, equ->key)) {
			return *other;
		}
	}
	return first;
}

/**
 * \brief Same as rz_asm_code_equ_replace(), but only visits the names which are in \p str
 */
RZ_IPI char *asm_equ_index_replace(const AsmEquIndex *index, RZ_OWN char *str) {
	size_t number = 0;
	while ((number = first_name(index, str, number)) != SIZE_MAX) {
		const RzAsmEqu *equ = rz_pvector_at(&index->equs, number);
		str = replace_name(str, equ->key, equ->value);
		number++;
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
