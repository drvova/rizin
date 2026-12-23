// SPDX-FileCopyrightText: 2026 Ehab-24 <ehabs1775@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <wctype.h>
#include "i/private.h"

/**
 * \brief Decode the character at the byte \p offset of \p buffer.
 *
 * \param cp Set to the code point, or to RZ_UNICODE_LAST_CODE_POINT + 1 for an invalid byte.
 *
 * \return The size in bytes, 1 for an invalid byte.
 */
static size_t emacs_mode_decode(RZ_NONNULL const RzLineBuffer *buffer, size_t offset, RZ_NONNULL RZ_OUT RzCodePoint *cp) {
	const size_t len = rz_utf8_decode((const ut8 *)buffer->data + offset, buffer->length - offset, cp, false);
	if (!len) {
		*cp = RZ_UNICODE_LAST_CODE_POINT + 1;
		return 1;
	}
	return len;
}

/**
 * \brief Find the offset of the first character at or behind \p offset which is part of a word, or not part of one.
 *
 * \param in_word Whether to look for a character of a word.
 *
 * \return Offset in bytes. The length of \p buffer if there is no such character.
 */
static size_t emacs_mode_find(RZ_NONNULL const RzLineBuffer *buffer, size_t offset, bool in_word) {
	while (offset < buffer->length) {
		RzCodePoint cp;
		const size_t len = emacs_mode_decode(buffer, offset, &cp);
		if (!!iswalnum((wint_t)cp) == in_word) {
			break;
		}
		offset += len;
	}
	return offset;
}

static void emacs_mode_append_mapping(RZ_NONNULL RzStrBuf *out, RZ_NONNULL const RzUnicodeCaseMapping *um) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(um->val) && um->val[i]; ++i) {
		ut8 encoded[4];
		const size_t len = rz_utf8_encode(encoded, um->val[i]);
		rz_strbuf_append_n(out, (const char *)encoded, len);
	}
}

/**
 * \brief Append the word between the offsets \p start and \p end of \p buffer to \p out after applying \p op.
 */
static void emacs_mode_append_word(RzEmacsModeModifyOp op, RZ_NONNULL RzStrBuf *out, RZ_NONNULL const RzLineBuffer *buffer, size_t start, size_t end) {
	bool to_capitalize = op == EMACS_MODIFY_CAPITALIZE;
	while (start < end) {
		RzCodePoint cp;
		const size_t len = emacs_mode_decode(buffer, start, &cp);
		RzUnicodeCaseMapping um;
		if (to_capitalize) {
			// everything before the first letter is kept
			const bool is_letter = iswalpha((wint_t)cp);
			um = is_letter ? rz_unicode_code_point_find_upper(cp) : rz_unicode_case_mapping_default(cp);
			to_capitalize = !is_letter;
		} else if (op == EMACS_MODIFY_TOUPPER) {
			um = rz_unicode_code_point_find_upper(cp);
		} else {
			um = rz_unicode_code_point_find_lower(cp);
		}
		if (rz_unicode_case_mapping_is_empty(&um)) {
			rz_strbuf_append_n(out, buffer->data + start, len);
		} else {
			emacs_mode_append_mapping(out, &um);
		}
		start += len;
	}
}

/**
 * \brief Capitalizes/lowercases/uppercases the current or next word(s).
 * Note: Optionally sets the cursor position to the end of the last word.
 *
 * The length of the text can change, because some characters have a longer or
 * shorter form in the other case. All words are changed as one action for undo.
 *
 * \param opts The modify options
 * \param line RzLine
 *
 * \return false on failure, for example if the result doesn't fit into the buffer. The text doesn't change then.
 */
RZ_IPI bool rz_emacs_mode_modify(RZ_NONNULL RzEmacsModeModifyOpts *opts, RZ_NONNULL RzLine *line) {
	rz_return_val_if_fail(line && opts, false);
	const RzLineBuffer *buffer = &line->buffer;
	const size_t word_count = opts->word_count_provided ? opts->word_count : 1;
	const size_t start = emacs_mode_find(buffer, buffer->index, true);
	size_t end = start;

	RzStrBuf out;
	rz_strbuf_init(&out);
	for (size_t i = 0; i < word_count; ++i) {
		const size_t word = emacs_mode_find(buffer, end, true);
		if (word >= buffer->length) {
			break;
		}
		rz_strbuf_append_n(&out, buffer->data + end, word - end);
		end = emacs_mode_find(buffer, word, false);
		emacs_mode_append_word(opts->op, &out, buffer, word, end);
	}
	bool ret = true;
	if (end > start) {
		ret = rz_line_replace_text(line, start, end, rz_strbuf_get(&out));
		if (ret && opts->move_cursor) {
			line->buffer.index = start + rz_strbuf_length(&out);
		}
	}
	rz_strbuf_fini(&out);
	return ret;
}

/**
 * \brief Reset \p opts to their default state.
 *
 * \param opts The modify options.
 */
RZ_IPI void rz_emacs_mode_modify_opts_reset(RZ_NONNULL RzEmacsModeModifyOpts *opts) {
	rz_return_if_fail(opts);
	opts->move_cursor = true;
	opts->word_count_provided = false;
	opts->word_count = 0;
}
