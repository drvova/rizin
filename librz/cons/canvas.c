// SPDX-FileCopyrightText: 2013-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <math.h>
#include <rz_cons.h>
#include <rz_util/rz_assert.h>
#include "i/private.h"

#define W(y)    rz_cons_canvas_write(c, y)
#define G(x, y) rz_cons_canvas_gotoxy(c, x, y)

// Size of the longest string which rz_cons_get_rune() returns
#define RUNE_MAX_SZ 3

static inline bool __isAnsiSequence(const char *s) {
	return s && s[0] == 033 && s[1] == '[';
}

static int __getAnsiPiece(const char *p, char *chr) {
	const char *q = p;
	if (!p) {
		return 0;
	}
	while (p && *p && *p != '\n' && !__isAnsiSequence(p)) {
		p++;
	}
	if (chr) {
		*chr = *p;
	}
	return p - q;
}

static const char *__attributeAt(RzConsCanvas *c, int loc) {
	if (!c->color) {
		return NULL;
	}
	return ht_up_find(c->attrs, loc, NULL);
}

static void __stampAttribute(RzConsCanvas *c, int loc, int length) {
	if (!c->color) {
		return;
	}
	int i;
	ht_up_update(c->attrs, loc, (void *)c->attr);
	for (i = 1; i < length; i++) {
		ht_up_delete(c->attrs, loc + i);
	}
}

/* check for ANSI sequences and use them as attr */
static const char *set_attr(RzConsCanvas *c, const char *s) {
	if (!c || !s) {
		return NULL;
	}
	const char *p = s;

	while (__isAnsiSequence(p)) {
		p += 2;
		while (*p && *p != 'J' && *p != 'm' && *p != 'H') {
			p++;
		}
		if (*p) {
			p++;
		}
	}

	const int slen = p - s;
	if (slen > 0) {
		RzStrBuf tmp;
		rz_strbuf_init(&tmp);
		rz_strbuf_append_n(&tmp, s, slen);
		c->attr = rz_str_constpool_get(&c->constpool, rz_strbuf_get(&tmp));
		rz_strbuf_fini(&tmp);
	}
	return p;
}

static inline bool is_continuation(char ch) {
	return (ch & 0xc0) == 0x80;
}

// Number of columns of the character at s, which has left bytes including the
// rest of the line. A malformed character takes one column.
static inline int character_columns(const char *s, int left) {
	// Lead bytes below 0xe1 start characters before U+1100, which are narrow.
	return (ut8)*s >= 0xe1 && rz_str_char_fullwidth(s, left - 1) ? 2 : 1;
}

// Check if s begins with 8 bytes which are characters of one column each: no
// continuation bytes and no lead bytes of longer characters.
static inline bool has_narrow_block(const char *s, int len) {
	ut64 block;
	if (len < (int)sizeof(block)) {
		return false;
	}
	memcpy(&block, s, sizeof(block));
	return !(block & (~(block << 1) | block << 2) & 0x8080808080808080ULL);
}

/**
 * \brief Finds the end of the characters which start in the first columns
 *
 * \param s Text of one line
 * \param len Length of \p s in bytes
 * \param columns Number of columns to skip. It is reduced by the columns of the skipped
 *                characters: more than 0 are left if the text is too short, and -1 if
 *                the last character is a fullwidth one that starts in the last column.
 * \return Offset in bytes
 */
static int skip_columns(const char *s, int len, int *columns) {
	int i = 0;
	while (i < len && is_continuation(s[i])) {
		i++;
	}
	while (i < len && *columns > 0) {
		if (*columns >= 8 && has_narrow_block(s + i, len - i)) {
			*columns -= 8;
			i += 8;
		} else {
			*columns -= character_columns(s + i, len - i);
			i++;
		}
		while (i < len && is_continuation(s[i])) {
			i++;
		}
	}
	return i;
}

/**
 * \brief Measures the beginning of a text that fits into a number of columns
 *
 * \param s Text of one line
 * \param len Length of \p s in bytes
 * \param max Number of available columns
 * \param columns Is set to the used number of columns
 * \return Length in bytes, which includes only complete characters
 */
static int fit_columns(const char *s, int len, int max, int *columns) {
	int i, used = 0;
	for (i = 0; i < len; i++) {
		if (is_continuation(s[i])) {
			continue;
		}
		int width = character_columns(s + i, len - i);
		if (used + width > max) {
			break;
		}
		used += width;
	}
	*columns = used;
	return i;
}

// Replace size bytes at offset in the line y with s.
static bool replace_bytes(RzConsCanvas *c, int y, int offset, int size, const char *s, int len) {
	int blen = c->blen[y] - size + len;
	if (blen > c->bsize[y]) {
		int bsize = RZ_MAX(c->bsize[y] * 1.5, blen);
		char *line = realloc(c->b[y], bsize);
		if (!line) {
			return false;
		}
		c->b[y] = line;
		c->bsize[y] = bsize;
	}
	char *start = c->b[y] + offset;
	if (len != size) {
		memmove(start + len, start + size, c->blen[y] - offset - size);
	}
	memcpy(start, s, len);
	c->blen[y] = blen;
	return true;
}

/**
 * \brief Finds the byte at a column of the line y
 *
 * If the column is the second half of a fullwidth character, spaces replace that character.
 * \return Offset in bytes, or -1 if there is not enough memory
 */
static int seek_column(RzConsCanvas *c, int y, int from, int columns) {
	// The characters of a line always take at least as many columns as the canvas has, and only those with
	// several bytes have more bytes than columns. So without them, each byte is one column.
	if (c->blen[y] == c->w) {
		return RZ_MIN(from + columns, c->w);
	}
	int offset = from + skip_columns(c->b[y] + from, c->blen[y] - from, &columns);
	if (columns >= 0) {
		return offset;
	}
	int start = offset - 1;
	while (is_continuation(c->b[y][start])) {
		start--;
	}
	return replace_bytes(c, y, start, offset - start, "  ", 2) ? start + 1 : -1;
}

RZ_API void rz_cons_canvas_free(RzConsCanvas *c) {
	if (!c) {
		return;
	}
	if (c->b) {
		for (int y = 0; y < c->h; y++) {
			free(c->b[y]);
		}
		free(c->b);
	}
	free(c->bsize);
	free(c->blen);
	ht_up_free(c->attrs);
	rz_str_constpool_fini(&c->constpool);
	free(c);
}

static bool attribute_delete_cb(void *user, const ut64 key, const void *value) {
	HtUP *ht = (HtUP *)user;
	ht_up_delete(ht, key);
	return true;
}

RZ_API void rz_cons_canvas_clear(RzConsCanvas *c) {
	rz_return_if_fail(c && c->b);
	for (size_t y = 0; y < c->h; y++) {
		memset(c->b[y], '\n', c->bsize[y]);
		// Multibyte characters may have made the line longer.
		c->blen[y] = c->w;
	}

	ht_up_foreach(c->attrs, attribute_delete_cb, c->attrs);
}

RZ_API bool rz_cons_canvas_gotoxy(RzConsCanvas *c, int x, int y) {
	bool ret = true;
	if (!c) {
		return 0;
	}
	y += c->sy;
	x += c->sx;

	if (y > c->h * 2) {
		return false;
	}
	if (y >= c->h) {
		y = c->h - 1;
		ret = false;
	}
	if (y < 0) {
		y = 0;
		ret = false;
	}
	if (x < 0) {
		// c->x = 0;
		ret = false;
	}
	if (x > c->blen[y] * 2) {
		return false;
	}
	if (x >= c->blen[y]) {
		c->x = c->blen[y];
		ret = false;
	}
	if (x < c->blen[y] && x >= 0) {
		c->x = x;
	}
	if (y < c->h) {
		c->y = y;
	}
	return ret;
}

RZ_API RzConsCanvas *rz_cons_canvas_new(int w, int h, RZ_NONNULL RZ_BORROW RzCons *cons) {
	if (w < 1 || h < 1) {
		return NULL;
	}
	RzConsCanvas *c = RZ_NEW0(RzConsCanvas);
	if (!c) {
		return NULL;
	}
	c->cons = cons;
	c->bsize = NULL;
	c->blen = NULL;
	int i = 0;
	c->color = 0;
	c->sx = 0;
	c->sy = 0;
	c->b = RZ_NEWS(char *, h);
	if (!c->b) {
		goto beach;
	}
	c->blen = RZ_NEWS(int, h);
	if (!c->blen) {
		goto beach;
	}
	c->bsize = RZ_NEWS(int, h);
	if (!c->bsize) {
		goto beach;
	}
	for (i = 0; i < h; i++) {
		c->b[i] = malloc(w + 1);
		c->blen[i] = w;
		c->bsize[i] = w + 1;
		if (!c->b[i]) {
			goto beach;
		}
	}
	c->w = w;
	c->h = h;
	c->x = c->y = 0;
	if (!rz_str_constpool_init(&c->constpool)) {
		goto beach;
	}
	c->attrs = ht_up_new((HtUPDupValue)rz_str_dup, free);
	if (!c->attrs) {
		goto beach;
	}
	c->attr = Color_RESET;
	rz_cons_canvas_clear(c);
	return c;
beach:
	rz_str_constpool_fini(&c->constpool);
	int j;
	for (j = 0; j < i; j++) {
		free(c->b[j]);
	}
	free(c->bsize);
	free(c->blen);
	free(c->b);
	free(c);
	return NULL;
}

RZ_API void rz_cons_canvas_write(RzConsCanvas *c, const char *s) {
	if (!c || !s || !*s || !RZ_BETWEEN(0, c->y, c->h - 1) || !RZ_BETWEEN(0, c->x, c->w - 1)) {
		return;
	}

	const int orig_x = c->x;
	// The current column, and the byte at this column.
	int column = orig_x, offset = seek_column(c, c->y, 0, orig_x);

	/* split the string into pieces of non-ANSI chars and print them normally,
	** using the ANSI chars to set the attr of the canvas */
	rz_interrupt_break_push(c->cons->intr, NULL, NULL);
	do {
		const char *s_part = set_attr(c, s);
		char ch = 0;
		int piece_len = __getAnsiPiece(s_part, &ch);
		if (offset < 0 || (piece_len == 0 && ch == '\0' && s_part == s)) {
			break;
		}

		int columns;
		const int room = c->w - column;
		int slen = fit_columns(s_part, piece_len, room, &columns);
		// The first half of a fullwidth character in the last column becomes a space.
		const bool is_split = slen < piece_len && columns < room;
		if (slen > 0 || is_split) {
			int end = seek_column(c, c->y, offset, is_split ? room : columns);
			if (end < 0 || !replace_bytes(c, c->y, offset, end - offset, s_part, slen)) {
				break;
			}
			offset += slen;
		}
		if (is_split) {
			if (!replace_bytes(c, c->y, offset, 0, " ", 1)) {
				break;
			}
			offset++;
			columns = room;
		}

		int attr_len = slen <= 0 && s_part != s ? 1 : columns;
		if (attr_len > 0 && column < c->w) {
			__stampAttribute(c, c->y * c->w + column, attr_len);
		}
		column += columns;

		s = s_part + piece_len;
		if (ch == '\n') {
			c->attr = Color_RESET;
			// The text behind the written one, which may be the next line, keeps its attribute.
			int loc = c->y * c->w + column;
			if ((!columns && column < c->w) || !__attributeAt(c, loc)) {
				__stampAttribute(c, loc, 0);
			}
			c->y++;
			s++;
			if (*s == '\0' || c->y >= c->h) {
				break;
			}
			column = orig_x;
			offset = seek_column(c, c->y, 0, orig_x);
		}
	} while (*s && !rz_interrupt_is_breaked(c->cons->intr));
	rz_interrupt_break_pop(c->cons->intr);
	c->x = orig_x;
}

RZ_API RZ_OWN char *rz_cons_canvas_to_string(RzConsCanvas *c) {
	rz_return_val_if_fail(c, NULL);

	// Each byte of a line needs up to RUNE_MAX_SZ bytes. The space for attributes, whose
	// length is not limited, is added on demand.
	size_t cells = 0;
	for (int y = 0; y < c->h; y++) {
		cells += c->blen[y] + 1;
	}
	size_t attr_room = cells;
	size_t size = cells * RUNE_MAX_SZ + attr_room + 1;
	char *o = malloc(size);
	if (!o) {
		return NULL;
	}

	size_t olen = 0;
	for (int y = 0; y < c->h; y++) {
		if (y > 0) {
			o[olen++] = '\n';
		}
		const char *line = c->b[y];
		const int blen = c->blen[y];
		int attr_x = 0;
		for (int x = 0; x < blen; x++) {
			if (!is_continuation(line[x])) {
				const char *atr = __attributeAt(c, y * c->w + attr_x);
				if (atr) {
					size_t len = strlen(atr);
					if (len > attr_room) {
						size_t extra = RZ_MAX(size, len);
						char *grown = realloc(o, size + extra);
						if (!grown) {
							free(o);
							return NULL;
						}
						o = grown;
						size += extra;
						attr_room += extra;
					}
					memcpy(o + olen, atr, len);
					olen += len;
					attr_room -= len;
				}
				attr_x += character_columns(line + x, blen - x);
			}
			if (!line[x] || line[x] == '\n') {
				o[olen++] = ' ';
				continue;
			}
			// The codes of the runes are also lead bytes of UTF-8 characters.
			bool is_lead = x + 1 < blen && is_continuation(line[x + 1]);
			const char *rune = is_lead ? NULL : rz_cons_get_rune((ut8)line[x]);
			if (rune) {
				size_t rune_len = strlen(rune);
				memcpy(o + olen, rune, rune_len);
				olen += rune_len;
			} else {
				o[olen++] = line[x];
			}
		}
		while (olen > 0 && o[olen - 1] == ' ') {
			olen--;
		}
	}
	o[olen] = '\0';
	return o;
}

RZ_API void rz_cons_canvas_print_region(RZ_NONNULL RZ_BORROW RzCons *cons, RzConsCanvas *c) {
	rz_return_if_fail(cons && c);
	char *o = rz_cons_canvas_to_string(c);
	if (RZ_STR_ISEMPTY(o)) {
		free(o);
		return;
	}
	rz_str_trim_tail(o);
	if (RZ_STR_ISNOTEMPTY(o)) {
		rz_cons_strcat(cons, o);
	}
	free(o);
}

RZ_API void rz_cons_canvas_print(RZ_NONNULL RZ_BORROW RzCons *cons, RzConsCanvas *c) {
	rz_return_if_fail(cons && c);
	char *o = rz_cons_canvas_to_string(c);
	if (!o) {
		return;
	}
	rz_cons_strcat(cons, o);
	free(o);
}

RZ_API int rz_cons_canvas_resize(RzConsCanvas *c, int w, int h) {
	if (!c || w < 0 || h <= 0) {
		return false;
	}
	// If new height is smaller than the old one - free unnecessary lines
	if (h < c->h) {
		for (size_t i = h; i < c->h; i++) {
			free(c->b[i]);
			c->b[i] = NULL;
		}
	}
	int *newblen = realloc(c->blen, sizeof(int) * h);
	if (!newblen) {
		rz_cons_canvas_free(c);
		return false;
	}
	c->blen = newblen;
	int *newbsize = realloc(c->bsize, sizeof(int) * h);
	if (!newbsize) {
		rz_cons_canvas_free(c);
		return false;
	}
	c->bsize = newbsize;
	char **newb = realloc(c->b, sizeof(char *) * h);
	if (!newb) {
		rz_cons_canvas_free(c);
		return false;
	}
	c->b = newb;
	char *newline = NULL;
	for (size_t i = 0; i < h; i++) {
		if (i < c->h) {
			newline = realloc(c->b[i], sizeof(char) * (w + 1));
		} else {
			newline = RZ_NEWS(char, w + 1);
		}
		c->blen[i] = w;
		c->bsize[i] = w + 1;
		c->b[i] = newline;
		if (!newline) {
			rz_cons_canvas_free(c);
			return false;
		}
	}
	c->w = w;
	c->h = h;
	c->x = 0;
	c->y = 0;
	rz_cons_canvas_clear(c);
	return true;
}

RZ_API void rz_cons_canvas_box(RzConsCanvas *c, int x, int y, int w, int h, const char *color) {
	rz_return_if_fail(c && w && h);
	if (w < 0) {
		return;
	}

	if (color) {
		c->attr = color;
	}
	if (!c->color) {
		c->attr = Color_RESET;
	}
	char *row = malloc(w + 1);
	if (!row) {
		return;
	}

	bool use_utf8 = c->cons->use_utf8;
	bool use_utf8_curvy = c->cons->use_utf8_curvy;
	const char *hline = use_utf8 ? RUNECODESTR_LINE_HORIZ : "-";
	const char *vtmp = use_utf8 ? RUNECODESTR_LINE_VERT : "|";
	const char *tl_corner = use_utf8 ? (use_utf8_curvy ? RUNECODESTR_CURVE_CORNER_TL : RUNECODESTR_CORNER_TL) : ".";
	const char *tr_corner = use_utf8 ? (use_utf8_curvy ? RUNECODESTR_CURVE_CORNER_TR : RUNECODESTR_CORNER_TR) : ".";
	const char *bl_corner = use_utf8 ? (use_utf8_curvy ? RUNECODESTR_CURVE_CORNER_BL : RUNECODESTR_CORNER_BL) : "`";
	const char *br_corner = use_utf8 ? (use_utf8_curvy ? RUNECODESTR_CURVE_CORNER_BR : RUNECODESTR_CORNER_BR) : "'";
	int i, x_mod;
	int roundcorners = 0;
	char *row_ptr;

	RzStrBuf *vline = rz_strbuf_new(NULL);
	rz_strbuf_appendf(vline, Color_RESET "%s%s", color ? color : "", vtmp);

	row[0] = roundcorners ? '.' : tl_corner[0];
	if (w > 2) {
		memset(row + 1, hline[0], w - 2);
	}
	if (w > 1) {
		row[w - 1] = roundcorners ? '.' : tr_corner[0];
	}
	row[w] = 0;

	row_ptr = row;
	x_mod = x;
	if (x < -c->sx) {
		x_mod = RZ_MIN(-c->sx, x_mod + w);
		row_ptr += x_mod - x;
	}
	if (G(x_mod, y)) {
		W(row_ptr);
	}
	if (G(x_mod, y + h - 1)) {
		row[0] = roundcorners ? '\'' : bl_corner[0];
		row[w - 1] = roundcorners ? '\'' : br_corner[0];
		W(row_ptr);
	}
	for (i = 1; i < h - 1; i++) {
		if (G(x, y + i)) {
			W(rz_strbuf_get(vline));
		}
		if (G(x + w - 1, y + i)) {
			W(rz_strbuf_get(vline));
		}
	}
	free(row);
	rz_strbuf_free(vline);
	if (color) {
		c->attr = Color_RESET;
	}
}

RZ_API void rz_cons_canvas_fill(RzConsCanvas *c, int x, int y, int w, int h, char ch) {
	int i;
	if (w < 0) {
		return;
	}
	char *row = malloc(w + 1);
	if (!row) {
		return;
	}
	memset(row, ch, w);
	row[w] = 0;
	for (i = 0; i < h; i++) {
		if (G(x, y + i)) {
			W(row);
		}
	}
	free(row);
}

RZ_API void rz_cons_canvas_line(RZ_NONNULL RZ_BORROW RzCons *cons, RzConsCanvas *c, int x, int y, int x2, int y2, RzCanvasLineStyle *style) {
	rz_return_if_fail(cons && c);
	if (c->linemode) {
		rz_cons_canvas_line_square(cons, c, x, y, x2, y2, style);
	} else {
		rz_cons_canvas_line_diagonal(cons, c, x, y, x2, y2, style);
	}
}
