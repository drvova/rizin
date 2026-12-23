// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_UNICODE_TABLES_H
#define RZ_UNICODE_TABLES_H

#include <rz_types.h>
#include <rz_util/rz_unicode.h>

typedef struct {
	const struct rz_unicode_range_entry_t *entries;
	size_t count;
} UnicodeRanges;

typedef struct {
	const RzUnicodeCaseMapping *entries;
	size_t count;
} UnicodeCaseMappings;

typedef struct {
	const ut64 *words;
	size_t count;
} UnicodeBitmap;

/**
 * \brief Views of the generated tables, all sorted by code point.
 *
 * Only the Odin version of the Unicode module uses it, because it cannot include
 * the generated files as unicode.c does.
 */
typedef struct {
	UnicodeRanges surrogates;
	UnicodeRanges controls;
	UnicodeRanges private_use;
	UnicodeRanges formats;
	UnicodeBitmap undefined_bitmap; ///< One bit for each of the first code points.
	UnicodeRanges undefined; ///< Undefined code points which the bitmap does not cover.
	UnicodeCaseMappings lowercase;
	UnicodeCaseMappings uppercase;
} UnicodeTables;

extern RZ_IPI const UnicodeTables rz_unicode_tables;

#endif // RZ_UNICODE_TABLES_H
