// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include "unicode_tables.h"
#include "unicode_tables.inc"
#include "undefined_ranges_bitmap.inc"

RZ_IPI const UnicodeTables rz_unicode_tables = {
	.surrogates = { surrogate_ranges, RZ_ARRAY_SIZE(surrogate_ranges) },
	.controls = { control_ranges, RZ_ARRAY_SIZE(control_ranges) },
	.private_use = { private_ranges, RZ_ARRAY_SIZE(private_ranges) },
	.formats = { format_ranges, RZ_ARRAY_SIZE(format_ranges) },
	.undefined_bitmap = { undefined_ranges_bitmap, RZ_ARRAY_SIZE(undefined_ranges_bitmap) },
	.undefined = {
		undefined_ranges + undefined_ranges_skip_entries,
		RZ_ARRAY_SIZE(undefined_ranges) - undefined_ranges_skip_entries,
	},
	.lowercase = { lowercase_mapping, RZ_ARRAY_SIZE(lowercase_mapping) },
	.uppercase = { uppercase_mapping, RZ_ARRAY_SIZE(uppercase_mapping) },
};
