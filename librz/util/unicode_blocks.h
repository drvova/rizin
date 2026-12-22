// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_UNICODE_BLOCKS_H
#define RZ_UNICODE_BLOCKS_H

#include <rz_types.h>
#include <rz_util/rz_unicode.h>

#define RZ_UNICODE_BLOCKS_COUNT 346

/**
 * Shared by the C and the Odin version of the UTF-8 module.
 */
extern RZ_IPI const struct rz_unicode_range_name_entry_t rz_unicode_blocks[RZ_UNICODE_BLOCKS_COUNT];
extern RZ_IPI const size_t rz_unicode_blocks_count;

#endif // RZ_UNICODE_BLOCKS_H
