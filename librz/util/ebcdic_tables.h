// SPDX-FileCopyrightText: 2021 Billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_EBCDIC_TABLES_H
#define RZ_EBCDIC_TABLES_H

#include <rz_types.h>
#include <rz_util/rz_unicode.h>

/**
 * Shared by the C and the Odin version of the EBCDIC module. An entry is 0 if the character
 * is not mapped. The tables from Unicode are indexed by the low byte of the code point,
 * the ones named `page` are for the code points which have that value as high byte.
 */
extern RZ_IPI const RzCodePoint rz_ebcdic_ibm037_to_uni[256];
extern RZ_IPI const ut8 rz_ebcdic_ibm037_from_uni[256];
extern RZ_IPI const RzCodePoint rz_ebcdic_ibm290_to_uni[256];
extern RZ_IPI const ut8 rz_ebcdic_ibm290_page00[256];
extern RZ_IPI const ut8 rz_ebcdic_ibm290_page30[256];
extern RZ_IPI const RzCodePoint rz_ebcdic_uk_to_uni[256];
extern RZ_IPI const ut8 rz_ebcdic_uk_from_uni[256];
extern RZ_IPI const RzCodePoint rz_ebcdic_us_to_uni[256];
extern RZ_IPI const ut8 rz_ebcdic_us_from_uni[256];
extern RZ_IPI const RzCodePoint rz_ebcdic_es_to_uni[256];
extern RZ_IPI const ut8 rz_ebcdic_es_page00[256];
extern RZ_IPI const ut8 rz_ebcdic_es_page20[256];

#endif // RZ_EBCDIC_TABLES_H
