// SPDX-FileCopyrightText: 2021 Billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "rz_util/rz_ebcdic.h"
#include "rz_util/rz_assert.h"
#include "ebcdic_tables.h"

/**
 *  \file ebcdic.c
 * Support charsets:
 * 1. IBM037
 * 2. IBM290
 * 3. EBCDIC-UK
 * 4. EBCDIC-US
 * 5. EBCDIC-ES
 *
 * see:
 *  - https://www.ibm.com/docs/en/zos/2.3.0?topic=sets-coded-character-sorted-by-ccsid
 *  - https://www.compart.com/en/unicode/search?q=EBCDIC#char-sets
 *
 */

static inline bool invalid_ebcdic_decode(RzCodePoint in, RzCodePoint out) {
	// 0x0 is always mapped to the NUL byte in EBCDIC.
	// If the input was *not* 0x0 but the output was 0x0,
	// the decode was invalid.
	return in != 0 && out == 0;
}

/**
 * \name IBM037
 * see https://www.compart.com/en/unicode/charsets/IBM037
 */
/// @{

/**
 * \brief Convert an IBM037 char into an Unicode code point.
 *
 * \param src The IBM037 character to convert.
 * \param dst The pointer to write the code point to.
 * It is always written, even if the conversion is invalid.
 *
 * \return Number of bytes the output char is wide:
 * 1 if the conversion was successful.
 * 0 if the conversion failed.
 */
RZ_API int rz_str_ibm037_to_unicode(const ut8 src, RZ_NONNULL RZ_OUT RzCodePoint *dst) {
	rz_return_val_if_fail(dst, 0);
	*dst = rz_ebcdic_ibm037_to_uni[src];
	return invalid_ebcdic_decode(src, *dst) ? 0 : 1;
}

/**
 * \brief Convert an Unicode code point into an IBM037 char.
 *
 * \param dst The pointer to write the code IBM037 char to.
 * It is always written, even if the conversion is invalid.
 * \param src The Unicode code point to convert.
 *
 * \return Number of bytes the output char is wide:
 * 1 if the conversion was successful.
 * 0 if the conversion failed.
 */
RZ_API int rz_str_ibm037_from_unicode(RZ_NONNULL RZ_OUT ut8 *dst, const RzCodePoint src) {
	rz_return_val_if_fail(dst, 0);
	if (src <= 0xff) {
		*dst = rz_ebcdic_ibm037_from_uni[src];
		return invalid_ebcdic_decode(src, *dst) ? 0 : 1;
	}
	*dst = 0;
	return 0;
}

/**
 * \brief Convert an IBM037 char into an ASCII char.
 *
 * \param src The IBM037 character to convert.
 * \param dst The pointer to write the ASCII char to.
 * It is always written, even if the conversion is invalid.
 *
 * \return Number of bytes the output char is wide:
 * 1 if the conversion was successful.
 * 0 if the conversion failed.
 */
RZ_API int rz_str_ibm037_to_ascii(const ut8 src, RZ_NONNULL RZ_OUT ut8 *dst) {
	rz_return_val_if_fail(dst, 0);
	RzCodePoint c = rz_ebcdic_ibm037_to_uni[src];
	if (c < 0x80) {
		*dst = c;
		return invalid_ebcdic_decode(src, *dst) ? 0 : 1;
	}
	*dst = 0;
	return 0;
}

/**
 * \brief Convert an ASCII char into an IBM037 char.
 *
 * \param dst The pointer to write the decoded char to.
 * It is always written, even if the conversion is invalid.
 * \param src The ASCII character to convert.
 *
 * \return Number of bytes the output char is wide:
 * 1 if the conversion was successful.
 * 0 if the conversion failed.
 */
RZ_API int rz_str_ibm037_from_ascii(RZ_NONNULL RZ_OUT ut8 *dst, const ut8 src) {
	rz_return_val_if_fail(dst, 0);
	*dst = rz_ebcdic_ibm037_from_uni[src];
	return invalid_ebcdic_decode(src, *dst) ? 0 : 1;
}

/// @}

/**
 * \name IBM290
 * see https://www.compart.com/en/unicode/charsets/IBM290
 */

/// @{

/**
 * \brief Convert an IBM290 char into an Unicode code point.
 *
 * \param src The IBM290 character to convert.
 * \param dst The pointer to write the code point to.
 * It is always written, even if the conversion is invalid.
 *
 * \return Number of bytes the output char is wide:
 * 1 if the conversion was successful.
 * 0 if the conversion failed.
 */
RZ_API int rz_str_ibm290_to_unicode(const ut8 src, RZ_NONNULL RZ_OUT RzCodePoint *dst) {
	rz_return_val_if_fail(dst, 0);
	*dst = rz_ebcdic_ibm290_to_uni[src];
	return invalid_ebcdic_decode(src, *dst) ? 0 : 1;
}

/**
 * \brief Convert an Unicode code point into an IBM290 char.
 *
 * \param dst The pointer to write the code IBM290 char to.
 * It is always written, even if the conversion is invalid.
 * \param src The Unicode code point to convert.
 *
 * \return Number of bytes the output char is wide:
 * 1 if the conversion was successful.
 * 0 if the conversion failed.
 */
RZ_API int rz_str_ibm290_from_unicode(RZ_NONNULL RZ_OUT ut8 *dst, const RzCodePoint src) {
	rz_return_val_if_fail(dst, 0);
	if (src <= 0xff) {
		*dst = rz_ebcdic_ibm290_page00[src];
		return invalid_ebcdic_decode(src, *dst) ? 0 : 1;
	} else if (src >= 0x3000 && src <= 0x30ff) {
		*dst = rz_ebcdic_ibm290_page30[src & 0xff];
		return invalid_ebcdic_decode(src, *dst) ? 0 : 1;
	}
	*dst = 0;
	return 0;
}

/**
 * \brief Convert an IBM290 char into an ASCII char.
 *
 * \param src The IBM290 character to convert.
 * \param dst The pointer to write the ASCII char to.
 * It is always written, even if the conversion is invalid.
 *
 * \return Number of bytes the output char is wide:
 * 1 if the conversion was successful.
 * 0 if the conversion failed.
 */
RZ_API int rz_str_ibm290_to_ascii(const ut8 src, RZ_NONNULL RZ_OUT ut8 *dst) {
	rz_return_val_if_fail(dst, 0);
	RzCodePoint c = rz_ebcdic_ibm290_to_uni[src];
	if (c < 0x80) {
		*dst = c;
		return invalid_ebcdic_decode(src, *dst) ? 0 : 1;
	}
	*dst = 0;
	return 0;
}

/**
 * \brief Convert an ASCII char into an IBM290 char.
 *
 * \param dst The pointer to write the decoded char to.
 * It is always written, even if the conversion is invalid.
 * \param src The ASCII character to convert.
 *
 * \return Number of bytes the output char is wide:
 * 1 if the conversion was successful.
 * 0 if the conversion failed.
 */
RZ_API int rz_str_ibm290_from_ascii(RZ_NONNULL RZ_OUT ut8 *dst, const ut8 src) {
	rz_return_val_if_fail(dst, 0);
	*dst = rz_ebcdic_ibm290_page00[src];
	return invalid_ebcdic_decode(src, *dst) ? 0 : 1;
}

/// @}

/**
 * \name EBCDIC-UK
 * see https://www.compart.com/en/unicode/charsets/EBCDIC-UK
 */

/// @{

/**
 * \brief Convert an EBCDIC_UK char into an Unicode code point.
 *
 * \param src The EBCDIC_UK character to convert.
 * \param dst The pointer to write the code point to.
 * It is always written, even if the conversion is invalid.
 *
 * \return Number of bytes the output char is wide:
 * 1 if the conversion was successful.
 * 0 if the conversion failed.
 */
RZ_API int rz_str_ebcdic_uk_to_unicode(const ut8 src, RZ_NONNULL RZ_OUT RzCodePoint *dst) {
	rz_return_val_if_fail(dst, 0);
	*dst = rz_ebcdic_uk_to_uni[src];
	return invalid_ebcdic_decode(src, *dst) ? 0 : 1;
}

/**
 * \brief Convert an Unicode code point into an EBCDIC_UK char.
 *
 * \param dst The pointer to write the code EBCDIC_UK char to.
 * It is always written, even if the conversion is invalid.
 * \param src The Unicode code point to convert.
 *
 * \return Number of bytes the output char is wide:
 * 1 if the conversion was successful.
 * 0 if the conversion failed.
 */
RZ_API int rz_str_ebcdic_uk_from_unicode(RZ_NONNULL RZ_OUT ut8 *dst, const RzCodePoint src) {
	rz_return_val_if_fail(dst, 0);
	if (src <= 0xff) {
		*dst = rz_ebcdic_uk_from_uni[src];
		return invalid_ebcdic_decode(src, *dst) ? 0 : 1;
	}
	*dst = 0;
	return 0;
}

/**
 * \brief Convert an EBCDIC_UK char into an ASCII char.
 *
 * \param src The EBCDIC_UK character to convert.
 * \param dst The pointer to write the ASCII char to.
 * It is always written, even if the conversion is invalid.
 *
 * \return Number of bytes the output char is wide:
 * 1 if the conversion was successful.
 * 0 if the conversion failed.
 */
RZ_API int rz_str_ebcdic_uk_to_ascii(const ut8 src, RZ_NONNULL RZ_OUT ut8 *dst) {
	rz_return_val_if_fail(dst, 0);
	RzCodePoint c = rz_ebcdic_uk_to_uni[src];
	if (c < 0x80) {
		*dst = c;
		return invalid_ebcdic_decode(src, *dst) ? 0 : 1;
	}
	*dst = 0;
	return 0;
}

/**
 * \brief Convert an ASCII char into an EBCDIC_UK char.
 *
 * \param dst The pointer to write the decoded char to.
 * It is always written, even if the conversion is invalid.
 * \param src The ASCII character to convert.
 *
 * \return Number of bytes the output char is wide:
 * 1 if the conversion was successful.
 * 0 if the conversion failed.
 */
RZ_API int rz_str_ebcdic_uk_from_ascii(RZ_NONNULL RZ_OUT ut8 *dst, const ut8 src) {
	rz_return_val_if_fail(dst, 0);
	*dst = rz_ebcdic_uk_from_uni[src];
	return invalid_ebcdic_decode(src, *dst) ? 0 : 1;
}

/// @}

/**
 * \name EBCDIC-US
 * see https://www.compart.com/en/unicode/charsets/EBCDIC-US
 */

/// @{

/**
 * \brief Convert an EBCDIC_US char into an Unicode code point.
 *
 * \param src The EBCDIC_US character to convert.
 * \param dst The pointer to write the code point to.
 * It is always written, even if the conversion is invalid.
 *
 * \return Number of bytes the output char is wide:
 * 1 if the conversion was successful.
 * 0 if the conversion failed.
 */
RZ_API int rz_str_ebcdic_us_to_unicode(const ut8 src, RZ_NONNULL RZ_OUT RzCodePoint *dst) {
	rz_return_val_if_fail(dst, 0);
	*dst = rz_ebcdic_us_to_uni[src];
	return invalid_ebcdic_decode(src, *dst) ? 0 : 1;
}

/**
 * \brief Convert an Unicode code point into an EBCDIC_US char.
 *
 * \param dst The pointer to write the code EBCDIC_US char to.
 * It is always written, even if the conversion is invalid.
 * \param src The Unicode code point to convert.
 *
 * \return Number of bytes the output char is wide:
 * 1 if the conversion was successful.
 * 0 if the conversion failed.
 */
RZ_API int rz_str_ebcdic_us_from_unicode(RZ_NONNULL RZ_OUT ut8 *dst, const RzCodePoint src) {
	rz_return_val_if_fail(dst, 0);
	if (src <= 0xff) {
		*dst = rz_ebcdic_us_from_uni[src];
		return invalid_ebcdic_decode(src, *dst) ? 0 : 1;
	}
	*dst = 0;
	return 0;
}

/**
 * \brief Convert an EBCDIC_US char into an ASCII char.
 *
 * \param src The EBCDIC_US character to convert.
 * \param dst The pointer to write the ASCII char to.
 * It is always written, even if the conversion is invalid.
 *
 * \return Number of bytes the output char is wide:
 * 1 if the conversion was successful.
 * 0 if the conversion failed.
 */
RZ_API int rz_str_ebcdic_us_to_ascii(const ut8 src, RZ_NONNULL RZ_OUT ut8 *dst) {
	rz_return_val_if_fail(dst, 0);
	RzCodePoint c = rz_ebcdic_us_to_uni[src];
	if (c < 0x80) {
		*dst = c;
		return invalid_ebcdic_decode(src, *dst) ? 0 : 1;
	}
	*dst = 0;
	return 0;
}

/**
 * \brief Convert an ASCII char into an EBCDIC_US char.
 *
 * \param dst The pointer to write the decoded char to.
 * It is always written, even if the conversion is invalid.
 * \param src The ASCII character to convert.
 *
 * \return Number of bytes the output char is wide:
 * 1 if the conversion was successful.
 * 0 if the conversion failed.
 */
RZ_API int rz_str_ebcdic_us_from_ascii(RZ_NONNULL RZ_OUT ut8 *dst, const ut8 src) {
	rz_return_val_if_fail(dst, 0);
	*dst = rz_ebcdic_us_from_uni[src];
	return invalid_ebcdic_decode(src, *dst) ? 0 : 1;
}

/// @}

/**
 * \name EBCDIC-ES
 * see https://www.compart.com/en/unicode/charsets/EBCDIC-ES
 */
/// @{
//

/**
 * \brief Convert an EBCDIC_ES char into an Unicode code point.
 *
 * \param src The EBCDIC_ES character to convert.
 * \param dst The pointer to write the code point to.
 * It is always written, even if the conversion is invalid.
 *
 * \return Number of bytes the output char is wide:
 * 1 if the conversion was successful.
 * 0 if the conversion failed.
 */
RZ_API int rz_str_ebcdic_es_to_unicode(const ut8 src, RZ_NONNULL RZ_OUT RzCodePoint *dst) {
	rz_return_val_if_fail(dst, 0);
	*dst = rz_ebcdic_es_to_uni[src];
	return invalid_ebcdic_decode(src, *dst) ? 0 : 1;
}

/**
 * \brief Convert an Unicode code point into an EBCDIC_ES char.
 *
 * \param dst The pointer to write the code EBCDIC_ES char to.
 * It is always written, even if the conversion is invalid.
 * \param src The Unicode code point to convert.
 *
 * \return Number of bytes the output char is wide:
 * 1 if the conversion was successful.
 * 0 if the conversion failed.
 */
RZ_API int rz_str_ebcdic_es_from_unicode(RZ_NONNULL RZ_OUT ut8 *dst, const RzCodePoint src) {
	rz_return_val_if_fail(dst, 0);
	if (src <= 0xff) {
		*dst = rz_ebcdic_es_page00[src];
		return invalid_ebcdic_decode(src, *dst) ? 0 : 1;
	} else if (src >= 0x2000 && src <= 0x20ff) {
		*dst = rz_ebcdic_es_page20[src & 0xff];
		return invalid_ebcdic_decode(src, *dst) ? 0 : 1;
	}
	*dst = 0;
	return 0;
}

/**
 * \brief Convert an EBCDIC_ES char into an ASCII char.
 *
 * \param src The EBCDIC_ES character to convert.
 * \param dst The pointer to write the ASCII char to.
 * It is always written, even if the conversion is invalid.
 *
 * \return Number of bytes the output char is wide:
 * 1 if the conversion was successful.
 * 0 if the conversion failed.
 */
RZ_API int rz_str_ebcdic_es_to_ascii(const ut8 src, RZ_NONNULL RZ_OUT ut8 *dst) {
	rz_return_val_if_fail(dst, 0);
	RzCodePoint c = rz_ebcdic_es_to_uni[src];
	if (c < 0x80) {
		*dst = c;
		return invalid_ebcdic_decode(src, *dst) ? 0 : 1;
	}
	*dst = 0;
	return 0;
}

/**
 * \brief Convert an ASCII char into an EBCDIC_ES char.
 *
 * \param dst The pointer to write the decoded char to.
 * It is always written, even if the conversion is invalid.
 * \param src The ASCII character to convert.
 *
 * \return Number of bytes the output char is wide:
 * 1 if the conversion was successful.
 * 0 if the conversion failed.
 */
RZ_API int rz_str_ebcdic_es_from_ascii(RZ_NONNULL RZ_OUT ut8 *dst, const ut8 src) {
	rz_return_val_if_fail(dst, 0);
	*dst = rz_ebcdic_es_page00[src];
	return invalid_ebcdic_decode(src, *dst) ? 0 : 1;
}

/**
 * \brief Check if \p code_point is a supported EBCDIC character.
 *
 * \return True, if the \p code_point is a supported EBCDIC character. False otherwise.
 */
RZ_API bool rz_str_ebcdic_valid_code_point(const RzCodePoint code_point) {
	if (code_point == 0) {
		// ASCII NUL byte is the same.
		return true;
	}

	ut8 dst = 0;
	rz_str_ibm037_from_unicode(&dst, code_point);
	if (dst != 0) {
		return true;
	}
	rz_str_ebcdic_us_from_unicode(&dst, code_point);
	if (dst != 0) {
		return true;
	}
	rz_str_ebcdic_uk_from_unicode(&dst, code_point);
	if (dst != 0) {
		return true;
	}
	rz_str_ibm290_from_unicode(&dst, code_point);
	if (dst != 0) {
		return true;
	}
	rz_str_ebcdic_es_from_unicode(&dst, code_point);
	if (dst != 0) {
		return true;
	}
	return false;
}

/// @}
