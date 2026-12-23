// SPDX-FileCopyrightText: 2021 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file il_opcodes_long_double.c
 * The only function which takes a `long double`. Its format depends on the
 * platform and Odin has no counterpart, so both versions of the module use this
 * file: il_opcodes.c includes it, the Odin build compiles it separately. It must
 * only depend on public functions.
 */

#include <rz_il/rz_il_opcodes.h>

RZ_API RZ_OWN RzILOpFloat *rz_il_op_new_float_from_f80(long double f) {
	RzFloat *value = rz_float_new_from_f80(f);
	if (!value) {
		return NULL;
	}
	return rz_il_op_new_float_from_rz_float(value);
}
