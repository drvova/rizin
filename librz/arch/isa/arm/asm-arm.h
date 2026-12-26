// SPDX-FileCopyrightText: 2014 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef _INCLUDE_ARMASS_H_
#define _INCLUDE_ARMASS_H_

#include <rz_types_base.h>

RZ_IPI ut32 armass_assemble(const char *str, ut64 off, int thumb);
RZ_IPI bool arm64ass(const char *str, ut64 addr, ut32 *op);

#endif
