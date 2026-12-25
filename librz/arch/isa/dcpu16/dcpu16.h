// SPDX-FileCopyrightText: 2012 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef _INCLUDE_DCPU16_H_
#define _INCLUDE_DCPU16_H_

#include <rz_types.h>

// An instruction has one word and up to two operands of a word each
#define DCPU16_MAX_SIZE 6

int dcpu16_disasm(char *out, size_t size_out, const ut8 *buf, int len);
int dcpu16_assemble(ut8 out[DCPU16_MAX_SIZE], const char *unoline);

#endif
