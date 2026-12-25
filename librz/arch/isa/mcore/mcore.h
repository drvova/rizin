// SPDX-FileCopyrightText: 2018-2020 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef MCORE_H
#define MCORE_H

#include <stdint.h>
#include <rz_types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ARGS_SIZE 5

#define MCORE_CPU_DFLT 0
#define MCORE_CPU_510E 1
#define MCORE_CPU_610E 2
#define MCORE_CPU_620  3

#define TYPE_NONE   0
#define TYPE_REG    1 // Register
#define TYPE_IMM    2 // Immediate
#define TYPE_OIMM   3 // Immediate which is encoded as its value minus 1
#define TYPE_JMP    4 // Relative jump
#define TYPE_POOL   5 // Word in the literal pool
#define TYPE_CTRL   6 // Control Registers
#define TYPE_IMM_32 7 // The immediate 32

typedef struct {
	const ut8 *end;
	const ut8 *pos;
	bool big_endian;
} mcore_handle;

typedef struct {
	ut32 value;
	ut16 type;
} mcore_field_t;

typedef struct {
	const char *name;
	mcore_field_t args[ARGS_SIZE];
	ut64 type;
	ut16 n_args;
	ut16 bytes;
	ut16 size;
} mcore_t;

int mcore_init(mcore_handle *handle, const ut8 *buffer, const ut32 size, bool big_endian);
mcore_t *mcore_next(mcore_handle *handle);
void mcore_free(mcore_t *instr);
ut64 mcore_branch_target(ut64 addr, ut32 field);
ut64 mcore_pool_address(ut64 addr, ut32 field);
void mcore_snprint(char *str, int size, ut64 addr, mcore_t *instr);

#ifdef __cplusplus
}
#endif

#endif
