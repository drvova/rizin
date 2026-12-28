// SPDX-FileCopyrightText: 2020 Khairulmizam Samsudin <xource@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_lib.h>
#include <rz_reg.h>
#include <rz_util.h>
#include "minunit.h"

bool test_rz_reg_set_profile_string(void) {
	RzReg *reg;

	reg = rz_reg_new();
	mu_assert_notnull(reg, "rz_reg_new () failed");

	rz_reg_set_profile_string(reg,
		"=PC eip\n"
		"gpr eip .32 0 0");
	const char *name = rz_reg_get_name(reg, RZ_REG_NAME_PC);
	mu_assert_streq(name, "eip", "PC register alias is eip");

	mu_assert_eq(rz_reg_set_profile_string(reg, "gpr eax .32 24 0"),
		true, "define eax register");

	mu_assert_eq(rz_reg_setv(reg, "eax", 1234),
		true, "set eax register value to 1234");

	ut64 value = rz_reg_getv(reg, "eax");
	mu_assert_eq(value, 1234, "get eax register value");

	rz_reg_free(reg);
	mu_end;
}

bool test_rz_reg_set_profile_string_fields(void) {
	RzReg *reg = rz_reg_new();
	mu_assert_notnull(reg, "rz_reg_new () failed");

	mu_assert_true(rz_reg_set_profile_string(reg,
			       "# profile comment line\n"
			       "###\n"
			       "#comment#another\n"
			       " \t  \t \n"
			       "\n"
			       "=PC\tpc\n"
			       "gpr\tpc\t.32\t0\t0\n"
			       "gpr   r0    .32   4    0   # first   register  \n"
			       "gpr\tr1\t.32\t8\t0\t#second register\n"
			       "gpr\tr2\t.32\t20\t0#glued comment\n"
			       "ctr \t csr\t .32 \t12\t0\t# Control status register\n"
			       "flg\tzf\t.1\t16.0\t0\tz\n"
			       "gpr\tr3\t.32\t24\t0\t###\n"
			       "gpr\tr4\t.32\t28\t0\t#comment#another\n"),
		"set profile with comments and flags");
	mu_assert_streq(rz_reg_get_name(reg, RZ_REG_NAME_PC), "pc", "PC alias");

	RzRegItem *item = rz_reg_get(reg, "r0", RZ_REG_TYPE_ANY);
	mu_assert_notnull(item, "r0 exists");
	mu_assert_eq(item->offset, 4 * 8, "r0 offset");
	mu_assert_eq(item->size, 32, "r0 size");
	mu_assert_streq(item->comment, "first   register", "r0 comment is trimmed, inner spaces kept");
	mu_assert_null(item->flags, "r0 has no flags");

	item = rz_reg_get(reg, "r1", RZ_REG_TYPE_ANY);
	mu_assert_notnull(item, "r1 exists");
	mu_assert_streq(item->comment, "second register", "comment without space after #");

	item = rz_reg_get(reg, "r2", RZ_REG_TYPE_ANY);
	mu_assert_notnull(item, "r2 exists");
	mu_assert_eq(item->packed_size, 0, "r2 packed size is not swallowed by a glued comment");
	mu_assert_streq(item->comment, "glued comment", "# directly after a field starts the comment");

	item = rz_reg_get(reg, "csr", RZ_REG_TYPE_ANY);
	mu_assert_notnull(item, "csr exists with mixed spaces and tabs");
	mu_assert_eq(item->offset, 12 * 8, "csr offset");
	mu_assert_streq(item->comment, "Control status register", "csr comment");

	item = rz_reg_get(reg, "zf", RZ_REG_TYPE_ANY);
	mu_assert_notnull(item, "zf exists");
	mu_assert_eq(item->offset, 16 * 8, "zf offset");
	mu_assert_eq(item->size, 1, "zf size");
	mu_assert_streq(item->flags, "z", "zf flags");
	mu_assert_null(item->comment, "zf has no comment");

	item = rz_reg_get(reg, "r3", RZ_REG_TYPE_ANY);
	mu_assert_notnull(item, "r3 exists");
	mu_assert_eq(item->offset, 24 * 8, "r3 offset");
	mu_assert_streq(item->comment, "##", "only the first # starts the comment");

	item = rz_reg_get(reg, "r4", RZ_REG_TYPE_ANY);
	mu_assert_notnull(item, "r4 exists");
	mu_assert_eq(item->offset, 28 * 8, "r4 offset");
	mu_assert_streq(item->comment, "comment#another", "a later # is part of the comment");

	rz_reg_free(reg);
	mu_end;
}

static bool test_rz_reg_profile_comments(void) {
	RzReg *reg = rz_reg_new();
	mu_assert_notnull(reg, "create register profile");
	const char *profile =
		"# profile \"quoted\" C:\\regs\r\n"
		"=PC pc\n"
		" \t# indented # comment \t\r\n"
		"gpr pc .32 0 0 # inline comment\n"
		"# final comment";
	const char *comments =
		"# profile \"quoted\" C:\\regs\n"
		"# indented # comment\n"
		"# final comment\n";
	mu_assert_true(rz_reg_set_profile_string(reg, profile), "parse commented profile");
	mu_assert_streq(reg->reg_profile_cmt, comments, "retain full-line comments");
	RzRegItem *pc = rz_reg_get(reg, "pc", RZ_REG_TYPE_GPR);
	mu_assert_notnull(pc, "parse register after comments");
	mu_assert_streq(pc->comment, "inline comment", "retain per-register comment separately");
	mu_assert_true(rz_reg_set_profile_string(reg, profile), "reuse cached profile");
	mu_assert_streq(reg->reg_profile_cmt, comments, "do not duplicate cached comments");
	mu_assert_true(rz_reg_set_profile_string(reg, "gpr r0 .32 0 0\n"), "replace profile");
	mu_assert_null(reg->reg_profile_cmt, "clear comments on profile replacement");
	mu_assert_true(rz_reg_set_profile_string(reg, "# only a comment"), "comment-only profile");
	mu_assert_streq(reg->reg_profile_cmt, "# only a comment\n", "unterminated comment");
	mu_assert_true(rz_reg_set_profile_string(reg, ""), "empty profile");
	mu_assert_null(reg->reg_profile_cmt, "clear comments on empty profile");
	mu_assert_false(rz_reg_set_profile_string(reg, "# discarded\ninvalid pc .32 0 0\n"),
		"reject invalid register type");
	mu_assert_null(reg->reg_profile_cmt, "discard comments from a failed parse");
	mu_assert_null(reg->reg_profile_str, "do not cache a failed profile");
	mu_assert_true(rz_reg_set_profile_string(reg, profile), "load profile after parse failure");
	mu_assert_streq(reg->reg_profile_cmt, comments, "retain comments after recovery");
	rz_reg_free(reg);
	mu_end;
}

bool test_rz_reg_get_value_gpr(void) {
	RzReg *reg;
	ut64 value;

	reg = rz_reg_new();
	mu_assert_notnull(reg, "rz_reg_new () failed");

	rz_reg_set_profile_string(reg,
		"gpr eax .32 0 0\n\
		gpr	ax	.16	0	0\n\
		gpr	ah	.8	1	0\n\
		gpr	al	.8	0	0\n\
		gpr	ebx	.32	40	0\n\
		gpr	bx	.16	40	0\n\
		gpr	bh	.8	41	0\n\
		gpr	bl	.8	40	0");

	mu_assert_eq(rz_reg_setv(reg, "eax", 0x01234567),
		true, "set eax register value to 0x01234567");

	value = rz_reg_getv(reg, "eax");
	mu_assert_eq(value, 0x01234567, "get eax register value");

	value = rz_reg_getv(reg, "ax");
	mu_assert_eq(value, 0x4567, "get ax register value");

	value = rz_reg_getv(reg, "ah");
	mu_assert_eq(value, 0x45, "get ah register value");

	value = rz_reg_getv(reg, "al");
	mu_assert_eq(value, 0x67, "get al register value");

	mu_assert_eq(rz_reg_setv(reg, "ebx", 0x89ab0000),
		true, "set ebx register value to 0x89ab0000");

	value = rz_reg_getv(reg, "ebx");
	mu_assert_eq(value, 0x89ab0000, "get ebx register value");

	mu_assert_eq(rz_reg_setv(reg, "bh", 0xcd),
		true, "set bh register value to 0xcd");

	mu_assert_eq(rz_reg_setv(reg, "bl", 0xef),
		true, "set bh register value to 0xef");

	value = rz_reg_getv(reg, "bx");
	mu_assert_eq(value, 0xcdef, "get bx register value");

	rz_reg_free(reg);
	mu_end;
}

bool test_rz_reg_get_value_flag(void) {
	RzReg *reg;
	RzRegItem *r;
	ut64 value;

	reg = rz_reg_new();
	mu_assert_notnull(reg, "rz_reg_new () failed");

	rz_reg_set_profile_string(reg,
		"gpr	eflags	.32	0		0	c1p.a.zstido.n.rv\n\
		gpr		flags	.16	0		0\n\
		gpr		cf		.1	.0	0	carry\n\
		gpr		pf		.1	.2	0	parity\n\
		gpr		af		.1	.4	0	adjust\n\
		gpr		zf		.1	.6	0	zero\n\
		gpr		sf		.1	.7	0	sign\n\
		gpr		tf		.1	.8	0	trap\n\
		gpr		if		.1	.9	0	interrupt\n\
		gpr		df		.1	.10	0	direction\n\
		gpr		of		.1	.11	0	overflow");

	r = rz_reg_get(reg, "eflags", RZ_REG_TYPE_FLG);
	rz_reg_set_value(reg, r, 0x00000346);

	value = rz_reg_getv(reg, "cf");
	mu_assert_eq(value, 0, "get cf flag value");

	value = rz_reg_getv(reg, "pf");
	mu_assert_eq(value, 1, "get pf flag value");

	value = rz_reg_getv(reg, "af");
	mu_assert_eq(value, 0, "get af flag value");

	value = rz_reg_getv(reg, "zf");
	mu_assert_eq(value, 1, "get zf flag value");

	value = rz_reg_getv(reg, "sf");
	mu_assert_eq(value, 0, "get sf flag value");

	value = rz_reg_getv(reg, "tf");
	mu_assert_eq(value, 1, "get tf flag value");

	value = rz_reg_getv(reg, "df");
	mu_assert_eq(value, 0, "get df flag value");

	rz_reg_free(reg);
	mu_end;
}

bool test_rz_reg_get(void) {
	RzReg *reg;
	RzRegItem *r;

	reg = rz_reg_new();
	mu_assert_notnull(reg, "rz_reg_new () failed");

	bool success = rz_reg_set_profile_string(reg,
		"gpr	eax		.32	24	0\n\
		fpu		sf0		.32	304	0\n\
		xmm		xmm0	.64	160	4");
	mu_assert_eq(success, true, "define eax, sf0 and xmm0 register");

	r = rz_reg_get(reg, "sf0", RZ_REG_TYPE_FPU);
	mu_assert_streq(r->name, "sf0", "found sf0 as RZ_REG_TYPE_FPU");
	mu_assert_eq(r->type, RZ_REG_TYPE_FPU, "sf0 type is RZ_REG_TYPE_FPU");

	r = rz_reg_get(reg, "xmm0", RZ_REG_TYPE_XMM);
	mu_assert_streq(r->name, "xmm0", "found xmm0 as RZ_REG_TYPE_XMM");
	mu_assert_eq(r->type, RZ_REG_TYPE_XMM, "xmm0 type is RZ_REG_TYPE_XMM");

	r = rz_reg_get(reg, "xmm0", -1);
	mu_assert_streq(r->name, "xmm0", "found xmm0");
	mu_assert_eq(r->type, RZ_REG_TYPE_XMM, "xmm0 type is RZ_REG_TYPE_XMM");

	rz_reg_free(reg);
	mu_end;
}

bool test_rz_reg_get_by_role(void) {
	RzReg *reg;
	RzRegItem *r;

	reg = rz_reg_new();
	mu_assert_notnull(reg, "rz_reg_new () failed");

	bool success = rz_reg_set_profile_string(reg,
		"=PC eip\n"
		"=SP esp\n"
		"gpr	eip		.32	0	0\n"
		"gpr	esp		.32	4	0\n"
		"gpr	eax		.32	8	0");
	mu_assert_eq(success, true, "load profile");

	r = rz_reg_get_by_role(reg, RZ_REG_NAME_PC);
	mu_assert_notnull(r, "rz_reg_get_by_role pc");
	mu_assert_streq(r->name, "eip", "rz_reg_get_by_role pc");

	r = rz_reg_get_by_role(reg, RZ_REG_NAME_SP);
	mu_assert_notnull(r, "rz_reg_get_by_role sp");
	mu_assert_streq(r->name, "esp", "rz_reg_get_by_role sp");

	r = rz_reg_get_by_role(reg, RZ_REG_NAME_BP);
	mu_assert_null(r, "rz_reg_get_by_role bp (nonexistent)");

	rz_reg_free(reg);
	mu_end;
}

bool test_rz_reg_get_list(void) {
	RzReg *reg;
	const RzList *l;
	int mask;

	reg = rz_reg_new();
	mu_assert_notnull(reg, "rz_reg_new () failed");

	bool success = rz_reg_set_profile_string(reg,
		"gpr		eax		.32	24	0\n\
		fpu			sf0		.32	304	0\n\
		xmm@fpu		xmm0	.64	160	4");
	mu_assert_eq(success, true, "define eax, sf0 and xmm0 register");

	mask = ((int)1 << RZ_REG_TYPE_XMM);
	mu_assert_eq((reg->regset[RZ_REG_TYPE_FPU].maskregstype & mask), mask,
		"xmm0 stored as RZ_REG_TYPE_FPU");

	l = rz_reg_get_list(reg, RZ_REG_TYPE_XMM);
	mu_assert_eq(rz_list_length(l), 2, "sf0 and xmm0 stored as RZ_REG_TYPE_FPU");

	rz_reg_free(reg);
	mu_end;
}

bool test_rz_reg_get_bv(void) {
	RzReg *reg = rz_reg_new();
	mu_assert_notnull(reg, "rz_reg_new () failed");

	rz_reg_set_profile_string(reg,
		"gpr	eax .32 0 0\n"
		"gpr	ax	.16	0	0\n"
		"gpr	ah	.8	1	0\n"
		"gpr	al	.8	0	0\n"
		"gpr	ebx	.32	40	0\n"
		"gpr	bx	.16	40	0\n"
		"gpr	bh	.8	41	0\n"
		"gpr	bl	.8	40	0\n"
		"gpr	cf	.1	8	0\n"
		"gpr	zf	.1	8.1	0\n");

	rz_reg_setv(reg, "eax", 0x01234567);
	rz_reg_setv(reg, "ebx", 0x89abcdef);

	RzBitVector *bv = rz_reg_get_bv(reg, rz_reg_get(reg, "eax", RZ_REG_TYPE_ANY));
	mu_assert_notnull(bv, "get bv");
	mu_assert_eq(rz_bv_len(bv), 32, "bv len");
	mu_assert_eq(rz_bv_to_ut64(bv), 0x01234567, "bv value");
	rz_bv_free(bv);

	bv = rz_reg_get_bv(reg, rz_reg_get(reg, "ax", RZ_REG_TYPE_ANY));
	mu_assert_notnull(bv, "get bv");
	mu_assert_eq(rz_bv_len(bv), 16, "bv len");
	mu_assert_eq(rz_bv_to_ut64(bv), 0x4567, "bv value");
	rz_bv_free(bv);

	bv = rz_reg_get_bv(reg, rz_reg_get(reg, "ah", RZ_REG_TYPE_ANY));
	mu_assert_notnull(bv, "get bv");
	mu_assert_eq(rz_bv_len(bv), 8, "bv len");
	mu_assert_eq(rz_bv_to_ut64(bv), 0x45, "bv value");
	rz_bv_free(bv);

	bv = rz_reg_get_bv(reg, rz_reg_get(reg, "al", RZ_REG_TYPE_ANY));
	mu_assert_notnull(bv, "get bv");
	mu_assert_eq(rz_bv_len(bv), 8, "bv len");
	mu_assert_eq(rz_bv_to_ut64(bv), 0x67, "bv value");
	rz_bv_free(bv);

	bv = rz_reg_get_bv(reg, rz_reg_get(reg, "ebx", RZ_REG_TYPE_ANY));
	mu_assert_notnull(bv, "get bv");
	mu_assert_eq(rz_bv_len(bv), 32, "bv len");
	mu_assert_eq(rz_bv_to_ut64(bv), 0x89abcdef, "bv value");
	rz_bv_free(bv);

	bv = rz_reg_get_bv(reg, rz_reg_get(reg, "bx", RZ_REG_TYPE_ANY));
	mu_assert_notnull(bv, "get bv");
	mu_assert_eq(rz_bv_len(bv), 16, "bv len");
	mu_assert_eq(rz_bv_to_ut64(bv), 0xcdef, "bv value");
	rz_bv_free(bv);

	bv = rz_reg_get_bv(reg, rz_reg_get(reg, "bh", RZ_REG_TYPE_ANY));
	mu_assert_notnull(bv, "get bv");
	mu_assert_eq(rz_bv_len(bv), 8, "bv len");
	mu_assert_eq(rz_bv_to_ut64(bv), 0xcd, "bv value");
	rz_bv_free(bv);

	bv = rz_reg_get_bv(reg, rz_reg_get(reg, "bl", RZ_REG_TYPE_ANY));
	mu_assert_notnull(bv, "get bv");
	mu_assert_eq(rz_bv_len(bv), 8, "bv len");
	mu_assert_eq(rz_bv_to_ut64(bv), 0xef, "bv value");
	rz_bv_free(bv);

	bv = rz_reg_get_bv(reg, rz_reg_get(reg, "cf", RZ_REG_TYPE_ANY));
	mu_assert_notnull(bv, "get bv");
	mu_assert_eq(rz_bv_len(bv), 1, "bv len");
	mu_assert_eq(rz_bv_to_ut64(bv), 0x0, "bv value");
	rz_bv_free(bv);
	rz_reg_setv(reg, "cf", 0x1);
	bv = rz_reg_get_bv(reg, rz_reg_get(reg, "cf", RZ_REG_TYPE_ANY));
	mu_assert_notnull(bv, "get bv");
	mu_assert_eq(rz_bv_len(bv), 1, "bv len");
	mu_assert_eq(rz_bv_to_ut64(bv), 0x1, "bv value");
	rz_bv_free(bv);

	bv = rz_reg_get_bv(reg, rz_reg_get(reg, "zf", RZ_REG_TYPE_ANY));
	mu_assert_notnull(bv, "get bv");
	mu_assert_eq(rz_bv_len(bv), 1, "bv len");
	mu_assert_eq(rz_bv_to_ut64(bv), 0x0, "bv value");
	rz_bv_free(bv);
	rz_reg_setv(reg, "zf", 0x1);
	bv = rz_reg_get_bv(reg, rz_reg_get(reg, "zf", RZ_REG_TYPE_ANY));
	mu_assert_notnull(bv, "get bv");
	mu_assert_eq(rz_bv_len(bv), 1, "bv len");
	mu_assert_eq(rz_bv_to_ut64(bv), 0x1, "bv value");
	rz_bv_free(bv);

	rz_reg_free(reg);
	mu_end;
}

bool test_rz_reg_set_bv(void) {
	RzReg *reg = rz_reg_new();
	mu_assert_notnull(reg, "rz_reg_new () failed");

	rz_reg_set_profile_string(reg,
		"gpr	eax .32 0 0\n"
		"gpr	ax	.16	0	0\n"
		"gpr	ah	.8	1	0\n"
		"gpr	al	.8	0	0\n"
		"gpr	ebx	.32	4	0\n"
		"gpr	bx	.16	4	0\n"
		"gpr	bh	.8	5	0\n"
		"gpr	bl	.8	4	0\n"
		"gpr	cf	.1	8	0\n"
		"gpr	zf	.1	8.1	0\n"
		"fpu	f	.8	4	0");

	RzRegArena *gpr = reg->regset[RZ_REG_TYPE_GPR].arena;
	RzRegArena *fpu = reg->regset[RZ_REG_TYPE_FPU].arena;

	const ut8 expect_zero[9] = { 0 };
	mu_assert_eq(gpr->size, 9, "gpr size");
	mu_assert_memeq(gpr->bytes, expect_zero, 8, "gpr init");
	mu_assert_eq(fpu->size, 5, "fpu size");
	mu_assert_memeq(fpu->bytes, expect_zero, 5, "fpu init");

	RzBitVector *bv = rz_bv_new_from_ut64(32, 0x12345678);
	bool succ = rz_reg_set_bv(reg, rz_reg_get(reg, "eax", RZ_REG_TYPE_ANY), bv);
	rz_bv_free(bv);
	mu_assert_true(succ, "set");
	const ut8 expect0_gpr[9] = { 0x78, 0x56, 0x34, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00 };
	mu_assert_memeq(gpr->bytes, expect0_gpr, 9, "gpr set");
	mu_assert_memeq(fpu->bytes, expect_zero, 5, "fpu untouched");

	bv = rz_bv_new_from_ut64(8, 0xff);
	succ = rz_reg_set_bv(reg, rz_reg_get(reg, "f", RZ_REG_TYPE_ANY), bv);
	rz_bv_free(bv);
	mu_assert_true(succ, "set");
	const ut8 expect1_fpu[5] = { 0x00, 0x00, 0x00, 0x00, 0xff };
	mu_assert_memeq(gpr->bytes, expect0_gpr, 9, "gpr untouched");
	mu_assert_memeq(fpu->bytes, expect1_fpu, 5, "fpu set");

	bv = rz_bv_new_from_ut64(32, 0x9abcdef0);
	succ = rz_reg_set_bv(reg, rz_reg_get(reg, "ebx", RZ_REG_TYPE_ANY), bv);
	rz_bv_free(bv);
	mu_assert_true(succ, "set");
	const ut8 expect2_gpr[9] = { 0x78, 0x56, 0x34, 0x12, 0xf0, 0xde, 0xbc, 0x9a, 0x00 };
	mu_assert_memeq(gpr->bytes, expect2_gpr, 9, "gpr set");
	mu_assert_memeq(fpu->bytes, expect1_fpu, 5, "fpu untouched");

	bv = rz_bv_new_from_ut64(8, 0x42);
	succ = rz_reg_set_bv(reg, rz_reg_get(reg, "bh", RZ_REG_TYPE_ANY), bv);
	rz_bv_free(bv);
	mu_assert_true(succ, "set");
	const ut8 expect3_gpr[9] = { 0x78, 0x56, 0x34, 0x12, 0xf0, 0x42, 0xbc, 0x9a, 0x00 };
	mu_assert_memeq(gpr->bytes, expect3_gpr, 9, "gpr set");
	mu_assert_memeq(fpu->bytes, expect1_fpu, 5, "fpu untouched");

	bv = rz_bv_new_from_ut64(1, 1);
	succ = rz_reg_set_bv(reg, rz_reg_get(reg, "cf", RZ_REG_TYPE_ANY), bv);
	rz_bv_free(bv);
	mu_assert_true(succ, "set");
	const ut8 expect4_gpr[9] = { 0x78, 0x56, 0x34, 0x12, 0xf0, 0x42, 0xbc, 0x9a, 0x01 };
	mu_assert_memeq(gpr->bytes, expect4_gpr, 9, "gpr set");
	mu_assert_memeq(fpu->bytes, expect1_fpu, 5, "fpu untouched");

	bv = rz_bv_new_from_ut64(1, 1);
	succ = rz_reg_set_bv(reg, rz_reg_get(reg, "zf", RZ_REG_TYPE_ANY), bv);
	rz_bv_free(bv);
	mu_assert_true(succ, "set");
	const ut8 expect5_gpr[9] = { 0x78, 0x56, 0x34, 0x12, 0xf0, 0x42, 0xbc, 0x9a, 0x03 };
	mu_assert_memeq(gpr->bytes, expect5_gpr, 9, "gpr set");
	mu_assert_memeq(fpu->bytes, expect1_fpu, 5, "fpu untouched");

	rz_reg_free(reg);
	mu_end;
}

bool test_rz_reg_profile_to_cc(void) {
	RzReg *reg = rz_reg_new();
	mu_assert_notnull(reg, "rz_reg_new () failed");

	// More than four argument registers must all appear in the derived cc.
	rz_reg_set_profile_string(reg,
		"=R0 r0\n"
		"=A0 r0\n"
		"=A1 r1\n"
		"=A2 r2\n"
		"=A3 r3\n"
		"=A4 r4\n"
		"=A5 r5\n"
		"gpr r0 .32 0 0\n"
		"gpr r1 .32 4 0\n"
		"gpr r2 .32 8 0\n"
		"gpr r3 .32 12 0\n"
		"gpr r4 .32 16 0\n"
		"gpr r5 .32 20 0\n");
	char *cc = rz_reg_profile_to_cc(reg);
	mu_assert_streq_free(cc, "r0 reg(r0, r1, r2, r3, r4, r5)", "six argument registers");

	// Four argument registers, the classic case, is unchanged.
	rz_reg_set_profile_string(reg,
		"=R0 a\n"
		"=A0 a\n"
		"=A1 b\n"
		"=A2 c\n"
		"=A3 d\n"
		"gpr a .32 0 0\n"
		"gpr b .32 4 0\n"
		"gpr c .32 8 0\n"
		"gpr d .32 12 0\n");
	cc = rz_reg_profile_to_cc(reg);
	mu_assert_streq_free(cc, "a reg(a, b, c, d)", "four argument registers");

	// The argument list stops at the first undefined role and the return
	// register falls back to A0 when R0 is absent.
	rz_reg_set_profile_string(reg,
		"=A0 a\n"
		"=A1 b\n"
		"gpr a .32 0 0\n"
		"gpr b .32 4 0\n");
	cc = rz_reg_profile_to_cc(reg);
	mu_assert_streq_free(cc, "a reg(a, b)", "two args, return falls back to A0");

	// A0 alone is a valid single-argument convention.
	rz_reg_set_profile_string(reg,
		"=A0 a\n"
		"gpr a .32 0 0\n");
	cc = rz_reg_profile_to_cc(reg);
	mu_assert_streq_free(cc, "a reg(a)", "single argument register");

	// Without any argument register there is no convention to derive.
	rz_reg_set_profile_string(reg,
		"=PC pc\n"
		"gpr pc .32 0 0\n");
	cc = rz_reg_profile_to_cc(reg);
	mu_assert_null(cc, "no argument register yields no cc");

	rz_reg_free(reg);
	mu_end;
}

static bool test_rz_reg_profile_cleanup(void) {
	rz_reg_free(NULL);
	RzReg *reg = rz_reg_new();
	mu_assert_notnull(reg, "create register state");
	mu_assert_true(rz_reg_set_profile_string(reg, ""), "load an empty profile");
	for (size_t i = 0; i < RZ_REG_TYPE_LAST; i++) {
		mu_assert_null(reg->regset[i].regs, "empty profiles need no register lists");
		mu_assert_notnull(reg->regset[i].pool, "profile replacement preserves arena pools");
	}
	mu_assert_true(rz_reg_set_profile_string(reg, "gpr pc .32 0 0\n"), "load register definitions");
	mu_assert_true(rz_reg_setv(reg, "pc", 42), "write a register after an empty profile");
	mu_assert_eq(rz_reg_getv(reg, "pc"), 42, "read a register after an empty profile");
	mu_assert_false(rz_reg_set_profile_string(reg, "invalid pc .32 0 0\n"),
		"reject invalid register type");
	mu_assert_true(rz_reg_set_profile_string(reg, "gpr pc .32 0 0 # inline comment\n"),
		"load register definitions after parse failure");
	mu_assert_notnull(rz_reg_get(reg, "pc", RZ_REG_TYPE_GPR), "register definition exists");
	mu_assert_true(rz_reg_set_profile_string(reg, "gpr sp .32 0 0\n"), "replace register definitions");
	const RzList *items = rz_reg_get_list(reg, RZ_REG_TYPE_GPR);
	mu_assert_eq(rz_list_length(items), 1, "replacement removes the old register item");
	RzRegItem *item = rz_list_first_val(items);
	mu_assert_notnull(item, "replacement register exists");
	mu_assert_streq(item->name, "sp", "only the replacement register remains");
	mu_assert_false(rz_reg_set_profile_string(reg, "invalid pc .32 0 0\n"),
		"reject another invalid profile");
	mu_assert_null(reg->regset[RZ_REG_TYPE_GPR].regs, "final cleanup releases the register list");
	mu_assert_null(reg->allregs, "cleanup drops the register index");
	rz_reg_free(reg);
	mu_end;
}

static bool test_rz_reg_replaced_items(void) {
	const char *wide = "# wide\n=PC pc\ngpr pc .64 0 0\ngpr sp .64 8 0 # stack\n";
	const char *narrow = "=PC ip\ngpr ip .16 0 0\n";
	RzReg *reg = rz_reg_new();
	mu_assert_true(rz_reg_set_profile_string(reg, wide), "load the first profile");
	RzRegItem *pc = rz_reg_get(reg, "pc", RZ_REG_TYPE_ANY);
	RzRegItem *sp = rz_reg_get(reg, "sp", RZ_REG_TYPE_ANY);
	mu_assert_true(rz_reg_set_value(reg, pc, 42), "set a register");

	mu_assert_true(rz_reg_set_profile_string(reg, narrow), "load the second profile");
	RzRegItem *ip = rz_reg_get(reg, "ip", RZ_REG_TYPE_ANY);
	mu_assert_null(rz_reg_get(reg, "pc", RZ_REG_TYPE_GPR), "a replaced register cannot be found");
	mu_assert_ptreq(rz_reg_get_by_role(reg, RZ_REG_NAME_PC), ip, "role of the second profile");
	mu_assert_eq(rz_list_length(reg->allregs), 1, "registers of the second profile");
	mu_assert_null(reg->reg_profile_cmt, "comments of the second profile");
	mu_assert_eq(reg->bits, 16, "sizes of the second profile");
	mu_assert_streq(pc->name, "pc", "a replaced register is valid");
	mu_assert_streq(sp->comment, "stack", "comment of a replaced register");

	mu_assert_true(rz_reg_set_profile_string(reg, wide), "load the first profile again");
	mu_assert_ptreq(rz_reg_get(reg, "pc", RZ_REG_TYPE_ANY), pc, "the register is used again");
	mu_assert_ptreq(rz_reg_get_by_role(reg, RZ_REG_NAME_PC), pc, "role of the first profile");
	mu_assert_null(rz_reg_get(reg, "ip", RZ_REG_TYPE_GPR), "register of the second profile");
	mu_assert_eq(rz_list_length(reg->allregs), 2, "registers of the first profile");
	mu_assert_eq(rz_list_length(reg->reg_profile.defs), 2, "definitions of the first profile");
	mu_assert_streq(reg->reg_profile_cmt, "# wide\n", "comments of the first profile");
	mu_assert_eq(reg->bits, 64, "sizes of the first profile");
	mu_assert_eq(rz_reg_get_value(reg, pc), 0, "a change of the profile clears the values");
	mu_assert_true(rz_reg_set_value(reg, sp, UT64_MAX), "set a register again");
	mu_assert_eq(rz_reg_getv(reg, "sp"), UT64_MAX, "get a register again");

	mu_assert_false(rz_reg_set_profile_string(reg, "invalid pc .32 0 0\n"), "invalid profile");
	mu_assert_streq(pc->name, "pc", "valid after an invalid profile");
	mu_assert_true(rz_reg_set_profile_string(reg, wide), "load the first profile after an invalid one");
	mu_assert_ptreq(rz_reg_get(reg, "sp", RZ_REG_TYPE_ANY), sp, "used again after an invalid profile");
	rz_reg_free(reg);
	mu_end;
}

static bool test_rz_reg_layout(void) {
	const size_t ptr = sizeof(void *);
	mu_assert_eq(sizeof(RzRegProfileAlias), 3 * ptr, "alias size");
	mu_assert_eq(offsetof(RzRegProfileAlias, reg_name), 2 * ptr, "alias reg_name");
	mu_assert_eq(offsetof(RzRegProfileDef, name), 8, "definition name");
	mu_assert_eq(offsetof(RzRegProfileDef, size), 8 + ptr, "definition size");
	mu_assert_eq(offsetof(RzRegProfileDef, offset), 16 + ptr, "definition offset");
	mu_assert_eq(offsetof(RzRegProfileDef, flags), 16 + 3 * ptr, "definition flags");
	mu_assert_eq(offsetof(RzRegItem, type), ptr, "item type");
	mu_assert_eq(offsetof(RzRegItem, size), ptr + 4, "item size");
	mu_assert_eq(offsetof(RzRegItem, offset), ptr + 8, "item offset");
	mu_assert_eq(offsetof(RzRegItem, packed_size), ptr + 12, "item packed_size");
	mu_assert_eq(offsetof(RzRegItem, is_float), ptr + 16, "item is_float");
	mu_assert_eq(offsetof(RzRegItem, flags), 16 + 2 * ptr, "item flags");
	mu_assert_eq(offsetof(RzRegItem, comment), 16 + 3 * ptr, "item comment");
	mu_assert_eq(offsetof(RzRegItem, index), 16 + 4 * ptr, "item index");
	mu_assert_eq(offsetof(RzRegItem, arena), 20 + 4 * ptr, "item arena");
	mu_assert_eq(sizeof(RzRegItem), 24 + 4 * ptr, "item size");
	mu_assert_eq(offsetof(RzRegArena, size), ptr, "arena size");
	mu_assert_eq(sizeof(RzRegArena), 2 * ptr, "arena size");
	mu_assert_eq(offsetof(RzRegSet, pool), ptr, "set pool");
	mu_assert_eq(offsetof(RzRegSet, regs), 2 * ptr, "set regs");
	mu_assert_eq(offsetof(RzRegSet, ht_regs), 3 * ptr, "set ht_regs");
	mu_assert_eq(offsetof(RzRegSet, cur), 4 * ptr, "set cur");
	mu_assert_eq(offsetof(RzRegSet, maskregstype), 5 * ptr, "set maskregstype");
	mu_assert_eq(sizeof(RzRegSet), 6 * ptr, "set size");
	mu_assert_eq(offsetof(RzReg, reg_profile_str), 2 * ptr, "reg reg_profile_str");
	mu_assert_eq(offsetof(RzReg, reg_profile), 3 * ptr, "reg reg_profile");
	mu_assert_eq(offsetof(RzReg, by_role), 5 * ptr, "reg by_role");
	mu_assert_eq(RZ_REG_NAME_LAST, 24, "number of roles");
	mu_assert_eq(offsetof(RzReg, regset), 29 * ptr, "reg regset");
	mu_assert_eq(RZ_REG_TYPE_LAST, 13, "number of types");
	mu_assert_eq(offsetof(RzReg, allregs), 107 * ptr, "reg allregs");
	mu_assert_eq(offsetof(RzReg, roregs), 108 * ptr, "reg roregs");
	mu_assert_eq(offsetof(RzReg, iters), 109 * ptr, "reg iters");
	mu_assert_eq(offsetof(RzReg, bits), 109 * ptr + 8, "reg bits");
	mu_assert_eq(offsetof(RzReg, size), 109 * ptr + 12, "reg size");
	mu_assert_eq(offsetof(RzReg, is_thumb), 109 * ptr + 16, "reg is_thumb");
	mu_assert_eq(offsetof(RzReg, big_endian), 109 * ptr + 17, "reg big_endian");
	mu_assert_eq(offsetof(RzReg, replaced), 112 * ptr, "reg replaced");
	mu_assert_eq(sizeof(RzRegFlags), 6, "flags size");
	mu_assert_eq(offsetof(RzRegFlags, p), 5, "flags p");
	mu_end;
}

static bool test_rz_reg_get_bytes(void) {
	RzReg *reg = rz_reg_new();
	int size = -1;
	mu_assert_null(rz_reg_get_bytes(reg, RZ_REG_TYPE_ANY, &size), "no bytes without registers");
	mu_assert_eq(size, 0, "size without registers");
	mu_assert_null(rz_reg_get_bytes(reg, RZ_REG_TYPE_LAST, &size), "invalid type");

	// There is an empty arena before the one of seg
	mu_assert_true(rz_reg_set_profile_string(reg, "gpr a .32 0 0\nseg s .32 0 0\n"), "load profile");
	rz_reg_setv(reg, "a", 0x01020304);
	rz_reg_setv(reg, "s", 0x05060708);
	ut8 *bytes = rz_reg_get_bytes(reg, RZ_REG_TYPE_ANY, &size);
	mu_assert_eq(size, 8, "size of all arenas");
	mu_assert_memeq(bytes, (const ut8 *)"\x04\x03\x02\x01\x08\x07\x06\x05", 8, "bytes of all arenas");
	rz_reg_setv(reg, "a", 0);
	rz_reg_setv(reg, "s", 0);
	mu_assert_true(rz_reg_read_regs(reg, bytes, size), "restore the arenas");
	mu_assert_eq(rz_reg_getv(reg, "a"), 0x01020304, "a is restored");
	mu_assert_eq(rz_reg_getv(reg, "s"), 0x05060708, "s is restored");
	mu_assert_false(rz_reg_read_regs(reg, bytes, -1), "negative length");
	mu_assert_false(rz_reg_read_regs(reg, bytes, 2), "short buffer");
	mu_assert_eq(rz_reg_getv(reg, "a"), 0x0304, "the rest of the arena is zero");
	free(bytes);
	rz_reg_free(reg);
	mu_end;
}

static bool test_rz_reg_set_bytes(void) {
	RzReg *reg = rz_reg_new();
	mu_assert_true(rz_reg_set_profile_string(reg, "gpr a .32 0 0\n"), "load profile");
	const ut8 bytes[] = { 1, 2, 3, 4, 5, 6, 7, 8 };
	mu_assert_true(rz_reg_set_bytes(reg, RZ_REG_TYPE_GPR, bytes, 8), "more bytes than the size of the arena");
	const RzRegArena *arena = reg->regset[RZ_REG_TYPE_GPR].arena;
	mu_assert_eq(arena->size, 8, "the arena grows");
	mu_assert_memeq(arena->bytes, bytes, 8, "all bytes are set");
	mu_assert_true(rz_reg_set_bytes(reg, RZ_REG_TYPE_GPR, bytes + 4, 2), "less bytes than the size of the arena");
	mu_assert_eq(arena->size, 8, "the arena keeps its size");
	mu_assert_memeq(arena->bytes, (const ut8 *)"\x05\x06\0\0\0\0\0\0", 8, "the rest is zero");
	mu_assert_false(rz_reg_set_bytes(reg, RZ_REG_TYPE_GPR, bytes, 0), "no bytes");
	mu_assert_false(rz_reg_set_bytes(reg, RZ_REG_TYPE_LAST, bytes, 8), "invalid type");
	rz_reg_free(reg);
	mu_end;
}

static bool test_rz_reg_arena_set_bytes(void) {
	RzReg *reg = rz_reg_new();
	mu_assert_true(rz_reg_set_profile_string(reg, "gpr a .32 0 0\nfpu f .128 0 0\nseg s .32 0 0\n"), "load profile");
	mu_assert_eq(rz_reg_arena_set_bytes(reg, "0x01000000"
						 "0200000000000000"
						 "0000000000000000"
						 "03000000"
						 "ff"),
		0, "set all");
	mu_assert_eq(reg->regset[RZ_REG_TYPE_GPR].arena->size, 4, "gpr arena keeps its size");
	mu_assert_eq(reg->regset[RZ_REG_TYPE_DRX].arena->size, 0, "drx arena stays empty");
	mu_assert_eq(rz_reg_getv(reg, "a"), 1, "a");
	mu_assert_eq(rz_reg_getv(reg, "f"), 2, "f");
	mu_assert_eq(rz_reg_getv(reg, "s"), 3, "s");
	mu_assert_eq(rz_reg_arena_set_bytes(reg, "04000000"
						 "0500000000000000"
						 "0000000000000000"
						 "06000000"),
		0, "set all again");
	mu_assert_eq(rz_reg_getv(reg, "a"), 4, "second a");
	mu_assert_eq(rz_reg_getv(reg, "f"), 5, "second f");
	mu_assert_eq(rz_reg_getv(reg, "s"), 6, "second s");
	mu_assert_eq(rz_reg_arena_set_bytes(reg, "07000000"
						 "1122334455667788"),
		0, "set a part");
	mu_assert_eq(rz_reg_getv(reg, "a"), 7, "a of a part");
	mu_assert_eq(rz_reg_getv(reg, "f"), 0x8877665544332211, "all available bytes are used");
	mu_assert_eq(rz_reg_getv(reg, "s"), 6, "s is not part of it");
	mu_assert_eq(rz_reg_arena_set_bytes(reg, "xyz"), -1, "invalid string");
	rz_reg_free(reg);
	mu_end;
}

static bool test_rz_reg_profile_failure_keeps_arenas(void) {
	RzReg *reg = rz_reg_new();
	mu_assert_false(rz_reg_set_profile_string(reg, "invalid a .32 0 0\n"), "invalid profile");
	mu_assert_notnull(reg->regset[RZ_REG_TYPE_GPR].arena, "arena after a failure");
	mu_assert_true(rz_reg_set_profile_string(reg, "gpr a .32 0 0\n"), "valid profile");
	mu_assert_eq(rz_reg_setv(reg, "a", 0x1234), 1, "write after a failure");
	mu_assert_eq(rz_reg_getv(reg, "a"), 0x1234, "read after a failure");
	rz_reg_free(reg);
	mu_end;
}

static bool test_rz_reg_profile_limits(void) {
	RzReg *reg = rz_reg_new();
	mu_assert_false(rz_reg_set_profile_string(reg, "gpr a .32 0 0\ngpr b .64 268435455 0\n"), "end exceeds the int range");
	mu_assert_false(rz_reg_set_profile_string(reg, "gpr a .2147483648 0 0\n"), "size exceeds the int range");
	mu_assert_true(rz_reg_set_profile_string(reg, "gpr a .32 0 0\ngpr b .64 ? 0\n"), "unknown offset");
	mu_assert_eq(rz_reg_get(reg, "b", RZ_REG_TYPE_ANY)->offset, -1, "unknown offset is negative");
	mu_assert_eq(rz_reg_setv(reg, "b", 1), 1, "write to unknown offset is ignored");
	mu_assert_eq(rz_reg_getv(reg, "b"), 0, "register at unknown offset is zero");
	rz_reg_free(reg);
	mu_end;
}

static bool test_rz_reg_reindex_large_offset(void) {
	RzReg *reg = rz_reg_new();
	mu_assert_true(rz_reg_set_profile_string(reg, "gpr b .32 17000000 0\ngpr a .32 16 0\n"), "load profile");
	mu_assert_streq(rz_reg_index_get(reg, 0)->name, "a", "lowest offset");
	mu_assert_streq(rz_reg_index_get(reg, 1)->name, "b", "highest offset");
	mu_assert_null(rz_reg_index_get(reg, 2), "no more registers");
	rz_reg_free(reg);
	mu_end;
}

static bool test_rz_reg_stacked_arenas_fit(void) {
	RzReg *reg = rz_reg_new();
	rz_reg_arena_push(reg);
	mu_assert_true(rz_reg_set_profile_string(reg, "gpr a .32 2000 0\ngpr f .1 2004.1 0\n"), "load a large profile");
	for (size_t i = 0; i < 3; i++) {
		mu_assert_eq(reg->regset[RZ_REG_TYPE_GPR].arena->size, 2005, "size of the arena");
		mu_assert_eq(rz_reg_setv(reg, "a", i + 1), 1, "write");
		mu_assert_eq(rz_reg_getv(reg, "a"), i + 1, "read");
		mu_assert_eq(rz_reg_getv(reg, "f"), 0, "read flag");
		rz_reg_arena_pop(reg);
	}
	rz_reg_free(reg);
	mu_end;
}

static bool test_rz_reg_outside_of_arena(void) {
	RzReg *reg = rz_reg_new();
	mu_assert_true(rz_reg_set_profile_string(reg, "gpr a .32 1021 0\ngpr f .1 1024.1 0\ngpr b .32 0 0\n"), "load profile");
	rz_reg_arena_shrink(reg);
	RzRegItem *a = rz_reg_get(reg, "a", RZ_REG_TYPE_ANY);
	RzRegItem *f = rz_reg_get(reg, "f", RZ_REG_TYPE_ANY);
	mu_assert_false(rz_reg_set_value(reg, a, 1), "write a register which is partially outside");
	mu_assert_false(rz_reg_set_value(reg, f, 1), "set a flag outside");
	mu_assert_false(rz_reg_set_value(reg, f, 0), "clear a flag outside");
	mu_assert_null(rz_reg_get_bv(reg, a), "read a register which is partially outside");
	mu_assert_null(rz_reg_get_bv(reg, f), "read a flag outside");
	mu_assert_eq(rz_reg_get_value(reg, a), 0, "value of a register outside");
	mu_assert_eq(rz_reg_setv(reg, "b", 1), 1, "write a register inside");
	mu_assert_eq(rz_reg_getv(reg, "b"), 1, "read a register inside");
	rz_reg_free(reg);
	mu_end;
}

static bool test_rz_reg_next_diff(void) {
	RzReg *reg = rz_reg_new();
	mu_assert_true(rz_reg_set_profile_string(reg, "gpr a .64 0 0\ngpr a32 .32 0 0\ngpr b .64 8 0\ngpr c .64 16 0\ngpr x .64 ? 0\n"), "load profile");
	RzRegItem *a = rz_reg_get(reg, "a", RZ_REG_TYPE_ANY);
	RzRegItem *b = rz_reg_get(reg, "b", RZ_REG_TYPE_ANY);
	ut8 *buf = RZ_NEWS0(ut8, 16);
	mu_assert_null(rz_reg_next_diff(reg, RZ_REG_TYPE_GPR, buf, 16, NULL, 64), "no difference");
	rz_reg_set_value(reg, a, 1);
	rz_reg_set_value(reg, b, 1);
	rz_reg_setv(reg, "c", 1);
	mu_assert_ptreq(rz_reg_next_diff(reg, RZ_REG_TYPE_GPR, buf, 16, NULL, 64), a, "register at offset 0");
	mu_assert_ptreq(rz_reg_next_diff(reg, RZ_REG_TYPE_GPR, buf, 16, a, 64), b, "adjacent register");
	mu_assert_null(rz_reg_next_diff(reg, RZ_REG_TYPE_GPR, buf, 16, b, 64), "register outside of the buffer");
	free(buf);
	rz_reg_free(reg);
	mu_end;
}

static bool test_rz_reg_big_endian(void) {
	RzReg *reg = rz_reg_new();
	mu_assert_true(rz_reg_set_profile_string(reg,
			       "gpr c .1 0.0 0\n"
			       "gpr z .1 0.1 0\n"
			       "gpr hi .1 1.7 0\n"
			       "gpr lo .4 1.0 0\n"
			       "gpr x .23 4 0\n"
			       "gpr y .68 8 0\n"
			       "gpr w .32 20 0\n"),
		"load profile");
	reg->big_endian = true;
	rz_reg_setv(reg, "z", 1);
	rz_reg_setv(reg, "c", 1);
	mu_assert_eq(rz_reg_getv(reg, "z"), 1, "flag next to the one that is set");
	rz_reg_setv(reg, "c", 0);
	mu_assert_eq(rz_reg_getv(reg, "z"), 1, "flag next to the one that is cleared");
	mu_assert_eq(rz_reg_getv(reg, "c"), 0, "cleared flag");
	rz_reg_setv(reg, "hi", 1);
	rz_reg_setv(reg, "lo", 0xa);
	mu_assert_eq(rz_reg_getv(reg, "lo"), 0xa, "4 bits");
	mu_assert_eq(rz_reg_getv(reg, "hi"), 1, "flag in the same byte");
	rz_reg_setv(reg, "x", 0x123456);
	mu_assert_eq(rz_reg_getv(reg, "x"), 0x123456, "23 bits");
	rz_reg_setv(reg, "w", 0x89abcdef);
	mu_assert_eq(rz_reg_getv(reg, "w"), 0x89abcdef, "32 bits");
	RzBitVector *value = rz_bv_new_from_ut64(68, 0x123456789abcdef0);
	rz_bv_set(value, 67, true);
	RzRegItem *y = rz_reg_get(reg, "y", RZ_REG_TYPE_ANY);
	mu_assert_true(rz_reg_set_bv(reg, y, value), "set 68 bits");
	RzBitVector *read = rz_reg_get_bv(reg, y);
	mu_assert_true(rz_bv_eq(read, value), "68 bits");
	rz_bv_free(read);
	rz_bv_free(value);
	rz_reg_free(reg);
	mu_end;
}

static bool test_rz_reg_replaced_profile_types(void) {
	RzReg *reg = rz_reg_new();
	mu_assert_true(rz_reg_set_profile_string(reg, "gpr a .64 0 0\nflg f .1 8 0\n"), "profile with flags");
	mu_assert_eq(rz_list_length(rz_reg_get_list(reg, RZ_REG_TYPE_FLG)), 2, "flags are in the gpr arena");
	mu_assert_eq(reg->bits, 65, "sizes of the registers");
	mu_assert_true(rz_reg_set_profile_string(reg, "gpr b .32 0 0\n"), "profile without flags");
	mu_assert_eq(rz_list_length(rz_reg_get_list(reg, RZ_REG_TYPE_FLG)), 0, "no flags anymore");
	mu_assert_eq(reg->bits, 32, "sizes of the replaced registers");
	rz_reg_free(reg);
	mu_end;
}

static bool test_rz_reg_invalid_type_and_role(void) {
	RzReg *reg = rz_reg_new();
	mu_assert_true(rz_reg_set_profile_string(reg, "=PC a\ngpr a .32 0 0\n"), "load profile");
	mu_assert_null(rz_reg_get(reg, "a", RZ_REG_TYPE_LAST), "type after the last one");
	mu_assert_null(rz_reg_get(reg, "a", -2), "negative type");
	mu_assert_null(rz_reg_get_by_role(reg, RZ_REG_NAME_LAST), "role after the last one");
	mu_assert_null(rz_reg_get_by_role(reg, -1), "negative role");
	rz_reg_free(reg);
	mu_end;
}

static bool test_rz_reg_cond(void) {
	for (int i = 0; i < RZ_REG_COND_LAST; i++) {
		mu_assert_eq(rz_reg_cond_from_string(rz_reg_cond_to_string(i)), i, "name of the condition");
		RzRegFlags flags = { 0 };
		mu_assert_true(rz_reg_cond_bits_set(NULL, i, &flags, true), "set");
		mu_assert_eq(rz_reg_cond_bits(NULL, i, &flags), 1, rz_reg_cond_to_string(i));
		mu_assert_true(rz_reg_cond_bits_set(NULL, i, &flags, false), "unset");
		mu_assert_eq(rz_reg_cond_bits(NULL, i, &flags), 0, rz_reg_cond_to_string(i));
	}
	for (int i = 0; i < 16; i++) {
		RzRegFlags flags = { .s = i & 1, .z = i & 2, .c = i & 4, .o = i & 8 };
		mu_assert_neq(rz_reg_cond_bits(NULL, RZ_REG_COND_HE, &flags), rz_reg_cond_bits(NULL, RZ_REG_COND_LO, &flags), "he and lo");
		mu_assert_neq(rz_reg_cond_bits(NULL, RZ_REG_COND_HI, &flags), rz_reg_cond_bits(NULL, RZ_REG_COND_LOE, &flags), "hi and loe");
		mu_assert_neq(rz_reg_cond_bits(NULL, RZ_REG_COND_GE, &flags), rz_reg_cond_bits(NULL, RZ_REG_COND_LT, &flags), "ge and lt");
		mu_assert_neq(rz_reg_cond_bits(NULL, RZ_REG_COND_GT, &flags), rz_reg_cond_bits(NULL, RZ_REG_COND_LE, &flags), "gt and le");
	}
	mu_end;
}

static bool test_rz_reg_profile_files(void) {
	char *path = NULL;
	int fd = rz_file_mkstemp("reg_profile", &path);
	mu_assert_neq(fd, -1, "create a temporary file");
	close(fd);
	const char *gdb = "Name Nr Rel Offset Size Type Groups\n"
			  " rax 0 0 0 8 int64_t general,all\n"
			  " st0 1 1 8 10 i387_ext float,all\n"
			  " '' 2 2 0 8 int general\n"
			  " none 3 3 0 0 int general\n"
			  " huge 4 4 0 268435456 int general\n"
			  " neg 5 5 0 -8 int general\n"
			  " eax 6 6 0 4 int\n"
			  "*1 user registers\n";
	mu_assert_true(rz_file_dump(path, (const ut8 *)gdb, strlen(gdb), false), "write the gdb profile");
	mu_assert_streq_free(rz_reg_parse_gdb_profile(path),
		"gpr\trax\t.64\t0\t0\n"
		"fpu\tst0\t.80\t8\t0\n"
		"gpr\teax\t.32\t0\t0\n",
		"converted gdb profile");

	// A relative path is also searched in the directory of the plugins
	const char *profile = "gpr a .32 0 0\n";
	mu_assert_true(rz_file_dump(path, (const ut8 *)profile, strlen(profile), false), "write the profile");
	char *directory = rz_file_dirname(path);
	char *previous = rz_sys_getenv(RZ_LIB_ENV);
	rz_sys_setenv(RZ_LIB_ENV, directory);
	RzReg *reg = rz_reg_new();
	bool found = rz_reg_set_profile(reg, rz_file_basename(path));
	rz_sys_setenv(RZ_LIB_ENV, previous);
	mu_assert_true(found, "profile in the directory of the plugins");
	mu_assert_notnull(rz_reg_get(reg, "a", RZ_REG_TYPE_GPR), "register of the file");
	rz_reg_free(reg);
	free(previous);
	free(directory);
	rz_file_rm(path);
	free(path);
	mu_end;
}

int all_tests() {
	mu_run_test(test_rz_reg_set_profile_string);
	mu_run_test(test_rz_reg_set_profile_string_fields);
	mu_run_test(test_rz_reg_profile_comments);
	mu_run_test(test_rz_reg_get_value_gpr);
	mu_run_test(test_rz_reg_get_value_flag);
	mu_run_test(test_rz_reg_get);
	mu_run_test(test_rz_reg_get_by_role);
	mu_run_test(test_rz_reg_get_list);
	mu_run_test(test_rz_reg_get_bv);
	mu_run_test(test_rz_reg_set_bv);
	mu_run_test(test_rz_reg_profile_to_cc);
	mu_run_test(test_rz_reg_profile_cleanup);
	mu_run_test(test_rz_reg_replaced_items);
	mu_run_test(test_rz_reg_layout);
	mu_run_test(test_rz_reg_get_bytes);
	mu_run_test(test_rz_reg_set_bytes);
	mu_run_test(test_rz_reg_arena_set_bytes);
	mu_run_test(test_rz_reg_profile_failure_keeps_arenas);
	mu_run_test(test_rz_reg_profile_limits);
	mu_run_test(test_rz_reg_reindex_large_offset);
	mu_run_test(test_rz_reg_stacked_arenas_fit);
	mu_run_test(test_rz_reg_outside_of_arena);
	mu_run_test(test_rz_reg_next_diff);
	mu_run_test(test_rz_reg_big_endian);
	mu_run_test(test_rz_reg_replaced_profile_types);
	mu_run_test(test_rz_reg_invalid_type_and_role);
	mu_run_test(test_rz_reg_cond);
	mu_run_test(test_rz_reg_profile_files);
	return tests_passed != tests_run;
}

mu_main(all_tests)
