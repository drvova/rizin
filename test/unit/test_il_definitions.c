// SPDX-FileCopyrightText: 2021 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_il.h>
#include <rz_util.h>
#include <rz_io.h>
#include "minunit.h"

static bool is_equal_bool(RzILBool *x, RzILBool *y) {
	return x->b == y->b;
}

bool test_il_bool_init(void) {
	RzILBool *b = rz_il_bool_new(true);
	mu_assert_notnull(b, "New RzILBool");
	mu_assert_eq(b->b, true, "bool is true");
	rz_il_bool_free(b);
	mu_end;
}

bool test_il_bool_logic(void) {
	RzILBool *t = rz_il_bool_new(true);
	RzILBool *f = rz_il_bool_new(false);
	RzILBool *result;

	// and
	// t and t => true
	// f and f => false
	// t and f => false
	result = rz_il_bool_and(t, t);
	mu_assert("true and true", is_equal_bool(result, t));
	rz_il_bool_free(result);

	result = rz_il_bool_and(t, f);
	mu_assert("true and false", is_equal_bool(result, f));
	rz_il_bool_free(result);

	result = rz_il_bool_and(f, f);
	mu_assert("false and false", is_equal_bool(result, f));
	rz_il_bool_free(result);

	// or
	// t or t => true
	// t or f => true
	// f or f => false
	result = rz_il_bool_or(t, t);
	mu_assert("true or true", is_equal_bool(result, t));
	rz_il_bool_free(result);

	result = rz_il_bool_or(t, f);
	mu_assert("true or false", is_equal_bool(result, t));
	rz_il_bool_free(result);

	result = rz_il_bool_or(f, f);
	mu_assert("false or false", is_equal_bool(result, f));
	rz_il_bool_free(result);

	// not
	// not t => false
	// not f => true
	result = rz_il_bool_not(t);
	mu_assert("not true", is_equal_bool(result, f));
	rz_il_bool_free(result);

	result = rz_il_bool_not(f);
	mu_assert("not false", is_equal_bool(result, t));
	rz_il_bool_free(result);

	// xor
	// t xor t => false
	// f xor f => false
	// t xor f => true
	result = rz_il_bool_xor(t, t);
	mu_assert("t xor t", is_equal_bool(result, f));
	rz_il_bool_free(result);

	result = rz_il_bool_xor(f, f);
	mu_assert("f xor f", is_equal_bool(result, f));
	rz_il_bool_free(result);

	result = rz_il_bool_xor(t, f);
	mu_assert("t xor f", is_equal_bool(result, t));
	rz_il_bool_free(result);

	rz_il_bool_free(t);
	rz_il_bool_free(f);
	mu_end;
}

static bool test_il_mem_load() {
	ut8 data[] = { 0x0, 0x0, 0x0, 0x0, 0x0, 0x42, 0x0, 0x0 };
	RzBuffer *buf = rz_buf_new_with_pointers(data, sizeof(data), false);
	rz_buf_set_overflow_byte(buf, 0xaa);
	RzILMem *mem = rz_il_mem_new_owned(buf, 16);
	mu_assert_notnull(mem, "Create mem");

	// valid read
	RzBitVector *addr = rz_bv_new_from_ut64(16, 5);
	RzBitVector *val = rz_il_mem_load(mem, addr);
	mu_assert_notnull(val, "load success");
	mu_assert_eq(rz_bv_len(val), 8, "load size");
	mu_assert_eq(rz_bv_to_ut64(val), 0x42, "load val");
	rz_bv_free(val);
	rz_bv_free(addr);

	// invalid key size
	addr = rz_bv_new_from_ut64(8, 1);
	val = rz_il_mem_load(mem, addr);
	mu_assert_null(val, "invalid key size");
	rz_bv_free(addr);

	// valid read (overflow)
	addr = rz_bv_new_from_ut64(16, 100);
	val = rz_il_mem_load(mem, addr);
	mu_assert_notnull(val, "load success");
	mu_assert_eq(rz_bv_len(val), 8, "load size");
	mu_assert_eq(rz_bv_to_ut64(val), 0xaa, "load val");
	rz_bv_free(val);

	rz_bv_free(addr);
	rz_il_mem_free(mem);
	mu_end;
}

static bool test_il_mem_store() {
	ut8 data[] = { 0x0, 0x0, 0x0, 0x0, 0x0, 0x42, 0x0, 0x0 };
	RzBuffer *buf = rz_buf_new_with_pointers(data, sizeof(data), false);
	RzILMem *mem = rz_il_mem_new_owned(buf, 16);
	mu_assert_notnull(mem, "Create mem");

	RzBitVector *addr = rz_bv_new_from_ut64(16, 1);

	// valid write
	RzBitVector *val = rz_bv_new_from_ut64(8, 177);
	bool succ = rz_il_mem_store(mem, addr, val);
	rz_bv_free(val);
	mu_assert_true(succ, "Store successfully");
	const ut8 expect0[] = { 0x0, 177, 0x0, 0x0, 0x0, 0x42, 0x0, 0x0 };
	mu_assert_memeq(data, expect0, sizeof(expect0), "stored");

	// invalid data size
	val = rz_bv_new_from_ut64(4, 2);
	succ = rz_il_mem_store(mem, addr, val);
	rz_bv_free(val);
	mu_assert_false(succ, "Unmatched value type");
	mu_assert_memeq(data, expect0, sizeof(expect0), "not stored");

	// invalid key size
	rz_bv_free(addr);
	addr = rz_bv_new_from_ut64(8, 1);
	val = rz_bv_new_from_ut64(8, 177);
	succ = rz_il_mem_store(mem, addr, val);
	rz_bv_free(val);
	mu_assert_false(succ, "invalid key size");
	mu_assert_memeq(data, expect0, sizeof(expect0), "not stored");

	rz_bv_free(addr);
	rz_il_mem_free(mem);
	mu_end;
}

static bool test_il_mem_loadw() {
	ut8 data[] = { 0x0, 0x0, 0x0, 0x0, 0x13, 0x37, 0x0, 0x0 };
	RzBuffer *buf = rz_buf_new_with_pointers(data, sizeof(data), false);
	rz_buf_set_overflow_byte(buf, 0xaa);
	RzILMem *mem = rz_il_mem_new_owned(buf, 16);
	mu_assert_notnull(mem, "Create mem");

	// valid read (le)
	RzBitVector *addr = rz_bv_new_from_ut64(16, 4);
	RzBitVector *val = rz_il_mem_loadw(mem, addr, 16, false);
	mu_assert_notnull(val, "loadw success");
	mu_assert_eq(rz_bv_len(val), 16, "loadw size");
	mu_assert_eq(rz_bv_to_ut64(val), 0x3713, "loadw val");
	rz_bv_free(val);

	// valid read (be)
	val = rz_il_mem_loadw(mem, addr, 16, true);
	mu_assert_notnull(val, "loadw success");
	mu_assert_eq(rz_bv_len(val), 16, "loadw size");
	mu_assert_eq(rz_bv_to_ut64(val), 0x1337, "loadw val");
	rz_bv_free(val);
	rz_bv_free(addr);

	// invalid key size
	addr = rz_bv_new_from_ut64(8, 1);
	val = rz_il_mem_loadw(mem, addr, 16, false);
	rz_bv_free(addr);
	mu_assert_null(val, "invalid key size");
	rz_bv_free(val);

	// valid read (overflow)
	addr = rz_bv_new_from_ut64(16, 100);
	val = rz_il_mem_loadw(mem, addr, 16, false);
	mu_assert_notnull(val, "load success");
	mu_assert_eq(rz_bv_len(val), 16, "load size");
	mu_assert_eq(rz_bv_to_ut64(val), 0xaaaa, "load val");
	rz_bv_free(val);

	// Load into existing bitvector.
	val = rz_bv_new_from_ut64(16, 0);
	mu_assert_true(rz_il_mem_loadw_into(mem, val, addr, 16, false), "Load success");
	mu_assert_eq(rz_bv_len(val), 16, "load size");
	mu_assert_eq(rz_bv_to_ut64(val), 0xaaaa, "load val");
	rz_bv_free(val);

	rz_bv_free(addr);
	rz_il_mem_free(mem);
	mu_end;
}

static bool test_il_mem_wrap(void) {
	// The byte behind the last address of the key is the one at address 0
	ut8 *data = calloc(0x10010, 1);
	RzBuffer *buf = rz_buf_new_with_pointers(data, 0x10010, true);
	RzILMem *mem = rz_il_mem_new_owned(buf, 16);
	memcpy(data + 0xfffe, "\x11\x22", 2);
	memcpy(data, "\x33\x44\x55", 3);
	RzBitVector *addr = rz_bv_new_from_ut64(16, 0xfffe);
	RzBitVector *val = rz_il_mem_loadw(mem, addr, 32, false);
	mu_assert_eq(rz_bv_to_ut64(val), 0x44332211, "load le");
	rz_bv_free(val);
	val = rz_il_mem_loadw(mem, addr, 32, true);
	mu_assert_eq(rz_bv_to_ut64(val), 0x11223344, "load be");
	mu_assert_true(rz_il_mem_loadw_into(mem, val, addr, 24, false), "load into");
	mu_assert_eq(rz_bv_to_ut64(val), 0x332211, "load into a larger vector");
	mu_assert_true(rz_il_mem_loadw_into(mem, val, addr, 16, false), "load into");
	mu_assert_eq(rz_bv_to_ut64(val), 0x2211, "load the last bytes");

	rz_bv_set_from_ut64(val, 0xa1b2c3d4);
	mu_assert_true(rz_il_mem_storew(mem, addr, val, false), "store le");
	mu_assert_memeq(data + 0xfffe, (const ut8 *)"\xd4\xc3\0\0", 4, "end of the address space");
	mu_assert_memeq(data, (const ut8 *)"\xb2\xa1\x55", 3, "start of the address space");
	mu_assert_true(rz_il_mem_storew(mem, addr, val, true), "store be");
	mu_assert_memeq(data + 0xfffe, (const ut8 *)"\xa1\xb2\0\0", 4, "end of the address space");
	mu_assert_memeq(data, (const ut8 *)"\xc3\xd4\x55", 3, "start of the address space");

	// Words of more than 64 bits have another representation
	RzBitVector *wide = rz_il_mem_loadw(mem, addr, 72, false);
	RzBitVector *expect = rz_bv_new_from_bytes_le((const ut8 *)"\xa1\xb2\xc3\xd4\x55\0\0\0\0", 0, 72);
	mu_assert_true(rz_bv_eq(wide, expect), "load 72 bits");
	rz_bv_free(expect);
	rz_bv_free(wide);
	rz_bv_free(val);
	rz_bv_free(addr);
	rz_il_mem_free(mem);
	mu_end;
}

static bool test_il_mem_upper_half(void) {
	RzIO *io = rz_io_new();
	io->ff = true;
	io->Oxff = 0xff;
	io->va = true;
	mu_assert_notnull(rz_io_open_at(io, "hex://3344", RZ_PERM_RW, 0644, 0, NULL), "open");
	mu_assert_notnull(rz_io_open_at(io, "hex://0102030405061122", RZ_PERM_RW, 0644, UT64_MAX - 7, NULL), "open");
	RzIOBind bnd;
	rz_io_bind(io, &bnd);
	RzBuffer *base = rz_buf_new_with_io(&bnd);
	RzBuffer *overlay = rz_buf_new_sparse_overlay(base, RZ_BUF_SPARSE_WRITE_MODE_SPARSE);
	RzBuffer *bufs[] = { base, overlay };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(bufs); i++) {
		rz_buf_seek(bufs[i], 5, RZ_BUF_SET);
		RzBitVector *addr = rz_bv_new_from_ut64(64, UT64_MAX - 7);
		RzBitVector *val = rz_bv_new_zero(32);
		mu_assert_true(rz_il_loadw_into(bufs[i], val, addr, 32, false), "load from the upper half");
		mu_assert_eq(rz_bv_to_ut64(val), 0x04030201, "loaded");
		rz_bv_set_from_ut64(addr, UT64_MAX - 1);
		mu_assert_true(rz_il_loadw_into(bufs[i], val, addr, 32, false), "load over the end");
		mu_assert_eq(rz_bv_to_ut64(val), 0x44332211, "loaded");
		mu_assert_eq(rz_buf_tell(bufs[i]), 5, "position is kept");
		rz_bv_free(val);
		rz_bv_free(addr);
	}

	// the overlay keeps the writes
	RzBitVector *addr = rz_bv_new_from_ut64(64, UT64_MAX - 1);
	RzBitVector *val = rz_bv_new_from_ut64(32, 0xa1b2c3d4);
	mu_assert_true(rz_il_storew(overlay, addr, val, false), "store over the end");
	rz_bv_set_from_ut64(val, 0);
	mu_assert_true(rz_il_loadw_into(overlay, val, addr, 32, false), "load it again");
	mu_assert_eq(rz_bv_to_ut64(val), 0xa1b2c3d4, "loaded from the overlay");
	mu_assert_true(rz_il_loadw_into(base, val, addr, 32, false), "load the base");
	mu_assert_eq(rz_bv_to_ut64(val), 0x44332211, "the base is unchanged");

	// other buffers end before the upper half
	RzBuffer *bytes = rz_buf_new_with_bytes((const ut8 *)"abcd", 4);
	mu_assert_false(rz_il_loadw_into(bytes, val, addr, 32, false), "no such address");
	mu_assert_eq(rz_bv_to_ut64(val), 0x44332211, "unchanged");
	mu_assert_false(rz_il_storew(bytes, addr, val, false), "no such address to store to");
	rz_buf_free(bytes);

	rz_bv_free(val);
	rz_bv_free(addr);
	rz_buf_free(overlay);
	rz_buf_free(base);
	rz_io_free(io);
	mu_end;
}

static bool test_il_mem_storew() {
	ut8 data[] = { 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0 };
	RzBuffer *buf = rz_buf_new_with_pointers(data, sizeof(data), false);
	RzILMem *mem = rz_il_mem_new_owned(buf, 32);
	mu_assert_notnull(mem, "Create mem");

	// valid write (le)
	RzBitVector *addr = rz_bv_new_from_ut64(32, 4);
	RzBitVector *val = rz_bv_new_from_ut64(16, 0x1337);
	bool succ = rz_il_mem_storew(mem, addr, val, false);
	rz_bv_free(addr);
	mu_assert_true(succ, "storew success");
	const ut8 expect0[] = { 0x0, 0x0, 0x0, 0x0, 0x37, 0x13, 0x0, 0x0 };
	mu_assert_memeq(data, expect0, sizeof(expect0), "stored");

	// valid write (be)
	addr = rz_bv_new_from_ut64(32, 2);
	succ = rz_il_mem_storew(mem, addr, val, true);
	mu_assert_true(succ, "storew success");
	const ut8 expect1[] = { 0x0, 0x0, 0x13, 0x37, 0x37, 0x13, 0x0, 0x0 };
	mu_assert_memeq(data, expect1, sizeof(expect1), "stored");
	rz_bv_free(val);
	rz_bv_free(addr);

	// invalid key size
	addr = rz_bv_new_from_ut64(8, 1);
	val = rz_il_mem_load(mem, addr);
	mu_assert_null(val, "invalid key size");
	mu_assert_memeq(data, expect1, sizeof(expect1), "not stored");
	rz_bv_free(addr);

	rz_il_mem_free(mem);
	mu_end;
}

static bool test_il_seqn() {
	// n = 0 ==> just a nop
	RzILOpEffect *s = rz_il_op_new_seqn(0);
	mu_assert_notnull(s, "seqn 0");
	mu_assert_eq(s->code, RZ_IL_OP_NOP, "seqn 0 nop");
	rz_il_op_effect_free(s);

	// n = 1 ==> just the op
	RzILOpEffect *e0 = rz_il_op_new_goto("beach");
	s = rz_il_op_new_seqn(1, e0);
	mu_assert_notnull(s, "seqn 1");
	mu_assert_ptreq(s, e0, "seqn 1 op");
	rz_il_op_effect_free(s);

	// n = 2 ==> single seq
	// (seq e0 e1)
	e0 = rz_il_op_new_goto("beach");
	RzILOpEffect *e1 = rz_il_op_new_goto("beach2");
	s = rz_il_op_new_seqn(2, e0, e1);
	mu_assert_notnull(s, "seqn 2");
	mu_assert_eq(s->code, RZ_IL_OP_SEQ, "seqn 2 seq");
	mu_assert_ptreq(s->op.seq.x, e0, "seqn 2 first");
	mu_assert_ptreq(s->op.seq.y, e1, "seqn 2 second");
	rz_il_op_effect_free(s);

	// n = 3 ==> nested seq with recursion in the second op:
	// (seq e0 (seq e1 e2))
	e0 = rz_il_op_new_goto("beach");
	e1 = rz_il_op_new_goto("beach2");
	RzILOpEffect *e2 = rz_il_op_new_goto("beach3");
	s = rz_il_op_new_seqn(3, e0, e1, e2);
	mu_assert_notnull(s, "seqn 3");
	mu_assert_eq(s->code, RZ_IL_OP_SEQ, "seqn 3 seq");
	mu_assert_ptreq(s->op.seq.x, e0, "seqn 3 first");
	mu_assert_eq(s->op.seq.y->code, RZ_IL_OP_SEQ, "seqn 3 second seq");
	mu_assert_ptreq(s->op.seq.y->op.seq.x, e1, "seqn 3 second");
	mu_assert_ptreq(s->op.seq.y->op.seq.y, e2, "seqn 3 third");
	rz_il_op_effect_free(s);

	// n = 4 ==> nested seq with recursion in the second op and no confusion:
	// (seq e0 (seq e1 (seq e2 e3)))
	e0 = rz_il_op_new_goto("beach");
	e1 = rz_il_op_new_goto("beach2");
	e2 = rz_il_op_new_goto("beach3");
	RzILOpEffect *e3 = rz_il_op_new_goto("beach3");
	s = rz_il_op_new_seqn(4, e0, e1, e2, e3);
	mu_assert_notnull(s, "seqn 4");
	mu_assert_eq(s->code, RZ_IL_OP_SEQ, "seqn 4 seq");
	mu_assert_ptreq(s->op.seq.x, e0, "seqn 4 first");
	mu_assert_eq(s->op.seq.y->code, RZ_IL_OP_SEQ, "seqn 4 second seq");
	mu_assert_ptreq(s->op.seq.y->op.seq.x, e1, "seqn 4 second");
	mu_assert_eq(s->op.seq.y->op.seq.y->code, RZ_IL_OP_SEQ, "seqn 4 third seq");
	mu_assert_ptreq(s->op.seq.y->op.seq.y->op.seq.x, e2, "seqn 4 third");
	mu_assert_ptreq(s->op.seq.y->op.seq.y->op.seq.y, e3, "seqn 4 fourth");
	rz_il_op_effect_free(s);

	mu_end;
}

static bool test_il_sort_pure_eq() {
	bool r = rz_il_sort_pure_eq(rz_il_sort_pure_bool(), rz_il_sort_pure_bool());
	mu_assert_true(r, "sort eq");
	r = rz_il_sort_pure_eq(rz_il_sort_pure_bv(32), rz_il_sort_pure_bv(32));
	mu_assert_true(r, "sort eq");
	r = rz_il_sort_pure_eq(rz_il_sort_pure_bv(32), rz_il_sort_pure_bv(31));
	mu_assert_false(r, "sort eq");
	r = rz_il_sort_pure_eq(rz_il_sort_pure_bool(), rz_il_sort_pure_bv(32));
	mu_assert_false(r, "sort eq");
	r = rz_il_sort_pure_eq(rz_il_sort_pure_bv(32), rz_il_sort_pure_bool());
	mu_assert_false(r, "sort eq");
	mu_end;
}

static bool test_il_value_eq() {
	RzILVal *b0 = rz_il_value_new_bool(rz_il_bool_new(false));
	RzILVal *b0_dup = rz_il_value_new_bool(rz_il_bool_new(false));
	RzILVal *b1 = rz_il_value_new_bool(rz_il_bool_new(true));
	RzILVal *bv16_42 = rz_il_value_new_bitv(rz_bv_new_from_ut64(16, 42));
	RzILVal *bv16_42_dup = rz_il_value_new_bitv(rz_bv_new_from_ut64(16, 42));
	RzILVal *bv16_43 = rz_il_value_new_bitv(rz_bv_new_from_ut64(16, 43));
	RzILVal *bv8_42 = rz_il_value_new_bitv(rz_bv_new_from_ut64(8, 42));
	RzFloat *canonical_inf = rz_float_new_inf(RZ_FLOAT_IEEE754_BIN_80, false);
	RzFloat *largest_finite = rz_float_pred(canonical_inf);
	RzFloat *pseudo_inf = rz_float_succ(largest_finite);
	RzILVal *canonical_inf_val = rz_il_value_new_float(canonical_inf);
	RzILVal *pseudo_inf_val = rz_il_value_new_float(pseudo_inf);

	mu_assert_true(rz_il_value_eq(b0, b0), "eq");
	mu_assert_true(rz_il_value_eq(b0, b0_dup), "eq");
	mu_assert_true(rz_il_value_eq(bv16_42, bv16_42), "eq");
	mu_assert_true(rz_il_value_eq(bv16_42, bv16_42_dup), "eq");
	mu_assert_true(rz_il_value_eq(canonical_inf_val, pseudo_inf_val), "canonical and pseudo float infinity eq");
	mu_assert_true(rz_il_value_eq(pseudo_inf_val, canonical_inf_val), "float infinity eq is symmetric");

	mu_assert_false(rz_il_value_eq(b0, b1), "not eq");
	mu_assert_false(rz_il_value_eq(b0, bv16_42), "not eq");
	mu_assert_false(rz_il_value_eq(bv16_42, bv16_43), "not eq");
	mu_assert_false(rz_il_value_eq(bv16_42, bv8_42), "not eq");

	rz_il_value_free(b0);
	rz_il_value_free(b0_dup);
	rz_il_value_free(b1);
	rz_il_value_free(bv16_42);
	rz_il_value_free(bv16_42_dup);
	rz_il_value_free(bv16_43);
	rz_il_value_free(bv8_42);
	rz_il_value_free(canonical_inf_val);
	rz_il_value_free(pseudo_inf_val);
	rz_float_free(largest_finite);

	mu_end;
}

/**
 * Every op which has a dynamic rounding mode must own it, also after it was duplicated.
 */
static bool test_il_pure_dup_rmode() {
#define F32 rz_il_op_new_float_from_f32(1.0f)
#define BV  rz_il_op_new_bitv_from_ut64(32, 2)
	RzILOpPure *ops[] = {
		rz_il_op_new_fround_dyn_rmode(BV, F32),
		rz_il_op_new_fsqrt_dyn_rmode(BV, F32),
		rz_il_op_new_frsqrt_dyn_rmode(BV, F32),
		rz_il_op_new_fcast_int_dyn_rmode(32, BV, F32),
		rz_il_op_new_fcast_sint_dyn_rmode(32, BV, F32),
		rz_il_op_new_fcast_float_dyn_rmode(RZ_FLOAT_IEEE754_BIN_32, BV, BV),
		rz_il_op_new_fcast_sfloat_dyn_rmode(RZ_FLOAT_IEEE754_BIN_32, BV, BV),
		rz_il_op_new_fconvert_dyn_rmode(RZ_FLOAT_IEEE754_BIN_64, BV, F32),
		rz_il_op_new_fadd_dyn_rmode(BV, F32, F32),
		rz_il_op_new_fmad_dyn_rmode(BV, F32, F32, F32),
		rz_il_op_new_fcompound_dyn_rmode(BV, F32, BV),
	};
#undef F32
#undef BV
	for (size_t i = 0; i < RZ_ARRAY_SIZE(ops); i++) {
		mu_assert_notnull(ops[i], "op");
		RzILOpPure *dup = rz_il_op_pure_dup(ops[i]);
		mu_assert_notnull(dup, "dup");
		RzStrBuf expected, actual;
		rz_strbuf_init(&expected);
		rz_strbuf_init(&actual);
		rz_il_op_pure_stringify(ops[i], &expected, false);
		// The duplicate must still be complete when the original is gone.
		rz_il_op_pure_free(ops[i]);
		rz_il_op_pure_stringify(dup, &actual, false);
		mu_assert_streq(rz_strbuf_get(&actual), rz_strbuf_get(&expected), "dup is equal");
		rz_strbuf_fini(&expected);
		rz_strbuf_fini(&actual);
		rz_il_op_pure_free(dup);
	}
	mu_end;
}

/**
 * rz_il_op_new_ite() accepts a missing branch, so such an op can also be duplicated.
 */
static bool test_il_pure_dup_ite() {
	for (int missing = 0; missing < 3; missing++) {
		RzILOpPure *op = rz_il_op_new_ite(rz_il_op_new_b1(),
			missing == 1 ? NULL : rz_il_op_new_bitv_from_ut64(8, 1),
			missing == 2 ? NULL : rz_il_op_new_bitv_from_ut64(8, 2));
		mu_assert_notnull(op, "op");
		RzILOpPure *dup = rz_il_op_pure_dup(op);
		mu_assert_notnull(dup, "dup");
		mu_assert_eq(dup->code, RZ_IL_OP_ITE, "code");
		mu_assert_eq(dup->op.ite.condition->code, RZ_IL_OP_B1, "condition");
		if (missing == 1) {
			mu_assert_null(dup->op.ite.x, "missing x");
		} else {
			mu_assert_eq(rz_bv_to_ut64(dup->op.ite.x->op.bitv.value), 1, "x");
		}
		if (missing == 2) {
			mu_assert_null(dup->op.ite.y, "missing y");
		} else {
			mu_assert_eq(rz_bv_to_ut64(dup->op.ite.y->op.bitv.value), 2, "y");
		}
		rz_il_op_pure_free(op);
		rz_il_op_pure_free(dup);
	}
	mu_end;
}

static ut32 logged;

static void count_log(const char *output, const char *funcname, const char *filename,
	ut32 lineno, RzLogLevel level, const char *tag, const char *fmtstr, ...) {
	logged++;
}

static bool test_il_effect_label_dup() {
	RzILEffectLabel *label = rz_il_effect_label_new("beach", EFFECT_LABEL_ADDR);
	mu_assert_notnull(label, "label");

	// no address yet, like after rz_il_vm_create_label_lazy()
	logged = 0;
	rz_log_add_callback(count_log);
	RzILEffectLabel *dup = rz_il_effect_label_dup(label);
	rz_log_del_callback(count_log);
	mu_assert_notnull(dup, "dup");
	mu_assert_eq(logged, 0, "a missing address is valid");
	mu_assert_streq(dup->label_id, "beach", "name");
	mu_assert_eq(dup->type, EFFECT_LABEL_ADDR, "type");
	mu_assert_null(dup->addr, "address");
	rz_il_effect_label_free(dup);

	label->addr = rz_bv_new_from_ut64(32, 0x1234);
	dup = rz_il_effect_label_dup(label);
	mu_assert_notnull(dup, "dup");
	mu_assert_ptrneq(dup->addr, label->addr, "address is a copy");
	mu_assert_eq(rz_bv_to_ut64(dup->addr), 0x1234, "address");
	rz_il_effect_label_free(dup);
	rz_il_effect_label_free(label);

	label = rz_il_effect_label_new("hook", EFFECT_LABEL_HOOK);
	label->hook = &logged;
	dup = rz_il_effect_label_dup(label);
	mu_assert_notnull(dup, "dup");
	mu_assert_ptreq(dup->hook, &logged, "hook");
	rz_il_effect_label_free(dup);
	rz_il_effect_label_free(label);
	mu_end;
}

/**
 * The Odin implementation in librz/il/odin/abi.odin relies on these layouts and values.
 */
static bool test_rz_il_layout() {
	mu_assert_eq(RZ_IL_OP_PURE_MAX, 68, "number of pure ops");
	mu_assert_eq(RZ_IL_OP_EFFECT_MAX, 11, "number of effect ops");
	mu_assert_eq(RZ_IL_OP_LOADW, 67, "last pure op");
	mu_assert_eq(RZ_IL_OP_BRANCH, 10, "last effect op");
	mu_assert_eq(RZ_IL_TYPE_PURE_FLOAT, 2, "last pure type");
	mu_assert_eq(RZ_IL_TYPE_EFFECT_DATA, 1, "data effect flag");
	mu_assert_eq(RZ_IL_TYPE_EFFECT_CTRL, 2, "control effect flag");
	mu_assert_eq(RZ_IL_VAR_KIND_LOCAL_PURE, 2, "last variable kind");
	mu_assert_eq(EFFECT_LABEL_HOOK, 2, "last label type");
	mu_assert_eq(RZ_IL_EVENT_VAR_WRITE, 5, "last event");
	mu_assert_eq(RZ_IL_EVENT_EXC_DIV_ZERO, 1 << 1, "first exception");
	mu_assert_eq(RZ_IL_EVENT_EXC_FP_INEXACT, 1 << 6, "last exception");
	if (sizeof(size_t) != 8) {
		mu_end;
	}
	mu_assert_eq(sizeof(RzILBool), 1, "size of RzILBool");
	mu_assert_eq(sizeof(RzILSortPure), 8, "size of RzILSortPure");
	mu_assert_eq(sizeof(RzILVal), 16, "size of RzILVal");
	mu_assert_eq(sizeof(RzILVar), 16, "size of RzILVar");
	mu_assert_eq(sizeof(RzILVarSet), 16, "size of RzILVarSet");
	mu_assert_eq(sizeof(RzILEffectLabel), 24, "size of RzILEffectLabel");
	mu_assert_eq(sizeof(RzILMem), 16, "size of RzILMem");
	mu_assert_eq(sizeof(RzILOpArgFloatRMode), 16, "size of RzILOpArgFloatRMode");
	mu_assert_eq(sizeof(RzILOpPure), 48, "size of RzILOpPure");
	mu_assert_eq(sizeof(RzILOpEffect), 40, "size of RzILOpEffect");
	mu_assert_eq(sizeof(RzILStringifyCtx), 16, "size of RzILStringifyCtx");
	mu_assert_eq(sizeof(RzILEvent), 40, "size of RzILEvent");
	mu_assert_eq(sizeof(RzILVM), 184, "size of RzILVM");
	mu_assert_eq(sizeof(RzILRegBindingItem), 16, "size of RzILRegBindingItem");
	mu_assert_eq(sizeof(RzILRegBinding), 16, "size of RzILRegBinding");
	mu_assert_eq(offsetof(RzILSortPure, props), 4, "offset of RzILSortPure.props");
	mu_assert_eq(offsetof(RzILVal, data), 8, "offset of RzILVal.data");
	mu_assert_eq(offsetof(RzILVar, sort), 8, "offset of RzILVar.sort");
	mu_assert_eq(offsetof(RzILVarSet, contents), 8, "offset of RzILVarSet.contents");
	mu_assert_eq(offsetof(RzILEffectLabel, addr), 8, "offset of RzILEffectLabel.addr");
	mu_assert_eq(offsetof(RzILEffectLabel, hook), 8, "offset of RzILEffectLabel.hook");
	mu_assert_eq(offsetof(RzILEffectLabel, type), 16, "offset of RzILEffectLabel.type");
	mu_assert_eq(offsetof(RzILMem, key_len), 8, "offset of RzILMem.key_len");
	mu_assert_eq(offsetof(RzILOpArgFloatRMode, value), 8, "offset of RzILOpArgFloatRMode.value");
	mu_assert_eq(offsetof(RzILOpPure, op), 8, "offset of RzILOpPure.op");
	mu_assert_eq(offsetof(RzILOpPure, op.var.hash), 16, "offset of RzILOpPure.op.var.hash");
	mu_assert_eq(offsetof(RzILOpPure, op.var.kind), 24, "offset of RzILOpPure.op.var.kind");
	mu_assert_eq(offsetof(RzILOpPure, op.ite.x), 16, "offset of RzILOpPure.op.ite.x");
	mu_assert_eq(offsetof(RzILOpPure, op.ite.y), 24, "offset of RzILOpPure.op.ite.y");
	mu_assert_eq(offsetof(RzILOpPure, op.let.hash), 16, "offset of RzILOpPure.op.let.hash");
	mu_assert_eq(offsetof(RzILOpPure, op.let.exp), 24, "offset of RzILOpPure.op.let.exp");
	mu_assert_eq(offsetof(RzILOpPure, op.let.body), 32, "offset of RzILOpPure.op.let.body");
	mu_assert_eq(offsetof(RzILOpPure, op.booland.y), 16, "offset of RzILOpPure.op.booland.y");
	mu_assert_eq(offsetof(RzILOpPure, op.add.y), 16, "offset of RzILOpPure.op.add.y");
	mu_assert_eq(offsetof(RzILOpPure, op.eq.y), 16, "offset of RzILOpPure.op.eq.y");
	mu_assert_eq(offsetof(RzILOpPure, op.forder.y), 16, "offset of RzILOpPure.op.forder.y");
	mu_assert_eq(offsetof(RzILOpPure, op.shiftl.x), 16, "offset of RzILOpPure.op.shiftl.x");
	mu_assert_eq(offsetof(RzILOpPure, op.shiftl.y), 24, "offset of RzILOpPure.op.shiftl.y");
	mu_assert_eq(offsetof(RzILOpPure, op.cast.fill), 16, "offset of RzILOpPure.op.cast.fill");
	mu_assert_eq(offsetof(RzILOpPure, op.cast.val), 24, "offset of RzILOpPure.op.cast.val");
	mu_assert_eq(offsetof(RzILOpPure, op.append.low), 16, "offset of RzILOpPure.op.append.low");
	mu_assert_eq(offsetof(RzILOpPure, op.load.key), 16, "offset of RzILOpPure.op.load.key");
	mu_assert_eq(offsetof(RzILOpPure, op.loadw.key), 16, "offset of RzILOpPure.op.loadw.key");
	mu_assert_eq(offsetof(RzILOpPure, op.loadw.n_bits), 24, "offset of RzILOpPure.op.loadw.n_bits");
	mu_assert_eq(offsetof(RzILOpPure, op.float_.bv), 16, "offset of RzILOpPure.op.float_.bv");
	mu_assert_eq(offsetof(RzILOpPure, op.fcast_int.rmode), 16, "offset of RzILOpPure.op.fcast_int.rmode");
	mu_assert_eq(offsetof(RzILOpPure, op.fcast_int.f), 32, "offset of RzILOpPure.op.fcast_int.f");
	mu_assert_eq(offsetof(RzILOpPure, op.fcast_float.rmode), 16, "offset of RzILOpPure.op.fcast_float.rmode");
	mu_assert_eq(offsetof(RzILOpPure, op.fcast_float.bv), 32, "offset of RzILOpPure.op.fcast_float.bv");
	mu_assert_eq(offsetof(RzILOpPure, op.fconvert.rmode), 16, "offset of RzILOpPure.op.fconvert.rmode");
	mu_assert_eq(offsetof(RzILOpPure, op.fconvert.f), 32, "offset of RzILOpPure.op.fconvert.f");
	mu_assert_eq(offsetof(RzILOpPure, op.frequal.y), 12, "offset of RzILOpPure.op.frequal.y");
	mu_assert_eq(offsetof(RzILOpPure, op.fexcept.x), 16, "offset of RzILOpPure.op.fexcept.x");
	mu_assert_eq(offsetof(RzILOpPure, op.fround.f), 24, "offset of RzILOpPure.op.fround.f");
	mu_assert_eq(offsetof(RzILOpPure, op.fadd.x), 24, "offset of RzILOpPure.op.fadd.x");
	mu_assert_eq(offsetof(RzILOpPure, op.fadd.y), 32, "offset of RzILOpPure.op.fadd.y");
	mu_assert_eq(offsetof(RzILOpPure, op.fmad.x), 24, "offset of RzILOpPure.op.fmad.x");
	mu_assert_eq(offsetof(RzILOpPure, op.fmad.y), 32, "offset of RzILOpPure.op.fmad.y");
	mu_assert_eq(offsetof(RzILOpPure, op.fmad.z), 40, "offset of RzILOpPure.op.fmad.z");
	mu_assert_eq(offsetof(RzILOpPure, op.fcompound.f), 24, "offset of RzILOpPure.op.fcompound.f");
	mu_assert_eq(offsetof(RzILOpPure, op.fcompound.n), 32, "offset of RzILOpPure.op.fcompound.n");
	mu_assert_eq(offsetof(RzILOpEffect, op), 8, "offset of RzILOpEffect.op");
	mu_assert_eq(offsetof(RzILOpEffect, op.set.hash), 16, "offset of RzILOpEffect.op.set.hash");
	mu_assert_eq(offsetof(RzILOpEffect, op.set.is_local), 24, "offset of RzILOpEffect.op.set.is_local");
	mu_assert_eq(offsetof(RzILOpEffect, op.set.x), 32, "offset of RzILOpEffect.op.set.x");
	mu_assert_eq(offsetof(RzILOpEffect, op.seq.y), 16, "offset of RzILOpEffect.op.seq.y");
	mu_assert_eq(offsetof(RzILOpEffect, op.blk.data_eff), 16, "offset of RzILOpEffect.op.blk.data_eff");
	mu_assert_eq(offsetof(RzILOpEffect, op.blk.ctrl_eff), 24, "offset of RzILOpEffect.op.blk.ctrl_eff");
	mu_assert_eq(offsetof(RzILOpEffect, op.repeat.data_eff), 16, "offset of RzILOpEffect.op.repeat.data_eff");
	mu_assert_eq(offsetof(RzILOpEffect, op.branch.true_eff), 16, "offset of RzILOpEffect.op.branch.true_eff");
	mu_assert_eq(offsetof(RzILOpEffect, op.branch.false_eff), 24, "offset of RzILOpEffect.op.branch.false_eff");
	mu_assert_eq(offsetof(RzILOpEffect, op.store.key), 16, "offset of RzILOpEffect.op.store.key");
	mu_assert_eq(offsetof(RzILOpEffect, op.store.value), 24, "offset of RzILOpEffect.op.store.value");
	mu_assert_eq(offsetof(RzILOpEffect, op.storew.key), 16, "offset of RzILOpEffect.op.storew.key");
	mu_assert_eq(offsetof(RzILOpEffect, op.storew.value), 24, "offset of RzILOpEffect.op.storew.value");
	mu_assert_eq(offsetof(RzILStringifyCtx, indent_inc), 8, "offset of RzILStringifyCtx.indent_inc");
	mu_assert_eq(offsetof(RzILEvent, data), 8, "offset of RzILEvent.data");
	mu_assert_eq(offsetof(RzILEvent, data.pc_write.new_pc), 16, "offset of RzILEvent.data.pc_write.new_pc");
	mu_assert_eq(offsetof(RzILEvent, data.mem_read.address), 16, "offset of RzILEvent.data.mem_read.address");
	mu_assert_eq(offsetof(RzILEvent, data.mem_read.value), 24, "offset of RzILEvent.data.mem_read.value");
	mu_assert_eq(offsetof(RzILEvent, data.mem_write.address), 16, "offset of RzILEvent.data.mem_write.address");
	mu_assert_eq(offsetof(RzILEvent, data.mem_write.old_value), 24, "offset of RzILEvent.data.mem_write.old_value");
	mu_assert_eq(offsetof(RzILEvent, data.mem_write.new_value), 32, "offset of RzILEvent.data.mem_write.new_value");
	mu_assert_eq(offsetof(RzILEvent, data.var_read.value), 16, "offset of RzILEvent.data.var_read.value");
	mu_assert_eq(offsetof(RzILEvent, data.var_write.old_value), 16, "offset of RzILEvent.data.var_write.old_value");
	mu_assert_eq(offsetof(RzILEvent, data.var_write.new_value), 24, "offset of RzILEvent.data.var_write.new_value");
	mu_assert_eq(offsetof(RzILVM, local_vars), 16, "offset of RzILVM.local_vars");
	mu_assert_eq(offsetof(RzILVM, local_pure_vars), 32, "offset of RzILVM.local_pure_vars");
	mu_assert_eq(offsetof(RzILVM, vm_memory), 48, "offset of RzILVM.vm_memory");
	mu_assert_eq(offsetof(RzILVM, val_count), 104, "offset of RzILVM.val_count");
	mu_assert_eq(offsetof(RzILVM, lab_count), 108, "offset of RzILVM.lab_count");
	mu_assert_eq(offsetof(RzILVM, addr_size), 112, "offset of RzILVM.addr_size");
	mu_assert_eq(offsetof(RzILVM, vm_global_label_table), 120, "offset of RzILVM.vm_global_label_table");
	mu_assert_eq(offsetof(RzILVM, vm_local_label_table), 128, "offset of RzILVM.vm_local_label_table");
	mu_assert_eq(offsetof(RzILVM, pc), 136, "offset of RzILVM.pc");
	mu_assert_eq(offsetof(RzILVM, op_handler_pure_table), 144, "offset of RzILVM.op_handler_pure_table");
	mu_assert_eq(offsetof(RzILVM, op_handler_effect_table), 152, "offset of RzILVM.op_handler_effect_table");
	mu_assert_eq(offsetof(RzILVM, events), 160, "offset of RzILVM.events");
	mu_assert_eq(offsetof(RzILVM, big_endian), 168, "offset of RzILVM.big_endian");
	mu_assert_eq(offsetof(RzILVM, halt_exceptions), 172, "offset of RzILVM.halt_exceptions");
	mu_assert_eq(offsetof(RzILVM, halt), 176, "offset of RzILVM.halt");
	mu_assert_eq(offsetof(RzILRegBindingItem, size), 8, "offset of RzILRegBindingItem.size");
	mu_assert_eq(offsetof(RzILRegBinding, regs), 8, "offset of RzILRegBinding.regs");
	mu_end;
}

static bool test_il_float_stringify_exception(void) {
	mu_assert_streq(rz_il_float_stringify_exception(RZ_FLOAT_E_INVALID_OP), "e_invalid_op", "invalid op");
	mu_assert_streq(rz_il_float_stringify_exception(RZ_FLOAT_E_DIV_ZERO), "e_div_zero", "division by zero");
	mu_assert_streq(rz_il_float_stringify_exception(RZ_FLOAT_E_OVERFLOW), "e_overflow", "overflow");
	mu_assert_streq(rz_il_float_stringify_exception(RZ_FLOAT_E_UNDERFLOW), "e_underflow", "underflow");
	mu_assert_streq(rz_il_float_stringify_exception(RZ_FLOAT_E_INEXACT), "e_inexact", "inexact");
	mu_assert_streq(rz_il_float_stringify_exception(RZ_FLOAT_E_OVERFLOW | RZ_FLOAT_E_INEXACT), "e_unk", "more than one");
	mu_end;
}

bool all_tests() {
	mu_run_test(test_rz_il_layout);
	mu_run_test(test_il_float_stringify_exception);
	mu_run_test(test_il_bool_init);
	mu_run_test(test_il_bool_logic);
	mu_run_test(test_il_mem_load);
	mu_run_test(test_il_mem_store);
	mu_run_test(test_il_mem_loadw);
	mu_run_test(test_il_mem_storew);
	mu_run_test(test_il_mem_wrap);
	mu_run_test(test_il_mem_upper_half);
	mu_run_test(test_il_seqn);
	mu_run_test(test_il_sort_pure_eq);
	mu_run_test(test_il_value_eq);
	mu_run_test(test_il_pure_dup_rmode);
	mu_run_test(test_il_pure_dup_ite);
	mu_run_test(test_il_effect_label_dup);
	return tests_passed != tests_run;
}

mu_main(all_tests)
