// SPDX-FileCopyrightText: 2023 Siddharth Mishra <admin@brightprogrammer.in>
// SPDX-FileCopyrightText: 2024 Billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

/** \brief Bit \p n of the 8-bit value \p x. */
static inline RzILOpBool *pic_il_bit(RZ_OWN RzILOpPure *x, ut32 n) {
	return NON_ZERO(LOGAND(x, U8(1 << n)));
}

/**
 * \brief Add two 8-bit values and a carry.
 * \param carry 16-bit value 0 or 1
 *
 * Sets the local variable `_res` to the result and `_c`, `_dc` and `_ov` to the
 * carry, the carry out of bit 3 and the signed overflow. A subtraction is the
 * addition of the complement and a carry of 1, so that the carries are inverted
 * borrows, as in the status register.
 */
static RzILOpEffect *pic_il_add(RZ_OWN RzILOpPure *a, RZ_OWN RzILOpPure *b, RZ_OWN RzILOpPure *carry) {
	return SEQ7(
		SETL("_a", a),
		SETL("_b", b),
		SETL("_sum", ADD(ADD(UNSIGNED(16, VARL("_a")), UNSIGNED(16, VARL("_b"))), carry)),
		SETL("_res", UNSIGNED(8, VARL("_sum"))),
		SETL("_c", NON_ZERO(LOGAND(VARL("_sum"), U16(0x100)))),
		SETL("_dc", pic_il_bit(LOGXOR(LOGXOR(VARL("_a"), VARL("_b")), VARL("_res")), 4)),
		SETL("_ov", MSB(LOGAND(LOGXOR(VARL("_a"), VARL("_res")), LOGXOR(VARL("_b"), VARL("_res"))))));
}

/** \brief \p condition as the value of bit \p n in an 8-bit value. */
static inline RzILOpPure *pic_il_flag(RZ_OWN RzILOpBool *condition, ut32 n) {
	return ITE(condition, U8(1 << n), U8(0));
}

/** \brief Set or clear bit \p n of an 8-bit value. */
static inline RzILOpPure *pic_il_bit_set(RZ_OWN RzILOpPure *x, ut32 n, bool set) {
	return set ? LOGOR(x, U8(1 << n)) : LOGAND(x, U8((ut8) ~(1 << n)));
}
