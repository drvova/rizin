// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_reg.h>
#include <rz_util.h>

// The arenas can have another size than the profile needs, e.g. after rz_reg_arena_shrink().
static bool is_in_arena(const RzRegArena *arena, const RzRegItem *item) {
	int end = BITS2BYTES(item->offset + item->size);
	if (arena && arena->bytes && end <= arena->size) {
		return true;
	}
	RZ_LOG_ERROR("reg: index (%d) exceeds arena size (%d)\n", end, arena ? arena->size : 0);
	return false;
}

/**
 * \brief      Read the value of the given register as a bit vector
 *
 * \param      reg   The register profile
 * \param      item  The register item
 *
 * \return     On success returns a valid pointer, otherwise NULL
 */
RZ_API RZ_OWN RzBitVector *rz_reg_get_bv(RZ_NONNULL RzReg *reg, RZ_NONNULL RzRegItem *item) {
	rz_return_val_if_fail(reg && item, NULL);
	if (item->offset < 0) {
		return rz_bv_new_zero(item->size);
	}
	RzRegArena *arena = reg->regset[item->arena].arena;
	if (!is_in_arena(arena, item)) {
		return NULL;
	}
	if (item->size == 1 && (item->offset % 8)) {
		// a single-bit, non-byte-aligned register (e.g. a status-word flag) is
		// stored at a fixed physical bit position, independent of endianness.
		RzBitVector *bv = rz_bv_new(1);
		if (!bv) {
			return NULL;
		}
		bool bit = (arena->bytes[item->offset / 8] >> (item->offset % 8)) & 1;
		rz_bv_set(bv, 0, bit);
		return bv;
	}
	if (reg->big_endian) {
		int offset = item->offset;
		if (!(offset % 8) && item->size > 8 && item->size % 8) {
			// The unused bits are the upper ones of the first byte, where rz_reg_set_bv() leaves them.
			offset += 8 - item->size % 8;
		}
		return rz_bv_new_from_bytes_be(arena->bytes, offset, item->size);
	} else {
		return rz_bv_new_from_bytes_le(arena->bytes, item->offset, item->size);
	}
}

/**
 * \brief      Gets the register value based on the given register item
 *
 * \param      reg   The register profile
 * \param      item  The register item
 *
 * \return     Value stored in the register
 */
RZ_API ut64 rz_reg_get_value(RZ_NONNULL RzReg *reg, RZ_NONNULL RzRegItem *item) {
	rz_return_val_if_fail(reg && item, 0);
	if (item->offset < 0) {
		return 0ll;
	}
	RzBitVector *bv = rz_reg_get_bv(reg, item);
	if (!bv) {
		return 0;
	}
	ut64 value = rz_bv_to_ut64(bv);
	rz_bv_free(bv);
	return value;
}

/**
 * \brief      Gets the register value based on the given register role
 *
 * \param      reg   The register profile
 * \param      item  The register item
 *
 * \return     Value stored in the register
 */
RZ_API ut64 rz_reg_get_value_by_role(RZ_NONNULL RzReg *reg, RzRegisterId role) {
	rz_return_val_if_fail(reg, 0);
	RzRegItem *ri = rz_reg_get_by_role(reg, role);
	if (!ri) {
		return 0;
	}
	return rz_reg_get_value(reg, ri);
}

static void set_bit(RzRegArena *arena, const RzRegItem *item, bool value) {
	ut8 *buf = arena->bytes + item->offset / 8;
	ut8 mask = 1 << (item->offset % 8);
	*buf = value ? *buf | mask : *buf & ~mask;
}

/**
 * \brief      Set the value of the given register from the given bit vector
 *
 * \param      reg   The register profile
 * \param      item  The register item
 * \param[in]  bv    The bitvector to set
 *
 * \return     On success returns true, otherwise false
 */
RZ_API bool rz_reg_set_bv(RZ_NONNULL RzReg *reg, RZ_NONNULL RzRegItem *item, RZ_NONNULL const RzBitVector *bv) {
	rz_return_val_if_fail(reg && item && bv, false);
	if (rz_reg_is_readonly(reg, item) || item->offset < 0) {
		return true;
	}
	if (rz_bv_len(bv) != item->size) {
		return false;
	}
	RzRegArena *arena = reg->regset[item->arena].arena;
	if (!is_in_arena(arena, item)) {
		return false;
	}
	if (item->offset % 8) {
		// TODO: this needs a bit offset arg in rz_bv_set_to_bytes_be()
		if (item->size == 1) {
			// workaround for flags edge-case while the offset mentioned above is not implemented yet
			set_bit(arena, item, rz_bv_to_ut64(bv));
			return true;
		}
		RZ_LOG_ERROR("reg: failed to set bitvector for non-byte-aligned regs (not yet supported).\n");
		return false;
	}

	int boff = item->offset / 8;
	if (reg->big_endian) {
		ut8 *buf = arena->bytes + boff;
		// The unused bits of the first byte can belong to other registers, but rz_bv_set_to_bytes_be() clears them.
		ut8 unused = item->size % 8 ? buf[0] & (0xff << (item->size % 8)) : 0;
		rz_bv_set_to_bytes_be(bv, buf);
		buf[0] |= unused;
	} else {
		rz_bv_set_to_bytes_le(bv, arena->bytes + boff);
	}
	return true;
}

/**
 * \brief      Sets the register value based on the given register item and value
 *
 * \param      reg    The register profile
 * \param      item   The register item
 * \param      value  The value to set
 *
 * \return     On success returns true, otherwise false
 */
RZ_API bool rz_reg_set_value(RZ_NONNULL RzReg *reg, RZ_NONNULL RzRegItem *item, ut64 value) {
	rz_return_val_if_fail(reg && item, false);
	if (rz_reg_is_readonly(reg, item) || item->offset < 0) {
		return true;
	}

	RzBitVector *bv = rz_bv_new_from_ut64(item->size, value);
	if (!bv) {
		RZ_LOG_ERROR("reg: failed to allocate RzBitVector for register write\n");
		return false;
	}

	bool res = rz_reg_set_bv(reg, item, bv);
	rz_bv_free(bv);
	return res;
}

/**
 * \brief      Sets the register value based on the given register role and value
 *
 * \param      reg    The register profile
 * \param      role   The register role
 * \param      value  The value to set
 *
 * \return     On success returns true, otherwise false
 */
RZ_API bool rz_reg_set_value_by_role(RZ_NONNULL RzReg *reg, RzRegisterId role, ut64 value) {
	rz_return_val_if_fail(reg, false);
	RzRegItem *ri = rz_reg_get_by_role(reg, role);
	if (!ri) {
		return false;
	}
	return ri ? rz_reg_set_value(reg, ri, value) : false;
}
