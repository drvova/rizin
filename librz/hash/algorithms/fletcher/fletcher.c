// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

#include "fletcher.h"
#include <rz_util.h>

// Number of values that can be added before the sums have to be reduced.
#define FLETCHER16_BLOCK 5802
#define FLETCHER32_BLOCK 180

// Fletcher 8

bool rz_fletcher8_init(RzFletcher8 *ctx) {
	rz_return_val_if_fail(ctx, false);
	memset(ctx, 0, sizeof(RzFletcher8));
	return true;
}

bool rz_fletcher8_update(RzFletcher8 *ctx, const ut8 *data, size_t len) {
	rz_return_val_if_fail(ctx && data, false);
	for (size_t i = 0; i < len; i++) {
		ctx->low += data[i];
		ctx->low = (ctx->low & 0xff) + (ctx->low >> 8);
		ctx->high += ctx->low;
		ctx->high = (ctx->high & 0xff) + (ctx->high >> 8);
	}
	return true;
}

bool rz_fletcher8_final(ut8 *digest, RzFletcher8 *ctx) {
	rz_return_val_if_fail(ctx && digest, false);
	rz_write_le8(digest, (ctx->low & 0xff));
	return true;
}

// Fletcher 16

bool rz_fletcher16_init(RzFletcher16 *ctx) {
	rz_return_val_if_fail(ctx, false);
	memset(ctx, 0, sizeof(RzFletcher16));
	return true;
}

bool rz_fletcher16_update(RzFletcher16 *ctx, const ut8 *data, size_t len) {
	rz_return_val_if_fail(ctx && data, false);
	while (len > 0) {
		size_t count = RZ_MIN(len, FLETCHER16_BLOCK);
		for (size_t i = 0; i < count; i++) {
			ctx->low += data[i];
			ctx->high += ctx->low;
		}
		ctx->low %= 0xff;
		ctx->high %= 0xff;
		data += count;
		len -= count;
	}
	return true;
}

bool rz_fletcher16_final(ut8 *digest, RzFletcher16 *ctx) {
	rz_return_val_if_fail(ctx && digest, false);
	ctx->low %= 0xff;
	ctx->high %= 0xff;
	rz_write_le16(digest, (ctx->high << 8 | ctx->low));
	return true;
}

// Fletcher 32

bool rz_fletcher32_init(RzFletcher32 *ctx) {
	rz_return_val_if_fail(ctx, false);
	memset(ctx, 0, sizeof(RzFletcher32));
	return true;
}

static void fletcher32_add(RzFletcher32 *ctx, ut16 value) {
	ctx->low += value;
	ctx->high += ctx->low;
}

static void fletcher32_reduce(RzFletcher32 *ctx) {
	ctx->low %= UT16_MAX;
	ctx->high %= UT16_MAX;
}

bool rz_fletcher32_update(RzFletcher32 *ctx, const ut8 *data, size_t len) {
	rz_return_val_if_fail(ctx && data, false);
	if (ctx->has_pending && len > 0) {
		const ut8 word[sizeof(ut16)] = { ctx->pending, data[0] };
		fletcher32_add(ctx, rz_read_le16(word));
		fletcher32_reduce(ctx);
		ctx->has_pending = false;
		data++;
		len--;
	}
	while (len >= sizeof(ut16)) {
		size_t count = RZ_MIN(len / sizeof(ut16), FLETCHER32_BLOCK);
		for (size_t i = 0; i < count; i++) {
			fletcher32_add(ctx, rz_read_at_le16(data, i * sizeof(ut16)));
		}
		fletcher32_reduce(ctx);
		data += count * sizeof(ut16);
		len -= count * sizeof(ut16);
	}
	if (len > 0) {
		ctx->pending = data[0];
		ctx->has_pending = true;
	}
	return true;
}

bool rz_fletcher32_final(ut8 *digest, RzFletcher32 *ctx) {
	rz_return_val_if_fail(ctx && digest, false);
	RzFletcher32 sum = *ctx;
	if (sum.has_pending) {
		fletcher32_add(&sum, sum.pending);
	}
	fletcher32_reduce(&sum);
	rz_write_le32(digest, sum.high << 16 | sum.low);
	return true;
}

// Fletcher 64

bool rz_fletcher64_init(RzFletcher64 *ctx) {
	rz_return_val_if_fail(ctx, false);
	memset(ctx, 0, sizeof(RzFletcher64));
	return true;
}

static void fletcher64_add(RzFletcher64 *ctx, ut32 value) {
	ctx->low += value;
	ctx->high += ctx->low;
}

bool rz_fletcher64_update(RzFletcher64 *ctx, const ut8 *data, size_t len) {
	rz_return_val_if_fail(ctx && data, false);
	size_t i = 0;
	if (ctx->pending_size > 0) {
		while (i < len && ctx->pending_size < sizeof(ctx->pending)) {
			ctx->pending[ctx->pending_size++] = data[i++];
		}
		if (ctx->pending_size < sizeof(ctx->pending)) {
			return true;
		}
		fletcher64_add(ctx, rz_read_le32(ctx->pending));
	}
	for (; len - i >= sizeof(ut32); i += sizeof(ut32)) {
		fletcher64_add(ctx, rz_read_at_le32(data, i));
	}
	ctx->pending_size = len - i;
	memcpy(ctx->pending, data + i, ctx->pending_size);
	return true;
}

bool rz_fletcher64_final(ut8 *digest, RzFletcher64 *ctx) {
	rz_return_val_if_fail(ctx && digest, false);
	RzFletcher64 sum = *ctx;
	if (sum.pending_size > 0) {
		// An incomplete word is padded with zeros.
		memset(sum.pending + sum.pending_size, 0, sizeof(sum.pending) - sum.pending_size);
		fletcher64_add(&sum, rz_read_le32(sum.pending));
	}
	rz_write_le64(digest, ((ut64)sum.high << 32) | sum.low);
	return true;
}
