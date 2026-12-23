// SPDX-FileCopyrightText: 2008-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_io.h>
#include <rz_skyline.h>

static void cache_item_free(RzIOCache *cache) {
	if (!cache) {
		return;
	}
	free(cache->data);
	free(cache->odata);
	free(cache);
}

RZ_API bool rz_io_cache_at(RzIO *io, ut64 addr) {
	rz_return_val_if_fail(io, false);
	return rz_skyline_contains(&io->cache_skyline, addr);
}

RZ_API void rz_io_cache_init(RzIO *io) {
	rz_return_if_fail(io);
	rz_pvector_init(&io->cache, (RzPVectorFree)cache_item_free);
	rz_skyline_init(&io->cache_skyline);
	io->cached = 0;
}

RZ_API void rz_io_cache_fini(RzIO *io) {
	rz_return_if_fail(io);
	rz_pvector_fini(&io->cache);
	rz_skyline_fini(&io->cache_skyline);
	io->cached = 0;
}

RZ_API void rz_io_cache_commit(RzIO *io, ut64 from, ut64 to) {
	void **iter;
	RzIOCache *c;
	RzInterval range = (RzInterval){ from, to - from };
	rz_return_if_fail(io);
	rz_pvector_foreach (&io->cache, iter) {
		// if (from <= c->to - 1 && c->from <= to - 1) {
		c = *iter;
		if (rz_itv_overlap(c->itv, range)) {
			int cached = io->cached;
			io->cached = 0;
			if (rz_io_write_at(io, rz_itv_begin(c->itv), c->data, rz_itv_size(c->itv))) {
				c->written = true;
			} else {
				eprintf("Error writing change at 0x%08" PFMT64x "\n", rz_itv_begin(c->itv));
			}
			io->cached = cached;
			// break; // XXX old behavior, revisit this
		}
	}
}

RZ_API void rz_io_cache_reset(RzIO *io, int set) {
	rz_return_if_fail(io);
	io->cached = set;
	rz_pvector_clear(&io->cache);
	rz_skyline_clear(&io->cache_skyline);
}

RZ_API int rz_io_cache_invalidate(RzIO *io, ut64 from, ut64 to) {
	rz_return_val_if_fail(io, 0);
	int invalidated = 0;
	void **iter;
	RzIOCache *c;
	RzInterval range = (RzInterval){ from, to - from };
	rz_pvector_foreach_prev(&io->cache, iter) {
		c = *iter;
		if (rz_itv_overlap(c->itv, range)) {
			int cached = io->cached;
			io->cached = 0;
			rz_io_write_at(io, rz_itv_begin(c->itv), c->odata, rz_itv_size(c->itv));
			io->cached = cached;
			c->written = false;
			rz_pvector_remove_data(&io->cache, c);
			free(c->data);
			free(c->odata);
			free(c);
			invalidated++;
		}
	}
	rz_skyline_clear(&io->cache_skyline);
	rz_pvector_foreach (&io->cache, iter) {
		c = *iter;
		rz_skyline_add(&io->cache_skyline, c->itv, c);
	}
	return invalidated;
}

/// Returns the number of the last bytes of a range which are behind the end of the address space.
static ut64 wrapped_length(ut64 addr, size_t len) {
	return len && addr + (len - 1) < addr ? addr + len : 0;
}

RZ_API bool rz_io_cache_write(RzIO *io, ut64 addr, const ut8 *buf, size_t len) {
	rz_return_val_if_fail(io && buf, false);
	if (!len) {
		// An empty interval at 0 would hide all other entries
		return true;
	}
	RzIOCache *ch = RZ_NEW0(RzIOCache);
	if (!ch) {
		return false;
	}
	const ut64 wrapped_len = wrapped_length(addr, len);
	if (wrapped_len) {
		len -= wrapped_len;
		rz_io_cache_write(io, 0, buf + len, wrapped_len);
	}
	ch->itv = (RzInterval){ addr, len };
	ch->odata = (ut8 *)calloc(1, len + 1);
	if (!ch->odata) {
		free(ch);
		return false;
	}
	ch->data = (ut8 *)calloc(1, len + 1);
	if (!ch->data) {
		free(ch->odata);
		free(ch);
		return false;
	}
	ch->written = false;
	{
		const bool cm = io->cachemode;
		io->cachemode = false;
		rz_io_read_at_mapped(io, addr, ch->odata, len);
		io->cachemode = cm;
	}
	memcpy(ch->data, buf, len);
	rz_pvector_push(&io->cache, ch);
	rz_skyline_add(&io->cache_skyline, ch->itv, ch);
	RzEventIOWrite iow = { addr, buf, len };
	rz_event_send(io->event, RZ_EVENT_IO_WRITE, &iow);
	return true;
}

/**
 * \brief Reads from the IO memory cache.
 *
 * Note: This function skips over wholes in the cache while reading.
 * Example:
 *
 * ```
 * // Write two times 5 bytes. Creates two caches with a hole in between 5-9.
 * rz_io_cache_write(io, 0, (ut8 *)"AAAAA", 5);
 * rz_io_cache_write(io, 10, (ut8 *)"BBBBB", 5);
 *
 * size_t copied = 0;
 * ut8 buf[15] = { 0 };
 * // It reads only 10 bytes, skipping the hole.
 * assert(rz_io_cache_read(io, 0, buf, 15, &copied));
 * assert(copied == 10);
 * assert(memcmp(buf, "AAAAA\0\0\0\0\0BBBBB") == 0);
 * ```
 *
 * \param io The IO instance to read from.
 * \param addr The address to read from.
 * \param buf The buffer with a size of at least \p len bytes to store the data.
 * \param len Number of bytes to read starting at \p addr.
 * \param copied If not NULL, the number of copied bytes are written into it.
 *
 * \return True if at least one byte was copied or \p len is 0. False if nothing is cached.
 */
RZ_API bool rz_io_cache_read(RZ_BORROW RZ_NONNULL RzIO *io,
	ut64 addr,
	RZ_OUT RZ_NONNULL ut8 *buf,
	size_t len,
	RZ_OUT RZ_NULLABLE size_t *copied) {
	rz_return_val_if_fail(io && buf, false);
	RzSkyline *skyline = &io->cache_skyline;
	if (copied) {
		*copied = 0;
	}
	if (!len) {
		return true;
	}
	size_t total = 0;
	const ut64 wrapped_len = wrapped_length(addr, len);
	if (wrapped_len) {
		len -= wrapped_len;
		rz_io_cache_read(io, 0, buf + len, wrapped_len, &total);
	}
	const ut64 last_addr = addr + (len - 1);
	const RzSkylineItem *iter = rz_skyline_get_item_intersect(skyline, addr, len);
	const RzSkylineItem *end = (RzSkylineItem *)skyline->v.a + skyline->v.len;
	for (; iter && iter != end && rz_itv_begin(iter->itv) <= last_addr; iter++) {
		const RzIOCache *cache = iter->user;
		const RzInterval part = rz_itv_intersect(iter->itv, (RzInterval){ addr, len });
		memcpy(buf + (part.addr - addr), cache->data + (part.addr - rz_itv_begin(cache->itv)), part.size);
		total += part.size;
	}
	if (copied) {
		*copied = total;
	}
	return total > 0;
}
