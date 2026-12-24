// SPDX-FileCopyrightText: 2010 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bp.h>
#include <rz_list.h>

// Each address of a trace has one bit in RzBreakpointTrace.bits, which has bitlen bytes.

static bool is_hit(const RzBreakpointTrace *trace, size_t offset) {
	return trace->bits[offset / 8] & (1 << (offset % 8));
}

static void set_hit(RzBreakpointTrace *trace, size_t offset) {
	trace->bits[offset / 8] |= 1 << (offset % 8);
}

RZ_API void rz_bp_traptrace_free(void *ptr) {
	RzBreakpointTrace *trace = ptr;
	free(trace->buffer);
	free(trace->traps);
	free(trace->bits);
	free(trace);
}

/**
 * \brief Create a list that owns its breakpoint traces.
 * \return A new list to free with rz_list_free(), or NULL on allocation failure.
 * Freeing the list also frees the traces it contains.
 */
RZ_API RZ_OWN RzList /*<RzBreakpointTrace *>*/ *rz_bp_traptrace_new(void) {
	RzList *list = rz_list_new();
	if (!list) {
		return NULL;
	}
	list->free = &rz_bp_traptrace_free;
	return list;
}

RZ_API void rz_bp_traptrace_enable(RzBreakpoint *bp, int enable) {
	RzListIter *iter;
	RzBreakpointTrace *trace;
	rz_list_foreach (bp->traces, iter, trace) {
		ut8 *buf = (enable) ? trace->traps : trace->buffer;
		bp->iob.write_at(bp->iob.io, trace->addr, buf, trace->length);
	}
}

/**
 * \brief Forget which addresses were hit, or delete all traces if \p hard is set.
 */
RZ_API void rz_bp_traptrace_reset(RzBreakpoint *bp, int hard) {
	if (hard) {
		rz_list_purge(bp->traces);
		return;
	}
	RzListIter *iter;
	RzBreakpointTrace *trace;
	rz_list_foreach (bp->traces, iter, trace) {
		memset(trace->bits, 0x00, trace->bitlen);
	}
}

// FIX: efficiency
/**
 * \brief Get the first address that was hit in the traces at \p addr, not before \p addr.
 * \return 0 if there is none
 */
RZ_API ut64 rz_bp_traptrace_next(RzBreakpoint *bp, ut64 addr) {
	RzListIter *iter;
	RzBreakpointTrace *trace;
	rz_list_foreach (bp->traces, iter, trace) {
		if (addr >= trace->addr && addr <= trace->addr_end) {
			for (int i = (int)(addr - trace->addr); i < trace->length; i++) {
				if (is_hit(trace, i)) {
					return trace->addr + i;
				}
			}
		}
	}
	return 0LL;
}

/**
 * \brief Fill \p buf with the breakpoint instructions for the addresses beginning at \p addr.
 */
static bool fill_traps(RzBreakpoint *bp, ut64 addr, ut8 *buf, int len) {
	int done = 0;
	while (done < len) {
		const size_t size = rz_bp_get_bytes(bp, addr + done, buf + done, len - done);
		if (!size) {
			return false;
		}
		done += RZ_MIN(size, len - done);
	}
	return true;
}

/**
 * \brief Add a trace of the addresses from \p from up to \p to, which is not part of it.
 * \return false if the original memory or the breakpoint instructions are not available
 */
RZ_API int rz_bp_traptrace_add(RzBreakpoint *bp, ut64 from, ut64 to) {
	RzBreakpointTrace *trace;
	ut8 *buf, *trap, *bits;
	ut64 len;
	int bitlen;
	/* cannot map addr 0 */
	if (from == 0LL) {
		return false;
	}
	if (from > to) {
		return false;
	}
	len = to - from;
	if (len >= ST32_MAX) {
		return false;
	}
	bitlen = len / 8 + 1;
	buf = calloc(1, len + 1);
	trap = calloc(1, len + 4);
	bits = calloc(1, bitlen);
	trace = RZ_NEW0(RzBreakpointTrace);
	if (!buf || !trap || !bits || !trace) {
		goto error;
	}
	if (len && (!bp->iob.read_at(bp->iob.io, from, buf, len) || !fill_traps(bp, from, trap, len))) {
		goto error;
	}
	trace->addr = from;
	trace->addr_end = to;
	trace->bits = bits;
	trace->traps = trap;
	trace->buffer = buf;
	trace->length = len;
	trace->bitlen = bitlen;
	if (!rz_list_append(bp->traces, trace)) {
		goto error;
	}
	// read a memory, overwrite it as breakpointing area
	// every time it is hitted, instruction is restored
	return true;
error:
	free(buf);
	free(trap);
	free(bits);
	free(trace);
	return false;
}

RZ_API int rz_bp_traptrace_free_at(RzBreakpoint *bp, ut64 from) {
	int ret = false;
	RzListIter *iter, *iter_tmp;
	RzBreakpointTrace *trace;
	rz_list_foreach_safe (bp->traces, iter, iter_tmp, trace) {
		if (from >= trace->addr && from <= trace->addr_end) {
			bp->iob.write_at(bp->iob.io, trace->addr,
				trace->buffer, trace->length);
			rz_list_delete(bp->traces, iter);
			ret = true;
		}
	}
	return ret;
}

/**
 * \brief Print all addresses that were hit.
 */
RZ_API void rz_bp_traptrace_list(RzBreakpoint *bp) {
	RzListIter *iter;
	RzBreakpointTrace *trace;
	rz_list_foreach (bp->traces, iter, trace) {
		for (int i = 0; i < trace->length; i++) {
			if (is_hit(trace, i)) {
				eprintf("  - 0x%08" PFMT64x "\n", trace->addr + i);
			}
		}
	}
}

/**
 * \brief Record a hit of the instruction with \p len bytes at \p from.
 * \return whether it is in a trace, so that the debugger should continue
 */
RZ_API int rz_bp_traptrace_at(RzBreakpoint *bp, ut64 from, int len) {
	RzListIter *iter;
	RzBreakpointTrace *trace;
	rz_list_foreach (bp->traces, iter, trace) {
		// TODO: do we really need len?
		if (from >= trace->addr && from <= trace->addr_end && (len < 1 || len <= trace->addr_end - from)) {
			const size_t delta = from - trace->addr;
			if (is_hit(trace, delta)) {
				if (trace->traps[delta] == 0x00) {
					return false; // already traced..debugger should stop
				}
			}
			set_hit(trace, delta);
			return true;
		}
	}
	return false;
}
