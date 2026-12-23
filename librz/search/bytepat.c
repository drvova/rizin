// SPDX-FileCopyrightText: 2006-2019 esteve <eslack.org>
// SPDX-FileCopyrightText: 2006-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_search.h>
#include <rz_util.h>
#include <rz_util/rz_print.h>

#define BSIZE      (1024 * 1024)
#define MAX_PATLEN 1024

static bool is_reported(const RzPVector /*<ut8 *>*/ *patterns, const ut8 *pattern, size_t patlen) {
	void **it;
	rz_pvector_foreach (patterns, it) {
		if (!memcmp(*it, pattern, patlen)) {
			return true;
		}
	}
	return false;
}

/**
 * \brief Prints every pattern of s->pattern_size bytes between \p from and \p to that occurs again after its end.
 *
 * \param s The search with the pattern size and the IO to read from.
 * \param from The first address to search at.
 * \param to The address after the last byte to search.
 *
 * \return false if the pattern size is invalid or there is not enough memory, otherwise true.
 */
RZ_API bool rz_search_pattern(RzSearch *s, ut64 from, ut64 to) {
	const size_t patlen = s->pattern_size;

	eprintf("Searching patterns between 0x%08" PFMT64x " and 0x%08" PFMT64x "\n", from, to);
	if (patlen < 1 || patlen > MAX_PATLEN) {
		eprintf("Invalid pattern length (must be > 1 and < %d)\n", MAX_PATLEN);
		return false;
	}
	ut8 pattern[MAX_PATLEN];
	// The end of a block has the start of the matches which reach into the next one.
	ut8 *block = malloc(BSIZE + MAX_PATLEN);
	RzPVector *patterns = rz_pvector_new(free);
	if (!block || !patterns) {
		free(block);
		rz_pvector_free(patterns);
		return false;
	}

	ut64 step;
	for (ut64 addr = from; addr < to && to - addr >= 2 * patlen; addr += step) {
		if (rz_print_is_interrupted()) {
			break;
		}
		step = 1;
		if (!s->iob.read_at(s->iob.io, addr, pattern, patlen) || is_reported(patterns, pattern, patlen)) {
			continue;
		}
		const size_t id = rz_pvector_len(patterns);
		size_t count = 0;
		for (ut64 at = addr + patlen; to - at >= patlen; at += RZ_MIN(to - at, BSIZE)) {
			const size_t size = RZ_MIN(to - at, BSIZE + patlen - 1);
			if (!s->iob.read_at(s->iob.io, at, block, size)) {
				break;
			}
			for (size_t i = 0; i + patlen <= size; i++) {
				if (memcmp(block + i, pattern, patlen)) {
					continue;
				}
				if (!count) {
					rz_pvector_push(patterns, rz_new_copy(patlen, pattern));
					eprintf("\nbytes: %" PFMTSZu ": ", id);
					for (size_t k = 0; k < patlen; k++) {
						eprintf("%02x", pattern[k]);
					}
					eprintf("\nfound: %" PFMTSZu ": 0x%08" PFMT64x " ", id, addr);
				}
				count++;
				eprintf("0x%08" PFMT64x " ", at + i);
			}
		}
		if (count) {
			eprintf("\ncount: %" PFMTSZu ": %" PFMTSZu "\n", id, count + 1);
			step = patlen;
		}
	}
	eprintf("\n");
	free(block);
	rz_pvector_free(patterns);
	return true;
}
