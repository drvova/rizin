// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2021 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include <rz_bin_source_line.h>
#include <ctype.h>

RZ_API void rz_bin_source_line_info_builder_init(RzBinSourceLineInfoBuilder *builder) {
	rz_vector_init(&builder->samples, sizeof(RzBinSourceLineSample), NULL, NULL);
	rz_str_constpool_init(&builder->filename_pool);
}

RZ_API void rz_bin_source_line_info_builder_fini(RzBinSourceLineInfoBuilder *builder) {
	rz_vector_fini(&builder->samples);
	rz_str_constpool_fini(&builder->filename_pool);
}

/**
 * \brief Push a new sample into the builder
 *
 * This function is used to continuously fill the builder with concrete samples of line info for a specific address,
 * usually during parsing of debug info from a file.
 * The samples may be pushed in any order and the builder will later take care of generating a valid RzBinSourceLineInfo from it.
 *
 * \param line may be 0 or a positive line number, where 0 means that this entry closes the one before it. see also RzBinSourceLine.
 */
RZ_API void rz_bin_source_line_info_builder_push_sample(RzBinSourceLineInfoBuilder *builder, ut64 address, ut32 line, ut32 column, const char *file) {
	RzBinSourceLineSample *sample = rz_vector_push(&builder->samples, NULL);
	if (!sample) {
		return;
	}
	sample->address = address;
	sample->line = line;
	sample->column = column;
	sample->file = file ? rz_str_constpool_get(&builder->filename_pool, file) : NULL;
}

static int line_sample_cmp(const void *a, const void *b, void *user) {
	const RzBinSourceLineSample *sa = a;
	const RzBinSourceLineSample *sb = b;
	// first, sort by addr
	if (sa->address < sb->address) {
		return -1;
	}
	if (sa->address > sb->address) {
		return 1;
	}
	// closing samples are always equal (rest of their fields are ignored anyway)
	if (rz_bin_source_line_sample_is_closing(sa) && rz_bin_source_line_sample_is_closing(sb)) {
		return 0;
	}
	// push closing samples to the back, which is necessary to skip them during packing
	if (rz_bin_source_line_sample_is_closing(sa)) {
		return 1;
	}
	if (rz_bin_source_line_sample_is_closing(sb)) {
		return -1;
	}
	// then sort by line
	if (sa->line < sb->line) {
		return -1;
	}
	if (sa->line > sb->line) {
		return 1;
	}
	// then by column
	if (sa->column < sb->column) {
		return -1;
	}
	if (sa->column > sb->column) {
		return 1;
	}
	// and eventually by file because this is the most exponsive operation
	if (!sa->file && !sb->file) {
		return 0;
	}
	if (!sa->file) {
		return -1;
	}
	if (!sb->file) {
		return 1;
	}
	return strcmp(sa->file, sb->file);
}

/**
 * \brief Order the samples and drop closing ones at the address of another sample.
 * \param samples Samples to order.
 * \param count Number of samples, at least 1.
 * \param out Memory for \p count samples.
 * \return Number of samples in \p out. 0 if there is no memory.
 */
static size_t line_samples_pack(const RzBinSourceLineSample *samples, size_t count, RZ_OUT RzBinSourceLineSample *out) {
	bool sorted = true;
	for (size_t i = 1; i < count && sorted; i++) {
		sorted = line_sample_cmp(&samples[i - 1], &samples[i], NULL) <= 0;
	}
	// references into the flat array, which avoid moving the samples while sorting
	RzPVector /*<const RzBinSourceLineSample *>*/ sorter;
	rz_pvector_init(&sorter, NULL);
	if (!sorted) {
		if (!rz_pvector_reserve(&sorter, count)) {
			return 0;
		}
		for (size_t i = 0; i < count; i++) {
			rz_pvector_push(&sorter, (void *)&samples[i]);
		}
		rz_pvector_sort(&sorter, line_sample_cmp, NULL);
	}

	size_t out_count = 0;
	for (size_t i = 0; i < count; i++) {
		const RzBinSourceLineSample *sample = sorted ? &samples[i] : rz_pvector_at(&sorter, i);
		if (out_count && out[out_count - 1].address == sample->address && rz_bin_source_line_sample_is_closing(sample)) {
			// closing sample but there are others that are not closing so this is dropped
			continue;
		}
		out[out_count++] = *sample;
	}
	rz_pvector_fini(&sorter);
	return out_count;
}

RZ_API RzBinSourceLineInfo *rz_bin_source_line_info_builder_build_and_fini(RzBinSourceLineInfoBuilder *builder) {
	RzBinSourceLineInfo *r = RZ_NEW0(RzBinSourceLineInfo);
	if (!r) {
		goto err;
	}
	size_t initial_samples_count = rz_vector_len(&builder->samples); // final count may be less after removing unnecessary closing samples
	if (initial_samples_count) {
		r->samples = RZ_NEWS0(RzBinSourceLineSample, initial_samples_count);
		if (!r->samples) {
			goto err_r;
		}

		RzBinSourceLineSample *initial_samples = rz_vector_take_array(&builder->samples);
		r->samples_count = line_samples_pack(initial_samples, initial_samples_count, r->samples);
		free(initial_samples); // all inner strings are moved already
		if (!r->samples_count) {
			free(r->samples);
			goto err_r;
		}
	}
	r->filename_pool = builder->filename_pool;
	// don't call regular fini on the builder because we moved its string pool!
	rz_vector_fini(&builder->samples);
	return r;
err_r:
	free(r);
err:
	rz_bin_source_line_info_builder_fini(builder);
	return NULL;
}

RZ_API void rz_bin_source_line_info_free(RzBinSourceLineInfo *sli) {
	if (!sli) {
		return;
	}
	free(sli->samples);
	rz_str_constpool_fini(&sli->filename_pool);
	free(sli);
}

/**
 * \brief Merge two RzBinSourceLineInfo, save to \p dst
 *
 * The samples of \p dst are sorted by address afterwards, and closing samples
 * are dropped if there is any other one at their address.
 *
 * \param dst the RzBinSourceLineInfo destination
 * \param src the RzBinSourceLineInfo source
 * \return true if success else false, which leaves \p dst unchanged
 */
RZ_API bool rz_bin_source_line_info_merge(RZ_BORROW RZ_NONNULL RzBinSourceLineInfo *dst, RZ_BORROW RZ_NONNULL RzBinSourceLineInfo *src) {
	rz_return_val_if_fail(dst && src, false);
	if (!src->samples_count) {
		return true;
	}
	const size_t count = dst->samples_count + src->samples_count;
	RzBinSourceLineSample *all = RZ_NEWS(RzBinSourceLineSample, count);
	RzBinSourceLineSample *merged = RZ_NEWS(RzBinSourceLineSample, count);
	size_t merged_count = 0;
	if (all && merged) {
		if (dst->samples_count) {
			memcpy(all, dst->samples, sizeof(RzBinSourceLineSample) * dst->samples_count);
		}
		for (size_t i = 0; i < src->samples_count; i++) {
			RzBinSourceLineSample *sample = &all[dst->samples_count + i];
			*sample = src->samples[i];
			sample->file = sample->file ? rz_str_constpool_get(&dst->filename_pool, sample->file) : NULL;
		}
		merged_count = line_samples_pack(all, count, merged);
	}
	free(all);
	if (!merged_count) {
		free(merged);
		return false;
	}
	free(dst->samples);
	dst->samples = merged;
	dst->samples_count = merged_count;
	return true;
}

/**
 * \brief Find the first sample that affects the given address.
 * i.e. find the first sample with the highest address less or equal to addr.
 * There may be more which can be retrieved by repeatedly calling rz_bin_source_line_info_get_next() until it returns NULL.
 */
RZ_API const RzBinSourceLineSample *rz_bin_source_line_info_get_first_at(const RzBinSourceLineInfo *sli, ut64 addr) {
	if (!sli->samples_count) {
		return NULL;
	}
	size_t l;
#define CMP(x, y) (x > y.address ? 1 : (x < y.address ? -1 : 0))
	rz_array_upper_bound(sli->samples, sli->samples_count, addr, l, CMP);
#undef CMP
	if (!l) {
		return NULL;
	}
	l--;
	RzBinSourceLineSample *r = &sli->samples[l];
	if (r->address > addr || rz_bin_source_line_sample_is_closing(r)) {
		return NULL;
	}
	// walk back to the very first entry with this addr
	while (r > sli->samples) {
		if ((r - 1)->address == r->address) {
			r--;
		} else {
			break;
		}
	}
	return r;
}

/**
 * \param cur MUST be a pointer returned by either rz_bin_source_line_info_get_first_at() or rz_bin_source_line_info_get_next().
 * \return The next sample at the same address as cur or NULL if there is none.
 */
RZ_API const RzBinSourceLineSample *rz_bin_source_line_info_get_next(const RzBinSourceLineInfo *sli, RZ_NONNULL const RzBinSourceLineSample *cur) {
	rz_return_val_if_fail(sli && cur && cur >= sli->samples && cur < sli->samples + sli->samples_count, NULL);
	if (cur == sli->samples + sli->samples_count - 1) {
		return NULL;
	}
	const RzBinSourceLineSample *next = cur + 1;
	if (next->address != cur->address) {
		return NULL;
	}
	return next;
}

RZ_API bool rz_bin_source_line_addr2line(
	RZ_BORROW RZ_IN RZ_NONNULL const RzBinSourceLineInfo *sl,
	ut64 addr,
	RZ_BORROW RZ_OUT RZ_NULLABLE char *file,
	int len,
	RZ_BORROW RZ_OUT RZ_NULLABLE int *line) {
	rz_return_val_if_fail(sl, false);
	const RzBinSourceLineSample *s = rz_bin_source_line_info_get_first_at(sl, addr);
	if (!s || s->address != addr) {
		// consider only exact matches, not inside of samples
		return false;
	}
	if (line) {
		*line = s->line;
	}
	if (file && len) {
		if (s->file) {
			rz_str_ncpy(file, s->file, len);
		} else {
			*file = 0;
		}
	}
	return true;
}

/// Skip whitespace in front of the line and replace the one between its text and \p end with NUL.
static char *trim_line(char *line, char *end) {
	line = (char *)rz_str_trim_head_ro(line);
	while (end > line && isspace((ut8)end[-1])) {
		*--end = '\0';
	}
	return line;
}

static void cache_lines(RzBinSourceLineCacheItem *x) {
	char *p = x->file_content;
	char *end = p + x->file_size;
	while (p < end) {
		// the last line can end without a newline
		char *newline = memchr(p, '\n', end - p);
		char *line_end = newline ? newline : end;
		*line_end = '\0';
		rz_pvector_push(x->line_by_ln, trim_line(p, line_end));
		p = line_end + 1;
	}
}

/// \return The line, which is owned by the cache and only borrowed. NULL if the file does not have it.
static const char *cached_line(const char *file, ut32 line, RzBinSourceLineCache *cache) {
	bool found = false;
	RzBinSourceLineCacheItem *item = ht_sp_find(cache->items, file, &found);
	if (!found) {
		size_t size = 0;
		char *content = rz_file_slurp(file, &size);
		item = content ? RZ_NEW0(RzBinSourceLineCacheItem) : NULL;
		RzPVector *lines = item ? rz_pvector_new(NULL) : NULL;
		if (lines) {
			item->file_content = content;
			item->file_size = size;
			item->line_by_ln = lines;
			cache_lines(item);
		} else {
			RZ_FREE(item);
			free(content);
		}
		// also remember files that can't be read
		ht_sp_insert(cache->items, file, item);
	}
	return item && item->line_by_ln ? rz_pvector_at(item->line_by_ln, line - 1) : NULL;
}

/// \return A copy of the line. NULL if the file does not have it.
static RZ_OWN char *read_line(const char *file, ut32 line, RzBinSourceLineCache *cache) {
	if (cache->items) {
		return rz_str_dup(cached_line(file, line, cache));
	}
	return line <= ST32_MAX ? rz_file_slurp_line(file, (int)line, 0) : NULL;
}

RZ_API RZ_OWN char *rz_bin_source_line_addr2text(
	RZ_BORROW RZ_IN RZ_NONNULL const RzBinSourceLineInfo *sl, ut64 addr, RzDebugInfoOption opt) {
	rz_return_val_if_fail(sl, NULL);
	const RzBinSourceLineSample *s = rz_bin_source_line_info_get_first_at(sl, addr);
	if (!(s && s->address == addr)) {
		// consider only exact matches, not inside of samples
		return NULL;
	}
	while (s && !s->file) {
		s = rz_bin_source_line_info_get_next(sl, s);
	}
	if (!s) {
		return NULL;
	}
	const char *filepath = opt.abspath ? s->file : rz_file_basename(s->file);
	if (!s->line) {
		return rz_str_dup(filepath);
	}

	RzStrBuf sb = { 0 };
	rz_strbuf_initf(&sb, "%s:%" PFMT32u, filepath, s->line);
	if (!opt.file) {
		return rz_strbuf_drain_nofree(&sb);
	}

	char *out = read_line(s->file, s->line, &opt.cache);
	if (out) {
		rz_strbuf_appendf(&sb, " %s", out);
		free(out);
	}
	return rz_strbuf_drain_nofree(&sb);
}
