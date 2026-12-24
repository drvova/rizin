// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2021 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(export)
rz_bin_source_line_info_builder_init :: proc "c" (builder: ^Bin_Source_Line_Info_Builder) {
	util.rz_vector_init(&builder.samples, size_of(Bin_Source_Line_Sample), nil, nil)
	util.rz_str_constpool_init(&builder.filename_pool)
}

@(export)
rz_bin_source_line_info_builder_fini :: proc "c" (builder: ^Bin_Source_Line_Info_Builder) {
	util.rz_vector_fini(&builder.samples)
	util.rz_str_constpool_fini(&builder.filename_pool)
}

// Adds a sample at any address. The line 0 closes the sample before it, see
// Bin_Source_Line_Sample. The file is copied and can be nil.
@(export)
rz_bin_source_line_info_builder_push_sample :: proc "c" (
	builder: ^Bin_Source_Line_Info_Builder,
	address: u64,
	line, column: u32,
	file: cstring,
) {
	sample := (^Bin_Source_Line_Sample)(util.rz_vector_push(&builder.samples, nil))
	if sample == nil {
		return
	}
	sample^ = {
		address = address,
		line    = line,
		column  = column,
		file    = util.rz_str_constpool_get(&builder.filename_pool, file) if file != nil else nil,
	}
}

@(private = "file")
order :: #force_inline proc "contextless" (a, b: $T) -> c.int {
	return c.int(a > b) - c.int(a < b)
}

// Orders by address, then closing samples last, so that they can be dropped if
// there are others. All closing samples of an address are equal.
@(private = "file")
compare_samples :: proc "c" (a, b, _: rawptr) -> c.int {
	a, b := (^Bin_Source_Line_Sample)(a), (^Bin_Source_Line_Sample)(b)
	if a.address != b.address {
		return order(a.address, b.address)
	}
	a_closing, b_closing := source_line_sample_is_closing(a), source_line_sample_is_closing(b)
	switch {
	case a_closing || b_closing:
		return c.int(a_closing) - c.int(b_closing)
	case a.line != b.line:
		return order(a.line, b.line)
	case a.column != b.column:
		return order(a.column, b.column)
	case a.file == nil || b.file == nil:
		return c.int(a.file != nil) - c.int(b.file != nil)
	}
	return util.strcmp(a.file, b.file)
}

@(private = "file")
is_sorted :: proc "contextless" (samples: []Bin_Source_Line_Sample) -> bool {
	for i in 1 ..< len(samples) {
		if compare_samples(&samples[i - 1], &samples[i], nil) > 0 {
			return false
		}
	}
	return true
}

// Writes the samples to out in their order, without closing ones at the address
// of another sample, and returns their number. It is 0 if there is no memory.
@(private = "file")
pack_samples :: proc "contextless" (samples: []Bin_Source_Line_Sample, out: [^]Bin_Source_Line_Sample) -> (count: c.size_t) {
	add :: #force_inline proc "contextless" (
		sample: ^Bin_Source_Line_Sample,
		out: [^]Bin_Source_Line_Sample,
		count: ^c.size_t,
	) {
		if count^ == 0 || out[count^ - 1].address != sample.address || !source_line_sample_is_closing(sample) {
			out[count^] = sample^
			count^ += 1
		}
	}

	if is_sorted(samples) {
		for &sample in samples {
			add(&sample, out, &count)
		}
		return count
	}
	// References avoid moving the samples while sorting.
	references: util.Pointer_Vector
	util.rz_pvector_init(&references, nil)
	defer util.rz_pvector_fini(&references)
	if util.rz_vector_reserve(&references.v, len(samples)) == nil {
		return 0
	}
	for &sample in samples {
		reference := rawptr(&sample)
		util.rz_vector_push(&references.v, &reference)
	}
	util.rz_pvector_sort(&references, compare_samples, nil)
	for sample in elements(&references, Bin_Source_Line_Sample) {
		add(sample, out, &count)
	}
	return count
}

@(export)
rz_bin_source_line_info_builder_build_and_fini :: proc "c" (
	builder: ^Bin_Source_Line_Info_Builder,
) -> ^Bin_Source_Line_Info {
	info := (^Bin_Source_Line_Info)(util.calloc(1, size_of(Bin_Source_Line_Info)))
	if info == nil {
		rz_bin_source_line_info_builder_fini(builder)
		return nil
	}
	// Closing samples can be dropped, so the final count may be lower.
	if count := builder.samples.len; count != 0 {
		info.samples = ([^]Bin_Source_Line_Sample)(util.calloc(count, size_of(Bin_Source_Line_Sample)))
		if info.samples != nil {
			samples := ([^]Bin_Source_Line_Sample)(builder.samples.a)[:count]
			info.samples_count = pack_samples(samples, info.samples)
		}
		if info.samples_count == 0 {
			util.free(info.samples)
			util.free(info)
			rz_bin_source_line_info_builder_fini(builder)
			return nil
		}
	}
	// The pool belongs to info now, so only the samples are released.
	info.filename_pool = builder.filename_pool
	util.rz_vector_fini(&builder.samples)
	return info
}

@(export)
rz_bin_source_line_info_free :: proc "c" (info: ^Bin_Source_Line_Info) {
	if info == nil {
		return
	}
	util.free(info.samples)
	util.rz_str_constpool_fini(&info.filename_pool)
	util.free(info)
}

// Adds the samples of source to destination, which has the order of
// Bin_Source_Line_Info afterwards. It is unchanged on failure.
@(export)
rz_bin_source_line_info_merge :: proc "c" (destination, source: ^Bin_Source_Line_Info) -> c.bool {
	if !util.precondition(destination != nil && source != nil) {
		return false
	}
	if source.samples_count == 0 {
		return true
	}
	count := destination.samples_count + source.samples_count
	all := ([^]Bin_Source_Line_Sample)(allocate(count, size_of(Bin_Source_Line_Sample)))
	defer util.free(all)
	merged := ([^]Bin_Source_Line_Sample)(allocate(count, size_of(Bin_Source_Line_Sample)))
	merged_count: c.size_t
	if all != nil && merged != nil {
		copy(all[:destination.samples_count], destination.samples[:destination.samples_count])
		for sample, i in source.samples[:source.samples_count] {
			added := &all[destination.samples_count + c.size_t(i)]
			added^ = sample
			if sample.file != nil {
				added.file = util.rz_str_constpool_get(&destination.filename_pool, sample.file)
			}
		}
		merged_count = pack_samples(all[:count], merged)
	}
	if merged_count == 0 {
		util.free(merged)
		return false
	}
	util.free(destination.samples)
	destination.samples = merged
	destination.samples_count = merged_count
	return true
}

// Returns nil if the size in bytes overflows, too.
@(private = "file")
allocate :: proc "contextless" (count, size: c.size_t) -> rawptr {
	bytes, overflows := intrinsics.overflow_mul(count, size)
	return util.malloc(bytes) if !overflows else nil
}

// Returns the first of the samples with the highest address up to the given
// one, or nil if the address is not covered.
@(export)
rz_bin_source_line_info_get_first_at :: proc "c" (
	info: ^Bin_Source_Line_Info,
	address: u64,
) -> ^Bin_Source_Line_Sample {
	samples := info.samples[:info.samples_count]
	low, high := 0, len(samples)
	for low < high {
		middle := low + (high - low) / 2
		if samples[middle].address <= address {
			low = middle + 1
		} else {
			high = middle
		}
	}
	if low == 0 {
		return nil
	}
	index := low - 1
	if source_line_sample_is_closing(&samples[index]) {
		return nil
	}
	for index > 0 && samples[index - 1].address == samples[index].address {
		index -= 1
	}
	return &samples[index]
}

// Returns the next sample at the address of current, which must be one of the
// samples, or nil.
@(export)
rz_bin_source_line_info_get_next :: proc "c" (
	info: ^Bin_Source_Line_Info,
	current: ^Bin_Source_Line_Sample,
) -> ^Bin_Source_Line_Sample {
	if !util.precondition(info != nil && current != nil) {
		return nil
	}
	first, end := uintptr(info.samples), uintptr(info.samples[info.samples_count:])
	if !util.precondition(uintptr(current) >= first && uintptr(current) < end) {
		return nil
	}
	next := ([^]Bin_Source_Line_Sample)(current)[1:]
	if uintptr(next) == end || next[0].address != current.address {
		return nil
	}
	return &next[0]
}

// Writes the file, cut to size bytes, and the line of the first sample exactly
// at the address. Both outputs can be nil.
@(export)
rz_bin_source_line_addr2line :: proc "c" (
	info: ^Bin_Source_Line_Info,
	address: u64,
	file: [^]u8,
	size: c.int,
	line: ^c.int,
) -> c.bool {
	if !util.precondition(info != nil) {
		return false
	}
	sample := rz_bin_source_line_info_get_first_at(info, address)
	if sample == nil || sample.address != address {
		return false
	}
	if line != nil {
		line^ = c.int(sample.line)
	}
	if file != nil && size != 0 {
		if sample.file != nil {
			util.rz_str_ncpy(file, sample.file, c.size_t(size))
		} else {
			file[0] = 0
		}
	}
	return true
}

// Skips whitespace in front of the line, and replaces the one between its text
// and end with NUL.
@(private = "file")
trim_line :: proc "contextless" (line, end: [^]u8) -> cstring {
	text := ([^]u8)(util.rz_str_trim_head_ro(cstring(line)))
	length := int(uintptr(end)) - int(uintptr(text))
	for length > 0 && libc.isspace(c.int(text[length - 1])) != 0 {
		length -= 1
		text[length] = 0
	}
	return cstring(text)
}

// Splits the content, which has a NUL byte behind it, into its lines.
@(private = "file")
cache_lines :: proc "contextless" (item: ^Bin_Source_Line_Cache_Item) {
	rest := ([^]u8)(item.file_content)
	end := rest[item.file_size:]
	for uintptr(rest) < uintptr(end) {
		// The last line can end without a newline.
		newline := ([^]u8)(libc.memchr(rest, '\n', uint(uintptr(end) - uintptr(rest))))
		line_end := newline if newline != nil else end
		line_end[0] = 0
		line := rawptr(trim_line(rest, line_end))
		util.rz_vector_push(&item.line_by_ln.v, &line)
		rest = line_end[1:]
	}
}

// Returns nil if the file can't be read.
@(private = "file")
load_lines :: proc "contextless" (file: cstring) -> ^Bin_Source_Line_Cache_Item {
	size: c.size_t
	content := util.rz_file_slurp(file, &size)
	if content == nil {
		return nil
	}
	item := (^Bin_Source_Line_Cache_Item)(util.calloc(1, size_of(Bin_Source_Line_Cache_Item)))
	lines := util.rz_pvector_new(nil)
	if item == nil || lines == nil {
		util.free(item)
		util.rz_pvector_free(lines)
		util.free(content)
		return nil
	}
	item^ = {
		file_content = cstring(content),
		file_size    = u64(size),
		line_by_ln   = lines,
	}
	cache_lines(item)
	return item
}

// Returns a copy of the line, or nil if the file does not have it.
@(private = "file")
read_line :: proc "contextless" (file: cstring, line: u32, cache: Bin_Source_Line_Cache) -> cstring {
	if cache.items == nil {
		return cstring(util.rz_file_slurp_line(file, c.int(line), 0)) if line <= u32(max(c.int)) else nil
	}
	found: c.bool
	item := (^Bin_Source_Line_Cache_Item)(util.ht_sp_find(cache.items, file, &found))
	if !found {
		item = load_lines(file)
		// Also remembers files that can't be read.
		util.ht_sp_insert(cache.items, file, item)
	}
	if item == nil {
		return nil
	}
	lines := elements(item.line_by_ln, u8)
	index := int(line) - 1
	return util.rz_str_dup(cstring(lines[index])) if index < len(lines) else nil
}

// Returns "file:line text" for the first sample exactly at the address which
// has a file, without the text unless options.file is set.
@(export)
rz_bin_source_line_addr2text :: proc "c" (
	info: ^Bin_Source_Line_Info,
	address: u64,
	options: Debug_Info_Option,
) -> cstring {
	if !util.precondition(info != nil) {
		return nil
	}
	sample := rz_bin_source_line_info_get_first_at(info, address)
	if sample == nil || sample.address != address {
		return nil
	}
	for sample != nil && sample.file == nil {
		sample = rz_bin_source_line_info_get_next(info, sample)
	}
	if sample == nil {
		return nil
	}
	path := sample.file if options.abspath else util.rz_file_basename(sample.file)
	if sample.line == 0 {
		return util.rz_str_dup(path)
	}
	text: util.String_Buffer
	util.rz_strbuf_initf(&text, "%s:%u", path, sample.line)
	if options.file {
		if line := read_line(sample.file, sample.line, options.cache); line != nil {
			util.rz_strbuf_appendf(&text, " %s", line)
			util.free(rawptr(line))
		}
	}
	return cstring(util.rz_strbuf_drain_nofree(&text))
}
