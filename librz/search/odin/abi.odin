// SPDX-FileCopyrightText: 2024 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2024 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// Odin implementation of rz_search, exported through the C ABI declared in
// librz/include/rz_search.h. See doc/odin.md for the porting rules.
package rz_search

import "base:runtime"
import "core:c"
import util "rz:util/odin"

// Mirrors RZ_SEARCH_* in rz_search.h, the modes of a Search.
Mode :: enum c.int {
	Keyword,
	Regexp,
	Pattern,
	String,
	Xrefs,
	Delta_Key,
	Magic,
}

// Mirrors RZ_SEARCH_KEYWORD_TYPE_*.
Keyword_Type :: enum c.int {
	Binary = 'i',
	String = 's',
}

// Mirrors RzSearchKeyword. It owns bytes and mask, but not data.
Keyword :: struct {
	bytes:        [^]u8,
	// nil if all bits count. A shorter mask than the keyword is repeated.
	mask:         [^]u8,
	length:       u32,
	mask_length:  u32,
	data:         rawptr,
	count:        c.int,
	index:        c.int,
	is_caseless:  c.int,
	type:         Keyword_Type,
	// The end of the last hit.
	last:         u64,
}

// Mirrors RzSearchLegacyHit.
Legacy_Hit :: struct {
	keyword: ^Keyword,
	address: u64,
}

// Returns 0 on failure, 1 to continue and more than 1 to stop the search.
Hit_Callback :: proc "c" (keyword: ^Keyword, user: rawptr, address: u64) -> c.int

// Returns the number of hits, or -1 on failure.
Update :: proc "c" (search: ^Search, from: u64, data: [^]u8, length: c.int) -> c.int

// Mirrors RzSearch, the search of one block after the other.
Search :: struct {
	keyword_count: c.int,
	mode:          Mode,
	pattern_size:  u32,
	string_min:    u32,
	string_max:    u32,
	// The end of the previous block, or nil.
	data:          rawptr,
	user:          rawptr,
	callback:      Hit_Callback,
	hit_count:     u64,
	// 0 is no limit.
	max_hits:      u64,
	// ^Legacy_Hit, only used without a callback
	hits:          ^util.List,
	distance:      c.int,
	is_inverse:    c.int,
	overlap:       c.bool,
	is_contiguous: c.int,
	alignment:     c.int,
	update:        Update,
	// ^Keyword
	keywords:      ^util.List,
	io:            util.Print_Io_Bind,
	prelude_count: c.int,
}

// Mirrors RzSearchValueRange.
Value_Range :: struct {
	interval:      util.Bounded_Interval,
	// Of the value, in bytes.
	width:         c.size_t,
	is_big_endian: c.bool,
}

// Mirrors RzSearchHitDetailType.
Hit_Detail_Type :: enum c.int {
	String,
	Unsigned,
	Signed,
	Double,
	Bytes,
}

// Mirrors struct rz_search_hit_detail_t. It owns the string and the bytes.
Hit_Detail :: struct {
	type:   Hit_Detail_Type,
	value:  struct #raw_union {
		text:     [^]u8,
		unsigned: u64,
		signed:   i64,
		double:   f64,
		bytes:    [^]u8,
	},
	// Of the string or the bytes.
	length: c.size_t,
}

// Mirrors RzSearchHit. It owns its members, description and detail can be nil.
Hit :: struct {
	description: cstring,
	address:     u64,
	size:        c.size_t,
	detail:      ^Hit_Detail,
}

// Mirrors RzInterval in rz_itv.h.
Address_Range :: struct {
	address: u64,
	size:    u64,
}

// Mirrors struct rz_search_interval_t.
Interval :: struct {
	range:     Address_Range,
	hit_count: c.size_t,
}

// Mirrors RzSearchProgress.
Progress :: enum c.int {
	Disabled,
	Hit_Count,
	Intervals,
}

// Mirrors struct rz_search_find_opt_t.
Find_Options :: struct {
	match_overlap: c.bool,
	// Of the address of a hit.
	alignment:     c.size_t,
}

// Mirrors struct rz_search_opt_t, which owns find_options.
Options :: struct {
	find_options: ^Find_Options,
	// 0 is no limit.
	max_hits:     c.size_t,
	chunk_size:   u64,
	element_size: u64,
	max_threads:  util.Thread_Count,
	progress:     Progress,
	// Cancels the search, can be nil.
	interrupt:    ^util.Interrupt,
}

// Mirrors RzSearchSpace.
Search_Space :: enum c.int {
	Bytes,
	Graph,
	Knowledge_Base,
}

// Mirrors RzSearchFindBytesCallback. Pushes ^Hit to hits and sets hit_count to
// their number. Several threads call it at the same time with the same options
// and user. Returns false on failure.
Find_Bytes :: proc "c" (
	options: ^Find_Options,
	user: rawptr,
	address: u64,
	buffer: ^util.Buffer,
	hits: ^util.Thread_Queue,
	hit_count: ^c.size_t,
) -> c.bool

// Mirrors RzSearchFindGraphCallback.
Find_Graph :: proc "c" (options: ^Find_Options, user: rawptr, graph: ^util.Graph, hits: ^util.Thread_Queue) -> c.bool

Is_Empty :: proc "c" (user: rawptr) -> c.bool

Free_User :: proc "c" (user: rawptr)

// Mirrors struct rz_search_collection_t.
Collection :: struct {
	// Released by free_user if that is set.
	user:      rawptr,
	space:     Search_Space,
	// Find_Bytes or Find_Graph
	find:      rawptr,
	is_empty:  Is_Empty,
	free_user: Free_User,
}

// Mirrors struct rz_search_bytes_pattern_t, which does not own description.
Bytes_Pattern :: struct {
	description: cstring,
	bytes:       [^]u8,
	// nil if all bits count.
	mask:        [^]u8,
	// RzRegex, used instead of the bytes if it is not nil.
	regex:       rawptr,
	length:      c.size_t,
}

// Mirrors RzSearchCollectionCryptographicType.
Cryptographic_Type :: enum c.int {
	Aes_128,
	Aes_192,
	Aes_256,
	Sm4_BE,
	Sm4_LE,
	Rsa,
	Ecc,
	Pkcs8_Private_Key,
	X509,
	Constants,
	// Stands for all types.
	All,
}

// Mirrors RzIOMap in rz_io.h.
Io_Map :: struct {
	fd:    c.int,
	perm:  c.int,
	id:    u32,
	range: Address_Range,
	delta: u64,
	name:  cstring,
	user:  rawptr,
}

// test_rz_search_layout checks the C side of the same layouts.
#assert(size_of(Mode) == size_of(c.int))
#assert(offset_of(Keyword, length) == 2 * size_of(rawptr))
#assert(offset_of(Keyword, data) == 2 * size_of(rawptr) + 8)
#assert(offset_of(Keyword, count) == 3 * size_of(rawptr) + 8)
#assert(offset_of(Keyword, type) == 3 * size_of(rawptr) + 20)
#assert(offset_of(Legacy_Hit, address) == 8)
#assert(size_of(Legacy_Hit) == 16)
#assert(offset_of(Search, string_max) == 16)
#assert(offset_of(Value_Range, width) == size_of(util.Bounded_Interval))
#assert(offset_of(Value_Range, is_big_endian) == size_of(util.Bounded_Interval) + size_of(rawptr))
#assert(offset_of(Hit_Detail, value) == 8)
#assert(offset_of(Hit_Detail, length) == 16)
#assert(offset_of(Hit, address) == 8)
#assert(offset_of(Hit, size) == 16)
#assert(offset_of(Hit, detail) == 16 + size_of(rawptr))
#assert(size_of(Address_Range) == 16)
#assert(offset_of(Interval, hit_count) == 16)
#assert(offset_of(Find_Options, alignment) == size_of(rawptr))
#assert(offset_of(Options, max_hits) == size_of(rawptr))
#assert(offset_of(Options, chunk_size) == 2 * size_of(rawptr))
#assert(offset_of(Options, max_threads) == 2 * size_of(rawptr) + 16)
#assert(offset_of(Options, interrupt) == 2 * size_of(rawptr) + 24)
#assert(offset_of(Collection, find) == 2 * size_of(rawptr))
#assert(size_of(Collection) == 5 * size_of(rawptr))
#assert(size_of(Bytes_Pattern) == 5 * size_of(rawptr))
#assert(offset_of(Io_Map, range) == 16)
#assert(offset_of(Io_Map, name) == 40)
#assert(offset_of(Io_Map, user) == 40 + size_of(rawptr))
when size_of(rawptr) == 8 {
	#assert(offset_of(Keyword, last) == 48)
	#assert(size_of(Keyword) == 56)
	#assert(offset_of(Search, data) == 24)
	#assert(offset_of(Search, hit_count) == 48)
	#assert(offset_of(Search, hits) == 64)
	#assert(offset_of(Search, overlap) == 80)
	#assert(offset_of(Search, update) == 96)
	#assert(offset_of(Search, io) == 112)
	#assert(offset_of(Search, prelude_count) == 112 + size_of(util.Print_Io_Bind))
	#assert(size_of(Search) == 120 + size_of(util.Print_Io_Bind))
	#assert(size_of(Value_Range) == 40)
	#assert(size_of(Hit_Detail) == 24)
	#assert(size_of(Hit) == 32)
	#assert(size_of(Interval) == 24)
	#assert(size_of(Find_Options) == 16)
	#assert(size_of(Options) == 48)
	#assert(size_of(Io_Map) == 56)
}

// Mirrors the macros of search_internal.h.
MIN_ELEMENTS_PER_CHUNK :: 64
MIN_CHUNK_SIZE :: 32
DEFAULT_CHUNK_SIZE :: 0x1000
MAX_CHUNK_SIZE :: 0x1_0000_0000

// Counterpart of RZ_LOG_ERROR() for messages without arguments. It uses no
// format.
log_error :: #force_no_inline proc "contextless" (message: cstring, location := #caller_location) {
	// The name of the procedure is followed by a NUL, like every string literal.
	util.rz_log_str(
		cstring(raw_data(location.procedure)),
		cstring(raw_data(location.file_path)),
		u32(location.line),
		.Error,
		nil,
		message,
	)
}

// Counterpart of rz_new_copy(): returns a copy to release with free(), or nil if
// data is nil or there is not enough memory.
copy_bytes :: proc "contextless" (data: [^]u8, length: c.size_t) -> [^]u8 {
	if data == nil || length == 0 {
		return nil
	}
	copy := ([^]u8)(util.malloc(length))
	if copy != nil {
		runtime.mem_copy_non_overlapping(copy, data, int(length))
	}
	return copy
}

@(export)
rz_search_version :: proc "c" () -> cstring {
	return util.RZ_VERSION
}
