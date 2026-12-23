// SPDX-FileCopyrightText: 2021 borzacchiello <lucaborza@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_buf_get_whole_hot_paths :: proc(buffer: rawptr, size: ^u64) -> [^]u8 ---
	rz_buf_read_at :: proc(buffer: rawptr, address: u64, output: [^]u8, length: u64) -> i64 ---
	rz_regex_free_multi :: proc(regex: rawptr) ---
	rz_str_enc_as_string :: proc(encoding: Scan_Encoding) -> cstring ---
	rz_str_ebcdic_es_to_unicode :: proc(source: u8, code_point: ^Code_Point) -> c.int ---
	rz_str_ebcdic_uk_to_unicode :: proc(source: u8, code_point: ^Code_Point) -> c.int ---
	rz_str_ebcdic_us_to_unicode :: proc(source: u8, code_point: ^Code_Point) -> c.int ---
	rz_str_ibm037_to_unicode :: proc(source: u8, code_point: ^Code_Point) -> c.int ---
	rz_str_ibm290_to_unicode :: proc(source: u8, code_point: ^Code_Point) -> c.int ---
}

// Mirrors RzStrEnc in rz_str.h.
@(private = "file")
Scan_Encoding :: enum c.int {
	Ascii     = 'b',
	UTF8      = '8',
	MUTF8     = 'm',
	UTF16LE   = 'u',
	UTF32LE   = 'U',
	UTF16BE   = 'n',
	UTF32BE   = 'N',
	IBM037    = 'c',
	IBM290    = 'd',
	EBCDIC_UK = 'k',
	EBCDIC_US = 's',
	EBCDIC_ES = 't',
	Guess     = 'g',
	Settings  = 'S',
}

// Mirrors RzDetectedString in rz_str_search.h. All members are owned.
@(private = "file")
Detected_String :: struct {
	text:         [^]u8,
	regex:        rawptr,
	address:      u64,
	size:         u32,
	length:       u32,
	encoding:     Scan_Encoding,
	alignment:    c.size_t,
	// The address of each byte of text and of its end, nil for ASCII and UTF-8.
	// Only the first byte of a character has an address, the others have 0.
	byte_mem_map: [^]u64,
}

// Mirrors RzUtilStrScanOptions.
@(private = "file")
Scan_Options :: struct {
	max_str_length:    c.size_t,
	min_str_length:    c.size_t,
	prefer_big_endian: c.bool,
	check_ascii_freq:  c.bool,
	user_unprintable:  ^Vector,
	max_matches:       c.size_t,
}

// test_rz_str_search_layout checks the C side of the same layouts.
#assert(offset_of(Detected_String, regex) == size_of(rawptr))
#assert(offset_of(Detected_String, address) == 2 * size_of(rawptr))
#assert(offset_of(Detected_String, size) == 2 * size_of(rawptr) + 8)
#assert(offset_of(Detected_String, length) == 2 * size_of(rawptr) + 12)
#assert(offset_of(Detected_String, encoding) == 2 * size_of(rawptr) + 16)
#assert(offset_of(Detected_String, alignment) == 2 * size_of(rawptr) + 16 + size_of(c.size_t))
#assert(offset_of(Detected_String, byte_mem_map) == 2 * size_of(rawptr) + 16 + 2 * size_of(c.size_t))
#assert(offset_of(Scan_Options, min_str_length) == size_of(c.size_t))
#assert(offset_of(Scan_Options, prefer_big_endian) == 2 * size_of(c.size_t))
#assert(offset_of(Scan_Options, check_ascii_freq) == 2 * size_of(c.size_t) + 1)
#assert(offset_of(Scan_Options, user_unprintable) == 3 * size_of(c.size_t))
#assert(offset_of(Scan_Options, max_matches) == 4 * size_of(c.size_t))
#assert(size_of(Scan_Options) == 5 * size_of(c.size_t))

SCAN_LAST_ASCII :: 0x7f
SCAN_LAST_LATIN1 :: 0xff

// Size of the longest byte order mark, the UTF-32 one.
SCAN_MAX_BOM_SIZE :: 4

// Bytes of a string which are decoded on the stack. Most candidates turn out to
// be too short, so this avoids most allocations.
SCAN_STACK_SIZE :: 32

// Strings of more Unicode blocks than this are considered to be noise.
SCAN_MAX_BLOCKS :: 4

// Escape sequences are only accepted if this much space is left.
SCAN_ESCAPE_SPACE :: 32

// Number of bytes to rate as IBM037 text, and the score of real text.
IBM037_SAMPLE_SIZE :: 15
IBM037_MIN_SCORE :: 36

// The memory to scan. Its first byte is at address base.
@(private = "file")
Scan :: struct {
	bytes:   []u8,
	base:    u64,
	options: ^Scan_Options,
}

@(private = "file")
Candidate_Flag :: enum {
	// Stop at the first character which is not ASCII.
	Ascii_Only,
	Check_False_Positives,
}

@(private = "file")
Candidate_Flags :: bit_set[Candidate_Flag]

// The text of a string while it is decoded, in heap if that is set.
@(private = "file")
Decoded_Text :: struct {
	stack: [SCAN_STACK_SIZE + 1]u8,
	heap:  [^]u8,
	used:  int,
}

// The byte_mem_map while a string is decoded, in heap if that is set.
@(private = "file")
Address_Map :: struct {
	stack:    [SCAN_STACK_SIZE + UTF8_MAX_BYTES]u64,
	heap:     [^]u64,
	capacity: int,
}

@(private = "file")
text_bytes :: #force_inline proc "contextless" (text: ^Decoded_Text) -> [^]u8 {
	return text.heap if text.heap != nil else raw_data(&text.stack)
}

// Move the text from the stack to a buffer for max_size bytes and a NUL.
@(private = "file")
text_to_heap :: proc "contextless" (text: ^Decoded_Text, max_size: c.size_t) -> bool {
	text.heap = ([^]u8)(malloc(max_size + 1))
	if text.heap == nil {
		return false
	}
	intrinsics.mem_copy_non_overlapping(text.heap, &text.stack, text.used)
	return true
}

// Set the address of the character at offset. Each call must continue where the
// previous character may end, at most UTF8_MAX_BYTES further.
@(private = "file")
map_address :: proc "contextless" (addresses: ^Address_Map, offset: int, address: u64) -> bool {
	if addresses.heap == nil && offset <= SCAN_STACK_SIZE {
		(^[UTF8_MAX_BYTES]u64)(&addresses.stack[offset])^ = {0 = address}
		return true
	}
	if offset + UTF8_MAX_BYTES > addresses.capacity {
		capacity := max(addresses.capacity, SCAN_STACK_SIZE) * 2
		heap := ([^]u64)(realloc(addresses.heap, c.size_t(capacity) * size_of(u64)))
		if heap == nil {
			return false
		}
		if addresses.heap == nil {
			intrinsics.mem_copy_non_overlapping(heap, &addresses.stack, size_of(addresses.stack))
		}
		addresses.heap = heap
		addresses.capacity = capacity
	}
	(^[UTF8_MAX_BYTES]u64)(&addresses.heap[offset])^ = {0 = address}
	return true
}

// Returns the map up to the end of the text in memory owned by the caller, or
// nil if there is not enough.
@(private = "file")
take_addresses :: proc "contextless" (addresses: ^Address_Map, text_size: int) -> [^]u64 {
	result := addresses.heap
	if result == nil {
		size := (text_size + 1) * size_of(u64)
		result = ([^]u64)(malloc(c.size_t(size)))
		if result != nil {
			intrinsics.mem_copy_non_overlapping(result, &addresses.stack, size)
		}
	}
	addresses.heap = nil
	return result
}

@(private = "file")
is_escaped_control :: #force_inline proc "contextless" (code_point: Code_Point) -> bool {
	switch code_point {
	case '\a' ..= '\r', 0x1b, '\\':
		return true
	}
	return false
}

@(private = "file")
is_user_unprintable :: #force_inline proc "contextless" (options: ^Scan_Options, code_point: Code_Point) -> bool {
	if options.user_unprintable == nil {
		return false
	}
	for value in ([^]Code_Point)(options.user_unprintable.a)[:options.user_unprintable.len] {
		if value == code_point {
			return true
		}
	}
	return false
}

@(private = "file")
is_text :: #force_inline proc "contextless" (options: ^Scan_Options, code_point: Code_Point) -> bool {
	printable: bool
	if code_point <= SCAN_LAST_ASCII {
		printable = code_point >= ' ' && code_point <= '~'
	} else {
		printable = rz_unicode_code_point_is_printable(code_point)
	}
	return printable && !is_user_unprintable(options, code_point)
}

@(private = "file")
has_address_map :: #force_inline proc "contextless" (encoding: Scan_Encoding) -> bool {
	return encoding != .UTF8 && encoding != .Ascii
}

// Whether all characters have at least 2 bytes. Other encodings with characters
// of more than one byte are UTF-8.
@(private = "file")
is_wide :: #force_inline proc "contextless" (encoding: Scan_Encoding) -> bool {
	return encoding == .UTF16LE || encoding == .UTF16BE || encoding == .UTF32LE || encoding == .UTF32BE
}

// Decode the first code point of input. Returns the number of bytes used, or 0
// if it is invalid.
@(private = "file")
decode_character :: #force_inline proc "contextless" (input: []u8, encoding: Scan_Encoding) -> (Code_Point, int) {
	decoded: Code_Point
	used: int
	data, size := raw_data(input), c.size_t(len(input))
	#partial switch encoding {
	case .UTF16LE:
		used = int(rz_utf16_decode(data, size, &decoded, false, false))
	case .UTF16BE:
		used = int(rz_utf16_decode(data, size, &decoded, false, true))
	case .UTF32LE:
		used = int(rz_utf32_decode(data, size, &decoded, false, false))
	case .UTF32BE:
		used = int(rz_utf32_decode(data, size, &decoded, false, true))
	case .IBM037:
		used = int(rz_str_ibm037_to_unicode(input[0], &decoded))
	case .IBM290:
		used = int(rz_str_ibm290_to_unicode(input[0], &decoded))
	case .EBCDIC_ES:
		used = int(rz_str_ebcdic_es_to_unicode(input[0], &decoded))
	case .EBCDIC_UK:
		used = int(rz_str_ebcdic_uk_to_unicode(input[0], &decoded))
	case .EBCDIC_US:
		used = int(rz_str_ebcdic_us_to_unicode(input[0], &decoded))
	case:
		if input[0] <= SCAN_LAST_ASCII {
			return Code_Point(input[0]), 1
		}
		used = int(rz_utf8_decode(data, size, &decoded, false))
	}
	return decoded, used
}

// The space which has to be left for a character to be decoded.
@(private = "file")
reserved_space :: #force_inline proc "contextless" (encoding: Scan_Encoding) -> c.size_t {
	#partial switch encoding {
	case .Ascii:
		return 1
	case .UTF16LE, .UTF16BE:
		return 2
	}
	return UTF8_MAX_BYTES
}

@(private = "file")
Text_Rating :: enum {
	Text,
	Noise,
	// More ASCII than expected, so the start may be an ASCII string.
	Retry_Ascii,
}

// Returns the number of blocks in text. Its last byte is not looked at.
@(private = "file")
count_blocks :: proc "contextless" (text: []u8) -> int {
	if len(text) == 0 {
		return 0
	}
	blocks := rz_utf_block_list(raw_data(text), c.int(len(text) - 1), nil)
	if blocks == nil {
		return 0
	}
	defer free(blocks)
	count := 0
	for blocks[count] != -1 {
		count += 1
	}
	return count
}

@(private = "file")
rate_text :: proc "contextless" (options: ^Scan_Options, text: []u8, encoding: Scan_Encoding) -> Text_Rating {
	#partial switch encoding {
	case .UTF8, .UTF16LE, .UTF16BE, .UTF32LE, .UTF32BE:
	case:
		// The decoder only accepted printable ASCII, or there is no heuristic.
		return .Text
	}
	characters, ascii, extended_ascii := 0, 0, 0
	for i := 0; i < len(text); {
		code_point: Code_Point
		used := rz_utf8_decode(raw_data(text[i:]), c.size_t(len(text)) - c.size_t(i), &code_point, true)
		if used == 0 {
			break
		}
		characters += 1
		ascii += int(code_point <= SCAN_LAST_ASCII)
		extended_ascii += int(code_point <= SCAN_LAST_LATIN1)
		i += int(used)
	}
	if extended_ascii == characters {
		return .Text
	}
	blocks := count_blocks(text)
	if options.check_ascii_freq && ascii > (characters / blocks if blocks != 0 else 0) {
		return .Retry_Ascii
	}
	return .Noise if blocks > SCAN_MAX_BLOCKS else .Text
}

// Returns the size of the byte order mark which ends at start.
@(private = "file")
byte_order_mark_size :: proc "contextless" (bytes: []u8, start: int, encoding: Scan_Encoding) -> int {
	before := bytes[:start]
	#partial switch encoding {
	case .UTF16LE, .UTF16BE:
		if start >= 2 {
			mark := [2]u8{before[start - 2], before[start - 1]}
			if mark == ([2]u8{0xff, 0xfe} if encoding == .UTF16LE else [2]u8{0xfe, 0xff}) {
				return 2
			}
		}
	case .UTF32LE, .UTF32BE:
		if start >= 4 {
			mark := [4]u8{before[start - 4], before[start - 3], before[start - 2], before[start - 1]}
			if mark == ([4]u8{0xff, 0xfe, 0, 0} if encoding == .UTF32LE else [4]u8{0, 0, 0xfe, 0xff}) {
				return 4
			}
		}
	}
	return 0
}

@(private = "file")
report_settings_encoding :: #force_no_inline proc "contextless" () {
	rz_assert_log(
		.Warn,
		"(%s:%d):%s%s code should not be reached\n",
		cstring(#file),
		c.int(#line),
		cstring(#procedure),
		cstring(":"),
	)
	rz_log(
		#procedure,
		#file,
		#line,
		.Error,
		nil,
		"Illegal state reached. 'settings' encoding is not a valid value here.\n",
	)
}

// Decode the string at start. Returns nil if there is none, it is too short or
// it does not look like text.
@(private = "file")
detect_string :: proc "contextless" (
	scan: ^Scan,
	start: int,
	encoding: Scan_Encoding,
	flags: Candidate_Flags,
) -> ^Detected_String {
	options := scan.options
	if options.max_str_length < options.min_str_length {
		return nil
	}
	encoding := encoding
	text: Decoded_Text = ---
	text.heap = nil
	text.used = 0
	addresses: Address_Map = ---
	addresses.heap = nil
	addresses.capacity = 0
	defer {
		free(text.heap)
		free(addresses.heap)
	}

	characters: c.size_t
	at := start
	// Counts to the size of the string, but is not a part of it.
	terminator_size := 0
	// If max_str_length is less than the reserved space, the limit wraps around
	// and only the size of the encoded character ends the string.
	limit := options.max_str_length - reserved_space(encoding)
	if encoding == .Settings && limit != 0 {
		report_settings_encoding()
		return nil
	}
	for c.size_t(text.used) < limit && at < len(scan.bytes) {
		code_point, used := decode_character(scan.bytes[at:], encoding)
		if used > 1 && encoding != .UTF8 && !is_wide(encoding) {
			encoding = .UTF8
			limit = options.max_str_length - reserved_space(encoding)
		}
		if used == 0 || (.Ascii_Only in flags && code_point > SCAN_LAST_ASCII) {
			break
		}
		if has_address_map(encoding) && !map_address(&addresses, text.used, scan.base + u64(at)) {
			return nil
		}

		size: int
		if code_point != '\\' && is_text(options, code_point) {
			size = int(rz_utf8_byte_length(code_point))
			if c.size_t(text.used + size) > options.max_str_length {
				// It starts the next string.
				break
			}
		} else if code_point != 0 && is_escaped_control(code_point) && !is_user_unprintable(options, code_point) {
			if c.size_t(text.used + SCAN_ESCAPE_SPACE) >= options.max_str_length {
				terminator_size = used
				break
			}
			size = 1
		} else {
			if code_point == 0 {
				terminator_size = used
			}
			break
		}

		if text.heap == nil && text.used + UTF8_MAX_BYTES > SCAN_STACK_SIZE {
			// Each byte decodes to at most one character.
			max_size := c.size_t(min(u64(options.max_str_length), u64(len(scan.bytes) - start) * UTF8_MAX_BYTES))
			if !text_to_heap(&text, max_size) {
				return nil
			}
		}
		if size == 1 {
			text_bytes(&text)[text.used] = u8(code_point)
		} else {
			rz_utf8_encode(text_bytes(&text)[text.used:], code_point)
		}
		text.used += size
		characters += 1
		at += used
	}
	if at + terminator_size == start || characters < options.min_str_length || characters > options.max_str_length {
		return nil
	}

	bytes := text_bytes(&text)
	if .Check_False_Positives in flags {
		switch rate_text(options, bytes[:text.used], encoding) {
		case .Text:
		case .Noise:
			return nil
		case .Retry_Ascii:
			return detect_string(scan, start, encoding, {.Ascii_Only})
		}
	}

	detected := (^Detected_String)(calloc(1, size_of(Detected_String)))
	if detected == nil {
		return nil
	}
	if has_address_map(encoding) {
		if map_address(&addresses, text.used, scan.base + u64(at)) {
			detected.byte_mem_map = take_addresses(&addresses, text.used)
		}
		if detected.byte_mem_map == nil {
			free(detected)
			return nil
		}
	}
	mark := byte_order_mark_size(scan.bytes, start, encoding)
	detected.encoding = encoding
	detected.length = u32(characters)
	detected.address = scan.base + u64(start - mark)
	detected.size = u32(at + terminator_size - (start - mark))
	bytes[text.used] = 0
	if text.heap != nil {
		detected.text = text.heap
		text.heap = nil
	} else {
		detected.text = ([^]u8)(rz_str_ndup(bytes, text.used))
	}
	return detected
}

// Check for little endian text whose last byte of the first character, which
// must be valid UTF-8 on its own, is at the start of input.
@(private = "file")
little_endian_encoding :: #force_inline proc "contextless" (input: []u8) -> (Scan_Encoding, bool) {
	used := int(rz_utf8_decode(raw_data(input), c.size_t(len(input)), nil, true))
	if used == 0 || len(input) - used < 5 {
		return {}, false
	}
	rest := input[used:]
	if rest[0] != 0 || rest[2] != 0 || rest[3] == 0 || rest[4] != 0 {
		return {}, false
	}
	return .UTF32LE if rest[1] == 0 else .UTF16LE, true
}

@(private = "file")
big_endian_encoding :: #force_inline proc "contextless" (input: []u8) -> (Scan_Encoding, bool) {
	if len(input) < 7 || input[0] != 0 || input[2] != 0 || input[3] == 0 || input[4] != 0 || input[6] != 0 {
		return {}, false
	}
	switch {
	case input[1] == 0 && input[5] == 0:
		return .UTF32BE, true
	case input[1] != 0 && input[5] != 0:
		return .UTF16BE, true
	}
	return {}, false
}

@(private = "file")
Latin1_Class :: enum u8 {
	Undefined,
	Space,
	Digit,
	Upper,
	Lower,
	Accented,
	Symbol,
}

@(private = "file")
latin1_class :: proc "contextless" (code_point: Code_Point) -> Latin1_Class {
	switch code_point {
	case '\t', '\n', '\r', ' ', 0xa0:
		return .Space
	case '0' ..= '9':
		return .Digit
	case 'A' ..= 'Z':
		return .Upper
	case 'a' ..= 'z':
		return .Lower
	case 0xc0 ..= 0xde, 0xe0 ..= 0xf6, 0xf8 ..= 0xff:
		return .Accented
	case '!' ..= '/', ':' ..= '@', '[' ..= '`', '{' ..= '~', 0xa1 ..= 0xbf, 0xdf, 0xf7:
		return .Symbol
	}
	return .Undefined
}

// How likely the second class follows the first in real text. 0 is unlikely.
@(private = "file", rodata)
LATIN1_PAIR_SCORES := [Latin1_Class][len(Latin1_Class)]u8 {
	.Undefined = {0, 0, 0, 0, 0, 0, 0},
	.Space     = {0, 1, 6, 6, 6, 1, 3},
	.Digit     = {0, 6, 12, 6, 6, 1, 3},
	.Upper     = {0, 6, 6, 18, 9, 1, 3},
	.Lower     = {0, 6, 6, 9, 18, 1, 3},
	.Accented  = {0, 1, 1, 1, 1, 1, 1},
	.Symbol    = {0, 3, 3, 3, 3, 1, 3},
}

LATIN1_UNLIKELY_PENALTY :: 100
LATIN1_NOT_ASCII_PENALTY :: 6

// Rate the start of input as IBM037. Returns the number of printable characters
// in the sample and whether it looks like text.
@(private = "file")
rate_ibm037 :: proc "contextless" (options: ^Scan_Options, input: []u8) -> (printable: int, is_likely: bool) {
	score := 0
	previous: Code_Point
	for value in input[:min(len(input), IBM037_SAMPLE_SIZE)] {
		code_point: Code_Point
		rz_str_ibm037_to_unicode(value, &code_point)
		if !is_text(options, code_point) {
			break
		}
		if printable > 0 {
			if previous > SCAN_LAST_ASCII {
				score -= LATIN1_NOT_ASCII_PENALTY
			}
			pair := int(LATIN1_PAIR_SCORES[latin1_class(previous)][u8(latin1_class(code_point))])
			score += pair if pair != 0 else -LATIN1_UNLIKELY_PENALTY
		}
		previous = code_point
		printable += 1
	}
	return printable, score >= IBM037_MIN_SCORE
}

// Text of 16 or 32 bit units which starts with a zero byte may also be little
// endian text which starts at the last byte of the first unit.
@(private = "file")
detect_ambiguous_string :: proc "contextless" (scan: ^Scan, start: int, little, big: Scan_Encoding) -> ^Detected_String {
	unit := 4 if big == .UTF32BE else 2
	little_string := detect_string(scan, start + unit - 1, little, {})
	big_string := detect_string(scan, start, big, {})
	if big_string == nil || (little_string != nil && !scan.options.prefer_big_endian) {
		rz_detected_string_free(big_string)
		return little_string
	}
	rz_detected_string_free(little_string)
	return big_string
}

// Detect a string of unknown encoding at start. skip_ibm037 is state of the scan,
// which avoids that the same bytes are rated again for each start.
@(private = "file")
guess_string :: proc "contextless" (scan: ^Scan, start: int, skip_ibm037: ^int) -> ^Detected_String {
	input := scan.bytes[start:]
	first := input[0]
	skip_ibm037^ -= 1
	guess := Scan_Encoding.Ascii
	if little, is_little := little_endian_encoding(input); is_little {
		guess = little
	} else if big, is_big := big_endian_encoding(input); is_big {
		unit := 4 if big == .UTF32BE else 2
		other, is_other := little_endian_encoding(input[unit - 1:])
		if is_other && other == (.UTF32LE if big == .UTF32BE else .UTF16LE) {
			return detect_ambiguous_string(scan, start, other, big)
		}
		guess = big
	} else if (first < 0x20 || first > 0x3f) && skip_ibm037^ < 0 {
		// Printable characters of IBM037 are not in the excluded range.
		printable, is_likely := rate_ibm037(scan.options, input)
		if is_likely {
			guess = .IBM037
		} else {
			skip_ibm037^ = printable
		}
	}
	if guess == .Ascii && rz_utf8_decode(raw_data(input), c.size_t(len(input)), nil, false) == 0 {
		return nil
	}
	detected := detect_string(scan, start, guess, {.Check_False_Positives})
	if detected != nil && guess == .IBM037 {
		skip_ibm037^ = 0
	}
	return detected
}

// Append the strings which start before start_before to list. Returns their
// number, or -1 if there is not enough memory for the list.
@(private = "file")
scan_bytes :: proc "contextless" (scan: ^Scan, list: ^List, encoding: Scan_Encoding, start_before: int) -> c.int {
	options := scan.options
	count: c.int
	// Number of the next candidates which are known not to be IBM037.
	skip_ibm037 := 0
	at := 0
	for at < start_before && (options.max_matches == 0 || c.size_t(count) < options.max_matches) {
		detected: ^Detected_String
		if encoding == .Guess {
			detected = guess_string(scan, at, &skip_ibm037)
		} else {
			detected = detect_string(scan, at, encoding, {})
		}
		if detected == nil {
			at += 1
			continue
		}
		count += 1
		// The size includes a byte order mark in front of the text.
		at = int(detected.address - scan.base) + int(detected.size)
		if rz_list_append(list, detected) == nil {
			rz_detected_string_free(detected)
			return -1
		}
	}
	return count
}

// Returns the string which begins before start_before, or nil.
@(private = "file")
first_string :: proc "contextless" (
	bytes: []u8,
	options: ^Scan_Options,
	encoding: Scan_Encoding,
	start_before: int,
) -> ^Detected_String {
	first_options := options^
	first_options.max_matches = 1
	scan := Scan{bytes, 0, &first_options}
	list: List
	scan_bytes(&scan, &list, encoding, start_before)
	return (^Detected_String)(rz_list_pop_head(&list)) if list.length > 0 else nil
}

@(private = "file")
report_invalid_range :: proc "contextless" (function: cstring, from, to: u64) {
	rz_log(
		function,
		#file,
		#line,
		.Error,
		nil,
		"rz_scan_strings: Invalid range to find strings 0x%llx .. 0x%llx\n",
		c.ulonglong(from),
		c.ulonglong(to),
	)
}

@(export)
rz_detected_string_free :: proc "c" (detected: ^Detected_String) {
	if detected != nil {
		free(detected.text)
		free(detected.byte_mem_map)
		rz_regex_free_multi(detected.regex)
		free(detected)
	}
}

// Find the first string in buffer. output is nil if there is none. The caller
// releases it with rz_detected_string_free().
@(export)
rz_scan_strings_single_raw :: proc "c" (
	buffer: [^]u8,
	size: u64,
	options: ^Scan_Options,
	encoding: Scan_Encoding,
	output: ^^Detected_String,
) -> c.bool {
	if !precondition(buffer != nil && options != nil && output != nil) {
		return false
	}
	output^ = first_string(buffer[:size], options, encoding, int(size))
	return output^ != nil
}

// Append the strings in buffer, which holds the addresses from to before to, to
// list. Returns their number, or -1 on failure.
@(export)
rz_scan_strings_raw :: proc "c" (
	buffer: [^]u8,
	list: ^List,
	options: ^Scan_Options,
	from, to: u64,
	encoding: Scan_Encoding,
) -> c.int {
	if !precondition(options != nil && list != nil && buffer != nil) {
		return -1
	}
	if from > to {
		report_invalid_range(#procedure, from, to)
		return -1
	}
	scan := Scan{buffer[:to - from], from, options}
	return scan_bytes(&scan, list, encoding, len(scan.bytes))
}

// Same as rz_scan_strings_single_raw(), but only for a string which begins with
// the first byte. A byte order mark is a part of the string. The cost depends on
// the length of the string and not on size.
@(export)
rz_scan_strings_single_at_start_raw :: proc "c" (
	buffer: [^]u8,
	size: u64,
	options: ^Scan_Options,
	encoding: Scan_Encoding,
	output: ^^Detected_String,
) -> c.bool {
	if !precondition(buffer != nil && options != nil && output != nil) {
		return false
	}
	// The text of a string at the start may only have a byte order mark before it.
	detected := first_string(buffer[:size], options, encoding, int(min(size, SCAN_MAX_BOM_SIZE + 1)))
	if detected != nil && detected.address != 0 {
		rz_detected_string_free(detected)
		detected = nil
	}
	output^ = detected
	return detected != nil
}

// Append the strings from address from to before to of an RzBuffer to list.
// Memory which cannot be read is 0. Returns their number, or -1 on failure.
@(export)
rz_scan_strings :: proc "c" (
	buffer: rawptr,
	list: ^List,
	options: ^Scan_Options,
	from, to: u64,
	encoding: Scan_Encoding,
) -> c.int {
	if !precondition(options != nil && list != nil && buffer != nil) {
		return -1
	}
	if from == to {
		return 0
	}
	if from > to {
		report_invalid_range(#procedure, from, to)
		return -1
	}
	if encoding == .MUTF8 {
		rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"rz_scan_strings: %s search type is not supported.\n",
			rz_str_enc_as_string(encoding),
		)
		return -1
	}
	bytes := ([^]u8)(calloc(c.size_t(to - from), 1))
	if bytes == nil {
		return -1
	}
	defer free(bytes)
	rz_buf_read_at(buffer, from, bytes, to - from)
	return rz_scan_strings_raw(bytes, list, options, from, to, encoding)
}

// Append all strings of an RzBuffer to list, without a copy of the buffer.
// Returns their number, or -1 on failure.
@(export)
rz_scan_strings_whole_buf :: proc "c" (
	buffer: rawptr,
	list: ^List,
	options: ^Scan_Options,
	encoding: Scan_Encoding,
) -> c.int {
	if !precondition(options != nil && list != nil && buffer != nil) {
		return -1
	}
	if encoding == .MUTF8 {
		rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"rz_scan_strings_whole_buf: '%s' search type is not supported.\n",
			rz_str_enc_as_string(encoding),
		)
		return -1
	}
	size: u64
	bytes := rz_buf_get_whole_hot_paths(buffer, &size)
	if bytes == nil {
		rz_log(#procedure, #file, #line, .Error, nil, "Failed to get whole buffer.")
		return -1
	}
	return rz_scan_strings_raw(bytes, list, options, 0, size, encoding)
}
