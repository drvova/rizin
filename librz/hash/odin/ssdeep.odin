// SPDX-FileCopyrightText: 2022 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_hash

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file", rodata)
characters := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

@(private = "file")
DIGEST_SIZE :: 148
@(private = "file")
BLOCK_SIZE :: 4096

@(private = "file")
WINDOW_SIZE :: 7
@(private = "file")
LEVELS :: 31
@(private = "file")
MIN_PIECE_SIZE :: 3
@(private = "file")
SIGNATURE_LENGTH :: 64
@(private = "file")
HALF_LENGTH :: SIGNATURE_LENGTH / 2
// Shorter pieces limit the similarity of two signatures.
@(private = "file")
SMALL_PIECE_LIMIT :: (99 + WINDOW_SIZE) / WINDOW_SIZE * MIN_PIECE_SIZE

// The pieces are hashed with FNV, of which only the lowest 6 bits are used. They
// only depend on the lowest 6 bits of the constants 0x28021967 and 0x01000193.
@(private = "file")
FNV_OFFSET :: 0x27
@(private = "file")
FNV_PRIME :: 0x13

// The hash of the last WINDOW_SIZE bytes, which decides where a piece ends.
@(private = "file")
Roll_Hash :: struct {
	window: [WINDOW_SIZE]u8,
	// Index of the oldest byte.
	oldest: u32,
	sums:   [3]u32,
}

// One character for each piece. When no more fit, the last one is replaced.
@(private = "file")
Signature :: struct {
	// Number of complete characters. The one at this index is 0, or the one that
	// is replaced.
	length:     u32,
	characters: [SIGNATURE_LENGTH]u8,
	// The last character if the signature has only HALF_LENGTH characters, or 0.
	half_last:  u8,
}

// The hash of the current piece of each level.
@(private = "file")
Piece_Hashes :: struct {
	// The additional one is the hash of all data.
	full: [LEVELS + 1]u8,
	// Pieces which do not end when the signature has HALF_LENGTH characters.
	half: [LEVELS + 1]u8,
}

// The type RzSSDeep, which is opaque for C. The data is split at several levels,
// where the pieces of level i have about MIN_PIECE_SIZE << i bytes. Only the
// levels from start to end are in use, the signatures of others are undefined.
SSDeep :: struct {
	roll:       Roll_Hash,
	pieces:     Piece_Hashes,
	signatures: [LEVELS]Signature,
	start, end: u32,
	total_size: u64,
}

@(private = "file")
roll :: #force_inline proc "contextless" (hash: ^Roll_Hash, byte: u8) {
	value := u32(byte)
	hash.sums[1] += WINDOW_SIZE * value - hash.sums[0]
	hash.sums[0] += value - u32(hash.window[hash.oldest])
	hash.sums[2] = hash.sums[2] << 5 ~ value
	hash.window[hash.oldest] = byte
	hash.oldest = hash.oldest + 1 if hash.oldest + 1 < WINDOW_SIZE else 0
}

@(private = "file")
roll_sum :: #force_inline proc "contextless" (hash: ^Roll_Hash) -> u32 {
	return hash.sums[0] + hash.sums[1] + hash.sums[2]
}

@(private = "file")
character :: #force_inline proc "contextless" (hash: u8) -> u8 {
	return characters[hash & 0x3f]
}

@(private = "file")
piece_size :: #force_inline proc "contextless" (level: u32) -> u64 {
	return MIN_PIECE_SIZE << level
}

// The size of the data for which the level is suitable.
@(private = "file")
level_size :: #force_inline proc "contextless" (level: u32) -> u64 {
	return piece_size(level) * SIGNATURE_LENGTH
}

@(private = "file")
start_level :: proc "contextless" (state: ^SSDeep, level: u32) {
	signature := &state.signatures[level]
	signature.length = 0
	signature.characters[0] = 0
	signature.half_last = 0
}

// Stops to use the first level if the data is too large for it.
@(private = "file")
drop_first_level :: proc "contextless" (state: ^SSDeep) {
	if state.end - state.start >= 2 &&
	   state.total_size > level_size(state.start) &&
	   state.signatures[state.start + 1].length >= HALF_LENGTH {
		state.start += 1
	}
}

// Ends the pieces of all levels up to the one that is the index of the lowest
// set bit of multiple.
@(private = "file")
end_pieces :: proc "contextless" (state: ^SSDeep, pieces: ^Piece_Hashes, multiple: u32) {
	multiple := multiple
	multiple >>= state.start
	for level := state.start; level < state.end; level += 1 {
		signature := &state.signatures[level]
		if signature.length == 0 && state.end < LEVELS {
			start_level(state, state.end)
			pieces.full[state.end] = pieces.full[state.end - 1]
			pieces.half[state.end] = pieces.half[state.end - 1]
			state.end += 1
		}
		signature.characters[signature.length] = character(pieces.full[level])
		signature.half_last = character(pieces.half[level])
		if signature.length < SIGNATURE_LENGTH - 1 {
			signature.length += 1
			signature.characters[signature.length] = 0
			pieces.full[level] = FNV_OFFSET
			if signature.length < HALF_LENGTH {
				pieces.half[level] = FNV_OFFSET
				signature.half_last = 0
			}
		} else {
			drop_first_level(state)
		}
		if multiple & 1 != 0 {
			break
		}
		multiple >>= 1
	}
}

@(private = "file")
init :: proc "contextless" (state: rawptr) -> bool {
	state := (^SSDeep)(state)
	state.roll = {}
	state.pieces.full = FNV_OFFSET
	state.pieces.half = FNV_OFFSET
	start_level(state, 0)
	state.start = 0
	state.end = 1
	state.total_size = 0
	return true
}

@(private = "file")
update :: proc "contextless" (state: rawptr, data: []u8) -> bool {
	state := (^SSDeep)(state)
	state.total_size += u64(len(data))
	// Local copies, because the data could alias the state.
	hash := state.roll
	pieces := state.pieces
	for byte in data {
		roll(&hash, byte)
		pieces.full = pieces.full * FNV_PRIME ~ byte
		pieces.half = pieces.half * FNV_PRIME ~ byte
		sum := roll_sum(&hash) + 1
		if sum == 0 || sum % MIN_PIECE_SIZE != 0 {
			continue
		}
		multiple := sum / MIN_PIECE_SIZE
		if multiple & ((1 << state.start) - 1) == 0 {
			end_pieces(state, &pieces, multiple)
		}
	}
	state.roll = hash
	state.pieces = pieces
	return true
}

// Writes the size of the pieces, the signature of the most suitable level and
// half of the signature of the next one. Does not change the state.
@(private = "file")
final :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	state := (^SSDeep)(state)
	util.memset(raw_data(digest), 0, len(digest))
	if state.total_size > level_size(LEVELS - 1) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "ssdeep: total size exceeds max size\n")
		return true
	}

	level := state.start
	for level_size(level) < state.total_size {
		level += 1
	}
	level = min(level, state.end - 1)
	for level > state.start && state.signatures[level].length < HALF_LENGTH {
		level -= 1
	}

	// The last piece is not empty if the sum is not 0.
	is_incomplete := roll_sum(&state.roll) != 0
	signature := state.signatures[level]
	length := signature.length
	if is_incomplete {
		signature.characters[length] = character(state.pieces.full[level])
	}
	if signature.characters[length] != 0 {
		length += 1
	}

	half: [HALF_LENGTH]u8
	half_length: u32
	if level + 1 < state.end {
		next := &state.signatures[level + 1]
		half_length = min(next.length, HALF_LENGTH - 1)
		copy(half[:half_length], next.characters[:])
		half[half_length] = is_incomplete ? character(state.pieces.half[level + 1]) : next.half_last
	} else if is_incomplete {
		half[0] = character(state.pieces.full[LEVELS])
	}
	if half[half_length] != 0 {
		half_length += 1
	}

	util.snprintf(
		raw_data(digest),
		len(digest),
		"%llu:%.*s:%.*s",
		piece_size(level),
		c.int(length),
		raw_data(&signature.characters),
		c.int(half_length),
		raw_data(&half),
	)
	return true
}

// The caller releases the context with free().
@(export)
rz_ssdeep_new :: proc "c" () -> ^SSDeep {
	state := (^SSDeep)(util.calloc(1, size_of(SSDeep)))
	if state != nil {
		init(state)
	}
	return state
}

@(export)
rz_ssdeep_init :: proc "c" (state: ^SSDeep) {
	if !util.precondition(state != nil) {
		return
	}
	init(state)
}

@(export)
rz_ssdeep_update :: proc "c" (state: ^SSDeep, data: [^]u8, size: u64) -> c.bool {
	if !util.precondition(state != nil && data != nil) {
		return false
	}
	return c.bool(update(state, data[:size]))
}

// Writes DIGEST_SIZE bytes.
@(export)
rz_ssdeep_fini :: proc "c" (state: ^SSDeep, digest: [^]u8) {
	if !util.precondition(state != nil && digest != nil) {
		return
	}
	final(state, digest[:DIGEST_SIZE])
}

// Shortens sequences of the same character to 3. Fails if the result has less
// than 3 characters or does not fit into the buffer.
@(private = "file")
remove_repetitions :: proc "contextless" (text: string, buffer: []u8) -> (signature: string, ok: bool) {
	length := 0
	for i in 0 ..< len(text) {
		if i >= 3 && text[i] == text[i - 1] && text[i] == text[i - 2] && text[i] == text[i - 3] {
			continue
		}
		if length == len(buffer) {
			return "", false
		}
		buffer[length] = text[i]
		length += 1
	}
	return string(buffer[:length]), length >= 3
}

@(private = "file")
has_common_window :: proc "contextless" (a, b: string) -> bool {
	// The lengths of the common parts which end with a[i] and b[j - 1].
	lengths: [SIGNATURE_LENGTH + 1]int
	for i in 0 ..< len(a) {
		for j := len(b); j > 0; j -= 1 {
			lengths[j] = lengths[j - 1] + 1 if a[i] == b[j - 1] else 0
			if lengths[j] == WINDOW_SIZE {
				return true
			}
		}
	}
	return false
}

// Number of characters to add or remove to turn one signature into the other.
@(private = "file")
edit_distance :: proc "contextless" (a, b: string) -> int {
	// The distances of the previous and of the current prefix of a to all
	// prefixes of b.
	rows: [2][SIGNATURE_LENGTH + 1]int
	previous, current := &rows[0], &rows[1]
	for j in 0 ..= len(b) {
		previous[j] = j
	}
	for i in 0 ..< len(a) {
		current[0] = i + 1
		for j in 0 ..< len(b) {
			if a[i] == b[j] {
				current[j + 1] = previous[j]
			} else {
				current[j + 1] = min(current[j], previous[j + 1]) + 1
			}
		}
		previous, current = current, previous
	}
	return previous[len(b)]
}

@(private = "file")
signature_similarity :: proc "contextless" (a, b: string, piece_size: u32) -> f64 {
	if !has_common_window(a, b) {
		return 0
	}
	similarity := 1 - f64(edit_distance(a, b)) / f64(len(a) + len(b))
	if piece_size < SMALL_PIECE_LIMIT {
		max_score := f64(piece_size) / MIN_PIECE_SIZE * f64(min(len(a), len(b)))
		if similarity * 100 > max_score {
			return max_score / 100
		}
	}
	return similarity
}

@(private = "file")
Parsed_Digest :: struct {
	piece_size: u32,
	signatures: [2]string,
	buffers:    [2][SIGNATURE_LENGTH]u8,
}

@(private = "file")
parse_digest :: proc "contextless" (parsed: ^Parsed_Digest, digest: cstring) -> bool {
	tokens := util.rz_str_split_duplist(digest, ":", true)
	defer util.rz_list_free(tokens)
	if tokens == nil || tokens.length != 3 {
		return false
	}
	token := tokens.head
	parsed.piece_size = u32(libc.strtol(cstring(token.val), nil, 10))
	for &signature, i in parsed.signatures {
		token = token.next
		signature = remove_repetitions(string(cstring(token.val)), parsed.buffers[i][:]) or_return
	}
	return parsed.piece_size != 0
}

// Returns a number from 0 to 1, or -1 if a digest is malformed.
@(export)
rz_ssdeep_compare :: proc "c" (digest_a, digest_b: cstring) -> f64 {
	a, b: Parsed_Digest
	if !parse_digest(&a, digest_a) || !parse_digest(&b, digest_b) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "diff: the expected hashes are not in ssdeep format\n")
		return -1
	}
	switch {
	case a.piece_size == b.piece_size:
		if a.signatures[1] == b.signatures[1] {
			return 1
		}
		return max(
			signature_similarity(a.signatures[0], b.signatures[0], a.piece_size),
			signature_similarity(a.signatures[1], b.signatures[1], a.piece_size << 1),
		)
	case a.piece_size == b.piece_size << 1:
		return signature_similarity(a.signatures[0], b.signatures[1], a.piece_size)
	case b.piece_size == a.piece_size << 1:
		return signature_similarity(a.signatures[1], b.signatures[0], b.piece_size)
	}
	return 0
}

@(private = "file")
Ssdeep :: Algorithm(SSDeep, DIGEST_SIZE, BLOCK_SIZE, init, update, final)

@(export)
rz_hash_plugin_ssdeep: Plugin(Ssdeep) = {
	info = {"ssdeep", "LGPL3", "deroad", "SSDeep Context Triggered Piecewise Hash (CTPH, fuzzy hash)", false},
	procs = {
		proc "c" () -> ^Ssdeep {return (^Ssdeep)(rz_ssdeep_new())},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}
