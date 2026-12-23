// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_cons

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// Typed characters are undone together up to this number of bytes, like in bash.
@(private = "file")
UNDO_GROUP_SIZE :: 20

// Mirrors struct rz_line_undo_entry_t in dietline.c. The texts are owned.
@(private = "file")
Undo_Entry :: struct {
	offset:          c.int,
	deleted_text:    [^]u8,
	deleted_len:     c.int,
	inserted_text:   [^]u8,
	inserted_len:    c.int,
	// Redo processes the next entry as well, undo the previous one.
	continuous_next: c.bool,
	continuous_prev: c.bool,
}

@(private = "file")
entry_is_valid :: proc "contextless" (entry: ^Undo_Entry) -> bool {
	return entry.offset >= 0 && (entry.deleted_len != 0 || entry.inserted_len != 0)
}

@(private = "file")
entry_free :: proc "c" (element, user: rawptr) {
	entry := (^Undo_Entry)(element)
	util.free(entry.deleted_text)
	util.free(entry.inserted_text)
}

@(private = "file")
entry_at :: #force_inline proc "contextless" (line: ^Line, index: int) -> ^Undo_Entry {
	return &([^]Undo_Entry)(line.undo_vec.a)[index]
}

@(private = "file")
last_entry :: #force_inline proc "contextless" (line: ^Line) -> ^Undo_Entry {
	return entry_at(line, int(line.undo_vec.len) - 1)
}

// The vi mode and the HUD don't support undo.
@(private = "file")
undo_is_disabled :: #force_inline proc "contextless" (line: ^Line) -> bool {
	return bool(line.enable_vi_mode) || line.hud != nil
}

// Forget all entries. Returns false if there is not enough memory.
line_undo_reset :: proc "contextless" (line: ^Line) -> bool {
	if undo_is_disabled(line) {
		return true
	}
	util.rz_vector_free(line.undo_vec)
	line.undo_cursor = 0
	line.undo_continue = false
	line.undo_vec = util.rz_vector_new(size_of(Undo_Entry), entry_free, nil)
	return line.undo_vec != nil
}

// Record that text, which was typed at the cursor, was inserted.
line_undo_add_typed :: proc "contextless" (line: ^Line, text: string) {
	if !append_to_last_entry(line, text) {
		line_undo_add(line, int(line.buffer.index), "", text)
	}
}

@(private = "file")
append_to_last_entry :: proc "contextless" (line: ^Line, text: string) -> bool {
	vector := line.undo_vec
	if vector == nil || vector.len == 0 || c.size_t(line.undo_cursor) != vector.len {
		return false
	}
	entry := last_entry(line)
	if entry.deleted_len != 0 ||
	   entry.inserted_len == 0 ||
	   entry.offset + entry.inserted_len != line.buffer.index ||
	   int(entry.inserted_len) + len(text) > UNDO_GROUP_SIZE {
		return false
	}
	length := int(entry.inserted_len)
	grown := ([^]u8)(util.realloc(entry.inserted_text, c.size_t(length + len(text) + 1)))
	if grown == nil {
		return false
	}
	intrinsics.mem_copy_non_overlapping(grown[length:], raw_data(text), len(text))
	grown[length + len(text)] = 0
	entry.inserted_text = grown
	entry.inserted_len += c.int(len(text))
	return true
}

@(private = "file")
copy_text :: proc "contextless" (text: string) -> [^]u8 {
	return ([^]u8)(util.rz_str_ndup(raw_data(text), len(text))) if len(text) > 0 else nil
}

// Record that the text deleted at offset was replaced with inserted. The
// entries behind the cursor of undo are dropped.
line_undo_add :: proc "contextless" (line: ^Line, offset: int, deleted, inserted: string) {
	if undo_is_disabled(line) || (len(deleted) == 0 && len(inserted) == 0) {
		return
	}
	if (line.undo_vec == nil || line.undo_vec.len > LINE_UNDO_SIZE) && !line_undo_reset(line) {
		return
	}
	vector := line.undo_vec
	entry := Undo_Entry {
		offset          = c.int(offset),
		deleted_text    = copy_text(deleted),
		deleted_len     = c.int(len(deleted)),
		inserted_text   = copy_text(inserted),
		inserted_len    = c.int(len(inserted)),
		continuous_next = line.undo_continue,
	}
	if (len(deleted) > 0 && entry.deleted_text == nil) || (len(inserted) > 0 && entry.inserted_text == nil) {
		entry_free(&entry, nil)
		line_undo_reset(line)
		return
	}
	if line.undo_continue && vector.len > 0 {
		entry.continuous_prev = last_entry(line).continuous_next
	}
	for vector.len > c.size_t(line.undo_cursor) {
		entry_free(last_entry(line), nil)
		vector.len -= 1
	}
	util.rz_vector_push(vector, (^Undo_Entry)(rawptr(&entry)))
	line.undo_cursor += 1
}

// All changes between line_undo_group_begin() and line_undo_group_end() are one
// action for undo.
line_undo_group_begin :: proc "contextless" (line: ^Line) {
	line.undo_continue = true
}

line_undo_group_end :: proc "contextless" (line: ^Line) {
	line.undo_continue = false
	if line.undo_vec != nil && line.undo_vec.len > 0 {
		last_entry(line).continuous_next = false
	}
}

line_undo :: proc "contextless" (line: ^Line) {
	if line.undo_vec == nil {
		line_undo_reset(line)
		return
	}
	for line.undo_cursor > 0 {
		line.undo_cursor -= 1
		entry := entry_at(line, int(line.undo_cursor))
		again := entry.continuous_prev
		if !apply(line, entry, int(entry.inserted_len), entry.deleted_text[:entry.deleted_len]) || !again {
			return
		}
	}
}

line_redo :: proc "contextless" (line: ^Line) {
	if line.undo_vec == nil {
		line_undo_reset(line)
		return
	}
	for c.size_t(line.undo_cursor) < line.undo_vec.len {
		entry := entry_at(line, int(line.undo_cursor))
		line.undo_cursor += 1
		again := entry.continuous_next
		if !apply(line, entry, int(entry.deleted_len), entry.inserted_text[:entry.inserted_len]) || !again {
			return
		}
	}
}

// Returns false after a reset if the entry does not belong to the current text.
@(private = "file")
apply :: proc "contextless" (line: ^Line, entry: ^Undo_Entry, delete_length: int, insert: []u8) -> bool {
	length := int(line.buffer.length)
	start := int(entry.offset)
	end := start + delete_length
	if !entry_is_valid(entry) || end > length || length - delete_length + len(insert) >= LINE_BUFFER_SIZE {
		line_undo_reset(line)
		return false
	}
	data := line_bytes(line)
	intrinsics.mem_copy(data[start + len(insert):], data[end:], length - end)
	intrinsics.mem_copy_non_overlapping(data[start:], raw_data(insert), len(insert))
	length += len(insert) - delete_length
	data[length] = 0
	line.buffer.length = c.int(length)
	line.buffer.index = c.int(start + len(insert))
	return true
}
