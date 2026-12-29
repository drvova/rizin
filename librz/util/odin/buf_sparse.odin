// SPDX-FileCopyrightText: 2009-2020 ret2libc <sirmy15@gmail.com>
// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"

// Mirrors RzBufferSparseWriteMode in rz_buf.h.
Sparse_Write_Mode :: enum c.int {
	// Write into the chunks.
	Sparse,
	// Write into the base buffer.
	Through,
}

// Mirrors RzBufferSparseChunk in rz_buf.h.
Sparse_Chunk :: struct {
	from: u64,
	// Inclusive, a chunk is never empty.
	to:   u64,
	data: [^]u8,
}

// test_rz_buf_layout checks the C side of the same layout.
#assert(offset_of(Sparse_Chunk, from) == 0)
#assert(offset_of(Sparse_Chunk, to) == 8)
#assert(offset_of(Sparse_Chunk, data) == 16)

Sparse_Configuration :: struct {
	base:       ^Buffer,
	write_mode: Sparse_Write_Mode,
}

@(private = "file")
Sparse_Buffer :: struct {
	// Provides the bytes which are not in a chunk, if it is not nil.
	base:       ^Buffer,
	// Of Sparse_Chunk, which do not overlap and are sorted by address.
	chunks:     Vector,
	offset:     u64,
	write_mode: Sparse_Write_Mode,
}

@(rodata)
buffer_sparse_methods := Buffer_Methods {
	init     = sparse_init,
	fini     = sparse_fini,
	read     = sparse_read,
	write    = sparse_write,
	get_size = sparse_get_size,
	resize   = sparse_resize,
	seek     = sparse_seek,
}

@(private = "file")
state :: #force_inline proc "contextless" (buffer: ^Buffer) -> ^Sparse_Buffer {
	return (^Sparse_Buffer)(buffer.priv)
}

@(private = "file")
chunks_of :: #force_inline proc "contextless" (sparse: ^Sparse_Buffer) -> []Sparse_Chunk {
	return ([^]Sparse_Chunk)(sparse.chunks.a)[:sparse.chunks.len]
}

@(private = "file")
chunk_free :: proc "c" (element, user: rawptr) {
	free((^Sparse_Chunk)(element).data)
}

// Returns the number of chunks which start at address or before. Only the last
// one of them can contain address.
@(private = "file")
chunks_until :: proc "contextless" (chunks: []Sparse_Chunk, address: u64) -> int {
	low, high := 0, len(chunks)
	for low < high {
		middle := low + (high - low) / 2
		if chunks[middle].from <= address {
			low = middle + 1
		} else {
			high = middle
		}
	}
	return low
}

// Free the chunks with an index from first to end, without end.
@(private = "file")
remove_chunks :: proc "contextless" (sparse: ^Sparse_Buffer, first, end: int) {
	if first >= end {
		return
	}
	for &chunk in chunks_of(sparse)[first:end] {
		free(chunk.data)
	}
	rz_vector_remove_range(&sparse.chunks, c.size_t(first), c.size_t(end - first), nil)
}

// Store data at address and join it with all chunks it overlaps and with the one
// behind it if there is no gap. Areas after the last address are cut. Returns the
// number of stored bytes, or -1 without any changes if there is not enough memory.
@(private = "file")
store :: proc "contextless" (sparse: ^Sparse_Buffer, address: u64, data: [^]u8, length: u64) -> i64 {
	if length == 0 {
		return 0
	}
	length := length
	if address + length < address {
		length = -address
	}
	last := address + (length - 1)

	chunks := chunks_of(sparse)
	first := chunks_until(chunks, address)
	starts_inside := first > 0 && chunks[first - 1].to >= address
	if starts_inside {
		first -= 1
		if chunk := chunks[first]; chunk.to > last {
			// The chunk keeps its size and does not reach the next one.
			intrinsics.mem_copy(chunk.data[address - chunk.from:], data, int(length))
			return i64(length)
		}
	}
	end := chunks_until(chunks, last + 1 if last != max(u64) else last)
	// The chunks from first to end, without end, are replaced by this one.
	joined := Sparse_Chunk {
		from = chunks[first].from if starts_inside else address,
		to   = max(last, chunks[end - 1].to) if end > first else last,
	}
	joined.data = ([^]u8)(realloc(chunks[first].data if starts_inside else nil, c.size_t(joined.to - joined.from + 1)))
	if joined.data == nil {
		return -1
	}
	if starts_inside {
		chunks[first].data = joined.data
	}
	intrinsics.mem_copy(joined.data[address - joined.from:], data, int(length))
	if joined.to > last && !(starts_inside && end - 1 == first) {
		tail := &chunks[end - 1]
		intrinsics.mem_copy_non_overlapping(
			joined.data[last + 1 - joined.from:],
			tail.data[last + 1 - tail.from:],
			int(joined.to - last),
		)
	}
	if end > first {
		if !starts_inside {
			free(chunks[first].data)
		}
		chunks[first] = joined
		remove_chunks(sparse, first + 1, end)
	} else if rz_vector_insert(&sparse.chunks, c.size_t(first), &joined) == nil {
		free(joined.data)
		return -1
	}
	return i64(length)
}

@(private = "file")
sparse_init :: proc "c" (buffer: ^Buffer, user: rawptr) -> c.bool {
	configuration := (^Sparse_Configuration)(user)
	sparse := (^Sparse_Buffer)(calloc(1, size_of(Sparse_Buffer)))
	if sparse == nil {
		return false
	}
	sparse.base = rz_buf_ref(configuration.base)
	sparse.write_mode = configuration.write_mode
	rz_vector_init(&sparse.chunks, size_of(Sparse_Chunk), chunk_free, nil)
	buffer.priv = sparse
	return true
}

@(private = "file")
sparse_fini :: proc "c" (buffer: ^Buffer) -> c.bool {
	sparse := state(buffer)
	rz_vector_fini(&sparse.chunks)
	rz_buf_free(sparse.base)
	free(sparse)
	buffer.priv = nil
	return true
}

@(private = "file")
sparse_get_size :: proc "c" (buffer: ^Buffer) -> u64 {
	sparse := state(buffer)
	size: u64
	if chunks := chunks_of(sparse); len(chunks) != 0 {
		size = chunks[len(chunks) - 1].to + 1
	}
	return max(size, rz_buf_size(sparse.base)) if sparse.base != nil else size
}

// The size can't become less than the one of the base buffer.
@(private = "file")
sparse_resize :: proc "c" (buffer: ^Buffer, size: u64) -> c.bool {
	sparse := state(buffer)
	kept := chunks_until(chunks_of(sparse), size - 1) if size != 0 else 0
	remove_chunks(sparse, kept, int(sparse.chunks.len))
	if kept != 0 {
		last := &chunks_of(sparse)[kept - 1]
		if last.to >= size {
			last.to = size - 1
			// The chunk stays valid if it can't be shrunk.
			if data := realloc(last.data, c.size_t(size - last.from)); data != nil {
				last.data = ([^]u8)(data)
			}
		}
	}
	if sparse_get_size(buffer) < size {
		return store(sparse, size - 1, &buffer.overflow_byte, 1) > 0
	}
	return true
}

// The cursor moves by length. The result does not count bytes after the last chunk
// unless there is a base buffer. If that fails, the cursor stays and the result is -1,
// but the parts in chunks and all which the base buffer could fill are still written.
@(private = "file")
sparse_read :: proc "c" (buffer: ^Buffer, data: [^]u8, length: u64) -> i64 {
	if length == 0 {
		return 0
	}
	sparse := state(buffer)
	chunks := chunks_of(sparse)
	start := sparse.offset
	length := length
	if start + (length - 1) < start {
		length = -start
	}
	index := chunks_until(chunks, start)
	if index > 0 && chunks[index - 1].to >= start {
		index -= 1
	}
	populated, done: u64
	is_base_ok := true
	for done < length {
		address := start + done
		count := length - done
		if index < len(chunks) && chunks[index].from <= address {
			chunk := &chunks[index]
			count = min(count - 1, chunk.to - address) + 1
			intrinsics.mem_copy_non_overlapping(data[done:], chunk.data[address - chunk.from:], int(count))
			index += 1
			done += count
			populated = done
			continue
		}
		if index < len(chunks) {
			count = min(count, chunks[index].from - address)
		}
		if sparse.base == nil {
			memset(data[done:], c.int(buffer.overflow_byte), c.size_t(count))
		} else if rz_buf_read_at(sparse.base, address, data[done:], count) < 0 {
			is_base_ok = false
		}
		done += count
	}
	if !is_base_ok {
		return -1
	}
	sparse.offset = start + length
	return i64(length if sparse.base != nil else populated)
}

@(private = "file")
sparse_write :: proc "c" (buffer: ^Buffer, data: [^]u8, length: u64) -> i64 {
	sparse := state(buffer)
	count: i64 = -1
	switch sparse.write_mode {
	case .Sparse:
		count = store(sparse, sparse.offset, data, length)
	case .Through:
		if sparse.base != nil {
			count = rz_buf_write_at(sparse.base, sparse.offset, data, length)
		}
	}
	if count >= 0 {
		sparse.offset += u64(count)
	}
	return count
}

@(private = "file")
sparse_seek :: proc "c" (buffer: ^Buffer, address: i64, whence: c.int) -> i64 {
	sparse := state(buffer)
	if sparse.base != nil && sparse.base.type == .Io && whence != BUFFER_SEEK_END {
		return buffer_seek_io_offset(&sparse.offset, address, whence)
	}
	size := sparse_get_size(buffer) if whence == BUFFER_SEEK_END else 0
	offset := buffer_seek_offset(sparse.offset, size, address, whence)
	if offset != -1 {
		sparse.offset = u64(offset)
	}
	return offset
}

// Returns all chunks, which belong to the buffer and are valid until the next
// change. It is nil if the buffer is not sparse or was never written.
@(export)
rz_buf_sparse_get_chunks :: proc "c" (buffer: ^Buffer, count: ^c.size_t) -> [^]Sparse_Chunk {
	if !precondition(buffer != nil && count != nil) {
		return nil
	}
	if buffer.methods != &buffer_sparse_methods {
		count^ = 0
		return nil
	}
	sparse := state(buffer)
	count^ = sparse.chunks.len
	return ([^]Sparse_Chunk)(sparse.chunks.a)
}

// Does nothing if the buffer is not sparse.
@(export)
rz_buf_sparse_set_write_mode :: proc "c" (buffer: ^Buffer, mode: Sparse_Write_Mode) {
	if precondition(buffer != nil) && buffer.methods == &buffer_sparse_methods {
		state(buffer).write_mode = mode
	}
}

// Returns whether there are chunks in the given area of a sparse buffer. from and
// to are inclusive.
@(export)
rz_buf_sparse_populated_in :: proc "c" (buffer: ^Buffer, from, to: u64) -> c.bool {
	if !precondition(buffer != nil) {
		return false
	}
	if buffer.methods != &buffer_sparse_methods {
		return false
	}
	chunks := chunks_of(state(buffer))
	first := chunks_until(chunks, from)
	if first > 0 && chunks[first - 1].to >= from {
		return true
	}
	return chunks_until(chunks, to) > first
}
