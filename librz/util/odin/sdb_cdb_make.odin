// SPDX-FileCopyrightText: D. J. Bernstein <djb@cr.yp.to>
// SPDX-License-Identifier: CC-PDDC

package rz_util

import "base:intrinsics"
import "core:c"

// Writes the format which is described in sdb_cdb.odin.

@(private = "file", default_calling_convention = "c")
foreign _ {
	write :: proc(fd: c.int, data: rawptr, size: c.size_t) -> int ---
}

// Pairs per element of the list.
@(private = "file")
LIST_SIZE :: 1000

// Mirrors struct buffer in buffer.h.
Cdb_Buffer :: struct {
	data:  [^]u8,
	used:  u32,
	size:  u32,
	fd:    c.int,
	write: proc "c" (fd: c.int, data: [^]u8, length: c.int) -> c.int,
}

#assert(offset_of(Cdb_Buffer, used) == size_of(rawptr))
#assert(offset_of(Cdb_Buffer, size) == size_of(rawptr) + 4)
#assert(offset_of(Cdb_Buffer, fd) == size_of(rawptr) + 8)
#assert(offset_of(Cdb_Buffer, write) == 2 * size_of(rawptr) + 8)
#assert(size_of(Cdb_Buffer) == 3 * size_of(rawptr) + 8)

// Mirrors struct cdb_hp in cdb_make.h. The position is 0 if a slot is unused.
Cdb_Slot :: struct {
	hash, position: u32,
}

// Mirrors struct cdb_hplist.
Cdb_Slot_List :: struct {
	slots:  [LIST_SIZE]Cdb_Slot,
	next:   ^Cdb_Slot_List,
	length: c.int,
}

#assert(offset_of(Cdb_Slot_List, next) == 8 * LIST_SIZE)
#assert(offset_of(Cdb_Slot_List, length) == 8 * LIST_SIZE + size_of(rawptr))
#assert(size_of(Cdb_Slot_List) == 8 * LIST_SIZE + 2 * size_of(rawptr))

// Mirrors struct cdb_make.
Cdb_Make :: struct {
	buffer_data: [8192]u8,
	header:      [CDB_HEADER_SIZE]u8,
	// Number of pairs in each table.
	count:       [CDB_TABLES]u32,
	// Index of the first pair of each table in split.
	start:       [CDB_TABLES]u32,
	// The slots of all pairs, starting with the last ones.
	head:        ^Cdb_Slot_List,
	// The slots sorted by table, followed by the space for the largest table.
	split:       [^]Cdb_Slot,
	table:       [^]Cdb_Slot,
	pair_count:  u32,
	// Slots of the largest table.
	table_size:  u32,
	buffer:      Cdb_Buffer,
	position:    u32,
	// Is -1 after a failure, because the file is incomplete then.
	fd:          c.int,
}

#assert(offset_of(Cdb_Make, header) == 8192)
#assert(offset_of(Cdb_Make, count) == 9216)
#assert(offset_of(Cdb_Make, start) == 10240)
#assert(offset_of(Cdb_Make, head) == 11264)
#assert(offset_of(Cdb_Make, pair_count) == 11264 + 3 * size_of(rawptr))
#assert(offset_of(Cdb_Make, buffer) == 11272 + 3 * size_of(rawptr))
#assert(offset_of(Cdb_Make, position) == 11280 + 6 * size_of(rawptr))
#assert(offset_of(Cdb_Make, fd) == 11284 + 6 * size_of(rawptr))
#assert(size_of(Cdb_Make) == 11288 + 6 * size_of(rawptr))

@(private = "file")
write_fd :: proc "c" (fd: c.int, data: [^]u8, length: c.int) -> c.int {
	return c.int(write(fd, data, c.size_t(length)))
}

@(private = "file")
write_all :: proc "contextless" (buffer: ^Cdb_Buffer, data: []u8) -> bool {
	return len(data) == 0 || buffer.write(buffer.fd, raw_data(data), c.int(len(data))) == c.int(len(data))
}

@(private = "file")
flush :: proc "contextless" (buffer: ^Cdb_Buffer) -> bool {
	used := buffer.used
	buffer.used = 0
	return write_all(buffer, buffer.data[:used])
}

@(private = "file")
put :: proc "contextless" (buffer: ^Cdb_Buffer, data: []u8) -> bool {
	data := data
	for {
		length := min(len(data), int(buffer.size - buffer.used))
		intrinsics.mem_copy_non_overlapping(buffer.data[buffer.used:], raw_data(data), length)
		buffer.used += u32(length)
		data = data[length:]
		if len(data) == 0 {
			return true
		}
		flush(buffer) or_return
	}
}

// Start a new file.
cdb_make_start :: proc "contextless" (maker: ^Cdb_Make, fd: c.int) {
	maker.head = nil
	maker.split = nil
	maker.table = nil
	maker.pair_count = 0
	maker.fd = fd
	maker.position = CDB_HEADER_SIZE
	maker.buffer = {raw_data(&maker.buffer_data), 0, size_of(maker.buffer_data), fd, write_fd}
	maker.table_size = 1
	maker.count = {}
	fd_seek_to(fd, CDB_HEADER_SIZE)
}

// Release the memory which is held between cdb_make_start() and
// cdb_make_finish().
cdb_make_free :: proc "contextless" (maker: ^Cdb_Make) {
	for list := maker.head; list != nil; {
		next := list.next
		free(list)
		list = next
	}
	maker.head = nil
	free(maker.split)
	maker.split = nil
	maker.table = nil
}

@(private = "file")
advance :: proc "contextless" (maker: ^Cdb_Make, length: u32) -> bool {
	position, overflow := intrinsics.overflow_add(maker.position, length)
	if overflow {
		return false
	}
	maker.position = position
	return true
}

@(private = "file")
remember_slot :: proc "contextless" (maker: ^Cdb_Make, hash: u32) -> bool {
	list := maker.head
	if list == nil || list.length >= LIST_SIZE {
		list = (^Cdb_Slot_List)(malloc(size_of(Cdb_Slot_List)))
		if list == nil {
			return false
		}
		list.length = 0
		list.next = maker.head
		maker.head = list
	}
	list.slots[list.length] = {hash, maker.position}
	list.length += 1
	maker.pair_count += 1
	maker.count[hash & 0xff] += 1
	maker.table_size = max(maker.table_size, maker.count[hash & 0xff] * 2)
	return true
}

// Append a pair, whose key and value must be followed by a NUL. Returns false
// if it is too large, which leaves the file unchanged, or if writing failed. In
// the second case cdb_make_finish() is going to fail as well.
cdb_make_add :: proc "contextless" (maker: ^Cdb_Make, key, value: []u8) -> bool {
	key_data := raw_data(key)[:len(key) + 1]
	value_data := raw_data(value)[:len(value) + 1]
	if len(key_data) > CDB_MAX_KEY || len(value_data) >= CDB_MAX_VALUE {
		return false
	}
	lengths: [CDB_LENGTHS_SIZE]u8
	store_u32le(lengths[:], u32(len(key_data)) | u32(len(value_data)) << 8)
	if !put(&maker.buffer, lengths[:]) ||
	   !put(&maker.buffer, key_data) ||
	   !put(&maker.buffer, value_data) ||
	   !remember_slot(maker, sdb_hash(cstring(raw_data(key)))) ||
	   !advance(maker, u32(CDB_LENGTHS_SIZE + len(key_data) + len(value_data))) {
		maker.fd = -1
		return false
	}
	return true
}

@(private = "file")
write_tables :: proc "contextless" (maker: ^Cdb_Make) -> bool {
	size := maker.table_size + maker.pair_count
	if size > max(u32) / size_of(Cdb_Slot) {
		return false
	}
	maker.split = ([^]Cdb_Slot)(malloc(c.size_t(size) * size_of(Cdb_Slot)))
	if maker.split == nil {
		return false
	}
	split := maker.split[:maker.pair_count]
	maker.table = maker.split[maker.pair_count:]

	end: u32
	for count, i in maker.count {
		end += count
		maker.start[i] = end
	}
	for list := maker.head; list != nil; list = list.next {
		#reverse for slot in list.slots[:list.length] {
			start := &maker.start[slot.hash & 0xff]
			start^ -= 1
			split[start^] = slot
		}
	}

	for count, i in maker.count {
		store_u32le(maker.header[i * 4:], maker.position)
		if count == 0 {
			continue
		}
		table := maker.table[:count * 2]
		for &slot in table {
			slot = {}
		}
		for slot in split[maker.start[i]:][:count] {
			index := (slot.hash >> 8) % u32(len(table))
			for table[index].position != 0 {
				index += 1
				if int(index) == len(table) {
					index = 0
				}
			}
			table[index] = slot
		}
		for slot in table {
			bytes: [CDB_SLOT_SIZE]u8
			store_u32le(bytes[:], slot.hash)
			store_u32le(bytes[4:], slot.position)
			if !put(&maker.buffer, bytes[:]) || !advance(maker, CDB_SLOT_SIZE) {
				return false
			}
		}
	}
	return flush(&maker.buffer) && fd_seek_to(maker.fd, 0) && write_all(&maker.buffer, maker.header[:])
}

// Write the tables and the header, and release all memory. Returns false if
// anything could not be written since cdb_make_start().
cdb_make_finish :: proc "contextless" (maker: ^Cdb_Make) -> bool {
	ok := write_tables(maker)
	cdb_make_free(maker)
	return ok
}
