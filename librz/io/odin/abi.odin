// SPDX-FileCopyrightText: 2017-2020 condret <condr3t@protonmail.com>
// SPDX-FileCopyrightText: 2017-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2017-2020 alvaro <alvaro.felipe91@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Odin implementation of rz_io, exported through the C ABI declared in
// librz/include/rz_io.h. See doc/odin.md for the porting rules.
package rz_io

import "core:c"
import util "rz:util/odin"

when ODIN_OS != .Linux {
	#panic("the layouts and the code of rz_io were only ported for Linux")
}

// Mirrors HAVE_PTRACE and USE_PTRACE_WRAP in rz_userconf.h. They decide which
// members Io and Io_Bind have.
HAVE_PTRACE :: #config(HAVE_PTRACE, true)
USE_PTRACE_WRAP :: #config(USE_PTRACE_WRAP, true)

// Enables RZ_LOG_DEBUG(). Mirrors RZ_BUILD_DEBUG in rz_userconf.h.
BUILD_DEBUG :: #config(RZ_BUILD_DEBUG, false)

// Mirrors RZ_IO_SEEK_*, which have the values of SEEK_*.
SEEK_SET :: 0
SEEK_CUR :: 1
SEEK_END :: 2

// Mirrors RZ_PERM_* in rz_types.h.
PERM_R :: 4
PERM_W :: 2
PERM_X :: 1
PERM_RW :: PERM_R | PERM_W
PERM_RX :: PERM_R | PERM_X
PERM_RWX :: PERM_R | PERM_W | PERM_X
PERM_SHAR :: 8
PERM_PRIV :: 16
PERM_ACCESS :: 32
PERM_CREAT :: 64

// Mirrors the values of RzEventType in rz_event.h which rz_io sends. data is an
// ^Event_Write, ^Event_Descriptor_Close or ^Event_Map_Delete.
EVENT_IO_WRITE :: 11
EVENT_IO_DESC_CLOSE :: 12
EVENT_IO_MAP_DEL :: 13

// Bits of Io.p_cache.
P_CACHE_READ :: 1
P_CACHE_WRITE :: 2

// Mirrors struct ptrace_wrap_instance_t in ptrace_wrap.h: a thread, which makes
// all ptrace calls. Only the functions of ptrace-wrap access its members.
Ptrace_Wrap :: struct {
	thread:            c.ulong,
	request_semaphore: Semaphore,
	request:           struct {
		type:      c.int,
		arguments: struct #raw_union {
			ptrace: struct {
				request:  c.int,
				pid:      c.int,
				addr:     rawptr,
				data:     rawptr,
				error:    ^c.int,
			},
			call:   [3]rawptr,
		},
	},
	result_semaphore:  Semaphore,
	result:            struct #raw_union {
		number:  c.long,
		pointer: rawptr,
	},
}

// Mirrors sem_t.
Semaphore :: struct {
	_: [4]c.long,
}

when USE_PTRACE_WRAP {
	Ptrace_Wrap_Pointer :: ^Ptrace_Wrap
} else {
	Ptrace_Wrap_Pointer :: struct {}
}

// Mirrors RzIO, which C code accesses directly.
Io :: struct {
	// The current descriptor, can be nil. It is only borrowed from files.
	descriptor:        ^Descriptor,
	offset:            u64,
	bits:              c.int,
	// Whether addresses are translated by the maps instead of being offsets in
	// the current descriptor.
	va:                c.int,
	// Whether to fill a buffer with overflow_byte before reading into it.
	ff:                c.int,
	overflow_byte:     c.int,
	aslr:              c.int,
	// Whether a newly opened descriptor becomes the current one.
	autofd:            c.int,
	// Whether to read (PERM_R) from or write (PERM_W) to the cache.
	cached:            c.int,
	// Whether to write everything which is read to the cache.
	cachemode:         c.bool,
	// Whether to use the cache of the descriptors, P_CACHE_*.
	p_cache:           c.int,
	map_ids:           ^util.ID_Pool,
	// ^Map in ascending order of priority
	maps:              util.Pointer_Vector,
	// The parts of the maps which are not covered by others, whose user is the
	// ^Map
	map_skyline:       util.Skyline,
	// ^Descriptor by fd, owned
	files:             ^util.ID_Storage,
	// ^Cache_Entry from old to new
	cache:             util.Pointer_Vector,
	// The user of an item is the ^Cache_Entry.
	cache_skyline:     util.Skyline,
	// Applied to all written data if it is not nil.
	write_mask:        [^]u8,
	write_mask_length: c.int,
	// ^Plugin by name, borrowed
	plugins:           ^util.HtSP,
	runprofile:        cstring,
	envprofile:        cstring,
	// Created by the first use.
	ptrace_wrap:       Ptrace_Wrap_Pointer,
	args:              cstring,
	event:             ^util.Event,
	cb_printf_user:    rawptr,
	cb_printf:         util.Printf_Callback,
	corebind:          util.Core_Bind,
	interrupt:         ^util.Interrupt,
}

// Mirrors RzIODesc.
Descriptor :: struct {
	fd:      c.int,
	perm:    c.int,
	// Owned, like name and referer.
	uri:     cstring,
	name:    cstring,
	referer: cstring,
	// ^Descriptor_Cache by address / DESCRIPTOR_CACHE_SIZE, nil if unused.
	cache:   ^util.HtUP,
	// Belongs to the plugin.
	data:    rawptr,
	plugin:  ^Plugin,
	io:      ^Io,
}

// Mirrors RzIODescData, the data of the plugins for debuggers.
Descriptor_Data :: struct {
	magic: u64,
	pid:   c.int,
	tid:   c.int,
	data:  rawptr,
}

// Mirrors RzIOPlugin. All procedures are optional.
Plugin :: struct {
	name:           cstring,
	desc:           cstring,
	version:        cstring,
	author:         cstring,
	license:        cstring,
	widget:         rawptr,
	// Separated by commas
	uris:           cstring,
	listener:       proc "c" (descriptor: ^Descriptor) -> c.int,
	isdbg:          c.bool,
	system:         proc "c" (io: ^Io, descriptor: ^Descriptor, command: cstring) -> cstring,
	open:           proc "c" (io: ^Io, uri: cstring, perm, mode: c.int) -> ^Descriptor,
	// Returns a list of ^Descriptor.
	open_many:      proc "c" (io: ^Io, uri: cstring, perm, mode: c.int) -> ^util.List,
	// Reads from and writes to the current offset. Returns the number of bytes,
	// or a negative number on failure.
	read:           proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int,
	// whence is SEEK_*. Returns the new offset.
	lseek:          proc "c" (io: ^Io, descriptor: ^Descriptor, offset: u64, whence: c.int) -> u64,
	write:          proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int,
	// Returns 0 on success.
	close:          proc "c" (descriptor: ^Descriptor) -> c.int,
	is_blockdevice: proc "c" (descriptor: ^Descriptor) -> c.bool,
	is_chardevice:  proc "c" (descriptor: ^Descriptor) -> c.bool,
	getpid:         proc "c" (descriptor: ^Descriptor) -> c.int,
	gettid:         proc "c" (descriptor: ^Descriptor) -> c.int,
	getbase:        proc "c" (descriptor: ^Descriptor, base: ^u64) -> c.bool,
	resize:         proc "c" (io: ^Io, descriptor: ^Descriptor, size: u64) -> c.bool,
	accept:         proc "c" (io: ^Io, descriptor: ^Descriptor, fd: c.int) -> c.bool,
	create:         proc "c" (io: ^Io, file: cstring, mode, type: c.int) -> c.int,
	// Whether the plugin can open uri, with open_many if many is set.
	check:          proc "c" (io: ^Io, uri: cstring, many: c.bool) -> c.bool,
	get_buf:        proc "c" (descriptor: ^Descriptor, size: ^u64) -> [^]u8,
	download_file:  proc "c" (io: ^Io, descriptor: ^Descriptor, remote, local: cstring) -> c.bool,
}

// Mirrors RzIOMap: the bytes from delta on of the descriptor with this fd are
// mapped to interval.
Map :: struct {
	fd:       c.int,
	perm:     c.int,
	id:       u32,
	interval: util.Address_Interval,
	delta:    u64,
	// Owned, can be nil.
	name:     cstring,
	// For users of rz_io, which can release it on EVENT_IO_MAP_DEL.
	user:     rawptr,
}

// Mirrors RzIOCache: a write to the cache. It owns both arrays, which have the
// size of interval.
Cache_Entry :: struct {
	interval: util.Address_Interval,
	data:     [^]u8,
	// The data before the write.
	odata:    [^]u8,
	// Whether the entry was committed.
	written:  c.int,
}

// Mirrors RZ_IO_DESC_CACHE_SIZE.
DESCRIPTOR_CACHE_SIZE :: 64

// Mirrors RzIODescCache: written data of a block of a descriptor.
Descriptor_Cache :: struct {
	// A bit for each byte of data that is valid.
	cached: u64,
	data:   [DESCRIPTOR_CACHE_SIZE]u8,
}

// Mirrors RzEventIOWrite.
Event_Write :: struct {
	addr:   u64,
	data:   [^]u8,
	length: c.size_t,
}

// Mirrors RzEventIODescClose.
Event_Descriptor_Close :: struct {
	descriptor: ^Descriptor,
}

// Mirrors RzEventIOMapDel.
Event_Map_Delete :: struct {
	mapped: ^Map,
}

// Mirrors RzIOMalloc in io_memory.h, the data of descriptors which use the
// io_memory_*() functions. It owns buf.
Memory :: struct {
	buf:    [^]u8,
	size:   u32,
	offset: u64,
}

// Mirrors rz_ptrace_request_t and rz_ptrace_data_t.
Ptrace_Request :: c.int
Ptrace_Data :: rawptr

when HAVE_PTRACE {
	Bind_Ptrace :: proc "c" (io: ^Io, request: Ptrace_Request, pid: c.int, addr: rawptr, data: Ptrace_Data) -> c.long
	Bind_Ptrace_Func :: proc "c" (io: ^Io, func: Ptrace_Func, user: rawptr) -> rawptr
} else {
	Bind_Ptrace :: struct {}
	Bind_Ptrace_Func :: struct {}
}
Ptrace_Func :: proc "c" (user: rawptr) -> rawptr

// Mirrors RzIOBind. The members are the functions called rz_io_<name>, except
// where there is a comment.
Io_Bind :: struct {
	// Always 1
	init:            c.int,
	io:              ^Io,
	fd_get_current:  proc "c" (io: ^Io) -> c.int,
	// rz_io_use_fd()
	desc_use:        proc "c" (io: ^Io, fd: c.int) -> c.bool,
	desc_get:        proc "c" (io: ^Io, fd: c.int) -> ^Descriptor,
	desc_size:       proc "c" (descriptor: ^Descriptor) -> u64,
	// rz_io_open_nomap()
	open:            proc "c" (io: ^Io, uri: cstring, perm, mode: c.int) -> ^Descriptor,
	open_at:         proc "c" (io: ^Io, uri: cstring, perm, mode: c.int, at: u64, mapped: ^^Map) -> ^Descriptor,
	// rz_io_fd_close()
	close:           proc "c" (io: ^Io, fd: c.int) -> c.bool,
	// rz_io_read_at_mapped()
	read_at:         proc "c" (io: ^Io, addr: u64, data: [^]u8, length: c.size_t) -> c.bool,
	nread_at:        proc "c" (io: ^Io, addr: u64, data: [^]u8, length: c.size_t) -> c.int,
	write_at:        proc "c" (io: ^Io, addr: u64, data: [^]u8, length: c.size_t) -> c.bool,
	system:          proc "c" (io: ^Io, command: cstring) -> cstring,
	fd_open:         proc "c" (io: ^Io, uri: cstring, perm, mode: c.int) -> c.int,
	fd_close:        proc "c" (io: ^Io, fd: c.int) -> c.bool,
	fd_seek:         proc "c" (io: ^Io, fd: c.int, addr: u64, whence: c.int) -> u64,
	fd_size:         proc "c" (io: ^Io, fd: c.int) -> u64,
	fd_resize:       proc "c" (io: ^Io, fd: c.int, size: u64) -> c.bool,
	fd_read:         proc "c" (io: ^Io, fd: c.int, data: [^]u8, length: c.size_t) -> c.int,
	fd_write:        proc "c" (io: ^Io, fd: c.int, data: [^]u8, length: c.size_t) -> c.int,
	fd_read_at:      proc "c" (io: ^Io, fd: c.int, addr: u64, data: [^]u8, length: c.size_t) -> c.int,
	fd_write_at:     proc "c" (io: ^Io, fd: c.int, addr: u64, data: [^]u8, length: c.size_t) -> c.int,
	fd_is_dbg:       proc "c" (io: ^Io, fd: c.int) -> c.bool,
	fd_get_name:     proc "c" (io: ^Io, fd: c.int) -> cstring,
	// rz_io_map_get_for_fd()
	fd_get_map:      proc "c" (io: ^Io, fd: c.int) -> ^util.List,
	// rz_io_map_remap_fd()
	fd_remap:        proc "c" (io: ^Io, fd: c.int, addr: u64) -> c.bool,
	// rz_io_fd_get_buf()
	fd_getbuf:       proc "c" (io: ^Io, fd: c.int, size: ^u64) -> [^]u8,
	is_valid_offset: proc "c" (io: ^Io, addr: u64, perm: c.int) -> c.bool,
	addr_is_mapped:  proc "c" (io: ^Io, addr: u64) -> c.bool,
	map_get:         proc "c" (io: ^Io, addr: u64) -> ^Map,
	map_get_paddr:   proc "c" (io: ^Io, paddr: u64) -> ^Map,
	map_add:         proc "c" (io: ^Io, fd, perm: c.int, delta, addr, size: u64) -> ^Map,
	v2p:             proc "c" (io: ^Io, addr: u64) -> u64,
	p2v:             proc "c" (io: ^Io, paddr: u64) -> u64,
	ptrace:          Bind_Ptrace,
	ptrace_func:     Bind_Ptrace_Func,
}

// The configured plugins in io_plugins.c, declared as the first element.
@(default_calling_convention = "c")
foreign {
	rz_io_static_plugins: ^Plugin
	rz_io_static_plugins_count: c.size_t
}

// test_rz_io_layout in test_io.c checks the C side of the same layouts.
#assert(offset_of(Io, ff) == offset_of(Io, offset) + 16)
#assert(offset_of(Io, p_cache) == offset_of(Io, offset) + 40)
#assert(offset_of(Memory, size) == size_of(rawptr))
when size_of(rawptr) == 8 {
	#assert(size_of(Ptrace_Wrap) == 120)
	#assert(offset_of(Io, map_ids) == 56)
	#assert(offset_of(Io, maps) == 64)
	#assert(offset_of(Io, map_skyline) == 120)
	#assert(offset_of(Io, files) == 176)
	#assert(offset_of(Io, cache) == 184)
	#assert(offset_of(Io, cache_skyline) == 240)
	#assert(offset_of(Io, write_mask) == 296)
	#assert(offset_of(Io, plugins) == 312)
	#assert(offset_of(Io, envprofile) == 328)
	#assert(offset_of(Io, args) == (344 when USE_PTRACE_WRAP else 336))
	#assert(offset_of(Io, corebind) == offset_of(Io, args) + 32)
	#assert(offset_of(Io, interrupt) == offset_of(Io, args) + 248)
	#assert(size_of(Io) == offset_of(Io, args) + 256)
	#assert(offset_of(Descriptor, uri) == 8)
	#assert(offset_of(Descriptor, cache) == 32)
	#assert(offset_of(Descriptor, io) == 56)
	#assert(size_of(Descriptor) == 64)
	#assert(offset_of(Descriptor_Data, data) == 16)
	#assert(size_of(Descriptor_Data) == 24)
	#assert(offset_of(Plugin, isdbg) == 64)
	#assert(offset_of(Plugin, open) == 80)
	#assert(offset_of(Plugin, read) == 96)
	#assert(offset_of(Plugin, close) == 120)
	#assert(offset_of(Plugin, resize) == 168)
	#assert(offset_of(Plugin, check) == 192)
	#assert(offset_of(Plugin, download_file) == 208)
	#assert(size_of(Plugin) == 216)
	#assert(offset_of(Map, interval) == 16)
	#assert(offset_of(Map, delta) == 32)
	#assert(offset_of(Map, name) == 40)
	#assert(size_of(Map) == 56)
	#assert(offset_of(Cache_Entry, data) == 16)
	#assert(offset_of(Cache_Entry, written) == 32)
	#assert(size_of(Cache_Entry) == 40)
	#assert(offset_of(Descriptor_Cache, data) == 8)
	#assert(size_of(Descriptor_Cache) == 72)
	#assert(size_of(Event_Write) == 24)
	#assert(size_of(Event_Descriptor_Close) == 8)
	#assert(size_of(Event_Map_Delete) == 8)
	#assert(offset_of(Memory, offset) == 16)
	#assert(size_of(Memory) == 24)
	#assert(offset_of(Io_Bind, read_at) == 72)
	#assert(offset_of(Io_Bind, fd_seek) == 120)
	#assert(offset_of(Io_Bind, fd_getbuf) == 208)
	#assert(offset_of(Io_Bind, map_add) == 248)
	#assert(offset_of(Io_Bind, p2v) == 264)
	#assert(size_of(Io_Bind) == (288 when HAVE_PTRACE else 272))
}
