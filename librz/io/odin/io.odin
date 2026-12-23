// SPDX-FileCopyrightText: 2008-2019 condret <condr3t@protonmail.com>
// SPDX-FileCopyrightText: 2008-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2019 alvaro_fe <alvaro.felipe91@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_io

import "core:c"
import util "rz:util/odin"

@(private = "file")
EXTEND_BLOCK_SIZE :: 256

@(private = "file")
SHIFT_BLOCK_SIZE :: 0x10000

@(export)
rz_io_version :: proc "c" () -> cstring {
	return util.RZ_VERSION
}

@(export)
rz_io_new :: proc "c" () -> ^Io {
	return rz_io_init((^Io)(util.calloc(1, size_of(Io))))
}

@(export)
rz_io_init :: proc "c" (io: ^Io) -> ^Io {
	if !util.precondition(io != nil) {
		return nil
	}
	rz_io_desc_init(io)
	util.rz_vector_init(&io.map_skyline.v, size_of(util.Skyline_Item), nil, nil)
	rz_io_map_init(io)
	rz_io_cache_init(io)
	rz_io_plugin_init(io)
	io.event = util.rz_event_new(io)
	return io
}

@(export)
rz_io_free :: proc "c" (io: ^Io) {
	if io != nil {
		rz_io_fini(io)
		util.free(io)
	}
}

// Releases everything except for io itself.
@(export)
rz_io_fini :: proc "c" (io: ^Io) -> c.int {
	if io == nil {
		return 0
	}
	rz_io_desc_cache_fini_all(io)
	rz_io_desc_fini(io)
	rz_io_map_fini(io)
	util.ht_sp_free(io.plugins)
	rz_io_cache_fini(io)
	util.free(rawptr(io.runprofile))
	io.runprofile = nil
	util.rz_event_free(io.event)
	util.free(rawptr(io.envprofile))
	util.free(rawptr(io.args))
	util.free(io.write_mask)
	when USE_PTRACE_WRAP {
		release_ptrace_wrap(io)
	}
	return 1
}

// Closes all descriptors and removes the maps and the cache.
@(export)
rz_io_close_all :: proc "c" (io: ^Io) -> c.int {
	if io == nil {
		return 0
	}
	rz_io_desc_fini(io)
	rz_io_map_reset(io)
	rz_io_desc_init(io)
	rz_io_cache_reset(io, 0)
	return 1
}

// Opens a malloc:// descriptor with a copy of buffer.
@(export)
rz_io_open_buffer :: proc "c" (io: ^Io, buffer: ^util.Buffer, perm, mode: c.int) -> ^Descriptor {
	size := util.rz_buf_size(buffer)
	uri := util.rz_str_newf("malloc://%lld", c.longlong(size))
	defer util.free(rawptr(uri))
	descriptor := rz_io_open_nomap(io, uri, perm, mode)
	if descriptor != nil {
		data := util.rz_buf_data(buffer, &size)
		rz_io_desc_write(descriptor, data, c.size_t(size))
	}
	return descriptor
}

// The descriptor becomes the current one if autofd is set or if there is none.
@(export)
rz_io_open_nomap :: proc "c" (io: ^Io, uri: cstring, perm, mode: c.int) -> ^Descriptor {
	if !util.precondition(io != nil && uri != nil) {
		return nil
	}
	descriptor := rz_io_desc_open(io, uri, perm, mode)
	if (io.autofd != 0 || io.descriptor == nil) && descriptor != nil {
		io.descriptor = descriptor
	}
	return descriptor
}

// Opens a file and maps it to 0.
@(export)
rz_io_open :: proc "c" (io: ^Io, uri: cstring, perm, mode: c.int) -> ^Descriptor {
	if !util.precondition(io != nil) {
		return nil
	}
	descriptor := rz_io_open_nomap(io, uri, perm, mode)
	if descriptor == nil {
		return nil
	}
	rz_io_map_new(io, descriptor.fd, descriptor.perm, 0, 0, rz_io_desc_size(descriptor))
	return descriptor
}

// Opens a file and maps it to at. If it reaches over the end of the address
// space, a second map at 0 has the rest. mapped can be nil, otherwise it gets
// the map which starts at at.
@(export)
rz_io_open_at :: proc "c" (io: ^Io, uri: cstring, perm, mode: c.int, at: u64, mapped: ^^Map) -> ^Descriptor {
	if !util.precondition(io != nil && uri != nil) {
		return nil
	}
	descriptor := rz_io_open_nomap(io, uri, perm, mode)
	if descriptor == nil {
		return nil
	}
	size := rz_io_desc_size(descriptor)
	first_size := size
	if reaches_over_end(at, size) {
		first_size = -at
		io_map_new(io, descriptor.fd, descriptor.perm, first_size, 0, size - first_size)
	}
	created := io_map_new(io, descriptor.fd, descriptor.perm, 0, at, first_size)
	if mapped != nil {
		mapped^ = created
	}
	return descriptor
}

// Returns a list of ^Descriptor, which are not mapped.
@(export)
rz_io_open_many :: proc "c" (io: ^Io, uri: cstring, perm, mode: c.int) -> ^util.List {
	if !util.precondition(io != nil && io.files != nil && uri != nil) {
		return nil
	}
	plugin := rz_io_plugin_resolve(io, uri, true)
	if plugin == nil || plugin.open_many == nil || plugin.close == nil {
		return nil
	}
	descriptors := plugin.open_many(io, uri, perm, mode)
	if descriptors == nil {
		return nil
	}
	for node := descriptors.head; node != nil; node = node.next {
		descriptor := (^Descriptor)(node.val)
		if descriptor == nil {
			continue
		}
		if descriptor.plugin == nil {
			descriptor.plugin = plugin
		}
		if descriptor.uri == nil {
			descriptor.uri = util.rz_str_dup(uri)
		}
		rz_io_desc_add(io, descriptor)
		if io.descriptor == nil {
			io.descriptor = descriptor
		}
	}
	return descriptors
}

// Opens the file of a descriptor again, which keeps the fd and the maps.
@(export)
rz_io_reopen :: proc "c" (io: ^Io, fd, perm, mode: c.int) -> c.bool {
	old := rz_io_desc_get(io, fd)
	if old == nil {
		return false
	}
	uri := old.referer if old.referer != nil else old.uri
	reopened := rz_io_open_nomap(io, uri, perm, mode)
	if reopened == nil {
		return false
	}
	rz_io_desc_exchange(io, old.fd, reopened.fd)
	if io.descriptor == old {
		io.descriptor = reopened
	}
	return rz_io_desc_close(old)
}

@(export)
rz_io_size :: proc "c" (io: ^Io) -> u64 {
	return rz_io_desc_size(io.descriptor) if io != nil else 0
}

@(export)
rz_io_is_listener :: proc "c" (io: ^Io) -> c.bool {
	if io == nil || io.descriptor == nil || io.descriptor.plugin == nil || io.descriptor.plugin.listener == nil {
		return false
	}
	return io.descriptor.plugin.listener(io.descriptor) != 0
}

@(export)
rz_io_system :: proc "c" (io: ^Io, command: cstring) -> cstring {
	if io == nil || io.descriptor == nil || io.descriptor.plugin == nil || io.descriptor.plugin.system == nil {
		return nil
	}
	if is_empty(command) {
		return nil
	}
	return io.descriptor.plugin.system(io, io.descriptor, command)
}

// Resizes the current descriptor and the maps which had its size.
@(export)
rz_io_resize :: proc "c" (io: ^Io, size: u64) -> c.bool {
	if !util.precondition(io != nil && io.descriptor != nil) {
		return false
	}
	fd := io.descriptor.fd
	maps := rz_io_map_get_for_fd(io, fd)
	defer util.rz_list_free(maps)
	old_size := rz_io_fd_size(io, fd)
	if !rz_io_desc_resize(io.descriptor, size) {
		return false
	}
	if maps == nil {
		return true
	}
	for node := maps.head; node != nil; node = node.next {
		mapped := (^Map)(node.val)
		if mapped.interval.size == old_size {
			rz_io_map_resize(io, mapped.id, size)
		}
	}
	return true
}

@(export)
rz_io_close :: proc "c" (io: ^Io) -> c.bool {
	return io != nil && rz_io_desc_close(io.descriptor)
}

// Inserts size zero bytes at the offset addr of the current descriptor.
@(export)
rz_io_extend_at :: proc "c" (io: ^Io, addr, size: u64) -> c.bool {
	if !util.precondition(io != nil) {
		return false
	}
	descriptor := io.descriptor
	if descriptor == nil || descriptor.plugin == nil {
		return false
	}
	if size == 0 {
		return true
	}
	if descriptor.perm & PERM_RW != PERM_RW {
		return false
	}
	old_size := rz_io_desc_size(descriptor)
	if addr > old_size || size > max(u64) - old_size {
		return false
	}
	if !rz_io_resize(io, old_size + size) {
		return false
	}

	// Move the data behind addr, starting with the last block.
	block: [EXTEND_BLOCK_SIZE]u8 = ---
	for remaining := old_size - addr; remaining > 0; {
		length := min(remaining, EXTEND_BLOCK_SIZE)
		remaining -= length
		source := addr + remaining
		if rz_io_pread_at(io, source, raw_data(&block), c.size_t(length)) != c.int(length) ||
		   rz_io_pwrite_at(io, source + size, raw_data(&block), c.size_t(length)) != c.int(length) {
			return false
		}
	}

	zeros := ([^]u8)(util.calloc(c.size_t(size), 1))
	if zeros == nil {
		return false
	}
	rz_io_pwrite_at(io, addr, zeros, c.size_t(size))
	util.free(zeros)
	return true
}

// Moves the bytes in the range from start to end up, or down if distance is
// negative. The bytes which are moved out of the range are lost.
@(export)
rz_io_shift :: proc "c" (io: ^Io, start, end: u64, distance: i64) -> c.bool {
	is_up := distance > 0
	shift := u64(distance) if is_up else -u64(distance)
	if shift == 0 || end - start <= shift {
		return false
	}
	block := ([^]u8)(util.calloc(1, SHIFT_BLOCK_SIZE))
	if block == nil {
		return false
	}
	defer util.free(block)
	remaining := end - start - shift
	source := end - shift if is_up else start + shift
	for remaining > 0 {
		length := min(remaining, SHIFT_BLOCK_SIZE)
		if is_up {
			source -= length
		}
		rz_io_read_at_mapped(io, source, block, c.size_t(length))
		rz_io_write_at(io, source + u64(distance), block, c.size_t(length))
		if !is_up {
			source += length
		}
		remaining -= length
	}
	return true
}

@(export)
rz_io_seek :: proc "c" (io: ^Io, offset: u64, whence: c.int) -> u64 {
	if io == nil {
		return 0
	}
	switch whence {
	case SEEK_SET:
		io.offset = offset
	case SEEK_CUR:
		io.offset += offset
	case:
		io.offset = rz_io_desc_seek(io.descriptor, offset, whence)
	}
	return io.offset
}

// Returns max(u64) if there is no map for the offset.
@(export)
rz_io_p2v :: proc "c" (io: ^Io, paddr: u64) -> u64 {
	mapped := rz_io_map_get_paddr(io, paddr)
	return paddr - mapped.delta + mapped.interval.addr if mapped != nil else max(u64)
}

// Returns max(u64) if the address is not mapped.
@(export)
rz_io_v2p :: proc "c" (io: ^Io, addr: u64) -> u64 {
	mapped := rz_io_map_get(io, addr)
	return addr - mapped.interval.addr + mapped.delta if mapped != nil else max(u64)
}

@(export)
rz_io_bind :: proc "c" (io: ^Io, bind: ^Io_Bind) {
	if !util.precondition(io != nil && bind != nil) {
		return
	}
	bind.io = io
	bind.init = 1
	bind.fd_get_current = rz_io_fd_get_current
	bind.desc_use = rz_io_use_fd
	bind.desc_get = rz_io_desc_get
	bind.desc_size = rz_io_desc_size
	bind.p2v = rz_io_p2v
	bind.v2p = rz_io_v2p
	bind.open = rz_io_open_nomap
	bind.open_at = rz_io_open_at
	bind.close = rz_io_fd_close
	bind.read_at = rz_io_read_at_mapped
	bind.nread_at = rz_io_nread_at
	bind.write_at = rz_io_write_at
	bind.system = rz_io_system
	bind.fd_open = rz_io_fd_open
	bind.fd_close = rz_io_fd_close
	bind.fd_seek = rz_io_fd_seek
	bind.fd_size = rz_io_fd_size
	bind.fd_resize = rz_io_fd_resize
	bind.fd_read = rz_io_fd_read
	bind.fd_write = rz_io_fd_write
	bind.fd_read_at = rz_io_fd_read_at
	bind.fd_write_at = rz_io_fd_write_at
	bind.fd_is_dbg = rz_io_fd_is_dbg
	bind.fd_get_name = rz_io_fd_get_name
	bind.fd_get_map = rz_io_map_get_for_fd
	bind.fd_remap = rz_io_map_remap_fd
	bind.fd_getbuf = rz_io_fd_get_buf
	bind.is_valid_offset = rz_io_is_valid_offset
	bind.map_get = rz_io_map_get
	bind.map_get_paddr = rz_io_map_get_paddr
	bind.addr_is_mapped = rz_io_addr_is_mapped
	bind.map_add = rz_io_map_add
	when HAVE_PTRACE {
		bind.ptrace = rz_io_ptrace
		bind.ptrace_func = rz_io_ptrace_func
	}
}
