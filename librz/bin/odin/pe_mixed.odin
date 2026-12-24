// SPDX-FileCopyrightText: 2018 JohnPeng47 <johnpeng47@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// Files with .NET and native code consist of three files: a DOS stub, the native
// file and the .NET file.

@(private = "file")
Mixed_Part :: enum c.int {
	Dos    = 0,
	Native = 1,
	Net    = 2,
}

// Mirrors struct rz_bin_pemixed_obj_t in pemixed.h.
Pe_Mixed :: struct {
	file:           cstring,
	size:           c.int,
	// Both own the object and its buffer, their other members belong to sub_bin_net.
	sub_bin_dos:    ^Pe_Object(u32),
	sub_bin_native: ^Pe_Object(u32),
	sub_bin_net:    ^Pe_Object(u32),
	b:              ^util.Buffer,
}

when size_of(rawptr) == 8 {
	#assert(size_of(Pe_Mixed) == 48)
	#assert(offset_of(Pe_Mixed, b) == 40)
}

// Returns an object with the bytes before the NT headers.
@(export)
rz_bin_pemixed_init_dos :: proc "c" (bin: ^Pe_Object(u32)) -> ^Pe_Object(u32) {
	size := u64(bin.dos_header.e_lfanew)
	bytes := ([^]u8)(util.malloc(c.size_t(size)))
	if bytes == nil {
		return nil
	}
	defer util.free(bytes)
	if util.rz_buf_read_at(bin.b, 0, bytes, size) == -1 {
		pe_log(.Error, "Cannot read buffer\n")
		return nil
	}
	dos := (^Pe_Object(u32))(util.calloc(1, size_of(Pe_Object(u32))))
	if dos == nil {
		return nil
	}
	dos.b = util.rz_buf_new_with_bytes(bytes, size)
	if dos.b == nil {
		util.free(dos)
		return nil
	}
	dos.size = size
	dos.dos_header = bin.dos_header
	return dos
}

// Returns an object for the same file without the .NET directory.
@(export)
rz_bin_pemixed_init_native :: proc "c" (bin: ^Pe_Object(u32)) -> ^Pe_Object(u32) {
	native := (^Pe_Object(u32))(util.malloc(size_of(Pe_Object(u32))))
	if native == nil {
		return nil
	}
	native^ = bin^
	native.b = util.rz_buf_new_with_buf(bin.b)
	if native.b == nil {
		util.free(native)
		pe_log(.Error, "failed to create new buffer\n")
		return nil
	}
	COM_DESCRIPTOR_OFFSET ::
		i32(size_of(Pe_Nt_Headers(u32))) - (len(Pe_Directory) - i32(Pe_Directory.Com_Descriptor)) * size_of(Pe_Data_Directory)
	address := i32(bin.dos_header.e_lfanew) + COM_DESCRIPTOR_OFFSET
	empty: Pe_Data_Directory
	util.rz_buf_write_at(native.b, u64(i64(address)), ([^]u8)(&empty), size_of(empty))
	return native
}

// The result is borrowed.
@(export)
rz_bin_pemixed_extract :: proc "c" (mixed: ^Pe_Mixed, part: c.int) -> ^Pe_Object(u32) {
	if mixed == nil {
		return nil
	}
	switch Mixed_Part(part) {
	case .Dos:
		return mixed.sub_bin_dos
	case .Native:
		return mixed.sub_bin_native
	case .Net:
		return mixed.sub_bin_net
	}
	return nil
}

@(private = "file")
free_part :: proc "contextless" (part: ^Pe_Object(u32)) {
	if part != nil {
		util.rz_buf_free(part.b)
		util.free(part)
	}
}

// Always returns nil.
@(export)
rz_bin_pemixed_free :: proc "c" (mixed: ^Pe_Mixed) -> rawptr {
	if mixed != nil {
		pe_free(mixed.sub_bin_net)
		free_part(mixed.sub_bin_dos)
		free_part(mixed.sub_bin_native)
		util.rz_buf_free(mixed.b)
		util.free(mixed)
	}
	return nil
}

// Returns nil for files which are not .NET files with native code.
@(export)
rz_bin_pemixed_from_bytes_new :: proc "c" (data: [^]u8, size: u64) -> ^Pe_Mixed {
	CLR_FLAG_IL_ONLY :: 1
	if data == nil {
		return nil
	}
	mixed := (^Pe_Mixed)(util.calloc(1, size_of(Pe_Mixed)))
	if mixed == nil {
		return nil
	}
	mixed.b = util.rz_buf_new_with_bytes(data, size)
	mixed.size = c.int(size)
	if mixed.b != nil {
		mixed.sub_bin_net = pe_new(mixed.b, true, u32)
	}
	net := mixed.sub_bin_net
	if net == nil || net.clr == nil || net.clr.header == nil || net.clr.header.flags & CLR_FLAG_IL_ONLY != 0 {
		rz_bin_pemixed_free(mixed)
		return nil
	}
	mixed.sub_bin_dos = rz_bin_pemixed_init_dos(net)
	mixed.sub_bin_native = rz_bin_pemixed_init_native(net)
	return mixed
}
