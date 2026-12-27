// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The variables io.* and file.*.
package rz_core

import "core:c"
import "core:c/libc"
import config "rz:config/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// Mirror the bits of RzIO.p_cache.
@(private = "file")
DESCRIPTOR_CACHE_READ :: 1
@(private = "file")
DESCRIPTOR_CACHE_WRITE :: 2

@(rodata, private)
IO_SETTINGS := [?]Setting {
	{name = "io.cache", value = "false", set = set_io_cache, description = "Change both of io.cache.{read,write}"},
	{
		name = "io.cache.auto",
		value = "false",
		set = set_io_cache_auto,
		description = "Automatic cache all reads in the IO backend",
	},
	{
		name = "io.cache.read",
		value = "false",
		set = set_io_cache_read,
		description = "Enable read cache for vaddr (or paddr when io.va=0)",
	},
	{
		name = "io.cache.write",
		value = "false",
		set = set_io_cache_write,
		description = "Enable write cache for vaddr (or paddr when io.va=0)",
	},
	{name = "io.pcache", value = "false", set = set_io_pcache, description = "io.cache for p-level"},
	{name = "io.pcache.write", value = "false", set = set_io_pcache_write, description = "Enable write-cache"},
	{name = "io.pcache.read", value = "false", set = set_io_pcache_read, description = "Enable read-cache"},
	{
		name = "io.ff",
		value = "true",
		set = set_io_ff,
		description = "Fill invalid buffers with 0xff instead of returning error",
	},
	{kind = .Boolean, name = "io.exec", value = "true", description = "See !!rizin -h~-x"},
	{
		kind = .Integer,
		name = "io.0xff",
		number = 0xff,
		set = set_io_0xff,
		description = "Use this value instead of 0xff to fill unallocated areas",
	},
	{name = "io.aslr", value = "false", set = set_io_aslr, description = "Disable ASLR for spawn and such"},
	{name = "io.va", value = "true", set = set_io_va, description = "Use virtual address layout"},
	{
		name = "io.pava",
		value = "false",
		set = set_io_pava,
		description = "Use EXPERIMENTAL paddr -> vaddr address mode",
	},
	{name = "io.autofd", value = "true", set = set_io_autofd, description = "Change fd when opening a new file"},
	{name = "io.unalloc", value = "false", set = set_io_unalloc, description = "Check each byte if it's allocated"},
	{
		name = "io.unalloc.ch",
		value = ".",
		set = set_io_unalloc_ch,
		description = "Char to display if byte is unallocated",
	},
	{kind = .Boolean, name = "file.info", value = "true", description = "RzBin info loaded"},
	{name = "file.offset", value = "", description = "Offset where the file will be mapped at"},
	{name = "file.path", value = "", set = set_file_path, description = "Path of current file"},
	{name = "file.lastpath", value = "", description = "Path of current file"},
	{name = "file.type", value = "", description = "Type of current file"},
	{kind = .Integer, name = "file.loadalign", number = 1024, description = "Alignment of load addresses"},
	{kind = .Integer, name = "file.openmany", number = 1, description = "Maximum number of files opened at once"},
	{
		kind = .Integer,
		name = "magic.depth",
		number = 100,
		description = "Recursivity depth in magic description strings",
	},
	{
		kind = .Boolean,
		name = "rap.loop",
		value = "true",
		description = "Run rap as a forever-listening daemon (=:9090)",
	},
}

@(private = "file")
set_cache_permission :: proc "contextless" (user, data: rawptr, permission: c.int) {
	cached := &(^Core)(user).io.cached
	if node_boolean(data) {
		cached^ |= permission
	} else {
		cached^ &= ~permission
	}
}

@(private)
set_io_cache :: proc "c" (user, data: rawptr) -> c.bool {
	set_cache_permission(user, data, io.PERM_R)
	set_cache_permission(user, data, io.PERM_W)
	return true
}

@(private)
set_io_cache_read :: proc "c" (user, data: rawptr) -> c.bool {
	set_cache_permission(user, data, io.PERM_R)
	return true
}

@(private)
set_io_cache_write :: proc "c" (user, data: rawptr) -> c.bool {
	set_cache_permission(user, data, io.PERM_W)
	return true
}

@(private)
set_io_cache_auto :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).io.cachemode = node_boolean(data)
	return true
}

@(private)
set_io_pcache :: proc "c" (user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	is_enabled := node_boolean(data)
	if !is_enabled {
		io.rz_io_desc_cache_fini_all(core.io)
	}
	config.rz_config_set_b(core.config, "io.pcache.read", is_enabled)
	config.rz_config_set_b(core.config, "io.pcache.write", is_enabled)
	return true
}

// Drops the cache and unsets io.pcache if neither reads nor writes are cached any more.
@(private = "file")
set_descriptor_cache :: proc "contextless" (user, data: rawptr, mode: c.int) {
	core := (^Core)(user)
	if node_boolean(data) {
		core.io.p_cache |= mode
		return
	}
	if core.io.p_cache == 0 {
		return
	}
	core.io.p_cache &= (DESCRIPTOR_CACHE_READ | DESCRIPTOR_CACHE_WRITE) & ~mode
	if core.io.p_cache == 0 {
		io.rz_io_desc_cache_fini_all(core.io)
		config.rz_config_set_b(core.config, "io.pcache", false)
	}
}

@(private)
set_io_pcache_read :: proc "c" (user, data: rawptr) -> c.bool {
	set_descriptor_cache(user, data, DESCRIPTOR_CACHE_READ)
	return true
}

@(private)
set_io_pcache_write :: proc "c" (user, data: rawptr) -> c.bool {
	set_descriptor_cache(user, data, DESCRIPTOR_CACHE_WRITE)
	return true
}

@(private)
set_io_aslr :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).io.aslr = node_integer(data)
	return true
}

@(private)
set_io_va :: proc "c" (user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	if (^config.Node)(data).i_value == u64(core.io.va) {
		return true
	}
	core.io.va = node_integer(data)
	if core.io.descriptor != nil {
		rz_core_block_read(core)
	}
	return true
}

@(private)
set_io_pava :: proc "c" (user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	core.print.pava = node_boolean(data)
	if core.print.pava && core.io.va != 0 {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "core: you may probably want to disable io.va too\n")
	}
	return true
}

@(private)
set_io_unalloc_ch :: proc "c" (user, data: rawptr) -> c.bool {
	character := ([^]u8)(node_text(data))[0]
	(^Core)(user).print.io_unalloc_ch = character if character != 0 else ' '
	return true
}

// Only file:///path is accepted of the URIs, and becomes the path.
@(private)
set_file_path :: proc "c" (user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	node := (^config.Node)(data)
	scheme_end := libc.strstr(node.value, "://")
	if scheme_end != nil && scheme_end[3] != '/' {
		return false
	}
	config.rz_config_set(core.config, "file.lastpath", node.value)
	if scheme_end != nil {
		replace_value(node, cstring(scheme_end[3:]))
	}
	return true
}

@(private)
set_io_ff :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).io.ff = node_integer(data)
	return true
}

@(private)
set_io_0xff :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).io.overflow_byte = node_integer(data)
	return true
}

@(private)
set_io_autofd :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).io.autofd = node_integer(data)
	return true
}

@(private)
set_io_unalloc :: proc "c" (user, data: rawptr) -> c.bool {
	return set_print_flag(user, data, .Unallocated)
}
