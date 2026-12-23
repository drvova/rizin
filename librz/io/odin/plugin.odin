// SPDX-FileCopyrightText: 2008-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_io

import "core:c"
import util "rz:util/odin"

// The plugin is only borrowed. If there is one with this name already, it is
// kept.
@(export)
rz_io_plugin_add :: proc "c" (io: ^Io, plugin: ^Plugin) -> c.bool {
	if !util.precondition(io != nil && plugin != nil && plugin.name != nil) {
		return false
	}
	if !util.ht_sp_insert(io.plugins, plugin.name, plugin) {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "Plugin '%s' was already added.\n", plugin.name)
	}
	return true
}

@(private = "file")
close_if_plugin :: proc "c" (user, item: rawptr, _: u32) -> c.bool {
	descriptor := (^Descriptor)(item)
	if descriptor.plugin == (^Plugin)(user) {
		rz_io_desc_close(descriptor)
	}
	return true
}

// Also closes all descriptors of the plugin.
@(export)
rz_io_plugin_del :: proc "c" (io: ^Io, plugin: ^Plugin) -> c.bool {
	if !util.precondition(io != nil && plugin != nil) {
		return false
	}
	util.rz_id_storage_foreach(io.files, close_if_plugin, plugin)
	return util.ht_sp_delete(io.plugins, plugin.name)
}

@(export)
rz_io_plugin_init :: proc "c" (io: ^Io) -> c.bool {
	if io == nil {
		return false
	}
	io.plugins = util.ht_sp_new(.Duplicate, nil, nil)
	for plugin in ([^]^Plugin)(&rz_io_static_plugins)[:rz_io_static_plugins_count] {
		if plugin.name != nil {
			rz_io_plugin_add(io, plugin)
		}
	}
	return true
}

// There is no default plugin.
@(export)
rz_io_plugin_get_default :: proc "c" (io: ^Io, uri: cstring, many: c.bool) -> ^Plugin {
	return nil
}

// Returns a plugin which can open uri, or nil.
@(export)
rz_io_plugin_resolve :: proc "c" (io: ^Io, uri: cstring, many: c.bool) -> ^Plugin {
	if !util.precondition(io != nil && uri != nil) {
		return nil
	}
	iterator: util.Iterator
	if !util.ht_sp_as_iter(io.plugins, &iterator) {
		return nil
	}
	defer util.rz_iterator_fini(&iterator)
	for {
		value := (^^Plugin)(util.rz_iterator_next(&iterator))
		if value == nil {
			return nil
		}
		plugin := value^
		if plugin != nil && plugin.check != nil && plugin.check(io, uri, many) {
			return plugin
		}
	}
}

@(export)
rz_io_plugin_byname :: proc "c" (io: ^Io, name: cstring) -> ^Plugin {
	if !util.precondition(io != nil && name != nil) {
		return nil
	}
	return (^Plugin)(util.ht_sp_find(io.plugins, name, nil))
}

// Returns the number of bytes, without the caches of io. This is 0 if the
// descriptor is not readable, and -1 if the plugin can't read.
@(export)
rz_io_plugin_read :: proc "c" (descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	if data == nil || descriptor == nil || descriptor.plugin == nil || length == 0 || descriptor.perm & PERM_R == 0 {
		return 0
	}
	if descriptor.plugin.read == nil {
		return -1
	}
	return descriptor.plugin.read(descriptor.io, descriptor, data, length)
}

// Returns the number of bytes, without the caches of io. This is 0 if the
// descriptor is not writable, and -1 if the plugin can't write.
@(export)
rz_io_plugin_write :: proc "c" (descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	if data == nil || descriptor == nil || descriptor.plugin == nil || length == 0 || descriptor.perm & PERM_W == 0 {
		return 0
	}
	if descriptor.plugin.write == nil {
		return -1
	}
	event := Event_Write{rz_io_desc_seek(descriptor, 0, SEEK_CUR), data, length}
	count := descriptor.plugin.write(descriptor.io, descriptor, data, length)
	util.rz_event_send(descriptor.io.event, EVENT_IO_WRITE, &event)
	return count
}

// The offset of a character device does not matter.
@(private = "file")
seek_to :: proc "contextless" (descriptor: ^Descriptor, addr: u64) -> bool {
	return bool(rz_io_desc_is_chardevice(descriptor)) || rz_io_desc_seek(descriptor, addr, SEEK_SET) == addr
}

@(export)
rz_io_plugin_read_at :: proc "c" (descriptor: ^Descriptor, addr: u64, data: [^]u8, length: c.size_t) -> c.int {
	return rz_io_plugin_read(descriptor, data, length) if seek_to(descriptor, addr) else 0
}

@(export)
rz_io_plugin_write_at :: proc "c" (descriptor: ^Descriptor, addr: u64, data: [^]u8, length: c.size_t) -> c.int {
	return rz_io_plugin_write(descriptor, data, length) if seek_to(descriptor, addr) else 0
}
