// SPDX-FileCopyrightText: 2008-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"

when ODIN_OS != .Linux {
	#panic("Plugins are only implemented for Linux")
}

@(private = "file", default_calling_convention = "c")
foreign _ {
	// The version of the build, which rz_lib has in common with rz_util.
	rz_util_version :: proc() -> cstring ---
	rz_file_path_join :: proc(directory, name: cstring) -> [^]u8 ---
	rz_sys_dir :: proc(path: cstring) -> ^List ---
	rz_sys_dlopen :: proc(path: cstring) -> rawptr ---
	rz_sys_dlsym :: proc(handle: rawptr, name: cstring) -> rawptr ---
	rz_sys_dlclose :: proc(handle: rawptr) -> c.int ---
}

@(private = "file")
LOAD_LIBRARIES :: #config(WANT_DYLINK, true)

@(private = "file")
BUILD_DEBUG :: #config(RZ_BUILD_DEBUG, false)

@(private = "file")
LIBRARY_EXTENSION :: ".so"

// Mirrors RzLibType in rz_lib.h, whose values have no meaning here.
Lib_Type :: distinct c.int

// Mirrors RzLibPlugin.
Lib_Plugin :: struct {
	type:      Lib_Type,
	file:      cstring,
	data:      rawptr,
	handler:   ^Lib_Handler,
	author:    cstring,
	version:   cstring,
	free_data: proc "c" (data: rawptr),
}

// test_lib_layout checks the C side of the same layout.
#assert(offset_of(Lib_Plugin, type) == 0)
#assert(offset_of(Lib_Plugin, file) == size_of(rawptr))
#assert(offset_of(Lib_Plugin, data) == 2 * size_of(rawptr))
#assert(offset_of(Lib_Plugin, handler) == 3 * size_of(rawptr))
#assert(offset_of(Lib_Plugin, author) == 4 * size_of(rawptr))
#assert(offset_of(Lib_Plugin, version) == 5 * size_of(rawptr))
#assert(offset_of(Lib_Plugin, free_data) == 6 * size_of(rawptr))
#assert(size_of(Lib_Plugin) == 7 * size_of(rawptr))

Lib_Callback :: proc "c" (plugin: ^Lib_Plugin, user, data: rawptr) -> c.bool

// Mirrors RzLibHandler.
Lib_Handler :: struct {
	type:        Lib_Type,
	description: [128]u8,
	user:        rawptr,
	constructor: Lib_Callback,
	destructor:  Lib_Callback,
}

#assert(offset_of(Lib_Handler, type) == 0)
#assert(offset_of(Lib_Handler, description) == 4)
#assert(offset_of(Lib_Handler, user) == (132 + size_of(rawptr) - 1) / size_of(rawptr) * size_of(rawptr))
#assert(offset_of(Lib_Handler, constructor) == offset_of(Lib_Handler, user) + size_of(rawptr))
#assert(offset_of(Lib_Handler, destructor) == offset_of(Lib_Handler, user) + 2 * size_of(rawptr))
#assert(size_of(Lib_Handler) == offset_of(Lib_Handler, user) + 3 * size_of(rawptr))

// Mirrors RzLibStruct, which a dynamic library provides to describe its plugin.
Lib_Struct :: struct {
	type:      Lib_Type,
	data:      rawptr,
	version:   cstring,
	free_data: proc "c" (data: rawptr),
}

#assert(offset_of(Lib_Struct, type) == 0)
#assert(offset_of(Lib_Struct, data) == size_of(rawptr))
#assert(offset_of(Lib_Struct, version) == 2 * size_of(rawptr))
#assert(offset_of(Lib_Struct, free_data) == 3 * size_of(rawptr))
#assert(size_of(Lib_Struct) == 4 * size_of(rawptr))

// Mirrors RzLib.
Lib :: struct {
	symbol:             cstring,
	function_symbol:    cstring,
	// Elements are ^Lib_Plugin.
	plugins:            ^List,
	// Elements are ^Lib_Handler, one for each type.
	handlers:           ^List,
	opened_directories: ^HtSU,
}

#assert(offset_of(Lib, symbol) == 0)
#assert(offset_of(Lib, function_symbol) == size_of(rawptr))
#assert(offset_of(Lib, plugins) == 2 * size_of(rawptr))
#assert(offset_of(Lib, handlers) == 3 * size_of(rawptr))
#assert(offset_of(Lib, opened_directories) == 4 * size_of(rawptr))
#assert(size_of(Lib) == 5 * size_of(rawptr))

@(export)
rz_lib_version :: proc "c" () -> cstring {
	return rz_util_version()
}

// Dynamic libraries must define a variable of type Lib_Struct called symbol, or
// a function called function_symbol which returns one allocated with malloc().
// The default names are used for nil.
@(export)
rz_lib_new :: proc "c" (symbol, function_symbol: cstring) -> ^Lib {
	lib := (^Lib)(calloc(1, size_of(Lib)))
	if lib == nil {
		return nil
	}
	lib.handlers = rz_list_newf(free)
	lib.plugins = rz_list_newf(free)
	lib.symbol = rz_str_dup(symbol if symbol != nil else "rizin_plugin")
	lib.function_symbol = rz_str_dup(function_symbol if function_symbol != nil else "rizin_plugin_function")
	lib.opened_directories = ht_su_new(.Duplicate)
	return lib
}

@(export)
rz_lib_free :: proc "c" (lib: ^Lib) {
	if lib == nil {
		return
	}
	rz_lib_close(lib, nil)
	rz_list_free(lib.handlers)
	rz_list_free(lib.plugins)
	free(rawptr(lib.symbol))
	free(rawptr(lib.function_symbol))
	ht_su_free(lib.opened_directories)
	free(lib)
}

// The lists are nil if rz_lib_new() ran out of memory.
@(private = "file")
first_node :: proc "contextless" (list: ^List) -> ^List_Node {
	return list.head if list != nil else nil
}

@(private = "file")
find_handler :: proc "contextless" (lib: ^Lib, type: Lib_Type) -> ^Lib_Handler {
	for node := first_node(lib.handlers); node != nil; node = node.next {
		handler := (^Lib_Handler)(node.val)
		if handler.type == type {
			return handler
		}
	}
	return nil
}

// Destruct and remove the plugin which was loaded from the file, or all plugins
// if it is nil. The dynamic libraries stay loaded. Returns the result of the
// destructor, or false if there is no such plugin.
@(export)
rz_lib_close :: proc "c" (lib: ^Lib, file: cstring) -> c.bool {
	for node := first_node(lib.plugins); node != nil; {
		next := node.next
		plugin := (^Lib_Plugin)(node.val)
		if file == nil || strcmp(file, plugin.file) == 0 {
			handler := plugin.handler
			result := true
			if handler.destructor != nil {
				result = handler.destructor(plugin, handler.user, plugin.data)
			}
			if plugin.free_data != nil {
				plugin.free_data(plugin.data)
			}
			free(rawptr(plugin.file))
			rz_list_delete(lib.plugins, node)
			if file != nil {
				return result
			}
		}
		node = next
	}
	return file == nil
}

// Libraries are identified by their name in any directory. Paths without a
// directory are never found.
@(private = "file")
is_loaded :: proc "contextless" (lib: ^Lib, file: cstring) -> bool {
	name := rz_str_rstr(file, "/")
	if name == nil {
		return false
	}
	for node := first_node(lib.plugins); node != nil; node = node.next {
		loaded := rz_str_rstr((^Lib_Plugin)(node.val).file, "/")
		if loaded != nil && strcmp(name, loaded) == 0 {
			return true
		}
	}
	return false
}

// The version up to the second dot.
@(private = "file")
major_minor :: proc "contextless" (version: cstring) -> string {
	text := string(version)
	dots := 0
	for i in 0 ..< len(text) {
		if text[i] == '.' {
			dots += 1
			if dots == 2 {
				return text[:i]
			}
		}
	}
	return text
}

@(private = "file")
add_plugin :: proc "contextless" (lib: ^Lib, file: cstring, description: ^Lib_Struct) -> bool {
	if description.version != nil && major_minor(description.version) != major_minor(rz_util_version()) {
		when BUILD_DEBUG {
			rz_log(
				#procedure,
				#file,
				#line,
				.Debug,
				nil,
				"rz_lib_open: skip plugin %s because for a different Rizin version (%s vs %s)\n",
				file,
				description.version,
				rz_util_version(),
			)
		}
		return false
	}
	handler := find_handler(lib, description.type)
	if handler == nil {
		// Not an error, because programs only handle the types which they need.
		when BUILD_DEBUG {
			rz_log(
				#procedure,
				#file,
				#line,
				.Debug,
				nil,
				"rz_lib_open: no handler was defined for %s with type %d\n",
				file,
				c.int(description.type),
			)
		}
		return false
	}
	plugin := (^Lib_Plugin)(calloc(1, size_of(Lib_Plugin)))
	if plugin == nil {
		rz_log(#procedure, #file, #line, .Error, nil, "rz_lib_open: Cannot allocate RzLibPlugin\n")
		return false
	}
	plugin.type = description.type
	plugin.data = description.data
	plugin.file = rz_str_dup(file)
	plugin.handler = handler
	plugin.free_data = description.free_data
	if handler.constructor != nil && !handler.constructor(plugin, handler.user, description.data) {
		free(rawptr(plugin.file))
		free(plugin)
		return false
	}
	rz_list_append(lib.plugins, plugin)
	return true
}

// Load the plugin in the file. Returns false if it was already loaded, is not
// valid, or if its constructor fails.
@(export)
rz_lib_open :: proc "c" (lib: ^Lib, file: cstring) -> c.bool {
	if !precondition(lib != nil && file != nil) {
		return false
	}
	if !rz_str_endswith(file, LIBRARY_EXTENSION) {
		rz_log(#procedure, #file, #line, .Error, nil, "Invalid library extension: %s\n", file)
		return false
	}
	if is_loaded(lib, file) {
		rz_log(
			#procedure,
			#file,
			#line,
			.Info,
			nil,
			"Not loading library because it has already been loaded from somewhere else: '%s'\n",
			file,
		)
		return false
	}
	handle := rz_sys_dlopen(file)
	if handle == nil {
		rz_log(#procedure, #file, #line, .Info, nil, "Cannot open library: '%s'\n", file)
		return false
	}

	// Only the structure returned by the function is owned.
	owned: ^Lib_Struct
	if function := (proc "c" () -> ^Lib_Struct)(rz_sys_dlsym(handle, lib.function_symbol)); function != nil {
		owned = function()
	}
	defer free(owned)
	description := owned if owned != nil else (^Lib_Struct)(rz_sys_dlsym(handle, lib.symbol))
	if description == nil {
		rz_log(#procedure, #file, #line, .Info, nil, "Cannot find symbol '%s' in library '%s'\n", lib.symbol, file)
		rz_sys_dlclose(handle)
		return false
	}
	if !add_plugin(lib, file, description) {
		rz_sys_dlclose(handle)
		return false
	}
	return true
}

// Load all plugins in the directory. Returns false if it cannot be read, or if
// this was already done and force is not set.
@(export)
rz_lib_opendir :: proc "c" (lib: ^Lib, path: cstring, force: c.bool) -> c.bool {
	if !precondition(lib != nil && path != nil) {
		return false
	}
	if !force && ht_su_find(lib.opened_directories, path, nil) != 0 {
		return false
	}
	when LOAD_LIBRARIES {
		names := rz_sys_dir(path)
		if names == nil {
			rz_log(#procedure, #file, #line, .Info, nil, "Cannot open directory '%s'\n", path)
			return false
		}
		defer rz_list_free(names)
		for node := names.head; node != nil; node = node.next {
			name := cstring(node.val)
			if name == nil || ([^]u8)(name)[0] == '.' || strstr(name, ".dSYM") != nil {
				continue
			}
			file := cstring(rz_file_path_join(path, name))
			if file == nil {
				rz_log(#procedure, #file, #line, .Error, nil, "Cannot create full path for %s\n", name)
				continue
			}
			defer free(rawptr(file))
			if rz_str_endswith(file, LIBRARY_EXTENSION) {
				rz_log(#procedure, #file, #line, .Info, nil, "Loading %s\n", file)
				rz_lib_open(lib, file)
			} else {
				rz_log(#procedure, #file, #line, .Info, nil, "Cannot open %s\n", file)
			}
		}
	}
	ht_su_insert(lib.opened_directories, path, 1)
	return true
}

// Set the callbacks for plugins of the type, which replace the previous ones.
// The constructor decides whether a plugin is loaded. Both may be nil.
@(export)
rz_lib_add_handler :: proc "c" (
	lib: ^Lib,
	type: Lib_Type,
	description: cstring,
	constructor, destructor: Lib_Callback,
	user: rawptr,
) -> c.bool {
	if !precondition(lib != nil && description != nil) {
		return false
	}
	handler := find_handler(lib, type)
	if handler == nil {
		handler = (^Lib_Handler)(calloc(1, size_of(Lib_Handler)))
		if handler == nil {
			return false
		}
		handler.type = type
		rz_list_append(lib.handlers, handler)
	}
	handler.description = {}
	length := min(len(string(description)), len(handler.description) - 1)
	intrinsics.mem_copy_non_overlapping(&handler.description, rawptr(description), length)
	handler.user = user
	handler.constructor = constructor
	handler.destructor = destructor
	return true
}
