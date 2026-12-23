// SPDX-FileCopyrightText: 2008-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Odin implementation of rz_syscall, exported through the C ABI declared in
// librz/include/rz_syscall.h. See doc/odin.md for the porting rules.
package rz_syscall

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// Directories relative to the installation, as in rz_userconf.h.
RZ_SDB :: #config(RZ_SDB, "share/rizin")
RZ_SDB_REG :: RZ_SDB + "/reg"

when ODIN_OS == .Linux {
	SYSTEM_NAME :: "linux"
} else {
	#panic("RZ_SYS_OS is only known for Linux")
}

// Mirrors RZ_SYS_ARCH in rz_types.h.
when ODIN_ARCH == .amd64 || ODIN_ARCH == .i386 {
	SYSTEM_ARCH :: "x86"
} else when ODIN_ARCH == .arm64 || ODIN_ARCH == .arm32 {
	SYSTEM_ARCH :: "arm"
} else when ODIN_ARCH == .riscv64 {
	SYSTEM_ARCH :: "riscv"
} else {
	#panic("RZ_SYS_ARCH is not known for this architecture")
}

// Mirrors RzSyscallItem. test_rz_syscall_layout checks the C side of the same
// layouts.
Syscall_Item :: struct {
	name:  cstring,
	swi:   c.int,
	num:   c.int,
	args:  c.int,
	// One character for the type of each argument.
	sargs: [^]u8,
}

#assert(offset_of(Syscall_Item, sargs) == 3 * size_of(rawptr))

// Mirrors RzSysregItem.
Sysreg_Item :: struct {
	type:    cstring,
	name:    cstring,
	comment: cstring,
}

#assert(size_of(Sysreg_Item) == 3 * size_of(rawptr))

// Mirrors RzSysregsDB.
Sysregs_Database :: struct {
	// Address to ^Sysreg_Item
	port: ^util.HtUP,
}

// Mirrors RzSyscall.
Syscall :: struct {
	fd:     ^libc.FILE,
	arch:   cstring,
	os:     cstring,
	bits:   c.int,
	cpu:    cstring,
	sysptr: ^Syscall_Item,
	db:     ^util.Sdb,
	srdb:   ^Sysregs_Database,
	// Number of references in addition to the first one.
	refs:   c.int,
}

#assert(offset_of(Syscall, bits) == 3 * size_of(rawptr))
#assert(offset_of(Syscall, cpu) == 4 * size_of(rawptr))
#assert(offset_of(Syscall, refs) == 8 * size_of(rawptr))

@(export)
rz_syscall_version :: proc "c" () -> cstring {
	return util.RZ_VERSION
}

@(export)
rz_syscall_ref :: proc "c" (syscall: ^Syscall) -> ^Syscall {
	syscall.refs += 1
	return syscall
}

@(export)
rz_sysreg_item_new :: proc "c" (name: cstring) -> ^Sysreg_Item {
	item := (^Sysreg_Item)(util.calloc(1, size_of(Sysreg_Item)))
	if item == nil {
		return nil
	}
	item.name = util.rz_str_dup(name)
	return item
}

@(export)
rz_sysreg_item_free :: proc "c" (item: ^Sysreg_Item) {
	if item == nil {
		return
	}
	util.free(rawptr(item.comment))
	util.free(rawptr(item.name))
	util.free(rawptr(item.type))
	util.free(item)
}

@(private = "file")
release_sysreg_item :: proc "c" (item: rawptr) {
	rz_sysreg_item_free((^Sysreg_Item)(item))
}

@(export)
rz_sysregs_db_new :: proc "c" () -> ^Sysregs_Database {
	database := (^Sysregs_Database)(util.calloc(1, size_of(Sysregs_Database)))
	if database == nil {
		return nil
	}
	database.port = util.ht_up_new(nil, release_sysreg_item)
	if database.port == nil {
		util.free(database)
		return nil
	}
	return database
}

@(export)
rz_sysregs_db_free :: proc "c" (database: ^Sysregs_Database) {
	if database == nil {
		return
	}
	util.ht_up_free(database.port)
	util.free(database)
}

@(export)
rz_syscall_new :: proc "c" () -> ^Syscall {
	syscall := (^Syscall)(util.calloc(1, size_of(Syscall)))
	if syscall != nil {
		syscall.srdb = rz_sysregs_db_new()
		syscall.db = util.sdb_new0()
	}
	return syscall
}

@(export)
rz_syscall_free :: proc "c" (syscall: ^Syscall) {
	if syscall == nil {
		return
	}
	if syscall.refs > 0 {
		syscall.refs -= 1
		return
	}
	util.sdb_free(syscall.db)
	util.free(rawptr(syscall.os))
	util.free(rawptr(syscall.cpu))
	util.free(rawptr(syscall.arch))
	rz_sysregs_db_free(syscall.srdb)
	util.free(syscall)
}

// Loads the system calls into the database, which is created if necessary.
@(private = "file")
load_syscalls :: proc "contextless" (database: ^^util.Sdb, system_path: ^util.Path, os, arch: cstring, bits: c.int) -> bool {
	directory := util.rz_path_system(system_path, RZ_SDB)
	if directory == nil {
		return false
	}
	defer util.free(directory)
	name := util.rz_str_newf("syscall/%s-%s-%d.sdb", os, arch, bits)
	defer util.free(rawptr(name))
	path := cstring(util.rz_file_path_join(cstring(directory), name))
	defer util.free(rawptr(path))
	if !util.rz_file_exists(path) {
		return false
	}
	if database^ != nil {
		util.sdb_reset(database^)
		util.sdb_open(database^, path)
	} else {
		database^ = util.sdb_new(nil, path, 0)
	}
	return true
}

@(private = "file")
load_sysregs :: proc "contextless" (database: ^Sysregs_Database, source: ^util.Sdb) -> bool {
	if !util.precondition(database != nil && source != nil) {
		return false
	}
	pairs := util.sdb_get_items(source, false)
	defer util.rz_pvector_free(pairs)
	for entry in util.pointers(pairs) {
		pair := (^util.SdbKv)(entry)
		type := pair.value
		if util.strcmp(type, "mmio") != 0 && util.strcmp(type, "reg") != 0 {
			continue
		}
		name := pair.key
		key := util.rz_str_newf("%s.address", name)
		if key == nil {
			return false
		}
		address := util.sdb_num_get(source, key)
		util.free(rawptr(key))
		if address == 0 {
			return false
		}
		item := rz_sysreg_item_new(name)
		if item == nil {
			return false
		}
		key = util.rz_str_newf("%s.comment", name)
		item.comment = util.sdb_get(source, key)
		util.free(rawptr(key))
		item.type = cstring(util.sdbkv_dup_value(pair))
		if !util.ht_up_insert(database.port, address, item) {
			rz_sysreg_item_free(item)
		}
	}
	return true
}

@(export)
rz_sysreg_load_sdb :: proc "c" (database: ^Sysregs_Database, path: cstring) -> c.bool {
	if !util.rz_file_exists(path) || database == nil {
		return false
	}
	source := util.sdb_new(nil, path, 0)
	loaded := load_sysregs(database, source)
	util.sdb_close(source)
	util.sdb_free(source)
	return c.bool(loaded)
}

@(export)
rz_sysreg_set_arch :: proc "c" (syscall: ^Syscall, arch, registers_directory: cstring) -> c.bool {
	if !util.precondition(syscall != nil && registers_directory != nil && arch != nil) {
		return false
	}
	// A longer name is truncated, as in the C version.
	name: [60]u8
	util.snprintf(raw_data(&name), size_of(name), "%s-%s-%d.sdb", arch, syscall.cpu, syscall.bits)
	path := cstring(util.rz_file_path_join(registers_directory, cstring(raw_data(&name))))
	if path == nil {
		return true
	}
	defer util.free(rawptr(path))
	rz_sysregs_db_free(syscall.srdb)
	syscall.srdb = rz_sysregs_db_new()
	if !rz_sysreg_load_sdb(syscall.srdb, path) {
		rz_sysregs_db_free(syscall.srdb)
		syscall.srdb = rz_sysregs_db_new()
		return false
	}
	return true
}

@(private = "file")
is_same :: proc "contextless" (current, wanted: cstring) -> bool {
	return current != nil && util.strcmp(current, wanted) == 0
}

@(private = "file")
replace :: proc "contextless" (field: ^cstring, value: cstring) {
	util.free(rawptr(field^))
	field^ = util.rz_str_dup(value)
}

@(export)
rz_syscall_setup :: proc "c" (syscall: ^Syscall, system_path: ^util.Path, arch: cstring, bits: c.int, cpu, os: cstring) -> c.bool {
	if !util.precondition(system_path != nil) {
		return false
	}
	os := os
	if os == nil || ([^]u8)(os)[0] == 0 {
		os = SYSTEM_NAME
	}
	arch := arch != nil ? arch : SYSTEM_ARCH
	cpu := cpu != nil ? cpu : arch
	is_same_arch := is_same(syscall.arch, arch) && syscall.bits == bits
	is_syscall_changed := !is_same_arch || !is_same(syscall.os, os)
	is_sysregs_changed := !is_same_arch || !is_same(syscall.cpu, cpu)

	replace(&syscall.os, os)
	replace(&syscall.cpu, cpu)
	replace(&syscall.arch, arch)
	syscall.bits = bits

	switch string(os) {
	case "any":
		return true
	case "osx", "macos":
		os = "darwin"
	}

	if is_syscall_changed && !load_syscalls(&syscall.db, system_path, os, arch, bits) {
		util.sdb_free(syscall.db)
		syscall.db = nil
	}
	if is_sysregs_changed {
		directory := util.rz_path_system(system_path, RZ_SDB_REG)
		if directory == nil {
			return false
		}
		rz_sysreg_set_arch(syscall, arch, cstring(directory))
		util.free(directory)
	}
	if syscall.fd != nil {
		libc.fclose(syscall.fd)
		syscall.fd = nil
	}
	return true
}

// Parses "swi,num,args[,sargs]".
@(export)
rz_syscall_item_new_from_string :: proc "c" (name, description: cstring) -> ^Syscall_Item {
	if name == nil || description == nil {
		return nil
	}
	columns := util.rz_str_dup(description)
	defer util.free(rawptr(columns))
	count := c.int(util.rz_str_split(([^]u8)(columns), ','))
	if count < 3 {
		return nil
	}
	item := (^Syscall_Item)(util.calloc(1, size_of(Syscall_Item)))
	if item == nil {
		return nil
	}
	item.name = util.rz_str_dup(name)
	item.swi = c.int(util.rz_num_get(nil, util.rz_str_word_get0(columns, 0)))
	item.num = c.int(util.rz_num_get(nil, util.rz_str_word_get0(columns, 1)))
	item.args = c.int(util.rz_num_get(nil, util.rz_str_word_get0(columns, 2)))
	if item.args >= 0 {
		item.sargs = ([^]u8)(util.calloc(c.size_t(item.args) + 1, 1))
	}
	if item.sargs == nil {
		rz_syscall_item_free(item)
		return nil
	}
	if count > 3 {
		types := string(util.rz_str_word_get0(columns, 3))
		copy(item.sargs[:item.args], types)
	}
	return item
}

@(export)
rz_syscall_item_free :: proc "c" (item: ^Syscall_Item) {
	if item == nil {
		return
	}
	util.free(rawptr(item.name))
	util.free(item.sargs)
	util.free(item)
}

@(private = "file")
release_syscall_item :: proc "c" (item: rawptr) {
	rz_syscall_item_free((^Syscall_Item)(item))
}

@(export)
rz_syscall_get_swi :: proc "c" (syscall: ^Syscall) -> c.int {
	return c.int(util.sdb_num_get(syscall.db, "_"))
}

@(export)
rz_syscall_get :: proc "c" (syscall: ^Syscall, num, swi: c.int) -> ^Syscall_Item {
	if !util.precondition(syscall != nil) {
		return nil
	}
	if syscall.db == nil {
		return nil
	}
	swi := swi == -1 ? rz_syscall_get_swi(syscall) : swi
	buffer: [64]u8
	key := cstring(raw_data(&buffer))
	util.snprintf(raw_data(&buffer), size_of(buffer), swi < 16 ? "%d.%d" : "0x%02x.%d", swi, num)
	name := util.sdb_const_get(syscall.db, key)
	// Some databases have keys of another form.
	if name == nil {
		util.snprintf(raw_data(&buffer), size_of(buffer), "0x%02x.0x%02x", swi, num)
		name = util.sdb_const_get(syscall.db, key)
	}
	if name == nil {
		util.snprintf(raw_data(&buffer), size_of(buffer), "0x%02x.%d", num, swi)
		name = util.sdb_const_get(syscall.db, key)
	}
	if name == nil {
		return nil
	}
	return rz_syscall_item_new_from_string(name, util.sdb_const_get(syscall.db, name))
}

@(export)
rz_syscall_get_num :: proc "c" (syscall: ^Syscall, name: cstring, num: ^c.int) -> c.bool {
	if !util.precondition(syscall != nil && name != nil && num != nil) {
		return false
	}
	if syscall.db == nil {
		return false
	}
	// The number follows the interrupt, unless the system has none.
	interrupt := util.sdb_const_get(syscall.db, "_")
	index: c.int = 1 if interrupt != nil && libc.atoi(interrupt) >= 0 else 0
	value: u64
	if !util.sdb_array_get_num(syscall.db, name, index, &value) {
		return false
	}
	num^ = c.int(value)
	return true
}

@(export)
rz_syscall_get_i :: proc "c" (syscall: ^Syscall, num, swi: c.int) -> cstring {
	if !util.precondition(syscall != nil) {
		return nil
	}
	if syscall.db == nil {
		return nil
	}
	swi := swi == -1 ? rz_syscall_get_swi(syscall) : swi
	buffer: [32]u8
	util.snprintf(raw_data(&buffer), size_of(buffer), "0x%x.%d", swi, num)
	return util.sdb_const_get(syscall.db, cstring(raw_data(&buffer)))
}

@(private = "file")
has_dot :: proc "contextless" (text: cstring) -> bool {
	return libc.strchr(text, '.') != nil
}

@(private = "file")
append_syscall :: proc "c" (user: rawptr, pair: ^util.SdbKv) -> c.bool {
	if has_dot(pair.key) {
		return true
	}
	item := rz_syscall_item_new_from_string(pair.key, pair.value)
	if item != nil {
		util.rz_list_append((^util.List)(user), item)
	}
	return true
}

@(export)
rz_syscall_list :: proc "c" (syscall: ^Syscall) -> ^util.List {
	if !util.precondition(syscall != nil) {
		return nil
	}
	if syscall.db == nil {
		return nil
	}
	list := util.rz_list_newf(release_syscall_item)
	util.sdb_foreach(syscall.db, append_syscall, list)
	return list
}

// Returns the comment of the register if it has this type, "mmio" or "reg".
@(export)
rz_sysreg_get :: proc "c" (syscall: ^Syscall, type: cstring, port: u64) -> cstring {
	if !util.precondition(syscall != nil) {
		return nil
	}
	if syscall.srdb == nil {
		return nil
	}
	item := (^Sysreg_Item)(util.ht_up_find(syscall.srdb.port, port, nil))
	if item != nil && util.strcmp(item.type, type) == 0 {
		return item.comment
	}
	return nil
}
