// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Registers and memory of CPUs and platforms, which are read from SDB files.
package rz_arch

import "core:c"
import util "rz:util/odin"

// The name of the file of a profile is cut to the size of this buffer.
@(private = "file")
File_Name :: [50]u8

@(private = "file")
duplicate_name :: proc "c" (name: rawptr) -> rawptr {
	return rawptr(util.rz_str_dup(cstring(name)))
}

@(private = "file")
free_name :: proc "c" (name: rawptr) {
	util.free(name)
}

@(private = "file")
free_item :: proc "c" (item: rawptr) {
	rz_platform_item_free((^Platform_Item)(item))
}

// Read the number of "<name>.address".
@(private = "file")
address_of :: proc "contextless" (sdb: ^util.Sdb, name: cstring) -> u64 {
	key := util.rz_str_newf("%s.address", name)
	if key == nil {
		return 0
	}
	defer util.free(rawptr(key))
	return util.sdb_num_get(sdb, key)
}

@(export)
rz_platform_profile_new :: proc "c" () -> ^Platform_Profile {
	profile := (^Platform_Profile)(util.calloc(1, size_of(Platform_Profile)))
	if profile == nil {
		return nil
	}
	profile.registers_mmio = util.ht_up_new(duplicate_name, free_name)
	profile.registers_extended = util.ht_up_new(duplicate_name, free_name)
	if profile.registers_mmio == nil || profile.registers_extended == nil {
		rz_platform_profile_free(profile)
		return nil
	}
	return profile
}

@(export)
rz_platform_profile_free :: proc "c" (profile: ^Platform_Profile) {
	if profile == nil {
		return
	}
	util.ht_up_free(profile.registers_mmio)
	util.ht_up_free(profile.registers_extended)
	util.free(profile)
}

@(export)
rz_platform_target_new :: proc "c" () -> ^Platform_Target {
	target := (^Platform_Target)(util.calloc(1, size_of(Platform_Target)))
	if target == nil {
		return nil
	}
	target.profile = rz_platform_profile_new()
	if target.profile == nil {
		util.free(target)
		return nil
	}
	return target
}

@(export)
rz_platform_target_free :: proc "c" (target: ^Platform_Target) {
	if target == nil {
		return
	}
	rz_platform_profile_free(target.profile)
	util.free(rawptr(target.cpu))
	util.free(rawptr(target.arch))
	util.free(target)
}

// Returns the name of the register at address, which belongs to profile, or nil.
@(export)
rz_platform_profile_resolve_mmio :: proc "c" (profile: ^Platform_Profile, address: u64) -> cstring {
	if !util.precondition(profile != nil) {
		return nil
	}
	return cstring(util.ht_up_find(profile.registers_mmio, address, nil))
}

@(export)
rz_platform_profile_resolve_extended_register :: proc "c" (
	profile: ^Platform_Profile,
	address: u64,
) -> cstring {
	if !util.precondition(profile != nil) {
		return nil
	}
	return cstring(util.ht_up_find(profile.registers_extended, address, nil))
}

// The first one of several registers at the same address is kept, and the other
// ones are reported, because they are mistakes in the profile. format gets the
// two names and the address.
@(private = "file")
add_register :: proc "contextless" (
	registers: ^util.HtUP,
	sdb: ^util.Sdb,
	name, format: cstring,
	location := #caller_location,
) {
	address := address_of(sdb, name)
	if util.ht_up_insert(registers, address, rawptr(name)) {
		return
	}
	existing := cstring(util.ht_up_find(registers, address, nil))
	if existing != nil && existing != name {
		util.rz_log("load_profile", #file, u32(location.line), .Warn, nil, format, existing, name, address)
	}
}

@(private = "file")
load_profile :: proc "contextless" (target: ^Platform_Target, sdb: ^util.Sdb) -> bool {
	if !util.precondition(target != nil && sdb != nil) {
		return false
	}
	profile := rz_platform_profile_new()
	if profile == nil {
		return false
	}
	// The order of the keys decides which one of several registers at the same
	// address is kept.
	items := util.sdb_get_items(sdb, true)
	defer util.rz_pvector_free(items)
	for item in util.pointers(items) {
		pair := (^util.SdbKv)(item)
		value := pair.value
		field: ^u64
		switch string(pair.key) {
		case "PC":
			field = &profile.pc
		case "EEPROM_SIZE":
			field = &profile.eeprom_size
		case "IO_SIZE":
			field = &profile.io_size
		case "SRAM_START":
			field = &profile.sram_start
		case "SRAM_SIZE":
			field = &profile.sram_size
		case "PAGE_SIZE":
			field = &profile.page_size
		case "ROM_SIZE":
			field = &profile.rom_size
		case "ROM_ADDRESS":
			field = &profile.rom_address
		case "RAM_SIZE":
			field = &profile.ram_size
		}
		if field != nil {
			field^ = util.rz_num_math_ut64(nil, value)
		}
		switch string(value) {
		case "io":
			add_register(
				profile.registers_mmio,
				sdb,
				pair.key,
				"arch: MMIO registers \"%s\" and \"%s\" in the CPU profile share the same address 0x%llx\n",
			)
		case "ext_io":
			add_register(
				profile.registers_extended,
				sdb,
				pair.key,
				"arch: extended registers \"%s\" and \"%s\" in the CPU profile share the same address 0x%llx\n",
			)
		}
	}
	rz_platform_profile_free(target.profile)
	target.profile = profile
	return true
}

// Replace the profile of target by the one in the SDB file at path.
@(export)
rz_platform_load_profile_sdb :: proc "c" (target: ^Platform_Target, path: cstring) -> c.bool {
	if !util.precondition(target != nil && path != nil) {
		return false
	}
	if !util.rz_file_exists(path) {
		return false
	}
	sdb := util.sdb_new(nil, path, 0)
	defer util.sdb_free(sdb)
	return c.bool(load_profile(target, sdb))
}

// Load the profile of cpu, unless target has it already. Returns true as well if
// there is no such profile, and false if the names did not change.
@(export)
rz_platform_profiles_init :: proc "c" (target: ^Platform_Target, cpu, arch, directory: cstring) -> c.bool {
	if target == nil || arch == nil || cpu == nil || directory == nil {
		return false
	}
	is_same_arch := target.arch != nil && target.arch == arch
	if is_same_arch && target.cpu != nil && target.cpu == cpu {
		return false
	}
	cpu := cpu
	if string(cpu) == "avr" {
		cpu = "ATmega8"
		if is_same_arch && target.cpu != nil && target.cpu == cpu {
			return true
		}
	}
	name: File_Name
	util.snprintf(raw_data(name[:]), len(name), "%s-%s.sdb", arch, cpu)
	path := util.rz_file_path_join(directory, cstring(raw_data(name[:])))
	if path == nil {
		return false
	}
	defer util.free(path)
	// The arguments may be the strings which are released here.
	new_cpu, new_arch := util.rz_str_dup(cpu), util.rz_str_dup(arch)
	util.free(rawptr(target.cpu))
	util.free(rawptr(target.arch))
	target.cpu, target.arch = new_cpu, new_arch
	rz_platform_load_profile_sdb(target, cstring(path))
	return true
}

@(export)
rz_platform_item_new :: proc "c" (name: cstring) -> ^Platform_Item {
	item := (^Platform_Item)(util.calloc(1, size_of(Platform_Item)))
	if item != nil {
		item.name = util.rz_str_dup(name)
	}
	return item
}

@(export)
rz_platform_item_free :: proc "c" (item: ^Platform_Item) {
	if item == nil {
		return
	}
	util.free(rawptr(item.name))
	util.free(rawptr(item.comment))
	util.free(item)
}

@(export)
rz_platform_target_index_new :: proc "c" () -> ^Platform_Target_Index {
	index := (^Platform_Target_Index)(util.calloc(1, size_of(Platform_Target_Index)))
	if index == nil {
		return nil
	}
	index.platforms = util.ht_up_new(nil, free_item)
	if index.platforms == nil {
		util.free(index)
		return nil
	}
	return index
}

@(export)
rz_platform_target_index_free :: proc "c" (index: ^Platform_Target_Index) {
	if index == nil {
		return
	}
	util.ht_up_free(index.platforms)
	util.free(rawptr(index.path))
	util.free(index)
}

// Items are added until one has no address.
@(private = "file")
load_items :: proc "contextless" (index: ^Platform_Target_Index, sdb: ^util.Sdb) -> bool {
	items := util.sdb_get_items(sdb, false)
	defer util.rz_pvector_free(items)
	for element in util.pointers(items) {
		pair := (^util.SdbKv)(element)
		if string(pair.value) != "name" {
			continue
		}
		address := address_of(sdb, pair.key)
		if address == 0 {
			return false
		}
		item := rz_platform_item_new(pair.key)
		if item == nil {
			return false
		}
		if key := util.rz_str_newf("%s.comment", pair.key); key != nil {
			item.comment = util.sdb_get(sdb, key)
			util.free(rawptr(key))
		}
		if !util.ht_up_insert(index.platforms, address, item) {
			rz_platform_item_free(item)
		}
	}
	return true
}

// Add the items in the SDB file at path. The ones which index has are kept.
@(export)
rz_platform_target_index_load_sdb :: proc "c" (index: ^Platform_Target_Index, path: cstring) -> c.bool {
	if !util.precondition(index != nil && path != nil) {
		return false
	}
	if !util.rz_file_exists(path) {
		return false
	}
	sdb := util.sdb_new(nil, path, 0)
	if sdb == nil {
		return false
	}
	defer util.sdb_free(sdb)
	return c.bool(load_items(index, sdb))
}

// Replace the items by the ones of platform, unless index has them already.
@(export)
rz_platform_target_index_init :: proc "c" (
	index: ^Platform_Target_Index,
	arch, cpu, platform, directory: cstring,
) -> c.bool {
	if util.str_is_empty(platform) {
		return true
	}
	if !util.precondition(arch != nil && cpu != nil && directory != nil) {
		return false
	}
	name: File_Name
	util.snprintf(raw_data(name[:]), len(name), "%s-%s-%s.sdb", arch, cpu, platform)
	path := cstring(util.rz_file_path_join(directory, cstring(raw_data(name[:]))))
	if path == nil {
		return false
	}
	if index.path != nil {
		if index.path == path {
			util.free(rawptr(path))
			return true
		}
		// The registers of the previous platform do not exist on this one.
		platforms := util.ht_up_new(nil, free_item)
		if platforms == nil {
			util.free(rawptr(path))
			return false
		}
		util.ht_up_free(index.platforms)
		index.platforms = platforms
	}
	util.free(rawptr(index.path))
	index.path = path
	return rz_platform_target_index_load_sdb(index, path)
}
