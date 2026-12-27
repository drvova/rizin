// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Shows what the profiles of processors and platforms tell about addresses.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// Mirrors RZ_FLAGS_FS_*, the names of the spaces of flags.
@(private = "file")
FLAG_SPACE_REGISTERS :: "registers.mmio"
@(private = "file")
FLAG_SPACE_EXTENDED_REGISTERS :: "registers.extended"
@(private = "file")
FLAG_SPACE_PORTS :: "platform.ports"

@(private = "file")
ROM_SECTION :: ".rom"

@(private = "file")
add_flag_in_space :: proc "contextless" (flags: ^flag.Flag, space, name: cstring, addr: u64) {
	util.rz_spaces_push(&flags.spaces, space)
	flag.rz_flag_set(flags, name, addr, 1)
	util.rz_spaces_pop(&flags.spaces)
}

@(private = "file")
add_register_flag :: proc "c" (user: rawptr, addr: u64, name: rawptr) -> c.bool {
	add_flag_in_space((^flag.Flag)(user), FLAG_SPACE_REGISTERS, cstring(name), addr)
	return true
}

@(private = "file")
add_extended_register_flag :: proc "c" (user: rawptr, addr: u64, name: rawptr) -> c.bool {
	add_flag_in_space((^flag.Flag)(user), FLAG_SPACE_EXTENDED_REGISTERS, cstring(name), addr)
	return true
}

// Replaces the flags for the registers of the processor which are mapped into memory.
@(export)
rz_platform_profile_add_flag_every_io :: proc "c" (
	profile: ^arch.Platform_Profile,
	flags: ^flag.Flag,
) {
	if !util.precondition(profile != nil && flags != nil) {
		return
	}
	flag.rz_flag_unset_all_in_space(flags, FLAG_SPACE_REGISTERS)
	flag.rz_flag_unset_all_in_space(flags, FLAG_SPACE_EXTENDED_REGISTERS)
	util.ht_up_foreach(profile.registers_mmio, add_register_flag, flags)
	util.ht_up_foreach(profile.registers_extended, add_extended_register_flag, flags)
}

@(private = "file")
add_port :: proc "c" (user: rawptr, addr: u64, value: rawptr) -> c.bool {
	item := (^arch.Platform_Item)(value)
	if item == nil {
		return false
	}
	core := (^Core)(user)
	add_flag_in_space(core.flags, FLAG_SPACE_PORTS, item.name, addr)
	if item.comment != nil {
		rz_core_meta_comment_add(core, item.comment, addr)
	}
	return true
}

// Replaces the flags for the ports of the platform and adds its comments.
@(export)
rz_platform_index_add_flags_comments :: proc "c" (core: ^Core) -> c.bool {
	flag.rz_flag_unset_all_in_space(core.flags, FLAG_SPACE_PORTS)
	util.ht_up_foreach(
		arch.rz_analysis_get_platform_target(core.analysis).platforms,
		add_port,
		core,
	)
	return true
}

// Adds a section for the ROM of the processor. Returns false if there is one, or no ROM.
@(export)
rz_analysis_add_device_peripheral_map :: proc "c" (
	o: ^binary.Bin_Object,
	analysis: ^arch.Analysis,
) -> c.bool {
	if !util.precondition(o != nil && analysis != nil) {
		return false
	}
	profile := arch.rz_analysis_get_arch_target(analysis).profile
	if profile.rom_address == 0 || profile.rom_size == 0 || o.sections == nil {
		return false
	}
	for item in util.pointers(o.sections) {
		if section := (^binary.Bin_Section)(item); section.name != nil && section.name == ROM_SECTION {
			return false
		}
	}
	section := (^binary.Bin_Section)(util.calloc(1, size_of(binary.Bin_Section)))
	if section == nil {
		return false
	}
	section.name = util.rz_str_dup(ROM_SECTION)
	section.vaddr, section.paddr = profile.rom_address, profile.rom_address
	section.vsize, section.size = profile.rom_size, profile.rom_size
	section.perm = io.PERM_R | io.PERM_X
	util.rz_vector_push(&o.sections.v, &section)
	return true
}
