// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2019 dso <dso@rice.edu>
// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import demangler "rz:demangler/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// Returns the number of bits which the relocation changes.
@(export)
rz_bin_reloc_size :: proc "c" (reloc: ^Bin_Reloc) -> u64 {
	switch reloc.type {
	case .Bits_8, .Bits_16, .Bits_24, .Bits_32, .Bits_64:
		return u64(reloc.type)
	case .None:
	}
	return 0
}

@(private = "file")
compare_values :: #force_inline proc "contextless" (a, b: $T) -> c.int {
	return c.int(a > b) - c.int(a < b)
}

@(private = "file")
compare_reloc :: proc "c" (a, b, user: rawptr) -> c.int {
	a, b := (^Bin_Reloc)(a), (^Bin_Reloc)(b)
	if a.vaddr != b.vaddr {
		return compare_values(a.vaddr, b.vaddr)
	}
	if a.paddr != b.paddr {
		return compare_values(a.paddr, b.paddr)
	}
	if a.type != b.type {
		return compare_values(a.type, b.type)
	}
	return compare_values(a.target_vaddr, b.target_vaddr)
}

@(private = "file")
compare_reloc_target :: proc "c" (a, b, user: rawptr) -> c.int {
	target_a, target_b := (^Bin_Reloc)(a).target_vaddr, (^Bin_Reloc)(b).target_vaddr
	if target_a != target_b {
		return compare_values(target_a, target_b)
	}
	return compare_reloc(a, b, user)
}

// Moves the pointers out of the vector.
@(private = "file")
take_relocs :: proc "contextless" (vector: ^util.Pointer_Vector) -> (relocs: [^]^Bin_Reloc, count: c.size_t) {
	count = vector.v.len
	relocs = ([^]^Bin_Reloc)(util.rz_vector_take_array(&vector.v))
	util.rz_pvector_fini(vector)
	return
}

// Takes the vector.
@(export)
rz_bin_reloc_storage_new :: proc "c" (relocs: ^util.Pointer_Vector) -> ^Bin_Reloc_Storage {
	storage := (^Bin_Reloc_Storage)(util.calloc(1, size_of(Bin_Reloc_Storage)))
	if storage == nil {
		util.rz_pvector_free(relocs)
		return nil
	}
	all, targets: util.Pointer_Vector
	util.rz_pvector_init(&all, nil)
	util.rz_pvector_init(&targets, nil)
	util.rz_vector_reserve(&all.v, relocs.v.len)
	util.rz_vector_reserve(&targets.v, relocs.v.len)
	for reloc in elements(relocs, Bin_Reloc) {
		append_pointer(&all, reloc)
		if reloc_has_target(reloc) {
			append_pointer(&targets, reloc)
		}
	}
	storage.relocs_free = util.Pointer_Free(relocs.v.free_user)
	// The storage owns the relocations from now on.
	relocs.v.free = nil
	util.rz_pvector_free(relocs)

	util.rz_pvector_sort(&all, compare_reloc, nil)
	storage.relocs, storage.relocs_count = take_relocs(&all)
	util.rz_pvector_sort(&targets, compare_reloc_target, nil)
	storage.target_relocs, storage.target_relocs_count = take_relocs(&targets)
	return storage
}

@(export)
rz_bin_reloc_storage_free :: proc "c" (storage: ^Bin_Reloc_Storage) {
	if storage == nil {
		return
	}
	if storage.relocs_free != nil {
		for reloc in storage.relocs[:storage.relocs_count] {
			storage.relocs_free(reloc)
		}
	}
	util.free(storage.relocs)
	util.free(storage.target_relocs)
	util.free(storage)
}

// Returns the first relocation which starts in the range.
@(export)
rz_bin_reloc_storage_get_reloc_in :: proc "c" (storage: ^Bin_Reloc_Storage, vaddr, size: u64) -> ^Bin_Reloc {
	if !util.precondition(storage != nil && size >= 1) {
		return nil
	}
	low, high: uint = 0, storage.relocs_count
	for low < high {
		middle := low + (high - low) / 2
		if storage.relocs[middle].vaddr < vaddr {
			low = middle + 1
		} else {
			high = middle
		}
	}
	if low == storage.relocs_count || storage.relocs[low].vaddr - vaddr >= size {
		return nil
	}
	return storage.relocs[low]
}

// Returns the last of the relocations which point to the address.
@(export)
rz_bin_reloc_storage_get_reloc_to :: proc "c" (storage: ^Bin_Reloc_Storage, vaddr: u64) -> ^Bin_Reloc {
	if !util.precondition(storage != nil) {
		return nil
	}
	low, high: uint = 0, storage.target_relocs_count
	for low < high {
		middle := low + (high - low) / 2
		if storage.target_relocs[middle].target_vaddr <= vaddr {
			low = middle + 1
		} else {
			high = middle
		}
	}
	if low == 0 || storage.target_relocs[low - 1].target_vaddr != vaddr {
		return nil
	}
	return storage.target_relocs[low - 1]
}

// Replaces the relocations by those which the plugin applied. This happens
// once, and not in rz_bin_object_new(), which has no access to IO.
@(export)
rz_bin_object_patch_relocs :: proc "c" (file: ^Bin_File, object: ^Bin_Object) -> ^Bin_Reloc_Storage {
	if !util.precondition(file != nil && object != nil) {
		return nil
	}
	if file.rbin.is_reloc_patched || object.plugin == nil || object.plugin.patch_relocs == nil {
		return object.relocs
	}
	patched := object.plugin.patch_relocs(file)
	if patched == nil {
		return object.relocs
	}
	rz_bin_reloc_storage_free(object.relocs)
	for reloc in elements(patched, Bin_Reloc) {
		reloc.paddr += object.opts.loadaddr
	}
	object.relocs = rz_bin_reloc_storage_new(patched)
	file.rbin.is_reloc_patched = true
	return object.relocs
}

load_relocs :: proc "contextless" (
	file: ^Bin_File,
	object: ^Bin_Object,
	plugin: ^demangler.Demangler_Plugin,
	flags: demangler.Demangler_Flags,
) {
	rz_bin_reloc_storage_free(object.relocs)
	object.relocs = nil
	relocs: ^util.Pointer_Vector
	if file.rbin.filter_rules & (BIN_REQ_RELOCS | BIN_REQ_IMPORTS) != 0 && object.plugin.relocs != nil {
		relocs = object.plugin.relocs(file)
	}
	if relocs == nil {
		relocs = util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_reloc_free)))
	}
	for reloc in elements(relocs, Bin_Reloc) {
		reloc.paddr += object.opts.loadaddr
		if plugin == nil {
			continue
		}
		if reloc.import_ != nil && demangle_import(reloc.import_, plugin, flags, false) {
			add_import_to_class(object, reloc.import_)
		}
		if reloc.symbol != nil && demangle_symbol(reloc.symbol, plugin, flags, false) {
			add_symbol_to_class(object, reloc.symbol)
		}
	}
	object.relocs = rz_bin_reloc_storage_new(relocs)
}

@(private = "file")
TARGETS_MAP_NAME :: "reloc-targets"

// The distance keeps symbols like _end out of the map.
@(private = "file")
TARGETS_MAP_DISTANCE :: 8

// Returns an address behind all maps for the map with the targets of the
// relocations.
@(export)
rz_bin_relocs_patch_find_targets_map_base :: proc "c" (maps: ^util.Pointer_Vector, target_size: u64) -> u64 {
	end: u64
	for mapping in elements(maps, Bin_Map) {
		end = max(end, mapping.vaddr + mapping.vsize)
	}
	end += TARGETS_MAP_DISTANCE
	excess := end % target_size if target_size != 0 else 0
	return end + target_size - excess if excess != 0 else end
}

// Private to this file in C, too.
Bin_Reloc_Target_Builder :: struct {
	target_size:       u64,
	targets_by_symbol: ^util.HtUU,
	next_target:       u64,
}

// The targets have the given size and start at the given address.
@(export)
rz_bin_reloc_target_builder_new :: proc "c" (target_size, target_base: u64) -> ^Bin_Reloc_Target_Builder {
	builder := (^Bin_Reloc_Target_Builder)(util.calloc(1, size_of(Bin_Reloc_Target_Builder)))
	if builder == nil {
		return nil
	}
	options: util.HtUUOptions
	builder^ = {target_size, util.ht_uu_new_opt(&options), target_base}
	if builder.targets_by_symbol == nil {
		util.free(builder)
		return nil
	}
	return builder
}

@(export)
rz_bin_reloc_target_builder_free :: proc "c" (builder: ^Bin_Reloc_Target_Builder) {
	if builder == nil {
		return
	}
	util.ht_uu_free(builder.targets_by_symbol)
	util.free(builder)
}

// Returns the address of the target for the symbol, which can be any value and
// always has the same address.
@(export)
rz_bin_reloc_target_builder_get_target :: proc "c" (builder: ^Bin_Reloc_Target_Builder, symbol: u64) -> u64 {
	found: c.bool
	target := util.ht_uu_find(builder.targets_by_symbol, symbol, &found)
	if found {
		return target
	}
	target = builder.next_target
	util.ht_uu_insert(builder.targets_by_symbol, symbol, target)
	builder.next_target += builder.target_size
	return target
}

// Makes the maps use the patched data, which starts at the offset in the file,
// where it differs from the file. Adds a map for the targets of the relocations.
@(export)
rz_bin_relocs_patch_maps :: proc "c" (
	maps: ^util.Pointer_Vector,
	patched: ^util.Buffer,
	patched_offset: u64,
	targets_base, targets_size: u64,
	patched_name, targets_name: cstring,
) {
	if !util.precondition(maps != nil) {
		return
	}
	if patched != nil {
		for mapping in elements(maps, Bin_Map) {
			// Mach-O has virtual files for its rebased maps. Such a file does
			// not have relocations in practice.
			if mapping.vfile_name != nil {
				continue
			}
			start := mapping.paddr - patched_offset
			if mapping.psize == 0 || !util.rz_buf_sparse_populated_in(patched, start, start + mapping.psize - 1) {
				continue
			}
			mapping.vfile_name = util.rz_str_dup(patched_name)
			mapping.paddr = start
		}
	}
	if targets_size == 0 {
		return
	}
	mapping := (^Bin_Map)(util.calloc(1, size_of(Bin_Map)))
	if mapping == nil {
		return
	}
	mapping^ = {
		name       = util.rz_str_dup(TARGETS_MAP_NAME),
		psize      = targets_size,
		vaddr      = targets_base,
		vsize      = targets_size,
		perm       = io.PERM_R,
		vfile_name = util.rz_str_dup(targets_name),
	}
	util.rz_vector_push_front(&maps.v, &mapping)
}
