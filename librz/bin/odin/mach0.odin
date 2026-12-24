// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2010-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2010-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import hash "rz:hash/odin"
import util "rz:util/odin"

// This file creates and releases the object of a Mach-O file. Everything is
// parsed once when it is created, only the symbols and sections are converted
// on demand.

MACH0_DEFAULT_OPTIONS :: Mach0_Options {
	patch_relocs = true,
}

// The address of the entrypoint, 0 if there is none.
@(private = "file")
entry_address :: proc "contextless" (object: ^Mach0_Object($W)) -> u64 {
	#partial switch object.main_cmd.cmd {
	case .Main:
		return object.entry + object.baddr
	case .Unix_Thread, .Thread:
		return object.entry
	}
	return 0
}

@(private = "file")
find_entrypoint :: proc "contextless" (object: ^Mach0_Object($W)) {
	address := entry_address(object)
	if address == 0 || address == max(u64) {
		return
	}
	paddr, _ := mach0_find_paddr(object, address)
	object.entrypoint.addr = address
	object.entrypoint.offset = paddr
	object.entrypoint.haddr = util.sdb_num_get(object.kv, "mach0.entry.offset")
	object.has_entrypoint = true
	util.sdb_num_set(object.kv, "mach0.entry.vaddr", address)
	util.sdb_num_set(object.kv, "mach0.entry.paddr", object.entry)
}

// The address which is called first after the entrypoint, or the entrypoint.
// This is a heuristic for x86.
@(private = "file")
find_first_call :: proc "contextless" (object: ^Mach0_Object($W), buffer: ^util.Buffer) -> u64 {
	SCAN_SIZE :: 64
	CALL_REL32 :: 0xe8
	CALL_REL32_SIZE :: 5
	code: [128]u8
	entry := object.entry + object.baddr
	paddr, ok := mach0_find_paddr(object, entry)
	if !ok || paddr > object.size || len(code) > object.size - paddr {
		return max(u64)
	}
	if !mach0_read_bytes(buffer, paddr, raw_data(code[:]), len(code)) {
		return max(u64)
	}
	for i in 0 ..< SCAN_SIZE {
		if code[i] == CALL_REL32 && code[i + 3] == 0 && code[i + 4] == 0 {
			distance := intrinsics.unaligned_load((^i32)(raw_data(code[i + 1:])))
			return entry + u64(i) + CALL_REL32_SIZE + u64(i64(distance))
		}
	}
	return entry
}

@(private = "file")
parse :: proc "contextless" (object: ^Mach0_Object($W), buffer: ^util.Buffer) -> bool {
	mach0_parse_header(object, buffer) or_return
	if !mach0_load_commands(object, buffer) {
		log_error("mach0: cannot initialize items\n", "init")
	}
	object.baddr = mach0_base_address(object)
	mach0_parse_exports(object, buffer)
	find_entrypoint(object)
	if object.main_cmd.cmd == .Main && object.entry + object.baddr == 0 {
		object.main_fallback = find_first_call(object, buffer)
	}
	// The pointers and relocations depend on the base address.
	mach0_parse_chained_pointers(object, buffer)
	mach0_parse_relocs(object, buffer)
	mach0_parse_patches(object)
	return true
}

mach0_new :: proc "contextless" (
	$W: typeid,
	buffer: ^util.Buffer,
	options: ^Mach0_Options,
) -> ^Mach0_Object(W) {
	release_command :: proc "c" (element, user: rawptr) {
		mach0_load_command_fini((^Mach0_Load_Command(W))(element))
	}
	object := (^Mach0_Object(W))(util.calloc(1, size_of(Mach0_Object(W))))
	if object == nil {
		return nil
	}
	object.main_addr = max(u64)
	object.main_fallback = max(u64)
	object.kv = util.sdb_new(nil, "bin.mach0", 0)
	object.hash = hash.rz_hash_new()
	object.size = util.rz_buf_size(buffer)
	util.rz_pvector_init(&object.imports_by_ord, nil)
	util.rz_vector_init(&object.load_commands, size_of(Mach0_Load_Command(W)), release_command, nil)
	mach0_exports_init(&object.exports)
	util.rz_vector_init(&object.chained_fixups.fixups, size_of(Mach0_Chained_Fixup), nil, nil)
	util.rz_vector_init(&object.patches, size_of(Mach0_Patch), nil, nil)
	mach0_code_signature_init(&object.code_signature)
	if options != nil {
		object.options = options^
	}
	if !parse(object, buffer) {
		mach0_release(object)
		return nil
	}
	return object
}

mach0_release :: proc "contextless" (object: ^Mach0_Object($W)) {
	if object == nil {
		return
	}
	if object.symbols != nil {
		for i := 0; !object.symbols[i].last; i += 1 {
			util.free(rawptr(object.symbols[i].name))
		}
		util.free(object.symbols)
	}
	util.free(object.segs)
	util.free(object.sects)
	util.free(object.symtab)
	util.free(object.symstr)
	util.free(object.indirectsyms)
	util.rz_pvector_fini(&object.imports_by_ord)
	if object.imports_by_name != nil {
		util.ht_pp_free(object.imports_by_name)
	}
	util.free(object.dyld_info)
	util.free(object.toc)
	util.free(object.modtab)
	util.free(object.libs)
	util.free(object.func_start)
	util.free(rawptr(object.signature))
	util.free(rawptr(object.intrp))
	util.free(rawptr(object.compiler))
	util.rz_vector_fini(&object.load_commands)
	util.rz_vector_fini(&object.exports)
	mach0_free_chained_starts(&object.chained_fixups)
	util.rz_vector_fini(&object.chained_fixups.imports)
	util.rz_vector_fini(&object.chained_fixups.fixups)
	util.free(object.chained_fixups.symbols)
	util.rz_pvector_free(object.patchable_relocs)
	util.rz_skiplist_free(object.relocs)
	hash.rz_hash_free(object.hash)
	util.rz_vector_fini(&object.patches)
	mach0_code_signature_fini(&object.code_signature)
	util.rz_pvector_free(object.sections_cache)
	util.sdb_free(object.kv)
	util.free(object)
}
