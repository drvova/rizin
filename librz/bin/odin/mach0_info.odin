// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2023 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2010-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2010-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// This file has the properties of a file, which are derived from the parsed
// object.

mach0_get_libraries :: proc "contextless" (object: ^Mach0_Object($W)) -> [^]Mach0_Library {
	if object.nlibs == 0 {
		return nil
	}
	libraries := ([^]Mach0_Library)(util.calloc(uint(object.nlibs) + 1, size_of(Mach0_Library)))
	if libraries == nil {
		return nil
	}
	for &name, i in object.libs[:object.nlibs] {
		util.rz_str_ncpy(raw_data(libraries[i].name[:]), cstring(raw_data(name[:])), len(name))
	}
	libraries[object.nlibs].last = 1
	return libraries
}

// Returns the entrypoint, nil if there is none.
mach0_copy_entrypoint :: proc "contextless" (object: ^Mach0_Object($W)) -> ^Mach0_Address {
	if !object.has_entrypoint {
		return nil
	}
	entry := (^Mach0_Address)(util.calloc(1, size_of(Mach0_Address)))
	if entry != nil {
		entry^ = object.entrypoint
	}
	return entry
}

// The address of the segment with the header if the file is not relocatable,
// otherwise 0.
mach0_base_address :: proc "contextless" (object: ^Mach0_Object($W)) -> u64 {
	#partial switch object.hdr.filetype {
	case .Execute, .Dylinker, .Fileset:
	case:
		return 0
	}
	for &segment in mach0_segments(object) {
		if segment.fileoff == 0 && segment.filesize != 0 {
			return u64(segment.vmaddr)
		}
	}
	return 0
}

mach0_header_bits :: proc "contextless" (header: ^Mach0_Header($W)) -> c.int {
	if header.magic == .Mach_64 || header.magic == .Mach_64_Swapped || header.cputype == .Arm64_32 {
		return 64
	}
	// ARMv7-K has only Thumb code.
	if header.cputype == .Arm &&
	   header.cpusubtype &~ MACH0_CPU_SUBTYPE_CAPABILITIES == MACH0_CPU_SUBTYPE_ARM_V7K {
		return 16
	}
	return 32
}

mach0_copy_subtype_name :: proc "contextless" (header: ^Mach0_Header($W)) -> cstring {
	if header == nil {
		return util.rz_str_dup("Unknown")
	}
	return util.rz_str_dup(rz_mach0_cpusubtype_tostring(header.cputype, header.cpusubtype))
}

// 16 if the entrypoint is Thumb code.
mach0_bits :: proc "contextless" (object: ^Mach0_Object($W)) -> c.int {
	if object == nil {
		return 32
	}
	if object.hdr.cputype == .Arm && object.entry & 1 != 0 {
		return 16
	}
	return mach0_header_bits(&object.hdr)
}

mach0_has_header_flag :: proc "contextless" (object: ^Mach0_Object($W), flag: Mach0_Header_Flag) -> bool {
	return object != nil && object.hdr.filetype == .Execute && flag in object.hdr.flags
}

mach0_has_pointer_authentication :: proc "contextless" (object: ^Mach0_Object($W)) -> bool {
	return(
		bool(object.has_pac_sections) ||
		object.hdr.cputype == .Arm64 &&
			object.hdr.cpusubtype &~ MACH0_CPU_SUBTYPE_CAPABILITIES == MACH0_CPU_SUBTYPE_ARM64E \
	)
}

@(rodata, private = "file")
security_entitlements := [?]cstring {
	// Opt in to the hardened runtime and process.
	"com.apple.security.hardened-runtime",
	"com.apple.security.hardened-process",
	// Allocations depend on the type.
	"com.apple.security.hardened-process.hardened-heap",
	// The state of the platform is read only.
	"com.apple.security.hardened-process.dyld-ro",
	// Memory tagging of the hardware, whether it only logs faults, includes
	// memory without pointers and rejects tagged memory from other processes.
	"com.apple.security.hardened-process.checked-allocations",
	"com.apple.security.hardened-process.checked-allocations.soft-mode",
	"com.apple.security.hardened-process.checked-allocations.enable-pure-data",
	"com.apple.security.hardened-process.checked-allocations.no-tagged-receive",
	"com.apple.security.cs.allow-jit",
	"com.apple.security.cs.allow-unsigned-executable-memory",
	// Libraries can be injected with the environment.
	"com.apple.security.cs.allow-dyld-environment-variables",
	"com.apple.security.cs.disable-library-validation",
	// Disables the protection by the signature.
	"com.apple.security.cs.disable-executable-page-protection",
	// Can attach to other processes.
	"com.apple.security.cs.debugger",
}

@(private = "file")
has_prefix :: proc "contextless" (text: cstring, prefix: string) -> bool {
	bytes := ([^]u8)(text)
	for i in 0 ..< len(prefix) {
		if bytes[i] != prefix[i] {
			return false
		}
	}
	return true
}

// The value of the key in the property list of the entitlements.
@(private = "file")
find_entitlement :: proc "contextless" (entitlements, key: cstring) -> (enabled, ok: bool) {
	tag: [128]u8
	length := util.snprintf(raw_data(tag[:]), len(tag), "<key>%s</key>", key)
	match := util.strstr(entitlements, cstring(raw_data(tag[:])))
	if match == nil {
		return false, false
	}
	value := util.rz_str_trim_head_ro(cstring(([^]u8)(match)[length:]))
	if has_prefix(value, "<true/>") {
		return true, true
	}
	if has_prefix(value, "<false/>") {
		return false, true
	}
	log_text(.Error, "mach0: expected a boolean but was: %s\n", value, #procedure)
	return false, false
}

// The table has "true" or "false" for the names of the entitlements that the
// file has. Returns nil if it has no entitlements at all.
mach0_get_security :: proc "contextless" (object: ^Mach0_Object($W)) -> ^util.HtSS {
	if util.str_is_empty(object.signature) {
		return nil
	}
	security := util.ht_ss_new(.Duplicate, .Duplicate)
	if security == nil {
		return nil
	}
	for name in security_entitlements {
		enabled, ok := find_entitlement(object.signature, name)
		if ok {
			util.ht_ss_insert(security, name, "true" if enabled else "false")
		}
	}
	return security
}

mach0_file_type_name :: proc "contextless" (type: Mach0_File_Type) -> cstring {
	switch type {
	case .Object:
		return "Relocatable object"
	case .Execute:
		return "Executable file"
	case .Fvmlib:
		return "Fixed VM shared library"
	case .Core:
		return "Core file"
	case .Preload:
		return "Preloaded executable file"
	case .Dylib:
		return "Dynamically bound shared library"
	case .Dylinker:
		return "Dynamic link editor"
	case .Bundle:
		return "Dynamically bound bundle file"
	case .Dylib_Stub:
		return "Shared library stub for static linking (no sections)"
	case .Dsym:
		return "Companion file with only debug sections"
	case .Kext_Bundle:
		return "Kernel extension bundle file"
	case .Fileset:
		return "Kernel cache file"
	}
	return "Unknown"
}

// Returns the address of the main function, max(u64) if it is unknown.
mach0_get_main :: proc "contextless" (object: ^Mach0_Object($W)) -> u64 {
	if object.main_addr == max(u64) {
		mach0_get_symbols(object)
	}
	if object.main_addr != 0 && object.main_addr != max(u64) {
		return object.main_addr
	}
	address := max(u64)
	if object.main_cmd.cmd == .Main {
		address = object.entry + object.baddr
	}
	if address == 0 {
		address = object.main_fallback
	}
	object.main_addr = address
	return address
}
