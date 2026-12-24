// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2023 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import util "rz:util/odin"

// The low byte identifies the CPU subtype, the other bits are capabilities.
@(private = "file")
SUBTYPE_ID :: 0xff

@(private = "file")
Subtype :: struct {
	id:   u32,
	name: cstring,
}

@(rodata, private = "file")
vax_subtypes := [?]Subtype {
	{0, "all"},
	{1, "vax780"},
	{2, "vax785"},
	{3, "vax750"},
	{4, "vax730"},
	{5, "uvaxI"},
	{6, "uvaxII"},
	{7, "vax8200"},
	{8, "vax8500"},
	{9, "vax8600"},
	{10, "vax8650"},
	{11, "vax8800"},
	{12, "uvaxIII"},
}

@(rodata, private = "file")
mc680x0_subtypes := [?]Subtype{{1, "mc68030"}, {2, "mc68040"}, {3, "mc68030 only"}}

@(rodata, private = "file")
i386_subtypes := [?]Subtype {
	{0x03, "386"},
	{0x04, "486"},
	{0x84, "486sx"},
	{0x05, "Pentium"},
	{0x16, "Pentium Pro"},
	{0x36, "Pentium 3 M3"},
	{0x56, "Pentium 3 M5"},
	{0x67, "Celeron"},
	{0x77, "Celeron Mobile"},
	{0x08, "Pentium 3"},
	{0x18, "Pentium 3 M"},
	{0x28, "Pentium 3 Xeon"},
	{0x09, "Pentium Mobile"},
	{0x0a, "Pentium 4"},
	{0x1a, "Pentium 4 M"},
	{0x0b, "Itanium"},
	{0x1b, "Itanium 2"},
	{0x0c, "Xeon"},
	{0x1c, "Xeon MP"},
}

@(rodata, private = "file")
x86_64_subtypes := [?]Subtype{{3, "x86 64 all"}, {4, "x86 arch 1"}}

@(rodata, private = "file")
mc88000_subtypes := [?]Subtype{{0, "all"}, {1, "mc88100"}, {2, "mc88110"}}

@(rodata, private = "file")
mc98000_subtypes := [?]Subtype{{0, "all"}, {1, "mc98601"}}

@(rodata, private = "file")
hppa_subtypes := [?]Subtype{{0, "hppa7100"}, {1, "hppa7100LC"}}

@(rodata, private = "file")
arm64_subtypes := [?]Subtype{{0, "all"}, {1, "arm64v8"}, {2, "arm64e"}}

@(rodata, private = "file")
arm_subtypes := [?]Subtype {
	{0, "all"},
	{5, "v4t"},
	{6, "v6"},
	{7, "v5"},
	{8, "xscale"},
	{9, "v7"},
	{10, "v7f"},
	{11, "v7s"},
	{12, "v7k"},
	{15, "v7m"},
	{16, "v7em"},
}

@(rodata, private = "file")
sparc_subtypes := [?]Subtype{{0, "all"}}

@(rodata, private = "file")
mips_subtypes := [?]Subtype {
	{0, "all"},
	{1, "r2300"},
	{2, "r2600"},
	{3, "r2800"},
	{4, "r2000a"},
	{5, "r2000"},
	{6, "r3000a"},
	{7, "r3000"},
}

@(rodata, private = "file")
i860_subtypes := [?]Subtype{{0, "all"}, {1, "860"}}

@(rodata, private = "file")
powerpc_subtypes := [?]Subtype {
	{0, "all"},
	{1, "601"},
	{2, "602"},
	{3, "603"},
	{4, "603e"},
	{5, "603ev"},
	{6, "604"},
	{7, "604e"},
	{8, "620"},
	{9, "750"},
	{10, "7400"},
	{11, "7450"},
	{100, "970"},
}

@(private = "file")
subtype_name :: proc "contextless" (subtypes: []Subtype, id: u32, unknown: cstring) -> cstring {
	for subtype in subtypes {
		if subtype.id == id {
			return subtype.name
		}
	}
	return unknown
}

@(export)
rz_mach0_platform_to_string :: proc "c" (platform: Mach0_Platform) -> cstring {
	#partial switch platform {
	case .Macos:
		return "macOS"
	case .Ios:
		return "iOS"
	case .Tvos:
		return "tvOS"
	case .Watchos:
		return "watchOS"
	case .Bridgeos:
		return "bridgeOS"
	case .Ios_Mac:
		return "Mac Catalyst"
	case .Ios_Simulator:
		return "iOS Simulator"
	case .Tvos_Simulator:
		return "tvOS Simulator"
	case .Watchos_Simulator:
		return "watchOS Simulator"
	case .Driverkit:
		return "driverKit"
	case .Visionos:
		return "visionOS"
	case .Visionos_Simulator:
		return "visionOS Simulator"
	}
	return "unknown"
}

@(export)
rz_mach0_cputype_to_string :: proc "c" (cputype: Mach0_Cpu_Type) -> cstring {
	#partial switch cputype {
	case .Vax:
		return "vax"
	case .Mc680x0:
		return "m68k"
	case .X86, .X86_64:
		return "x86"
	case .Mc88000:
		return "mc88000"
	case .Mc98000:
		return "mc98000"
	case .Hppa:
		return "hppa"
	case .Arm, .Arm64, .Arm64_32:
		return "arm"
	case .Sparc:
		return "sparc"
	case .Mips:
		return "mips"
	case .I860:
		return "i860"
	case .Powerpc, .Powerpc64:
		return "ppc"
	}
	return "unknown"
}

@(export)
rz_mach0_cpusubtype_tostring :: proc "c" (cputype: Mach0_Cpu_Type, cpusubtype: u32) -> cstring {
	id := cpusubtype & SUBTYPE_ID
	#partial switch cputype {
	// These three have no capabilities.
	case .Vax:
		return subtype_name(vax_subtypes[:], cpusubtype, "Unknown VAX subtype")
	case .Mc680x0:
		return subtype_name(mc680x0_subtypes[:], cpusubtype, "Unknown mc680x0 subtype")
	case .X86:
		return subtype_name(i386_subtypes[:], cpusubtype, "Unknown i386 subtype")
	case .X86_64:
		return subtype_name(x86_64_subtypes[:], id, "Unknown x86 subtype")
	case .Mc88000:
		return subtype_name(mc88000_subtypes[:], id, "Unknown mc88000 subtype")
	case .Mc98000:
		return subtype_name(mc98000_subtypes[:], id, "Unknown mc98000 subtype")
	case .Hppa:
		return subtype_name(hppa_subtypes[:], id, "Unknown HPPA subtype")
	case .Arm64:
		return subtype_name(arm64_subtypes[:], id, "Unknown arm64 subtype")
	case .Arm64_32:
		return "arm64_32"
	case .Arm:
		name := subtype_name(arm_subtypes[:], id, nil)
		if name == nil {
			util.rz_log(#procedure, #file, #line, .Warn, nil, "mach0: unknown arm subtype %d\n", id)
			return "unknown arm subtype"
		}
		return name
	case .Sparc:
		return subtype_name(sparc_subtypes[:], id, "Unknown sparc subtype")
	case .Mips:
		return subtype_name(mips_subtypes[:], id, "Unknown mips subtype")
	case .I860:
		return subtype_name(i860_subtypes[:], id, "Unknown i860 subtype")
	case .Powerpc, .Powerpc64:
		return subtype_name(powerpc_subtypes[:], id, "Unknown ppc subtype")
	}
	return "Unknown cputype"
}

@(export)
rz_mach0_build_version_tool_to_string :: proc "c" (tool: u32) -> cstring {
	switch tool {
	case 1:
		return "clang"
	case 2:
		return "swift"
	case 3:
		return "ld"
	}
	return "unknown"
}
