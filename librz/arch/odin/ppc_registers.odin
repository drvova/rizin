// SPDX-FileCopyrightText: 2013-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The register profile of the PowerPC.
package rz_arch

import util "rz:util/odin"

@(private = "file")
ALIASES :: "=PC\tpc\n" +
	"=SP\tr1\n" +
	"=BP\tr31\n" +
	"=SN\tr3\n" +
	"=A0\tr3\n" +
	"=A1\tr4\n" +
	"=A2\tr5\n" +
	"=A3\tr6\n" +
	"=A4\tr7\n" +
	"=A5\tr8\n" +
	"=A6\tr6\n" +
	"=OF\tov\n" +
	"=CF\tca\n"

// The registers which follow the general, floating point and vector registers.
// The arguments are the widths of lr, ctr, tar and the zero register.
@(private = "file")
SPECIAL_REGISTERS :: "ctr\txer\t.64\t2048\t0\t# Fixed-Point Exception Register\n" +
	"vcc\tvrsave\t.32\t2056\t0\t# VR Save Register\n" +
	"ctr\tfpscr\t.64\t2060\t0\t# Floating-Point Status and Control Register\n" +
	"vcc\tvscr\t.32\t2068\t0\t# Vector Status and Control Register\n" +
	"ctr\tcr\t.32\t2072\t0\t# Condition Register\n" +
	"ctr\tlr\t.%d\t2076\t0\t# Link Register\n" +
	"ctr\tctr\t.%d\t2084\t0\t# Count Register\n" +
	"ctr\ttar\t.%d\t2092\t0\t# Target Address Register\n" +
	"ctr\tppr\t.64\t2100\t0\t# Process Priority Register\n" +
	"ctr\tdscr\t.64\t2108\t0\t# Data Stream Control Register\n" +
	"ctr\tbescr\t.64\t2116\t0\t# Branch Event Status and Control Register\n" +
	"ctr\tebbhr\t.64\t2124\t0\t# Event-Based Branch Handler Register\n" +
	"ctr\tebbrr\t.64\t2132\t0\t# Event-Based Branch Return Register\n" +
	"ctr\tlpcr\t.64\t2140\t0\t# Logical Partitioning Control Register\n" +
	"ctr\thrmor\t.64\t2148\t0\t# Hypervisor Real Mode Offset Register\n" +
	"ctr\tlpidr\t.32\t2156\t0\t# Logical Partition Identification Regiser\n" +
	"ctr\tpcr\t.64\t2160\t0\t# Processor Compatibility Register\n" +
	"ctr\ttir\t.64\t2168\t0\t# Thread Identification Register\n" +
	"ctr\turmor\t.64\t2176\t0\t# Ultravisor Real Mode Offset Register\n" +
	"ctr\tsmfctrl\t.64\t2184\t0\t# Secure Memory Facility Control Register\n" +
	"ctr\tmsr\t.64\t2192\t0\t# Machine State Register\n" +
	"ctr\tpvr\t.32\t2200\t0\t# Processor Version Register\n" +
	"ctr\tpir\t.32\t2204\t0\t# Processor Version Register\n" +
	"ctr\tpidr\t.32\t2208\t0\t# Processor Identification Register\n" +
	"ctr\tctrl\t.32\t2212\t0\t# Control Register\n" +
	"ctr\tpspb\t.32\t2216\t0\t# Problem State Priority Boost Register\n" +
	"ctr\trpr\t.64\t2220\t0\t# Relative Priority Register\n" +
	"ctr\thashkey\t.64\t2228\t0\t# Hash Key Register\n" +
	"ctr\thashpkey\t.64\t2236\t0\t# Hash Privileged Key Register\n" +
	"ctr\tsprg0\t.64\t2244\t0\t# Software-use SPR 0\n" +
	"ctr\tsprg1\t.64\t2252\t0\t# Software-use SPR 1\n" +
	"ctr\tsprg2\t.64\t2260\t0\t# Software-use SPR 2\n" +
	"ctr\tsprg3\t.64\t2268\t0\t# Software-use SPR 3\n" +
	"ctr\thsprg0\t.64\t2276\t0\t# Hypervisor Software-use SPR 0\n" +
	"ctr\thsprg1\t.64\t2284\t0\t# Hypervisor Software-use SPR 1\n" +
	"ctr\tusprg0\t.64\t2292\t0\t# Ultravisor Software-use SPR 0\n" +
	"ctr\tusprg1\t.64\t2300\t0\t# Ultravisor Software-use SPR 1\n" +
	"ctr\tsrr0\t.64\t2308\t0\t# Machine Status Save/Restore Register 0\n" +
	"ctr\tsrr1\t.64\t2316\t0\t# Machine Status Save/Restore Register 1\n" +
	"ctr\thsrr0\t.64\t2324\t0\t# Hypervisor Machine Status Save/Restore Register 0\n" +
	"ctr\thsrr1\t.64\t2332\t0\t# Hypervisor Machine Status Save/Restore Register 1\n" +
	"ctr\tusrr0\t.64\t2340\t0\t# Hypervisor Machine Status Save/Restore Register 0\n" +
	"ctr\tusrr1\t.64\t2348\t0\t# Ultravisor Machine Status Save/Restore Register 1\n" +
	"ctr\tasdr\t.64\t2356\t0\t# Access Segment Descriptor Register\n" +
	"ctr\tdar\t.64\t2364\t0\t# Data Address Register\n" +
	"ctr\thdar\t.64\t2372\t0\t# Hypervisor Data Address Register\n" +
	"ctr\tdsisr\t.32\t2380\t0\t# Data Storage Interrupt Status Register\n" +
	"ctr\thdsisr\t.32\t2384\t0\t# Hypervisor Data Storage Interrupt Status Register\n" +
	"ctr\their\t.64\t2388\t0\t# Hypervisor Emulation Instruction Register\n" +
	"ctr\thmer\t.64\t2396\t0\t# Hypervisor Maintenance Exception Register\n" +
	"ctr\thmeer\t.64\t2404\t0\t# Hypervisor Maintenance Exception Enable Register\n" +
	"ctr\tfscr\t.64\t2412\t0\t# Facility Status and Control Register\n" +
	"ctr\thfscr\t.64\t2420\t0\t# Hypervisor Facility Status and Control Register\n" +
	"ctr\tpurr\t.64\t2428\t0\t# Process Utilization of Resources Register\n" +
	"ctr\tspurr\t.64\t2436\t0\t# Scaled Process Utilization of Resources Register\n" +
	"ctr\tdexcr\t.64\t2444\t0\t# Dynamic Execution Control Register\n" +
	"ctr\thdexcr\t.64\t2452\t0\t# Hypervisor Dynamic Execution Control Register\n" +
	"ctr\tudexcr\t.64\t2460\t0\t# Ultravisor Dynamic Execution Control Register\n" +
	"ctr\tcfar\t.64\t2468\t0\t# Come-From Address Register\n" +
	"ctr\tmmcr0\t.64\t2476\t0\t# Monitor Mode Control Register 0\n" +
	"ctr\tmmcr1\t.64\t2484\t0\t# Monitor Mode Control Register 1\n" +
	"ctr\tmmcr2\t.64\t2492\t0\t# Monitor Mode Control Register 2\n" +
	"ctr\tmmcra\t.64\t2500\t0\t# Monitor Mode Control Register A\n" +
	"ctr\tsiar\t.64\t2508\t0\t# Sampled Instruction Address Register\n" +
	"ctr\tsdar\t.64\t2516\t0\t# Sampled Data Address Register\n" +
	"ctr\tsier\t.64\t2524\t0\t# Sampled Instruction Event Register\n" +
	"ctr\tsier2\t.64\t2532\t0\t# Sampled Instruction Event Register 2\n" +
	"ctr\tsier3\t.64\t2540\t0\t# Sampled Instruction Event Register 3\n" +
	"ctr\tmmcr3\t.64\t2548\t0\t# Monitor Mode Control Register 2\n" +
	"ctr\tdpdes\t.64\t2556\t0\t# Directed Privileged Doorbell Exception State Register\n" +
	"ctr\tpc\t.64\t2564\t0\t# Programm Counter\n" +
	"ctr\tcr0\t.4\t2572\t0\t# Condition Register Field 0\n" +
	"ctr\tcr1\t.4\t2573\t0\t# Condition Register Field 1\n" +
	"ctr\tcr2\t.4\t2574\t0\t# Condition Register Field 2\n" +
	"ctr\tcr3\t.4\t2575\t0\t# Condition Register Field 3\n" +
	"ctr\tcr4\t.4\t2576\t0\t# Condition Register Field 4\n" +
	"ctr\tcr5\t.4\t2577\t0\t# Condition Register Field 5\n" +
	"ctr\tcr6\t.4\t2578\t0\t# Condition Register Field 6\n" +
	"ctr\tcr7\t.4\t2579\t0\t# Condition Register Field 7\n" +
	"ctr\tppr32\t.32\t2580\t0\t# Process Priority Register 32-bit\n" +
	"flg\tso\t.1\t2584\t0\t# Summary Overflow\n" +
	"flg\tov\t.1\t2585\t0\t# Overflow\n" +
	"flg\tca\t.1\t2586\t0\t# Carry\n" +
	"gpr\t0\t.%d\t2587\t0\t# The zero register.\n"

// Registers with a number as name, which are next to each other in the profile.
@(private = "file")
Bank :: struct {
	type:   cstring,
	prefix: cstring,
	count:  i32,
	// In bits
	width:  i32,
	// In bytes
	offset: i32,
}

@(rodata, private = "file")
wide_banks := [?]Bank{{"vc", "vs", 64, 128, 256}, {"fpu", "f", 32, 64, 1280}, {"vc", "v", 32, 128, 1536}}

@(private = "file")
append_bank :: proc "contextless" (text: ^util.String_Buffer, bank: Bank, stride: i32) {
	for i in 0 ..< bank.count {
		util.rz_strbuf_appendf(
			text,
			"%s\t%s%d\t.%d\t%d\t0\t\n",
			bank.type,
			bank.prefix,
			i,
			bank.width,
			bank.offset + i * stride,
		)
	}
}

// The offsets do not depend on the number of bits, the general registers of 32
// bits have gaps between them.
ppc_new_register_profile :: proc "contextless" (is_64: bool) -> cstring {
	bits: i32 = 64 if is_64 else 32
	text := util.rz_strbuf_new(ALIASES)
	append_bank(text, {"gpr", "r", 32, bits, 0}, 8)
	for bank in wide_banks {
		append_bank(text, bank, bank.width / 8)
	}
	util.rz_strbuf_appendf(text, SPECIAL_REGISTERS, bits, bits, bits, bits)
	return cstring(util.rz_strbuf_drain(text))
}
