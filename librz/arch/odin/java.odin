// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugins for Java bytecode.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file")
Asm_Context :: struct {
	// The last switch
	cases: Java_Switch,
	last:  u64,
}

// A function is analyzed recursively, so that other switches can come between
// a switch and its cases.
@(private = "file")
MAX_PENDING_SWITCHES :: 64

// A ring with the last switches. The length of unused ones is 0.
@(private = "file")
Analysis_Context :: struct {
	switches: [MAX_PENDING_SWITCHES]Java_Switch,
	added:    u64,
}

// Why java_decode() returned nothing
@(private = "file")
failure_reason :: proc "contextless" (data: [^]u8, length: c.int) -> cstring {
	return "bad or invalid data" if data == nil || length < 1 else "jvm fetch failed"
}

@(private = "file")
report_cut_case :: proc "contextless" () {
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Error,
		nil,
		"[!] java_analysis: no enough data for lookupswitch case.\n",
	)
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	ctx := (^Asm_Context)(a.plugin_data)
	util.rz_strbuf_set(&op.buf_asm, "invalid")

	if a.pc < ctx.last {
		ctx.cases.length = 0
	}
	ctx.last = a.pc
	if java_switch_has_case(&ctx.cases, a.pc) {
		if length < ctx.cases.case_size {
			report_cut_case()
			return -1
		}
		op.size = ctx.cases.case_size
		util.rz_strbuf_setf(
			&op.buf_asm,
			"case %d: goto 0x%llx",
			java_case_value(&ctx.cases, data, a.pc),
			c.ulonglong(java_case_target(&ctx.cases, data)),
		)
		return op.size
	}

	op.size = min(length, 1)
	instruction, ok := java_decode(data, length, a.pc, java_method_start(&a.binb, a.pc))
	if !ok {
		util.rz_log(#procedure, #file, #line, .Error, nil, "[!] java_disassemble: %s.\n", failure_reason(data, length))
		return -1
	}
	op.size = instruction.size
	java_print(&instruction, &op.buf_asm)
	if instruction.cases.length > 0 {
		ctx.cases = instruction.cases
	}
	return op.size
}

@(private = "file")
assemble :: proc "c" (a: ^Asm, op: ^Asm_Op, text: cstring) -> c.int {
	output, size, ok := java_assemble(text, a.pc)
	if !ok {
		return -1
	}
	util.rz_strbuf_setbin(&op.buf, raw_data(output[:]), c.size_t(size))
	return size
}

@(private = "file")
pending_switches :: #force_inline proc "contextless" (ctx: ^Analysis_Context) -> []Java_Switch {
	return ctx.switches[:min(ctx.added, MAX_PENDING_SWITCHES)]
}

@(private = "file")
find_switch :: proc "contextless" (ctx: ^Analysis_Context, address: u64) -> ^Java_Switch {
	for i in 1 ..= u64(len(pending_switches(ctx))) {
		cases := &ctx.switches[(ctx.added - i) % MAX_PENDING_SWITCHES]
		if java_switch_has_case(cases, address) {
			return cases
		}
	}
	return nil
}

// Forgets the switches which are not there anymore, because an instruction
// overlaps them.
@(private = "file")
drop_switches :: proc "contextless" (ctx: ^Analysis_Context, address, size: u64) {
	for &cases in pending_switches(ctx) {
		if address - cases.pc < cases.start - cases.pc || cases.pc - address < size {
			cases.length = 0
		}
	}
}

@(private = "file")
analyze :: proc "c" (
	analysis: ^Analysis,
	op: ^Analysis_Op,
	address: u64,
	data: [^]u8,
	length: c.int,
	mask: c.uint,
) -> c.int {
	ctx := (^Analysis_Context)(analysis.plugin_data)
	if cases := find_switch(ctx, address); cases != nil {
		if length < cases.case_size {
			report_cut_case()
			return -1
		}
		op.size = cases.case_size
		op.jump = java_case_target(cases, data)
		op.fail = address + u64(op.size)
		op.type = OP_TYPE_CJMP
		return op.size
	}

	op.fail = max(u64)
	op.jump = max(u64)
	op.size = min(length, 1)
	instruction, ok := java_decode(data, length, address, java_method_start(&analysis.binb, address))
	if !ok {
		util.rz_log(#procedure, #file, #line, .Error, nil, "[!] java_analysis: %s.\n", failure_reason(data, length))
		return -1
	}
	op.size = instruction.size
	op.type = instruction.definition.type
	switch op.type {
	case OP_TYPE_CALL, OP_TYPE_JMP:
		op.jump = java_target(&instruction)
	case OP_TYPE_CJMP:
		op.jump = java_target(&instruction)
		op.fail = address + u64(op.size)
	case OP_TYPE_RET, OP_TYPE_ILL:
		op.eob = true
	}
	drop_switches(ctx, address, u64(op.size))
	if instruction.cases.length > 0 {
		ctx.switches[ctx.added % MAX_PENDING_SWITCHES] = instruction.cases
		ctx.added += 1
	}
	return op.size
}

@(private = "file")
register_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	return util.rz_str_dup(
		"=PC	pc\n" +
		"=SP	garbage\n" +
		"=SR	garbage\n" +
		"=A0	garbage\n" +
		"=A1	garbage\n" +
		"=A2	garbage\n" +
		"=A3	garbage\n" +
		"=A4	garbage\n" +
		"=A5	garbage\n" +
		"=A6	garbage\n" +
		"gpr	pc	    .32 0  0\n" +
		"gpr	garbage	.32 32 0\n",
	)
}

@(private = "file")
info :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Min_Op_Size, .Text_Align, .Data_Align:
		return 1
	case .Max_Op_Size:
		return 16
	case .Can_Use_Pointers:
		return 0
	}
	return -1
}

@(private = "file")
init_asm :: proc "c" (user: ^rawptr) -> c.bool {
	user^ = util.calloc(1, size_of(Asm_Context))
	return user^ != nil
}

@(private = "file")
init_analysis :: proc "c" (user: ^rawptr) -> c.bool {
	user^ = util.calloc(1, size_of(Analysis_Context))
	return user^ != nil
}

@(private = "file")
fini :: proc "c" (user: rawptr) -> c.bool {
	util.free(user)
	return user != nil
}

@(export)
rz_asm_plugin_java: Asm_Plugin = {
	name        = "java",
	desc        = "Java bytecode disassembler",
	arch        = "java",
	license     = "LGPL-3",
	author      = "deroad",
	bits        = 32,
	endian      = SYSTEM_ENDIAN_BIG,
	init        = init_asm,
	fini        = fini,
	disassemble = disassemble,
	assemble    = assemble,
}

@(export)
rz_analysis_plugin_java: Analysis_Plugin = {
	name            = "java",
	desc            = "Java analysis plugin",
	arch            = "java",
	license         = "LGPL3",
	bits            = 32,
	op              = analyze,
	archinfo        = info,
	init            = init_analysis,
	fini            = fini,
	get_reg_profile = register_profile,
}
