// SPDX-FileCopyrightText: 2013-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the analysis of ARM, Thumb and AArch64
package rz_arch

import "core:c"
import "core:encoding/endian"
import cs "rz:arch/odin/capstone"
import search "rz:search/odin"
import util "rz:util/odin"

@(private = "file")
State :: struct {
	using capstone: Capstone,
	it:             Arm_It_State,
	bits:           c.int,
}

@(private = "file")
open :: proc "contextless" (analysis: ^Analysis) -> bool {
	state := (^State)(analysis.plugin_data)
	arch, mode := arm_mode(analysis.bits, analysis.big_endian != 0, rz_analysis_get_cpu(analysis), nil)
	if state.handle != 0 && (state.bits != analysis.bits || state.mode != mode) {
		cs.cs_close(&state.handle)
		state.handle = 0
	}
	if state.handle != 0 {
		return true
	}
	if !capstone_open(state, arch, mode, true) {
		return false
	}
	state.bits = analysis.bits
	cs.cs_option(state.handle, cs.CS_OPT_SYNTAX, cs.CS_OPT_SYNTAX_CS_REG_ALIAS)
	cs.cs_option(state.handle, cs.CS_OPT_DETAIL, cs.CS_OPT_DETAIL_REAL)
	return true
}

arm_log_unhandled :: proc "contextless" (op: ^Analysis_Op, raw: ^cs.cs_insn, is_arm64: bool) {
	when BUILD_DEBUG {
		if is_arm64 {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Debug,
				nil,
				"ARM64 analysis: Op type %d (%s) at 0x%llx not handled\n",
				raw.id,
				&raw.mnemonic[0],
				op.addr,
			)
		} else {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Debug,
				nil,
				"ARM analysis: Op type %d at 0x%llx not handled\n",
				raw.id,
				op.addr,
			)
		}
	}
}

@(private = "file")
find_direction :: proc "contextless" (type: u32) -> c.uint {
	switch type & OP_TYPE_MASK {
	case OP_TYPE_LOAD, OP_TYPE_POP:
		return OP_DIR_READ
	case OP_TYPE_STORE, OP_TYPE_PUSH:
		return OP_DIR_WRITE
	case OP_TYPE_LEA:
		return OP_DIR_REF
	case OP_TYPE_CALL, OP_TYPE_JMP, OP_TYPE_UJMP, OP_TYPE_UCALL:
		return OP_DIR_EXEC
	}
	return 0
}

@(private = "file")
analyze32 :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op, raw: ^cs.cs_insn, mask: c.uint) {
	state := (^State)(analysis.plugin_data)
	is_thumb := analysis.bits == 16
	insn := Arm_Instruction{raw, &raw.detail.arm, state.handle}
	if is_thumb {
		arm_it_update(&state.it, raw)
		arm_it_apply(&state.it, raw)
	}
	arm_analyze_instruction(op, &insn, analysis.bits)
	if mask & OP_MASK_OPEX != 0 {
		op.opex = arm_opex(&insn)
	}
	if mask & OP_MASK_ESIL != 0 {
		arm_esil(op, &insn, is_thumb)
	}
	if mask & OP_MASK_IL != 0 {
		is_mclass := state.mode & cs.CS_MODE_MCLASS != 0
		op.il_op = rz_arm_cs_32_il(&state.handle, raw, is_thumb, is_mclass)
	}
	if mask & OP_MASK_VAL != 0 {
		arm_set_values(op, &insn, analysis.reg)
	}
}

// Sets the change of the base by the instructions of FEAT_LRCPC3. The encoding has no
// displacement, because the change is always the size of the access. Capstone only
// has it in the text and reports the displacement 0.
@(private = "file")
set_lrcpc3_displacement :: proc "contextless" (insn: ^Arm64_Instruction) {
	if !insn.detail.writeback {
		return
	}
	is_load, is_pair: bool
	switch insn.id {
	case cs.AARCH64_INS_LDAPR:
		is_load = true
	case cs.AARCH64_INS_LDIAPP:
		is_load, is_pair = true, true
	case cs.AARCH64_INS_STILP:
		is_pair = true
	case cs.AARCH64_INS_STLR:
	case:
		return
	}
	size := i64(armil64_register(insn, 0).bits / 8) * (2 if is_pair else 1)
	insn.operands[2 if is_pair else 1].mem.disp = size if is_load else -size
	insn.post_index = is_load
}

@(private = "file")
analyze64 :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op, raw: ^cs.cs_insn, mask: c.uint) {
	state := (^State)(analysis.plugin_data)
	insn := Arm64_Instruction{raw, &raw.detail.aarch64, state.handle}
	set_lrcpc3_displacement(&insn)
	arm64_analyze_instruction(op, &insn)
	if mask & OP_MASK_OPEX != 0 {
		op.opex = arm64_opex(&insn)
	}
	if mask & OP_MASK_ESIL != 0 {
		arm64_esil(op, &insn)
	}
	if mask & OP_MASK_IL != 0 {
		op.il_op = rz_arm_cs_64_il(&state.handle, raw)
	}
	if mask & OP_MASK_VAL != 0 {
		arm64_set_values(op, &insn, analysis.reg)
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
	state := (^State)(analysis.plugin_data)
	op.size = 2 if analysis.bits == 16 else 4
	op.addr = address
	if !open(analysis) {
		return -1
	}
	if analysis.bits == 16 {
		arm_it_prepare(&state.it, state.handle, state.mode, address)
	}
	raw := capstone_disassemble_one(state, data, min(length, 4), address)
	if raw == nil {
		op.type = OP_TYPE_ILL
		if mask & OP_MASK_DISASM != 0 {
			op.mnemonic = util.rz_str_dup("invalid")
		}
		return op.size
	}
	defer cs.cs_free(raw, 1)
	if mask & OP_MASK_DISASM != 0 {
		op.mnemonic = capstone_new_text(raw)
	}
	op.size = c.int(raw.size)
	op.id = c.int(raw.id)
	if raw.detail == nil {
		return op.size
	}
	if analysis.bits == 64 {
		analyze64(analysis, op, raw, mask)
	} else {
		analyze32(analysis, op, raw, mask)
	}
	op.direction = find_direction(op.type)
	return op.size
}

@(private = "file")
get_register_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	if analysis.bits == 64 {
		is_linux := !util.str_is_empty(analysis.os) && (analysis.os == "android" || analysis.os == "linux")
		return util.rz_str_newf(ARM64_REGISTER_PROFILE, cstring("x8") if is_linux else "x16")
	}
	is_mclass := arm_is_mclass(rz_analysis_get_cpu(analysis))
	return util.rz_str_dup(
		ARM_REGISTER_PROFILE + ARM_REGISTER_PROFILE_MCLASS if is_mclass else ARM_REGISTER_PROFILE + ARM_REGISTER_PROFILE_SPSR,
	)
}

@(private = "file")
get_architecture_info :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Min_Op_Size, .Text_Align:
		return 2 if analysis != nil && analysis.bits == 16 else 4
	case .Max_Op_Size, .Data_Align:
		return 4
	case .Can_Use_Pointers:
		return 1
	}
	return -1
}

// The bits of a word which are the same wherever the code is.
@(private = "file")
fixed_bits :: proc "contextless" (op: ^Analysis_Op, code: u32, bits: c.int) -> u32 {
	if bits != 64 {
		return 0xfff00000
	}
	switch u32(op.id) {
	case cs.AARCH64_INS_LDP,
	     cs.AARCH64_INS_LDXP,
	     cs.AARCH64_INS_LDXR,
	     cs.AARCH64_INS_LDXRB,
	     cs.AARCH64_INS_LDXRH,
	     cs.AARCH64_INS_LDPSW,
	     cs.AARCH64_INS_LDNP,
	     cs.AARCH64_INS_LDTR,
	     cs.AARCH64_INS_LDTRB,
	     cs.AARCH64_INS_LDTRH,
	     cs.AARCH64_INS_LDTRSB,
	     cs.AARCH64_INS_LDTRSH,
	     cs.AARCH64_INS_LDTRSW,
	     cs.AARCH64_INS_LDUR,
	     cs.AARCH64_INS_LDURB,
	     cs.AARCH64_INS_LDURH,
	     cs.AARCH64_INS_LDURSB,
	     cs.AARCH64_INS_LDURSH,
	     cs.AARCH64_INS_LDURSW,
	     cs.AARCH64_INS_STP,
	     cs.AARCH64_INS_STNP,
	     cs.AARCH64_INS_STXR,
	     cs.AARCH64_INS_STXRB,
	     cs.AARCH64_INS_STXRH:
		return 0xffffffff
	case cs.AARCH64_INS_STRB,
	     cs.AARCH64_INS_STURB,
	     cs.AARCH64_INS_STURH,
	     cs.AARCH64_INS_STUR,
	     cs.AARCH64_INS_STR,
	     cs.AARCH64_INS_STTR,
	     cs.AARCH64_INS_STTRB,
	     cs.AARCH64_INS_STRH,
	     cs.AARCH64_INS_STTRH,
	     cs.AARCH64_INS_LDR,
	     cs.AARCH64_INS_LDRB,
	     cs.AARCH64_INS_LDRH,
	     cs.AARCH64_INS_LDRSB,
	     cs.AARCH64_INS_LDRSW,
	     cs.AARCH64_INS_LDRSH:
		is_literal := code & 0x38000000 == 0x18000000
		return 0xff000000 if is_literal else 0xffffffff
	case cs.AARCH64_INS_B, cs.AARCH64_INS_BL, cs.AARCH64_INS_CBZ, cs.AARCH64_INS_CBNZ:
		return 0xff00001f if op.type == OP_TYPE_CJMP else 0xfc000000
	case cs.AARCH64_INS_TBZ, cs.AARCH64_INS_TBNZ:
		return 0xfff8001f
	case cs.AARCH64_INS_ADR, cs.AARCH64_INS_ADRP:
		return 0xff00001f
	}
	return 0xfff00000
}

// Returns a mask for the code, whose bits for addresses are 0. The caller frees it.
@(private = "file")
new_mask :: proc "c" (analysis: ^Analysis, size: c.int, data: [^]u8, address: u64) -> [^]u8 {
	if data == nil {
		return nil
	}
	mask := ([^]u8)(util.malloc(uint(size)))
	if mask == nil {
		return nil
	}
	for i in 0 ..< size {
		mask[i] = 0xff
	}
	original_bits := analysis.bits
	defer analysis.bits = original_bits
	order: endian.Byte_Order = .Big if analysis.big_endian != 0 else .Little
	op: Analysis_Op
	rz_analysis_op_init(&op)
	defer rz_analysis_op_fini(&op)
	for i := c.int(0); i < size; {
		if hint := rz_analysis_hint_get(analysis, address + u64(i)); hint != nil {
			if hint.bits != 0 {
				analysis.bits = hint.bits
			}
			rz_analysis_hint_free(hint)
		}
		rz_analysis_op_fini(&op)
		rz_analysis_op_init(&op)
		length := analyze(analysis, &op, address + u64(i), data[i:], size - i, OP_MASK_BASIC)
		if length < 1 {
			break
		}
		if op.ptr != -1 || op.jump != max(u64) {
			if length > size - i {
				break
			}
			switch length {
			case 2:
				mask[i], mask[i + 1] = 0xf0, 0x00
			case 4:
				code, _ := endian.get_u32(data[i:][:4], order)
				endian.put_u32(mask[i:][:4], order, fixed_bits(&op, code, analysis.bits))
			}
		}
		i += length
	}
	return mask
}

@(private = "file")
Prelude :: struct {
	bytes, mask: string,
}

@(rodata, private = "file")
thumb_preludes := [?]Prelude{{"\x00\xb5", "\x0f\xff"}, {"\x08\xb5", "\x0f\xff"}}

@(rodata, private = "file")
arm_preludes := [?]Prelude{{"\x00\x00\x2d\xe9", "\x0f\x0f\xff\xff"}}

@(rodata, private = "file")
arm64_preludes := [?]Prelude {
	{"\x7f\x23\x03\xd5", "\xff\xff\xff\xff"}, // pacibsp
	{"\xf0\x0f\x00\xf8", "\xf0\x0f\x00\xff"},
	{"\xf0\x00\x00\xd1", "\xf0\x00\x00\xff"},
	{"\xf0\x00\x00\xa9", "\xf0\x00\x00\xff"},
	{"\x7f\x23\x03\xd5\xff", ""},
}

@(private = "file")
get_preludes :: proc "c" (analysis: ^Analysis) -> ^util.List {
	preludes: []Prelude
	switch analysis.bits {
	case 16:
		preludes = thumb_preludes[:]
	case 32:
		preludes = arm_preludes[:]
	case 64:
		preludes = arm64_preludes[:]
	case:
		return nil
	}
	list := util.rz_list_newf(auto_cast search.rz_search_keyword_free)
	for &prelude in preludes {
		keyword := search.rz_search_keyword_new(
			raw_data(prelude.bytes),
			c.int(len(prelude.bytes)),
			raw_data(prelude.mask) if len(prelude.mask) > 0 else nil,
			c.int(len(prelude.mask)),
			nil,
		)
		util.rz_list_append(list, keyword)
	}
	return list
}

// Thumb has addresses of 32 bits, too. The others use the default.
@(private = "file")
get_address_bits :: proc "c" (_: ^Analysis, bits: c.int) -> c.int {
	return 32 if bits == 16 else -1
}

@(private = "file")
init :: proc "c" (user: ^rawptr) -> c.bool {
	state := (^State)(util.calloc(1, size_of(State)))
	if state == nil {
		return false
	}
	arm_it_init(&state.it)
	user^ = state
	return true
}

@(private = "file")
fini :: proc "c" (user: rawptr) -> c.bool {
	if user == nil {
		return false
	}
	arm_it_fini(&(^State)(user).it)
	return capstone_fini(user)
}

@(private = "file")
new_il_config :: proc "c" (analysis: ^Analysis) -> ^Analysis_IL_Config {
	is_big_endian := analysis.big_endian != 0
	if analysis.bits == 64 {
		return rz_arm_cs_64_il_config(is_big_endian)
	}
	return rz_arm_cs_32_il_config(is_big_endian, arm_is_mclass(rz_analysis_get_cpu(analysis)))
}

@(export)
rz_analysis_plugin_arm_cs: Analysis_Plugin = {
	name            = "arm",
	desc            = "Capstone ARM analyzer",
	license         = "BSD",
	esil            = 1,
	arch            = "arm",
	archinfo        = get_architecture_info,
	get_reg_profile = get_register_profile,
	analysis_mask   = new_mask,
	preludes        = get_preludes,
	bits            = 16 | 32 | 64,
	address_bits    = get_address_bits,
	op              = analyze,
	il_config       = new_il_config,
	init            = init,
	fini            = fini,
}
