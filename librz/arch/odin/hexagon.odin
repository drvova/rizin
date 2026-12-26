// SPDX-FileCopyrightText: 2021 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the Qualcomm Hexagon (QDSP6).
package rz_arch

import "core:c"
import config "rz:config/odin"
import util "rz:util/odin"

@(private = "file")
MAX_INSTRUCTIONS_PER_PACKET :: 4

@(private = "file")
Token :: struct {
	type:    util.Asm_Token_Type,
	pattern: cstring,
}

// The first pattern which matches a part of the text decides about its type.
@(rodata, private = "file")
TOKENS := [?]Token {
	// Packet prefix, endloop markers
	{.Meta, "^[\\[\\?\\/\\|\\\\\\{┌│└]|(∎|[<\\}])[\\s:]endloop[01]{1,2}"},
	// Immediate prefix, closing packet bracket, .new and jump hints
	{
		.Meta,
		"\\#{1,2}|\\}$|" +
		"\\.new|:n?t|:raw|<err>|" +
		":after|:before|:single|:above|:retain|:deep|:dilate|:drop",
	},
	// Special registers
	{.Register, "\\b([A-Z]{2,}|acc|activation|weight|cvt|activation|bias|z)\\b"},
	// Registers and double registers
	{.Register, "\\b[CNPRMQVO]\\d{1,2}(:\\d{1,2})?(in)?|([A-Z]{2,}[0-9]{1})"},
	{.Number, "0x(\\d|[abcdef])+"},
	// Mnemonics with a decimal number in the name (sp1loop0, :2x)
	{.Mnemonic, "\\w+_\\w+|[a-zA-Z]+\\d+\\w*|\\d+x\\b"},
	{.Number, "\\d+"},
	{.Separator, "\\s+|[,;\\.\\(\\)\\{\\}:]"},
	// Not the packet prefix
	{.Operator, "[+*&+?=!^\\/|~\\-]{1,2}"},
	{.Operator, "\\]|\\[|<{1,2}|>{1,2}"},
	{.Mnemonic, "\\w+"},
}

@(private = "file")
new_token_patterns :: proc "c" () -> ^util.Pointer_Vector {
	patterns := util.rz_pvector_new(rz_asm_token_pattern_free)
	if patterns == nil {
		return nil
	}
	for &token in TOKENS {
		pattern := (^Asm_Token_Pattern)(util.calloc(1, size_of(Asm_Token_Pattern)))
		if pattern == nil {
			util.rz_pvector_free(patterns)
			return nil
		}
		pattern.type = token.type
		pattern.pattern = util.rz_str_dup(token.pattern)
		util.rz_vector_push(&patterns.v, &pattern)
	}
	return patterns
}

@(private = "file")
initialize :: proc "c" (user: ^rawptr) -> c.bool {
	state := hexagon_state_new()
	if state == nil {
		return false
	}
	state.immediate_hash = true
	state.immediate_sign = .Some
	state.register_alias = true
	state.token_patterns = new_token_patterns()
	rz_asm_compile_token_patterns(state.token_patterns)
	user^ = state
	return true
}

@(private = "file")
finish :: proc "c" (user: rawptr) -> c.bool {
	hexagon_state_free((^Hexagon_State)(user))
	return true
}

// Flags of the state which can be configured. The text in the cache depends on them.
@(private = "file")
get_flag :: proc "contextless" (user, value: rawptr, $OFFSET: uintptr) -> bool {
	if user == nil {
		return false
	}
	(^bool)(value)^ = (^bool)(uintptr(user) + OFFSET)^
	return true
}

@(private = "file")
set_flag :: proc "contextless" (user, value: rawptr, $OFFSET: uintptr) -> bool {
	if user == nil {
		return false
	}
	(^bool)(uintptr(user) + OFFSET)^ = (^bool)(value)^
	hexagon_state_clear((^Hexagon_State)(user))
	return true
}

@(private = "file")
get_immediate_hash :: proc "c" (user, value: rawptr) -> c.bool {
	return get_flag(user, value, offset_of(Hexagon_State, immediate_hash))
}

@(private = "file")
set_immediate_hash :: proc "c" (user, value: rawptr) -> c.bool {
	return set_flag(user, value, offset_of(Hexagon_State, immediate_hash))
}

@(private = "file")
get_sdk_syntax :: proc "c" (user, value: rawptr) -> c.bool {
	return get_flag(user, value, offset_of(Hexagon_State, sdk_syntax))
}

@(private = "file")
set_sdk_syntax :: proc "c" (user, value: rawptr) -> c.bool {
	return set_flag(user, value, offset_of(Hexagon_State, sdk_syntax))
}

@(private = "file")
get_register_alias :: proc "c" (user, value: rawptr) -> c.bool {
	return get_flag(user, value, offset_of(Hexagon_State, register_alias))
}

@(private = "file")
set_register_alias :: proc "c" (user, value: rawptr) -> c.bool {
	return set_flag(user, value, offset_of(Hexagon_State, register_alias))
}

@(private = "file")
get_immediate_sign :: proc "c" (user, value: rawptr) -> c.bool {
	if user == nil {
		return false
	}
	name: cstring
	switch (^Hexagon_State)(user).immediate_sign {
	case .None:
		name = "none"
	case .Some:
		name = "some"
	case .All:
		name = "all"
	case:
		return false
	}
	(^cstring)(value)^ = name
	return true
}

@(private = "file")
set_immediate_sign :: proc "c" (user, value: rawptr) -> c.bool {
	if user == nil || value == nil {
		return false
	}
	state := (^Hexagon_State)(user)
	switch string(cstring(value)) {
	case "all":
		state.immediate_sign = .All
	case "some":
		state.immediate_sign = .Some
	case "none":
		state.immediate_sign = .None
	case:
		return false
	}
	hexagon_state_clear(state)
	return true
}

@(private = "file")
get_config :: proc "c" (user: rawptr) -> ^config.Config {
	if !util.precondition(user != nil) {
		return nil
	}
	result := config.rz_config_new(nil)
	if result == nil {
		return nil
	}
	config.rz_config_add_bind(
		result,
		"plugins.hexagon.imm.hash",
		"Display ## before 32bit immediates and # before immidiates with other width.",
		u32(config.Type.Boolean),
		get_immediate_hash,
		set_immediate_hash,
		nil,
		user,
	)
	config.rz_config_add_bind(
		result,
		"plugins.hexagon.imm.sign",
		"all: Print all immediates with sign. some: Print only some with sign (>=-256). none: Print none with sign.",
		u32(config.Type.String),
		get_immediate_sign,
		set_immediate_sign,
		nil,
		user,
	)
	config.rz_config_add_bind(
		result,
		"plugins.hexagon.sdk",
		"Print packet syntax in objdump style.",
		u32(config.Type.Boolean),
		get_sdk_syntax,
		set_sdk_syntax,
		nil,
		user,
	)
	config.rz_config_add_bind(
		result,
		"plugins.hexagon.reg.alias",
		"Print the alias of registers (Alias from C0 = SA0).",
		u32(config.Type.Boolean),
		get_register_alias,
		set_register_alias,
		nil,
		user,
	)
	return result
}

// The state belongs to the Asm plugin. The Analysis plugin gets it with the common core.
@(private = "file")
get_state :: proc "contextless" (a: ^Asm, analysis: ^Analysis) -> ^Hexagon_State {
	if !util.precondition(a != nil && a.plugin_data != nil) {
		return nil
	}
	is_same := analysis == nil || analysis.cur == nil || (a.cur != nil && a.cur.arch == analysis.cur.arch)
	if !util.precondition(is_same) {
		return nil
	}
	state := (^Hexagon_State)(a.plugin_data)
	state.utf8_enabled = a.utf8
	return state
}

@(private = "file")
get_code :: proc "contextless" (analysis: ^Analysis, address: u64, data: []u8) -> Hexagon_Code {
	code := Hexagon_Code {
		data    = data,
		address = address,
	}
	// rz-asm has no Analysis plugin and usually no IO.
	if analysis != nil && analysis.cur != nil && analysis.iob.read_at != nil {
		code.iob = &analysis.iob
	}
	return code
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	if !util.precondition(a != nil && op != nil) || length < HEXAGON_INSTRUCTION_SIZE {
		return -1
	}
	core := (^Core)(a.core)
	analysis := core.analysis if core != nil else nil
	state := get_state(a, analysis)
	if state == nil {
		return -1
	}
	code := get_code(analysis, u64(u32(a.pc)), data[:length])
	container := hexagon_decode(state, &code)
	if container != nil {
		rz_asm_token_string_free(op.asm_toks)
		op.size = container.asm_op.size
		util.rz_strbuf_set(&op.buf_asm, cstring(raw_data(&container.text)))
		op.asm_toks = rz_asm_tokenize_asm_regex(&op.buf_asm, state.token_patterns)
		if op.asm_toks != nil {
			op.asm_toks.op_type = container.analysis_op.type
		}
	}
	return op.size
}

@(private = "file")
analyze :: proc "c" (
	analysis: ^Analysis,
	op: ^Analysis_Op,
	address: u64,
	data: [^]u8,
	length: c.int,
	mask: u32,
) -> c.int {
	if !util.precondition(analysis != nil && op != nil) || length < HEXAGON_INSTRUCTION_SIZE {
		return -1
	}
	core := (^Core)(analysis.core)
	if !util.precondition(core != nil) {
		return -1
	}
	state := get_state(core.rasm, analysis)
	if state == nil {
		return -1
	}
	code := get_code(analysis, address, data[:length])
	if container := hexagon_decode(state, &code); container != nil {
		op^ = container.analysis_op
	}
	is_valid := false
	if packet := hex_get_pkt(state, u32(address)); packet != nil {
		is_valid = packet.is_valid
		if mask & OP_MASK_INSN_PKT != 0 {
			op.size = c.int(packet.containers.length) * HEXAGON_INSTRUCTION_SIZE
		}
	}
	if mask & OP_MASK_IL != 0 {
		op.il_op = hex_get_il_op(u32(address), is_valid, state)
	}
	return op.size
}

@(private = "file")
get_il_config :: proc "c" (analysis: ^Analysis) -> ^Analysis_IL_Config {
	if !util.precondition(analysis != nil) {
		return nil
	}
	core := (^Core)(analysis.core)
	a := core.rasm if core != nil else nil
	state := (^Hexagon_State)(a.plugin_data) if a != nil else nil
	if !util.precondition(state != nil) {
		return nil
	}
	state.just_init = true
	return rz_analysis_il_config_new(32, analysis.big_endian != 0, 32)
}

@(private = "file")
get_architecture_info :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Min_Op_Size, .Text_Align, .Data_Align:
		return HEXAGON_INSTRUCTION_SIZE
	case .Max_Op_Size:
		return HEXAGON_INSTRUCTION_SIZE * MAX_INSTRUCTIONS_PER_PACKET
	case .Can_Use_Pointers:
		return 1
	}
	return -1
}

@(export)
rz_asm_plugin_hexagon: Asm_Plugin = {
	name        = "hexagon",
	arch        = "hexagon",
	author      = "Rot127",
	license     = "LGPL3",
	cpus        = "v81llvm",
	features    = "HVX,HMX",
	bits        = 32,
	desc        = "Qualcomm Hexagon (QDSP6) V6",
	init        = initialize,
	fini        = finish,
	disassemble = disassemble,
	get_config  = get_config,
}

@(export)
rz_analysis_plugin_hexagon: Analysis_Plugin = {
	name            = "hexagon",
	desc            = "Qualcomm Hexagon (QDSP6) V6",
	license         = "LGPL3",
	arch            = "hexagon",
	bits            = 32,
	op              = analyze,
	archinfo        = get_architecture_info,
	get_reg_profile = hexagon_register_profile,
	il_config       = get_il_config,
}
