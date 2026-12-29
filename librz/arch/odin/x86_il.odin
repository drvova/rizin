// SPDX-FileCopyrightText: 2023 Dhruv Maroo <dhruvmaru007@gmail.com>
// SPDX-FileCopyrightText: 2024-2025 tushar3q34 <tushar3q34@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of x86: the configuration and the choice of the lifter for an
// instruction. See x86_il_operands.odin, x86_il_flags.odin and x86_il_float.odin
// for the parts which the lifters have in common.
package rz_arch

import "core:c"
import il "rz:il/odin"
import util "rz:util/odin"
import zydis "rz:arch/odin/zydis"

@(private = "file")
Lifter :: proc "contextless" (^X86_Il_Lift) -> ^il.Effect

// The instructions without a lifter are not implemented.
@(rodata, private = "file")
LIFTERS := [zydis.ZYDIS_MNEMONIC_MAX_VALUE + 1]Lifter {
	zydis.ZYDIS_MNEMONIC_INVALID   = x86_il_invalid,
	zydis.ZYDIS_MNEMONIC_AAA       = x86_il_ascii_adjust,
	zydis.ZYDIS_MNEMONIC_AAD       = x86_il_adjust_before_division,
	zydis.ZYDIS_MNEMONIC_AAM       = x86_il_adjust_after_multiply,
	zydis.ZYDIS_MNEMONIC_AAS       = x86_il_ascii_adjust,
	zydis.ZYDIS_MNEMONIC_ADC       = x86_il_add_with_carry,
	zydis.ZYDIS_MNEMONIC_ADD       = x86_il_add,
	zydis.ZYDIS_MNEMONIC_AND       = x86_il_logic,
	zydis.ZYDIS_MNEMONIC_BSF       = x86_il_scan_forward,
	zydis.ZYDIS_MNEMONIC_CALL      = x86_il_call,
	zydis.ZYDIS_MNEMONIC_CBW       = x86_il_convert_byte,
	zydis.ZYDIS_MNEMONIC_CLC       = x86_il_change_flag,
	zydis.ZYDIS_MNEMONIC_CLD       = x86_il_change_flag,
	zydis.ZYDIS_MNEMONIC_CLI       = x86_il_change_flag,
	zydis.ZYDIS_MNEMONIC_CMC       = x86_il_change_flag,
	zydis.ZYDIS_MNEMONIC_CMP       = x86_il_compare,
	zydis.ZYDIS_MNEMONIC_CMOVNBE   = x86_il_move_conditional,
	zydis.ZYDIS_MNEMONIC_CMOVNB    = x86_il_move_conditional,
	zydis.ZYDIS_MNEMONIC_CMOVB     = x86_il_move_conditional,
	zydis.ZYDIS_MNEMONIC_CMOVBE    = x86_il_move_conditional,
	zydis.ZYDIS_MNEMONIC_CMOVZ     = x86_il_move_conditional,
	zydis.ZYDIS_MNEMONIC_CMOVNLE   = x86_il_move_conditional,
	zydis.ZYDIS_MNEMONIC_CMOVNL    = x86_il_move_conditional,
	zydis.ZYDIS_MNEMONIC_CMOVL     = x86_il_move_conditional,
	zydis.ZYDIS_MNEMONIC_CMOVLE    = x86_il_move_conditional,
	zydis.ZYDIS_MNEMONIC_CMOVNZ    = x86_il_move_conditional,
	zydis.ZYDIS_MNEMONIC_CMOVNO    = x86_il_move_conditional,
	zydis.ZYDIS_MNEMONIC_CMOVNP    = x86_il_move_conditional,
	zydis.ZYDIS_MNEMONIC_CMOVNS    = x86_il_move_conditional,
	zydis.ZYDIS_MNEMONIC_CMOVO     = x86_il_move_conditional,
	zydis.ZYDIS_MNEMONIC_CMOVP     = x86_il_move_conditional,
	zydis.ZYDIS_MNEMONIC_CMOVS     = x86_il_move_conditional,
	zydis.ZYDIS_MNEMONIC_CMPSB     = x86_il_compare_strings,
	zydis.ZYDIS_MNEMONIC_CMPSW     = x86_il_compare_strings,
	zydis.ZYDIS_MNEMONIC_CMPSD     = x86_il_compare_strings,
	zydis.ZYDIS_MNEMONIC_CMPSQ     = x86_il_compare_strings,
	zydis.ZYDIS_MNEMONIC_DAA       = x86_il_decimal_adjust,
	zydis.ZYDIS_MNEMONIC_DAS       = x86_il_decimal_adjust,
	zydis.ZYDIS_MNEMONIC_DEC       = x86_il_decrement,
	zydis.ZYDIS_MNEMONIC_DIV       = x86_il_divide,
	zydis.ZYDIS_MNEMONIC_HLT       = x86_il_halt,
	zydis.ZYDIS_MNEMONIC_IDIV      = x86_il_divide,
	zydis.ZYDIS_MNEMONIC_IMUL      = x86_il_multiply_signed,
	zydis.ZYDIS_MNEMONIC_IN        = x86_il_access_port,
	zydis.ZYDIS_MNEMONIC_INC       = x86_il_increment,
	zydis.ZYDIS_MNEMONIC_INT       = x86_il_interrupt,
	zydis.ZYDIS_MNEMONIC_INTO      = x86_il_interrupt_on_overflow,
	zydis.ZYDIS_MNEMONIC_JNBE      = x86_il_jump_conditional,
	zydis.ZYDIS_MNEMONIC_JNB       = x86_il_jump_conditional,
	zydis.ZYDIS_MNEMONIC_JB        = x86_il_jump_conditional,
	zydis.ZYDIS_MNEMONIC_JBE       = x86_il_jump_conditional,
	zydis.ZYDIS_MNEMONIC_JCXZ      = x86_il_jump_conditional,
	zydis.ZYDIS_MNEMONIC_JECXZ     = x86_il_jump_conditional,
	zydis.ZYDIS_MNEMONIC_JRCXZ     = x86_il_jump_conditional,
	zydis.ZYDIS_MNEMONIC_JZ        = x86_il_jump_conditional,
	zydis.ZYDIS_MNEMONIC_JNLE      = x86_il_jump_conditional,
	zydis.ZYDIS_MNEMONIC_JNL       = x86_il_jump_conditional,
	zydis.ZYDIS_MNEMONIC_JL        = x86_il_jump_conditional,
	zydis.ZYDIS_MNEMONIC_JLE       = x86_il_jump_conditional,
	zydis.ZYDIS_MNEMONIC_JNZ       = x86_il_jump_conditional,
	zydis.ZYDIS_MNEMONIC_JNO       = x86_il_jump_conditional,
	zydis.ZYDIS_MNEMONIC_JNP       = x86_il_jump_conditional,
	zydis.ZYDIS_MNEMONIC_JNS       = x86_il_jump_conditional,
	zydis.ZYDIS_MNEMONIC_JO        = x86_il_jump_conditional,
	zydis.ZYDIS_MNEMONIC_JP        = x86_il_jump_conditional,
	zydis.ZYDIS_MNEMONIC_JS        = x86_il_jump_conditional,
	zydis.ZYDIS_MNEMONIC_JMP       = x86_il_jump,
	zydis.ZYDIS_MNEMONIC_LAHF      = x86_il_load_flags,
	zydis.ZYDIS_MNEMONIC_LDS       = x86_il_load_far_pointer,
	zydis.ZYDIS_MNEMONIC_LEA       = x86_il_load_address,
	zydis.ZYDIS_MNEMONIC_LES       = x86_il_load_far_pointer,
	zydis.ZYDIS_MNEMONIC_LODSB     = x86_il_move_string,
	zydis.ZYDIS_MNEMONIC_LODSW     = x86_il_move_string,
	zydis.ZYDIS_MNEMONIC_LODSD     = x86_il_move_string,
	zydis.ZYDIS_MNEMONIC_LODSQ     = x86_il_move_string,
	zydis.ZYDIS_MNEMONIC_LOOP      = x86_il_loop,
	zydis.ZYDIS_MNEMONIC_LOOPE     = x86_il_loop,
	zydis.ZYDIS_MNEMONIC_LOOPNE    = x86_il_loop,
	zydis.ZYDIS_MNEMONIC_MOV       = x86_il_move,
	zydis.ZYDIS_MNEMONIC_MOVSB     = x86_il_move_string,
	zydis.ZYDIS_MNEMONIC_MOVSW     = x86_il_move_string,
	zydis.ZYDIS_MNEMONIC_MOVSD     = x86_il_move_string,
	zydis.ZYDIS_MNEMONIC_MOVSQ     = x86_il_move_string,
	zydis.ZYDIS_MNEMONIC_MOVSX     = x86_il_move_sign_extended,
	zydis.ZYDIS_MNEMONIC_MOVSXD    = x86_il_move_sign_extended,
	zydis.ZYDIS_MNEMONIC_MOVZX     = x86_il_move_zero_extended,
	zydis.ZYDIS_MNEMONIC_MUL       = x86_il_multiply,
	zydis.ZYDIS_MNEMONIC_NEG       = x86_il_negate,
	zydis.ZYDIS_MNEMONIC_NOP       = x86_il_nop,
	zydis.ZYDIS_MNEMONIC_NOT       = x86_il_not,
	zydis.ZYDIS_MNEMONIC_OR        = x86_il_logic,
	zydis.ZYDIS_MNEMONIC_OUT       = x86_il_access_port,
	zydis.ZYDIS_MNEMONIC_POP       = x86_il_pop,
	zydis.ZYDIS_MNEMONIC_POPA      = x86_il_pop_all,
	zydis.ZYDIS_MNEMONIC_POPAD     = x86_il_pop_all,
	zydis.ZYDIS_MNEMONIC_POPF      = x86_il_pop_flags,
	zydis.ZYDIS_MNEMONIC_POPFD     = x86_il_pop_flags,
	zydis.ZYDIS_MNEMONIC_POPFQ     = x86_il_pop_flags,
	zydis.ZYDIS_MNEMONIC_PUSH      = x86_il_push,
	zydis.ZYDIS_MNEMONIC_PUSHF     = x86_il_push_flags,
	zydis.ZYDIS_MNEMONIC_PUSHFD    = x86_il_push_flags,
	zydis.ZYDIS_MNEMONIC_PUSHFQ    = x86_il_push_flags,
	zydis.ZYDIS_MNEMONIC_PUSHA     = x86_il_push_all,
	zydis.ZYDIS_MNEMONIC_PUSHAD    = x86_il_push_all,
	zydis.ZYDIS_MNEMONIC_RCL       = x86_il_rotate,
	zydis.ZYDIS_MNEMONIC_RCR       = x86_il_rotate,
	zydis.ZYDIS_MNEMONIC_ROL       = x86_il_rotate,
	zydis.ZYDIS_MNEMONIC_ROR       = x86_il_rotate,
	zydis.ZYDIS_MNEMONIC_RET       = x86_il_return,
	zydis.ZYDIS_MNEMONIC_IRET      = x86_il_return_from_interrupt,
	zydis.ZYDIS_MNEMONIC_IRETD     = x86_il_return_from_interrupt,
	zydis.ZYDIS_MNEMONIC_IRETQ     = x86_il_return_from_interrupt,
	zydis.ZYDIS_MNEMONIC_SAHF      = x86_il_store_flags,
	zydis.ZYDIS_MNEMONIC_SAR       = x86_il_shift,
	zydis.ZYDIS_MNEMONIC_SHL       = x86_il_shift,
	zydis.ZYDIS_MNEMONIC_SHR       = x86_il_shift,
	zydis.ZYDIS_MNEMONIC_SBB       = x86_il_add_with_carry,
	zydis.ZYDIS_MNEMONIC_SCASB     = x86_il_scan_string,
	zydis.ZYDIS_MNEMONIC_SCASW     = x86_il_scan_string,
	zydis.ZYDIS_MNEMONIC_SCASD     = x86_il_scan_string,
	zydis.ZYDIS_MNEMONIC_SCASQ     = x86_il_scan_string,
	zydis.ZYDIS_MNEMONIC_STAC      = x86_il_change_flag,
	zydis.ZYDIS_MNEMONIC_STC       = x86_il_change_flag,
	zydis.ZYDIS_MNEMONIC_STD       = x86_il_change_flag,
	zydis.ZYDIS_MNEMONIC_STI       = x86_il_change_flag,
	zydis.ZYDIS_MNEMONIC_STOSB     = x86_il_move_string,
	zydis.ZYDIS_MNEMONIC_STOSD     = x86_il_move_string,
	zydis.ZYDIS_MNEMONIC_STOSQ     = x86_il_move_string,
	zydis.ZYDIS_MNEMONIC_STOSW     = x86_il_move_string,
	zydis.ZYDIS_MNEMONIC_SUB       = x86_il_add,
	zydis.ZYDIS_MNEMONIC_TEST      = x86_il_test,
	zydis.ZYDIS_MNEMONIC_FWAIT     = x86_il_nop,
	zydis.ZYDIS_MNEMONIC_XCHG      = x86_il_exchange,
	zydis.ZYDIS_MNEMONIC_XLAT      = x86_il_translate_byte,
	zydis.ZYDIS_MNEMONIC_XOR       = x86_il_logic,
	zydis.ZYDIS_MNEMONIC_BOUND     = x86_il_check_bounds,
	zydis.ZYDIS_MNEMONIC_ENTER     = x86_il_enter,
	zydis.ZYDIS_MNEMONIC_LEAVE     = x86_il_leave,
	zydis.ZYDIS_MNEMONIC_FNINIT    = x86_il_fpu_reset,
	zydis.ZYDIS_MNEMONIC_FLDCW     = x86_il_fpu_load_control,
	zydis.ZYDIS_MNEMONIC_FNSTCW    = x86_il_fpu_store_control,
	zydis.ZYDIS_MNEMONIC_FNSTSW    = x86_il_fpu_store_status,
	zydis.ZYDIS_MNEMONIC_FNCLEX    = x86_il_fpu_clear_exceptions,
	zydis.ZYDIS_MNEMONIC_FLD       = x86_il_fpu_load,
	zydis.ZYDIS_MNEMONIC_FST       = x86_il_fpu_store,
	zydis.ZYDIS_MNEMONIC_FSTP      = x86_il_fpu_store_and_pop,
	zydis.ZYDIS_MNEMONIC_FLD1      = x86_il_fpu_load_one,
	zydis.ZYDIS_MNEMONIC_FLDZ      = x86_il_fpu_load_zero,
	zydis.ZYDIS_MNEMONIC_FLDL2T    = x86_il_fpu_load_constant,
	zydis.ZYDIS_MNEMONIC_FLDL2E    = x86_il_fpu_load_constant,
	zydis.ZYDIS_MNEMONIC_FLDPI     = x86_il_fpu_load_constant,
	zydis.ZYDIS_MNEMONIC_FLDLG2    = x86_il_fpu_load_constant,
	zydis.ZYDIS_MNEMONIC_FLDLN2    = x86_il_fpu_load_constant,
	zydis.ZYDIS_MNEMONIC_FXCH      = x86_il_fpu_exchange,
	zydis.ZYDIS_MNEMONIC_FILD      = x86_il_fpu_load_integer,
	zydis.ZYDIS_MNEMONIC_FIST      = x86_il_fpu_store_integer,
	zydis.ZYDIS_MNEMONIC_FISTP     = x86_il_fpu_store_integer_and_pop,
	zydis.ZYDIS_MNEMONIC_FBLD      = x86_il_fpu_load_decimal,
	zydis.ZYDIS_MNEMONIC_FBSTP     = x86_il_fpu_store_decimal,
	zydis.ZYDIS_MNEMONIC_FABS      = x86_il_fpu_absolute,
	zydis.ZYDIS_MNEMONIC_FADD      = x86_il_fpu_arithmetic,
	zydis.ZYDIS_MNEMONIC_FADDP     = x86_il_fpu_arithmetic_and_pop,
	zydis.ZYDIS_MNEMONIC_FIADD     = x86_il_fpu_integer_arithmetic,
	zydis.ZYDIS_MNEMONIC_FMUL      = x86_il_fpu_arithmetic,
	zydis.ZYDIS_MNEMONIC_FMULP     = x86_il_fpu_arithmetic_and_pop,
	zydis.ZYDIS_MNEMONIC_FIMUL     = x86_il_fpu_integer_arithmetic,
	zydis.ZYDIS_MNEMONIC_FSUB      = x86_il_fpu_arithmetic,
	zydis.ZYDIS_MNEMONIC_FSUBP     = x86_il_fpu_arithmetic_and_pop,
	zydis.ZYDIS_MNEMONIC_FISUB     = x86_il_fpu_integer_arithmetic,
	zydis.ZYDIS_MNEMONIC_FSUBR     = x86_il_fpu_arithmetic,
	zydis.ZYDIS_MNEMONIC_FSUBRP    = x86_il_fpu_arithmetic_and_pop,
	zydis.ZYDIS_MNEMONIC_FISUBR    = x86_il_fpu_integer_arithmetic,
	zydis.ZYDIS_MNEMONIC_FDIV      = x86_il_fpu_arithmetic,
	zydis.ZYDIS_MNEMONIC_FDIVP     = x86_il_fpu_arithmetic_and_pop,
	zydis.ZYDIS_MNEMONIC_FIDIV     = x86_il_fpu_integer_arithmetic,
	zydis.ZYDIS_MNEMONIC_FDIVR     = x86_il_fpu_arithmetic,
	zydis.ZYDIS_MNEMONIC_FDIVRP    = x86_il_fpu_arithmetic_and_pop,
	zydis.ZYDIS_MNEMONIC_FIDIVR    = x86_il_fpu_integer_arithmetic,
	zydis.ZYDIS_MNEMONIC_FCOM      = x86_il_fpu_compare,
	zydis.ZYDIS_MNEMONIC_FCOMP     = x86_il_fpu_compare,
	zydis.ZYDIS_MNEMONIC_FICOM     = x86_il_fpu_compare_integer,
	zydis.ZYDIS_MNEMONIC_FCOMPP    = x86_il_fpu_compare,
	zydis.ZYDIS_MNEMONIC_FICOMP    = x86_il_fpu_compare_integer,
	zydis.ZYDIS_MNEMONIC_FCOMI     = x86_il_fpu_compare_to_flags,
	zydis.ZYDIS_MNEMONIC_FUCOM     = x86_il_fpu_compare,
	zydis.ZYDIS_MNEMONIC_FUCOMP    = x86_il_fpu_compare,
	zydis.ZYDIS_MNEMONIC_FUCOMPP   = x86_il_fpu_compare,
	zydis.ZYDIS_MNEMONIC_FUCOMI    = x86_il_fpu_compare_to_flags,
	zydis.ZYDIS_MNEMONIC_FCHS      = x86_il_fpu_negate,
	zydis.ZYDIS_MNEMONIC_FTST      = x86_il_fpu_compare_with_zero,
	zydis.ZYDIS_MNEMONIC_FRNDINT   = x86_il_fpu_round,
	zydis.ZYDIS_MNEMONIC_FSQRT     = x86_il_fpu_square_root,
	zydis.ZYDIS_MNEMONIC_FNOP      = x86_il_nop,
	zydis.ZYDIS_MNEMONIC_FISTTP    = x86_il_fpu_store_integer_and_pop,
	zydis.ZYDIS_MNEMONIC_MOVAPS    = x86_il_move_vector,
	zydis.ZYDIS_MNEMONIC_MOVUPS    = x86_il_move_vector,
	zydis.ZYDIS_MNEMONIC_MOVAPD    = x86_il_move_vector,
	zydis.ZYDIS_MNEMONIC_MOVUPD    = x86_il_move_vector,
	zydis.ZYDIS_MNEMONIC_MOVDQA    = x86_il_move_vector,
	zydis.ZYDIS_MNEMONIC_MOVDQU    = x86_il_move_vector,
	zydis.ZYDIS_MNEMONIC_MOVSS     = x86_il_move_scalar,
	zydis.ZYDIS_MNEMONIC_MOVD      = x86_il_move_integer,
	zydis.ZYDIS_MNEMONIC_MOVQ      = x86_il_move_integer,
	zydis.ZYDIS_MNEMONIC_ADDSD     = x86_il_scalar_arithmetic,
	zydis.ZYDIS_MNEMONIC_ADDSS     = x86_il_scalar_arithmetic,
	zydis.ZYDIS_MNEMONIC_SUBSD     = x86_il_scalar_arithmetic,
	zydis.ZYDIS_MNEMONIC_SUBSS     = x86_il_scalar_arithmetic,
	zydis.ZYDIS_MNEMONIC_MULSD     = x86_il_scalar_arithmetic,
	zydis.ZYDIS_MNEMONIC_MULSS     = x86_il_scalar_arithmetic,
	zydis.ZYDIS_MNEMONIC_DIVSD     = x86_il_scalar_arithmetic,
	zydis.ZYDIS_MNEMONIC_DIVSS     = x86_il_scalar_arithmetic,
	zydis.ZYDIS_MNEMONIC_CVTSI2SD  = x86_il_scalar_from_integer,
	zydis.ZYDIS_MNEMONIC_CVTSI2SS  = x86_il_scalar_from_integer,
	zydis.ZYDIS_MNEMONIC_CVTSD2SI  = x86_il_scalar_to_integer,
	zydis.ZYDIS_MNEMONIC_CVTSS2SI  = x86_il_scalar_to_integer,
	zydis.ZYDIS_MNEMONIC_CVTTSD2SI = x86_il_scalar_to_integer,
	zydis.ZYDIS_MNEMONIC_CVTTSS2SI = x86_il_scalar_to_integer,
	zydis.ZYDIS_MNEMONIC_CVTSD2SS  = x86_il_scalar_convert,
	zydis.ZYDIS_MNEMONIC_CVTSS2SD  = x86_il_scalar_convert,
}

// The registers which are bound to variables of the IL.
@(private = "file")
Register_List :: struct($Count: int) {
	names: [Count]cstring,
	// Stays nil
	end:   cstring,
}

@(rodata, private = "file")
REGISTERS_16 := Register_List(22) {
	names = {
		"cs", "ss", "ds", "es",
		"cf", "pf", "af", "zf", "sf", "tf", "if", "df", "of", "nt",
		"ax", "bx", "cx", "dx", "sp", "bp", "si", "di",
	},
}

@(rodata, private = "file")
REGISTERS_32 := Register_List(65) {
	names = {
		"cs", "ss", "ds", "es",
		"cf", "pf", "af", "zf", "sf", "tf", "if", "df", "of", "nt",
		"eax", "ebx", "ecx", "edx", "esp", "ebp", "esi", "edi",
		"rf", "vm", "ac",
		"fs", "gs",
		"cr0", "cr1", "cr2", "cr3", "cr4", "cr5", "cr6", "cr7",
		"dr0", "dr1", "dr2", "dr3", "dr4", "dr5", "dr6", "dr7",
		"cwd", "swd", "ftw", "fop", "frip", "frdp",
		"st0", "st1", "st2", "st3", "st4", "st5", "st6", "st7",
		"xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
	},
}

@(rodata, private = "file")
REGISTERS_64 := Register_List(83) {
	names = {
		"cs", "ss", "ds", "es",
		"cf", "pf", "af", "zf", "sf", "tf", "if", "df", "of", "nt",
		"rax", "rbx", "rcx", "rdx", "rsp", "rbp", "rsi", "rdi",
		"r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
		"rf", "vm", "ac",
		"fs", "gs", "fs_base", "gs_base",
		"cr0", "cr1", "cr2", "cr3", "cr4", "cr5", "cr6", "cr7",
		"dr0", "dr1", "dr2", "dr3", "dr4", "dr5", "dr6", "dr7",
		"cwd", "swd", "ftw", "fop", "frip", "frdp",
		"st0", "st1", "st2", "st3", "st4", "st5", "st6", "st7",
		"xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
		"xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
	},
}

// Whether the IL has a register, see the lists above.
@(private = "file")
has_register :: proc "contextless" (register: zydis.ZydisRegister, bits: u32) -> bool {
	switch zydis.ZydisRegisterGetClass(register) {
	case zydis.ZYDIS_REGCLASS_GPR32, zydis.ZYDIS_REGCLASS_X87:
		return bits != 16
	case zydis.ZYDIS_REGCLASS_SEGMENT:
		return bits != 16 || (register != zydis.ZYDIS_REGISTER_FS && register != zydis.ZYDIS_REGISTER_GS)
	case zydis.ZYDIS_REGCLASS_XMM:
		return bits != 16 && zydis.ZydisRegisterGetId(register) < (16 if bits == 64 else 8)
	case zydis.ZYDIS_REGCLASS_CONTROL, zydis.ZYDIS_REGCLASS_DEBUG:
		return bits != 16 && zydis.ZydisRegisterGetId(register) < 8
	case zydis.ZYDIS_REGCLASS_MMX:
		return false
	}
	return true
}

// Whether an instruction only uses registers that exist in the IL. The real mode
// profile has the registers of a CPU with 16 bits and no FPU, but the
// instructions can use the ones of later CPUs.
@(private = "file")
has_registers :: proc "contextless" (lift: ^X86_Il_Lift) -> bool {
	if lift.bits == 16 {
		if lift.mnemonic == zydis.ZYDIS_MNEMONIC_STAC {
			return false
		}
		is_fpu := lift.structure.meta.category == zydis.ZYDIS_CATEGORY_X87_ALU
		if is_fpu && lift.mnemonic != zydis.ZYDIS_MNEMONIC_FWAIT && lift.mnemonic != zydis.ZYDIS_MNEMONIC_FNOP {
			return false
		}
	}
	for &operand in lift.operands[:lift.structure.operand_count] {
		switch operand.type {
		case zydis.ZYDIS_OPERAND_TYPE_REGISTER:
			if !has_register(operand.reg.value, lift.bits) {
				return false
			}
		case zydis.ZYDIS_OPERAND_TYPE_MEMORY:
			memory := &operand.mem
			for register in ([?]zydis.ZydisRegister{memory.segment, memory.base, memory.index}) {
				if !has_register(register, lift.bits) {
					return false
				}
			}
		}
	}
	return true
}

// Lift an instruction to `op.il_op`. `pc` is the address of the next
// instruction.
rz_x86_il_opcode :: proc "c" (
	analysis: ^Analysis,
	op: ^Analysis_Op,
	pc: u64,
	instruction: ^X86_Il_Instruction,
) -> c.bool {
	if !util.precondition(analysis != nil && op != nil && instruction != nil && instruction.size > 0) {
		return false
	}
	if int(instruction.mnemonic) >= len(LIFTERS) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "RzIL: x86: Invalid instruction type %d\n", instruction.mnemonic)
		return false
	}
	lift := X86_Il_Lift {
		instruction = instruction,
		pc          = pc,
		bits        = u32(analysis.bits),
	}
	lifter := LIFTERS[instruction.mnemonic]
	if lifter == nil || !has_registers(&lift) {
		lifter = x86_il_unimplemented
	}
	effect := lifter(&lift)
	if lift.uses_rounding_mode {
		effect = il_seq(x86_il_set_rounding_mode(), effect)
	}
	op.il_op = effect
	return true
}

// The interrupts, HLT and the ports have no effect in the IL.
@(private = "file")
ignore :: proc "c" (vm: ^il.Vm, op: ^il.Effect) {
}

rz_x86_il_config :: proc "c" (analysis: ^Analysis) -> ^Analysis_IL_Config {
	if !util.precondition(analysis != nil) {
		return nil
	}
	bits := u32(analysis.bits)
	config := rz_analysis_il_config_new(bits, analysis.big_endian != 0, bits)
	if config == nil {
		return nil
	}
	switch bits {
	case 16:
		config.reg_bindings = raw_data(REGISTERS_16.names[:])
	case 32:
		config.reg_bindings = raw_data(REGISTERS_32.names[:])
	case 64:
		config.reg_bindings = raw_data(REGISTERS_64.names[:])
	case:
		util.warn_if_reached()
	}
	for name in ([?]cstring{"int", "halt", "port"}) {
		label := il.rz_il_effect_label_new(name, .Syscall)
		if label != nil {
			label.target.hook = rawptr(ignore)
			rz_analysis_il_config_add_label(config, label)
		}
	}
	return config
}
