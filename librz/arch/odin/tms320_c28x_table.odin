// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The opcodes and mnemonics of the TMS320C28x.
//
// An opcode is one or two words of 16 bits, packed into a u32 with the first
// word on top, so one pair of mask and match constrains both.
package rz_arch

// What a row reads from the packed opcode for an operand.
C28x_Field_Kind :: enum u8 {
	Register, // parameter names the register for the value 0 of the field
	Register_Low, // the same for the low half of a VCU register
	Register_High, // the same for its high half
	Vcu_Split, // VR0 to VR7: the low bits at low, the other ones at the parameter
	Ax, // AL or AH; the parameter 1 selects .LSB, 2 .MSB
	Arp, // number of an auxiliary register that ARP takes
	Location, // loc16, or loc32 if the parameter is 1
	Indirect, // the addressing mode in the parameter; XARn is low itself if width is 0
	Unsigned,
	Signed,
	Split_Unsigned, // 16 bits: the low ones at low, the other ones at the parameter
	Constant, // the parameter itself
	Decimal,
	Decimal_Suffix, // joined to the operand before it by ":"
	Shift, // plus the parameter
	Constant_Shift,
	Vcu_Shift_Left,
	Vcu_Shift_Right,
	Product_Shift, // the shift of SPM
	Condition, // the parameter if width is 0
	Relative, // words from the address of the instruction
	Program_Address, // the parameter is the page of 64K words
	Program_Data, // the same, read as data
	Program_Data_Paged, // the same, through the page pointer
	Data_Address,
	Port,
	Mode_Bits,
	Interrupt,
	Fpu_Condition,
	Fpu_Flags,
	Fpu_Flag_Values, // the values at low, which flags have one at the parameter
	Float_Zero,
	Parallel, // the second half begins; the parameter is its C28x_Instruction_Id
	Vsm_Pair,
}

C28x_Field :: struct {
	kind:      C28x_Field_Kind,
	low:       u8,
	width:     u8,
	parameter: u16,
}

C28x_Row :: struct {
	mask:       u32,
	match:      u32,
	id:         C28x_Instruction_Id,
	type:       u32,
	size:       u8,
	repeatable: bool,
	// the number of fields
	count:      u8,
	operands:   [C28X_MAX_OPERANDS]C28x_Field,
}

@(private = "file")
ARPN_16 :: C28x_Field{.Arp, 16, 3, 0}
@(private = "file")
AX_16 :: C28x_Field{.Ax, 16, 1, 0}
@(private = "file")
AX_20 :: C28x_Field{.Ax, 20, 1, 0}
@(private = "file")
AX_24 :: C28x_Field{.Ax, 24, 1, 0}
@(private = "file")
AX_LSB_24 :: C28x_Field{.Ax, 24, 1, 1}
@(private = "file")
AX_MSB_24 :: C28x_Field{.Ax, 24, 1, 2}
@(private = "file")
COND_16 :: C28x_Field{.Condition, 16, 4, 0}
@(private = "file")
COND_24 :: C28x_Field{.Condition, 24, 4, 0}
@(private = "file")
COND_8 :: C28x_Field{.Condition, 8, 4, 0}
@(private = "file")
COND_EQ :: C28x_Field{.Condition, 0, 0, 1}
@(private = "file")
COND_NEQ :: C28x_Field{.Condition, 0, 0, 0}
@(private = "file")
COND_NTC :: C28x_Field{.Condition, 0, 0, 12}
@(private = "file")
COND_TC :: C28x_Field{.Condition, 0, 0, 13}
@(private = "file")
IS_0 :: C28x_Field{.Constant, 0, 0, 0}
@(private = "file")
IS_1 :: C28x_Field{.Constant, 0, 0, 1}
@(private = "file")
IS_11 :: C28x_Field{.Constant, 0, 0, 11}
@(private = "file")
IS_13 :: C28x_Field{.Constant, 0, 0, 13}
@(private = "file")
IS_15 :: C28x_Field{.Constant, 0, 0, 15}
@(private = "file")
IS_17 :: C28x_Field{.Constant, 0, 0, 17}
@(private = "file")
IS_19 :: C28x_Field{.Constant, 0, 0, 19}
@(private = "file")
IS_2 :: C28x_Field{.Constant, 0, 0, 2}
@(private = "file")
IS_21 :: C28x_Field{.Constant, 0, 0, 21}
@(private = "file")
IS_23 :: C28x_Field{.Constant, 0, 0, 23}
@(private = "file")
IS_25 :: C28x_Field{.Constant, 0, 0, 25}
@(private = "file")
IS_27 :: C28x_Field{.Constant, 0, 0, 27}
@(private = "file")
IS_29 :: C28x_Field{.Constant, 0, 0, 29}
@(private = "file")
IS_3 :: C28x_Field{.Constant, 0, 0, 3}
@(private = "file")
IS_5 :: C28x_Field{.Constant, 0, 0, 5}
@(private = "file")
IS_7 :: C28x_Field{.Constant, 0, 0, 7}
@(private = "file")
IS_9 :: C28x_Field{.Constant, 0, 0, 9}
@(private = "file")
SHIFT_BY_0 :: C28x_Field{.Constant_Shift, 0, 0, 0}
@(private = "file")
SHIFT_BY_1 :: C28x_Field{.Constant_Shift, 0, 0, 1}
@(private = "file")
SHIFT_BY_16 :: C28x_Field{.Constant_Shift, 0, 0, 16}
@(private = "file")
DMA :: C28x_Field{.Data_Address, 0, 16, 0}
@(private = "file")
DEC5_0 :: C28x_Field{.Decimal, 0, 5, 0}
@(private = "file")
COLON3_8 :: C28x_Field{.Decimal_Suffix, 8, 3, 0}
@(private = "file")
FLOAT_ZERO :: C28x_Field{.Float_Zero, 0, 0, 0}
@(private = "file")
FPU_COND :: C28x_Field{.Fpu_Condition, 16, 4, 0}
@(private = "file")
STF_VALUES :: C28x_Field{.Fpu_Flag_Values, 0, 11, 11}
@(private = "file")
STF_TO_ST0 :: C28x_Field{.Fpu_Flags, 16, 8, 0}
@(private = "file")
AT_ARP :: C28x_Field{.Indirect, 0, 0, u16(C28x_Address_Mode.Arp)}
@(private = "file")
AT_ARP_IDX_DEC :: C28x_Field{.Indirect, 0, 0, u16(C28x_Address_Mode.Arp_Idx_Dec)}
@(private = "file")
AT_ARP_IDX_INC :: C28x_Field{.Indirect, 0, 0, u16(C28x_Address_Mode.Arp_Idx_Inc)}
@(private = "file")
AT_ARP_POSTDEC :: C28x_Field{.Indirect, 0, 0, u16(C28x_Address_Mode.Arp_Postdec)}
@(private = "file")
AT_ARP_POSTINC :: C28x_Field{.Indirect, 0, 0, u16(C28x_Address_Mode.Arp_Postinc)}
@(private = "file")
AT_ARP_SET_FIELD :: C28x_Field{.Indirect, 16, 3, u16(C28x_Address_Mode.Arp_Set)}
@(private = "file")
AT_XAR_MOD_DEC_FIELD :: C28x_Field{.Indirect, 16, 3, u16(C28x_Address_Mode.Xar_Mod_Dec)}
@(private = "file")
AT_XAR_MOD_INC_FIELD :: C28x_Field{.Indirect, 16, 3, u16(C28x_Address_Mode.Xar_Mod_Inc)}
@(private = "file")
AT_XAR_NONE_7 :: C28x_Field{.Indirect, 7, 0, u16(C28x_Address_Mode.Xar_None)}
@(private = "file")
AT_XAR_NONE_FIELD :: C28x_Field{.Indirect, 16, 3, u16(C28x_Address_Mode.Xar_None)}
@(private = "file")
AT_XAR_POSTINC_7 :: C28x_Field{.Indirect, 7, 0, u16(C28x_Address_Mode.Xar_Postinc)}
@(private = "file")
INTERRUPT :: C28x_Field{.Interrupt, 16, 4, 0}
@(private = "file")
LOC16_0 :: C28x_Field{.Location, 0, 8, 0}
@(private = "file")
LOC16_16 :: C28x_Field{.Location, 16, 8, 0}
@(private = "file")
LOC32_0 :: C28x_Field{.Location, 0, 8, 1}
@(private = "file")
LOC32_16 :: C28x_Field{.Location, 16, 8, 1}
@(private = "file")
MODE_BITS :: C28x_Field{.Mode_Bits, 16, 8, 0}
@(private = "file")
WITH_ADDF32 :: C28x_Field{.Parallel, 0, 0, u16(C28x_Instruction_Id.Addf32)}
@(private = "file")
WITH_ADDF64 :: C28x_Field{.Parallel, 0, 0, u16(C28x_Instruction_Id.Addf64)}
@(private = "file")
WITH_MOV32 :: C28x_Field{.Parallel, 0, 0, u16(C28x_Instruction_Id.Mov32)}
@(private = "file")
WITH_MOV64 :: C28x_Field{.Parallel, 0, 0, u16(C28x_Instruction_Id.Mov64)}
@(private = "file")
WITH_SUBF32 :: C28x_Field{.Parallel, 0, 0, u16(C28x_Instruction_Id.Subf32)}
@(private = "file")
WITH_SUBF64 :: C28x_Field{.Parallel, 0, 0, u16(C28x_Instruction_Id.Subf64)}
@(private = "file")
WITH_VITBM2 :: C28x_Field{.Parallel, 0, 0, u16(C28x_Instruction_Id.Vitbm2)}
@(private = "file")
WITH_VMOV16 :: C28x_Field{.Parallel, 0, 0, u16(C28x_Instruction_Id.Vmov16)}
@(private = "file")
WITH_VMOV32 :: C28x_Field{.Parallel, 0, 0, u16(C28x_Instruction_Id.Vmov32)}
@(private = "file")
WITH_VPACK4 :: C28x_Field{.Parallel, 0, 0, u16(C28x_Instruction_Id.Vpack4)}
@(private = "file")
PORT :: C28x_Field{.Port, 0, 16, 0}
@(private = "file")
PM_SHIFT :: C28x_Field{.Product_Shift, 16, 3, 0}
@(private = "file")
PMA16_PAGE_3F :: C28x_Field{.Program_Address, 0, 16, 0x3f}
@(private = "file")
PMA22 :: C28x_Field{.Program_Address, 0, 22, 0x0}
@(private = "file")
PMA_DATA :: C28x_Field{.Program_Data, 0, 16, 0x3f}
@(private = "file")
PMA_PAGED :: C28x_Field{.Program_Data_Paged, 0, 16, 0}
@(private = "file")
ARN_16 :: C28x_Field{.Register, 16, 3, u16(C28x_Register.Ar0)}
@(private = "file")
ARN_19 :: C28x_Field{.Register, 19, 3, u16(C28x_Register.Ar0)}
@(private = "file")
ARN_24 :: C28x_Field{.Register, 24, 3, u16(C28x_Register.Ar0)}
@(private = "file")
REG_ACC :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Acc)}
@(private = "file")
REG_ACC_P :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Acc_P)}
@(private = "file")
REG_AL :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Al)}
@(private = "file")
REG_AMODE :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Amode)}
@(private = "file")
REG_AR1H_AR0H :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Ar1h_Ar0h)}
@(private = "file")
REG_AR1_AR0 :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Ar1_Ar0)}
@(private = "file")
REG_AR3_AR2 :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Ar3_Ar2)}
@(private = "file")
REG_AR5_AR4 :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Ar5_Ar4)}
@(private = "file")
REG_AR6 :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Ar6)}
@(private = "file")
REG_AR7 :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Ar7)}
@(private = "file")
REG_DBGIER :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Dbgier)}
@(private = "file")
REG_DP :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Dp)}
@(private = "file")
REG_DP_ST1 :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Dp_St1)}
@(private = "file")
REG_EMUINT :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Emuint)}
@(private = "file")
REG_IER :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Ier)}
@(private = "file")
REG_IFR :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Ifr)}
@(private = "file")
REG_M0M1MAP :: C28x_Field{.Register, 0, 0, u16(C28x_Register.M0m1map)}
@(private = "file")
REG_NMI :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Nmi)}
@(private = "file")
REG_OBJMODE :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Objmode)}
@(private = "file")
REG_OVC :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Ovc)}
@(private = "file")
REG_P :: C28x_Field{.Register, 0, 0, u16(C28x_Register.P)}
@(private = "file")
REG_PC :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Pc)}
@(private = "file")
REG_PH :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Ph)}
@(private = "file")
REG_PL :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Pl)}
@(private = "file")
REG_PM :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Pm)}
@(private = "file")
REG_R0H :: C28x_Field{.Register, 0, 0, u16(C28x_Register.R0h)}
@(private = "file")
REG_R1 :: C28x_Field{.Register, 0, 0, u16(C28x_Register.R1)}
@(private = "file")
REG_R1H :: C28x_Field{.Register, 0, 0, u16(C28x_Register.R1h)}
@(private = "file")
REG_R1H_R0H :: C28x_Field{.Register, 0, 0, u16(C28x_Register.R1h_R0h)}
@(private = "file")
REG_R2 :: C28x_Field{.Register, 0, 0, u16(C28x_Register.R2)}
@(private = "file")
REG_R2H :: C28x_Field{.Register, 0, 0, u16(C28x_Register.R2h)}
@(private = "file")
REG_R2H_R4H :: C28x_Field{.Register, 0, 0, u16(C28x_Register.R2h_R4h)}
@(private = "file")
REG_R3 :: C28x_Field{.Register, 0, 0, u16(C28x_Register.R3)}
@(private = "file")
REG_R3H :: C28x_Field{.Register, 0, 0, u16(C28x_Register.R3h)}
@(private = "file")
REG_R3H_R5H :: C28x_Field{.Register, 0, 0, u16(C28x_Register.R3h_R5h)}
@(private = "file")
REG_R6 :: C28x_Field{.Register, 0, 0, u16(C28x_Register.R6)}
@(private = "file")
REG_R6H :: C28x_Field{.Register, 0, 0, u16(C28x_Register.R6h)}
@(private = "file")
REG_R7 :: C28x_Field{.Register, 0, 0, u16(C28x_Register.R7)}
@(private = "file")
REG_R7H :: C28x_Field{.Register, 0, 0, u16(C28x_Register.R7h)}
@(private = "file")
REG_RB :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Rb)}
@(private = "file")
REG_RPC :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Rpc)}
@(private = "file")
REG_SP :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Sp)}
@(private = "file")
REG_ST0 :: C28x_Field{.Register, 0, 0, u16(C28x_Register.St0)}
@(private = "file")
REG_ST1 :: C28x_Field{.Register, 0, 0, u16(C28x_Register.St1)}
@(private = "file")
REG_STF :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Stf)}
@(private = "file")
REG_T :: C28x_Field{.Register, 0, 0, u16(C28x_Register.T)}
@(private = "file")
REG_TL :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Tl)}
@(private = "file")
REG_T_ST0 :: C28x_Field{.Register, 0, 0, u16(C28x_Register.T_St0)}
@(private = "file")
REG_VCRC :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Vcrc)}
@(private = "file")
REG_VCRCDSIZE :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Vcrcdsize)}
@(private = "file")
REG_VCRCPOLY :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Vcrcpoly)}
@(private = "file")
REG_VCRCPSIZE :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Vcrcpsize)}
@(private = "file")
REG_VCRCSIZE :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Vcrcsize)}
@(private = "file")
REG_VR0 :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Vr0)}
@(private = "file")
REG_VR1 :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Vr1)}
@(private = "file")
REG_VR2 :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Vr2)}
@(private = "file")
REG_VR3 :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Vr3)}
@(private = "file")
REG_VR4 :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Vr4)}
@(private = "file")
REG_VR5 :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Vr5)}
@(private = "file")
REG_VR6 :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Vr6)}
@(private = "file")
REG_VR7 :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Vr7)}
@(private = "file")
REG_VSTATUS :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Vstatus)}
@(private = "file")
REG_VT0 :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Vt0)}
@(private = "file")
REG_VT1 :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Vt1)}
@(private = "file")
REG_XAR0 :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Xar0)}
@(private = "file")
REG_XAR1 :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Xar1)}
@(private = "file")
REG_XAR2 :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Xar2)}
@(private = "file")
REG_XAR3 :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Xar3)}
@(private = "file")
REG_XAR4 :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Xar4)}
@(private = "file")
REG_XAR5 :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Xar5)}
@(private = "file")
REG_XAR6 :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Xar6)}
@(private = "file")
REG_XAR7 :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Xar7)}
@(private = "file")
REG_XF :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Xf)}
@(private = "file")
REG_XT :: C28x_Field{.Register, 0, 0, u16(C28x_Register.Xt)}
@(private = "file")
SELECT2_R0H_2 :: C28x_Field{.Register, 2, 2, u16(C28x_Register.R0h)}
@(private = "file")
SELECT2_R0L_2 :: C28x_Field{.Register, 2, 2, u16(C28x_Register.R0l)}
@(private = "file")
SELECT2_R4H_2 :: C28x_Field{.Register, 2, 2, u16(C28x_Register.R4h)}
@(private = "file")
SELECT2_R4L_2 :: C28x_Field{.Register, 2, 2, u16(C28x_Register.R4l)}
@(private = "file")
SELECT2_VT0_8 :: C28x_Field{.Register, 8, 2, u16(C28x_Register.Vt0)}
@(private = "file")
SELECT3_R0H_0 :: C28x_Field{.Register, 0, 3, u16(C28x_Register.R0h)}
@(private = "file")
SELECT3_R0H_11 :: C28x_Field{.Register, 11, 3, u16(C28x_Register.R0h)}
@(private = "file")
SELECT3_R0H_12 :: C28x_Field{.Register, 12, 3, u16(C28x_Register.R0h)}
@(private = "file")
SELECT3_R0H_14 :: C28x_Field{.Register, 14, 3, u16(C28x_Register.R0h)}
@(private = "file")
SELECT3_R0H_15 :: C28x_Field{.Register, 15, 3, u16(C28x_Register.R0h)}
@(private = "file")
SELECT3_R0H_16 :: C28x_Field{.Register, 16, 3, u16(C28x_Register.R0h)}
@(private = "file")
SELECT3_R0H_17 :: C28x_Field{.Register, 17, 3, u16(C28x_Register.R0h)}
@(private = "file")
SELECT3_R0H_3 :: C28x_Field{.Register, 3, 3, u16(C28x_Register.R0h)}
@(private = "file")
SELECT3_R0H_6 :: C28x_Field{.Register, 6, 3, u16(C28x_Register.R0h)}
@(private = "file")
SELECT3_R0H_8 :: C28x_Field{.Register, 8, 3, u16(C28x_Register.R0h)}
@(private = "file")
SELECT3_R0H_9 :: C28x_Field{.Register, 9, 3, u16(C28x_Register.R0h)}
@(private = "file")
SELECT3_R0L_0 :: C28x_Field{.Register, 0, 3, u16(C28x_Register.R0l)}
@(private = "file")
SELECT3_R0L_3 :: C28x_Field{.Register, 3, 3, u16(C28x_Register.R0l)}
@(private = "file")
SELECT3_R0L_8 :: C28x_Field{.Register, 8, 3, u16(C28x_Register.R0l)}
@(private = "file")
SELECT3_R0_0 :: C28x_Field{.Register, 0, 3, u16(C28x_Register.R0)}
@(private = "file")
SELECT3_R0_11 :: C28x_Field{.Register, 11, 3, u16(C28x_Register.R0)}
@(private = "file")
SELECT3_R0_12 :: C28x_Field{.Register, 12, 3, u16(C28x_Register.R0)}
@(private = "file")
SELECT3_R0_14 :: C28x_Field{.Register, 14, 3, u16(C28x_Register.R0)}
@(private = "file")
SELECT3_R0_15 :: C28x_Field{.Register, 15, 3, u16(C28x_Register.R0)}
@(private = "file")
SELECT3_R0_16 :: C28x_Field{.Register, 16, 3, u16(C28x_Register.R0)}
@(private = "file")
SELECT3_R0_17 :: C28x_Field{.Register, 17, 3, u16(C28x_Register.R0)}
@(private = "file")
SELECT3_R0_3 :: C28x_Field{.Register, 3, 3, u16(C28x_Register.R0)}
@(private = "file")
SELECT3_R0_6 :: C28x_Field{.Register, 6, 3, u16(C28x_Register.R0)}
@(private = "file")
SELECT3_R0_8 :: C28x_Field{.Register, 8, 3, u16(C28x_Register.R0)}
@(private = "file")
SELECT3_R0_9 :: C28x_Field{.Register, 9, 3, u16(C28x_Register.R0)}
@(private = "file")
SELECT3_VR0_0 :: C28x_Field{.Register, 0, 3, u16(C28x_Register.Vr0)}
@(private = "file")
SELECT3_VR0_10 :: C28x_Field{.Register, 10, 3, u16(C28x_Register.Vr0)}
@(private = "file")
SELECT3_VR0_11 :: C28x_Field{.Register, 11, 3, u16(C28x_Register.Vr0)}
@(private = "file")
SELECT3_VR0_12 :: C28x_Field{.Register, 12, 3, u16(C28x_Register.Vr0)}
@(private = "file")
SELECT3_VR0_3 :: C28x_Field{.Register, 3, 3, u16(C28x_Register.Vr0)}
@(private = "file")
SELECT3_VR0_4 :: C28x_Field{.Register, 4, 3, u16(C28x_Register.Vr0)}
@(private = "file")
SELECT3_VR0_6 :: C28x_Field{.Register, 6, 3, u16(C28x_Register.Vr0)}
@(private = "file")
SELECT3_VR0_7 :: C28x_Field{.Register, 7, 3, u16(C28x_Register.Vr0)}
@(private = "file")
SELECT3_VR0_8 :: C28x_Field{.Register, 8, 3, u16(C28x_Register.Vr0)}
@(private = "file")
SELECT3_VR0_9 :: C28x_Field{.Register, 9, 3, u16(C28x_Register.Vr0)}
@(private = "file")
SELECT4_VR0_0 :: C28x_Field{.Register, 0, 4, u16(C28x_Register.Vr0)}
@(private = "file")
SELECT4_VR0_12 :: C28x_Field{.Register, 12, 4, u16(C28x_Register.Vr0)}
@(private = "file")
SELECT4_VR0_16 :: C28x_Field{.Register, 16, 4, u16(C28x_Register.Vr0)}
@(private = "file")
SELECT4_VR0_4 :: C28x_Field{.Register, 4, 4, u16(C28x_Register.Vr0)}
@(private = "file")
SELECT4_VR0_8 :: C28x_Field{.Register, 8, 4, u16(C28x_Register.Vr0)}
@(private = "file")
XARN_16 :: C28x_Field{.Register, 16, 3, u16(C28x_Register.Xar0)}
@(private = "file")
XARN_24 :: C28x_Field{.Register, 24, 3, u16(C28x_Register.Xar0)}
@(private = "file")
SELECT3_VR0_HIGH_0 :: C28x_Field{.Register_High, 0, 3, u16(C28x_Register.Vr0)}
@(private = "file")
SELECT3_VR0_HIGH_3 :: C28x_Field{.Register_High, 3, 3, u16(C28x_Register.Vr0)}
@(private = "file")
SELECT3_VR0_HIGH_6 :: C28x_Field{.Register_High, 6, 3, u16(C28x_Register.Vr0)}
@(private = "file")
SELECT4_VR0_HIGH_8 :: C28x_Field{.Register_High, 8, 4, u16(C28x_Register.Vr0)}
@(private = "file")
REG_VR0_LOW :: C28x_Field{.Register_Low, 0, 0, u16(C28x_Register.Vr0)}
@(private = "file")
REG_VR1_LOW :: C28x_Field{.Register_Low, 0, 0, u16(C28x_Register.Vr1)}
@(private = "file")
SELECT3_VR0_LOW_0 :: C28x_Field{.Register_Low, 0, 3, u16(C28x_Register.Vr0)}
@(private = "file")
SELECT3_VR0_LOW_3 :: C28x_Field{.Register_Low, 3, 3, u16(C28x_Register.Vr0)}
@(private = "file")
SELECT3_VR0_LOW_6 :: C28x_Field{.Register_Low, 6, 3, u16(C28x_Register.Vr0)}
@(private = "file")
SELECT3_VR0_LOW_8 :: C28x_Field{.Register_Low, 8, 3, u16(C28x_Register.Vr0)}
@(private = "file")
SELECT4_VR0_LOW_8 :: C28x_Field{.Register_Low, 8, 4, u16(C28x_Register.Vr0)}
@(private = "file")
RELATIVE16_0 :: C28x_Field{.Relative, 0, 16, 0}
@(private = "file")
RELATIVE8_16 :: C28x_Field{.Relative, 16, 8, 0}
@(private = "file")
SHIFT3_8 :: C28x_Field{.Shift, 8, 3, 0}
@(private = "file")
SHIFT4_16 :: C28x_Field{.Shift, 16, 4, 0}
@(private = "file")
SHIFT4_8 :: C28x_Field{.Shift, 8, 4, 0}
@(private = "file")
SHIFT4_PLUS1_16 :: C28x_Field{.Shift, 16, 4, 1}
@(private = "file")
S16_0 :: C28x_Field{.Signed, 0, 16, 0}
@(private = "file")
S8_16 :: C28x_Field{.Signed, 16, 8, 0}
@(private = "file")
SPLIT_U16 :: C28x_Field{.Split_Unsigned, 4, 12, 16}
@(private = "file")
U10_16 :: C28x_Field{.Unsigned, 16, 10, 0}
@(private = "file")
U16_0 :: C28x_Field{.Unsigned, 0, 16, 0}
@(private = "file")
U16_3 :: C28x_Field{.Unsigned, 3, 16, 0}
@(private = "file")
U16_6 :: C28x_Field{.Unsigned, 6, 16, 0}
@(private = "file")
U1_16 :: C28x_Field{.Unsigned, 16, 1, 0}
@(private = "file")
U1_8 :: C28x_Field{.Unsigned, 8, 1, 0}
@(private = "file")
U22_0 :: C28x_Field{.Unsigned, 0, 22, 0}
@(private = "file")
U2_17 :: C28x_Field{.Unsigned, 17, 2, 0}
@(private = "file")
U2_8 :: C28x_Field{.Unsigned, 8, 2, 0}
@(private = "file")
U3_0 :: C28x_Field{.Unsigned, 0, 3, 0}
@(private = "file")
U4_0 :: C28x_Field{.Unsigned, 0, 4, 0}
@(private = "file")
U4_24 :: C28x_Field{.Unsigned, 24, 4, 0}
@(private = "file")
U4_8 :: C28x_Field{.Unsigned, 8, 4, 0}
@(private = "file")
U5_16 :: C28x_Field{.Unsigned, 16, 5, 0}
@(private = "file")
U7_16 :: C28x_Field{.Unsigned, 16, 7, 0}
@(private = "file")
U8_16 :: C28x_Field{.Unsigned, 16, 8, 0}
@(private = "file")
U8_8 :: C28x_Field{.Unsigned, 8, 8, 0}
@(private = "file")
VSHL4_4 :: C28x_Field{.Vcu_Shift_Left, 4, 4, 0}
@(private = "file")
VSHL5_3 :: C28x_Field{.Vcu_Shift_Left, 3, 5, 0}
@(private = "file")
VSHR4_4 :: C28x_Field{.Vcu_Shift_Right, 4, 4, 0}
@(private = "file")
VSHR5_3 :: C28x_Field{.Vcu_Shift_Right, 3, 5, 0}
@(private = "file")
VR_SPLIT :: C28x_Field{.Vcu_Split, 16, 1, 14}
@(private = "file")
VSM_PAIR :: C28x_Field{.Vsm_Pair, 8, 5, 0}

// If several rows match, the one with the most bits in its mask is meant: POP ACC
// is a special case of MOVL ACC,*--SP.
@(rodata)
C28X_ROWS := [760]C28x_Row {
	{0xffff0000, 0x00010000, .Aborti, OP_TYPE_MOV, 2, false, 0, {}},
	{0xffff0000, 0x00020000, .Pop, OP_TYPE_POP, 2, false, 1, {0 = REG_IFR}},
	{0xffff0000, 0x00030000, .Pop, OP_TYPE_POP, 2, false, 1, {0 = REG_AR1H_AR0H}},
	{0xffff0000, 0x00040000, .Push, OP_TYPE_PUSH, 2, false, 1, {0 = REG_RPC}},
	{0xffff0000, 0x00050000, .Push, OP_TYPE_PUSH, 2, false, 1, {0 = REG_AR1H_AR0H}},
	{0xffff0000, 0x00060000, .Lretr, OP_TYPE_RET, 2, false, 0, {}},
	{0xffff0000, 0x00070000, .Pop, OP_TYPE_POP, 2, false, 1, {0 = REG_RPC}},
	{0xfff80000, 0x00080000, .Banz, OP_TYPE_CJMP, 4, false, 2, {0 = RELATIVE16_0, 1 = ARN_16}},
	{0xfff00000, 0x00100000, .Intr, OP_TYPE_SWI, 2, false, 1, {0 = INTERRUPT}},
	{0xffe00000, 0x00200000, .Trap, OP_TYPE_SWI, 2, false, 1, {0 = U5_16}},
	{0xffc00000, 0x00400000, .Lb, OP_TYPE_JMP, 4, false, 1, {0 = PMA22}},
	{0xffc00000, 0x00800000, .Lc, OP_TYPE_CALL, 4, false, 1, {0 = PMA22}},
	{0xffc00000, 0x00c00000, .Ffc, OP_TYPE_CALL, 4, false, 2, {0 = REG_XAR7, 1 = PMA22}},
	{0xff000000, 0x01000000, .Subu, OP_TYPE_SUB, 2, true, 2, {0 = REG_ACC, 1 = LOC16_16}},
	{0xff000000, 0x02000000, .Movb, OP_TYPE_MOV, 2, false, 2, {0 = REG_ACC, 1 = U8_16}},
	{0xff000000, 0x03000000, .Subl, OP_TYPE_SUB, 2, false, 2, {0 = REG_ACC, 1 = LOC32_16}},
	{0xff000000, 0x04000000, .Sub, OP_TYPE_SUB, 2, true, 3, {0 = REG_ACC, 1 = LOC16_16, 2 = SHIFT_BY_16}},
	{0xff000000, 0x05000000, .Add, OP_TYPE_ADD, 2, true, 3, {0 = REG_ACC, 1 = LOC16_16, 2 = SHIFT_BY_16}},
	{0xffff0000, 0x06be0000, .Pop, OP_TYPE_POP, 2, false, 1, {0 = REG_ACC}},
	{0xff000000, 0x06000000, .Movl, OP_TYPE_MOV, 2, false, 2, {0 = REG_ACC, 1 = LOC32_16}},
	{0xff000000, 0x07000000, .Addl, OP_TYPE_ADD, 2, false, 2, {0 = REG_ACC, 1 = LOC32_16}},
	{0xff000000, 0x08000000, .Add, OP_TYPE_ADD, 4, false, 2, {0 = LOC16_16, 1 = S16_0}},
	{0xff000000, 0x09000000, .Addb, OP_TYPE_ADD, 2, false, 2, {0 = REG_ACC, 1 = U8_16}},
	{0xff000000, 0x0a000000, .Inc, OP_TYPE_ADD, 2, true, 1, {0 = LOC16_16}},
	{0xff000000, 0x0b000000, .Dec, OP_TYPE_SUB, 2, true, 1, {0 = LOC16_16}},
	{0xff000000, 0x0c000000, .Addcu, OP_TYPE_ADD, 2, true, 2, {0 = REG_ACC, 1 = LOC16_16}},
	{0xff000000, 0x0d000000, .Addu, OP_TYPE_ADD, 2, true, 2, {0 = REG_ACC, 1 = LOC16_16}},
	{0xff000000, 0x0e000000, .Movu, OP_TYPE_MOV, 2, true, 2, {0 = REG_ACC, 1 = LOC16_16}},
	{0xff000000, 0x0f000000, .Cmpl, OP_TYPE_CMP, 2, false, 2, {0 = REG_ACC, 1 = LOC32_16}},
	{0xffff0000, 0x10ac0000, .Addl, OP_TYPE_ADD, 2, false, 3, {0 = REG_ACC, 1 = REG_P, 2 = REG_PM}},
	{0xff000000, 0x10000000, .Mova, OP_TYPE_MOV, 2, true, 2, {0 = REG_T, 1 = LOC16_16}},
	{0xffff0000, 0x11ac0000, .Subl, OP_TYPE_SUB, 2, false, 3, {0 = REG_ACC, 1 = REG_P, 2 = REG_PM}},
	{0xff000000, 0x11000000, .Movs, OP_TYPE_MOV, 2, true, 2, {0 = REG_T, 1 = LOC16_16}},
	{0xff000000, 0x12000000, .Mpy, OP_TYPE_MUL, 2, false, 3, {0 = REG_ACC, 1 = REG_T, 2 = LOC16_16}},
	{0xff000000, 0x13000000, .Mpys, OP_TYPE_MUL, 2, true, 3, {0 = REG_P, 1 = REG_T, 2 = LOC16_16}},
	{0xff000000, 0x14000000, .Mac, OP_TYPE_MUL, 4, true, 3, {0 = REG_P, 1 = LOC16_16, 2 = PMA_PAGED}},
	{0xff000000, 0x15000000, .Mpya, OP_TYPE_MUL, 4, false, 3, {0 = REG_P, 1 = LOC16_16, 2 = S16_0}},
	{0xffff0000, 0x16ac0000, .Movl, OP_TYPE_MOV, 2, false, 3, {0 = REG_ACC, 1 = REG_P, 2 = REG_PM}},
	{0xff000000, 0x16000000, .Movp, OP_TYPE_MOV, 2, true, 2, {0 = REG_T, 1 = LOC16_16}},
	{0xff000000, 0x17000000, .Mpya, OP_TYPE_MUL, 2, true, 3, {0 = REG_P, 1 = REG_T, 2 = LOC16_16}},
	{0xff000000, 0x18000000, .And, OP_TYPE_AND, 4, false, 2, {0 = LOC16_16, 1 = S16_0}},
	{0xff000000, 0x19000000, .Subb, OP_TYPE_SUB, 2, false, 2, {0 = REG_ACC, 1 = U8_16}},
	{0xff000000, 0x1a000000, .Or, OP_TYPE_OR, 4, false, 2, {0 = LOC16_16, 1 = U16_0}},
	{0xff000000, 0x1b000000, .Cmp, OP_TYPE_CMP, 4, false, 2, {0 = LOC16_16, 1 = S16_0}},
	{0xff000000, 0x1c000000, .Xor, OP_TYPE_XOR, 4, false, 2, {0 = LOC16_16, 1 = U16_0}},
	{0xff000000, 0x1d000000, .Sbbu, OP_TYPE_SUB, 2, true, 2, {0 = REG_ACC, 1 = LOC16_16}},
	{0xffff0000, 0x1ebd0000, .Push, OP_TYPE_PUSH, 2, false, 1, {0 = REG_ACC}},
	{0xff000000, 0x1e000000, .Movl, OP_TYPE_MOV, 2, false, 2, {0 = LOC32_16, 1 = REG_ACC}},
	{0xff000000, 0x1f000000, .Subcu, OP_TYPE_SUB, 2, true, 2, {0 = REG_ACC, 1 = LOC16_16}},
	{0xff000000, 0x20000000, .Mov, OP_TYPE_MOV, 2, false, 2, {0 = LOC16_16, 1 = REG_IER}},
	{0xff000000, 0x21000000, .Mov, OP_TYPE_MOV, 2, false, 2, {0 = LOC16_16, 1 = REG_T}},
	{0xff000000, 0x22000000, .Push, OP_TYPE_PUSH, 2, false, 1, {0 = LOC16_16}},
	{0xff000000, 0x23000000, .Mov, OP_TYPE_MOV, 2, false, 2, {0 = REG_IER, 1 = LOC16_16}},
	{0xff000000, 0x24000000, .Pread, OP_TYPE_LOAD, 2, true, 2, {0 = LOC16_16, 1 = AT_XAR_NONE_7}},
	{0xff000000, 0x25000000, .Mov, OP_TYPE_MOV, 2, true, 3, {0 = REG_ACC, 1 = LOC16_16, 2 = SHIFT_BY_16}},
	{0xff000000, 0x26000000, .Pwrite, OP_TYPE_STORE, 2, true, 2, {0 = AT_XAR_NONE_7, 1 = LOC16_16}},
	{0xff000000, 0x27000000, .Mov, OP_TYPE_MOV, 2, false, 2, {0 = REG_PL, 1 = LOC16_16}},
	{0xff000000, 0x28000000, .Mov, OP_TYPE_MOV, 4, false, 2, {0 = LOC16_16, 1 = U16_0}},
	{0xffff0000, 0x29100000, .Eint, OP_TYPE_MOV, 2, false, 0, {}},
	{0xff000000, 0x29000000, .Clrc, OP_TYPE_MOV, 2, false, 1, {0 = MODE_BITS}},
	{0xff000000, 0x2a000000, .Pop, OP_TYPE_POP, 2, false, 1, {0 = LOC16_16}},
	{0xff000000, 0x2b000000, .Mov, OP_TYPE_MOV, 2, true, 2, {0 = LOC16_16, 1 = IS_0}},
	{0xff000000, 0x2c000000, .Loopz, OP_TYPE_CJMP, 4, false, 2, {0 = LOC16_16, 1 = U16_0}},
	{0xff000000, 0x2d000000, .Mov, OP_TYPE_MOV, 2, false, 2, {0 = REG_T, 1 = LOC16_16}},
	{0xff000000, 0x2e000000, .Loopnz, OP_TYPE_CJMP, 4, false, 2, {0 = LOC16_16, 1 = U16_0}},
	{0xff000000, 0x2f000000, .Mov, OP_TYPE_MOV, 2, false, 2, {0 = REG_PH, 1 = LOC16_16}},
	{0xff000000, 0x30000000, .Mpyxu, OP_TYPE_MUL, 2, false, 3, {0 = REG_ACC, 1 = REG_T, 2 = LOC16_16}},
	{0xff000000, 0x31000000, .Mpyb, OP_TYPE_MUL, 2, false, 3, {0 = REG_P, 1 = REG_T, 2 = U8_16}},
	{0xff000000, 0x32000000, .Mpyxu, OP_TYPE_MUL, 2, true, 3, {0 = REG_P, 1 = REG_T, 2 = LOC16_16}},
	{0xff000000, 0x33000000, .Mpy, OP_TYPE_MUL, 2, true, 3, {0 = REG_P, 1 = REG_T, 2 = LOC16_16}},
	{0xff000000, 0x34000000, .Mpy, OP_TYPE_MUL, 4, false, 3, {0 = REG_ACC, 1 = LOC16_16, 2 = S16_0}},
	{0xff000000, 0x35000000, .Mpyb, OP_TYPE_MUL, 2, false, 3, {0 = REG_ACC, 1 = REG_T, 2 = U8_16}},
	{0xff000000, 0x36000000, .Mpyu, OP_TYPE_MUL, 2, false, 3, {0 = REG_ACC, 1 = REG_T, 2 = LOC16_16}},
	{0xff000000, 0x37000000, .Mpyu, OP_TYPE_MUL, 2, true, 3, {0 = REG_P, 1 = REG_T, 2 = LOC16_16}},
	{0xfe000000, 0x38000000, .Movb, OP_TYPE_MOV, 2, false, 2, {0 = AX_MSB_24, 1 = LOC16_16}},
	{0xffff0000, 0x3abd0000, .Push, OP_TYPE_PUSH, 2, false, 1, {0 = REG_XAR0}},
	{0xff000000, 0x3a000000, .Movl, OP_TYPE_MOV, 2, false, 2, {0 = LOC32_16, 1 = REG_XAR0}},
	{0xffff0000, 0x3b100000, .Dint, OP_TYPE_MOV, 2, false, 0, {}},
	{0xff000000, 0x3b000000, .Setc, OP_TYPE_MOV, 2, false, 1, {0 = MODE_BITS}},
	{0xfe000000, 0x3c000000, .Movb, OP_TYPE_MOV, 2, false, 2, {0 = LOC16_16, 1 = AX_LSB_24}},
	{0xfff00000, 0x3e000000, .And, OP_TYPE_AND, 4, false, 3, {0 = REG_ACC, 1 = U16_0, 2 = SHIFT4_16}},
	{0xfff00000, 0x3e100000, .Or, OP_TYPE_OR, 4, false, 3, {0 = REG_ACC, 1 = U16_0, 2 = SHIFT4_16}},
	{0xfff00000, 0x3e200000, .Xor, OP_TYPE_XOR, 4, false, 3, {0 = REG_ACC, 1 = U16_0, 2 = SHIFT4_16}},
	{0xfff80000, 0x3e300000, .Xbanz, OP_TYPE_CJMP, 4, false, 2, {0 = PMA16_PAGE_3F, 1 = AT_ARP_SET_FIELD}},
	{0xfff80000, 0x3e380000, .Xbanz, OP_TYPE_CJMP, 4, false, 3, {0 = PMA16_PAGE_3F, 1 = AT_ARP_POSTINC, 2 = ARPN_16}},
	{0xfff80000, 0x3e400000, .Xbanz, OP_TYPE_CJMP, 4, false, 3, {0 = PMA16_PAGE_3F, 1 = AT_ARP_POSTDEC, 2 = ARPN_16}},
	{0xfff80000, 0x3e480000, .Xbanz, OP_TYPE_CJMP, 4, false, 3, {0 = PMA16_PAGE_3F, 1 = AT_ARP_IDX_INC, 2 = ARPN_16}},
	{0xfff80000, 0x3e500000, .Xbanz, OP_TYPE_CJMP, 4, false, 3, {0 = PMA16_PAGE_3F, 1 = AT_ARP_IDX_DEC, 2 = ARPN_16}},
	{0xfff80000, 0x3e580000, .Mov, OP_TYPE_MOV, 2, false, 2, {0 = XARN_16, 1 = REG_PC}},
	{0xfff80000, 0x3e600000, .Lcr, OP_TYPE_RCALL, 2, false, 1, {0 = AT_XAR_NONE_FIELD}},
	{0xfff80000, 0x3e680000, .Xcall, OP_TYPE_CALL, 4, false, 3, {0 = PMA16_PAGE_3F, 1 = AT_ARP, 2 = ARPN_16}},
	{0xfff80000, 0x3e700000, .Xb, OP_TYPE_JMP, 4, false, 3, {0 = PMA16_PAGE_3F, 1 = AT_ARP, 2 = ARPN_16}},
	{0xff000000, 0x3f000000, .Mov, OP_TYPE_MOV, 2, false, 2, {0 = LOC16_16, 1 = REG_P}},
	{0xf0000000, 0x40000000, .Tbit, OP_TYPE_CMP, 2, false, 2, {0 = LOC16_16, 1 = U4_24}},
	{0xfe000000, 0x50000000, .Orb, OP_TYPE_OR, 2, false, 2, {0 = AX_24, 1 = U8_16}},
	{0xfe000000, 0x52000000, .Cmpb, OP_TYPE_CMP, 2, false, 2, {0 = AX_24, 1 = U8_16}},
	{0xfe000000, 0x54000000, .Cmp, OP_TYPE_CMP, 2, false, 2, {0 = AX_24, 1 = LOC16_16}},
	{0xfffff000, 0x56000000, .Sub, OP_TYPE_SUB, 4, true, 3, {0 = REG_ACC, 1 = LOC16_0, 2 = SHIFT4_8}},
	{0xffffff00, 0x56010000, .Addl, OP_TYPE_ADD, 4, false, 2, {0 = LOC32_0, 1 = REG_ACC}},
	{0xffffff00, 0x56020000, .Mov, OP_TYPE_MOV, 4, false, 2, {0 = REG_OVC, 1 = LOC16_0}},
	{0xfffff000, 0x56040000, .Add, OP_TYPE_ADD, 4, true, 3, {0 = REG_ACC, 1 = LOC16_0, 2 = SHIFT4_8}},
	{0xffffff00, 0x56050000, .Impyl, OP_TYPE_MUL, 4, false, 3, {0 = REG_P, 1 = REG_XT, 2 = LOC32_0}},
	{0xfffff000, 0x56030000, .Mov, OP_TYPE_MOV, 4, true, 3, {0 = REG_ACC, 1 = LOC16_0, 2 = SHIFT4_8}},
	{0xffffff00, 0x56060000, .Mov, OP_TYPE_MOV, 4, false, 3, {0 = REG_ACC, 1 = LOC16_0, 2 = REG_T}},
	{0xffffff00, 0x5607c700, .Mac, OP_TYPE_MUL, 4, true, 3, {0 = REG_P, 1 = LOC16_0, 2 = AT_XAR_NONE_7}},
	{0xffffff00, 0x56078700, .Mac, OP_TYPE_MUL, 4, true, 3, {0 = REG_P, 1 = LOC16_0, 2 = AT_XAR_POSTINC_7}},
	{0xffff0000, 0x56080000, .And, OP_TYPE_AND, 4, false, 3, {0 = REG_ACC, 1 = U16_0, 2 = SHIFT_BY_16}},
	{0xfffff000, 0x56090000, .Tclr, OP_TYPE_MOV, 4, false, 2, {0 = LOC16_0, 1 = U4_8}},
	{0xffff0000, 0x560a0000, .Xbanz, OP_TYPE_CJMP, 4, false, 2, {0 = PMA16_PAGE_3F, 1 = AT_ARP_POSTINC}},
	{0xffff0000, 0x560b0000, .Xbanz, OP_TYPE_CJMP, 4, false, 2, {0 = PMA16_PAGE_3F, 1 = AT_ARP_POSTDEC}},
	{0xffff0000, 0x560c0000, .Xbanz, OP_TYPE_CJMP, 4, false, 2, {0 = PMA16_PAGE_3F, 1 = AT_ARP}},
	{0xfffff000, 0x560d0000, .Tset, OP_TYPE_MOV, 4, false, 2, {0 = LOC16_0, 1 = U4_8}},
	{0xffff0000, 0x560e0000, .Xbanz, OP_TYPE_CJMP, 4, false, 2, {0 = PMA16_PAGE_3F, 1 = AT_ARP_IDX_INC}},
	{0xffff0000, 0x560f0000, .Xbanz, OP_TYPE_CJMP, 4, false, 2, {0 = PMA16_PAGE_3F, 1 = AT_ARP_IDX_DEC}},
	{0xffff0000, 0x56100000, .Asrl, OP_TYPE_SAR, 2, false, 2, {0 = REG_ACC, 1 = REG_T}},
	{0xffffff00, 0x56110000, .Sqrs, OP_TYPE_MUL, 4, true, 1, {0 = LOC16_0}},
	{0xffffff00, 0x56130000, .Zalr, OP_TYPE_MOV, 4, true, 2, {0 = REG_ACC, 1 = LOC16_0}},
	{0xffff0000, 0x56140000, .Xb, OP_TYPE_RJMP, 2, false, 1, {0 = REG_AL}},
	{0xffffff00, 0x56150000, .Sqra, OP_TYPE_MUL, 4, true, 1, {0 = LOC16_0}},
	{0xffff0000, 0x56160000, .Clrc, OP_TYPE_MOV, 2, false, 1, {0 = REG_AMODE}},
	{0xffffff00, 0x56170000, .Subcul, OP_TYPE_SUB, 4, true, 2, {0 = REG_ACC, 1 = LOC32_0}},
	{0xffff0000, 0x56180000, .Cmpr, OP_TYPE_CMP, 2, false, 1, {0 = IS_2}},
	{0xffff0000, 0x56190000, .Cmpr, OP_TYPE_CMP, 2, false, 1, {0 = IS_1}},
	{0xffff0000, 0x561a0000, .Setc, OP_TYPE_MOV, 2, false, 1, {0 = REG_M0M1MAP}},
	{0xffff0000, 0x561b0000, .Clrc, OP_TYPE_MOV, 2, false, 1, {0 = REG_XF}},
	{0xffff0000, 0x561c0000, .Cmpr, OP_TYPE_CMP, 2, false, 1, {0 = IS_3}},
	{0xffff0000, 0x561d0000, .Cmpr, OP_TYPE_CMP, 2, false, 1, {0 = IS_0}},
	{0xffff0000, 0x561e0000, .Lpaddr, OP_TYPE_MOV, 2, false, 0, {}},
	{0xffff0000, 0x561f0000, .Setc, OP_TYPE_MOV, 2, false, 1, {0 = REG_OBJMODE}},
	{0xffff0000, 0x56200000, .Norm, OP_TYPE_MOV, 2, false, 2, {0 = REG_ACC, 1 = AT_ARP_POSTDEC}},
	{0xffffff00, 0x56210000, .Movx, OP_TYPE_MOV, 4, false, 2, {0 = REG_TL, 1 = LOC16_0}},
	{0xffff0000, 0x56220000, .Lsrl, OP_TYPE_SHR, 2, false, 2, {0 = REG_ACC, 1 = REG_T}},
	{0xffffff00, 0x56230000, .Add, OP_TYPE_ADD, 4, false, 3, {0 = REG_ACC, 1 = LOC16_0, 2 = REG_T}},
	{0xffff0000, 0x56240000, .Norm, OP_TYPE_MOV, 2, false, 2, {0 = REG_ACC, 1 = AT_ARP}},
	{0xffffff00, 0x56250000, .Tbit, OP_TYPE_CMP, 4, false, 2, {0 = LOC16_0, 1 = REG_T}},
	{0xffff0000, 0x56260000, .Setc, OP_TYPE_MOV, 2, false, 1, {0 = REG_XF}},
	{0xffffff00, 0x56270000, .Sub, OP_TYPE_SUB, 4, false, 3, {0 = REG_ACC, 1 = LOC16_0, 2 = REG_T}},
	{0xffffff00, 0x56280000, .Movu, OP_TYPE_MOV, 4, false, 2, {0 = LOC16_0, 1 = REG_OVC}},
	{0xffffff00, 0x56290000, .Mov, OP_TYPE_MOV, 4, false, 2, {0 = LOC16_0, 1 = REG_OVC}},
	{0xfffe0000, 0x562a0000, .Mov, OP_TYPE_CMOV, 4, false, 3, {0 = LOC16_0, 1 = AX_16, 2 = COND_8}},
	{0xffff0000, 0x562c0000, .Asr64, OP_TYPE_SAR, 2, false, 2, {0 = REG_ACC_P, 1 = REG_T}},
	{0xfffff800, 0x562d0000, .Mov, OP_TYPE_MOV, 4, true, 3, {0 = LOC16_0, 1 = REG_ACC, 2 = SHIFT3_8}},
	{0xfffff800, 0x562f0000, .Movh, OP_TYPE_MOV, 4, true, 3, {0 = LOC16_0, 1 = REG_ACC, 2 = SHIFT3_8}},
	{0xffff0000, 0x56300000, .Norm, OP_TYPE_MOV, 2, false, 2, {0 = REG_ACC, 1 = AT_ARP_IDX_DEC}},
	{0xffff0000, 0x56320000, .Negtc, OP_TYPE_NOT, 2, false, 1, {0 = REG_ACC}},
	{0xffff0000, 0x56330000, .Zapa, OP_TYPE_MOV, 2, false, 0, {}},
	{0xffff0000, 0x56340000, .Xcall, OP_TYPE_RCALL, 2, false, 1, {0 = REG_AL}},
	{0xffff0000, 0x56350000, .Csb, OP_TYPE_MOV, 2, false, 1, {0 = REG_ACC}},
	{0xffff0000, 0x56360000, .Clrc, OP_TYPE_MOV, 2, false, 1, {0 = REG_OBJMODE}},
	{0xfffe0000, 0x56380000, .Mov, OP_TYPE_MOV, 2, false, 2, {0 = REG_PM, 1 = AX_16}},
	{0xffff0000, 0x563b0000, .Lsll, OP_TYPE_SHL, 2, false, 2, {0 = REG_ACC, 1 = REG_T}},
	{0xffffff00, 0x563c0000, .Xpread, OP_TYPE_LOAD, 4, false, 2, {0 = LOC16_0, 1 = REG_AL}},
	{0xffffff00, 0x563d0000, .Xpwrite, OP_TYPE_STORE, 4, false, 2, {0 = REG_AL, 1 = LOC16_0}},
	{0xffff0000, 0x563e0000, .Sat64, OP_TYPE_MOV, 2, false, 1, {0 = REG_ACC_P}},
	{0xffff0000, 0x563f0000, .Clrc, OP_TYPE_MOV, 2, false, 1, {0 = REG_M0M1MAP}},
	{0xffffff00, 0x56400000, .Addcl, OP_TYPE_ADD, 4, false, 2, {0 = REG_ACC, 1 = LOC32_0}},
	{0xffffff00, 0x56410000, .Subl, OP_TYPE_SUB, 4, false, 2, {0 = LOC32_0, 1 = REG_ACC}},
	{0xffffff00, 0x56420000, .Qmpyxul, OP_TYPE_MUL, 4, false, 3, {0 = REG_P, 1 = REG_XT, 2 = LOC32_0}},
	{0xffffff00, 0x56430000, .Impysl, OP_TYPE_MUL, 4, false, 3, {0 = REG_P, 1 = REG_XT, 2 = LOC32_0}},
	{0xffffff00, 0x56440000, .Impyl, OP_TYPE_MUL, 4, false, 3, {0 = REG_ACC, 1 = REG_XT, 2 = LOC32_0}},
	{0xffffff00, 0x56450000, .Qmpysl, OP_TYPE_MUL, 4, false, 3, {0 = REG_P, 1 = REG_XT, 2 = LOC32_0}},
	{0xffffff00, 0x56460000, .Qmpyal, OP_TYPE_MUL, 4, false, 3, {0 = REG_P, 1 = REG_XT, 2 = LOC32_0}},
	{0xffffff00, 0x56470000, .Qmpyul, OP_TYPE_MUL, 4, false, 3, {0 = REG_P, 1 = REG_XT, 2 = LOC32_0}},
	{0xfffff000, 0x56480000, .Movl, OP_TYPE_CMOV, 4, false, 3, {0 = LOC32_0, 1 = REG_ACC, 2 = COND_8}},
	{0xffffff00, 0x56490000, .Subrl, OP_TYPE_SUB, 4, false, 2, {0 = LOC32_0, 1 = REG_ACC}},
	{0xffff0000, 0x564a0000, .Or, OP_TYPE_OR, 4, false, 3, {0 = REG_ACC, 1 = U16_0, 2 = SHIFT_BY_16}},
	{0xffffff00, 0x564b8700, .Dmac, OP_TYPE_MUL, 4, true, 3, {0 = REG_ACC_P, 1 = LOC32_0, 2 = AT_XAR_POSTINC_7}},
	{0xffffff00, 0x564bc700, .Dmac, OP_TYPE_MUL, 4, true, 3, {0 = REG_ACC_P, 1 = LOC32_0, 2 = AT_XAR_NONE_7}},
	{0xffffff00, 0x564c0000, .Impyal, OP_TYPE_MUL, 4, false, 3, {0 = REG_P, 1 = REG_XT, 2 = LOC32_0}},
	{0xffffff00, 0x564d8700, .Imacl, OP_TYPE_MUL, 4, true, 3, {0 = REG_P, 1 = LOC32_0, 2 = AT_XAR_POSTINC_7}},
	{0xffffff00, 0x564dc700, .Imacl, OP_TYPE_MUL, 4, true, 3, {0 = REG_P, 1 = LOC32_0, 2 = AT_XAR_NONE_7}},
	{0xffff0000, 0x564e0000, .Xor, OP_TYPE_XOR, 4, false, 3, {0 = REG_ACC, 1 = U16_0, 2 = SHIFT_BY_16}},
	{0xffffff00, 0x564f8700, .Qmacl, OP_TYPE_MUL, 4, true, 3, {0 = REG_P, 1 = LOC32_0, 2 = AT_XAR_POSTINC_7}},
	{0xffffff00, 0x564fc700, .Qmacl, OP_TYPE_MUL, 4, true, 3, {0 = REG_P, 1 = LOC32_0, 2 = AT_XAR_NONE_7}},
	{0xffffff00, 0x56500000, .Minl, OP_TYPE_MOV, 4, false, 2, {0 = REG_ACC, 1 = LOC32_0}},
	{0xffffff00, 0x56510000, .Maxcul, OP_TYPE_MOV, 4, false, 2, {0 = REG_P, 1 = LOC32_0}},
	{0xffff0000, 0x56520000, .Lsl64, OP_TYPE_SHL, 2, false, 2, {0 = REG_ACC_P, 1 = REG_T}},
	{0xffffff00, 0x56530000, .Addul, OP_TYPE_ADD, 4, false, 2, {0 = REG_ACC, 1 = LOC32_0}},
	{0xffffff00, 0x56540000, .Subbl, OP_TYPE_SUB, 4, false, 2, {0 = REG_ACC, 1 = LOC32_0}},
	{0xffffff00, 0x56550000, .Subul, OP_TYPE_SUB, 4, false, 2, {0 = REG_ACC, 1 = LOC32_0}},
	{0xffff0000, 0x56560000, .Mov, OP_TYPE_MOV, 2, false, 2, {0 = REG_TL, 1 = IS_0}},
	{0xffffff00, 0x56570000, .Addul, OP_TYPE_ADD, 4, false, 2, {0 = REG_P, 1 = LOC32_0}},
	{0xffff0000, 0x56580000, .Neg64, OP_TYPE_NOT, 2, false, 1, {0 = REG_ACC_P}},
	{0xffffff00, 0x56590000, .Mincul, OP_TYPE_MOV, 4, false, 2, {0 = REG_P, 1 = LOC32_0}},
	{0xffff0000, 0x565a0000, .Norm, OP_TYPE_MOV, 2, false, 2, {0 = REG_ACC, 1 = AT_ARP_POSTINC}},
	{0xffff0000, 0x565b0000, .Lsr64, OP_TYPE_SHR, 2, false, 2, {0 = REG_ACC_P, 1 = REG_T}},
	{0xffff0000, 0x565c0000, .Zap, OP_TYPE_MOV, 2, false, 1, {0 = REG_OVC}},
	{0xffffff00, 0x565d0000, .Subul, OP_TYPE_SUB, 4, false, 2, {0 = REG_P, 1 = LOC32_0}},
	{0xffff0000, 0x565e0000, .Cmp64, OP_TYPE_CMP, 2, false, 1, {0 = REG_ACC_P}},
	{0xffff0000, 0x565f0000, .Abstc, OP_TYPE_ABS, 2, false, 1, {0 = REG_ACC}},
	{0xffffff00, 0x56610000, .Maxl, OP_TYPE_MOV, 4, false, 2, {0 = REG_ACC, 1 = LOC32_0}},
	{0xffffff00, 0x56620000, .Movu, OP_TYPE_MOV, 4, false, 2, {0 = REG_OVC, 1 = LOC16_0}},
	{0xffffff00, 0x56630000, .Qmpyl, OP_TYPE_MUL, 4, false, 3, {0 = REG_ACC, 1 = REG_XT, 2 = LOC32_0}},
	{0xffffff00, 0x56650000, .Impyxul, OP_TYPE_MUL, 4, false, 3, {0 = REG_P, 1 = REG_XT, 2 = LOC32_0}},
	{0xffffff00, 0x56670000, .Qmpyl, OP_TYPE_MUL, 4, false, 3, {0 = REG_P, 1 = REG_XT, 2 = LOC32_0}},
	{0xfffe0000, 0x56700000, .Flip, OP_TYPE_MOV, 2, false, 1, {0 = AX_16}},
	{0xfffe0000, 0x56720000, .Max, OP_TYPE_MOV, 4, true, 2, {0 = AX_16, 1 = LOC16_0}},
	{0xfffe0000, 0x56740000, .Min, OP_TYPE_MOV, 4, true, 2, {0 = AX_16, 1 = LOC16_0}},
	{0xffff0000, 0x56770000, .Norm, OP_TYPE_MOV, 2, false, 2, {0 = REG_ACC, 1 = AT_ARP_IDX_INC}},
	{0xfff00000, 0x56800000, .Asr64, OP_TYPE_SAR, 2, false, 2, {0 = REG_ACC_P, 1 = SHIFT4_PLUS1_16}},
	{0xfff00000, 0x56900000, .Lsr64, OP_TYPE_SHR, 2, false, 2, {0 = REG_ACC_P, 1 = SHIFT4_PLUS1_16}},
	{0xfff00000, 0x56a00000, .Lsl64, OP_TYPE_SHL, 2, false, 2, {0 = REG_ACC_P, 1 = SHIFT4_PLUS1_16}},
	{0xfff00000, 0x56b00000, .Movb, OP_TYPE_CMOV, 4, false, 3, {0 = LOC16_0, 1 = U8_8, 2 = COND_16}},
	{0xfff00000, 0x56c00000, .Bf, OP_TYPE_CJMP, 4, false, 2, {0 = RELATIVE16_0, 1 = COND_16}},
	{0xfff00000, 0x56d00000, .Xb, OP_TYPE_CJMP, 4, false, 2, {0 = PMA16_PAGE_3F, 1 = COND_16}},
	{0xfff00000, 0x56e00000, .Xcall, OP_TYPE_CCALL, 4, false, 2, {0 = PMA16_PAGE_3F, 1 = COND_16}},
	{0xffff0000, 0x56ff0000, .Xret, OP_TYPE_RET, 2, false, 0, {}},
	{0xfff00000, 0x56f00000, .Xretc, OP_TYPE_CRET, 2, false, 1, {0 = COND_16}},
	{0xff000000, 0x57000000, .Movh, OP_TYPE_MOV, 2, false, 2, {0 = LOC16_16, 1 = REG_P}},
	{0xff000000, 0x5e000000, .Mov, OP_TYPE_MOV, 2, false, 2, {0 = REG_AR6, 1 = LOC16_16}},
	{0xff000000, 0x5f000000, .Mov, OP_TYPE_MOV, 2, false, 2, {0 = REG_AR7, 1 = LOC16_16}},
	{0xf8000000, 0x58000000, .Movz, OP_TYPE_MOV, 2, false, 2, {0 = ARN_24, 1 = LOC16_16}},
	{0xf0000000, 0x60000000, .Sb, OP_TYPE_CJMP, 2, false, 2, {0 = RELATIVE8_16, 1 = COND_24}},
	{0xfe000000, 0x70000000, .Xor, OP_TYPE_XOR, 2, false, 2, {0 = AX_24, 1 = LOC16_16}},
	{0xfe000000, 0x72000000, .Add, OP_TYPE_ADD, 2, false, 2, {0 = LOC16_16, 1 = AX_24}},
	{0xfe000000, 0x74000000, .Sub, OP_TYPE_SUB, 2, false, 2, {0 = LOC16_16, 1 = AX_24}},
	{0xffff0000, 0x76000000, .Pop, OP_TYPE_POP, 2, false, 1, {0 = REG_ST1}},
	{0xffff0000, 0x76010000, .Pop, OP_TYPE_POP, 2, false, 1, {0 = REG_DP_ST1}},
	{0xffff0000, 0x76020000, .Iret, OP_TYPE_RET, 2, false, 0, {}},
	{0xffff0000, 0x76030000, .Pop, OP_TYPE_POP, 2, false, 1, {0 = REG_DP}},
	{0xffff0000, 0x76040000, .Lc, OP_TYPE_RCALL, 2, false, 1, {0 = AT_XAR_NONE_7}},
	{0xffff0000, 0x76050000, .Pop, OP_TYPE_POP, 2, false, 1, {0 = REG_AR3_AR2}},
	{0xffff0000, 0x76060000, .Pop, OP_TYPE_POP, 2, false, 1, {0 = REG_AR5_AR4}},
	{0xffff0000, 0x76070000, .Pop, OP_TYPE_POP, 2, false, 1, {0 = REG_AR1_AR0}},
	{0xffff0000, 0x76080000, .Push, OP_TYPE_PUSH, 2, false, 1, {0 = REG_ST1}},
	{0xffff0000, 0x76090000, .Push, OP_TYPE_PUSH, 2, false, 1, {0 = REG_DP_ST1}},
	{0xffff0000, 0x760a0000, .Push, OP_TYPE_PUSH, 2, false, 1, {0 = REG_IFR}},
	{0xffff0000, 0x760b0000, .Push, OP_TYPE_PUSH, 2, false, 1, {0 = REG_DP}},
	{0xffff0000, 0x760c0000, .Push, OP_TYPE_PUSH, 2, false, 1, {0 = REG_AR5_AR4}},
	{0xffff0000, 0x760d0000, .Push, OP_TYPE_PUSH, 2, false, 1, {0 = REG_AR1_AR0}},
	{0xffff0000, 0x760e0000, .Push, OP_TYPE_PUSH, 2, false, 1, {0 = REG_DBGIER}},
	{0xffff0000, 0x760f0000, .Push, OP_TYPE_PUSH, 2, false, 1, {0 = REG_AR3_AR2}},
	{0xffff0000, 0x76100000, .Lrete, OP_TYPE_RET, 2, false, 0, {}},
	{0xffff0000, 0x76110000, .Pop, OP_TYPE_POP, 2, false, 1, {0 = REG_P}},
	{0xffff0000, 0x76120000, .Pop, OP_TYPE_POP, 2, false, 1, {0 = REG_DBGIER}},
	{0xffff0000, 0x76130000, .Pop, OP_TYPE_POP, 2, false, 1, {0 = REG_ST0}},
	{0xffff0000, 0x76140000, .Lret, OP_TYPE_RET, 2, false, 0, {}},
	{0xffff0000, 0x76150000, .Pop, OP_TYPE_POP, 2, false, 1, {0 = REG_T_ST0}},
	{0xffff0000, 0x76160000, .Intr, OP_TYPE_SWI, 2, false, 1, {0 = REG_NMI}},
	{0xffff0000, 0x76170000, .Nasp, OP_TYPE_SUB, 2, false, 0, {}},
	{0xffff0000, 0x76180000, .Push, OP_TYPE_PUSH, 2, false, 1, {0 = REG_ST0}},
	{0xffff0000, 0x76190000, .Push, OP_TYPE_PUSH, 2, false, 1, {0 = REG_T_ST0}},
	{0xffff0000, 0x761a0000, .Edis, OP_TYPE_MOV, 2, false, 0, {}},
	{0xffff0000, 0x761b0000, .Asp, OP_TYPE_ADD, 2, false, 0, {}},
	{0xffff0000, 0x761c0000, .Intr, OP_TYPE_SWI, 2, false, 1, {0 = REG_EMUINT}},
	{0xffff0000, 0x761d0000, .Push, OP_TYPE_PUSH, 2, false, 1, {0 = REG_P}},
	{0xffff0000, 0x761f0000, .Movw, OP_TYPE_MOV, 4, false, 2, {0 = REG_DP, 1 = U16_0}},
	{0xffff0000, 0x76200000, .Lb, OP_TYPE_RJMP, 2, false, 1, {0 = AT_XAR_NONE_7}},
	{0xffff0000, 0x76210000, .Idle, OP_TYPE_SYNC, 2, false, 0, {}},
	{0xffff0000, 0x76220000, .Eallow, OP_TYPE_MOV, 2, false, 0, {}},
	{0xffff0000, 0x76230000, .Or, OP_TYPE_OR, 4, false, 2, {0 = REG_IER, 1 = U16_0}},
	{0xffff0000, 0x76240000, .Estop1, OP_TYPE_TRAP, 2, false, 0, {}},
	{0xffff0000, 0x76250000, .Estop0, OP_TYPE_TRAP, 2, false, 0, {}},
	{0xffff0000, 0x76260000, .And, OP_TYPE_AND, 4, false, 2, {0 = REG_IER, 1 = U16_0}},
	{0xffff0000, 0x76270000, .Or, OP_TYPE_OR, 4, false, 2, {0 = REG_IFR, 1 = U16_0}},
	{0xffff0000, 0x762f0000, .And, OP_TYPE_AND, 4, false, 2, {0 = REG_IFR, 1 = U16_0}},
	{0xffff0000, 0x763f0000, .Iack, OP_TYPE_IO, 4, false, 1, {0 = U16_0}},
	{0xffc00000, 0x76400000, .Lcr, OP_TYPE_CALL, 4, false, 1, {0 = PMA22}},
	{0xffc00000, 0x76800000, .Movl, OP_TYPE_MOV, 4, false, 2, {0 = REG_XAR6, 1 = U22_0}},
	{0xffc00000, 0x76c00000, .Movl, OP_TYPE_MOV, 4, false, 2, {0 = REG_XAR7, 1 = U22_0}},
	{0xffc00000, 0x8d000000, .Movl, OP_TYPE_MOV, 4, false, 2, {0 = REG_XAR0, 1 = U22_0}},
	{0xffc00000, 0x8d400000, .Movl, OP_TYPE_MOV, 4, false, 2, {0 = REG_XAR1, 1 = U22_0}},
	{0xffc00000, 0x8d800000, .Movl, OP_TYPE_MOV, 4, false, 2, {0 = REG_XAR2, 1 = U22_0}},
	{0xffc00000, 0x8dc00000, .Movl, OP_TYPE_MOV, 4, false, 2, {0 = REG_XAR3, 1 = U22_0}},
	{0xffc00000, 0x8f000000, .Movl, OP_TYPE_MOV, 4, false, 2, {0 = REG_XAR4, 1 = U22_0}},
	{0xffc00000, 0x8f400000, .Movl, OP_TYPE_MOV, 4, false, 2, {0 = REG_XAR5, 1 = U22_0}},
	{0xff000000, 0x77000000, .Nop, OP_TYPE_NOP, 2, false, 1, {0 = LOC16_16}},
	{0xf8000000, 0x78000000, .Mov, OP_TYPE_MOV, 2, false, 2, {0 = LOC16_16, 1 = ARN_24}},
	{0xffff0000, 0x80be0000, .Pop, OP_TYPE_POP, 2, false, 1, {0 = REG_AR7}},
	{0xff000000, 0x80000000, .Movz, OP_TYPE_MOV, 2, false, 2, {0 = REG_AR7, 1 = LOC16_16}},
	{0xff000000, 0x81000000, .Add, OP_TYPE_ADD, 2, true, 3, {0 = REG_ACC, 1 = LOC16_16, 2 = SHIFT_BY_0}},
	{0xffff0000, 0x82be0000, .Pop, OP_TYPE_POP, 2, false, 1, {0 = REG_XAR3}},
	{0xff000000, 0x82000000, .Movl, OP_TYPE_MOV, 2, false, 2, {0 = REG_XAR3, 1 = LOC32_16}},
	{0xffff0000, 0x83be0000, .Pop, OP_TYPE_POP, 2, false, 1, {0 = REG_XAR5}},
	{0xff000000, 0x83000000, .Movl, OP_TYPE_MOV, 2, false, 2, {0 = REG_XAR5, 1 = LOC32_16}},
	{0xff000000, 0x84000000, .Xmac, OP_TYPE_MUL, 4, false, 3, {0 = REG_P, 1 = LOC16_16, 2 = PMA_DATA}},
	{0xffff0000, 0x86be0000, .Pop, OP_TYPE_POP, 2, false, 1, {0 = REG_XAR2}},
	{0xff000000, 0x85000000, .Mov, OP_TYPE_MOV, 2, true, 2, {0 = REG_ACC, 1 = LOC16_16}},
	{0xff000000, 0x86000000, .Movl, OP_TYPE_MOV, 2, false, 2, {0 = REG_XAR2, 1 = LOC32_16}},
	{0xffff0000, 0x87be0000, .Pop, OP_TYPE_POP, 2, false, 1, {0 = REG_XT}},
	{0xff000000, 0x87000000, .Movl, OP_TYPE_MOV, 2, false, 2, {0 = REG_XT, 1 = LOC32_16}},
	{0xffff0000, 0x88be0000, .Pop, OP_TYPE_POP, 2, false, 1, {0 = REG_AR6}},
	{0xff000000, 0x88000000, .Movz, OP_TYPE_MOV, 2, false, 2, {0 = REG_AR6, 1 = LOC16_16}},
	{0xff000000, 0x89000000, .And, OP_TYPE_AND, 2, true, 2, {0 = REG_ACC, 1 = LOC16_16}},
	{0xffff0000, 0x8abe0000, .Pop, OP_TYPE_POP, 2, false, 1, {0 = REG_XAR4}},
	{0xff000000, 0x8a000000, .Movl, OP_TYPE_MOV, 2, false, 2, {0 = REG_XAR4, 1 = LOC32_16}},
	{0xffff0000, 0x8bbe0000, .Pop, OP_TYPE_POP, 2, false, 1, {0 = REG_XAR1}},
	{0xff000000, 0x8b000000, .Movl, OP_TYPE_MOV, 2, false, 2, {0 = REG_XAR1, 1 = LOC32_16}},
	{0xff000000, 0x8c000000, .Mpy, OP_TYPE_MUL, 4, false, 3, {0 = REG_P, 1 = LOC16_16, 2 = S16_0}},
	{0xffff0000, 0x8ebe0000, .Pop, OP_TYPE_POP, 2, false, 1, {0 = REG_XAR0}},
	{0xff000000, 0x8e000000, .Movl, OP_TYPE_MOV, 2, false, 2, {0 = REG_XAR0, 1 = LOC32_16}},
	{0xffc00000, 0x8f800000, .Bar, OP_TYPE_CJMP, 4, false, 4, {0 = RELATIVE16_0, 1 = ARN_19, 2 = ARN_16, 3 = COND_EQ}},
	{0xffc00000, 0x8fc00000, .Bar, OP_TYPE_CJMP, 4, false, 4, {0 = RELATIVE16_0, 1 = ARN_19, 2 = ARN_16, 3 = COND_NEQ}},
	{0xfe000000, 0x90000000, .Andb, OP_TYPE_AND, 2, false, 2, {0 = AX_24, 1 = U8_16}},
	{0xfe000000, 0x92000000, .Mov, OP_TYPE_MOV, 2, false, 2, {0 = AX_24, 1 = LOC16_16}},
	{0xfe000000, 0x94000000, .Add, OP_TYPE_ADD, 2, false, 2, {0 = AX_24, 1 = LOC16_16}},
	{0xfe000000, 0x96000000, .Mov, OP_TYPE_MOV, 2, false, 2, {0 = LOC16_16, 1 = AX_24}},
	{0xfe000000, 0x98000000, .Or, OP_TYPE_OR, 2, false, 2, {0 = LOC16_16, 1 = AX_24}},
	{0xfe000000, 0x9a000000, .Movb, OP_TYPE_MOV, 2, false, 2, {0 = AX_24, 1 = U8_16}},
	{0xfe000000, 0x9c000000, .Addb, OP_TYPE_ADD, 2, false, 2, {0 = AX_24, 1 = S8_16}},
	{0xfe000000, 0x9e000000, .Sub, OP_TYPE_SUB, 2, false, 2, {0 = AX_24, 1 = LOC16_16}},
	{0xffff0000, 0xa0bd0000, .Push, OP_TYPE_PUSH, 2, false, 1, {0 = REG_XAR5}},
	{0xff000000, 0xa0000000, .Movl, OP_TYPE_MOV, 2, false, 2, {0 = LOC32_16, 1 = REG_XAR5}},
	{0xffff0000, 0xa2bd0000, .Push, OP_TYPE_PUSH, 2, false, 1, {0 = REG_XAR3}},
	{0xff000000, 0xa2000000, .Movl, OP_TYPE_MOV, 2, false, 2, {0 = LOC32_16, 1 = REG_XAR3}},
	{0xff000000, 0xa3000000, .Movl, OP_TYPE_MOV, 2, false, 2, {0 = REG_P, 1 = LOC32_16}},
	{0xff000000, 0xa4000000, .Xmacd, OP_TYPE_MUL, 4, false, 3, {0 = REG_P, 1 = LOC16_16, 2 = PMA_DATA}},
	{0xff000000, 0xa5000000, .Dmov, OP_TYPE_MOV, 2, true, 1, {0 = LOC16_16}},
	{0xff000000, 0xa6000000, .Movdl, OP_TYPE_MOV, 2, true, 2, {0 = REG_XT, 1 = LOC32_16}},
	{0xff000000, 0xa7000000, .Movad, OP_TYPE_MOV, 2, false, 2, {0 = REG_T, 1 = LOC16_16}},
	{0xffff0000, 0xa8bd0000, .Push, OP_TYPE_PUSH, 2, false, 1, {0 = REG_XAR4}},
	{0xff000000, 0xa8000000, .Movl, OP_TYPE_MOV, 2, false, 2, {0 = LOC32_16, 1 = REG_XAR4}},
	{0xff000000, 0xa9000000, .Movl, OP_TYPE_MOV, 2, false, 2, {0 = LOC32_16, 1 = REG_P}},
	{0xffff0000, 0xaabd0000, .Push, OP_TYPE_PUSH, 2, false, 1, {0 = REG_XAR2}},
	{0xff000000, 0xaa000000, .Movl, OP_TYPE_MOV, 2, false, 2, {0 = LOC32_16, 1 = REG_XAR2}},
	{0xffff0000, 0xabbd0000, .Push, OP_TYPE_PUSH, 2, false, 1, {0 = REG_XT}},
	{0xff000000, 0xab000000, .Movl, OP_TYPE_MOV, 2, false, 2, {0 = LOC32_16, 1 = REG_XT}},
	{0xff000000, 0xac000000, .Xpread, OP_TYPE_LOAD, 4, false, 2, {0 = LOC16_16, 1 = PMA_DATA}},
	{0xff000000, 0xae000000, .Sub, OP_TYPE_SUB, 2, true, 3, {0 = REG_ACC, 1 = LOC16_16, 2 = SHIFT_BY_0}},
	{0xff000000, 0xaf000000, .Or, OP_TYPE_OR, 2, true, 2, {0 = REG_ACC, 1 = LOC16_16}},
	{0xff000000, 0xb0000000, .Uout, OP_TYPE_IO, 4, false, 2, {0 = PORT, 1 = LOC16_16}},
	{0xff000000, 0xb1000000, .Mov, OP_TYPE_MOV, 2, true, 3, {0 = LOC16_16, 1 = REG_ACC, 2 = SHIFT_BY_1}},
	{0xffff0000, 0xb2bd0000, .Push, OP_TYPE_PUSH, 2, false, 1, {0 = REG_XAR1}},
	{0xff000000, 0xb2000000, .Movl, OP_TYPE_MOV, 2, false, 2, {0 = LOC32_16, 1 = REG_XAR1}},
	{0xff800000, 0xb5000000, .Rptb, OP_TYPE_REP, 4, false, 2, {0 = U7_16, 1 = LOC16_0}},
	{0xff800000, 0xb5800000, .Rptb, OP_TYPE_REP, 4, false, 2, {0 = U7_16, 1 = U16_0}},
	{0xff000000, 0xb3000000, .Movh, OP_TYPE_MOV, 2, true, 3, {0 = LOC16_16, 1 = REG_ACC, 2 = SHIFT_BY_1}},
	{0xff000000, 0xb4000000, .In, OP_TYPE_IO, 4, false, 2, {0 = LOC16_16, 1 = PORT}},
	{0xff000000, 0xb6000000, .Movb, OP_TYPE_MOV, 2, false, 2, {0 = REG_XAR7, 1 = U8_16}},
	{0xff000000, 0xb7000000, .Xor, OP_TYPE_XOR, 2, true, 2, {0 = REG_ACC, 1 = LOC16_16}},
	{0xfc000000, 0xb8000000, .Movz, OP_TYPE_MOV, 2, false, 2, {0 = REG_DP, 1 = U10_16}},
	{0xff000000, 0xbc000000, .Out, OP_TYPE_IO, 4, false, 2, {0 = PORT, 1 = LOC16_16}},
	{0xff000000, 0xbe000000, .Movb, OP_TYPE_MOV, 2, false, 2, {0 = REG_XAR6, 1 = U8_16}},
	{0xfe000000, 0xc0000000, .And, OP_TYPE_AND, 2, false, 2, {0 = LOC16_16, 1 = AX_24}},
	{0xffff0000, 0xc2bd0000, .Push, OP_TYPE_PUSH, 2, false, 1, {0 = REG_XAR6}},
	{0xff000000, 0xc2000000, .Movl, OP_TYPE_MOV, 2, false, 2, {0 = LOC32_16, 1 = REG_XAR6}},
	{0xffff0000, 0xc3bd0000, .Push, OP_TYPE_PUSH, 2, false, 1, {0 = REG_XAR7}},
	{0xff000000, 0xc3000000, .Movl, OP_TYPE_MOV, 2, false, 2, {0 = LOC32_16, 1 = REG_XAR7}},
	{0xffff0000, 0xc4be0000, .Pop, OP_TYPE_POP, 2, false, 1, {0 = REG_XAR6}},
	{0xff000000, 0xc4000000, .Movl, OP_TYPE_MOV, 2, false, 2, {0 = REG_XAR6, 1 = LOC32_16}},
	{0xffff0000, 0xc5be0000, .Pop, OP_TYPE_POP, 2, false, 1, {0 = REG_XAR7}},
	{0xff000000, 0xc5000000, .Movl, OP_TYPE_MOV, 2, false, 2, {0 = REG_XAR7, 1 = LOC32_16}},
	{0xfe000000, 0xc6000000, .Movb, OP_TYPE_MOV, 2, false, 2, {0 = AX_LSB_24, 1 = LOC16_16}},
	{0xfe000000, 0xc8000000, .Movb, OP_TYPE_MOV, 2, false, 2, {0 = LOC16_16, 1 = AX_MSB_24}},
	{0xfe000000, 0xca000000, .Or, OP_TYPE_OR, 2, false, 2, {0 = AX_24, 1 = LOC16_16}},
	{0xfe000000, 0xcc000000, .And, OP_TYPE_AND, 4, false, 3, {0 = AX_24, 1 = LOC16_16, 2 = U16_0}},
	{0xfe000000, 0xce000000, .And, OP_TYPE_AND, 2, false, 2, {0 = AX_24, 1 = LOC16_16}},
	{0xff000000, 0xd6000000, .Movb, OP_TYPE_MOV, 2, false, 2, {0 = REG_AR6, 1 = U8_16}},
	{0xff000000, 0xd7000000, .Movb, OP_TYPE_MOV, 2, false, 2, {0 = REG_AR7, 1 = U8_16}},
	{0xf8000000, 0xd0000000, .Movb, OP_TYPE_MOV, 2, false, 2, {0 = XARN_24, 1 = U8_16}},
	{0xf8800000, 0xd8000000, .Addb, OP_TYPE_ADD, 2, false, 2, {0 = XARN_24, 1 = U7_16}},
	{0xf8800000, 0xd8800000, .Subb, OP_TYPE_SUB, 2, false, 2, {0 = XARN_24, 1 = U7_16}},
	{0xfe000000, 0xea000000, .Subr, OP_TYPE_SUB, 2, false, 2, {0 = LOC16_16, 1 = AX_24}},
	{0xff000000, 0xec000000, .Sbf, OP_TYPE_CJMP, 2, false, 2, {0 = RELATIVE8_16, 1 = COND_EQ}},
	{0xff000000, 0xed000000, .Sbf, OP_TYPE_CJMP, 2, false, 2, {0 = RELATIVE8_16, 1 = COND_NEQ}},
	{0xff000000, 0xee000000, .Sbf, OP_TYPE_CJMP, 2, false, 2, {0 = RELATIVE8_16, 1 = COND_TC}},
	{0xff000000, 0xef000000, .Sbf, OP_TYPE_CJMP, 2, false, 2, {0 = RELATIVE8_16, 1 = COND_NTC}},
	{0xfe000000, 0xf0000000, .Xorb, OP_TYPE_XOR, 2, false, 2, {0 = AX_24, 1 = U8_16}},
	{0xfe000000, 0xf2000000, .Xor, OP_TYPE_XOR, 2, false, 2, {0 = LOC16_16, 1 = AX_24}},
	{0xff000000, 0xf4000000, .Mov, OP_TYPE_STORE, 4, true, 2, {0 = DMA, 1 = LOC16_16}},
	{0xff000000, 0xf5000000, .Mov, OP_TYPE_LOAD, 4, true, 2, {0 = LOC16_16, 1 = DMA}},
	{0xff000000, 0xf6000000, .Rpt, OP_TYPE_REP, 2, false, 1, {0 = U8_16}},
	{0xff000000, 0xf7000000, .Rpt, OP_TYPE_REP, 2, false, 1, {0 = LOC16_16}},
	{0xfc000000, 0xf8000000, .Mov, OP_TYPE_MOV, 2, false, 2, {0 = REG_DP, 1 = U10_16}},
	{0xff000000, 0xfc000000, .Adrk, OP_TYPE_ADD, 2, false, 1, {0 = U8_16}},
	{0xff000000, 0xfd000000, .Sbrk, OP_TYPE_SUB, 2, false, 1, {0 = U8_16}},
	{0xff800000, 0xfe000000, .Addb, OP_TYPE_ADD, 2, false, 2, {0 = REG_SP, 1 = U7_16}},
	{0xff800000, 0xfe800000, .Subb, OP_TYPE_SUB, 2, false, 2, {0 = REG_SP, 1 = U7_16}},
	{0xfff00000, 0xff000000, .Sub, OP_TYPE_SUB, 4, false, 3, {0 = REG_ACC, 1 = U16_0, 2 = SHIFT4_16}},
	{0xfffe0000, 0xff600000, .Sxtb, OP_TYPE_MOV, 2, false, 1, {0 = AX_16}},
	{0xfff00000, 0xff100000, .Add, OP_TYPE_ADD, 4, false, 3, {0 = REG_ACC, 1 = U16_0, 2 = SHIFT4_16}},
	{0xfff00000, 0xff200000, .Mov, OP_TYPE_MOV, 4, false, 3, {0 = REG_ACC, 1 = U16_0, 2 = SHIFT4_16}},
	{0xfff00000, 0xff300000, .Lsl, OP_TYPE_SHL, 2, false, 2, {0 = REG_ACC, 1 = SHIFT4_PLUS1_16}},
	{0xfff00000, 0xff400000, .Sfr, OP_TYPE_SAR, 2, false, 2, {0 = REG_ACC, 1 = SHIFT4_PLUS1_16}},
	{0xffff0000, 0xff500000, .Lsl, OP_TYPE_SHL, 2, false, 2, {0 = REG_ACC, 1 = REG_T}},
	{0xffff0000, 0xff510000, .Sfr, OP_TYPE_SAR, 2, false, 2, {0 = REG_ACC, 1 = REG_T}},
	{0xffff0000, 0xff520000, .Ror, OP_TYPE_ROR, 2, true, 1, {0 = REG_ACC}},
	{0xffff0000, 0xff530000, .Rol, OP_TYPE_ROL, 2, true, 1, {0 = REG_ACC}},
	{0xffff0000, 0xff540000, .Neg, OP_TYPE_NOT, 2, false, 1, {0 = REG_ACC}},
	{0xffff0000, 0xff550000, .Not, OP_TYPE_NOT, 2, false, 1, {0 = REG_ACC}},
	{0xffff0000, 0xff560000, .Abs, OP_TYPE_ABS, 2, false, 1, {0 = REG_ACC}},
	{0xffff0000, 0xff570000, .Sat, OP_TYPE_MOV, 2, false, 1, {0 = REG_ACC}},
	{0xffff0000, 0xff580000, .Test, OP_TYPE_CMP, 2, false, 1, {0 = REG_ACC}},
	{0xffff0000, 0xff590000, .Cmpl, OP_TYPE_CMP, 2, false, 3, {0 = REG_ACC, 1 = REG_P, 2 = REG_PM}},
	{0xffff0000, 0xff5a0000, .Movl, OP_TYPE_MOV, 2, false, 2, {0 = REG_P, 1 = REG_ACC}},
	{0xfffe0000, 0xff5c0000, .Neg, OP_TYPE_NOT, 2, false, 1, {0 = AX_16}},
	{0xfffe0000, 0xff5e0000, .Not, OP_TYPE_NOT, 2, false, 1, {0 = AX_16}},
	{0xfffe0000, 0xff620000, .Lsr, OP_TYPE_SHR, 2, false, 2, {0 = AX_16, 1 = REG_T}},
	{0xfffe0000, 0xff640000, .Asr, OP_TYPE_SAR, 2, false, 2, {0 = AX_16, 1 = REG_T}},
	{0xfffe0000, 0xff660000, .Lsl, OP_TYPE_SHL, 2, false, 2, {0 = AX_16, 1 = REG_T}},
	{0xfff80000, 0xff680000, .Spm, OP_TYPE_MOV, 2, false, 1, {0 = PM_SHIFT}},
	{0xfff80000, 0xff700000, .Norm, OP_TYPE_MOV, 2, false, 2, {0 = REG_ACC, 1 = AT_XAR_MOD_DEC_FIELD}},
	{0xfff80000, 0xff780000, .Norm, OP_TYPE_MOV, 2, false, 2, {0 = REG_ACC, 1 = AT_XAR_MOD_INC_FIELD}},
	{0xffe00000, 0xff800000, .Lsl, OP_TYPE_SHL, 2, false, 2, {0 = AX_20, 1 = SHIFT4_PLUS1_16}},
	{0xffe00000, 0xffa00000, .Asr, OP_TYPE_SAR, 2, false, 2, {0 = AX_20, 1 = SHIFT4_PLUS1_16}},
	{0xffe00000, 0xffc00000, .Lsr, OP_TYPE_SHR, 2, false, 2, {0 = AX_20, 1 = SHIFT4_PLUS1_16}},
	{0xfff00000, 0xffe00000, .B, OP_TYPE_CJMP, 4, false, 2, {0 = RELATIVE16_0, 1 = COND_16}},
	{0xffff0000, 0xe5020000, .Vcadd, OP_TYPE_ADD, 2, false, 4, {0 = REG_VR5, 1 = REG_VR4, 2 = REG_VR3, 3 = REG_VR2}},
	{0xffff0000, 0xe5010000, .Vcmac, OP_TYPE_MUL, 2, false, 6, {0 = REG_VR5, 1 = REG_VR4, 2 = REG_VR3, 3 = REG_VR2, 4 = REG_VR1, 5 = REG_VR0}},
	{0xffff0000, 0xe50f0000, .Vccmac, OP_TYPE_MUL, 2, false, 6, {0 = REG_VR5, 1 = REG_VR4, 2 = REG_VR3, 3 = REG_VR2, 4 = REG_VR1, 5 = REG_VR0}},
	{0xfffffff8, 0xe6f20b08, .Vdec, OP_TYPE_SUB, 4, false, 1, {0 = SELECT3_VR0_LOW_0}},
	{0xfffffe00, 0xe6810400, .Vgfacc, OP_TYPE_ADD, 4, false, 3, {0 = SELECT3_VR0_3, 1 = SELECT3_VR0_0, 2 = REG_VR7}},
	{0xfffffe00, 0xe6802200, .Vgfmac4, OP_TYPE_MUL, 4, false, 3, {0 = SELECT3_VR0_6, 1 = SELECT3_VR0_3, 2 = SELECT3_VR0_0}},
	{0xfffffe00, 0xe6802000, .Vgfmpy4, OP_TYPE_MUL, 4, false, 3, {0 = SELECT3_VR0_6, 1 = SELECT3_VR0_3, 2 = SELECT3_VR0_0}},
	{0xfff00000, 0xe5700000, .Vitdhaddsub, OP_TYPE_ADD, 2, false, 4, {0 = REG_VR4, 1 = REG_VR3, 2 = REG_VR2, 3 = SELECT4_VR0_16}},
	{0xfff00000, 0xe5f00000, .Vitdhsubadd, OP_TYPE_SUB, 2, false, 4, {0 = REG_VR4, 1 = REG_VR3, 2 = REG_VR2, 3 = SELECT4_VR0_16}},
	{0xfff00000, 0xe5300000, .Vitdladdsub, OP_TYPE_ADD, 2, false, 4, {0 = REG_VR4, 1 = REG_VR3, 2 = REG_VR2, 3 = SELECT4_VR0_16}},
	{0xfff00000, 0xe5e00000, .Vitdlsubadd, OP_TYPE_SUB, 2, false, 4, {0 = REG_VR4, 1 = REG_VR3, 2 = REG_VR2, 3 = SELECT4_VR0_16}},
	{0xffff0000, 0xe52b0000, .Vcfft1, OP_TYPE_MOV, 2, false, 3, {0 = REG_VR2, 1 = REG_VR5, 2 = REG_VR4}},
	{0xffff0000, 0xe5f30000, .Vitdhsubadd, OP_TYPE_SUB, 2, false, 4, {0 = REG_VR4, 1 = REG_VR3, 2 = REG_VR2, 3 = REG_VR3}},
	{0xffff0000, 0xe5310000, .Vitdladdsub, OP_TYPE_ADD, 2, false, 4, {0 = REG_VR4, 1 = REG_VR3, 2 = REG_VR2, 3 = REG_VR1}},
	{0xffff0000, 0xe5330000, .Vitdladdsub, OP_TYPE_ADD, 2, false, 4, {0 = REG_VR4, 1 = REG_VR3, 2 = REG_VR2, 3 = REG_VR3}},
	{0xffff0000, 0xe5350000, .Vitdladdsub, OP_TYPE_ADD, 2, false, 4, {0 = REG_VR4, 1 = REG_VR3, 2 = REG_VR2, 3 = REG_VR5}},
	{0xffff0000, 0xe5370000, .Vitdladdsub, OP_TYPE_ADD, 2, false, 4, {0 = REG_VR4, 1 = REG_VR3, 2 = REG_VR2, 3 = REG_VR7}},
	{0xffff0000, 0xe5410000, .Vsetshr, OP_TYPE_SHR, 2, false, 1, {0 = IS_1}},
	{0xffff0000, 0xe54b0000, .Vsetshr, OP_TYPE_SHR, 2, false, 1, {0 = IS_11}},
	{0xffff0000, 0xe54d0000, .Vsetshr, OP_TYPE_SHR, 2, false, 1, {0 = IS_13}},
	{0xffff0000, 0xe54f0000, .Vsetshr, OP_TYPE_SHR, 2, false, 1, {0 = IS_15}},
	{0xffff0000, 0xe5510000, .Vsetshr, OP_TYPE_SHR, 2, false, 1, {0 = IS_17}},
	{0xffff0000, 0xe5530000, .Vsetshr, OP_TYPE_SHR, 2, false, 1, {0 = IS_19}},
	{0xffff0000, 0xe5550000, .Vsetshr, OP_TYPE_SHR, 2, false, 1, {0 = IS_21}},
	{0xffff0000, 0xe5570000, .Vsetshr, OP_TYPE_SHR, 2, false, 1, {0 = IS_23}},
	{0xffff0000, 0xe5590000, .Vsetshr, OP_TYPE_SHR, 2, false, 1, {0 = IS_25}},
	{0xffff0000, 0xe55b0000, .Vsetshr, OP_TYPE_SHR, 2, false, 1, {0 = IS_27}},
	{0xffff0000, 0xe55d0000, .Vsetshr, OP_TYPE_SHR, 2, false, 1, {0 = IS_29}},
	{0xffff0000, 0xe5430000, .Vsetshr, OP_TYPE_SHR, 2, false, 1, {0 = IS_3}},
	{0xffff0000, 0xe5450000, .Vsetshr, OP_TYPE_SHR, 2, false, 1, {0 = IS_5}},
	{0xffff0000, 0xe5470000, .Vsetshr, OP_TYPE_SHR, 2, false, 1, {0 = IS_7}},
	{0xffff0000, 0xe5490000, .Vsetshr, OP_TYPE_SHR, 2, false, 1, {0 = IS_9}},
	{0xffff0000, 0xe52b0000, .Vcfft1, OP_TYPE_MOV, 2, false, 3, {0 = REG_VR2, 1 = REG_VR5, 2 = REG_VR4}},
	{0xffff0000, 0xe52d0000, .Vclrcrcmsgflip, OP_TYPE_MOV, 2, false, 0, {}},
	{0xffff0000, 0xe5410000, .Vsetshr, OP_TYPE_SHR, 2, false, 1, {0 = IS_1}},
	{0xffff0000, 0xe54b0000, .Vsetshr, OP_TYPE_SHR, 2, false, 1, {0 = IS_11}},
	{0xffff0000, 0xe54d0000, .Vsetshr, OP_TYPE_SHR, 2, false, 1, {0 = IS_13}},
	{0xffff0000, 0xe5570000, .Vsetshr, OP_TYPE_SHR, 2, false, 1, {0 = IS_23}},
	{0xffff0000, 0xe5430000, .Vsetshr, OP_TYPE_SHR, 2, false, 1, {0 = IS_3}},
	{0xffff0000, 0xe5450000, .Vsetshr, OP_TYPE_SHR, 2, false, 1, {0 = IS_5}},
	{0xffff0000, 0xe5470000, .Vsetshr, OP_TYPE_SHR, 2, false, 1, {0 = IS_7}},
	{0xffff0000, 0xe5490000, .Vsetshr, OP_TYPE_SHR, 2, false, 1, {0 = IS_9}},
	{0xfff00000, 0xe7700000, .Vmovxi, OP_TYPE_MOV, 4, false, 2, {0 = SELECT4_VR0_0, 1 = SPLIT_U16}},
	{0xfff00000, 0xe7e00000, .Vmovix, OP_TYPE_MOV, 4, false, 2, {0 = SELECT4_VR0_0, 1 = SPLIT_U16}},
	{0xfff00000, 0xe7f00000, .Vmovzi, OP_TYPE_MOV, 4, false, 2, {0 = SELECT4_VR0_0, 1 = SPLIT_U16}},
	{0xfff00000, 0xa1000000, .Vcflip, OP_TYPE_REV, 2, false, 1, {0 = SELECT4_VR0_16}},
	{0xfff00000, 0xa1100000, .Vccon, OP_TYPE_MOV, 2, false, 1, {0 = SELECT4_VR0_16}},
	{0xfff00000, 0xa1200000, .Vbitflip, OP_TYPE_REV, 2, false, 1, {0 = SELECT4_VR0_16}},
	{0xff000000, 0xbd000000, .Vmov32, OP_TYPE_MOV, 4, false, 2, {0 = DMA, 1 = LOC32_16}},
	{0xff000000, 0xbf000000, .Vmov32, OP_TYPE_MOV, 4, false, 2, {0 = LOC32_16, 1 = DMA}},
	{0xffff0000, 0xe5060000, .Vsaton, OP_TYPE_MOV, 2, false, 0, {}},
	{0xffff0000, 0xe5070000, .Vsatoff, OP_TYPE_MOV, 2, false, 0, {}},
	{0xffff0000, 0xe5080000, .Vrndon, OP_TYPE_MOV, 2, false, 0, {}},
	{0xffff0000, 0xe5090000, .Vrndoff, OP_TYPE_MOV, 2, false, 0, {}},
	{0xffff0000, 0xe50c0000, .Vitbm2, OP_TYPE_CMP, 2, false, 1, {0 = REG_VR0}},
	{0xffff0000, 0xe50d0000, .Vitbm3, OP_TYPE_CMP, 2, false, 3, {0 = REG_VR0, 1 = REG_VR1, 2 = REG_VR2}},
	{0xfff00000, 0xe5100000, .Vneg, OP_TYPE_CPL, 2, false, 1, {0 = SELECT4_VR0_16}},
	{0xffff0000, 0xe5200000, .Vclrdive, OP_TYPE_MOV, 2, false, 0, {}},
	{0xffff0000, 0xe5210000, .Vsetcpack, OP_TYPE_MOV, 2, false, 0, {}},
	{0xffff0000, 0xe5220000, .Vclrcpack, OP_TYPE_MOV, 2, false, 0, {}},
	{0xffff0000, 0xe5230000, .Vsetopack, OP_TYPE_MOV, 2, false, 0, {}},
	{0xffff0000, 0xe5240000, .Vcrcclr, OP_TYPE_MOV, 2, false, 0, {}},
	{0xffff0000, 0xe5250000, .Vclropack, OP_TYPE_MOV, 2, false, 0, {}},
	{0xffff0000, 0xe5260000, .Vitstage, OP_TYPE_MOV, 2, false, 0, {}},
	{0xffff0000, 0xe5270000, .Vnop, OP_TYPE_NOP, 2, false, 0, {}},
	{0xffff0000, 0xe5290000, .Vtclear, OP_TYPE_MOV, 2, false, 0, {}},
	{0xffff0000, 0xe52c0000, .Vsetcrcmsgflip, OP_TYPE_MOV, 2, false, 0, {}},
	{0xffff0000, 0xe52d0000, .Vclrcrcmsgflip, OP_TYPE_MOV, 2, false, 0, {}},
	{0xffe00000, 0xe5400000, .Vsetshr, OP_TYPE_SHR, 2, false, 1, {0 = U5_16}},
	{0xffe00000, 0xe5c00000, .Vsetshl, OP_TYPE_SHL, 2, false, 1, {0 = U5_16}},
	{0xfffe0000, 0xa1300000, .Vcfft2, OP_TYPE_MUL, 2, false, 7, {0 = REG_VR7, 1 = REG_VR6, 2 = REG_VR4, 3 = REG_VR2, 4 = REG_VR1, 5 = REG_VR0, 6 = U1_16}},
	{0xfffe0000, 0xa1320000, .Vcfft3, OP_TYPE_MUL, 2, false, 6, {0 = REG_VR5, 1 = REG_VR4, 2 = REG_VR3, 3 = REG_VR2, 4 = REG_VR0, 5 = U1_16}},
	{0xfffe0000, 0xa1340000, .Vcfft4, OP_TYPE_MUL, 2, false, 5, {0 = REG_VR4, 1 = REG_VR2, 2 = REG_VR1, 3 = REG_VR0, 4 = U1_16}},
	{0xfffe0000, 0xa1360000, .Vcfft8, OP_TYPE_MUL, 2, false, 3, {0 = REG_VR3, 1 = REG_VR2, 2 = U1_16}},
	{0xfffe0000, 0xa1380000, .Vcfft9, OP_TYPE_MUL, 2, false, 7, {0 = REG_VR5, 1 = REG_VR4, 2 = REG_VR3, 3 = REG_VR2, 4 = REG_VR1, 5 = REG_VR0, 6 = U1_16}},
	{0xfffe0000, 0xa13a0000, .Vcfft10, OP_TYPE_MUL, 2, false, 7, {0 = REG_VR7, 1 = REG_VR6, 2 = REG_VR3, 3 = REG_VR2, 4 = REG_VR1, 5 = REG_VR0, 6 = U1_16}},
	{0xfffff000, 0xe2040000, .Vmov32, OP_TYPE_STORE, 4, false, 2, {0 = LOC32_0, 1 = SELECT4_VR0_8}},
	{0xfffffc00, 0xe2050000, .Vmov32, OP_TYPE_STORE, 4, false, 2, {0 = LOC32_0, 1 = SELECT2_VT0_8}},
	{0xffffff00, 0xe2060000, .Vmov32, OP_TYPE_STORE, 4, false, 2, {0 = LOC32_0, 1 = REG_VCRC}},
	{0xffffff00, 0xe2060100, .Vmov32, OP_TYPE_STORE, 4, false, 2, {0 = LOC16_0, 1 = REG_VCRCPOLY}},
	{0xffffff00, 0xe2060200, .Vmov32, OP_TYPE_STORE, 4, false, 2, {0 = LOC16_0, 1 = REG_VCRCSIZE}},
	{0xfffff000, 0xe2070000, .Vcmpy, OP_TYPE_MUL, 4, false, 7, {0 = REG_VR3, 1 = REG_VR2, 2 = REG_VR1, 3 = REG_VR0, 4 = WITH_VMOV32, 5 = LOC32_0, 6 = SELECT4_VR0_8}},
	{0xfffff000, 0xe2071000, .Vccmpy, OP_TYPE_MUL, 4, false, 7, {0 = REG_VR3, 1 = REG_VR2, 2 = REG_VR1, 3 = REG_VR0, 4 = WITH_VMOV32, 5 = LOC32_0, 6 = SELECT4_VR0_8}},
	{0xfffffe00, 0xe2072000, .Vcfft2, OP_TYPE_MUL, 4, false, 10, {0 = REG_VR7, 1 = REG_VR6, 2 = REG_VR4, 3 = REG_VR2, 4 = REG_VR1, 5 = REG_VR0, 6 = U1_8, 7 = WITH_VMOV32, 8 = LOC32_0, 9 = REG_VR1}},
	{0xfffffe00, 0xe2072200, .Vcfft5, OP_TYPE_MUL, 4, false, 10, {0 = REG_VR5, 1 = REG_VR4, 2 = REG_VR3, 3 = REG_VR2, 4 = REG_VR1, 5 = REG_VR0, 6 = U1_8, 7 = WITH_VMOV32, 8 = LOC32_0, 9 = REG_VR1}},
	{0xfffffe00, 0xe2072400, .Vcfft6, OP_TYPE_MUL, 4, false, 8, {0 = REG_VR3, 1 = REG_VR2, 2 = REG_VR1, 3 = REG_VR0, 4 = U1_8, 5 = WITH_VMOV32, 6 = LOC32_0, 7 = REG_VR1}},
	{0xfffffe00, 0xe2072600, .Vcfft8, OP_TYPE_MUL, 4, false, 6, {0 = REG_VR3, 1 = REG_VR2, 2 = U1_8, 3 = WITH_VMOV32, 4 = LOC32_0, 5 = REG_VR4}},
	{0xfffffe00, 0xe2072800, .Vcfft9, OP_TYPE_MUL, 4, false, 10, {0 = REG_VR5, 1 = REG_VR4, 2 = REG_VR3, 3 = REG_VR2, 4 = REG_VR1, 5 = REG_VR0, 6 = U1_8, 7 = WITH_VMOV32, 8 = LOC32_0, 9 = REG_VR5}},
	{0xffff0000, 0xe2080000, .Vitdladdsub, OP_TYPE_ADD, 4, false, 7, {0 = REG_VR4, 1 = REG_VR3, 2 = REG_VR2, 3 = SELECT4_VR0_8, 4 = WITH_VMOV32, 5 = LOC32_0, 6 = SELECT4_VR0_12}},
	{0xffff0000, 0xe2090000, .Vitdhaddsub, OP_TYPE_ADD, 4, false, 7, {0 = REG_VR4, 1 = REG_VR3, 2 = REG_VR2, 3 = SELECT4_VR0_8, 4 = WITH_VMOV32, 5 = LOC32_0, 6 = SELECT4_VR0_12}},
	{0xffff0000, 0xe20a0000, .Vitdlsubadd, OP_TYPE_ADD, 4, false, 7, {0 = REG_VR4, 1 = REG_VR3, 2 = REG_VR2, 3 = SELECT4_VR0_8, 4 = WITH_VMOV32, 5 = LOC32_0, 6 = SELECT4_VR0_12}},
	{0xffff0000, 0xe20b0000, .Vitdhsubadd, OP_TYPE_ADD, 4, false, 7, {0 = REG_VR4, 1 = REG_VR3, 2 = REG_VR2, 3 = SELECT4_VR0_8, 4 = WITH_VMOV32, 5 = LOC32_0, 6 = SELECT4_VR0_12}},
	{0xffffff00, 0xe20c0000, .Vtrace, OP_TYPE_MOV, 4, false, 4, {0 = LOC32_0, 1 = REG_VR0, 2 = REG_VT0, 3 = REG_VT1}},
	{0xffffff00, 0xe20d0000, .Vmov32, OP_TYPE_STORE, 4, false, 2, {0 = LOC32_0, 1 = REG_VSTATUS}},
	{0xffffe000, 0xe20e0000, .Vmov32, OP_TYPE_STORE, 4, false, 2, {0 = LOC32_0, 1 = VSM_PAIR}},
	{0xfffff000, 0xe2180000, .Vmov16, OP_TYPE_STORE, 4, false, 2, {0 = LOC16_0, 1 = SELECT4_VR0_LOW_8}},
	{0xfffff000, 0xe2181000, .Vmov16, OP_TYPE_STORE, 4, false, 2, {0 = LOC16_0, 1 = SELECT4_VR0_HIGH_8}},
	{0xfffff000, 0xe2240000, .Vmovd32, OP_TYPE_LOAD, 4, false, 2, {0 = SELECT4_VR0_8, 1 = LOC32_0}},
	{0xffffff00, 0xe2510000, .Vcmac, OP_TYPE_MUL, 4, false, 6, {0 = REG_VR7, 1 = REG_VR6, 2 = REG_VR5, 3 = REG_VR4, 4 = LOC32_0, 5 = AT_XAR_POSTINC_7}},
	{0xffffff00, 0xe2800100, .Vitbm2, OP_TYPE_CMP, 4, false, 2, {0 = REG_VR0, 1 = LOC32_0}},
	{0xffffff00, 0xe2800200, .Vitstage, OP_TYPE_CMP, 4, false, 3, {0 = WITH_VITBM2, 1 = REG_VR0, 2 = LOC32_0}},
	{0xffffe000, 0xe2802000, .Vmov32, OP_TYPE_LOAD, 4, false, 2, {0 = VSM_PAIR, 1 = LOC32_0}},
	{0xffffc000, 0xe2810000, .Vinc, OP_TYPE_ADD, 4, false, 4, {0 = SELECT3_VR0_LOW_8, 1 = WITH_VMOV32, 2 = SELECT3_VR0_11, 3 = LOC32_0}},
	{0xffffc000, 0xe2814000, .Vdec, OP_TYPE_SUB, 4, false, 4, {0 = SELECT3_VR0_LOW_8, 1 = WITH_VMOV32, 2 = SELECT3_VR0_11, 3 = LOC32_0}},
	{0xffffff00, 0xe2b00000, .Vmov32, OP_TYPE_LOAD, 4, false, 2, {0 = REG_VSTATUS, 1 = LOC32_0}},
	{0xffffff00, 0xe2b00100, .Vtrace, OP_TYPE_MOV, 4, false, 7, {0 = REG_VR1, 1 = REG_VR0, 2 = REG_VT0, 3 = REG_VT1, 4 = WITH_VMOV32, 5 = REG_VT0, 6 = LOC32_0}},
	{0xfffffe00, 0xe2b00200, .Vcfft3, OP_TYPE_MUL, 4, false, 9, {0 = REG_VR5, 1 = REG_VR4, 2 = REG_VR3, 3 = REG_VR2, 4 = REG_VR0, 5 = U1_8, 6 = WITH_VMOV32, 7 = REG_VR5, 8 = LOC32_0}},
	{0xfffffe00, 0xe2b00400, .Vcfft4, OP_TYPE_MUL, 4, false, 8, {0 = REG_VR4, 1 = REG_VR2, 2 = REG_VR1, 3 = REG_VR0, 4 = U1_8, 5 = WITH_VMOV32, 6 = REG_VR7, 7 = LOC32_0}},
	{0xfffffe00, 0xe2b00600, .Vcfft7, OP_TYPE_MUL, 4, false, 6, {0 = REG_VR1, 1 = REG_VR0, 2 = U1_8, 3 = WITH_VMOV32, 4 = REG_VR2, 5 = LOC32_0}},
	{0xfffffe00, 0xe2b00800, .Vcfft10, OP_TYPE_MUL, 4, false, 10, {0 = REG_VR7, 1 = REG_VR6, 2 = REG_VR3, 3 = REG_VR2, 4 = REG_VR1, 5 = REG_VR0, 6 = U1_8, 7 = WITH_VMOV32, 8 = REG_VR0, 9 = LOC32_0}},
	{0xffffe000, 0xe2b10000, .Vpack4, OP_TYPE_MOV, 4, false, 3, {0 = SELECT3_VR0_10, 1 = LOC32_0, 2 = U2_8}},
	{0xfffe0000, 0xe2b40000, .Vgfmpy4, OP_TYPE_MUL, 4, false, 6, {0 = VR_SPLIT, 1 = SELECT3_VR0_11, 2 = SELECT3_VR0_8, 3 = WITH_VMOV32, 4 = REG_VR0, 5 = LOC32_0}},
	{0xfffe0000, 0xe2b60000, .Vgfacc, OP_TYPE_ADD, 4, false, 6, {0 = VR_SPLIT, 1 = SELECT3_VR0_11, 2 = REG_VR7, 3 = WITH_VMOV32, 4 = SELECT3_VR0_8, 5 = LOC32_0}},
	{0xfff80000, 0xe2b80000, .Vgfmac4, OP_TYPE_MUL, 4, false, 7, {0 = VR_SPLIT, 1 = SELECT3_VR0_11, 2 = SELECT3_VR0_8, 3 = WITH_VPACK4, 4 = REG_VR0, 5 = LOC32_0, 6 = U2_17}},
	{0xffffff00, 0xe2c10000, .Vcrc32l_1, OP_TYPE_CRYPTO, 4, false, 1, {0 = LOC16_0}},
	{0xffffff00, 0xe2c20000, .Vcrc32h_1, OP_TYPE_CRYPTO, 4, false, 1, {0 = LOC16_0}},
	{0xffffff00, 0xe2c50000, .Vgfinit, OP_TYPE_MOV, 4, false, 1, {0 = LOC16_0}},
	{0xffffff00, 0xe2c50100, .Vsminit, OP_TYPE_MOV, 4, false, 1, {0 = LOC16_0}},
	{0xffffff00, 0xe2c50200, .Vitbm3, OP_TYPE_CMP, 4, false, 3, {0 = REG_VR0_LOW, 1 = REG_VR1_LOW, 2 = LOC32_0}},
	{0xffffff00, 0xe2c50300, .Vitstage, OP_TYPE_CMP, 4, false, 3, {0 = WITH_VMOV16, 1 = REG_VR0_LOW, 2 = LOC32_0}},
	{0xfffff000, 0xe2c90000, .Vmov16, OP_TYPE_LOAD, 4, false, 2, {0 = SELECT4_VR0_LOW_8, 1 = LOC16_0}},
	{0xfffff000, 0xe2c91000, .Vmov16, OP_TYPE_LOAD, 4, false, 2, {0 = SELECT4_VR0_HIGH_8, 1 = LOC16_0}},
	{0xffffff00, 0xe2cb0000, .Vcrc8l_1, OP_TYPE_CRYPTO, 4, false, 1, {0 = LOC16_0}},
	{0xffffff00, 0xe2cb0100, .Vcrc24l_1, OP_TYPE_CRYPTO, 4, false, 1, {0 = LOC16_0}},
	{0xffffff00, 0xe2cb0200, .Vcrc24h_1, OP_TYPE_CRYPTO, 4, false, 1, {0 = LOC16_0}},
	{0xffffff00, 0xe2cb0300, .Vcrc32p2l_1, OP_TYPE_CRYPTO, 4, false, 1, {0 = LOC16_0}},
	{0xffffff00, 0xe2cb0400, .Vcrc32p2h_1, OP_TYPE_CRYPTO, 4, false, 1, {0 = LOC16_0}},
	{0xffffff00, 0xe2cb0500, .Vmov16, OP_TYPE_LOAD, 4, false, 2, {0 = REG_VCRCDSIZE, 1 = LOC16_0}},
	{0xffffff00, 0xe2cb0600, .Vcrcl, OP_TYPE_CRYPTO, 4, false, 1, {0 = LOC16_0}},
	{0xffffff00, 0xe2cb0700, .Vcrch, OP_TYPE_CRYPTO, 4, false, 1, {0 = LOC16_0}},
	{0xffffff00, 0xe2cb0800, .Vmov16, OP_TYPE_LOAD, 4, false, 2, {0 = REG_VCRCPSIZE, 1 = LOC16_0}},
	{0xffffff00, 0xe2cc0000, .Vcrc8h_1, OP_TYPE_CRYPTO, 4, false, 1, {0 = LOC16_0}},
	{0xffffff00, 0xe2ce0000, .Vcrc16p1l_1, OP_TYPE_CRYPTO, 4, false, 1, {0 = LOC16_0}},
	{0xffffff00, 0xe2ce1000, .Vcrc16p2l_1, OP_TYPE_CRYPTO, 4, false, 1, {0 = LOC16_0}},
	{0xffffff00, 0xe2cf0000, .Vcrc16p1h_1, OP_TYPE_CRYPTO, 4, false, 1, {0 = LOC16_0}},
	{0xffffff00, 0xe2cf1000, .Vcrc16p2h_1, OP_TYPE_CRYPTO, 4, false, 1, {0 = LOC16_0}},
	{0xfffff000, 0xe3f00000, .Vmov32, OP_TYPE_LOAD, 4, false, 2, {0 = SELECT4_VR0_8, 1 = LOC32_0}},
	{0xfffff000, 0xe3f01000, .Vxormov32, OP_TYPE_XOR, 4, false, 2, {0 = SELECT4_VR0_8, 1 = LOC16_0}},
	{0xfffffc00, 0xe3f10000, .Vmov32, OP_TYPE_LOAD, 4, false, 2, {0 = SELECT2_VT0_8, 1 = LOC32_0}},
	{0xffffff00, 0xe3f20000, .Vmov32, OP_TYPE_LOAD, 4, false, 2, {0 = REG_VCRC, 1 = LOC32_0}},
	{0xffffff00, 0xe3f20100, .Vmov32, OP_TYPE_LOAD, 4, false, 2, {0 = REG_VCRCPOLY, 1 = LOC16_0}},
	{0xffffff00, 0xe3f20200, .Vmov32, OP_TYPE_LOAD, 4, false, 2, {0 = REG_VCRCSIZE, 1 = LOC16_0}},
	{0xfffff000, 0xe3f60000, .Vcmpy, OP_TYPE_MUL, 4, false, 7, {0 = REG_VR3, 1 = REG_VR2, 2 = REG_VR1, 3 = REG_VR0, 4 = WITH_VMOV32, 5 = SELECT4_VR0_8, 6 = LOC32_0}},
	{0xfffff000, 0xe3f61000, .Vccmpy, OP_TYPE_MUL, 4, false, 7, {0 = REG_VR3, 1 = REG_VR2, 2 = REG_VR1, 3 = REG_VR0, 4 = WITH_VMOV32, 5 = SELECT4_VR0_8, 6 = LOC32_0}},
	{0xfffff000, 0xe3f70000, .Vcmac, OP_TYPE_MUL, 4, false, 9, {0 = REG_VR5, 1 = REG_VR4, 2 = REG_VR3, 3 = REG_VR2, 4 = REG_VR1, 5 = REG_VR0, 6 = WITH_VMOV32, 7 = SELECT4_VR0_8, 8 = LOC32_0}},
	{0xfffff000, 0xe3f71000, .Vccmac, OP_TYPE_MUL, 4, false, 9, {0 = REG_VR5, 1 = REG_VR4, 2 = REG_VR3, 3 = REG_VR2, 4 = REG_VR1, 5 = REG_VR0, 6 = WITH_VMOV32, 7 = SELECT4_VR0_8, 8 = LOC32_0}},
	{0xfffff000, 0xe3f80000, .Vcadd, OP_TYPE_ADD, 4, false, 7, {0 = REG_VR5, 1 = REG_VR4, 2 = REG_VR3, 3 = REG_VR2, 4 = WITH_VMOV32, 5 = SELECT4_VR0_8, 6 = LOC32_0}},
	{0xfffff000, 0xe3f90000, .Vcsub, OP_TYPE_SUB, 4, false, 7, {0 = REG_VR5, 1 = REG_VR4, 2 = REG_VR3, 3 = REG_VR2, 4 = WITH_VMOV32, 5 = SELECT4_VR0_8, 6 = LOC32_0}},
	{0xfffff000, 0xe3fa0000, .Vcdadd16, OP_TYPE_ADD, 4, false, 7, {0 = REG_VR5, 1 = REG_VR4, 2 = REG_VR3, 3 = REG_VR2, 4 = WITH_VMOV32, 5 = SELECT4_VR0_8, 6 = LOC32_0}},
	{0xfffff000, 0xe3fb0000, .Vcdsub16, OP_TYPE_SUB, 4, false, 7, {0 = REG_VR6, 1 = REG_VR4, 2 = REG_VR3, 3 = REG_VR2, 4 = WITH_VMOV32, 5 = SELECT4_VR0_8, 6 = LOC32_0}},
	{0xffffff00, 0xe3fc0000, .Vitbm2, OP_TYPE_CMP, 4, false, 4, {0 = REG_VR0, 1 = WITH_VMOV32, 2 = REG_VR2, 3 = LOC32_0}},
	{0xffffff00, 0xe3fd0000, .Vitbm3, OP_TYPE_CMP, 4, false, 6, {0 = REG_VR0, 1 = REG_VR1, 2 = REG_VR2, 3 = WITH_VMOV32, 4 = REG_VR2, 5 = LOC32_0}},
	{0xffff0000, 0xe3fe0000, .Vitlsel, OP_TYPE_CMOV, 4, false, 7, {0 = SELECT4_VR0_8, 1 = SELECT4_VR0_12, 2 = REG_VR4, 3 = REG_VR3, 4 = WITH_VMOV32, 5 = REG_VR2, 6 = LOC32_0}},
	{0xffff0000, 0xe3ff0000, .Vithsel, OP_TYPE_CMOV, 4, false, 7, {0 = SELECT4_VR0_8, 1 = SELECT4_VR0_12, 2 = REG_VR4, 3 = REG_VR3, 4 = WITH_VMOV32, 5 = REG_VR2, 6 = LOC32_0}},
	{0xffff0000, 0xe5000000, .Vcmpy, OP_TYPE_MUL, 2, false, 4, {0 = REG_VR3, 1 = REG_VR2, 2 = REG_VR1, 3 = REG_VR0}},
	{0xffff0000, 0xe5030000, .Vcsub, OP_TYPE_SUB, 2, false, 4, {0 = REG_VR5, 1 = REG_VR4, 2 = REG_VR3, 3 = REG_VR2}},
	{0xffff0000, 0xe5040000, .Vcdadd16, OP_TYPE_ADD, 2, false, 4, {0 = REG_VR5, 1 = REG_VR4, 2 = REG_VR3, 3 = REG_VR2}},
	{0xffff0000, 0xe5050000, .Vcdsub16, OP_TYPE_SUB, 2, false, 4, {0 = REG_VR6, 1 = REG_VR4, 2 = REG_VR3, 3 = REG_VR2}},
	{0xffff0000, 0xe50a0000, .A_Vclrovfr, OP_TYPE_MOV, 2, false, 0, {}},
	{0xffff0000, 0xe50b0000, .A_Vclrovfi, OP_TYPE_MOV, 2, false, 0, {}},
	{0xffff0000, 0xe50e0000, .Vccmpy, OP_TYPE_MUL, 2, false, 4, {0 = REG_VR3, 1 = REG_VR2, 2 = REG_VR1, 3 = REG_VR0}},
	{0xffff0000, 0xe5280000, .Vtrace, OP_TYPE_MOV, 2, false, 4, {0 = REG_VR1, 1 = REG_VR0, 2 = REG_VT0, 3 = REG_VT1}},
	{0xffff0000, 0xe52a0000, .Vcadd, OP_TYPE_ADD, 2, false, 4, {0 = REG_VR7, 1 = REG_VR6, 2 = REG_VR5, 3 = REG_VR4}},
	{0xffff0000, 0xe52e0000, .Vswapcrc, OP_TYPE_MOV, 2, false, 0, {}},
	{0xffffe000, 0xe6800000, .Vgfadd4, OP_TYPE_ADD, 4, false, 4, {0 = SELECT3_VR0_10, 1 = SELECT3_VR0_7, 2 = SELECT3_VR0_4, 3 = U4_0}},
	{0xfffffff8, 0xe6802400, .Vrevb, OP_TYPE_MOV, 4, false, 1, {0 = SELECT3_VR0_0}},
	{0xffffffc0, 0xe6802440, .Vshlmb, OP_TYPE_SHL, 4, false, 2, {0 = SELECT3_VR0_3, 1 = SELECT3_VR0_0}},
	{0xfffffe00, 0xe6802600, .Vmod32, OP_TYPE_MOD, 4, false, 3, {0 = SELECT3_VR0_HIGH_6, 1 = SELECT3_VR0_3, 2 = SELECT3_VR0_LOW_0}},
	{0xfffffe00, 0xe6802800, .Vmod32, OP_TYPE_MOD, 4, false, 3, {0 = SELECT3_VR0_HIGH_6, 1 = SELECT3_VR0_3, 2 = SELECT3_VR0_HIGH_0}},
	{0xfffffc00, 0xe6810000, .Vgfacc, OP_TYPE_ADD, 4, false, 3, {0 = SELECT3_VR0_7, 1 = SELECT3_VR0_4, 2 = U4_0}},
	{0xffffff00, 0xe6f20000, .Vcshl16, OP_TYPE_SHL, 4, false, 2, {0 = SELECT4_VR0_0, 1 = VSHL4_4}},
	{0xffffff00, 0xe6f20100, .Vcshr16, OP_TYPE_SHR, 4, false, 2, {0 = SELECT4_VR0_0, 1 = VSHR4_4}},
	{0xffffff00, 0xe6f20200, .Vmov32, OP_TYPE_MOV, 4, false, 2, {0 = SELECT4_VR0_4, 1 = SELECT4_VR0_0}},
	{0xffffff00, 0xe6f20300, .Vswap32, OP_TYPE_XCHG, 4, false, 2, {0 = SELECT4_VR0_4, 1 = SELECT4_VR0_0}},
	{0xffffff00, 0xe6f20400, .Vcmag, OP_TYPE_MUL, 4, false, 2, {0 = SELECT4_VR0_4, 1 = SELECT4_VR0_0}},
	{0xffffff00, 0xe6f20500, .Vlshl32, OP_TYPE_SHL, 4, false, 2, {0 = SELECT3_VR0_0, 1 = VSHL5_3}},
	{0xffffff00, 0xe6f20600, .Vlshr32, OP_TYPE_SHR, 4, false, 2, {0 = SELECT3_VR0_0, 1 = VSHR5_3}},
	{0xffffff00, 0xe6f20700, .Vashl32, OP_TYPE_SHL, 4, false, 2, {0 = SELECT3_VR0_0, 1 = VSHL5_3}},
	{0xffffff00, 0xe6f20800, .Vashr32, OP_TYPE_SAR, 4, false, 2, {0 = SELECT3_VR0_0, 1 = VSHR5_3}},
	{0xfffffff8, 0xe6f20900, .Vsetk, OP_TYPE_MOV, 4, false, 1, {0 = U3_0}},
	{0xffffffc0, 0xe6f20a00, .Vmov16, OP_TYPE_MOV, 4, false, 2, {0 = SELECT3_VR0_LOW_0, 1 = SELECT3_VR0_HIGH_3}},
	{0xffffffc0, 0xe6f20a40, .Vmov16, OP_TYPE_MOV, 4, false, 2, {0 = SELECT3_VR0_HIGH_0, 1 = SELECT3_VR0_LOW_3}},
	{0xffffffc0, 0xe6f20a80, .Vmov16, OP_TYPE_MOV, 4, false, 2, {0 = SELECT3_VR0_HIGH_0, 1 = SELECT3_VR0_HIGH_3}},
	{0xffffffc0, 0xe6f20ac0, .Vmov16, OP_TYPE_MOV, 4, false, 2, {0 = SELECT3_VR0_LOW_0, 1 = SELECT3_VR0_LOW_3}},
	{0xfffffff8, 0xe6f20b00, .Vinc, OP_TYPE_ADD, 4, false, 1, {0 = SELECT3_VR0_LOW_0}},
	{0xffffffc0, 0xe6f20c00, .Vmpyadd, OP_TYPE_MUL, 4, false, 4, {0 = SELECT3_VR0_0, 1 = SELECT3_VR0_LOW_0, 2 = SELECT3_VR0_HIGH_0, 3 = SELECT3_VR0_HIGH_3}},
	{0xffffffc0, 0xe6f20c40, .Vmpyadd, OP_TYPE_MUL, 4, false, 4, {0 = SELECT3_VR0_0, 1 = SELECT3_VR0_LOW_0, 2 = SELECT3_VR0_HIGH_0, 3 = SELECT3_VR0_LOW_3}},
	{0xffff8000, 0xe6f30000, .Vmod32, OP_TYPE_MOD, 4, false, 6, {0 = SELECT3_VR0_HIGH_0, 1 = SELECT3_VR0_3, 2 = SELECT3_VR0_LOW_6, 3 = WITH_VMOV32, 4 = SELECT3_VR0_9, 5 = SELECT3_VR0_12}},
	{0xffff8000, 0xe6f38000, .Vmod32, OP_TYPE_MOD, 4, false, 6, {0 = SELECT3_VR0_HIGH_0, 1 = SELECT3_VR0_3, 2 = SELECT3_VR0_HIGH_6, 3 = WITH_VMOV32, 4 = SELECT3_VR0_9, 5 = SELECT3_VR0_12}},
	{0xffffff00, 0xe6f60000, .Vitlsel, OP_TYPE_CMOV, 4, false, 4, {0 = SELECT4_VR0_0, 1 = SELECT4_VR0_4, 2 = REG_VR4, 3 = REG_VR3}},
	{0xffffff00, 0xe6f70000, .Vithsel, OP_TYPE_CMOV, 4, false, 4, {0 = SELECT4_VR0_0, 1 = SELECT4_VR0_4, 2 = REG_VR4, 3 = REG_VR3}},
	{0xfffffff0, 0xe6f80000, .Vclear, OP_TYPE_MOV, 4, false, 1, {0 = SELECT4_VR0_0}},
	{0xffffffff, 0xe6f90000, .Vclearall, OP_TYPE_MOV, 4, false, 0, {}},
	{0xffff0000, 0xe7540000, .Vmovzi, OP_TYPE_MOV, 4, false, 2, {0 = REG_VCRCPOLY, 1 = U16_0}},
	{0xffff0000, 0xe7550000, .Vmovix, OP_TYPE_MOV, 4, false, 2, {0 = REG_VCRCPOLY, 1 = U16_0}},
	{0xffff0000, 0xe7560000, .Vsetcrcsize, OP_TYPE_MOV, 4, false, 2, {0 = DEC5_0, 1 = COLON3_8}},
	{0xff000000, 0xad000000, .Movst0, OP_TYPE_MOV, 2, false, 1, {0 = STF_TO_ST0}},
	{0xfff00000, 0xe0000000, .Mpyf32, OP_TYPE_MUL, 4, false, 6, {0 = SELECT3_R0H_11, 1 = SELECT3_R0H_14, 2 = SELECT3_R0H_17, 3 = WITH_MOV32, 4 = LOC32_0, 5 = SELECT3_R0H_8}},
	{0xfff00000, 0xe0100000, .Addf32, OP_TYPE_ADD, 4, false, 6, {0 = SELECT3_R0H_11, 1 = SELECT3_R0H_14, 2 = SELECT3_R0H_17, 3 = WITH_MOV32, 4 = LOC32_0, 5 = SELECT3_R0H_8}},
	{0xfff00000, 0xe0200000, .Subf32, OP_TYPE_SUB, 4, false, 6, {0 = SELECT3_R0H_11, 1 = SELECT3_R0H_14, 2 = SELECT3_R0H_17, 3 = WITH_MOV32, 4 = LOC32_0, 5 = SELECT3_R0H_8}},
	{0xfff00000, 0xe0400000, .Mpyf64, OP_TYPE_MUL, 4, false, 6, {0 = SELECT3_R0_11, 1 = SELECT3_R0_14, 2 = SELECT3_R0_17, 3 = WITH_MOV32, 4 = LOC32_0, 5 = SELECT3_R0H_8}},
	{0xfff00000, 0xe0500000, .Addf64, OP_TYPE_ADD, 4, false, 6, {0 = SELECT3_R0_11, 1 = SELECT3_R0_14, 2 = SELECT3_R0_17, 3 = WITH_MOV32, 4 = LOC32_0, 5 = SELECT3_R0H_8}},
	{0xfff00000, 0xe0600000, .Subf64, OP_TYPE_SUB, 4, false, 6, {0 = SELECT3_R0_11, 1 = SELECT3_R0_14, 2 = SELECT3_R0_17, 3 = WITH_MOV32, 4 = LOC32_0, 5 = SELECT3_R0H_8}},
	{0xfff00000, 0xe0800000, .Mpyf64, OP_TYPE_MUL, 4, false, 6, {0 = SELECT3_R0_11, 1 = SELECT3_R0_14, 2 = SELECT3_R0_17, 3 = WITH_MOV32, 4 = LOC32_0, 5 = SELECT3_R0L_8}},
	{0xfff00000, 0xe0900000, .Addf64, OP_TYPE_ADD, 4, false, 6, {0 = SELECT3_R0_11, 1 = SELECT3_R0_14, 2 = SELECT3_R0_17, 3 = WITH_MOV32, 4 = LOC32_0, 5 = SELECT3_R0L_8}},
	{0xfff00000, 0xe0a00000, .Subf64, OP_TYPE_SUB, 4, false, 6, {0 = SELECT3_R0_11, 1 = SELECT3_R0_14, 2 = SELECT3_R0_17, 3 = WITH_MOV32, 4 = LOC32_0, 5 = SELECT3_R0L_8}},
	{0xffff0000, 0xe2000000, .Mov32, OP_TYPE_STORE, 4, false, 2, {0 = LOC32_0, 1 = REG_STF}},
	{0xffff0000, 0xe2020000, .Mov32, OP_TYPE_STORE, 4, false, 2, {0 = LOC32_0, 1 = SELECT3_R0L_8}},
	{0xffff0000, 0xe2030000, .Mov32, OP_TYPE_STORE, 4, false, 2, {0 = LOC32_0, 1 = SELECT3_R0H_8}},
	{0xff00fff3, 0xbd000f10, .Mov32, OP_TYPE_MOV, 4, false, 2, {0 = SELECT2_R0L_2, 1 = LOC32_16}},
	{0xff00fff3, 0xbd000f20, .Mov32, OP_TYPE_MOV, 4, false, 2, {0 = SELECT2_R4L_2, 1 = LOC32_16}},
	{0xff00fff2, 0xbd000f12, .Mov32, OP_TYPE_MOV, 4, false, 2, {0 = SELECT2_R0H_2, 1 = LOC32_16}},
	{0xff00fff2, 0xbd000f22, .Mov32, OP_TYPE_MOV, 4, false, 2, {0 = SELECT2_R4H_2, 1 = LOC32_16}},
	{0xff00fff3, 0xbd000f11, .Mov32, OP_TYPE_MOV, 4, false, 2, {0 = SELECT2_R0H_2, 1 = LOC32_16}},
	{0xff00fff3, 0xbd000f21, .Mov32, OP_TYPE_MOV, 4, false, 2, {0 = SELECT2_R4H_2, 1 = LOC32_16}},
	{0xff00fff3, 0xbf000f10, .Mov32, OP_TYPE_MOV, 4, false, 2, {0 = LOC32_16, 1 = SELECT2_R0L_2}},
	{0xff00fff3, 0xbf000f20, .Mov32, OP_TYPE_MOV, 4, false, 2, {0 = LOC32_16, 1 = SELECT2_R4L_2}},
	{0xff00fff2, 0xbf000f12, .Mov32, OP_TYPE_MOV, 4, false, 2, {0 = LOC32_16, 1 = SELECT2_R0H_2}},
	{0xff00fff2, 0xbf000f22, .Mov32, OP_TYPE_MOV, 4, false, 2, {0 = LOC32_16, 1 = SELECT2_R4H_2}},
	{0xff00fff3, 0xbf000f11, .Mov32, OP_TYPE_MOV, 4, false, 2, {0 = LOC32_16, 1 = SELECT2_R0H_2}},
	{0xff00fff3, 0xbf000f21, .Mov32, OP_TYPE_MOV, 4, false, 2, {0 = LOC32_16, 1 = SELECT2_R4H_2}},
	{0xfffff800, 0xe2130000, .Mov16, OP_TYPE_STORE, 4, false, 2, {0 = LOC32_0, 1 = SELECT3_R0H_8}},
	{0xfffff800, 0xe2210000, .F32dtof64, OP_TYPE_LOAD, 4, false, 2, {0 = SELECT3_R0_8, 1 = LOC32_0}},
	{0xffff0000, 0xe2230000, .Movd32, OP_TYPE_LOAD, 4, false, 2, {0 = SELECT3_R0H_8, 1 = LOC32_0}},
	{0xffff0000, 0xe2420000, .Movdd32, OP_TYPE_LOAD, 4, false, 2, {0 = SELECT3_R0L_8, 1 = LOC32_0}},
	{0xffff0000, 0xe2430000, .Movdd32, OP_TYPE_LOAD, 4, false, 2, {0 = SELECT3_R0H_8, 1 = LOC32_0}},
	{0xffff0000, 0xe2500000, .Macf32, OP_TYPE_MUL, 4, false, 4, {0 = SELECT3_R0H_8, 1 = SELECT3_R0H_11, 2 = LOC32_0, 3 = AT_XAR_POSTINC_7}},
	{0xffffffc0, 0xe2700000, .Mpy2pif32, OP_TYPE_MUL, 4, false, 2, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3}},
	{0xffffffc0, 0xe2710000, .Div2pif32, OP_TYPE_DIV, 4, false, 2, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3}},
	{0xffffffc0, 0xe2720000, .Log2f32, OP_TYPE_MUL, 4, false, 2, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3}},
	{0xffffffc0, 0xe2730000, .Iexp2f32, OP_TYPE_MUL, 4, false, 2, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3}},
	{0xfffffe00, 0xe2740000, .Divf32, OP_TYPE_DIV, 4, false, 3, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3, 2 = SELECT3_R0H_6}},
	{0xffffffc0, 0xe2770000, .Sqrtf32, OP_TYPE_DIV, 4, false, 2, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3}},
	{0xffffffc0, 0xe2780000, .Sinpuf32, OP_TYPE_MUL, 4, false, 2, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3}},
	{0xffffffc0, 0xe2790000, .Cospuf32, OP_TYPE_MUL, 4, false, 2, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3}},
	{0xffffffc0, 0xe27a0000, .Atanpuf32, OP_TYPE_MUL, 4, false, 2, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3}},
	{0xfffff000, 0xe27c0000, .Quadf32, OP_TYPE_CMP, 4, false, 4, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3, 2 = SELECT3_R0H_6, 3 = SELECT3_R0H_9}},
	{0xffffff00, 0xe2800000, .Mov32, OP_TYPE_LOAD, 4, false, 2, {0 = REG_STF, 1 = LOC32_0}},
	{0xfffff800, 0xe2840000, .Ui32tof32, OP_TYPE_LOAD, 4, false, 2, {0 = SELECT3_R0H_8, 1 = LOC32_0}},
	{0xfffff800, 0xe2850000, .Ui32tof64, OP_TYPE_LOAD, 4, false, 2, {0 = SELECT3_R0_8, 1 = LOC32_0}},
	{0xfffff800, 0xe2880000, .I32tof32, OP_TYPE_LOAD, 4, false, 2, {0 = SELECT3_R0H_8, 1 = LOC32_0}},
	{0xfffff800, 0xe2890000, .I32tof64, OP_TYPE_LOAD, 4, false, 2, {0 = SELECT3_R0_8, 1 = LOC32_0}},
	{0xfffff800, 0xe28c0000, .F32tof64, OP_TYPE_LOAD, 4, false, 2, {0 = SELECT3_R0_8, 1 = LOC32_0}},
	{0xfff00000, 0xe2900000, .Mov32, OP_TYPE_LOAD, 4, false, 3, {0 = SELECT3_R0L_8, 1 = LOC16_0, 2 = FPU_COND}},
	{0xfff00000, 0xe2a00000, .Mov32, OP_TYPE_LOAD, 4, false, 3, {0 = SELECT3_R0H_8, 1 = LOC16_0, 2 = FPU_COND}},
	{0xfffff800, 0xe2c40000, .Ui16tof32, OP_TYPE_LOAD, 4, false, 2, {0 = SELECT3_R0H_8, 1 = LOC32_0}},
	{0xfffff800, 0xe2c80000, .I16tof32, OP_TYPE_LOAD, 4, false, 2, {0 = SELECT3_R0H_8, 1 = LOC32_0}},
	{0xfff00000, 0xe3000000, .Mpyf32, OP_TYPE_MUL, 4, false, 6, {0 = SELECT3_R0H_11, 1 = SELECT3_R0H_14, 2 = SELECT3_R0H_17, 3 = WITH_MOV32, 4 = SELECT3_R0H_8, 5 = LOC32_0}},
	{0xfff00000, 0xe3100000, .Addf32, OP_TYPE_ADD, 4, false, 6, {0 = SELECT3_R0H_11, 1 = SELECT3_R0H_14, 2 = SELECT3_R0H_17, 3 = WITH_MOV32, 4 = SELECT3_R0H_8, 5 = LOC32_0}},
	{0xfff00000, 0xe3200000, .Subf32, OP_TYPE_SUB, 4, false, 6, {0 = SELECT3_R0H_11, 1 = SELECT3_R0H_14, 2 = SELECT3_R0H_17, 3 = WITH_MOV32, 4 = SELECT3_R0H_8, 5 = LOC32_0}},
	{0xfff00000, 0xe3300000, .Macf32, OP_TYPE_MUL, 4, false, 8, {0 = REG_R3H, 1 = REG_R2H, 2 = SELECT3_R0H_11, 3 = SELECT3_R0H_14, 4 = SELECT3_R0H_17, 5 = WITH_MOV32, 6 = SELECT3_R0H_8, 7 = LOC32_0}},
	{0xfff00000, 0xe3400000, .Mpyf64, OP_TYPE_MUL, 4, false, 6, {0 = SELECT3_R0_11, 1 = SELECT3_R0_14, 2 = SELECT3_R0_17, 3 = WITH_MOV32, 4 = SELECT3_R0H_8, 5 = LOC32_0}},
	{0xfff00000, 0xe3500000, .Addf64, OP_TYPE_ADD, 4, false, 6, {0 = SELECT3_R0_11, 1 = SELECT3_R0_14, 2 = SELECT3_R0_17, 3 = WITH_MOV32, 4 = SELECT3_R0H_8, 5 = LOC32_0}},
	{0xfff00000, 0xe3600000, .Subf64, OP_TYPE_SUB, 4, false, 6, {0 = SELECT3_R0_11, 1 = SELECT3_R0_14, 2 = SELECT3_R0_17, 3 = WITH_MOV32, 4 = SELECT3_R0H_8, 5 = LOC32_0}},
	{0xfff00000, 0xe3700000, .Macf64, OP_TYPE_MUL, 4, false, 8, {0 = REG_R3, 1 = REG_R2, 2 = SELECT3_R0_11, 3 = SELECT3_R0_14, 4 = SELECT3_R0_17, 5 = WITH_MOV32, 6 = SELECT3_R0H_8, 7 = LOC32_0}},
	{0xfff00000, 0xe3800000, .Mpyf64, OP_TYPE_MUL, 4, false, 6, {0 = SELECT3_R0_11, 1 = SELECT3_R0_14, 2 = SELECT3_R0_17, 3 = WITH_MOV32, 4 = SELECT3_R0L_8, 5 = LOC32_0}},
	{0xfff00000, 0xe3900000, .Addf64, OP_TYPE_ADD, 4, false, 6, {0 = SELECT3_R0_11, 1 = SELECT3_R0_14, 2 = SELECT3_R0_17, 3 = WITH_MOV32, 4 = SELECT3_R0L_8, 5 = LOC32_0}},
	{0xfff00000, 0xe3a00000, .Subf64, OP_TYPE_SUB, 4, false, 6, {0 = SELECT3_R0_11, 1 = SELECT3_R0_14, 2 = SELECT3_R0_17, 3 = WITH_MOV32, 4 = SELECT3_R0L_8, 5 = LOC32_0}},
	{0xfff00000, 0xe3b00000, .Macf64, OP_TYPE_MUL, 4, false, 8, {0 = REG_R3, 1 = REG_R2, 2 = SELECT3_R0_11, 3 = SELECT3_R0_14, 4 = SELECT3_R0_17, 5 = WITH_MOV32, 6 = SELECT3_R0L_8, 7 = LOC32_0}},
	{0xfff00000, 0xe3c00000, .Macf32, OP_TYPE_MUL, 4, false, 8, {0 = REG_R7H, 1 = REG_R6H, 2 = SELECT3_R0H_11, 3 = SELECT3_R0H_14, 4 = SELECT3_R0H_17, 5 = WITH_MOV32, 6 = SELECT3_R0H_8, 7 = LOC32_0}},
	{0xfff00000, 0xe3d00000, .Macf64, OP_TYPE_MUL, 4, false, 8, {0 = REG_R7, 1 = REG_R6, 2 = SELECT3_R0_11, 3 = SELECT3_R0_14, 4 = SELECT3_R0_17, 5 = WITH_MOV32, 6 = SELECT3_R0H_8, 7 = LOC32_0}},
	{0xfff00000, 0xe3e00000, .Macf64, OP_TYPE_MUL, 4, false, 8, {0 = REG_R7, 1 = REG_R6, 2 = SELECT3_R0_11, 3 = SELECT3_R0_14, 4 = SELECT3_R0_17, 5 = WITH_MOV32, 6 = SELECT3_R0L_8, 7 = LOC32_0}},
	{0xffff0000, 0xe5620000, .Restore, OP_TYPE_MOV, 2, false, 0, {}},
	{0xfff70000, 0xe5630000, .Zeroa, OP_TYPE_MOV, 2, false, 0, {}},
	{0xffff0000, 0xe5640000, .Subc4ui32, OP_TYPE_DIV, 2, false, 3, {0 = REG_R2H, 1 = REG_R1H, 2 = REG_R3H}},
	{0xffff0000, 0xe5650000, .Subc2ui64, OP_TYPE_DIV, 2, false, 3, {0 = REG_R2H_R4H, 1 = REG_R1H_R0H, 2 = REG_R3H_R5H}},
	{0xffff0000, 0xe5660000, .Subc3f64, OP_TYPE_DIV, 2, false, 3, {0 = REG_R2, 1 = REG_R1, 2 = REG_R3}},
	{0xffff0000, 0xe5680000, .Absi32div32, OP_TYPE_DIV, 2, false, 3, {0 = REG_R2H, 1 = REG_R1H, 2 = REG_R3H}},
	{0xffff0000, 0xe5690000, .Absi32div32u, OP_TYPE_DIV, 2, false, 2, {0 = REG_R2H, 1 = REG_R1H}},
	{0xffff0000, 0xe56a0000, .Negi32div32, OP_TYPE_DIV, 2, false, 2, {0 = REG_R1H, 1 = REG_R2H}},
	{0xffff0000, 0xe56b0000, .Enegi32div32, OP_TYPE_DIV, 2, false, 3, {0 = REG_R1H, 1 = REG_R2H, 2 = REG_R3H}},
	{0xffff0000, 0xe56c0000, .Mnegi32div32, OP_TYPE_DIV, 2, false, 3, {0 = REG_R1H, 1 = REG_R2H, 2 = REG_R3H}},
	{0xfff00000, 0xe5800000, .Testtf, OP_TYPE_CMP, 2, false, 1, {0 = FPU_COND}},
	{0xfff00000, 0xe5900000, .Zero, OP_TYPE_MOV, 2, false, 1, {0 = SELECT3_R0_16}},
	{0xfff80000, 0xe5a00000, .Cmpf32, OP_TYPE_CMP, 2, false, 2, {0 = SELECT3_R0H_16, 1 = FLOAT_ZERO}},
	{0xffff0000, 0xe5a80000, .Absi64div32, OP_TYPE_DIV, 2, false, 3, {0 = REG_R2H, 1 = REG_R1H_R0H, 2 = REG_R3H}},
	{0xffff0000, 0xe5a90000, .Absi64div32u, OP_TYPE_DIV, 2, false, 2, {0 = REG_R2H, 1 = REG_R1H_R0H}},
	{0xffff0000, 0xe5aa0000, .Negi64div32, OP_TYPE_DIV, 2, false, 2, {0 = REG_R1H_R0H, 1 = REG_R2H}},
	{0xffff0000, 0xe5ab0000, .Enegi64div32, OP_TYPE_DIV, 2, false, 3, {0 = REG_R1H_R0H, 1 = REG_R2H, 2 = REG_R3H}},
	{0xffff0000, 0xe5ac0000, .Mnegi64div32, OP_TYPE_DIV, 2, false, 3, {0 = REG_R1H_R0H, 1 = REG_R2H, 2 = REG_R3H}},
	{0xfff80000, 0xe5b00000, .Cmpf64, OP_TYPE_CMP, 2, false, 2, {0 = SELECT3_R0_16, 1 = FLOAT_ZERO}},
	{0xffff0000, 0xe5b80000, .Absi64div64, OP_TYPE_DIV, 2, false, 3, {0 = REG_R2H_R4H, 1 = REG_R1H_R0H, 2 = REG_R3H_R5H}},
	{0xffff0000, 0xe5b90000, .Absi64div64u, OP_TYPE_DIV, 2, false, 2, {0 = REG_R2H_R4H, 1 = REG_R1H_R0H}},
	{0xffff0000, 0xe5ba0000, .Negi64div64, OP_TYPE_DIV, 2, false, 2, {0 = REG_R1H_R0H, 1 = REG_R2H_R4H}},
	{0xffff0000, 0xe5bb0000, .Enegi64div64, OP_TYPE_DIV, 2, false, 3, {0 = REG_R1H_R0H, 1 = REG_R2H_R4H, 2 = REG_R3H_R5H}},
	{0xffff0000, 0xe5bc0000, .Mnegi64div64, OP_TYPE_DIV, 2, false, 3, {0 = REG_R1H_R0H, 1 = REG_R2H_R4H, 2 = REG_R3H_R5H}},
	{0xffff0000, 0xe5be0000, .Predivf64, OP_TYPE_DIV, 2, false, 4, {0 = REG_R0H, 1 = REG_R2, 2 = REG_R1, 3 = REG_R3}},
	{0xffff0000, 0xe5bf0000, .Postdivf64, OP_TYPE_DIV, 2, false, 2, {0 = REG_R1, 1 = REG_R0H}},
	{0xffc00000, 0xe6000000, .Setflg, OP_TYPE_MOV, 4, false, 1, {0 = STF_VALUES}},
	{0xffc00000, 0xe6400000, .Save, OP_TYPE_MOV, 4, false, 1, {0 = STF_VALUES}},
	{0xffffffc0, 0xe6840000, .F64toi32, OP_TYPE_CAST, 4, false, 2, {0 = SELECT3_R0H_0, 1 = SELECT3_R0_3}},
	{0xffffffc0, 0xe6848000, .F64toi64, OP_TYPE_CAST, 4, false, 2, {0 = SELECT3_R0_0, 1 = SELECT3_R0_3}},
	{0xffffffc0, 0xe6850000, .I32tof64, OP_TYPE_CAST, 4, false, 2, {0 = SELECT3_R0_0, 1 = SELECT3_R0H_3}},
	{0xffffffc0, 0xe6858000, .I64tof64, OP_TYPE_CAST, 4, false, 2, {0 = SELECT3_R0_0, 1 = SELECT3_R0_3}},
	{0xffffffc0, 0xe6860000, .F64toui32, OP_TYPE_CAST, 4, false, 2, {0 = SELECT3_R0H_0, 1 = SELECT3_R0_3}},
	{0xffffffc0, 0xe6868000, .F64toui64, OP_TYPE_CAST, 4, false, 2, {0 = SELECT3_R0_0, 1 = SELECT3_R0_3}},
	{0xffffffc0, 0xe6870000, .Ui32tof64, OP_TYPE_CAST, 4, false, 2, {0 = SELECT3_R0_0, 1 = SELECT3_R0H_3}},
	{0xffffffc0, 0xe6878000, .Ui64tof64, OP_TYPE_CAST, 4, false, 2, {0 = SELECT3_R0_0, 1 = SELECT3_R0_3}},
	{0xffffffc0, 0xe6880000, .F32toi32, OP_TYPE_CAST, 4, false, 2, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3}},
	{0xffffffc0, 0xe6890000, .I32tof32, OP_TYPE_CAST, 4, false, 2, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3}},
	{0xffffffc0, 0xe68a0000, .F32toui32, OP_TYPE_CAST, 4, false, 2, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3}},
	{0xffffffc0, 0xe68b0000, .Ui32tof32, OP_TYPE_CAST, 4, false, 2, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3}},
	{0xffffffc0, 0xe68c0000, .F32toi16, OP_TYPE_CAST, 4, false, 2, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3}},
	{0xffffffc0, 0xe68c8000, .F32toi16r, OP_TYPE_CAST, 4, false, 2, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3}},
	{0xffffffc0, 0xe68d0000, .I16tof32, OP_TYPE_CAST, 4, false, 2, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3}},
	{0xffffffc0, 0xe68e0000, .F32toui16, OP_TYPE_CAST, 4, false, 2, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3}},
	{0xffffffc0, 0xe68e8000, .F32toui16r, OP_TYPE_CAST, 4, false, 2, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3}},
	{0xffffffc0, 0xe68f0000, .Ui16tof32, OP_TYPE_CAST, 4, false, 2, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3}},
	{0xffffffc0, 0xe6900000, .F64tof32, OP_TYPE_CAST, 4, false, 2, {0 = SELECT3_R0H_0, 1 = SELECT3_R0_3}},
	{0xffffffc0, 0xe6910000, .F32tof64, OP_TYPE_CAST, 4, false, 2, {0 = SELECT3_R0_0, 1 = SELECT3_R0H_3}},
	{0xffffffc0, 0xe6920000, .Eisqrtf32, OP_TYPE_DIV, 4, false, 2, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3}},
	{0xffffffc0, 0xe6928000, .Eisqrtf64, OP_TYPE_DIV, 4, false, 2, {0 = SELECT3_R0_0, 1 = SELECT3_R0_3}},
	{0xffffffc0, 0xe6930000, .Einvf32, OP_TYPE_DIV, 4, false, 2, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3}},
	{0xffffffc0, 0xe6938000, .Einvf64, OP_TYPE_DIV, 4, false, 2, {0 = SELECT3_R0_0, 1 = SELECT3_R0_3}},
	{0xffffffc0, 0xe6940000, .Cmpf32, OP_TYPE_CMP, 4, false, 2, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3}},
	{0xffffffc0, 0xe6950000, .Absf32, OP_TYPE_ABS, 4, false, 2, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3}},
	{0xffffffc0, 0xe6960000, .Maxf32, OP_TYPE_CMOV, 4, false, 2, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3}},
	{0xffffffc0, 0xe6970000, .Minf32, OP_TYPE_CMOV, 4, false, 2, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3}},
	{0xffffffc0, 0xe6980000, .Cmpf64, OP_TYPE_CMP, 4, false, 2, {0 = SELECT3_R0_0, 1 = SELECT3_R0_3}},
	{0xffffffc0, 0xe6990000, .Absf64, OP_TYPE_ABS, 4, false, 2, {0 = SELECT3_R0_0, 1 = SELECT3_R0_3}},
	{0xffffffc0, 0xe69a0000, .Maxf64, OP_TYPE_CMOV, 4, false, 2, {0 = SELECT3_R0_0, 1 = SELECT3_R0_3}},
	{0xffffffc0, 0xe69b0000, .Minf64, OP_TYPE_CMOV, 4, false, 2, {0 = SELECT3_R0_0, 1 = SELECT3_R0_3}},
	{0xffff0000, 0xe69c0000, .Maxf32, OP_TYPE_CMOV, 4, false, 5, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3, 2 = WITH_MOV32, 3 = SELECT3_R0H_6, 4 = SELECT3_R0H_9}},
	{0xffff0000, 0xe69d0000, .Minf32, OP_TYPE_CMOV, 4, false, 5, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3, 2 = WITH_MOV32, 3 = SELECT3_R0H_6, 4 = SELECT3_R0H_9}},
	{0xffff0000, 0xe69e0000, .Maxf64, OP_TYPE_CMOV, 4, false, 5, {0 = SELECT3_R0_0, 1 = SELECT3_R0_3, 2 = WITH_MOV64, 3 = SELECT3_R0_6, 4 = SELECT3_R0_9}},
	{0xffff0000, 0xe69f0000, .Minf64, OP_TYPE_CMOV, 4, false, 5, {0 = SELECT3_R0_0, 1 = SELECT3_R0_3, 2 = WITH_MOV64, 3 = SELECT3_R0_6, 4 = SELECT3_R0_9}},
	{0xfff00000, 0xe6a00000, .Negf32, OP_TYPE_CPL, 4, false, 3, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3, 2 = FPU_COND}},
	{0xfff00000, 0xe6b00000, .Negf64, OP_TYPE_CPL, 4, false, 3, {0 = SELECT3_R0_0, 1 = SELECT3_R0_3, 2 = FPU_COND}},
	{0xfff00000, 0xe6c00000, .Mov32, OP_TYPE_CMOV, 4, false, 3, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3, 2 = FPU_COND}},
	{0xfff00000, 0xe6d00000, .Mov64, OP_TYPE_CMOV, 4, false, 3, {0 = SELECT3_R0_0, 1 = SELECT3_R0_3, 2 = FPU_COND}},
	{0xfff00000, 0xe6e00000, .Swapf, OP_TYPE_XCHG, 4, false, 3, {0 = SELECT3_R0_0, 1 = SELECT3_R0_3, 2 = FPU_COND}},
	{0xffffffc0, 0xe6f10000, .Fracf32, OP_TYPE_CAST, 4, false, 2, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3}},
	{0xffffffc0, 0xe6f18000, .Fracf64, OP_TYPE_CAST, 4, false, 2, {0 = SELECT3_R0_0, 1 = SELECT3_R0_3}},
	{0xffffffc0, 0xe6f40000, .Mov32, OP_TYPE_MOV, 4, false, 2, {0 = SELECT3_R0H_0, 1 = SELECT3_R0L_3}},
	{0xffffffc0, 0xe6f50000, .Mov32, OP_TYPE_MOV, 4, false, 2, {0 = SELECT3_R0L_0, 1 = SELECT3_R0H_3}},
	{0xffff0000, 0xe7000000, .Mpyf32, OP_TYPE_MUL, 4, false, 3, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3, 2 = SELECT3_R0H_6}},
	{0xffff0000, 0xe7100000, .Addf32, OP_TYPE_ADD, 4, false, 3, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3, 2 = SELECT3_R0H_6}},
	{0xffff0000, 0xe7200000, .Subf32, OP_TYPE_SUB, 4, false, 3, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3, 2 = SELECT3_R0H_6}},
	{0xfffc0000, 0xe7400000, .Mpyf32, OP_TYPE_MUL, 4, false, 7, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3, 2 = SELECT3_R0H_6, 3 = WITH_ADDF32, 4 = SELECT3_R0H_9, 5 = SELECT3_R0H_12, 6 = SELECT3_R0H_15}},
	{0xfffc0000, 0xe7500000, .Mpyf32, OP_TYPE_MUL, 4, false, 7, {0 = SELECT3_R0H_0, 1 = SELECT3_R0H_3, 2 = SELECT3_R0H_6, 3 = WITH_SUBF32, 4 = SELECT3_R0H_9, 5 = SELECT3_R0H_12, 6 = SELECT3_R0H_15}},
	{0xffff0000, 0xe7800000, .Mpyf64, OP_TYPE_MUL, 4, false, 3, {0 = SELECT3_R0_0, 1 = SELECT3_R0_3, 2 = SELECT3_R0_6}},
	{0xffff0000, 0xe7900000, .Addf64, OP_TYPE_ADD, 4, false, 3, {0 = SELECT3_R0_0, 1 = SELECT3_R0_3, 2 = SELECT3_R0_6}},
	{0xffff0000, 0xe7a00000, .Subf64, OP_TYPE_SUB, 4, false, 3, {0 = SELECT3_R0_0, 1 = SELECT3_R0_3, 2 = SELECT3_R0_6}},
	{0xfff00000, 0xe7c00000, .Mpyf64, OP_TYPE_MUL, 4, false, 7, {0 = SELECT3_R0_0, 1 = SELECT3_R0_3, 2 = SELECT3_R0_6, 3 = WITH_ADDF64, 4 = SELECT3_R0_9, 5 = SELECT3_R0_12, 6 = SELECT3_R0_15}},
	{0xfff00000, 0xe7d00000, .Mpyf64, OP_TYPE_MUL, 4, false, 7, {0 = SELECT3_R0_0, 1 = SELECT3_R0_3, 2 = SELECT3_R0_6, 3 = WITH_SUBF64, 4 = SELECT3_R0_9, 5 = SELECT3_R0_12, 6 = SELECT3_R0_15}},
	{0xfff80000, 0xe8000000, .Moviz, OP_TYPE_MOV, 4, false, 2, {0 = SELECT3_R0_0, 1 = U16_3}},
	{0xfff80000, 0xe8080000, .Movxi, OP_TYPE_MOV, 4, false, 2, {0 = SELECT3_R0H_0, 1 = U16_3}},
	{0xfff80000, 0xe8100000, .Cmpf32, OP_TYPE_CMP, 4, false, 2, {0 = SELECT3_R0H_0, 1 = U16_3}},
	{0xfff80000, 0xe8200000, .Maxf32, OP_TYPE_CMOV, 4, false, 2, {0 = SELECT3_R0H_0, 1 = U16_3}},
	{0xfff80000, 0xe8300000, .Minf32, OP_TYPE_CMOV, 4, false, 2, {0 = SELECT3_R0H_0, 1 = U16_3}},
	{0xffc00000, 0xe8400000, .Mpyf32, OP_TYPE_MUL, 4, false, 3, {0 = SELECT3_R0H_0, 1 = U16_6, 2 = SELECT3_R0H_3}},
	{0xffc00000, 0xe8800000, .Addf32, OP_TYPE_ADD, 4, false, 3, {0 = SELECT3_R0H_0, 1 = U16_6, 2 = SELECT3_R0H_3}},
	{0xffc00000, 0xe8c00000, .Subf32, OP_TYPE_SUB, 4, false, 3, {0 = SELECT3_R0H_0, 1 = U16_6, 2 = SELECT3_R0H_3}},
	{0xfff80000, 0xe9000000, .Movix, OP_TYPE_MOV, 4, false, 2, {0 = SELECT3_R0L_0, 1 = U16_3}},
	{0xfff80000, 0xe9080000, .Movxi, OP_TYPE_MOV, 4, false, 2, {0 = SELECT3_R0L_0, 1 = U16_3}},
	{0xfff80000, 0xe9100000, .Cmpf64, OP_TYPE_CMP, 4, false, 2, {0 = SELECT3_R0_0, 1 = U16_3}},
	{0xfff80000, 0xe9200000, .Maxf64, OP_TYPE_CMOV, 4, false, 2, {0 = SELECT3_R0_0, 1 = U16_3}},
	{0xfff80000, 0xe9300000, .Minf64, OP_TYPE_CMOV, 4, false, 2, {0 = SELECT3_R0_0, 1 = U16_3}},
	{0xffc00000, 0xe9400000, .Mpyf64, OP_TYPE_MUL, 4, false, 3, {0 = SELECT3_R0_0, 1 = U16_6, 2 = SELECT3_R0_3}},
	{0xffc00000, 0xe9800000, .Addf64, OP_TYPE_ADD, 4, false, 3, {0 = SELECT3_R0_0, 1 = U16_6, 2 = SELECT3_R0_3}},
	{0xffc00000, 0xe9c00000, .Subf64, OP_TYPE_SUB, 4, false, 3, {0 = SELECT3_R0_0, 1 = U16_6, 2 = SELECT3_R0_3}},
	{0xffff0000, 0xfff00000, .Push, OP_TYPE_PUSH, 2, false, 1, {0 = REG_RB}},
	{0xffff0000, 0xfff10000, .Pop, OP_TYPE_POP, 2, false, 1, {0 = REG_RB}},
}

@(rodata)
C28X_MNEMONICS := [C28x_Instruction_Id]cstring {
	.Invalid = "",
	.A_Vclrovfi = "a_vclrovfi",
	.A_Vclrovfr = "a_vclrovfr",
	.Aborti = "aborti",
	.Abs = "abs",
	.Absf32 = "absf32",
	.Absf64 = "absf64",
	.Absi32div32 = "absi32div32",
	.Absi32div32u = "absi32div32u",
	.Absi64div32 = "absi64div32",
	.Absi64div32u = "absi64div32u",
	.Absi64div64 = "absi64div64",
	.Absi64div64u = "absi64div64u",
	.Abstc = "abstc",
	.Add = "add",
	.Addb = "addb",
	.Addcl = "addcl",
	.Addcu = "addcu",
	.Addf32 = "addf32",
	.Addf64 = "addf64",
	.Addl = "addl",
	.Addu = "addu",
	.Addul = "addul",
	.Adrk = "adrk",
	.And = "and",
	.Andb = "andb",
	.Asp = "asp",
	.Asr = "asr",
	.Asr64 = "asr64",
	.Asrl = "asrl",
	.Atanpuf32 = "atanpuf32",
	.B = "b",
	.Banz = "banz",
	.Bar = "bar",
	.Bf = "bf",
	.Clrc = "clrc",
	.Cmp = "cmp",
	.Cmp64 = "cmp64",
	.Cmpb = "cmpb",
	.Cmpf32 = "cmpf32",
	.Cmpf64 = "cmpf64",
	.Cmpl = "cmpl",
	.Cmpr = "cmpr",
	.Cospuf32 = "cospuf32",
	.Csb = "csb",
	.Dec = "dec",
	.Dint = "dint",
	.Div2pif32 = "div2pif32",
	.Divf32 = "divf32",
	.Dmac = "dmac",
	.Dmov = "dmov",
	.Eallow = "eallow",
	.Edis = "edis",
	.Eint = "eint",
	.Einvf32 = "einvf32",
	.Einvf64 = "einvf64",
	.Eisqrtf32 = "eisqrtf32",
	.Eisqrtf64 = "eisqrtf64",
	.Enegi32div32 = "enegi32div32",
	.Enegi64div32 = "enegi64div32",
	.Enegi64div64 = "enegi64div64",
	.Estop0 = "estop0",
	.Estop1 = "estop1",
	.F32dtof64 = "f32dtof64",
	.F32tof64 = "f32tof64",
	.F32toi16 = "f32toi16",
	.F32toi16r = "f32toi16r",
	.F32toi32 = "f32toi32",
	.F32toui16 = "f32toui16",
	.F32toui16r = "f32toui16r",
	.F32toui32 = "f32toui32",
	.F64tof32 = "f64tof32",
	.F64toi32 = "f64toi32",
	.F64toi64 = "f64toi64",
	.F64toui32 = "f64toui32",
	.F64toui64 = "f64toui64",
	.Ffc = "ffc",
	.Flip = "flip",
	.Fracf32 = "fracf32",
	.Fracf64 = "fracf64",
	.I16tof32 = "i16tof32",
	.I32tof32 = "i32tof32",
	.I32tof64 = "i32tof64",
	.I64tof64 = "i64tof64",
	.Iack = "iack",
	.Idle = "idle",
	.Iexp2f32 = "iexp2f32",
	.Imacl = "imacl",
	.Impyal = "impyal",
	.Impyl = "impyl",
	.Impysl = "impysl",
	.Impyxul = "impyxul",
	.In = "in",
	.Inc = "inc",
	.Intr = "intr",
	.Iret = "iret",
	.Lb = "lb",
	.Lc = "lc",
	.Lcr = "lcr",
	.Log2f32 = "log2f32",
	.Loopnz = "loopnz",
	.Loopz = "loopz",
	.Lpaddr = "lpaddr",
	.Lret = "lret",
	.Lrete = "lrete",
	.Lretr = "lretr",
	.Lsl = "lsl",
	.Lsl64 = "lsl64",
	.Lsll = "lsll",
	.Lsr = "lsr",
	.Lsr64 = "lsr64",
	.Lsrl = "lsrl",
	.Mac = "mac",
	.Macf32 = "macf32",
	.Macf64 = "macf64",
	.Max = "max",
	.Maxcul = "maxcul",
	.Maxf32 = "maxf32",
	.Maxf64 = "maxf64",
	.Maxl = "maxl",
	.Min = "min",
	.Mincul = "mincul",
	.Minf32 = "minf32",
	.Minf64 = "minf64",
	.Minl = "minl",
	.Mnegi32div32 = "mnegi32div32",
	.Mnegi64div32 = "mnegi64div32",
	.Mnegi64div64 = "mnegi64div64",
	.Mov = "mov",
	.Mov16 = "mov16",
	.Mov32 = "mov32",
	.Mov64 = "mov64",
	.Mova = "mova",
	.Movad = "movad",
	.Movb = "movb",
	.Movd32 = "movd32",
	.Movdd32 = "movdd32",
	.Movdl = "movdl",
	.Movh = "movh",
	.Movix = "movix",
	.Moviz = "moviz",
	.Movl = "movl",
	.Movp = "movp",
	.Movs = "movs",
	.Movst0 = "movst0",
	.Movu = "movu",
	.Movw = "movw",
	.Movx = "movx",
	.Movxi = "movxi",
	.Movz = "movz",
	.Mpy = "mpy",
	.Mpy2pif32 = "mpy2pif32",
	.Mpya = "mpya",
	.Mpyb = "mpyb",
	.Mpyf32 = "mpyf32",
	.Mpyf64 = "mpyf64",
	.Mpys = "mpys",
	.Mpyu = "mpyu",
	.Mpyxu = "mpyxu",
	.Nasp = "nasp",
	.Neg = "neg",
	.Neg64 = "neg64",
	.Negf32 = "negf32",
	.Negf64 = "negf64",
	.Negi32div32 = "negi32div32",
	.Negi64div32 = "negi64div32",
	.Negi64div64 = "negi64div64",
	.Negtc = "negtc",
	.Nop = "nop",
	.Norm = "norm",
	.Not = "not",
	.Or = "or",
	.Orb = "orb",
	.Out = "out",
	.Pop = "pop",
	.Postdivf64 = "postdivf64",
	.Pread = "pread",
	.Predivf64 = "predivf64",
	.Push = "push",
	.Pwrite = "pwrite",
	.Qmacl = "qmacl",
	.Qmpyal = "qmpyal",
	.Qmpyl = "qmpyl",
	.Qmpysl = "qmpysl",
	.Qmpyul = "qmpyul",
	.Qmpyxul = "qmpyxul",
	.Quadf32 = "quadf32",
	.Restore = "restore",
	.Rol = "rol",
	.Ror = "ror",
	.Rpt = "rpt",
	.Rptb = "rptb",
	.Sat = "sat",
	.Sat64 = "sat64",
	.Save = "save",
	.Sb = "sb",
	.Sbbu = "sbbu",
	.Sbf = "sbf",
	.Sbrk = "sbrk",
	.Setc = "setc",
	.Setflg = "setflg",
	.Sfr = "sfr",
	.Sinpuf32 = "sinpuf32",
	.Spm = "spm",
	.Sqra = "sqra",
	.Sqrs = "sqrs",
	.Sqrtf32 = "sqrtf32",
	.Sub = "sub",
	.Subb = "subb",
	.Subbl = "subbl",
	.Subc2ui64 = "subc2ui64",
	.Subc3f64 = "subc3f64",
	.Subc4ui32 = "subc4ui32",
	.Subcu = "subcu",
	.Subcul = "subcul",
	.Subf32 = "subf32",
	.Subf64 = "subf64",
	.Subl = "subl",
	.Subr = "subr",
	.Subrl = "subrl",
	.Subu = "subu",
	.Subul = "subul",
	.Swapf = "swapf",
	.Sxtb = "sxtb",
	.Tbit = "tbit",
	.Tclr = "tclr",
	.Test = "test",
	.Testtf = "testtf",
	.Trap = "trap",
	.Tset = "tset",
	.Ui16tof32 = "ui16tof32",
	.Ui32tof32 = "ui32tof32",
	.Ui32tof64 = "ui32tof64",
	.Ui64tof64 = "ui64tof64",
	.Uout = "uout",
	.Vashl32 = "vashl32",
	.Vashr32 = "vashr32",
	.Vbitflip = "vbitflip",
	.Vcadd = "vcadd",
	.Vccmac = "vccmac",
	.Vccmpy = "vccmpy",
	.Vccon = "vccon",
	.Vcdadd16 = "vcdadd16",
	.Vcdsub16 = "vcdsub16",
	.Vcfft1 = "vcfft1",
	.Vcfft10 = "vcfft10",
	.Vcfft2 = "vcfft2",
	.Vcfft3 = "vcfft3",
	.Vcfft4 = "vcfft4",
	.Vcfft5 = "vcfft5",
	.Vcfft6 = "vcfft6",
	.Vcfft7 = "vcfft7",
	.Vcfft8 = "vcfft8",
	.Vcfft9 = "vcfft9",
	.Vcflip = "vcflip",
	.Vclear = "vclear",
	.Vclearall = "vclearall",
	.Vclrcpack = "vclrcpack",
	.Vclrcrcmsgflip = "vclrcrcmsgflip",
	.Vclrdive = "vclrdive",
	.Vclropack = "vclropack",
	.Vcmac = "vcmac",
	.Vcmag = "vcmag",
	.Vcmpy = "vcmpy",
	.Vcrc16p1h_1 = "vcrc16p1h_1",
	.Vcrc16p1l_1 = "vcrc16p1l_1",
	.Vcrc16p2h_1 = "vcrc16p2h_1",
	.Vcrc16p2l_1 = "vcrc16p2l_1",
	.Vcrc24h_1 = "vcrc24h_1",
	.Vcrc24l_1 = "vcrc24l_1",
	.Vcrc32h_1 = "vcrc32h_1",
	.Vcrc32l_1 = "vcrc32l_1",
	.Vcrc32p2h_1 = "vcrc32p2h_1",
	.Vcrc32p2l_1 = "vcrc32p2l_1",
	.Vcrc8h_1 = "vcrc8h_1",
	.Vcrc8l_1 = "vcrc8l_1",
	.Vcrcclr = "vcrcclr",
	.Vcrch = "vcrch",
	.Vcrcl = "vcrcl",
	.Vcshl16 = "vcshl16",
	.Vcshr16 = "vcshr16",
	.Vcsub = "vcsub",
	.Vdec = "vdec",
	.Vgfacc = "vgfacc",
	.Vgfadd4 = "vgfadd4",
	.Vgfinit = "vgfinit",
	.Vgfmac4 = "vgfmac4",
	.Vgfmpy4 = "vgfmpy4",
	.Vinc = "vinc",
	.Vitbm2 = "vitbm2",
	.Vitbm3 = "vitbm3",
	.Vitdhaddsub = "vitdhaddsub",
	.Vitdhsubadd = "vitdhsubadd",
	.Vitdladdsub = "vitdladdsub",
	.Vitdlsubadd = "vitdlsubadd",
	.Vithsel = "vithsel",
	.Vitlsel = "vitlsel",
	.Vitstage = "vitstage",
	.Vlshl32 = "vlshl32",
	.Vlshr32 = "vlshr32",
	.Vmod32 = "vmod32",
	.Vmov16 = "vmov16",
	.Vmov32 = "vmov32",
	.Vmovd32 = "vmovd32",
	.Vmovix = "vmovix",
	.Vmovxi = "vmovxi",
	.Vmovzi = "vmovzi",
	.Vmpyadd = "vmpyadd",
	.Vneg = "vneg",
	.Vnop = "vnop",
	.Vpack4 = "vpack4",
	.Vrevb = "vrevb",
	.Vrndoff = "vrndoff",
	.Vrndon = "vrndon",
	.Vsatoff = "vsatoff",
	.Vsaton = "vsaton",
	.Vsetcpack = "vsetcpack",
	.Vsetcrcmsgflip = "vsetcrcmsgflip",
	.Vsetcrcsize = "vsetcrcsize",
	.Vsetk = "vsetk",
	.Vsetopack = "vsetopack",
	.Vsetshl = "vsetshl",
	.Vsetshr = "vsetshr",
	.Vshlmb = "vshlmb",
	.Vsminit = "vsminit",
	.Vswap32 = "vswap32",
	.Vswapcrc = "vswapcrc",
	.Vtclear = "vtclear",
	.Vtrace = "vtrace",
	.Vxormov32 = "vxormov32",
	.Xb = "xb",
	.Xbanz = "xbanz",
	.Xcall = "xcall",
	.Xmac = "xmac",
	.Xmacd = "xmacd",
	.Xor = "xor",
	.Xorb = "xorb",
	.Xpread = "xpread",
	.Xpwrite = "xpwrite",
	.Xret = "xret",
	.Xretc = "xretc",
	.Zalr = "zalr",
	.Zap = "zap",
	.Zapa = "zapa",
	.Zero = "zero",
	.Zeroa = "zeroa",
}
