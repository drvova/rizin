// SPDX-FileCopyrightText: 2012-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2012-2018 Fedor Sakharov <fedor.sakharov@gmail.com>
// SPDX-FileCopyrightText: 2023 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// This file mirrors rz_bin_dwarf.h. rz_arch and rz_core access the members
// directly. test_dwarf_layout checks the C side of the same layouts.
package rz_bin

import "core:c"
import util "rz:util/odin"

// Enables RZ_LOG_DEBUG(). Mirrors RZ_BUILD_DEBUG in rz_userconf.h.
BUILD_DEBUG :: #config(RZ_BUILD_DEBUG, false)

// Mirrors DW_LNS, a standard opcode of the line number program.
Dwarf_Line_Standard_Op :: enum c.uint {
	Copy               = 0x01,
	Advance_Pc         = 0x02,
	Advance_Line       = 0x03,
	Set_File           = 0x04,
	Set_Column         = 0x05,
	Negate_Stmt        = 0x06,
	Set_Basic_Block    = 0x07,
	Const_Add_Pc       = 0x08,
	Fixed_Advance_Pc   = 0x09,
	Set_Prologue_End   = 0x0a,
	Set_Epilogue_Begin = 0x0b,
	Set_Isa            = 0x0c,
}

// Mirrors DW_LNE, an extended opcode of the line number program.
Dwarf_Line_Extended_Op :: enum c.uint {
	End_Sequence                = 0x01,
	Set_Address                 = 0x02,
	Define_File                 = 0x03,
	Set_Discriminator           = 0x04,
	Lo_User                     = 0x80,
	Hi_User                     = 0xff,
	HP_Negate_Is_UV_Update      = 0x11,
	HP_Push_Context             = 0x12,
	HP_Pop_Context              = 0x13,
	HP_Set_File_Line_Column     = 0x14,
	HP_Set_Routine_Name         = 0x15,
	HP_Set_Sequence             = 0x16,
	HP_Negate_Post_Semantics    = 0x17,
	HP_Negate_Function_Exit     = 0x18,
	HP_Negate_Front_End_Logical = 0x19,
	HP_Define_Proc              = 0x20,
}

// Mirrors DW_TAG, the kind of a debugging information entry.
Dwarf_Tag :: enum c.uint {
	Null_Entry                   = 0x00,
	Array_Type                   = 0x01,
	Class_Type                   = 0x02,
	Entry_Point                  = 0x03,
	Enumeration_Type             = 0x04,
	Formal_Parameter             = 0x05,
	Imported_Declaration         = 0x08,
	Label                        = 0x0a,
	Lexical_Block                = 0x0b,
	Member                       = 0x0d,
	Pointer_Type                 = 0x0f,
	Reference_Type               = 0x10,
	Compile_Unit                 = 0x11,
	String_Type                  = 0x12,
	Structure_Type               = 0x13,
	Subroutine_Type              = 0x15,
	Typedef                      = 0x16,
	Union_Type                   = 0x17,
	Unspecified_Parameters       = 0x18,
	Variant                      = 0x19,
	Common_Block                 = 0x1a,
	Common_Inclusion             = 0x1b,
	Inheritance                  = 0x1c,
	Inlined_Subroutine           = 0x1d,
	Module                       = 0x1e,
	Ptr_To_Member_Type           = 0x1f,
	Set_Type                     = 0x20,
	Subrange_Type                = 0x21,
	With_Stmt                    = 0x22,
	Access_Declaration           = 0x23,
	Base_Type                    = 0x24,
	Catch_Block                  = 0x25,
	Const_Type                   = 0x26,
	Constant                     = 0x27,
	Enumerator                   = 0x28,
	File_Type                    = 0x29,
	Friend                       = 0x2a,
	Namelist                     = 0x2b,
	Namelist_Item                = 0x2c,
	Namelist_Items               = 0x2c,
	Packed_Type                  = 0x2d,
	Subprogram                   = 0x2e,
	Template_Type_Parameter      = 0x2f,
	Template_Type_Param          = 0x2f,
	Template_Value_Parameter     = 0x30,
	Template_Value_Param         = 0x30,
	Thrown_Type                  = 0x31,
	Try_Block                    = 0x32,
	Variant_Part                 = 0x33,
	Variable                     = 0x34,
	Volatile_Type                = 0x35,
	Dwarf_Procedure              = 0x36,
	Restrict_Type                = 0x37,
	Interface_Type               = 0x38,
	Namespace                    = 0x39,
	Imported_Module              = 0x3a,
	Unspecified_Type             = 0x3b,
	Partial_Unit                 = 0x3c,
	Imported_Unit                = 0x3d,
	Mutable_Type                 = 0x3e,
	Condition                    = 0x3f,
	Shared_Type                  = 0x40,
	Type_Unit                    = 0x41,
	Rvalue_Reference_Type        = 0x42,
	Template_Alias               = 0x43,
	Coarray_Type                 = 0x44,
	Generic_Subrange             = 0x45,
	Dynamic_Type                 = 0x46,
	Atomic_Type                  = 0x47,
	Call_Site                    = 0x48,
	Call_Site_Parameter          = 0x49,
	Skeleton_Unit                = 0x4a,
	Immutable_Type               = 0x4b,
	Lo_User                      = 0x4080,
	Hi_User                      = 0xffff,
	MIPS_Loop                    = 0x4081,
	HP_Array_Descriptor          = 0x4090,
	HP_Bliss_Field               = 0x4091,
	HP_Bliss_Field_Set           = 0x4092,
	Format_Label                 = 0x4101,
	Function_Template            = 0x4102,
	Class_Template               = 0x4103,
	GNU_BINCL                    = 0x4104,
	GNU_EINCL                    = 0x4105,
	GNU_Template_Template_Param  = 0x4106,
	GNU_Template_Parameter_Pack  = 0x4107,
	GNU_Formal_Parameter_Pack    = 0x4108,
	GNU_Call_Site                = 0x4109,
	GNU_Call_Site_Parameter      = 0x410a,
	APPLE_Property               = 0x4200,
	SUN_Function_Template        = 0x4201,
	SUN_Class_Template           = 0x4202,
	SUN_Struct_Template          = 0x4203,
	SUN_Union_Template           = 0x4204,
	SUN_Indirect_Inheritance     = 0x4205,
	SUN_Codeflags                = 0x4206,
	SUN_Memop_Info               = 0x4207,
	SUN_Omp_Child_Func           = 0x4208,
	SUN_Rtti_Descriptor          = 0x4209,
	SUN_Dtor_Info                = 0x420a,
	SUN_Dtor                     = 0x420b,
	SUN_F90_Interface            = 0x420c,
	SUN_Fortran_Vax_Structure    = 0x420d,
	ALTIUM_Circ_Type             = 0x5101,
	ALTIUM_Mwa_Circ_Type         = 0x5102,
	ALTIUM_Rev_Carry_Type        = 0x5103,
	ALTIUM_Rom                   = 0x5111,
	Upc_Shared_Type              = 0x8765,
	Upc_Strict_Type              = 0x8766,
	Upc_Relaxed_Type             = 0x8767,
	PGI_Kanji_Type               = 0xa000,
	PGI_Interface_Block          = 0xa020,
	BORLAND_Property             = 0xb000,
	BORLAND_Delphi_String        = 0xb001,
	BORLAND_Delphi_Dynamic_Array = 0xb002,
	BORLAND_Delphi_Set           = 0xb003,
	BORLAND_Delphi_Variant       = 0xb004,
}

// Mirrors DW_CHILDREN.
Dwarf_Children :: enum c.uint {
	No  = 0x00,
	Yes = 0x01,
}

// Mirrors DW_AT, the name of an attribute.
Dwarf_Attribute_Name :: enum c.uint {
	Sibling                                = 0x01,
	Location                               = 0x02,
	Name                                   = 0x03,
	Ordering                               = 0x09,
	Byte_Size                              = 0x0b,
	Bit_Offset                             = 0x0c,
	Bit_Size                               = 0x0d,
	Stmt_List                              = 0x10,
	Low_Pc                                 = 0x11,
	High_Pc                                = 0x12,
	Language                               = 0x13,
	Discr                                  = 0x15,
	Discr_Value                            = 0x16,
	Visibility                             = 0x17,
	Import                                 = 0x18,
	String_Length                          = 0x19,
	Common_Reference                       = 0x1a,
	Comp_Dir                               = 0x1b,
	Const_Value                            = 0x1c,
	Containing_Type                        = 0x1d,
	Default_Value                          = 0x1e,
	Inline                                 = 0x20,
	Is_Optional                            = 0x21,
	Lower_Bound                            = 0x22,
	Producer                               = 0x25,
	Prototyped                             = 0x27,
	Return_Addr                            = 0x2a,
	Start_Scope                            = 0x2c,
	Stride_Size                            = 0x2e,
	Upper_Bound                            = 0x2f,
	Abstract_Origin                        = 0x31,
	Accessibility                          = 0x32,
	Address_Class                          = 0x33,
	Artificial                             = 0x34,
	Base_Types                             = 0x35,
	Calling_Convention                     = 0x36,
	Count                                  = 0x37,
	Data_Member_Location                   = 0x38,
	Decl_Column                            = 0x39,
	Decl_File                              = 0x3a,
	Decl_Line                              = 0x3b,
	Declaration                            = 0x3c,
	Discr_List                             = 0x3d,
	Encoding                               = 0x3e,
	External                               = 0x3f,
	Frame_Base                             = 0x40,
	Friend                                 = 0x41,
	Identifier_Case                        = 0x42,
	Macro_Info                             = 0x43,
	Namelist_Item                          = 0x44,
	Priority                               = 0x45,
	Segment                                = 0x46,
	Specification                          = 0x47,
	Static_Link                            = 0x48,
	Type                                   = 0x49,
	Use_Location                           = 0x4a,
	Variable_Parameter                     = 0x4b,
	Virtuality                             = 0x4c,
	Vtable_Elem_Location                   = 0x4d,
	Allocated                              = 0x4e,
	Associated                             = 0x4f,
	Data_Location                          = 0x50,
	Byte_Stride                            = 0x51,
	Entry_Pc                               = 0x52,
	Use_UTF8                               = 0x53,
	Extension                              = 0x54,
	Ranges                                 = 0x55,
	Trampoline                             = 0x56,
	Call_Column                            = 0x57,
	Call_File                              = 0x58,
	Call_Line                              = 0x59,
	Description                            = 0x5a,
	Binary_Scale                           = 0x5b,
	Decimal_Scale                          = 0x5c,
	Small                                  = 0x5d,
	Decimal_Sign                           = 0x5e,
	Digit_Count                            = 0x5f,
	Picture_String                         = 0x60,
	Mutable                                = 0x61,
	Threads_Scaled                         = 0x62,
	Explicit                               = 0x63,
	Object_Pointer                         = 0x64,
	Endianity                              = 0x65,
	Elemental                              = 0x66,
	Pure                                   = 0x67,
	Recursive                              = 0x68,
	Signature                              = 0x69,
	Main_Subprogram                        = 0x6a,
	Data_Bit_Offset                        = 0x6b,
	Const_Expr                             = 0x6c,
	Enum_Class                             = 0x6d,
	Linkage_Name                           = 0x6e,
	String_Length_Bit_Size                 = 0x6f,
	String_Length_Byte_Size                = 0x70,
	Rank                                   = 0x71,
	Str_Offsets_Base                       = 0x72,
	Addr_Base                              = 0x73,
	Rnglists_Base                          = 0x74,
	Reserved                               = 0x75,
	Dwo_Name                               = 0x76,
	Reference                              = 0x77,
	Rvalue_Reference                       = 0x78,
	Macros                                 = 0x79,
	Call_All_Calls                         = 0x7a,
	Call_All_Source_Calls                  = 0x7b,
	Call_All_Tail_Calls                    = 0x7c,
	Call_Return_Pc                         = 0x7d,
	Call_Value                             = 0x7e,
	Call_Origin                            = 0x7f,
	Call_Parameter                         = 0x80,
	Call_Pc                                = 0x81,
	Call_Tail_Call                         = 0x82,
	Call_Target                            = 0x83,
	Call_Target_Clobbered                  = 0x84,
	Call_Data_Location                     = 0x85,
	Call_Data_Value                        = 0x86,
	Noreturn                               = 0x87,
	Alignment                              = 0x88,
	Export_Symbols                         = 0x89,
	Deleted                                = 0x8a,
	Defaulted                              = 0x8b,
	Loclists_Base                          = 0x8c,
	Lo_User                                = 0x2000,
	MIPS_Fde                               = 0x2001,
	MIPS_Loop_Begin                        = 0x2002,
	MIPS_Tail_Loop_Begin                   = 0x2003,
	MIPS_Epilog_Begin                      = 0x2004,
	MIPS_Loop_Unroll_Factor                = 0x2005,
	MIPS_Software_Pipeline_Depth           = 0x2006,
	MIPS_Linkage_Name                      = 0x2007,
	MIPS_Stride                            = 0x2008,
	MIPS_Abstract_Name                     = 0x2009,
	MIPS_Clone_Origin                      = 0x200a,
	MIPS_Has_Inlines                       = 0x200b,
	MIPS_Stride_Byte                       = 0x200c,
	MIPS_Stride_Elem                       = 0x200d,
	MIPS_Ptr_Dopetype                      = 0x200e,
	MIPS_Allocatable_Dopetype              = 0x200f,
	MIPS_Assumed_Shape_Dopetype            = 0x2010,
	MIPS_Assumed_Size                      = 0x2011,
	INTEL_Other_Endian                     = 0x2026,
	Sf_Names                               = 0x2101,
	Src_Info                               = 0x2102,
	Mac_Info                               = 0x2103,
	Src_Coords                             = 0x2104,
	Body_Begin                             = 0x2105,
	Body_End                               = 0x2106,
	GNU_Vector                             = 0x2107,
	GNU_Guarded_By                         = 0x2108,
	GNU_Pt_Guarded_By                      = 0x2109,
	GNU_Guarded                            = 0x210a,
	GNU_Pt_Guarded                         = 0x210b,
	GNU_Locks_Excluded                     = 0x210c,
	GNU_Exclusive_Locks_Required           = 0x210d,
	GNU_Shared_Locks_Required              = 0x210e,
	GNU_Odr_Signature                      = 0x210f,
	GNU_Template_Name                      = 0x2110,
	GNU_Call_Site_Value                    = 0x2111,
	GNU_Call_Site_Data_Value               = 0x2112,
	GNU_Call_Site_Target                   = 0x2113,
	GNU_Call_Site_Target_Clobbered         = 0x2114,
	GNU_Tail_Call                          = 0x2115,
	GNU_All_Tail_Call_Sites                = 0x2116,
	GNU_All_Call_Sites                     = 0x2117,
	GNU_All_Source_Call_Sites              = 0x2118,
	GNU_Macros                             = 0x2119,
	GNU_Deleted                            = 0x211a,
	GNU_Dwo_Name                           = 0x2130,
	GNU_Dwo_Id                             = 0x2131,
	GNU_Ranges_Base                        = 0x2132,
	GNU_Addr_Base                          = 0x2133,
	GNU_Pubnames                           = 0x2134,
	GNU_Pubtypes                           = 0x2135,
	GNU_Discriminator                      = 0x2136,
	GNU_Locviews                           = 0x2137,
	GNU_Entry_View                         = 0x2138,
	SUN_Template                           = 0x2201,
	SUN_Alignment                          = 0x2202,
	SUN_Vtable                             = 0x2203,
	SUN_Count_Guarantee                    = 0x2204,
	SUN_Command_Line                       = 0x2205,
	SUN_Vbase                              = 0x2206,
	SUN_Compile_Options                    = 0x2207,
	SUN_Language                           = 0x2208,
	SUN_Browser_File                       = 0x2209,
	SUN_Vtable_Abi                         = 0x2210,
	SUN_Func_Offsets                       = 0x2211,
	SUN_Cf_Kind                            = 0x2212,
	SUN_Vtable_Index                       = 0x2213,
	SUN_Omp_Tpriv_Addr                     = 0x2214,
	SUN_Omp_Child_Func                     = 0x2215,
	SUN_Func_Offset                        = 0x2216,
	SUN_Memop_Type_Ref                     = 0x2217,
	SUN_Profile_Id                         = 0x2218,
	SUN_Memop_Signature                    = 0x2219,
	SUN_Obj_Dir                            = 0x2220,
	SUN_Obj_File                           = 0x2221,
	SUN_Original_Name                      = 0x2222,
	SUN_Hwcprof_Signature                  = 0x2223,
	SUN_Amd64_Parmdump                     = 0x2224,
	SUN_Part_Link_Name                     = 0x2225,
	SUN_Link_Name                          = 0x2226,
	SUN_Pass_With_Const                    = 0x2227,
	SUN_Return_With_Const                  = 0x2228,
	SUN_Import_By_Name                     = 0x2229,
	SUN_F90_Pointer                        = 0x222a,
	SUN_Pass_By_Ref                        = 0x222b,
	SUN_F90_Allocatable                    = 0x222c,
	SUN_F90_Assumed_Shape_Array            = 0x222d,
	SUN_C_Vla                              = 0x222e,
	SUN_Return_Value_Ptr                   = 0x2230,
	SUN_Dtor_Start                         = 0x2231,
	SUN_Dtor_Length                        = 0x2232,
	SUN_Dtor_State_Initial                 = 0x2233,
	SUN_Dtor_State_Final                   = 0x2234,
	SUN_Dtor_State_Deltas                  = 0x2235,
	SUN_Import_By_Lname                    = 0x2236,
	SUN_F90_Use_Only                       = 0x2237,
	SUN_Namelist_Spec                      = 0x2238,
	SUN_Is_Omp_Child_Func                  = 0x2239,
	SUN_Fortran_Main_Alias                 = 0x223a,
	SUN_Fortran_Based                      = 0x223b,
	ALTIUM_Loclist                         = 0x2300,
	Use_GNAT_Descriptive_Type              = 0x2301,
	GNAT_Descriptive_Type                  = 0x2302,
	GNU_Numerator                          = 0x2303,
	GNU_Denominator                        = 0x2304,
	GNU_Bias                               = 0x2305,
	Upc_Threads_Scaled                     = 0x3210,
	PGI_Lbase                              = 0x3a00,
	PGI_Soffset                            = 0x3a01,
	PGI_Lstride                            = 0x3a02,
	BORLAND_Property_Read                  = 0x3b11,
	BORLAND_Property_Write                 = 0x3b12,
	BORLAND_Property_Implements            = 0x3b13,
	BORLAND_Property_Index                 = 0x3b14,
	BORLAND_Property_Default               = 0x3b15,
	BORLAND_Delphi_Unit                    = 0x3b20,
	BORLAND_Delphi_Class                   = 0x3b21,
	BORLAND_Delphi_Record                  = 0x3b22,
	BORLAND_Delphi_Metaclass               = 0x3b23,
	BORLAND_Delphi_Constructor             = 0x3b24,
	BORLAND_Delphi_Destructor              = 0x3b25,
	BORLAND_Delphi_Anonymous_Method        = 0x3b26,
	BORLAND_Delphi_Interface               = 0x3b27,
	BORLAND_Delphi_ABI                     = 0x3b28,
	BORLAND_Delphi_Return                  = 0x3b29,
	BORLAND_Delphi_Frameptr                = 0x3b30,
	BORLAND_Closure                        = 0x3b31,
	LLVM_Include_Path                      = 0x3e00,
	LLVM_Config_Macros                     = 0x3e01,
	LLVM_Isysroot                          = 0x3e02,
	LLVM_Tag_Offset                        = 0x3e03,
	LLVM_Ptrauth_Key                       = 0x3e04,
	LLVM_Ptrauth_Address_Discriminated     = 0x3e05,
	LLVM_Ptrauth_Extra_Discriminator       = 0x3e06,
	LLVM_Apinotes                          = 0x3e07,
	LLVM_Ptrauth_Isa_Pointer               = 0x3e08,
	LLVM_Ptrauth_Authenticates_Null_Values = 0x3e09,
	APPLE_Optimized                        = 0x3fe1,
	APPLE_Flags                            = 0x3fe2,
	APPLE_Isa                              = 0x3fe3,
	APPLE_Block                            = 0x3fe4,
	APPLE_Major_Runtime_Vers               = 0x3fe5,
	APPLE_Runtime_Class                    = 0x3fe6,
	APPLE_Omit_Frame_Ptr                   = 0x3fe7,
	APPLE_Property_Name                    = 0x3fe8,
	APPLE_Property_Getter                  = 0x3fe9,
	APPLE_Property_Setter                  = 0x3fea,
	APPLE_Property_Attribute               = 0x3feb,
	APPLE_Objc_Complete_Type               = 0x3fec,
	APPLE_Property                         = 0x3fed,
	APPLE_Objc_Direct                      = 0x3fee,
	APPLE_Sdk                              = 0x3fef,
	APPLE_Origin                           = 0x3ff0,
	Hi_User                                = 0x3fff,
}

// Mirrors DW_FORM, the encoding of an attribute.
Dwarf_Form :: enum c.uint {
	Addr           = 0x01,
	Block2         = 0x03,
	Block4         = 0x04,
	Data2          = 0x05,
	Data4          = 0x06,
	Data8          = 0x07,
	String         = 0x08,
	Block          = 0x09,
	Block1         = 0x0a,
	Data1          = 0x0b,
	Flag           = 0x0c,
	Sdata          = 0x0d,
	Strp           = 0x0e,
	Udata          = 0x0f,
	Ref_Addr       = 0x10,
	Ref1           = 0x11,
	Ref2           = 0x12,
	Ref4           = 0x13,
	Ref8           = 0x14,
	Ref_Udata      = 0x15,
	Indirect       = 0x16,
	Sec_Offset     = 0x17,
	Exprloc        = 0x18,
	Flag_Present   = 0x19,
	Strx           = 0x1a,
	Addrx          = 0x1b,
	Ref_Sup4       = 0x1c,
	Strp_Sup       = 0x1d,
	Data16         = 0x1e,
	Line_Ptr       = 0x1f,
	Ref_Sig8       = 0x20,
	Implicit_Const = 0x21,
	Loclistx       = 0x22,
	Rnglistx       = 0x23,
	Ref_Sup8       = 0x24,
	Strx1          = 0x25,
	Strx2          = 0x26,
	Strx3          = 0x27,
	Strx4          = 0x28,
	Addrx1         = 0x29,
	Addrx2         = 0x2a,
	Addrx3         = 0x2b,
	Addrx4         = 0x2c,
	GNU_Addr_Index = 0x1f01,
	GNU_Str_Index  = 0x1f02,
	GNU_Ref_Alt    = 0x1f20,
	GNU_Strp_Alt   = 0x1f21,
}

// Mirrors DW_OP, an operation of an expression.
Dwarf_Op :: enum c.uint {
	Addr                 = 0x03,
	Deref                = 0x06,
	Const1u              = 0x08,
	Const1s              = 0x09,
	Const2u              = 0x0a,
	Const2s              = 0x0b,
	Const4u              = 0x0c,
	Const4s              = 0x0d,
	Const8u              = 0x0e,
	Const8s              = 0x0f,
	Constu               = 0x10,
	Consts               = 0x11,
	Dup                  = 0x12,
	Drop                 = 0x13,
	Over                 = 0x14,
	Pick                 = 0x15,
	Swap                 = 0x16,
	Rot                  = 0x17,
	Xderef               = 0x18,
	Abs                  = 0x19,
	And                  = 0x1a,
	Div                  = 0x1b,
	Minus                = 0x1c,
	Mod                  = 0x1d,
	Mul                  = 0x1e,
	Neg                  = 0x1f,
	Not                  = 0x20,
	Or                   = 0x21,
	Plus                 = 0x22,
	Plus_Uconst          = 0x23,
	Shl                  = 0x24,
	Shr                  = 0x25,
	Shra                 = 0x26,
	Xor                  = 0x27,
	Skip                 = 0x2f,
	Bra                  = 0x28,
	Eq                   = 0x29,
	Ge                   = 0x2a,
	Gt                   = 0x2b,
	Le                   = 0x2c,
	Lt                   = 0x2d,
	Ne                   = 0x2e,
	Lit0                 = 0x30,
	Lit1                 = 0x31,
	Lit2                 = 0x32,
	Lit3                 = 0x33,
	Lit4                 = 0x34,
	Lit5                 = 0x35,
	Lit6                 = 0x36,
	Lit7                 = 0x37,
	Lit8                 = 0x38,
	Lit9                 = 0x39,
	Lit10                = 0x3a,
	Lit11                = 0x3b,
	Lit12                = 0x3c,
	Lit13                = 0x3d,
	Lit14                = 0x3e,
	Lit15                = 0x3f,
	Lit16                = 0x40,
	Lit17                = 0x41,
	Lit18                = 0x42,
	Lit19                = 0x43,
	Lit20                = 0x44,
	Lit21                = 0x45,
	Lit22                = 0x46,
	Lit23                = 0x47,
	Lit24                = 0x48,
	Lit25                = 0x49,
	Lit26                = 0x4a,
	Lit27                = 0x4b,
	Lit28                = 0x4c,
	Lit29                = 0x4d,
	Lit30                = 0x4e,
	Lit31                = 0x4f,
	Reg0                 = 0x50,
	Reg1                 = 0x51,
	Reg2                 = 0x52,
	Reg3                 = 0x53,
	Reg4                 = 0x54,
	Reg5                 = 0x55,
	Reg6                 = 0x56,
	Reg7                 = 0x57,
	Reg8                 = 0x58,
	Reg9                 = 0x59,
	Reg10                = 0x5a,
	Reg11                = 0x5b,
	Reg12                = 0x5c,
	Reg13                = 0x5d,
	Reg14                = 0x5e,
	Reg15                = 0x5f,
	Reg16                = 0x60,
	Reg17                = 0x61,
	Reg18                = 0x62,
	Reg19                = 0x63,
	Reg20                = 0x64,
	Reg21                = 0x65,
	Reg22                = 0x66,
	Reg23                = 0x67,
	Reg24                = 0x68,
	Reg25                = 0x69,
	Reg26                = 0x6a,
	Reg27                = 0x6b,
	Reg28                = 0x6c,
	Reg29                = 0x6d,
	Reg30                = 0x6e,
	Reg31                = 0x6f,
	Breg0                = 0x70,
	Breg1                = 0x71,
	Breg2                = 0x72,
	Breg3                = 0x73,
	Breg4                = 0x74,
	Breg5                = 0x75,
	Breg6                = 0x76,
	Breg7                = 0x77,
	Breg8                = 0x78,
	Breg9                = 0x79,
	Breg10               = 0x7a,
	Breg11               = 0x7b,
	Breg12               = 0x7c,
	Breg13               = 0x7d,
	Breg14               = 0x7e,
	Breg15               = 0x7f,
	Breg16               = 0x80,
	Breg17               = 0x81,
	Breg18               = 0x82,
	Breg19               = 0x83,
	Breg20               = 0x84,
	Breg21               = 0x85,
	Breg22               = 0x86,
	Breg23               = 0x87,
	Breg24               = 0x88,
	Breg25               = 0x89,
	Breg26               = 0x8a,
	Breg27               = 0x8b,
	Breg28               = 0x8c,
	Breg29               = 0x8d,
	Breg30               = 0x8e,
	Breg31               = 0x8f,
	Regx                 = 0x90,
	Fbreg                = 0x91,
	Bregx                = 0x92,
	Piece                = 0x93,
	Deref_Size           = 0x94,
	Xderef_Size          = 0x95,
	Nop                  = 0x96,
	Push_Object_Address  = 0x97,
	Call2                = 0x98,
	Call4                = 0x99,
	Call_Ref             = 0x9a,
	Form_Tls_Address     = 0x9b,
	Call_Frame_Cfa       = 0x9c,
	Bit_Piece            = 0x9d,
	Implicit_Value       = 0x9e,
	Stack_Value          = 0x9f,
	Implicit_Pointer     = 0xa0,
	Addrx                = 0xa1,
	Constx               = 0xa2,
	Entry_Value          = 0xa3,
	Const_Type           = 0xa4,
	Regval_Type          = 0xa5,
	Deref_Type           = 0xa6,
	Xderef_Type          = 0xa7,
	Convert              = 0xa8,
	Reinterpret          = 0xa9,
	GNU_Push_Tls_Address = 0xe0,
	GNU_Uninit           = 0xf0,
	GNU_Encoded_Addr     = 0xf1,
	GNU_Implicit_Pointer = 0xf2,
	GNU_Entry_Value      = 0xf3,
	GNU_Const_Type       = 0xf4,
	GNU_Regval_Type      = 0xf5,
	GNU_Deref_Type       = 0xf6,
	GNU_Convert          = 0xf7,
	GNU_Reinterpret      = 0xf9,
	GNU_Parameter_Ref    = 0xfa,
	GNU_Addr_Index       = 0xfb,
	GNU_Const_Index      = 0xfc,
	WASM_Location        = 0xed,
	Lo_User              = 0xe0,
	Hi_User              = 0xff,
}

// Mirrors DW_ATE.
Dwarf_Base_Type_Encoding :: enum c.uint {
	Address         = 0x01,
	Boolean         = 0x02,
	Complex_Float   = 0x03,
	Float           = 0x04,
	Signed          = 0x05,
	Signed_Char     = 0x06,
	Unsigned        = 0x07,
	Unsigned_Char   = 0x08,
	Imaginary_Float = 0x09,
	Packed_Decimal  = 0x0a,
	Numeric_String  = 0x0b,
	Edited          = 0x0c,
	Signed_Fixed    = 0x0d,
	Unsigned_Fixed  = 0x0e,
	Decimal_Float   = 0x0f,
	UTF             = 0x10,
	Lo_User         = 0x80,
	Hi_User         = 0xff,
}

// Mirrors DW_RLE.
Dwarf_Range_List_Entry_Kind :: enum c.uint {
	End_Of_List   = 0x00,
	Base_Addressx = 0x01,
	Startx_Endx   = 0x02,
	Startx_Length = 0x03,
	Offset_Pair   = 0x04,
	Base_Address  = 0x05,
	Start_End     = 0x06,
	Start_Length  = 0x07,
}

// Mirrors enum DW_LLE.
Dwarf_Location_List_Entry_Kind :: enum c.uint {
	End_Of_List      = 0x00,
	Base_Addressx    = 0x01,
	Startx_Endx      = 0x02,
	Startx_Length    = 0x03,
	Offset_Pair      = 0x04,
	Default_Location = 0x05,
	Base_Address     = 0x06,
	Start_End        = 0x07,
	Start_Length     = 0x08,
	GNU_View_Pair    = 0x09,
}

// Mirrors DW_DS.
Dwarf_Decimal_Sign :: enum c.uint {
	Unsigned           = 0x01,
	Leading_Overpunch  = 0x02,
	Trailing_Overpunch = 0x03,
	Leading_Separate   = 0x04,
	Trailing_Separate  = 0x05,
}

// Mirrors DW_END.
Dwarf_Endianity :: enum c.uint {
	Default = 0x00,
	Big     = 0x01,
	Little  = 0x02,
	Lo_User = 0x40,
	Hi_User = 0xff,
}

// Mirrors DW_ACCESS.
Dwarf_Accessibility :: enum c.uint {
	Public    = 0x01,
	Protected = 0x02,
	Private   = 0x03,
}

// Mirrors DW_VIS.
Dwarf_Visibility :: enum c.uint {
	Local     = 0x01,
	Exported  = 0x02,
	Qualified = 0x03,
}

// Mirrors DW_VIRTUALITY.
Dwarf_Virtuality :: enum c.uint {
	None         = 0x00,
	Virtual      = 0x01,
	Pure_Virtual = 0x02,
}

// Mirrors DW_LANG.
Dwarf_Language :: enum c.uint {
	C89                 = 0x0001,
	C                   = 0x0002,
	Ada83               = 0x0003,
	C_Plus_Plus         = 0x0004,
	Cobol74             = 0x0005,
	Cobol85             = 0x0006,
	Fortran77           = 0x0007,
	Fortran90           = 0x0008,
	Pascal83            = 0x0009,
	Modula2             = 0x000a,
	Java                = 0x000b,
	C99                 = 0x000c,
	Ada95               = 0x000d,
	Fortran95           = 0x000e,
	PLI                 = 0x000f,
	ObjC                = 0x0010,
	ObjC_Plus_Plus      = 0x0011,
	UPC                 = 0x0012,
	D                   = 0x0013,
	Python              = 0x0014,
	Rust                = 0x001c,
	C11                 = 0x001d,
	Swift               = 0x001e,
	Julia               = 0x001f,
	Dylan               = 0x0020,
	C_Plus_Plus_14      = 0x0021,
	Fortran03           = 0x0022,
	Fortran08           = 0x0023,
	RenderScript        = 0x0024,
	BLISS               = 0x0025,
	Kotlin              = 0x0026,
	Zig                 = 0x0027,
	Crystal             = 0x0028,
	C_Plus_Plus_17      = 0x002a,
	C_Plus_Plus_20      = 0x002b,
	C17                 = 0x002c,
	Fortran18           = 0x002d,
	Ada2005             = 0x002e,
	Ada2012             = 0x002f,
	HIP                 = 0x0030,
	Assembly            = 0x0031,
	C_Sharp             = 0x0032,
	Mojo                = 0x0033,
	Lo_User             = 0x8000,
	Hi_User             = 0xffff,
	Mips_Assembler      = 0x8001,
	GOOGLE_RenderScript = 0x8e57,
	SUN_Assembler       = 0x9001,
	ALTIUM_Assembler    = 0x9101,
	BORLAND_Delphi      = 0xb000,
}

// Mirrors DW_ID.
Dwarf_Identifier_Case :: enum c.uint {
	Case_Sensitive   = 0x00,
	Up_Case          = 0x01,
	Down_Case        = 0x02,
	Case_Insensitive = 0x03,
}

// Mirrors DW_CC.
Dwarf_Calling_Convention :: enum c.uint {
	Normal  = 0x01,
	Program = 0x02,
	Nocall  = 0x03,
	Lo_User = 0x40,
	Hi_User = 0xff,
}

// Mirrors DW_INL.
Dwarf_Inline :: enum c.uint {
	Not_Inlined          = 0x00,
	Inlined              = 0x01,
	Declared_Not_Inlined = 0x02,
	Declared_Inlined     = 0x03,
}

// Mirrors DW_ORD.
Dwarf_Array_Ordering :: enum c.uint {
	Row_Major = 0x00,
	Col_Major = 0x01,
}

// Mirrors DW_DSC.
Dwarf_Discriminant :: enum c.uint {
	Label = 0x00,
	Range = 0x01,
}

// Mirrors DW_MACINFO.
Dwarf_Macro_Info :: enum c.uint {
	Define     = 0x01,
	Undef      = 0x02,
	Start_File = 0x03,
	End_File   = 0x04,
	Vendor_Ext = 0xff,
}

// Mirrors DW_CFA.
Dwarf_Call_Frame_Op :: enum c.uint {
	Advance_Loc        = 0x40,
	Offset             = 0x80,
	Restore            = 0xc0,
	Nop                = 0x00,
	Set_Loc            = 0x01,
	Advance_Loc1       = 0x02,
	Advance_Loc2       = 0x03,
	Advance_Loc4       = 0x04,
	Offse_Extended     = 0x05,
	Restore_Extended   = 0x06,
	Undefined          = 0x07,
	Same_Value         = 0x08,
	Register           = 0x09,
	Remember_State     = 0x0a,
	Restore_State      = 0x0b,
	Def_Cfa            = 0x0c,
	Def_Cfa_Register   = 0x0d,
	Def_Cfa_Offset     = 0x0e,
	Def_Cfa_Expression = 0x0f,
	Expression         = 0x10,
	Offset_Extended_Sf = 0x11,
	Def_Cfa_Sf         = 0x12,
	Def_Cfa_Offset_Sf  = 0x13,
	Val_Offset         = 0x14,
	Val_Offset_Sf      = 0x15,
	Val_Expression     = 0x16,
	Lo_User            = 0x1c,
	Hi_User            = 0x3f,
}

// Mirrors DW_UT.
Dwarf_Unit_Type :: enum c.uint {
	Compile       = 0x01,
	Type          = 0x02,
	Partial       = 0x03,
	Skeleton      = 0x04,
	Split_Compile = 0x05,
	Split_Type    = 0x06,
	Lo_User       = 0x80,
	Hi_User       = 0xff,
}

// Mirrors DW_LNCT, the content of a member of a file or directory entry.
Dwarf_Line_Content_Type :: enum c.uint {
	Path            = 0x1,
	Directory_Index = 0x2,
	Timestamp       = 0x3,
	Size            = 0x4,
	MD5             = 0x5,
	Lo_User         = 0x2000,
	Hi_User         = 0x3fff,
}

// Mirrors RzBinEndianReader, a position in a section. Copies share the data.
Endian_Reader :: struct {
	data:        [^]u8,
	// Whether data and relocations are released with the reader.
	owned:       c.bool,
	// End of the readable part of data.
	length:      u64,
	// Can be greater than length.
	offset:      u64,
	big_endian:  c.bool,
	// Offset to ^u64, the value which replaces the one in the section. Can be nil.
	relocations: ^util.HtUP,
}

// Mirrors RzBinDwarfAttrSpec.
Dwarf_Attribute_Spec :: struct {
	at:      Dwarf_Attribute_Name,
	form:    Dwarf_Form,
	// The value of Implicit_Const.
	special: i64,
}

// Mirrors RzBinDwarfBlock.
Dwarf_Block :: Endian_Reader

// Mirrors RzBinDwarfAttrClass, which tells how to interpret the value.
Dwarf_Attribute_Class :: enum c.uint {
	Addr,
	// An offset to a set of addresses in .debug_addr.
	Addr_Base,
	// An index into a set of addresses in .debug_addr.
	Addr_Index,
	Block,
	Constant,
	UConstant,
	Exprloc,
	Flag,
	Loclist_Ptr,
	Mac_Ptr,
	Rangelist_Ptr,
	Reference,
	Unit_Ref,
	Sec_Offset,
	// An offset into .debug_str.
	Str_Ref,
	// An index into a set of entries in .debug_str_offsets.
	Str_Offset_Index,
	// An offset into .debug_line_str.
	Line_Str_Ref,
	String,
}

// Mirrors RzBinDwarfAttrValue.
Dwarf_Attribute_Value :: struct {
	kind:    Dwarf_Attribute_Class,
	using _: struct #raw_union {
		block:    Dwarf_Block,
		unsigned: u64,
		// The low half is first.
		wide:     [2]u64,
		signed:   i64,
		flag:     u8,
		string:   cstring,
	},
}

// Mirrors RzBinDwarfAttr.
Dwarf_Attribute :: struct {
	at:    Dwarf_Attribute_Name,
	form:  Dwarf_Form,
	value: Dwarf_Attribute_Value,
}

// Mirrors RzBinDwarfEncoding.
Dwarf_Encoding :: struct {
	address_size: u8,
	version:      u16,
	is_64bit:     c.bool,
}

// Mirrors RzBinDwarfCompUnitHdr.
Dwarf_Unit_Header :: struct {
	// Size of the unit without the length field.
	length:        u64,
	abbrev_offset: u64,
	// 0 before DWARF 5.
	ut:            Dwarf_Unit_Type,
	using _:       struct #raw_union {
		// Of Skeleton and Split_Compile units.
		dwo_id:  u64,
		// Of Type and Split_Type units.
		using _: struct {
			type_sig:    u64,
			type_offset: u64,
		},
	},
	// Without the length field.
	header_size:   u64,
	encoding:      Dwarf_Encoding,
}

// Mirrors RzBinDwarfDie, a debugging information entry.
Dwarf_Die :: struct {
	// Offset in the section, which references use.
	offset:       u64,
	tag:          Dwarf_Tag,
	// 0 for an entry which ends a list of children.
	abbrev_code:  u64,
	has_children: Dwarf_Children,
	// Elements are of type Dwarf_Attribute.
	attrs:        util.Vector,
	unit_offset:  c.size_t,
	// Index in the unit.
	index:        c.size_t,
	depth:        c.size_t,
	sibling:      u64,
}

// Mirrors RzBinDwarfCompUnit. The strings are borrowed from the sections.
Dwarf_Unit :: struct {
	offset:           u64,
	index:            u64,
	hdr:              Dwarf_Unit_Header,
	// Elements are of type Dwarf_Die.
	dies:             util.Vector,
	name:             cstring,
	comp_dir:         cstring,
	producer:         cstring,
	dwo_name:         cstring,
	language:         Dwarf_Language,
	low_pc:           u64,
	high_pc:          u64,
	// max(u64) if there is no line table.
	stmt_list:        u64,
	str_offsets_base: u64,
	addr_base:        u64,
	loclists_base:    u64,
	rnglists_base:    u64,
}

// Mirrors RzBinDwarfInfo.
Dwarf_Info :: struct {
	R:                  ^Endian_Reader,
	// Elements are of type Dwarf_Unit.
	units:              util.Vector,
	// Offset to ^Dwarf_Die
	die_by_offset:      ^util.HtUP,
	// Offset to ^Dwarf_Unit
	unit_by_offset:     ^util.HtUP,
	die_count:          c.size_t,
	// Offset of the line table to the borrowed directory of the unit.
	comp_dir_by_offset: ^util.HtUP,
	// Offset of the location list to the ^Dwarf_Encoding of the unit.
	location_encoding:  ^util.HtUP,
}

// Mirrors RzBinDwarfAbbrevDecl.
Dwarf_Abbrev_Decl :: struct {
	code:         u64,
	tag:          Dwarf_Tag,
	offset:       u64,
	has_children: Dwarf_Children,
	// Elements are of type Dwarf_Attribute_Spec.
	defs:         util.Vector,
}

// Mirrors RzBinDwarfAbbrevTable.
Dwarf_Abbrev_Table :: struct {
	// Elements are of type Dwarf_Abbrev_Decl.
	abbrevs: util.Vector,
	offset:  c.size_t,
}

// Mirrors RzBinDwarfAbbrev.
Dwarf_Abbrev :: struct {
	R:         ^Endian_Reader,
	// Offset to ^Dwarf_Abbrev_Table
	by_offset: ^util.HtUP,
	// Number of declarations in all tables.
	count:     c.size_t,
}

// Mirrors RzBinDwarfFileEntryFormat.
Dwarf_File_Entry_Format :: struct {
	content_type: Dwarf_Line_Content_Type,
	form:         Dwarf_Form,
}

// Mirrors RzBinDwarfFileEntry.
Dwarf_File_Entry :: struct {
	// Borrowed from the section, can be nil.
	path_name:       cstring,
	directory_index: u64,
	timestamp:       u64,
	size:            u64,
	md5:             [16]u8,
}

// Mirrors RzBinDwarfLineUnitHdr.
Dwarf_Line_Header :: struct {
	// Offset of the unit in .debug_line.
	offset:                  u64,
	unit_length:             u64,
	header_length:           u64,
	min_inst_len:            u8,
	max_ops_per_inst:        u8,
	default_is_stmt:         u8,
	line_base:               i32,
	line_range:              u8,
	opcode_base:             u8,
	segment_selector_size:   u8,
	encoding:                Dwarf_Encoding,
	// The number of LEB128 operands of each standard opcode from 1 to
	// opcode_base - 1. Borrowed from the section, nil if there are none.
	std_opcode_lengths:      [^]u8,
	// Elements are of type Dwarf_File_Entry_Format.
	directory_entry_formats: util.Vector,
	// Elements are strings of the section.
	directories:             util.Pointer_Vector,
	// Elements are of type Dwarf_File_Entry_Format.
	file_name_entry_formats: util.Vector,
	// Elements are of type Dwarf_File_Entry.
	file_names:              util.Vector,
}

// Mirrors RzBinDwarfLineOpType.
Dwarf_Line_Op_Type :: enum c.uint {
	// One byte without operands.
	Special,
	Standard,
	Extended,
	Extended_Unknown,
}

// Mirrors RzBinDwarfLineOp.
Dwarf_Line_Op :: struct {
	offset:  u64,
	type:    Dwarf_Line_Op_Type,
	using _: struct #raw_union {
		opcode:     Dwarf_Line_Standard_Op,
		ext_opcode: Dwarf_Line_Extended_Op,
	},
	// The operand of the opcode with the same name.
	args:    struct #raw_union {
		advance_pc:        u64,
		advance_line:      i64,
		set_file:          u64,
		set_column:        u64,
		fixed_advance_pc:  u64,
		set_isa:           u64,
		set_address:       u64,
		define_file:       Dwarf_File_Entry,
		set_discriminator: u64,
	},
}

// Mirrors RzBinDwarfLineUnit.
Dwarf_Line_Unit :: struct {
	hdr: Dwarf_Line_Header,
	// Elements are of type Dwarf_Line_Op.
	ops: util.Vector,
}

// Mirrors RzBinDwarfLine.
Dwarf_Line :: struct {
	R:     ^Endian_Reader,
	// Elements are ^Dwarf_Line_Unit.
	units: ^util.Pointer_Vector,
	lines: ^Bin_Source_Line_Info,
}

// Mirrors RzBinDwarfARange.
Dwarf_Arange :: struct {
	addr:   u64,
	length: u64,
}

// Mirrors RzBinDwarfARangeSet.
Dwarf_Arange_Set :: struct {
	unit_length:       u64,
	is_64bit:          c.bool,
	version:           u16,
	debug_info_offset: u64,
	address_size:      u8,
	segment_size:      u8,
	aranges_count:     c.size_t,
	aranges:           [^]Dwarf_Arange,
}

// Mirrors RzBinDwarfARanges.
Dwarf_Aranges :: struct {
	R:    ^Endian_Reader,
	// Elements are ^Dwarf_Arange_Set.
	list: ^util.List,
}

// Mirrors RzBinDwarfListsHdr.
Dwarf_Lists_Header :: struct {
	encoding:              Dwarf_Encoding,
	unit_length:           u64,
	offset_entry_count:    u32,
	segment_selector_size: u8,
	location_offsets:      [^]u64,
}

// Mirrors RzBinDwarfAddr.
Dwarf_Addr :: struct {
	R: ^Endian_Reader,
}

// Mirrors RzBinDwarfStr.
Dwarf_Str :: struct {
	R: ^Endian_Reader,
}

// Mirrors RzBinDwarfLineStr.
Dwarf_Line_Str :: Dwarf_Str

// Mirrors RzBinDwarfStrOffsets.
Dwarf_Str_Offsets :: struct {
	R:           ^Endian_Reader,
	encoding:    Dwarf_Encoding,
	unit_length: u64,
	padding:     u16,
}

// Mirrors RzBinDwarfRange. The end is not a part of the range.
Dwarf_Range :: struct {
	begin: u64,
	end:   u64,
}

// Mirrors RzBinDwarfRngListsFormat and RzBinDwarfLocListsFormat.
Dwarf_List_Format :: enum c.uint {
	// Pairs of addresses, which are used before DWARF 5.
	Bare,
	// Entries which start with their kind, since DWARF 5.
	Tagged,
}

// Mirrors RzBinDwarfRawRngListEntry. The members have the same offsets for all
// kinds of entries, therefore only one structure is needed for the union.
Dwarf_Raw_Range_List_Entry :: struct {
	encoding:                  Dwarf_Range_List_Entry_Kind,
	// Whether it is a pair of the bare format.
	is_address_or_offset_pair: c.bool,
	using _:                   struct #raw_union {
		// Of the kinds of base addresses, an address or an index.
		addr:    u64,
		using _: struct {
			// An address, an offset or an index.
			begin:   u64,
			using _: struct #raw_union {
				end:    u64,
				length: u64,
			},
		},
	},
}

// Mirrors RzBinDwarfRngList.
Dwarf_Range_List :: struct {
	offset:      u64,
	// Elements are ^Dwarf_Raw_Range_List_Entry.
	raw_entries: util.Pointer_Vector,
	// Elements are ^Dwarf_Range.
	entries:     util.Pointer_Vector,
}

// Mirrors RzBinDwarfRngLists.
Dwarf_Range_Lists :: struct {
	// Can be nil, but not both.
	rnglists:     ^Endian_Reader,
	ranges:       ^Endian_Reader,
	// Of the list which is being read.
	base_address: u64,
	hdr:          Dwarf_Lists_Header,
	// Offset to ^Dwarf_Range_List
	by_offset:    ^util.HtUP,
}

// Mirrors RzBinDwarfRawLocListEntry. Like Dwarf_Raw_Range_List_Entry, with the
// expression after the range. Default_Location only has the expression.
Dwarf_Raw_Location_List_Entry :: struct {
	encoding:                  Dwarf_Location_List_Entry_Kind,
	is_address_or_offset_pair: c.bool,
	using _:                   struct #raw_union {
		addr:         u64,
		using _:      struct {
			begin:   u64,
			using _: struct #raw_union {
				end:    u64,
				length: u64,
			},
			data:    Dwarf_Block,
		},
		default_data: Dwarf_Block,
	},
}

// Mirrors RzBinDwarfLocListEntry.
Dwarf_Location_List_Entry :: struct {
	range:      Dwarf_Range,
	// Borrowed from the raw entry.
	expression: ^Dwarf_Block,
	// rz_arch evaluates the expression and sets it, nil before.
	location:   ^Dwarf_Location,
}

// Mirrors RzBinDwarfLocList.
Dwarf_Location_List :: struct {
	offset:       u64,
	// Whether the locations of the entries were set.
	has_location: c.bool,
	// Elements are ^Dwarf_Raw_Location_List_Entry.
	raw_entries:  util.Pointer_Vector,
	// Elements are ^Dwarf_Location_List_Entry.
	entries:      util.Pointer_Vector,
}

// Mirrors RzBinDwarfLocLists.
Dwarf_Location_Lists :: struct {
	// Can be nil, but not both.
	loclists:     ^Endian_Reader,
	loc:          ^Endian_Reader,
	// Of the list which is being read.
	base_address: u64,
	hdr:          Dwarf_Lists_Header,
	// Offset to ^Dwarf_Location_List
	by_offset:    ^util.HtUP,
}

// Mirrors RzBinDWARF. Everything can be nil.
Dwarf :: struct {
	// The main file of a split file.
	parent:      ^Dwarf,
	aranges:     ^Dwarf_Aranges,
	line:        ^Dwarf_Line,
	loclists:    ^Dwarf_Location_Lists,
	rnglists:    ^Dwarf_Range_Lists,
	info:        ^Dwarf_Info,
	abbrev:      ^Dwarf_Abbrev,
	addr:        ^Dwarf_Addr,
	str:         ^Dwarf_Str,
	str_offsets: ^Dwarf_Str_Offsets,
	line_str:    ^Dwarf_Line_Str,
}

// Mirrors RzBinDwarfValueType.
Dwarf_Value_Type :: enum c.uint {
	// An address with the size of the unit and without a sign.
	Generic,
	I8,
	U8,
	I16,
	U16,
	I32,
	U32,
	F32,
	I64,
	U64,
	F64,
	I128,
	U128,
	Location,
}

// Mirrors RzBinDwarfValue.
Dwarf_Value :: struct {
	type:    Dwarf_Value_Type,
	using _: struct #raw_union {
		generic:  u64,
		as_u8:     u8,
		as_i8:     i8,
		as_u16:    u16,
		as_i16:    i16,
		as_u32:    u32,
		as_i32:    i32,
		as_u64:    u64,
		as_i64:    i64,
		as_f32:    f32,
		as_f64:    f64,
		// Owned.
		location: ^Dwarf_Location,
	},
}

// Mirrors RzBinDwarfPiece.
Dwarf_Piece :: struct {
	has_bit_offset:   c.bool,
	bit_offset:       u64,
	// Owned.
	location:         ^Dwarf_Location,
	has_size_in_bits: c.bool,
	size_in_bits:     u64,
}

// Mirrors RzBinDwarfEvaluationStateWaiting.
Dwarf_Evaluation_Waiting :: enum c.uint {
	Memory,
	Entry_Value,
	Relocated_Address,
	Indexed_Address,
	Tls,
	At_Location,
	Parameter_Ref,
	Fb_Reg,
}

Dwarf_Evaluation_State_Kind :: enum c.uint {
	Start,
	Ready,
	Error,
	Decode_Error,
	Complete,
	Waiting,
	Waiting_Resolve,
}

// Mirrors RzBinDwarfEvaluationState.
Dwarf_Evaluation_State :: struct {
	kind:    Dwarf_Evaluation_State_Kind,
	using _: struct #raw_union {
		// The first value of the stack, or nil.
		start:   ^Dwarf_Value,
		waiting: Dwarf_Evaluation_Waiting,
	},
}

// Mirrors RzBinDwarfExprStackItem.
Dwarf_Expression_Frame :: struct {
	pc:       Endian_Reader,
	bytecode: Endian_Reader,
}

// Mirrors RzBinDwarfEvaluation.
Dwarf_Evaluation :: struct {
	dw:               ^Dwarf,
	unit:             ^Dwarf_Unit,
	// The function with the frame base, or nil.
	fn_die:           ^Dwarf_Die,
	bytecode:         Endian_Reader,
	encoding:         ^Dwarf_Encoding,
	object_address:   ^u64,
	// No limit if 0 or max(u32).
	max_iterations:   u32,
	iteration:        u32,
	state:            Dwarf_Evaluation_State,
	// Generic values are calculated with 64 bits and masked when they are used.
	addr_mask:        u64,
	// Elements are of type Dwarf_Value.
	stack:            util.Vector,
	// The next operation.
	pc:               Endian_Reader,
	// The expressions which continue after pc ends, of type Dwarf_Expression_Frame.
	expression_stack: util.Vector,
	// Elements are of type Dwarf_Piece.
	result:           util.Vector,
}

Dwarf_Evaluation_Result_Kind :: enum c.uint {
	Complete,
	Incomplete,
	Err,
	Requires_Memory,
	Requires_Entry_Value,
	Requires_Resolve,
}

// Mirrors RzBinDwarfEvaluationResult.
Dwarf_Evaluation_Result :: struct {
	kind:    Dwarf_Evaluation_Result_Kind,
	using _: struct #raw_union {
		requires_memory:            struct {
			address:       u64,
			using address_space: bit_field [2]u64 {
				size:      u8   | 8,
				has_space: bool | 1,
				_:         u64  | 55,
				space:     u64  | 63,
			},
			// Offset of the entry in the unit.
			base_type:     u64,
		},
		requires_entry_value:       struct {
			expression: Dwarf_Block,
		},
		requires_relocated_address: u64,
		requires_indexed_address:   struct {
			index:    u64,
			relocate: c.bool,
		},
		requires_at_location:       struct {
			offset: u64,
		},
		requires_parameter_ref:     struct {
			offset: u64,
		},
	},
}

// Mirrors RzBinDwarfLocationKind.
Dwarf_Location_Kind :: enum c.uint {
	Empty,
	Decode_Error,
	Register,
	Register_Offset,
	Address,
	Value,
	Bytes,
	Implicit_Pointer,
	Composite,
	Evaluation_Waiting,
	Cfa_Offset,
	Fb_Offset,
	Loclist,
}

// Mirrors RzBinDwarfLocation.
Dwarf_Location :: struct {
	kind:     Dwarf_Location_Kind,
	// Of Register_Offset, Cfa_Offset, Fb_Offset and Implicit_Pointer.
	offset:   i64,
	encoding: Dwarf_Encoding,
	using _:  struct #raw_union {
		register_number:  u64,
		address:          u64,
		value:            Dwarf_Value,
		bytes:            Dwarf_Block,
		implicit_pointer: u64,
		// Both are owned.
		eval_waiting:     struct {
			eval:   ^Dwarf_Evaluation,
			result: ^Dwarf_Evaluation_Result,
		},
		// Owned, elements are of type Dwarf_Piece.
		composite:        ^util.Vector,
		// Borrowed.
		loclist:          ^Dwarf_Location_List,
	},
}

// Mirrors DWARF_RegisterMapping.
Dwarf_Register_Mapping :: proc "c" (register_number: u32) -> cstring

// Mirrors RzBinDWARFDumpOption. Everything can be nil.
Dwarf_Dump_Options :: struct {
	dwarf_register_mapping: Dwarf_Register_Mapping,
	loclist_sep:            cstring,
	loclist_indent:         cstring,
	loclist_breaklines:     c.bool,
	expr_sep:               cstring,
	expr_indent:            cstring,
	expr_breaklines:        c.bool,
	composite_sep:          cstring,
	composite_indent:       cstring,
	compose_breaklines:     c.bool,
	// Whether to print the types of values.
	value_detail:           c.bool,
}

// test_dwarf_layout checks the C side.
when size_of(rawptr) == 8 {
	#assert(size_of(Endian_Reader) == 48)
	#assert(offset_of(Endian_Reader, owned) == 8)
	#assert(offset_of(Endian_Reader, length) == 16)
	#assert(offset_of(Endian_Reader, offset) == 24)
	#assert(offset_of(Endian_Reader, big_endian) == 32)
	#assert(offset_of(Endian_Reader, relocations) == 40)
	#assert(size_of(Dwarf_Attribute_Spec) == 16)
	#assert(offset_of(Dwarf_Attribute_Spec, special) == 8)
	#assert(size_of(Dwarf_Attribute_Value) == 56)
	#assert(offset_of(Dwarf_Attribute_Value, block) == 8)
	#assert(size_of(Dwarf_Attribute) == 64)
	#assert(offset_of(Dwarf_Attribute, value) == 8)
	#assert(size_of(Dwarf_Encoding) == 6)
	#assert(offset_of(Dwarf_Encoding, version) == 2)
	#assert(offset_of(Dwarf_Encoding, is_64bit) == 4)
	#assert(size_of(Dwarf_Unit_Header) == 56)
	#assert(offset_of(Dwarf_Unit_Header, ut) == 16)
	#assert(offset_of(Dwarf_Unit_Header, dwo_id) == 24)
	#assert(offset_of(Dwarf_Unit_Header, type_offset) == 32)
	#assert(offset_of(Dwarf_Unit_Header, header_size) == 40)
	#assert(offset_of(Dwarf_Unit_Header, encoding) == 48)
	#assert(size_of(Dwarf_Die) == 120)
	#assert(offset_of(Dwarf_Die, tag) == 8)
	#assert(offset_of(Dwarf_Die, has_children) == 24)
	#assert(offset_of(Dwarf_Die, attrs) == 32)
	#assert(offset_of(Dwarf_Die, unit_offset) == 88)
	#assert(offset_of(Dwarf_Die, sibling) == 112)
	#assert(size_of(Dwarf_Unit) == 224)
	#assert(offset_of(Dwarf_Unit, dies) == 72)
	#assert(offset_of(Dwarf_Unit, name) == 128)
	#assert(offset_of(Dwarf_Unit, language) == 160)
	#assert(offset_of(Dwarf_Unit, low_pc) == 168)
	#assert(offset_of(Dwarf_Unit, rnglists_base) == 216)
	#assert(size_of(Dwarf_Info) == 104)
	#assert(offset_of(Dwarf_Info, die_by_offset) == 64)
	#assert(offset_of(Dwarf_Info, location_encoding) == 96)
	#assert(size_of(Dwarf_Abbrev_Decl) == 88)
	#assert(offset_of(Dwarf_Abbrev_Decl, defs) == 32)
	#assert(size_of(Dwarf_Abbrev_Table) == 64)
	#assert(size_of(Dwarf_Abbrev) == 24)
	#assert(size_of(Dwarf_File_Entry_Format) == 8)
	#assert(size_of(Dwarf_File_Entry) == 48)
	#assert(offset_of(Dwarf_File_Entry, md5) == 32)
	#assert(size_of(Dwarf_Line_Header) == 280)
	#assert(offset_of(Dwarf_Line_Header, line_base) == 28)
	#assert(offset_of(Dwarf_Line_Header, encoding) == 36)
	#assert(offset_of(Dwarf_Line_Header, std_opcode_lengths) == 48)
	#assert(offset_of(Dwarf_Line_Header, directories) == 112)
	#assert(offset_of(Dwarf_Line_Header, file_names) == 224)
	#assert(size_of(Dwarf_Line_Op) == 64)
	#assert(offset_of(Dwarf_Line_Op, opcode) == 12)
	#assert(offset_of(Dwarf_Line_Op, args) == 16)
	#assert(size_of(Dwarf_Line_Unit) == 336)
	#assert(size_of(Dwarf_Line) == 24)
	#assert(size_of(Dwarf_Arange_Set) == 48)
	#assert(offset_of(Dwarf_Arange_Set, version) == 10)
	#assert(offset_of(Dwarf_Arange_Set, aranges) == 40)
	#assert(size_of(Dwarf_Aranges) == 16)
	#assert(size_of(Dwarf_Lists_Header) == 32)
	#assert(offset_of(Dwarf_Lists_Header, offset_entry_count) == 16)
	#assert(size_of(Dwarf_Addr) == 8)
	#assert(size_of(Dwarf_Str) == 8)
	#assert(size_of(Dwarf_Str_Offsets) == 32)
	#assert(offset_of(Dwarf_Str_Offsets, padding) == 24)
	#assert(size_of(Dwarf_Raw_Range_List_Entry) == 24)
	#assert(size_of(Dwarf_Range_List) == 120)
	#assert(size_of(Dwarf_Range_Lists) == 64)
	#assert(size_of(Dwarf_Raw_Location_List_Entry) == 72)
	#assert(offset_of(Dwarf_Raw_Location_List_Entry, data) == 24)
	#assert(size_of(Dwarf_Location_List_Entry) == 32)
	#assert(size_of(Dwarf_Location_List) == 128)
	#assert(size_of(Dwarf_Location_Lists) == 64)
	#assert(offset_of(Dwarf_Location_Lists, by_offset) == 56)
	#assert(size_of(Dwarf) == 88)
	#assert(size_of(Dwarf_Value) == 16)
	#assert(size_of(Dwarf_Piece) == 40)
	#assert(size_of(Dwarf_Evaluation_State) == 16)
	#assert(size_of(Dwarf_Evaluation) == 336)
	#assert(offset_of(Dwarf_Evaluation, max_iterations) == 88)
	#assert(offset_of(Dwarf_Evaluation, addr_mask) == 112)
	#assert(offset_of(Dwarf_Evaluation, pc) == 176)
	#assert(offset_of(Dwarf_Evaluation, result) == 280)
	#assert(size_of(Dwarf_Evaluation_Result) == 56)
	#assert(size_of(Dwarf_Location) == 72)
	#assert(offset_of(Dwarf_Location, encoding) == 16)
	#assert(offset_of(Dwarf_Location, bytes) == 24)
	#assert(size_of(Dwarf_Dump_Options) == 80)
	#assert(offset_of(Dwarf_Dump_Options, value_detail) == 73)
}
