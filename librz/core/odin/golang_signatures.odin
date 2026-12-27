// SPDX-FileCopyrightText: 2022-2024 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The code which the Go compiler generates to use a string with its size.
package rz_core

// How the instruction which matches a pattern changes the string.
Go_Decoding :: enum u8 {
	Ignore,
	// The size is the value of the instruction
	Size,
	// The address is the value, the value in the upper half, the pointer, the displacement or
	// the value relative to the instruction
	Address,
	Upper_Address,
	Pointer,
	Displacement,
	Relative_Address,
	// The address is in the memory at the pointer
	Loaded_Address,
	// The value is added to the address
	Address_Offset,
	// The address and size are in the memory at the address
	Table,
}

// The first four bytes of code as little endian number, whose masked bits are compared. For
// architectures with instructions of the selected endianness it is the instruction.
Go_Pattern :: struct {
	size:         u8,
	// The reference to the string comes from this instruction
	is_reference: bool,
	value, mask:  u32,
}

Go_Step :: struct {
	pattern:  Go_Pattern,
	decoding: Go_Decoding,
}

// Has up to five steps, the others have the size 0.
Go_Signature :: [5]Go_Step

Go_Architecture :: struct {
	id:             Go_Architecture_Id,
	name:           cstring,
	bits:           u32,
	// 0 if the instructions have different sizes
	op_size:        u32,
	// The instructions have the selected endianness and are not always little endian
	has_endianness: bool,
}

Go_Architecture_Id :: enum u8 {
	X86,
	X64,
	ARM32,
	ARM64,
	MIPS32,
	MIPS64,
	RISCV64,
	PPC64,
}

@(rodata)
go_architectures := [?]Go_Architecture {
	{.X86, "x86", 32, 0, false},
	{.X64, "x86", 64, 0, false},
	{.ARM32, "arm", 32, 4, false},
	{.ARM64, "arm", 64, 4, false},
	{.MIPS32, "mips", 32, 4, true},
	{.MIPS64, "mips", 64, 4, true},
	{.RISCV64, "riscv", 64, 4, false},
	{.PPC64, "ppc", 64, 4, true},
}

// The signatures of an architecture. The first one which matches is used.
go_signatures :: proc "contextless" (id: Go_Architecture_Id) -> []Go_Signature {
	switch id {
	case .X86:
		return x86_signatures[:]
	case .X64:
		return x64_signatures[:]
	case .ARM32:
		return arm32_signatures[:]
	case .ARM64:
		return arm64_signatures[:]
	case .MIPS32:
		return mips32_signatures[:]
	case .MIPS64:
		return mips64_signatures[:]
	case .RISCV64:
		return riscv64_signatures[:]
	case .PPC64:
		return ppc64_signatures[:]
	}
	return nil
}

// Any instruction with four bytes, usually a store to the stack
@(private = "file")
ANY :: Go_Pattern{4, false, 0, 0}

// lea reg, [address]
@(private = "file")
X64_LEA :: Go_Pattern{7, true, 0x48, 0xff}
// mov reg, size
@(private = "file")
X64_MOV_ECX :: Go_Pattern{5, false, 0xb9, 0xff}
@(private = "file")
X64_MOV_EBX :: Go_Pattern{5, false, 0xbb, 0xff}
@(private = "file")
X64_MOV_EDI :: Go_Pattern{5, false, 0xbf, 0xff}
@(private = "file")
X64_MOV_HIGH :: Go_Pattern{6, false, 0x41, 0xff}
// mov [reg + offset], size
@(private = "file")
X64_MOV_MEMORY :: Go_Pattern{8, false, 0xc748, 0xffff}
// mov between registers or to the stack
@(private = "file")
X64_MOV_4 :: Go_Pattern{4, false, 0x48, 0xff}
@(private = "file")
X64_MOV_5 :: Go_Pattern{5, false, 0x48, 0xff}

@(private = "file", rodata)
x64_signatures := [?]Go_Signature {
	{0 = {X64_LEA, .Pointer}, 1 = {X64_MOV_4, .Ignore}, 2 = {X64_MOV_MEMORY, .Size}},
	{0 = {X64_LEA, .Pointer}, 1 = {X64_MOV_5, .Ignore}, 2 = {X64_MOV_MEMORY, .Size}},
	{0 = {X64_LEA, .Pointer}, 1 = {X64_MOV_ECX, .Size}},
	{0 = {X64_LEA, .Pointer}, 1 = {X64_MOV_HIGH, .Size}},
	{0 = {X64_LEA, .Pointer}, 1 = {X64_MOV_EBX, .Size}},
	{0 = {X64_LEA, .Pointer}, 1 = {X64_MOV_EDI, .Size}},
	{0 = {X64_MOV_ECX, .Size}, 1 = {X64_LEA, .Pointer}},
	{0 = {X64_MOV_MEMORY, .Size}, 1 = {X64_LEA, .Pointer}},
	{0 = {X64_MOV_EBX, .Size}, 1 = {X64_LEA, .Pointer}},
	{0 = {X64_MOV_EDI, .Size}, 1 = {X64_LEA, .Pointer}},
	{0 = {X64_LEA, .Pointer}, 1 = {X64_MOV_4, .Table}},
	{0 = {X64_LEA, .Pointer}, 1 = {X64_MOV_5, .Table}},
}

// lea reg, [address]
@(private = "file")
X86_LEA :: Go_Pattern{6, true, 0x8d, 0xff}
// mov [reg + offset], size
@(private = "file")
X86_MOV_SIZE_7 :: Go_Pattern{7, false, 0xc7, 0xff}
@(private = "file")
X86_MOV_SIZE_8 :: Go_Pattern{8, false, 0xc7, 0xff}
// mov between registers or to the stack
@(private = "file")
X86_MOV_3 :: Go_Pattern{3, false, 0x89, 0xff}
@(private = "file")
X86_MOV_4 :: Go_Pattern{4, false, 0x89, 0xff}

@(private = "file", rodata)
x86_signatures := [?]Go_Signature {
	{0 = {X86_LEA, .Displacement}, 1 = {X86_MOV_3, .Ignore}, 2 = {X86_MOV_SIZE_8, .Size}},
	{0 = {X86_LEA, .Displacement}, 1 = {X86_MOV_4, .Ignore}, 2 = {X86_MOV_SIZE_8, .Size}},
	{0 = {X86_LEA, .Displacement}, 1 = {X86_MOV_SIZE_7, .Size}},
	{0 = {X86_LEA, .Displacement}, 1 = {X86_MOV_SIZE_8, .Size}},
	{0 = {X86_MOV_SIZE_7, .Size}, 1 = {X86_LEA, .Displacement}},
	{0 = {X86_LEA, .Displacement}, 1 = {X86_MOV_3, .Table}},
}

@(private = "file")
ARM64_ADRP :: Go_Pattern{4, true, 0x80000000, 0x8f000000}
@(private = "file")
ARM64_ADD :: Go_Pattern{4, false, 0x01000000, 0x6f000000}
// orr reg, zero, size
@(private = "file")
ARM64_ORR :: Go_Pattern{4, false, 0x22000000, 0x6f800000}
@(private = "file")
ARM64_MOVZ :: Go_Pattern{4, false, 0x42800000, 0x6f800000}

@(private = "file", rodata)
arm64_signatures := [?]Go_Signature {
	{0 = {ARM64_ADRP, .Pointer}, 1 = {ARM64_ADD, .Address_Offset}, 2 = {ANY, .Ignore}, 3 = {ARM64_ORR, .Size}},
	{0 = {ARM64_ADRP, .Pointer}, 1 = {ARM64_ADD, .Address_Offset}, 2 = {ANY, .Ignore}, 3 = {ARM64_MOVZ, .Size}},
	{0 = {ARM64_ORR, .Size}, 1 = {ANY, .Ignore}, 2 = {ARM64_ADRP, .Pointer}, 3 = {ARM64_ADD, .Address_Offset}},
	{0 = {ARM64_MOVZ, .Size}, 1 = {ANY, .Ignore}, 2 = {ARM64_ADRP, .Pointer}, 3 = {ARM64_ADD, .Address_Offset}},
	{0 = {ARM64_ADRP, .Pointer}, 1 = {ARM64_ADD, .Address_Offset}, 2 = {ARM64_ORR, .Size}},
	{0 = {ARM64_ADRP, .Pointer}, 1 = {ARM64_ADD, .Address_Offset}, 2 = {ARM64_MOVZ, .Size}},
	{0 = {ARM64_ADRP, .Pointer}, 1 = {ARM64_ADD, .Address_Offset}, 2 = {ANY, .Table}},
}

// ldr reg, [pc + offset]
@(private = "file")
ARM32_LDR :: Go_Pattern{4, true, 0xe59f0000, 0xe59f0000}
@(private = "file")
ARM32_MOV :: Go_Pattern{4, false, 0xe3a00000, 0xe3a00000}

@(private = "file", rodata)
arm32_signatures := [?]Go_Signature {
	{0 = {ARM32_LDR, .Loaded_Address}, 1 = {ANY, .Ignore}, 2 = {ARM32_MOV, .Size}},
	{0 = {ARM32_MOV, .Size}, 1 = {ANY, .Ignore}, 2 = {ARM32_LDR, .Loaded_Address}},
	{0 = {ARM32_LDR, .Loaded_Address}, 1 = {ARM32_MOV, .Size}},
	{0 = {ARM32_LDR, .Loaded_Address}, 1 = {ANY, .Table}},
}

@(private = "file")
MIPS_LUI :: Go_Pattern{4, true, 0x3c000000, 0xff000000}
@(private = "file")
MIPS32_ADDIU :: Go_Pattern{4, false, 0x24000000, 0xff000000}

@(private = "file", rodata)
mips32_signatures := [?]Go_Signature {
	{
		0 = {MIPS_LUI, .Upper_Address},
		1 = {MIPS32_ADDIU, .Address_Offset},
		2 = {ANY, .Ignore},
		3 = {MIPS32_ADDIU, .Size},
	},
	{
		0 = {MIPS32_ADDIU, .Size},
		1 = {ANY, .Ignore},
		2 = {MIPS_LUI, .Upper_Address},
		3 = {MIPS32_ADDIU, .Address_Offset},
	},
	{0 = {MIPS_LUI, .Upper_Address}, 1 = {MIPS32_ADDIU, .Address_Offset}, 2 = {MIPS32_ADDIU, .Size}},
	{0 = {MIPS_LUI, .Upper_Address}, 1 = {MIPS32_ADDIU, .Address_Offset}, 2 = {ANY, .Table}},
}

// daddu reg, reg, gp
@(private = "file")
MIPS64_DADDU :: Go_Pattern{4, false, 0x0000002d, 0x000000ff}
@(private = "file")
MIPS64_DADDIU :: Go_Pattern{4, false, 0x64000000, 0xfc000000}
// daddiu reg, zero, size
@(private = "file")
MIPS64_MOVE :: Go_Pattern{4, false, 0x64000000, 0xffe00000}

@(private = "file", rodata)
mips64_signatures := [?]Go_Signature {
	{
		0 = {MIPS_LUI, .Upper_Address},
		1 = {MIPS64_DADDU, .Ignore},
		2 = {MIPS64_DADDIU, .Address_Offset},
		3 = {ANY, .Ignore},
		4 = {MIPS64_MOVE, .Size},
	},
	{
		0 = {MIPS64_MOVE, .Size},
		1 = {ANY, .Ignore},
		2 = {MIPS_LUI, .Upper_Address},
		3 = {MIPS64_DADDU, .Ignore},
		4 = {MIPS64_DADDIU, .Address_Offset},
	},
	{
		0 = {MIPS_LUI, .Upper_Address},
		1 = {MIPS64_DADDU, .Ignore},
		2 = {MIPS64_DADDIU, .Address_Offset},
		3 = {MIPS64_MOVE, .Size},
	},
	{
		0 = {MIPS_LUI, .Upper_Address},
		1 = {MIPS64_DADDU, .Ignore},
		2 = {MIPS64_DADDIU, .Address_Offset},
		3 = {ANY, .Table},
	},
}

@(private = "file")
PPC64_LIS :: Go_Pattern{4, true, 0x3c000000, 0xfc000000}
@(private = "file")
PPC64_ADDI :: Go_Pattern{4, false, 0x38000000, 0xfc000000}
@(private = "file")
PPC64_LI :: Go_Pattern{4, false, 0x38000000, 0xfc1f0000}

@(private = "file", rodata)
ppc64_signatures := [?]Go_Signature {
	{0 = {PPC64_LIS, .Address}, 1 = {PPC64_ADDI, .Address_Offset}, 2 = {PPC64_LI, .Size}},
	{0 = {PPC64_LIS, .Address}, 1 = {PPC64_ADDI, .Address_Offset}, 2 = {ANY, .Ignore}, 3 = {PPC64_LI, .Size}},
	{0 = {PPC64_LI, .Size}, 1 = {ANY, .Ignore}, 2 = {PPC64_LIS, .Address}, 3 = {PPC64_ADDI, .Address_Offset}},
	{0 = {PPC64_LIS, .Address}, 1 = {PPC64_ADDI, .Address_Offset}, 2 = {ANY, .Table}},
}

@(private = "file")
RISCV64_AUIPC :: Go_Pattern{4, true, 0x17, 0x7f}
@(private = "file")
RISCV64_ADDI :: Go_Pattern{4, false, 0x13, 0x7f}
@(private = "file")
RISCV64_ADDIW :: Go_Pattern{4, false, 0x1b, 0x707f}
// addi reg, zero, size
@(private = "file")
RISCV64_LI :: Go_Pattern{4, false, 0x13, 0xf807f}

@(private = "file", rodata)
riscv64_signatures := [?]Go_Signature {
	{
		0 = {RISCV64_AUIPC, .Relative_Address},
		1 = {RISCV64_ADDI, .Address_Offset},
		2 = {ANY, .Ignore},
		3 = {RISCV64_ADDIW, .Size},
	},
	{
		0 = {RISCV64_AUIPC, .Relative_Address},
		1 = {RISCV64_ADDI, .Address_Offset},
		2 = {ANY, .Ignore},
		3 = {RISCV64_LI, .Size},
	},
	{
		0 = {RISCV64_LI, .Size},
		1 = {ANY, .Ignore},
		2 = {RISCV64_AUIPC, .Relative_Address},
		3 = {RISCV64_ADDI, .Address_Offset},
	},
	{
		0 = {RISCV64_ADDIW, .Size},
		1 = {ANY, .Ignore},
		2 = {RISCV64_AUIPC, .Relative_Address},
		3 = {RISCV64_ADDI, .Address_Offset},
	},
	{0 = {RISCV64_AUIPC, .Relative_Address}, 1 = {RISCV64_ADDI, .Address_Offset}, 2 = {RISCV64_ADDIW, .Size}},
	{0 = {RISCV64_AUIPC, .Relative_Address}, 1 = {RISCV64_ADDI, .Address_Offset}, 2 = {RISCV64_LI, .Size}},
	{0 = {RISCV64_AUIPC, .Relative_Address}, 1 = {RISCV64_ADDI, .Address_Offset}, 2 = {ANY, .Table}},
}
