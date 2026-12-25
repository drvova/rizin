// SPDX-FileCopyrightText: 2021-2022 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2022 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the 8-bit AVR and the properties of its models.
package rz_arch

import "core:c"
import util "rz:util/odin"

Avr_Model :: struct {
	name:        cstring,
	// A program counter with fewer bits wraps around.
	flash_bits:  uint,
	// Of a return address on the stack
	return_size: c.int,
	// The words of a flash page as a power of two
	page_bits:   uint,
}

@(rodata, private = "file")
MODELS := [?]Avr_Model {
	{"ATmega8", 13, 2, 5},
	{"ATmega16", 14, 2, 6},
	{"ATmega48", 12, 2, 5},
	{"ATmega88", 13, 2, 5},
	{"ATmega168", 14, 2, 6},
	{"ATmega328p", 15, 2, 6},
	{"ATmega32u4", 15, 2, 6},
	{"ATmega640", 16, 2, 7},
	{"ATmega1280", 17, 2, 7},
	{"ATmega1281", 17, 2, 7},
	{"ATmega2560", 18, 3, 7},
	{"ATmega2561", 18, 3, 7},
	{"ATTiny48", 12, 2, 5},
	{"ATTiny88", 13, 2, 5},
	{"ATxmega128a4u", 18, 3, 7},
}

@(private = "file")
UNKNOWN_MODEL :: Avr_Model{"", 64, 2, 5}

// Within a flash bank of this size, no known model wraps around.
AVR_MIN_FLASH_SIZE :: 0x1000

avr_model :: proc "contextless" (cpu: cstring) -> Avr_Model {
	if cpu != nil {
		for &model in MODELS {
			if util.rz_str_casecmp(cpu, model.name) == 0 {
				return model
			}
		}
	}
	return UNKNOWN_MODEL
}

// The bits of the program counter, which counts bytes here
avr_pc_mask :: proc "contextless" (cpu: cstring) -> u64 {
	return (u64(1) << avr_model(cpu).flash_bits) - 1
}

// The registers of the I/O space follow the 32 general purpose registers in the
// data space, unless the core is an XMEGA, which does not map them.
avr_io_address :: proc "contextless" (cpu: cstring, port: u16) -> u32 {
	XMEGA :: "ATxmega"
	is_xmega := cpu != nil && util.rz_str_ncasecmp(cpu, XMEGA, len(XMEGA)) == 0
	return u32(port) + (0 if is_xmega else 0x20)
}

avr_wrap :: proc "contextless" (pc, target, mask: u64) -> u64 {
	return (pc &~ mask) | (target & mask)
}

avr_relative_target :: proc "contextless" (pc: u64, offset: i64, cpu: cstring) -> u64 {
	target := pc + u64(offset)
	if pc ~ target < AVR_MIN_FLASH_SIZE {
		return target
	}
	return avr_wrap(pc, target, avr_pc_mask(cpu))
}

@(private = "file")
REGISTER_PROFILE :: "=PC	pc\n" +
	"=SN	r24\n" +
	"=SP	sp\n" +
	"=BP	y\n" +
	// explained in http://www.nongnu.org/avr-libc/user-manual/FAQ.html
	// and http://www.avrfreaks.net/forum/function-calling-convention-gcc-generated-assembly-file
	"=A0	r25\n" +
	"=A1	r24\n" +
	"=A2	r23\n" +
	"=A3	r22\n" +
	"=R0	r24\n" +
	// PC: 16- or 22-bit program counter
	// SP: 8- or 16-bit stack pointer
	// SREG: 8-bit status register
	// RAMPX, RAMPY, RAMPZ, RAMPD and EIND:
	// 8bit registers x 32
	"gpr	r0	.8	0	0\n" +
	"gpr	r1	.8	1	0\n" +
	"gpr	r2	.8	2	0\n" +
	"gpr	r3	.8	3	0\n" +
	"gpr	r4	.8	4	0\n" +
	"gpr	r5	.8	5	0\n" +
	"gpr	r6	.8	6	0\n" +
	"gpr	r7	.8	7	0\n" +
	"gpr	r8	.8	8	0\n" +
	"gpr	r9	.8	9	0\n" +
	"gpr	r10	.8	10	0\n" +
	"gpr	r11	.8	11	0\n" +
	"gpr	r12	.8	12	0\n" +
	"gpr	r13	.8	13	0\n" +
	"gpr	r14	.8	14	0\n" +
	"gpr	r15	.8	15	0\n" +
	"gpr	r16	.8	16	0\n" +
	"gpr	r17	.8	17	0\n" +
	"gpr	r18	.8	18	0\n" +
	"gpr	r19	.8	19	0\n" +
	"gpr	r20	.8	20	0\n" +
	"gpr	r21	.8	21	0\n" +
	"gpr	r22	.8	22	0\n" +
	"gpr	r23	.8	23	0\n" +
	"gpr	r24	.8	24	0\n" +
	"gpr	r25	.8	25	0\n" +
	"gpr	r26	.8	26	0\n" +
	"gpr	r27	.8	27	0\n" +
	"gpr	r28	.8	28	0\n" +
	"gpr	r29	.8	29	0\n" +
	"gpr	r30	.8	30	0\n" +
	"gpr	r31	.8	31	0\n" +
	// 16 bit overlapped registers for memory addressing
	"gpr	x	.16	26	0\n" +
	"gpr	y	.16	28	0\n" +
	"gpr	z	.16	30	0\n" +
	// program counter
	// NOTE: program counter size in AVR depends on the CPU model. It seems that
	// the PC may range from 16 bits to 22 bits.
	"gpr	pc	.32	32	0\n" +
	"gpr	pcl	.16	32	0\n" +
	"gpr	pch	.16	34	0\n" +
	// special purpose registers
	"gpr	sp	.16	36	0\n" +
	"gpr	spl	.8	36	0\n" +
	"gpr	sph	.8	37	0\n" +
	// status bit register (SREG)
	"gpr	sreg	.8	38	0\n" +
	"gpr	cf	.1	38.0	0\n" + // Carry. This is a borrow flag on subtracts.
	"gpr	zf	.1	38.1	0\n" + // Zero. Set to 1 when an arithmetic result is zero.
	"gpr	nf	.1	38.2	0\n" + // Negative. Set to a copy of the most significant bit of an arithmetic result.
	"gpr	vf	.1	38.3	0\n" + // Overflow flag. Set in case of two's complement overflow.
	"gpr	sf	.1	38.4	0\n" + // Sign flag. Unique to AVR, this is always (N ^ V) (xor), and shows the true sign of a comparison.
	"gpr	hf	.1	38.5	0\n" + // Half carry. This is an internal carry from additions and is used to support BCD arithmetic.
	"gpr	tf	.1	38.6	0\n" + // Bit copy. Special bit load and bit store instructions use this bit.
	"gpr	if	.1	38.7	0\n" + // Interrupt flag. Set when interrupts are enabled.
	// 8bit segment registers to be added to X, Y, Z to get 24bit offsets
	"gpr	rampx	.8	39	0\n" +
	"gpr	rampy	.8	40	0\n" +
	"gpr	rampz	.8	41	0\n" +
	"gpr	rampd	.8	42	0\n" +
	"gpr	eind	.8	43	0\n" +
	// memory mapping emulator registers
	//  _prog
	//      the program flash. It has its own address space.
	//  _ram
	//  _io
	//      start of the data addres space. It is the same address of IO,
	//      because IO is the first memory space addressable in the AVR.
	//  _sram
	//      start of the SRAM (this offset depends on IO size, and it is
	//      inside the _ram address space)
	//  _eeprom
	//      this is another address space, outside ram and flash
	//  _page
	//      this is the temporary page used by the SPM instruction. This
	//      memory is not directly addressable and it is used internally by
	//      the CPU when autoflashing.
	"gpr	_prog	.32	44	0\n" +
	"gpr	_page	.32	48	0\n" +
	"gpr	_eeprom	.32	52	0\n" +
	"gpr	_ram	.32	56	0\n" +
	"gpr	_io	.32	56	0\n" +
	"gpr	_sram	.32	60	0\n" +
	// other important MCU registers
	// spmcsr/spmcr
	// Store Program Memory Control and Status Register (SPMCSR)
	"gpr	spmcsr	.8	64	0\n"

@(private = "file")
get_register_profile :: proc "c" (_: ^Analysis) -> cstring {
	return util.rz_str_dup(REGISTER_PROFILE)
}

@(private = "file")
get_arch_info :: proc "c" (_: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Max_Op_Size:
		return 4
	case .Min_Op_Size, .Text_Align, .Data_Align:
		return 2
	case .Can_Use_Pointers:
		return 1
	}
	return -1
}

@(private = "file")
get_address_bits :: proc "c" (_: ^Analysis, bits: c.int) -> c.int {
	return 16 if bits == 8 else -1
}

@(private = "file")
Cpu_Description :: struct {
	name:        cstring,
	description: cstring,
}

// The last element ends the list for get_cpu_desc. It is {} because an array with
// nil is not a constant.
@(private = "file")
cpu_descriptions := [?]Cpu_Description {
	{"ATmega8", "8-bit AVR microcontroller with 8KB Flash, 1KB SRAM"},
	{"ATmega1280", "8-bit AVR microcontroller with 128KB Flash, 8KB SRAM"},
	{"ATmega1281", "8-bit AVR microcontroller with 128KB Flash, 8KB SRAM"},
	{"ATmega16", "8-bit AVR microcontroller with 16KB Flash, 1KB SRAM"},
	{"ATmega168", "8-bit AVR microcontroller with 16KB Flash, 1KB SRAMs"},
	{"ATmega2560", "8-bit AVR microcontroller with 256KB Flash, 8KB SRAM"},
	{"ATmega2561", "8-bit AVR microcontroller with 256KB Flash, 8KB SRAM"},
	{"ATmega328p", "8-bit AVR microcontroller with 32KB Flash, 2KB SRAM"},
	{"ATmega32u4", "8-bit AVR microcontroller with 32KB Flash, 2.5KB SRAM"},
	{"ATmega48", "8-bit AVR microcontroller with 4KB Flash, 512B SRAM"},
	{"ATmega640", "8-bit AVR microcontroller with 64KB Flash, 8KB SRAM"},
	{"ATmega88", "8-bit AVR microcontroller with 8KB Flash, 1KB SRAM"},
	{"ATxmega128a4u", "8-bit AVR microcontroller with 128KB Flash, 8KB SRAM"},
	{"ATTiny48", "8-bit AVR microcontroller with 4KB Flash, 256B SRAM"},
	{"ATTiny88", "8-bit AVR microcontroller with 8KB Flash, 512B SRAM"},
	{},
}

@(private = "file")
describe_cpus :: proc "c" () -> [^]cstring {
	return &cpu_descriptions[0].name
}

@(export)
rz_asm_plugin_avr: Asm_Plugin = {
	name         = "avr",
	arch         = "avr",
	license      = "LGPL3",
	bits         = 8 | 16,
	endian       = SYSTEM_ENDIAN_BI,
	desc         = "Atmel AVR disassembler",
	disassemble  = avr_disassemble,
	assemble     = avr_assemble,
	cpus         = "ATmega8," +
	"ATmega1280," +
	"ATmega1281," +
	"ATmega16," +
	"ATmega168," +
	"ATmega2560," +
	"ATmega2561," +
	"ATmega328p," +
	"ATmega32u4," +
	"ATmega48," +
	"ATmega640," +
	"ATmega88," +
	"ATxmega128a4u," +
	"ATTiny48," +
	"ATTiny88",
	get_cpu_desc = describe_cpus,
}

@(export)
rz_analysis_plugin_avr: Analysis_Plugin = {
	name            = "avr",
	desc            = "AVR code analysis plugin",
	license         = "LGPL3",
	arch            = "avr",
	esil            = 1,
	archinfo        = get_arch_info,
	bits            = 8 | 16,
	address_bits    = get_address_bits,
	op              = avr_analyze,
	get_reg_profile = get_register_profile,
	esil_init       = avr_init_esil,
	il_config       = avr_il_config,
	analysis_mask   = avr_mask_operands,
}
