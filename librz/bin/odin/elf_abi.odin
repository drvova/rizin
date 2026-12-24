// SPDX-FileCopyrightText: 2021 08A <dev@08a.re>
// SPDX-FileCopyrightText: 2009 Nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Types and constants of the ELF format, which mirror the headers in
// librz/bin/format/elf. C has two copies of all code and most types, for 32 and
// for 64 bit files. Here types and procedures are parametric over
//   A: u32 or u64, the type of addresses, offsets and Elf_Xword,
//   P: Elf32_Phdr or Elf64_Phdr,
//   S: Elf32_Sym or Elf64_Sym.
// The parameters of a procedure follow from its argument ^Elf_Object($A, $P, $S).
//
// The code for MDT is in C and accesses the members directly.
// test_elf_layout.c checks the C side of the same layouts.
package rz_bin

import "core:c"
import util "rz:util/odin"

// Mirrors Elf32_Ehdr and Elf64_Ehdr.
Elf_Ehdr :: struct($A: typeid) {
	e_ident:     [EI_NIDENT]u8,
	e_type:      u16,
	e_machine:   u16,
	e_version:   u32,
	e_entry:     A,
	e_phoff:     A,
	e_shoff:     A,
	e_flags:     u32,
	e_ehsize:    u16,
	e_phentsize: u16,
	e_phnum:     u16,
	e_shentsize: u16,
	e_shnum:     u16,
	e_shstrndx:  u16,
}

// Mirrors Elf32_Shdr and Elf64_Shdr.
Elf_Shdr :: struct($A: typeid) {
	sh_name:      u32,
	sh_type:      u32,
	sh_flags:     A,
	sh_addr:      A,
	sh_offset:    A,
	sh_size:      A,
	sh_link:      u32,
	sh_info:      u32,
	sh_addralign: A,
	sh_entsize:   A,
}

Elf32_Phdr :: struct {
	p_type:   u32,
	p_offset: u32,
	p_vaddr:  u32,
	p_paddr:  u32,
	p_filesz: u32,
	p_memsz:  u32,
	p_flags:  u32,
	p_align:  u32,
}

Elf64_Phdr :: struct {
	p_type:   u32,
	p_flags:  u32,
	p_offset: u64,
	p_vaddr:  u64,
	p_paddr:  u64,
	p_filesz: u64,
	p_memsz:  u64,
	p_align:  u64,
}

Elf32_Sym :: struct {
	st_name:  u32,
	st_value: u32,
	st_size:  u32,
	st_info:  u8,
	st_other: u8,
	st_shndx: u16,
}

Elf64_Sym :: struct {
	st_name:  u32,
	st_info:  u8,
	st_other: u8,
	st_shndx: u16,
	st_value: u64,
	st_size:  u64,
}

// Mirrors Elf32_Rel and Elf64_Rel.
Elf_Rel :: struct($A: typeid) {
	r_offset: A,
	r_info:   A,
}

Elf32_Rela :: struct {
	r_offset: u32,
	r_info:   u32,
	r_addend: i32,
}

Elf64_Rela :: struct {
	r_offset: u64,
	r_info:   u64,
	r_addend: i64,
}

// The next four are the same for 32 and 64 bit.
Elf_Verdef :: struct {
	vd_version: u16,
	vd_flags:   u16,
	vd_ndx:     u16,
	vd_cnt:     u16,
	vd_hash:    u32,
	vd_aux:     u32,
	vd_next:    u32,
}

Elf_Verdaux :: struct {
	vda_name: u32,
	vda_next: u32,
}

Elf_Verneed :: struct {
	vn_version: u16,
	vn_cnt:     u16,
	vn_file:    u32,
	vn_aux:     u32,
	vn_next:    u32,
}

Elf_Vernaux :: struct {
	vna_hash:  u32,
	vna_flags: u16,
	vna_other: u16,
	vna_name:  u32,
	vna_next:  u32,
}

// Mirrors Elf32_Nhdr and Elf64_Nhdr.
Elf_Nhdr :: struct {
	n_namesz: u32,
	n_descsz: u32,
	n_type:   u32,
}

// Mirrors struct gnu_hash_table, the header of DT_GNU_HASH. The bloom filter
// follows it, then the buckets and the chains.
Elf_Gnu_Hash_Header :: struct {
	nbuckets:    u32,
	symoffset:   u32,
	bloom_size:  u32,
	bloom_shift: u32,
}

// Mirrors struct elf_hash_table, the header of DT_HASH.
Elf_Hash_Header :: struct {
	nbuckets: u32,
	nchains:  u32,
}

// Mirrors RzBinElfPrStatusLayout, the location of the registers in a note.
Elf_Register_Layout :: struct {
	regsize:   u64,
	// Offset of the registers in the description of the note.
	regdelta:  u64,
	// Size of the stack pointer in bits, 0 if unknown.
	sp_size:   u8,
	// Offset of the stack pointer in the registers.
	sp_offset: u64,
}

// Mirrors RzBinElfSection.
Elf_Section :: struct {
	flags:    u32,
	info:     u32,
	link:     u32,
	type:     u32,
	align:    u64,
	offset:   u64,
	rva:      u64,
	size:     u64,
	// Can be nil.
	name:     cstring,
	is_valid: c.bool,
}

// Mirrors RzBinElfSegment. P is Elf32_Phdr or Elf64_Phdr.
Elf_Segment :: struct($P: typeid) {
	data:     P,
	is_valid: c.bool,
}

// Mirrors RzBinElfSymbol.
Elf_Symbol :: struct {
	// Both are max(u64) if unknown.
	paddr:   u64,
	vaddr:   u64,
	size:    u64,
	ordinal: u32,
	// Borrowed.
	bind:    cstring,
	type:    cstring,
	// Owned.
	name:    cstring,
}

// Mirrors RzBinElfReloc.
Elf_Reloc :: struct {
	sym:                    u64,
	type:                   c.int,
	// DT_REL or DT_RELA.
	mode:                   u64,
	// As in the file, the meaning depends on type.
	addend:                 i64,
	// As in the file, the meaning depends on the type of the file.
	offset:                 u64,
	// Offset in the file, or max(u64).
	paddr:                  u64,
	// Address which is patched.
	vaddr:                  u64,
	// Address which this points to after patching.
	target_vaddr:           u64,
	section:                u16,
	// r_info
	info:                   u64,
	sto:                    u64,
	sparc_secondary_addend: u64,
	// Whether the target is Thumb code.
	thumb:                  c.bool,
}

// Mirrors RzBinElfNoteFile, a file entry of a note of type NT_FILE.
Elf_Note_File :: struct($A: typeid) {
	start_vaddr: A,
	end_vaddr:   A,
	file_off:    A,
	file:        cstring,
}

// Mirrors RzBinElfNotePrStatus, for all types of notes with registers.
Elf_Note_Registers :: struct {
	regstate_size: c.size_t,
	regstate:      [^]u8,
}

// Mirrors RzBinElfNote.
Elf_Note :: struct($A: typeid) {
	type:       u32,
	using data: struct #raw_union {
		// If type is NT_FILE.
		file:     Elf_Note_File(A),
		// Otherwise.
		prstatus: Elf_Note_Registers,
	},
}

// Mirrors RzBinElfStrtab. The last byte of data is NUL.
Elf_Strtab :: struct {
	data: [^]u8,
	size: c.size_t,
}

// Mirrors RzBinElfDtDynamic.
Elf_Dynamic :: struct {
	// DT_* to value, except DT_NEEDED
	info:      ^util.HtUU,
	// Elements are of type u64.
	dt_needed: util.Vector,
}

// Mirrors RzElfCtx. The addresses are max(A) if unknown, the sections belong to
// Elf_Object.sections and can be nil.
Elf_Context :: struct($A: typeid) {
	got_addr:            A, // DT_PLTGOT
	jmprel:              A, // DT_JMPREL
	pltrelsz:            A, // DT_PLTRELSZ
	mips_got_addr:       A, // DT_MIPS_PLTGOT
	plt_got:             ^Elf_Section,
	plt_sec:             ^Elf_Section,
	// Procedure descriptors of 64 bit PA-RISC.
	parisc_opd:          ^Elf_Section,
	// PLT slot to address of the import stub, created when it is needed.
	parisc_import_stubs: ^util.HtUU,
}

// Mirrors ELFOBJ, which is struct Elf32_rz_bin_elf_obj_t or
// struct Elf64_rz_bin_elf_obj_t. All pointers after ehdr can be nil.
Elf_Object :: struct($A, $P, $S: typeid) {
	b:                      ^util.Buffer,
	// Overlay of b with patched relocations, or nil.
	buf_patched:            ^util.Buffer,
	relocs_patched:         c.bool,
	reloc_targets_map_base: u64,
	kv:                     ^util.Sdb,
	size:                   u64,
	big_endian:             c.bool,
	is_gnu_debugdata:       c.bool,
	bits:                   c.int,
	baddr:                  u64,
	boffset:                u64,
	ehdr:                   Elf_Ehdr(A),
	elfctx:                 ^Elf_Context(A),
	segments:               ^util.Vector, // Elf_Segment(P)
	sections:               ^util.Vector, // Elf_Section
	dt_dynamic:             ^Elf_Dynamic,
	dynstr:                 ^Elf_Strtab,
	shstrtab:               ^Elf_Strtab,
	relocs:                 ^util.Vector, // Elf_Reloc
	notes:                  ^util.Vector, // util.Vector of Elf_Note(A), one for each segment
	symbols:                ^util.Vector, // Elf_Symbol
	imports:                ^util.Vector, // Elf_Symbol
	// Index of a symbol to offset in the GOT
	got_sym_id_off:         ^util.HtUU,
}

Elf32_Object :: Elf_Object(u32, Elf32_Phdr, Elf32_Sym)
Elf64_Object :: Elf_Object(u64, Elf64_Phdr, Elf64_Sym)

#assert(size_of(Elf_Ehdr(u32)) == 52)
#assert(size_of(Elf_Ehdr(u64)) == 64)
#assert(offset_of(Elf_Ehdr(u32), e_entry) == 24)
#assert(offset_of(Elf_Ehdr(u32), e_flags) == 36)
#assert(offset_of(Elf_Ehdr(u32), e_shstrndx) == 50)
#assert(offset_of(Elf_Ehdr(u64), e_entry) == 24)
#assert(offset_of(Elf_Ehdr(u64), e_flags) == 48)
#assert(offset_of(Elf_Ehdr(u64), e_shstrndx) == 62)
#assert(size_of(Elf_Shdr(u32)) == 40)
#assert(offset_of(Elf_Shdr(u32), sh_link) == 24)
#assert(size_of(Elf_Shdr(u64)) == 64)
#assert(offset_of(Elf_Shdr(u64), sh_link) == 40)
#assert(size_of(Elf32_Phdr) == 32)
#assert(offset_of(Elf32_Phdr, p_flags) == 24)
#assert(size_of(Elf64_Phdr) == 56)
#assert(offset_of(Elf64_Phdr, p_align) == 48)
#assert(size_of(Elf32_Sym) == 16)
#assert(offset_of(Elf32_Sym, st_shndx) == 14)
#assert(size_of(Elf64_Sym) == 24)
#assert(offset_of(Elf64_Sym, st_value) == 8)
#assert(size_of(Elf_Rel(u32)) == 8)
#assert(size_of(Elf_Rel(u64)) == 16)
#assert(size_of(Elf32_Rela) == 12)
#assert(size_of(Elf64_Rela) == 24)
#assert(size_of(Elf_Verdef) == 20)
#assert(size_of(Elf_Verdaux) == 8)
#assert(size_of(Elf_Verneed) == 16)
#assert(size_of(Elf_Vernaux) == 16)
#assert(size_of(Elf_Nhdr) == 12)
#assert(size_of(Elf_Gnu_Hash_Header) == 16)
#assert(size_of(Elf_Hash_Header) == 8)

when size_of(rawptr) == 8 {
	#assert(size_of(Elf_Register_Layout) == 32)
	#assert(offset_of(Elf_Register_Layout, sp_size) == 16)
	#assert(offset_of(Elf_Register_Layout, sp_offset) == 24)
	#assert(size_of(Elf_Section) == 64)
	#assert(offset_of(Elf_Section, align) == 16)
	#assert(offset_of(Elf_Section, name) == 48)
	#assert(offset_of(Elf_Section, is_valid) == 56)
	#assert(size_of(Elf_Segment(Elf32_Phdr)) == 36)
	#assert(offset_of(Elf_Segment(Elf32_Phdr), is_valid) == 32)
	#assert(size_of(Elf_Segment(Elf64_Phdr)) == 64)
	#assert(offset_of(Elf_Segment(Elf64_Phdr), is_valid) == 56)
	#assert(size_of(Elf_Symbol) == 56)
	#assert(offset_of(Elf_Symbol, bind) == 32)
	#assert(offset_of(Elf_Symbol, name) == 48)
	#assert(size_of(Elf_Reloc) == 104)
	#assert(offset_of(Elf_Reloc, mode) == 16)
	#assert(offset_of(Elf_Reloc, section) == 64)
	#assert(offset_of(Elf_Reloc, info) == 72)
	#assert(offset_of(Elf_Reloc, thumb) == 96)
	#assert(size_of(Elf_Note_File(u32)) == 24)
	#assert(offset_of(Elf_Note_File(u32), file) == 16)
	#assert(size_of(Elf_Note_File(u64)) == 32)
	#assert(offset_of(Elf_Note_File(u64), file) == 24)
	#assert(size_of(Elf_Note(u32)) == 32)
	#assert(offset_of(Elf_Note(u32), data) == 8)
	#assert(size_of(Elf_Note(u64)) == 40)
	#assert(offset_of(Elf_Note(u64), data) == 8)
	#assert(size_of(Elf_Note_Registers) == 16)
	#assert(size_of(Elf_Strtab) == 16)
	#assert(offset_of(Elf_Dynamic, dt_needed) == 8)
	#assert(size_of(Elf_Dynamic) == 8 + size_of(util.Vector))
	#assert(size_of(Elf_Context(u32)) == 48)
	#assert(offset_of(Elf_Context(u32), plt_got) == 16)
	#assert(offset_of(Elf_Context(u32), parisc_import_stubs) == 40)
	#assert(size_of(Elf_Context(u64)) == 64)
	#assert(offset_of(Elf_Context(u64), plt_got) == 32)
	#assert(offset_of(Elf_Context(u64), parisc_import_stubs) == 56)
	#assert(offset_of(Elf32_Object, reloc_targets_map_base) == 24)
	#assert(offset_of(Elf32_Object, bits) == 52)
	#assert(offset_of(Elf32_Object, ehdr) == 72)
	#assert(offset_of(Elf32_Object, elfctx) == 128)
	#assert(offset_of(Elf32_Object, got_sym_id_off) == 208)
	#assert(size_of(Elf32_Object) == 216)
	#assert(offset_of(Elf64_Object, reloc_targets_map_base) == 24)
	#assert(offset_of(Elf64_Object, bits) == 52)
	#assert(offset_of(Elf64_Object, ehdr) == 72)
	#assert(offset_of(Elf64_Object, elfctx) == 136)
	#assert(offset_of(Elf64_Object, got_sym_id_off) == 216)
	#assert(size_of(Elf64_Object) == 224)
}

ELFMAG :: "\x7fELF"
// Magic of the variant of ELF which the Cyber Grand Challenge used.
CGCMAG :: "\x7fCGC"

// Indices into Elf_Ehdr.e_ident.
EI_NIDENT :: 16
EI_CLASS :: 4
EI_DATA :: 5
EI_VERSION :: 6
EI_OSABI :: 7
EI_ABIVERSION :: 8

// Values of e_ident[EI_CLASS].
ELFCLASSNONE :: 0
ELFCLASS32 :: 1
ELFCLASS64 :: 2

// Values of e_ident[EI_DATA].
ELFDATANONE :: 0
ELFDATA2LSB :: 1
ELFDATA2MSB :: 2

// Values of e_ident[EI_OSABI].
ELFOSABI_HPUX :: 1
ELFOSABI_LINUX :: 3
ELFOSABI_SOLARIS :: 6
ELFOSABI_FREEBSD :: 9

SCGCMAG :: 4
SELFMAG :: 4
EV_NONE :: 0
EV_CURRENT :: 1

// Values of e_type.
ET_NONE :: 0
ET_REL :: 1
ET_EXEC :: 2
ET_DYN :: 3
ET_CORE :: 4
ET_LOOS :: 0xfe00
ET_HIOS :: 0xfeff
ET_LOPROC :: 0xff00
ET_HIPROC :: 0xffff

// Values of e_machine. Some are not official.
EM_PROPELLER :: 0x5072
EM_LANAI :: 0x8123
EM_VIDEOCORE4 :: 200
EM_PDP10 :: 64
EM_PDP11 :: 65
EM_VIDEOCORE :: 95
EM_TMM_GPP :: 96
EM_NS32K :: 97
EM_TPC :: 98
EM_SNP1K :: 99
EM_ST200 :: 100
EM_IP2K :: 101
EM_MAX :: 102
EM_CR :: 103
EM_F2MC16 :: 104
EM_MSP430 :: 105
EM_BLACKFIN :: 106
EM_SE_C33 :: 107
EM_SEP :: 108
EM_ARCA :: 109
EM_UNICORE :: 110
EM_EXCESS :: 111
EM_DXP :: 112
EM_CRX :: 114
EM_XGATE :: 115
EM_C166 :: 116
EM_M16C :: 117
EM_DSPIC30F :: 118
EM_CE :: 119
EM_M32C :: 120
EM_TSK3000 :: 131
EM_RS08 :: 132
EM_SHARC :: 133
EM_ECOG2 :: 134
EM_SCORE7 :: 135
EM_DSP24 :: 136
EM_VIDEOCORE3 :: 137
EM_LATTICEMICO32 :: 138
EM_SE_C17 :: 139
EM_TI_C6000 :: 140
EM_TI_C2000 :: 141
EM_TI_C5500 :: 142
EM_TI_ARP32 :: 143
EM_TI_PRU :: 144
EM_MMDSP_PLUS :: 160
EM_CYPRESS_M8C :: 161
EM_R32C :: 162
EM_TRIMEDIA :: 163
EM_QDSP6 :: 164
EM_8051 :: 165
EM_STXP7X :: 166
EM_NDS32 :: 167
EM_ECOG1 :: 168
EM_MAXQ30 :: 169
EM_XIMO16 :: 170
EM_MANIK :: 171
EM_CRAYNV2 :: 172
EM_RX :: 173
EM_METAG :: 174
EM_MCST_ELBRUS :: 175
EM_ECOG16 :: 176
EM_CR16 :: 177
EM_ETPU :: 178
EM_SLE9X :: 179
EM_L10M :: 180
EM_K10M :: 181
EM_AARCH64 :: 183
EM_AVR32 :: 185
EM_STM8 :: 186
EM_TILE64 :: 187
EM_TILEPRO :: 188
EM_MICROBLAZE :: 189
EM_CUDA :: 190
EM_TILEGX :: 191
EM_CLOUDSHIELD :: 192
EM_COREA_1ST :: 193
EM_COREA_2ND :: 194
EM_ARC_COMPACT2 :: 195
EM_OPEN8 :: 196
EM_RL78 :: 197
EM_VIDEOCORE5 :: 198
EM_78KOR :: 199
EM_56800EX :: 200
EM_BA1 :: 201
EM_BA2 :: 202
EM_BA2_NON_STANDARD :: 0x8472
EM_XCORE :: 203
EM_MCHP_PIC :: 204
EM_INTEL205 :: 205
EM_INTEL206 :: 206
EM_INTEL207 :: 207
EM_INTEL208 :: 208
EM_INTEL209 :: 209
EM_KM32 :: 210
EM_KMX32 :: 211
EM_KMX16 :: 212
EM_KMX8 :: 213
EM_KVARC :: 214
EM_CDP :: 215
EM_COGE :: 216
EM_COOL :: 217
EM_NORC :: 218
EM_CSR_KALIMBA :: 219
EM_Z80 :: 220
EM_VISIUM :: 221
EM_FT32 :: 222
EM_MOXIE :: 223
EM_AMDGPU :: 224
EM_RISCV :: 243
EM_KVX :: 0x100
EM_NONE :: 0
EM_M32 :: 1
EM_SPARC :: 2
EM_386 :: 3
EM_68K :: 4
EM_88K :: 5
EM_IAMCU :: 6
EM_860 :: 7
EM_MIPS :: 8
EM_S370 :: 9
EM_MIPS_RS3_LE :: 10
EM_PARISC :: 15
EM_VPP500 :: 17
EM_SPARC32PLUS :: 18
EM_960 :: 19
EM_PPC :: 20
EM_PPC64 :: 21
EM_S390 :: 22
EM_SPU :: 23
EM_V800 :: 36
EM_FR20 :: 37
EM_RH32 :: 38
EM_RCE :: 39
EM_ARM :: 40
EM_FAKE_ALPHA :: 41
EM_SH :: 42
EM_SPARCV9 :: 43
EM_TRICORE :: 44
EM_ARC :: 45
EM_H8_300 :: 46
EM_H8_300H :: 47
EM_H8S :: 48
EM_H8_500 :: 49
EM_IA_64 :: 50
EM_MIPS_X :: 51
EM_COLDFIRE :: 52
EM_68HC12 :: 53
EM_MMA :: 54
EM_PCP :: 55
EM_NCPU :: 56
EM_NDR1 :: 57
EM_STARCORE :: 58
EM_ME16 :: 59
EM_ST100 :: 60
EM_TINYJ :: 61
EM_X86_64 :: 62
EM_PDSP :: 63
EM_FX66 :: 66
EM_ST9PLUS :: 67
EM_ST7 :: 68
EM_68HC16 :: 69
EM_68HC11 :: 70
EM_68HC08 :: 71
EM_68HC05 :: 72
EM_SVX :: 73
EM_ST19 :: 74
EM_VAX :: 75
EM_CRIS :: 76
EM_JAVELIN :: 77
EM_FIREPATH :: 78
EM_ZSP :: 79
EM_MMIX :: 80
EM_HUANY :: 81
EM_PRISM :: 82
EM_AVR :: 83
EM_FR30 :: 84
EM_D10V :: 85
EM_D30V :: 86
EM_V850 :: 87
EM_M32R :: 88
EM_MN10300 :: 89
EM_MN10200 :: 90
EM_PJ :: 91
EM_OR1K :: 92
EM_ARC_COMPACT :: 93
EM_XTENSA :: 94
EM_ALTERA_NIOS2 :: 113
EM_ECOG1X :: 168
EM_ARCV2 :: 195
EM_EMX16 :: 212
EM_EMX8 :: 213
EM_LANAI_OLD :: 244
EM_CEVA :: 245
EM_CEVA_X2 :: 246
EM_BPF :: 247
EM_GRAPHCORE_IPU :: 248
EM_IMG1 :: 249
EM_NFP :: 250
EM_VE :: 251
EM_CSKY :: 252
EM_ARC_COMPACT3_64 :: 253
EM_MCS6502 :: 254
EM_ARC_COMPACT3 :: 255
EM_65816 :: 0x101
EM_LOONGARCH :: 0x102
EM_KF32 :: 0x103
EM_U16_U8CORE :: 0x104
EM_TACHYUM :: 0x105
EM_56800EF :: 0x106
EM_AVR_OLD :: 0x1057
EM_MSP430_OLD :: 0x1059
EM_MT :: 0x2530
EM_CYGNUS_FR30 :: 0x3330
EM_WEBASSEMBLY :: 0x4157
EM_S12Z :: 0x4def
EM_DLX :: 0x5aa5
EM_CYGNUS_FRV :: 0x5441
EM_XC16X :: 0x4688
EM_CYGNUS_D10V :: 0x7650
EM_CYGNUS_D30V :: 0x7676
EM_IP2K_OLD :: 0x8217
EM_CYGNUS_POWERPC :: 0x9025
EM_ALPHA :: 0x9026
EM_CYGNUS_M32R :: 0x9041
EM_CYGNUS_V850 :: 0x9080
EM_S390_OLD :: 0xa390
EM_XTENSA_OLD :: 0xabc7
EM_XSTORMY16 :: 0xad45
EM_CYGNUS_MN10300 :: 0xbeef
EM_CYGNUS_MN10200 :: 0xdead
EM_M32C_OLD :: 0xfeb0
EM_IQ2000 :: 0xfeba
EM_NIOS32 :: 0xfebb
EM_CYGNUS_MEP :: 0xf00d
EM_MOXIE_OLD :: 0xfeed
EM_MICROBLAZE_OLD :: 0xbaab
EM_ADAPTEVA_EPIPHANY :: 0x1223
EM_OPENRISC :: 92
EM_ARC_A5 :: 93
EM_V810 :: 0x9081

// The number of segments is in sh_info of the first section.
PN_XNUM :: 0xffff

// Values of p_type.
PT_OPENBSD_RANDOMIZE :: 0x65a3dbe6
PT_OPENBSD_WXNEEDED :: 0x65a3dbe7
PT_OPENBSD_BOOTDATA :: 0x65a41be6
PT_OPENBSD_NOBTCFI :: 0x65a3dbe8
PT_NULL :: 0
PT_LOAD :: 1
PT_DYNAMIC :: 2
PT_INTERP :: 3
PT_NOTE :: 4
PT_SHLIB :: 5
PT_PHDR :: 6
PT_TLS :: 7
PT_LOOS :: 0x60000000
PT_GNU_EH_FRAME :: 0x6474e550
PT_GNU_STACK :: 0x6474e551
PT_GNU_RELRO :: 0x6474e552
PT_HIOS :: 0x6fffffff
PT_LOPROC :: 0x70000000
PT_HIPROC :: 0x7fffffff
PT_MIPS_REGINFO :: 0x70000000
PT_MIPS_ABIFLAGS :: 0x70000003

// Flags of p_flags.
PF_X :: 1
PF_W :: 2
PF_R :: 4

// Special section indices.
SHN_UNDEF :: 0

// Values of sh_type.
SHT_NULL :: 0
SHT_PROGBITS :: 1
SHT_SYMTAB :: 2
SHT_STRTAB :: 3
SHT_RELA :: 4
SHT_HASH :: 5
SHT_DYNAMIC :: 6
SHT_NOTE :: 7
SHT_NOBITS :: 8
SHT_REL :: 9
SHT_SHLIB :: 10
SHT_DYNSYM :: 11
SHT_INIT_ARRAY :: 14
SHT_FINI_ARRAY :: 15
SHT_PREINIT_ARRAY :: 16
SHT_GROUP :: 17
SHT_SYMTAB_SHNDX :: 18
SHT_NUM :: 19
SHT_LOOS :: 0x60000000
SHT_GNU_ATTRIBUTES :: 0x6ffffff5
SHT_GNU_HASH :: 0x6ffffff6
SHT_GNU_LIBLIST :: 0x6ffffff7
SHT_CHECKSUM :: 0x6ffffff8
SHT_SUNW_move :: 0x6ffffffa
SHT_SUNW_COMDAT :: 0x6ffffffb
SHT_SUNW_syminfo :: 0x6ffffffc
SHT_GNU_verdef :: 0x6ffffffd
SHT_GNU_verneed :: 0x6ffffffe
SHT_GNU_versym :: 0x6fffffff
SHT_HIOS :: 0x6fffffff
SHT_LOPROC :: 0x70000000
SHT_HIPROC :: 0x7fffffff
SHT_LOUSER :: 0x80000000
SHT_HIUSER :: 0x8fffffff
SHT_ARM_EXIDX :: 0x70000001
SHT_ARM_ATTRIBUTES :: 0x70000003
SHT_RISCV_ATTRIBUTES :: 0x70000003

// Flags of sh_flags.
SHF_WRITE :: 1
SHF_ALLOC :: 2
SHF_EXECINSTR :: 4
SHF_MERGE :: 16
SHF_STRINGS :: 32
SHF_INFO_LINK :: 64
SHF_LINK_ORDER :: 128
SHF_OS_NONCONFORMING :: 0x100
SHF_GROUP :: 0x200
SHF_TLS :: 0x400
SHF_COMPRESSED :: 0x800
SHF_EXCLUDE :: 0x80000000

// Bindings of a symbol, in the high half of st_info.
STB_LOCAL :: 0
STB_GLOBAL :: 1
STB_WEAK :: 2
STB_NUM :: 3
STB_LOOS :: 10
STB_HIOS :: 12
STB_LOPROC :: 13
STB_HIPROC :: 15

// Types of a symbol, in the low half of st_info.
STT_NOTYPE :: 0
STT_OBJECT :: 1
STT_FUNC :: 2
STT_SECTION :: 3
STT_FILE :: 4
STT_COMMON :: 5
STT_TLS :: 6
STT_NUM :: 7
STT_LOOS :: 10
STT_HIOS :: 12
STT_LOPROC :: 13
STT_HIPROC :: 15
STT_PARISC_MILLICODE :: 13

// Tags of entries of the dynamic section.
DT_NULL :: 0
DT_NEEDED :: 1
DT_PLTRELSZ :: 2
DT_PLTGOT :: 3
DT_HASH :: 4
DT_STRTAB :: 5
DT_SYMTAB :: 6
DT_RELA :: 7
DT_RELASZ :: 8
DT_RELAENT :: 9
DT_STRSZ :: 10
DT_SYMENT :: 11
DT_INIT :: 12
DT_FINI :: 13
DT_RPATH :: 15
DT_REL :: 17
DT_RELSZ :: 18
DT_RELENT :: 19
DT_PLTREL :: 20
DT_JMPREL :: 23
DT_BIND_NOW :: 24
DT_INIT_ARRAY :: 25
DT_FINI_ARRAY :: 26
DT_INIT_ARRAYSZ :: 27
DT_FINI_ARRAYSZ :: 28
DT_RUNPATH :: 29
DT_PREINIT_ARRAY :: 32
DT_PREINIT_ARRAYSZ :: 33
DT_GNU_HASH :: 0x6ffffef5
DT_VERSYM :: 0x6ffffff0
DT_FLAGS_1 :: 0x6ffffffb
DT_VERDEF :: 0x6ffffffc
DT_VERDEFNUM :: 0x6ffffffd
DT_VERNEED :: 0x6ffffffe
DT_VERNEEDNUM :: 0x6fffffff
DT_MIPS_PLTGOT :: 0x70000032

// Flags of DT_FLAGS_1.
DF_1_NOW :: 1

// Flags and indices of symbol versions.
VER_FLG_BASE :: 1
VER_FLG_WEAK :: 2
VER_NDX_LOCAL :: 0
VER_NDX_GLOBAL :: 1

// Types of notes in core files.
NT_PRSTATUS :: 1
NT_FPREGSET :: 2
NT_FILE :: 0x46494c45
NT_OPENBSD_REGS :: 20
NT_OPENBSD_FPREGS :: 21
NT_OPENBSD_XFPREGS :: 22

// Flags of e_flags for MIPS.
EF_MIPS_NOREORDER :: 1
EF_MIPS_PIC :: 2
EF_MIPS_CPIC :: 4
EF_MIPS_XGOT :: 8
EF_MIPS_UCODE :: 16
EF_MIPS_ABI2 :: 32
EF_MIPS_FP64 :: 0x200
EF_MIPS_NAN2008 :: 0x400
EF_MIPS_ARCH_ASE :: 0xf000000
EF_MIPS_ARCH_ASE_MDMX :: 0x8000000
EF_MIPS_ARCH_ASE_M16 :: 0x4000000
EF_MIPS_ARCH_ASE_MICROMIPS :: 0x2000000
EF_MIPS_ARCH :: 0xf0000000
EF_MIPS_ARCH_1 :: 0
EF_MIPS_ARCH_2 :: 0x10000000
EF_MIPS_ARCH_3 :: 0x20000000
EF_MIPS_ARCH_4 :: 0x30000000
EF_MIPS_ARCH_5 :: 0x40000000
EF_MIPS_ARCH_32 :: 0x50000000
EF_MIPS_ARCH_64 :: 0x60000000
EF_MIPS_ARCH_32R2 :: 0x70000000
EF_MIPS_ARCH_64R2 :: 0x80000000
EF_MIPS_ARCH_32R6 :: 0x90000000
EF_MIPS_ARCH_64R6 :: 0xa0000000
EF_MIPS_ABI :: 0xf000
EF_MIPS_ABI_O32 :: 0x1000
EF_MIPS_ABI_O64 :: 0x2000
EF_MIPS_ABI_EABI32 :: 0x3000
EF_MIPS_ABI_EABI64 :: 0x4000
EF_MIPS_MACH :: 0xff0000
EF_MIPS_MACH_3900 :: 0x810000
EF_MIPS_MACH_4010 :: 0x820000
EF_MIPS_MACH_4100 :: 0x830000
EF_MIPS_MACH_ALLEGREX :: 0x840000
EF_MIPS_MACH_4650 :: 0x850000
EF_MIPS_MACH_4120 :: 0x870000
EF_MIPS_MACH_4111 :: 0x880000
EF_MIPS_MACH_SB1 :: 0x8a0000
EF_MIPS_MACH_OCTEON :: 0x8b0000
EF_MIPS_MACH_XLR :: 0x8c0000
EF_MIPS_MACH_OCTEON2 :: 0x8d0000
EF_MIPS_MACH_OCTEON3 :: 0x8e0000
EF_MIPS_MACH_5400 :: 0x910000
EF_MIPS_MACH_5900 :: 0x920000
EF_MIPS_MACH_IAMR2 :: 0x930000
EF_MIPS_MACH_5500 :: 0x980000
EF_MIPS_MACH_9000 :: 0x990000
EF_MIPS_MACH_LS2E :: 0xa00000
EF_MIPS_MACH_LS2F :: 0xa10000
EF_MIPS_MACH_GS464 :: 0xa20000
EF_MIPS_MACH_GS464E :: 0xa30000
EF_MIPS_MACH_GS264E :: 0xa40000

// Flags of e_flags for PA-RISC.
EF_PARISC_WIDE :: 0x80000
EF_PARISC_ARCH :: 0xffff
EFA_PARISC_1_0 :: 0x20b
EFA_PARISC_1_1 :: 0x210
EFA_PARISC_2_0 :: 0x214

// Tags and values of the attributes in .ARM.attributes and .riscv.attributes.
ELF_ARM_TAG_FILE :: 1
ELF_ARM_TAG_SECTION :: 2
ELF_ARM_TAG_SYMBOL :: 3
ELF_TAG_CPU_RAW_NAME :: 4
ELF_TAG_CPU_NAME :: 5
ELF_TAG_CPU_ARCH :: 6
ELF_TAG_CPU_ARCH_PROFILE :: 7
ELF_TAG_ARM_ISA_USE :: 8
ELF_TAG_THUMB_ISA_USE :: 9
ELF_TAG_FP_ARCH :: 10
ELF_TAG_WMMX_ARCH :: 11
ELF_TAG_ADVANCED_SIMD_ARCH :: 12
ELF_TAG_PCS_CONFIG :: 13
ELF_TAG_ABI_PCS_R9_USE :: 14
ELF_TAG_ABI_PCS_RW_DATA :: 15
ELF_TAG_ABI_PCS_RO_DATA :: 16
ELF_TAG_ABI_PCS_GOT_USE :: 17
ELF_TAG_ABI_PCS_WCHAR_T :: 18
ELF_TAG_ABI_FP_ROUNDING :: 19
ELF_TAG_ABI_FP_DENORMAL :: 20
ELF_TAG_ABI_FP_EXCEPTIONS :: 21
ELF_TAG_ABI_FP_USER_EXCEPTIONS :: 22
ELF_TAG_ABI_FP_NUMBER_MODEL :: 23
ELF_TAG_ABI_ALIGN_NEEDED :: 24
ELF_TAG_ABI_ALIGN_PRESERVED :: 25
ELF_TAG_ABI_ENUM_SIZE :: 26
ELF_TAG_ABI_HARDFP_USE :: 27
ELF_TAG_ABI_VFP_ARGS :: 28
ELF_TAG_ABI_WMMX_ARGS :: 29
ELF_TAG_ABI_OPTIMIZATION_GOALS :: 30
ELF_TAG_ABI_FP_OPTIMIZATION_GOALS :: 31
ELF_TAG_COMPATIBILITY :: 32
ELF_ARM_VER_V8_A :: 14
ELF_ARM_VER_V8_1_M_MAINLINE :: 21
ELF_ARM_VER_V9_A :: 22
ELF_ARM_PROFILE_M :: 77
ELF_T_RISCV_file :: 1
ELF_T_RISCV_arch :: 5

// Values which only Rizin uses.
ELF_NO_RELRO :: 0
ELF_PART_RELRO :: 1
ELF_FULL_RELRO :: 2
ELF_TINY_SIZE :: 45
ELF_DEFAULT_BADDR_RELOC :: 0x8000000
ELF_SECTION_TYPE_PLT :: 0x90000000

// Relocation types of x86.
R_386_NONE :: 0
R_386_32 :: 1
R_386_PC32 :: 2
R_386_GOT32 :: 3
R_386_PLT32 :: 4
R_386_COPY :: 5
R_386_GLOB_DAT :: 6
R_386_JMP_SLOT :: 7
R_386_RELATIVE :: 8
R_386_GOTOFF :: 9
R_386_GOTPC :: 10
R_386_32PLT :: 11
R_386_TLS_TPOFF :: 14
R_386_TLS_IE :: 15
R_386_TLS_GOTIE :: 16
R_386_TLS_LE :: 17
R_386_TLS_GD :: 18
R_386_TLS_LDM :: 19
R_386_16 :: 20
R_386_PC16 :: 21
R_386_8 :: 22
R_386_PC8 :: 23
R_386_TLS_GD_32 :: 24
R_386_TLS_GD_PUSH :: 25
R_386_TLS_GD_CALL :: 26
R_386_TLS_GD_POP :: 27
R_386_TLS_LDM_32 :: 28
R_386_TLS_LDM_PUSH :: 29
R_386_TLS_LDM_CALL :: 30
R_386_TLS_LDM_POP :: 31
R_386_TLS_LDO_32 :: 32
R_386_TLS_IE_32 :: 33
R_386_TLS_LE_32 :: 34
R_386_TLS_DTPMOD32 :: 35
R_386_TLS_DTPOFF32 :: 36
R_386_TLS_TPOFF32 :: 37
R_386_SIZE32 :: 38
R_386_TLS_GOTDESC :: 39
R_386_TLS_DESC_CALL :: 40
R_386_TLS_DESC :: 41
R_386_IRELATIVE :: 42
R_386_GOT32X :: 43

// Relocation types of x86-64.
R_X86_64_NONE :: 0
R_X86_64_64 :: 1
R_X86_64_PC32 :: 2
R_X86_64_GOT32 :: 3
R_X86_64_PLT32 :: 4
R_X86_64_COPY :: 5
R_X86_64_GLOB_DAT :: 6
R_X86_64_JUMP_SLOT :: 7
R_X86_64_RELATIVE :: 8
R_X86_64_GOTPCREL :: 9
R_X86_64_32 :: 10
R_X86_64_32S :: 11
R_X86_64_16 :: 12
R_X86_64_PC16 :: 13
R_X86_64_8 :: 14
R_X86_64_PC8 :: 15
R_X86_64_DTPMOD64 :: 16
R_X86_64_DTPOFF64 :: 17
R_X86_64_TPOFF64 :: 18
R_X86_64_TLSGD :: 19
R_X86_64_TLSLD :: 20
R_X86_64_DTPOFF32 :: 21
R_X86_64_GOTTPOFF :: 22
R_X86_64_TPOFF32 :: 23
R_X86_64_PC64 :: 24
R_X86_64_GOTOFF64 :: 25
R_X86_64_GOTPC32 :: 26
R_X86_64_GOT64 :: 27
R_X86_64_GOTPCREL64 :: 28
R_X86_64_GOTPC64 :: 29
R_X86_64_GOTPLT64 :: 30
R_X86_64_PLTOFF64 :: 31
R_X86_64_SIZE32 :: 32
R_X86_64_SIZE64 :: 33
R_X86_64_GOTPC32_TLSDESC :: 34
R_X86_64_TLSDESC_CALL :: 35
R_X86_64_TLSDESC :: 36
R_X86_64_IRELATIVE :: 37
R_X86_64_RELATIVE64 :: 38
R_X86_64_GOTPCRELX :: 41
R_X86_64_REX_GOTPCRELX :: 42
R_X86_64_CODE_4_GOTPCRELX :: 43
R_X86_64_CODE_4_GOTTPOFF :: 44
R_X86_64_CODE_4_GOTPC32_TLSDESC :: 45
R_X86_64_CODE_5_GOTPCRELX :: 46
R_X86_64_CODE_5_GOTTPOFF :: 47
R_X86_64_CODE_5_GOTPC32_TLSDESC :: 48
R_X86_64_CODE_6_GOTPCRELX :: 49
R_X86_64_CODE_6_GOTTPOFF :: 50
R_X86_64_CODE_6_GOTPC32_TLSDESC :: 51

// Relocation types of ARM.
R_ARM_NONE :: 0
R_ARM_PC24 :: 1
R_ARM_ABS32 :: 2
R_ARM_REL32 :: 3
R_ARM_LDR_PC_G0 :: 4
R_ARM_ABS16 :: 5
R_ARM_ABS12 :: 6
R_ARM_THM_ABS5 :: 7
R_ARM_ABS8 :: 8
R_ARM_SBREL32 :: 9
R_ARM_THM_CALL :: 10
R_ARM_THM_PC8 :: 11
R_ARM_BREL_ADJ :: 12
R_ARM_TLS_DESC :: 13
R_ARM_THM_SWI8 :: 14
R_ARM_XPC25 :: 15
R_ARM_THM_XPC22 :: 16
R_ARM_TLS_DTPMOD32 :: 17
R_ARM_TLS_DTPOFF32 :: 18
R_ARM_TLS_TPOFF32 :: 19
R_ARM_COPY :: 20
R_ARM_GLOB_DAT :: 21
R_ARM_JUMP_SLOT :: 22
R_ARM_RELATIVE :: 23
R_ARM_GOTOFF32 :: 24
R_ARM_BASE_PREL :: 25
R_ARM_GOT_BREL :: 26
R_ARM_PLT32 :: 27
R_ARM_CALL :: 28
R_ARM_JUMP24 :: 29
R_ARM_THM_JUMP24 :: 30
R_ARM_BASE_ABS :: 31
R_ARM_ALU_PCREL_7_0 :: 32
R_ARM_ALU_PCREL_15_8 :: 33
R_ARM_ALU_PCREL_23_15 :: 34
R_ARM_LDR_SBREL_11_0_NC :: 35
R_ARM_ALU_SBREL_19_12_NC :: 36
R_ARM_ALU_SBREL_27_20_CK :: 37
R_ARM_TARGET1 :: 38
R_ARM_SBREL31 :: 39
R_ARM_V4BX :: 40
R_ARM_TARGET2 :: 41
R_ARM_PREL31 :: 42
R_ARM_MOVW_ABS_NC :: 43
R_ARM_MOVT_ABS :: 44
R_ARM_MOVW_PREL_NC :: 45
R_ARM_MOVT_PREL :: 46
R_ARM_THM_MOVW_ABS_NC :: 47
R_ARM_THM_MOVT_ABS :: 48
R_ARM_THM_MOVW_PREL_NC :: 49
R_ARM_THM_MOVT_PREL :: 50
R_ARM_THM_JUMP19 :: 51
R_ARM_THM_JUMP6 :: 52
R_ARM_THM_ALU_PREL_11_0 :: 53
R_ARM_THM_PC12 :: 54
R_ARM_ABS32_NOI :: 55
R_ARM_REL32_NOI :: 56
R_ARM_ALU_PC_G0_NC :: 57
R_ARM_ALU_PC_G0 :: 58
R_ARM_ALU_PC_G1_NC :: 59
R_ARM_ALU_PC_G1 :: 60
R_ARM_ALU_PC_G2 :: 61
R_ARM_LDR_PC_G1 :: 62
R_ARM_LDR_PC_G2 :: 63
R_ARM_LDRS_PC_G0 :: 64
R_ARM_LDRS_PC_G1 :: 65
R_ARM_LDRS_PC_G2 :: 66
R_ARM_LDC_PC_G0 :: 67
R_ARM_LDC_PC_G1 :: 68
R_ARM_LDC_PC_G2 :: 69
R_ARM_ALU_SB_G0_NC :: 70
R_ARM_ALU_SB_G0 :: 71
R_ARM_ALU_SB_G1_NC :: 72
R_ARM_ALU_SB_G1 :: 73
R_ARM_ALU_SB_G2 :: 74
R_ARM_LDR_SB_G0 :: 75
R_ARM_LDR_SB_G1 :: 76
R_ARM_LDR_SB_G2 :: 77
R_ARM_LDRS_SB_G0 :: 78
R_ARM_LDRS_SB_G1 :: 79
R_ARM_LDRS_SB_G2 :: 80
R_ARM_LDC_SB_G0 :: 81
R_ARM_LDC_SB_G1 :: 82
R_ARM_LDC_SB_G2 :: 83
R_ARM_MOVW_BREL_NC :: 84
R_ARM_MOVT_BREL :: 85
R_ARM_MOVW_BREL :: 86
R_ARM_THM_MOVW_BREL_NC :: 87
R_ARM_THM_MOVT_BREL :: 88
R_ARM_THM_MOVW_BREL :: 89
R_ARM_TLS_GOTDESC :: 90
R_ARM_TLS_CALL :: 91
R_ARM_TLS_DESCSEQ :: 92
R_ARM_THM_TLS_CALL :: 93
R_ARM_PLT32_ABS :: 94
R_ARM_GOT_ABS :: 95
R_ARM_GOT_PREL :: 96
R_ARM_GOT_BREL12 :: 97
R_ARM_GOTOFF12 :: 98
R_ARM_GOTRELAX :: 99
R_ARM_GNU_VTENTRY :: 100
R_ARM_GNU_VTINHERIT :: 101
R_ARM_THM_JUMP11 :: 102
R_ARM_THM_JUMP8 :: 103
R_ARM_TLS_GD32 :: 104
R_ARM_TLS_LDM32 :: 105
R_ARM_TLS_LDO32 :: 106
R_ARM_TLS_IE32 :: 107
R_ARM_TLS_LE32 :: 108
R_ARM_TLS_LDO12 :: 109
R_ARM_TLS_LE12 :: 110
R_ARM_TLS_IE12GP :: 111
R_ARM_ME_TOO :: 128
R_ARM_THM_TLS_DESCSEQ :: 129
R_ARM_THM_TLS_DESCSEQ32 :: 130
R_ARM_THM_GOT_BREL12 :: 131
R_ARM_THM_ALU_ABS_G0_NC :: 132
R_ARM_THM_ALU_ABS_G1_NC :: 133
R_ARM_THM_ALU_ABS_G2_NC :: 134
R_ARM_THM_ALU_ABS_G3 :: 135
R_ARM_THM_BF16 :: 136
R_ARM_THM_BF12 :: 137
R_ARM_THM_BF18 :: 138

// Relocation types of AArch64.
R_AARCH64_NONE :: 0
R_AARCH64_P32_ABS32 :: 1
R_AARCH64_P32_ABS16 :: 2
R_AARCH64_P32_PREL32 :: 3
R_AARCH64_P32_PREL16 :: 4
R_AARCH64_P32_MOVW_UABS_G0 :: 5
R_AARCH64_P32_MOVW_UABS_G0_NC :: 6
R_AARCH64_P32_MOVW_UABS_G1 :: 7
R_AARCH64_P32_MOVW_SABS_G0 :: 8
R_AARCH64_P32_LD_PREL_LO19 :: 9
R_AARCH64_P32_ADR_PREL_LO21 :: 10
R_AARCH64_P32_ADR_PREL_PG_HI21 :: 11
R_AARCH64_P32_ADD_ABS_LO12_NC :: 12
R_AARCH64_P32_LDST8_ABS_LO12_NC :: 13
R_AARCH64_P32_LDST16_ABS_LO12_NC :: 14
R_AARCH64_P32_LDST32_ABS_LO12_NC :: 15
R_AARCH64_P32_LDST64_ABS_LO12_NC :: 16
R_AARCH64_P32_LDST128_ABS_LO12_NC :: 17
R_AARCH64_P32_TSTBR14 :: 18
R_AARCH64_P32_CONDBR19 :: 19
R_AARCH64_P32_JUMP26 :: 20
R_AARCH64_P32_CALL26 :: 21
R_AARCH64_P32_MOVW_PREL_G0 :: 22
R_AARCH64_P32_MOVW_PREL_G0_NC :: 23
R_AARCH64_P32_MOVW_PREL_G1 :: 24
R_AARCH64_P32_GOT_LD_PREL19 :: 25
R_AARCH64_P32_ADR_GOT_PAGE :: 26
R_AARCH64_P32_LD32_GOT_LO12_NC :: 27
R_AARCH64_P32_LD32_GOTPAGE_LO14 :: 28
R_AARCH64_P32_PLT32 :: 29
R_AARCH64_P32_TLSGD_ADR_PREL21 :: 80
R_AARCH64_P32_TLSGD_ADR_PAGE21 :: 81
R_AARCH64_P32_TLSGD_ADD_LO12_NC :: 82
R_AARCH64_P32_TLSLD_ADR_PREL21 :: 83
R_AARCH64_P32_TLSLD_ADR_PAGE21 :: 84
R_AARCH64_P32_TLSLD_ADD_LO12_NC :: 85
R_AARCH64_P32_TLSLD_LD_PREL19 :: 86
R_AARCH64_P32_TLSLD_MOVW_DTPREL_G1 :: 87
R_AARCH64_P32_TLSLD_MOVW_DTPREL_G0 :: 88
R_AARCH64_P32_TLSLD_MOVW_DTPREL_G0_NC :: 89
R_AARCH64_P32_TLSLD_ADD_DTPREL_HI12 :: 90
R_AARCH64_P32_TLSLD_ADD_DTPREL_LO12 :: 91
R_AARCH64_P32_TLSLD_ADD_DTPREL_LO12_NC :: 92
R_AARCH64_P32_TLSLD_LDST8_DTPREL_LO12 :: 93
R_AARCH64_P32_TLSLD_LDST8_DTPREL_LO12_NC :: 94
R_AARCH64_P32_TLSLD_LDST16_DTPREL_LO12 :: 95
R_AARCH64_P32_TLSLD_LDST16_DTPREL_LO12_NC :: 96
R_AARCH64_P32_TLSLD_LDST32_DTPREL_LO12 :: 97
R_AARCH64_P32_TLSLD_LDST32_DTPREL_LO12_NC :: 98
R_AARCH64_P32_TLSLD_LDST64_DTPREL_LO12 :: 99
R_AARCH64_P32_TLSLD_LDST64_DTPREL_LO12_NC :: 100
R_AARCH64_P32_TLSLD_LDST128_DTPREL_LO12 :: 101
R_AARCH64_P32_TLSLD_LDST128_DTPREL_LO12_NC :: 102
R_AARCH64_P32_TLSIE_ADR_GOTTPREL_PAGE21 :: 103
R_AARCH64_P32_TLSIE_LD32_GOTTPREL_LO12_NC :: 104
R_AARCH64_P32_TLSIE_LD_GOTTPREL_PREL19 :: 105
R_AARCH64_P32_TLSLE_MOVW_TPREL_G1 :: 106
R_AARCH64_P32_TLSLE_MOVW_TPREL_G0 :: 107
R_AARCH64_P32_TLSLE_MOVW_TPREL_G0_NC :: 108
R_AARCH64_P32_TLSLE_ADD_TPREL_HI12 :: 109
R_AARCH64_P32_TLSLE_ADD_TPREL_LO12 :: 110
R_AARCH64_P32_TLSLE_ADD_TPREL_LO12_NC :: 111
R_AARCH64_P32_TLSLE_LDST8_TPREL_LO12 :: 112
R_AARCH64_P32_TLSLE_LDST8_TPREL_LO12_NC :: 113
R_AARCH64_P32_TLSLE_LDST16_TPREL_LO12 :: 114
R_AARCH64_P32_TLSLE_LDST16_TPREL_LO12_NC :: 115
R_AARCH64_P32_TLSLE_LDST32_TPREL_LO12 :: 116
R_AARCH64_P32_TLSLE_LDST32_TPREL_LO12_NC :: 117
R_AARCH64_P32_TLSLE_LDST64_TPREL_LO12 :: 118
R_AARCH64_P32_TLSLE_LDST64_TPREL_LO12_NC :: 119
R_AARCH64_P32_TLSLE_LDST128_TPREL_LO12 :: 120
R_AARCH64_P32_TLSLE_LDST128_TPREL_LO12_NC :: 121
R_AARCH64_P32_TLSDESC_LD_PREL19 :: 122
R_AARCH64_P32_TLSDESC_ADR_PREL21 :: 123
R_AARCH64_P32_TLSDESC_ADR_PAGE21 :: 124
R_AARCH64_P32_TLSDESC_LD32_LO12 :: 125
R_AARCH64_P32_TLSDESC_ADD_LO12 :: 126
R_AARCH64_P32_TLSDESC_CALL :: 127
R_AARCH64_P32_COPY :: 180
R_AARCH64_P32_GLOB_DAT :: 181
R_AARCH64_P32_JUMP_SLOT :: 182
R_AARCH64_P32_RELATIVE :: 183
R_AARCH64_P32_TLS_IMPDEF1 :: 184
R_AARCH64_P32_TLS_IMPDEF2 :: 185
R_AARCH64_P32_TLS_TPREL :: 186
R_AARCH64_P32_TLSDESC :: 187
R_AARCH64_P32_IRELATIVE :: 188
R_AARCH64_ABS64 :: 0x101
R_AARCH64_ABS32 :: 0x102
R_AARCH64_ABS16 :: 0x103
R_AARCH64_PREL64 :: 0x104
R_AARCH64_PREL32 :: 0x105
R_AARCH64_PREL16 :: 0x106
R_AARCH64_MOVW_UABS_G0 :: 0x107
R_AARCH64_MOVW_UABS_G0_NC :: 0x108
R_AARCH64_MOVW_UABS_G1 :: 0x109
R_AARCH64_MOVW_UABS_G1_NC :: 0x10a
R_AARCH64_MOVW_UABS_G2 :: 0x10b
R_AARCH64_MOVW_UABS_G2_NC :: 0x10c
R_AARCH64_MOVW_UABS_G3 :: 0x10d
R_AARCH64_MOVW_SABS_G0 :: 0x10e
R_AARCH64_MOVW_SABS_G1 :: 0x10f
R_AARCH64_MOVW_SABS_G2 :: 0x110
R_AARCH64_LD_PREL_LO19 :: 0x111
R_AARCH64_ADR_PREL_LO21 :: 0x112
R_AARCH64_ADR_PREL_PG_HI21 :: 0x113
R_AARCH64_ADR_PREL_PG_HI21_NC :: 0x114
R_AARCH64_ADD_ABS_LO12_NC :: 0x115
R_AARCH64_LDST8_ABS_LO12_NC :: 0x116
R_AARCH64_TSTBR14 :: 0x117
R_AARCH64_CONDBR19 :: 0x118
R_AARCH64_JUMP26 :: 0x11a
R_AARCH64_CALL26 :: 0x11b
R_AARCH64_LDST16_ABS_LO12_NC :: 0x11c
R_AARCH64_LDST32_ABS_LO12_NC :: 0x11d
R_AARCH64_LDST64_ABS_LO12_NC :: 0x11e
R_AARCH64_MOVW_PREL_G0 :: 0x11f
R_AARCH64_MOVW_PREL_G0_NC :: 0x120
R_AARCH64_MOVW_PREL_G1 :: 0x121
R_AARCH64_MOVW_PREL_G1_NC :: 0x122
R_AARCH64_MOVW_PREL_G2 :: 0x123
R_AARCH64_MOVW_PREL_G2_NC :: 0x124
R_AARCH64_MOVW_PREL_G3 :: 0x125
R_AARCH64_LDST128_ABS_LO12_NC :: 0x12b
R_AARCH64_MOVW_GOTOFF_G0 :: 0x12c
R_AARCH64_MOVW_GOTOFF_G0_NC :: 0x12d
R_AARCH64_MOVW_GOTOFF_G1 :: 0x12e
R_AARCH64_MOVW_GOTOFF_G1_NC :: 0x12f
R_AARCH64_MOVW_GOTOFF_G2 :: 0x130
R_AARCH64_MOVW_GOTOFF_G2_NC :: 0x131
R_AARCH64_MOVW_GOTOFF_G3 :: 0x132
R_AARCH64_GOTREL64 :: 0x133
R_AARCH64_GOTREL32 :: 0x134
R_AARCH64_GOT_LD_PREL19 :: 0x135
R_AARCH64_LD64_GOTOFF_LO15 :: 0x136
R_AARCH64_ADR_GOT_PAGE :: 0x137
R_AARCH64_LD64_GOT_LO12_NC :: 0x138
R_AARCH64_LD64_GOTPAGE_LO15 :: 0x139
R_AARCH64_PLT32 :: 0x13a
R_AARCH64_TLSGD_ADR_PREL21 :: 0x200
R_AARCH64_TLSGD_ADR_PAGE21 :: 0x201
R_AARCH64_TLSGD_ADD_LO12_NC :: 0x202
R_AARCH64_TLSGD_MOVW_G1 :: 0x203
R_AARCH64_TLSGD_MOVW_G0_NC :: 0x204
R_AARCH64_TLSLD_ADR_PREL21 :: 0x205
R_AARCH64_TLSLD_ADR_PAGE21 :: 0x206
R_AARCH64_TLSLD_ADD_LO12_NC :: 0x207
R_AARCH64_TLSLD_MOVW_G1 :: 0x208
R_AARCH64_TLSLD_MOVW_G0_NC :: 0x209
R_AARCH64_TLSLD_LD_PREL19 :: 0x20a
R_AARCH64_TLSLD_MOVW_DTPREL_G2 :: 0x20b
R_AARCH64_TLSLD_MOVW_DTPREL_G1 :: 0x20c
R_AARCH64_TLSLD_MOVW_DTPREL_G1_NC :: 0x20d
R_AARCH64_TLSLD_MOVW_DTPREL_G0 :: 0x20e
R_AARCH64_TLSLD_MOVW_DTPREL_G0_NC :: 0x20f
R_AARCH64_TLSLD_ADD_DTPREL_HI12 :: 0x210
R_AARCH64_TLSLD_ADD_DTPREL_LO12 :: 0x211
R_AARCH64_TLSLD_ADD_DTPREL_LO12_NC :: 0x212
R_AARCH64_TLSLD_LDST8_DTPREL_LO12 :: 0x213
R_AARCH64_TLSLD_LDST8_DTPREL_LO12_NC :: 0x214
R_AARCH64_TLSLD_LDST16_DTPREL_LO12 :: 0x215
R_AARCH64_TLSLD_LDST16_DTPREL_LO12_NC :: 0x216
R_AARCH64_TLSLD_LDST32_DTPREL_LO12 :: 0x217
R_AARCH64_TLSLD_LDST32_DTPREL_LO12_NC :: 0x218
R_AARCH64_TLSLD_LDST64_DTPREL_LO12 :: 0x219
R_AARCH64_TLSLD_LDST64_DTPREL_LO12_NC :: 0x21a
R_AARCH64_TLSIE_MOVW_GOTTPREL_G1 :: 0x21b
R_AARCH64_TLSIE_MOVW_GOTTPREL_G0_NC :: 0x21c
R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21 :: 0x21d
R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC :: 0x21e
R_AARCH64_TLSIE_LD_GOTTPREL_PREL19 :: 0x21f
R_AARCH64_TLSLE_MOVW_TPREL_G2 :: 0x220
R_AARCH64_TLSLE_MOVW_TPREL_G1 :: 0x221
R_AARCH64_TLSLE_MOVW_TPREL_G1_NC :: 0x222
R_AARCH64_TLSLE_MOVW_TPREL_G0 :: 0x223
R_AARCH64_TLSLE_MOVW_TPREL_G0_NC :: 0x224
R_AARCH64_TLSLE_ADD_TPREL_HI12 :: 0x225
R_AARCH64_TLSLE_ADD_TPREL_LO12 :: 0x226
R_AARCH64_TLSLE_ADD_TPREL_LO12_NC :: 0x227
R_AARCH64_TLSLE_LDST8_TPREL_LO12 :: 0x228
R_AARCH64_TLSLE_LDST8_TPREL_LO12_NC :: 0x229
R_AARCH64_TLSLE_LDST16_TPREL_LO12 :: 0x22a
R_AARCH64_TLSLE_LDST16_TPREL_LO12_NC :: 0x22b
R_AARCH64_TLSLE_LDST32_TPREL_LO12 :: 0x22c
R_AARCH64_TLSLE_LDST32_TPREL_LO12_NC :: 0x22d
R_AARCH64_TLSLE_LDST64_TPREL_LO12 :: 0x22e
R_AARCH64_TLSLE_LDST64_TPREL_LO12_NC :: 0x22f
R_AARCH64_TLSDESC_LD_PREL19 :: 0x230
R_AARCH64_TLSDESC_ADR_PREL21 :: 0x231
R_AARCH64_TLSDESC_ADR_PAGE21 :: 0x232
R_AARCH64_TLSDESC_LD64_LO12 :: 0x233
R_AARCH64_TLSDESC_ADD_LO12 :: 0x234
R_AARCH64_TLSDESC_OFF_G1 :: 0x235
R_AARCH64_TLSDESC_OFF_G0_NC :: 0x236
R_AARCH64_TLSDESC_LDR :: 0x237
R_AARCH64_TLSDESC_ADD :: 0x238
R_AARCH64_TLSDESC_CALL :: 0x239
R_AARCH64_TLSLE_LDST128_TPREL_LO12 :: 0x23a
R_AARCH64_TLSLE_LDST128_TPREL_LO12_NC :: 0x23b
R_AARCH64_TLSLD_LDST128_DTPREL_LO12 :: 0x23c
R_AARCH64_TLSLD_LDST128_DTPREL_LO12_NC :: 0x23d
R_AARCH64_COPY :: 0x400
R_AARCH64_GLOB_DAT :: 0x401
R_AARCH64_JUMP_SLOT :: 0x402
R_AARCH64_RELATIVE :: 0x403
R_AARCH64_TLS_IMPDEF1 :: 0x404
R_AARCH64_TLS_IMPDEF2 :: 0x405
R_AARCH64_TLS_TPREL :: 0x406
R_AARCH64_TLSDESC :: 0x407
R_AARCH64_IRELATIVE :: 0x408
R_AARCH64_AUTH_ABS64 :: 0x244
R_AARCH64_AUTH_MOVW_GOTOFF_G0 :: 0x245
R_AARCH64_AUTH_MOVW_GOTOFF_G0_NC :: 0x246
R_AARCH64_AUTH_MOVW_GOTOFF_G1 :: 0x247
R_AARCH64_AUTH_MOVW_GOTOFF_G1_NC :: 0x248
R_AARCH64_AUTH_MOVW_GOTOFF_G2 :: 0x249
R_AARCH64_AUTH_MOVW_GOTOFF_G2_NC :: 0x24a
R_AARCH64_AUTH_MOVW_GOTOFF_G3 :: 0x24b
R_AARCH64_AUTH_GOT_LD_PREL19 :: 0x24c
R_AARCH64_AUTH_LD64_GOTOFF_LO15 :: 0x24d
R_AARCH64_AUTH_ADR_GOT_PAGE :: 0x24e
R_AARCH64_AUTH_LD64_GOT_LO12_NC :: 0x24f
R_AARCH64_AUTH_LD64_GOTPAGE_LO15 :: 0x250
R_AARCH64_AUTH_GOT_ADD_LO12_NC :: 0x251
R_AARCH64_AUTH_GOT_ADR_PREL_LO21 :: 0x252
R_AARCH64_AUTH_TLSDESC_ADR_PAGE21 :: 0x253
R_AARCH64_AUTH_TLSDESC_LD64_LO12 :: 0x254
R_AARCH64_AUTH_TLSDESC_ADD_LO12 :: 0x255

// Relocation types of Alpha.
R_ALPHA_NONE :: 0
R_ALPHA_REFLONG :: 1
R_ALPHA_REFQUAD :: 2
R_ALPHA_SREL16 :: 9
R_ALPHA_SREL32 :: 10
R_ALPHA_SREL64 :: 11
R_ALPHA_COPY :: 24
R_ALPHA_GLOB_DAT :: 25
R_ALPHA_JMP_SLOT :: 26

// Relocation types of AVR.
R_AVR_NONE :: 0
R_AVR_32 :: 1
R_AVR_7_PCREL :: 2
R_AVR_13_PCREL :: 3
R_AVR_16 :: 4
R_AVR_16_PM :: 5
R_AVR_LO8_LDI :: 6
R_AVR_HI8_LDI :: 7
R_AVR_HH8_LDI :: 8
R_AVR_LO8_LDI_NEG :: 9
R_AVR_HI8_LDI_NEG :: 10
R_AVR_HH8_LDI_NEG :: 11
R_AVR_LO8_LDI_PM :: 12
R_AVR_HI8_LDI_PM :: 13
R_AVR_HH8_LDI_PM :: 14
R_AVR_LO8_LDI_PM_NEG :: 15
R_AVR_HI8_LDI_PM_NEG :: 16
R_AVR_HH8_LDI_PM_NEG :: 17
R_AVR_CALL :: 18
R_AVR_LDI :: 19
R_AVR_6 :: 20
R_AVR_6_ADIW :: 21
R_AVR_MS8_LDI :: 22
R_AVR_MS8_LDI_NEG :: 23
R_AVR_LO8_LDI_GS :: 24
R_AVR_HI8_LDI_GS :: 25
R_AVR_8 :: 26
R_AVR_8_LO8 :: 27
R_AVR_8_HI8 :: 28
R_AVR_8_HLO8 :: 29
R_AVR_DIFF8 :: 30
R_AVR_DIFF16 :: 31
R_AVR_DIFF32 :: 32
R_AVR_LDS_STS_16 :: 33
R_AVR_PORT6 :: 34
R_AVR_PORT5 :: 35
R_AVR_32_PCREL :: 36

// Relocation types of TMS320.
R_C28X_NONE :: 0
R_C28X_ABS8 :: 1
R_C28X_ABS16 :: 2
R_C28X_ABS32 :: 3
R_C28X_ABSLO6 :: 4
R_C28X_ABS22 :: 5
R_C28X_HI6 :: 6
R_C28X_DP_HI10 :: 7
R_C28X_DP_HI16 :: 8
R_C28X_PCREL16 :: 9
R_C28X_PCREL8 :: 10
R_C28X_HI16 :: 11
R_C28X_NEGWORD :: 12
R_C28X_NEGBYTE :: 13
R_C28X_ABS8_HI :: 14
R_C28X_ABS13_SE16 :: 15
R_CLA_ABS16 :: 16
R_C28X_ABSLO7 :: 17
R_C28X_PREL31 :: 18
R_C28X_ABS22_BR :: 20
R_C6000_NONE :: 0
R_C6000_ABS32 :: 1
R_C6000_ABS16 :: 2
R_C6000_ABS8 :: 3
R_C6000_PCR_S21 :: 4
R_C6000_PCR_S12 :: 5
R_C6000_PCR_S10 :: 6
R_C6000_PCR_S7 :: 7
R_C6000_ABS_S16 :: 8
R_C6000_ABS_L16 :: 9
R_C6000_ABS_H16 :: 10
R_C6000_SBR_U15_B :: 11
R_C6000_SBR_U15_H :: 12
R_C6000_SBR_U15_W :: 13
R_C6000_SBR_S16 :: 14
R_C6000_SBR_L16_B :: 15
R_C6000_SBR_L16_H :: 16
R_C6000_SBR_L16_W :: 17
R_C6000_SBR_H16_B :: 18
R_C6000_SBR_H16_H :: 19
R_C6000_SBR_H16_W :: 20
R_C6000_SBR_GOT_U15_W :: 21
R_C6000_SBR_GOT_L16_W :: 22
R_C6000_SBR_GOT_H16_W :: 23
R_C6000_DSBT_INDEX :: 24
R_C6000_PREL31 :: 25
R_C6000_COPY :: 26
R_C6000_JUMP_SLOT :: 27
R_C6000_EHTYPE :: 28
R_C6000_PCR_H16 :: 29
R_C6000_PCR_L16 :: 30
R_C6000_ALIGN :: 253
R_C6000_FPHEAD :: 254
R_C6000_NOCMP :: 255

// Relocation types of Hexagon.
R_HEX_NONE :: 0
R_HEX_B22_PCREL :: 1
R_HEX_B15_PCREL :: 2
R_HEX_B7_PCREL :: 3
R_HEX_LO16 :: 4
R_HEX_HI16 :: 5
R_HEX_32 :: 6
R_HEX_16 :: 7
R_HEX_8 :: 8
R_HEX_GPREL16_0 :: 9
R_HEX_GPREL16_1 :: 10
R_HEX_GPREL16_2 :: 11
R_HEX_GPREL16_3 :: 12
R_HEX_HL16 :: 13
R_HEX_B13_PCREL :: 14
R_HEX_B9_PCREL :: 15
R_HEX_B32_PCREL_X :: 16
R_HEX_32_6_X :: 17
R_HEX_B22_PCREL_X :: 18
R_HEX_B15_PCREL_X :: 19
R_HEX_B13_PCREL_X :: 20
R_HEX_B9_PCREL_X :: 21
R_HEX_B7_PCREL_X :: 22
R_HEX_16_X :: 23
R_HEX_12_X :: 24
R_HEX_11_X :: 25
R_HEX_10_X :: 26
R_HEX_9_X :: 27
R_HEX_8_X :: 28
R_HEX_7_X :: 29
R_HEX_6_X :: 30
R_HEX_32_PCREL :: 31
R_HEX_COPY :: 32
R_HEX_GLOB_DAT :: 33
R_HEX_JMP_SLOT :: 34
R_HEX_RELATIVE :: 35
R_HEX_PLT_B22_PCREL :: 36
R_HEX_GOTREL_LO16 :: 37
R_HEX_GOTREL_HI16 :: 38
R_HEX_GOTREL_32 :: 39
R_HEX_GOT_LO16 :: 40
R_HEX_GOT_HI16 :: 41
R_HEX_GOT_32 :: 42
R_HEX_GOT_16 :: 43
R_HEX_DTPMOD_32 :: 44
R_HEX_DTPREL_LO16 :: 45
R_HEX_DTPREL_HI16 :: 46
R_HEX_DTPREL_32 :: 47
R_HEX_DTPREL_16 :: 48
R_HEX_GD_PLT_B22_PCREL :: 49
R_HEX_GD_GOT_LO16 :: 50
R_HEX_GD_GOT_HI16 :: 51
R_HEX_GD_GOT_32 :: 52
R_HEX_GD_GOT_16 :: 53
R_HEX_IE_LO16 :: 54
R_HEX_IE_HI16 :: 55
R_HEX_IE_32 :: 56
R_HEX_IE_GOT_LO16 :: 57
R_HEX_IE_GOT_HI16 :: 58
R_HEX_IE_GOT_32 :: 59
R_HEX_IE_GOT_16 :: 60
R_HEX_TPREL_LO16 :: 61
R_HEX_TPREL_HI16 :: 62
R_HEX_TPREL_32 :: 63
R_HEX_TPREL_16 :: 64
R_HEX_6_PCREL_X :: 65
R_HEX_GOTREL_32_6_X :: 66
R_HEX_GOTREL_16_X :: 67
R_HEX_GOTREL_11_X :: 68
R_HEX_GOT_32_6_X :: 69
R_HEX_GOT_16_X :: 70
R_HEX_GOT_11_X :: 71
R_HEX_DTPREL_32_6_X :: 72
R_HEX_DTPREL_16_X :: 73
R_HEX_DTPREL_11_X :: 74
R_HEX_GD_GOT_32_6_X :: 75
R_HEX_GD_GOT_16_X :: 76
R_HEX_GD_GOT_11_X :: 77
R_HEX_IE_32_6_X :: 78
R_HEX_IE_16_X :: 79
R_HEX_IE_GOT_32_6_X :: 80
R_HEX_IE_GOT_16_X :: 81
R_HEX_IE_GOT_11_X :: 82
R_HEX_TPREL_32_6_X :: 83
R_HEX_TPREL_16_X :: 84
R_HEX_TPREL_11_X :: 85
R_HEX_LD_PLT_B22_PCREL :: 86
R_HEX_LD_GOT_LO16 :: 87
R_HEX_LD_GOT_HI16 :: 88
R_HEX_LD_GOT_32 :: 89
R_HEX_LD_GOT_16 :: 90
R_HEX_LD_GOT_32_6_X :: 91
R_HEX_LD_GOT_16_X :: 92
R_HEX_LD_GOT_11_X :: 93
R_HEX_23_REG :: 94
R_HEX_GD_PLT_B22_PCREL_X :: 95
R_HEX_GD_PLT_B32_PCREL_X :: 96
R_HEX_LD_PLT_B22_PCREL_X :: 97
R_HEX_LD_PLT_B32_PCREL_X :: 98
R_HEX_27_REG :: 99
R_HEX_BITMASK_WORD8 :: 255
R_HEX_BITMASK_WORD16 :: 0xffff
R_HEX_BITMASK_WORD32 :: 0xffffffff
R_HEX_BITMASK_WORD32_LO :: 0xc03fff
R_HEX_BITMASK_WORD32_HL :: 0xc03fff
R_HEX_BITMASK_WORD32_B7 :: 0x1f18
R_HEX_BITMASK_WORD32_B9 :: 0x3000fe
R_HEX_BITMASK_WORD32_B13 :: 0x202ffe
R_HEX_BITMASK_WORD32_B15 :: 0xdf20fe
R_HEX_BITMASK_WORD32_B22 :: 0x1ff3ffe
R_HEX_BITMASK_WORD32_R6 :: 0x7e0
R_HEX_BITMASK_WORD32_X26 :: 0xfff3fff

// Relocation types of MIPS.
R_MIPS_NONE :: 0
R_MIPS_16 :: 1
R_MIPS_32 :: 2
R_MIPS_REL32 :: 3
R_MIPS_26 :: 4
R_MIPS_HI16 :: 5
R_MIPS_LO16 :: 6
R_MIPS_GPREL16 :: 7
R_MIPS_LITERAL :: 8
R_MIPS_GOT16 :: 9
R_MIPS_PC16 :: 10
R_MIPS_CALL16 :: 11
R_MIPS_GPREL32 :: 12
R_MIPS_SHIFT5 :: 16
R_MIPS_SHIFT6 :: 17
R_MIPS_64 :: 18
R_MIPS_GOT_DISP :: 19
R_MIPS_GOT_PAGE :: 20
R_MIPS_GOT_OFST :: 21
R_MIPS_GOT_HI16 :: 22
R_MIPS_GOT_LO16 :: 23
R_MIPS_SUB :: 24
R_MIPS_INSERT_A :: 25
R_MIPS_INSERT_B :: 26
R_MIPS_DELETE :: 27
R_MIPS_HIGHER :: 28
R_MIPS_HIGHEST :: 29
R_MIPS_CALL_HI16 :: 30
R_MIPS_CALL_LO16 :: 31
R_MIPS_SCN_DISP :: 32
R_MIPS_REL16 :: 33
R_MIPS_ADD_IMMEDIATE :: 34
R_MIPS_PJUMP :: 35
R_MIPS_RELGOT :: 36
R_MIPS_JALR :: 37
R_MIPS_TLS_DTPMOD32 :: 38
R_MIPS_TLS_DTPREL32 :: 39
R_MIPS_TLS_DTPMOD64 :: 40
R_MIPS_TLS_DTPREL64 :: 41
R_MIPS_TLS_GD :: 42
R_MIPS_TLS_LDM :: 43
R_MIPS_TLS_DTPREL_HI16 :: 44
R_MIPS_TLS_DTPREL_LO16 :: 45
R_MIPS_TLS_GOTTPREL :: 46
R_MIPS_TLS_TPREL32 :: 47
R_MIPS_TLS_TPREL64 :: 48
R_MIPS_TLS_TPREL_HI16 :: 49
R_MIPS_TLS_TPREL_LO16 :: 50
R_MIPS_GLOB_DAT :: 51
R_MIPS_PC21_S2 :: 60
R_MIPS_PC26_S2 :: 61
R_MIPS_PC18_S3 :: 62
R_MIPS_PC19_S2 :: 63
R_MIPS_PCHI16 :: 64
R_MIPS_PCLO16 :: 65
R_MIPS16_26 :: 100
R_MIPS16_GPREL :: 101
R_MIPS16_GOT16 :: 102
R_MIPS16_CALL16 :: 103
R_MIPS16_HI16 :: 104
R_MIPS16_LO16 :: 105
R_MIPS16_TLS_GD :: 106
R_MIPS16_TLS_LDM :: 107
R_MIPS16_TLS_DTPREL_HI16 :: 108
R_MIPS16_TLS_DTPREL_LO16 :: 109
R_MIPS16_TLS_GOTTPREL :: 110
R_MIPS16_TLS_TPREL_HI16 :: 111
R_MIPS16_TLS_TPREL_LO16 :: 112
R_MIPS16_PC16_S1 :: 113
R_MIPS_COPY :: 126
R_MIPS_JUMP_SLOT :: 127
R_MICROMIPS_26_S1 :: 133
R_MICROMIPS_HI16 :: 134
R_MICROMIPS_LO16 :: 135
R_MICROMIPS_GPREL16 :: 136
R_MICROMIPS_LITERAL :: 137
R_MICROMIPS_GOT16 :: 138
R_MICROMIPS_PC7_S1 :: 139
R_MICROMIPS_PC10_S1 :: 140
R_MICROMIPS_PC16_S1 :: 141
R_MICROMIPS_CALL16 :: 142
R_MICROMIPS_GOT_DISP :: 145
R_MICROMIPS_GOT_PAGE :: 146
R_MICROMIPS_GOT_OFST :: 147
R_MICROMIPS_GOT_HI16 :: 148
R_MICROMIPS_GOT_LO16 :: 149
R_MICROMIPS_SUB :: 150
R_MICROMIPS_HIGHER :: 151
R_MICROMIPS_HIGHEST :: 152
R_MICROMIPS_CALL_HI16 :: 153
R_MICROMIPS_CALL_LO16 :: 154
R_MICROMIPS_SCN_DISP :: 155
R_MICROMIPS_JALR :: 156
R_MICROMIPS_HI0_LO16 :: 157
R_MICROMIPS_TLS_GD :: 162
R_MICROMIPS_TLS_LDM :: 163
R_MICROMIPS_TLS_DTPREL_HI16 :: 164
R_MICROMIPS_TLS_DTPREL_LO16 :: 165
R_MICROMIPS_TLS_GOTTPREL :: 166
R_MICROMIPS_TLS_TPREL_HI16 :: 169
R_MICROMIPS_TLS_TPREL_LO16 :: 170
R_MICROMIPS_GPREL7_S2 :: 172
R_MICROMIPS_PC23_S2 :: 173
R_MIPS_PC32 :: 248
R_MIPS_EH :: 249
R_MIPS_GNU_REL16_S2 :: 250
R_MIPS_GNU_VTINHERIT :: 253
R_MIPS_GNU_VTENTRY :: 254
R_NANOMIPS_NONE :: 0
R_NANOMIPS_32 :: 1
R_NANOMIPS_64 :: 2
R_NANOMIPS_NEG :: 3
R_NANOMIPS_ASHIFTR_1 :: 4
R_NANOMIPS_UNSIGNED_8 :: 5
R_NANOMIPS_SIGNED_8 :: 6
R_NANOMIPS_UNSIGNED_16 :: 7
R_NANOMIPS_SIGNED_16 :: 8
R_NANOMIPS_RELATIVE :: 9
R_NANOMIPS_GLOBAL :: 10
R_NANOMIPS_JUMP_SLOT :: 11
R_NANOMIPS_IRELATIVE :: 12
R_NANOMIPS_PC25_S1 :: 13
R_NANOMIPS_PC21_S1 :: 14
R_NANOMIPS_PC14_S1 :: 15
R_NANOMIPS_PC11_S1 :: 16
R_NANOMIPS_PC10_S1 :: 17
R_NANOMIPS_PC7_S1 :: 18
R_NANOMIPS_PC4_S1 :: 19
R_NANOMIPS_GPREL19_S2 :: 20
R_NANOMIPS_GPREL18_S3 :: 21
R_NANOMIPS_GPREL18 :: 22
R_NANOMIPS_GPREL17_S1 :: 23
R_NANOMIPS_GPREL16_S2 :: 24
R_NANOMIPS_GPREL7_S2 :: 25
R_NANOMIPS_GPREL_HI20 :: 26
R_NANOMIPS_PC_HI20 :: 27
R_NANOMIPS_HI20 :: 28
R_NANOMIPS_LO12 :: 29
R_NANOMIPS_GPREL_I32 :: 30
R_NANOMIPS_PC_I32 :: 31
R_NANOMIPS_I32 :: 32
R_NANOMIPS_GOT_DISP :: 33
R_NANOMIPS_GOTPC_I32 :: 34
R_NANOMIPS_GOTPC_HI20 :: 35
R_NANOMIPS_GOT_LO12 :: 36
R_NANOMIPS_GOT_CALL :: 37
R_NANOMIPS_GOT_PAGE :: 38
R_NANOMIPS_GOT_OFST :: 39
R_NANOMIPS_LO4_S2 :: 40
R_NANOMIPS_HI32 :: 41
R_NANOMIPS_GPREL_LO12 :: 42
R_NANOMIPS_COPY :: 44
R_NANOMIPS_ALIGN :: 64
R_NANOMIPS_FILL :: 65
R_NANOMIPS_MAX :: 66
R_NANOMIPS_INSN32 :: 67
R_NANOMIPS_FIXED :: 68
R_NANOMIPS_NORELAX :: 69
R_NANOMIPS_RELAX :: 70
R_NANOMIPS_SAVERESTORE :: 71
R_NANOMIPS_INSN16 :: 72
R_NANOMIPS_JALR32 :: 73
R_NANOMIPS_JALR16 :: 74
R_NANOMIPS_JUMPTABLE_LOAD :: 75
R_NANOMIPS_TLS_DTPMOD :: 80
R_NANOMIPS_TLS_DTPREL :: 81
R_NANOMIPS_TLS_TPREL :: 82
R_NANOMIPS_TLS_GD :: 83
R_NANOMIPS_TLS_GD_I32 :: 84
R_NANOMIPS_TLS_LD :: 85
R_NANOMIPS_TLS_LD_I32 :: 86
R_NANOMIPS_TLS_DTPREL12 :: 87
R_NANOMIPS_TLS_DTPREL16 :: 88
R_NANOMIPS_TLS_DTPREL_I32 :: 89
R_NANOMIPS_TLS_GOTTPREL :: 90
R_NANOMIPS_TLS_GOTTPREL_PC32 :: 91
R_NANOMIPS_TLS_TPREL12 :: 92
R_NANOMIPS_TLS_TPREL16 :: 93
R_NANOMIPS_TLS_TPREL_I32 :: 94

// Relocation types of PA-RISC.
R_PARISC_NONE :: 0
R_PARISC_DIR32 :: 1
R_PARISC_FPTR64 :: 64
R_PARISC_PLABEL32 :: 65
R_PARISC_DIR64 :: 80
R_PARISC_COPY :: 128
R_PARISC_IPLT :: 129
R_PARISC_EPLT :: 130
R_PARISC_TPREL32 :: 153
R_PARISC_TLS_DTPMOD32 :: 242
R_PARISC_TLS_DTPOFF32 :: 244

// Relocation types of PowerPC 64.
R_PPC64_NONE :: 0
R_PPC64_ADDR32 :: 1
R_PPC64_ADDR24 :: 2
R_PPC64_ADDR16 :: 3
R_PPC64_ADDR16_LO :: 4
R_PPC64_ADDR16_HI :: 5
R_PPC64_ADDR16_HA :: 6
R_PPC64_ADDR14 :: 7
R_PPC64_ADDR14_BRTAKEN :: 8
R_PPC64_ADDR14_BRNTAKEN :: 9
R_PPC64_REL24 :: 10
R_PPC64_REL14 :: 11
R_PPC64_REL14_BRTAKEN :: 12
R_PPC64_REL14_BRNTAKEN :: 13
R_PPC64_GOT16 :: 14
R_PPC64_GOT16_LO :: 15
R_PPC64_GOT16_HI :: 16
R_PPC64_GOT16_HA :: 17
R_PPC64_COPY :: 19
R_PPC64_GLOB_DAT :: 20
R_PPC64_JMP_SLOT :: 21
R_PPC64_RELATIVE :: 22
R_PPC64_UADDR32 :: 24
R_PPC64_UADDR16 :: 25
R_PPC64_REL32 :: 26
R_PPC64_PLT32 :: 27
R_PPC64_PLTREL32 :: 28
R_PPC64_PLT16_LO :: 29
R_PPC64_PLT16_HI :: 30
R_PPC64_PLT16_HA :: 31
R_PPC64_SECTOFF :: 33
R_PPC64_SECTOFF_LO :: 34
R_PPC64_SECTOFF_HI :: 35
R_PPC64_SECTOFF_HA :: 36
R_PPC64_ADDR30 :: 37
R_PPC64_ADDR64 :: 38
R_PPC64_ADDR16_HIGHER :: 39
R_PPC64_ADDR16_HIGHERA :: 40
R_PPC64_ADDR16_HIGHEST :: 41
R_PPC64_ADDR16_HIGHESTA :: 42
R_PPC64_UADDR64 :: 43
R_PPC64_REL64 :: 44
R_PPC64_PLT64 :: 45
R_PPC64_PLTREL64 :: 46
R_PPC64_TOC16 :: 47
R_PPC64_TOC16_LO :: 48
R_PPC64_TOC16_HI :: 49
R_PPC64_TOC16_HA :: 50
R_PPC64_TOC :: 51
R_PPC64_PLTGOT16 :: 52
R_PPC64_PLTGOT16_LO :: 53
R_PPC64_PLTGOT16_HI :: 54
R_PPC64_PLTGOT16_HA :: 55
R_PPC64_ADDR16_DS :: 56
R_PPC64_ADDR16_LO_DS :: 57
R_PPC64_GOT16_DS :: 58
R_PPC64_GOT16_LO_DS :: 59
R_PPC64_PLT16_LO_DS :: 60
R_PPC64_SECTOFF_DS :: 61
R_PPC64_SECTOFF_LO_DS :: 62
R_PPC64_TOC16_DS :: 63
R_PPC64_TOC16_LO_DS :: 64
R_PPC64_PLTGOT16_DS :: 65
R_PPC64_PLTGOT16_LO_DS :: 66
R_PPC64_TLS :: 67
R_PPC64_DTPMOD64 :: 68
R_PPC64_TPREL16 :: 69
R_PPC64_TPREL16_LO :: 70
R_PPC64_TPREL16_HI :: 71
R_PPC64_TPREL16_HA :: 72
R_PPC64_TPREL64 :: 73
R_PPC64_DTPREL16 :: 74
R_PPC64_DTPREL16_LO :: 75
R_PPC64_DTPREL16_HI :: 76
R_PPC64_DTPREL16_HA :: 77
R_PPC64_DTPREL64 :: 78
R_PPC64_GOT_TLSGD16 :: 79
R_PPC64_GOT_TLSGD16_LO :: 80
R_PPC64_GOT_TLSGD16_HI :: 81
R_PPC64_GOT_TLSGD16_HA :: 82
R_PPC64_GOT_TLSLD16 :: 83
R_PPC64_GOT_TLSLD16_LO :: 84
R_PPC64_GOT_TLSLD16_HI :: 85
R_PPC64_GOT_TLSLD16_HA :: 86
R_PPC64_GOT_TPREL16_DS :: 87
R_PPC64_GOT_TPREL16_LO_DS :: 88
R_PPC64_GOT_TPREL16_HI :: 89
R_PPC64_GOT_TPREL16_HA :: 90
R_PPC64_GOT_DTPREL16_DS :: 91
R_PPC64_GOT_DTPREL16_LO_DS :: 92
R_PPC64_GOT_DTPREL16_HI :: 93
R_PPC64_GOT_DTPREL16_HA :: 94
R_PPC64_TPREL16_DS :: 95
R_PPC64_TPREL16_LO_DS :: 96
R_PPC64_TPREL16_HIGHER :: 97
R_PPC64_TPREL16_HIGHERA :: 98
R_PPC64_TPREL16_HIGHEST :: 99
R_PPC64_TPREL16_HIGHESTA :: 100
R_PPC64_DTPREL16_DS :: 101
R_PPC64_DTPREL16_LO_DS :: 102
R_PPC64_DTPREL16_HIGHER :: 103
R_PPC64_DTPREL16_HIGHERA :: 104
R_PPC64_DTPREL16_HIGHEST :: 105
R_PPC64_DTPREL16_HIGHESTA :: 106
R_PPC64_TLSGD :: 107
R_PPC64_TLSLD :: 108
R_PPC64_TOCSAVE :: 109
R_PPC64_ADDR16_HIGH :: 110
R_PPC64_ADDR16_HIGHA :: 111
R_PPC64_TPREL16_HIGH :: 112
R_PPC64_TPREL16_HIGHA :: 113
R_PPC64_DTPREL16_HIGH :: 114
R_PPC64_DTPREL16_HIGHA :: 115
R_PPC64_JMP_IREL :: 247
R_PPC64_IRELATIVE :: 248
R_PPC64_REL16 :: 249
R_PPC64_REL16_LO :: 250
R_PPC64_REL16_HI :: 251
R_PPC64_REL16_HA :: 252

// Relocation types of PowerPC.
R_PPC_NONE :: 0
R_PPC_ADDR32 :: 1
R_PPC_ADDR24 :: 2
R_PPC_ADDR16 :: 3
R_PPC_ADDR16_LO :: 4
R_PPC_ADDR16_HI :: 5
R_PPC_ADDR16_HA :: 6
R_PPC_ADDR14 :: 7
R_PPC_ADDR14_BRTAKEN :: 8
R_PPC_ADDR14_BRNTAKEN :: 9
R_PPC_REL24 :: 10
R_PPC_REL14 :: 11
R_PPC_REL14_BRTAKEN :: 12
R_PPC_REL14_BRNTAKEN :: 13
R_PPC_GOT16 :: 14
R_PPC_GOT16_LO :: 15
R_PPC_GOT16_HI :: 16
R_PPC_GOT16_HA :: 17
R_PPC_PLTREL24 :: 18
R_PPC_COPY :: 19
R_PPC_GLOB_DAT :: 20
R_PPC_JMP_SLOT :: 21
R_PPC_RELATIVE :: 22
R_PPC_LOCAL24PC :: 23
R_PPC_UADDR32 :: 24
R_PPC_UADDR16 :: 25
R_PPC_REL32 :: 26
R_PPC_PLT32 :: 27
R_PPC_PLTREL32 :: 28
R_PPC_PLT16_LO :: 29
R_PPC_PLT16_HI :: 30
R_PPC_PLT16_HA :: 31
R_PPC_SDAREL16 :: 32
R_PPC_SECTOFF :: 33
R_PPC_SECTOFF_LO :: 34
R_PPC_SECTOFF_HI :: 35
R_PPC_SECTOFF_HA :: 36
R_PPC_TLS :: 67
R_PPC_DTPMOD32 :: 68
R_PPC_TPREL16 :: 69
R_PPC_TPREL16_LO :: 70
R_PPC_TPREL16_HI :: 71
R_PPC_TPREL16_HA :: 72
R_PPC_TPREL32 :: 73
R_PPC_DTPREL16 :: 74
R_PPC_DTPREL16_LO :: 75
R_PPC_DTPREL16_HI :: 76
R_PPC_DTPREL16_HA :: 77
R_PPC_DTPREL32 :: 78
R_PPC_GOT_TLSGD16 :: 79
R_PPC_GOT_TLSGD16_LO :: 80
R_PPC_GOT_TLSGD16_HI :: 81
R_PPC_GOT_TLSGD16_HA :: 82
R_PPC_GOT_TLSLD16 :: 83
R_PPC_GOT_TLSLD16_LO :: 84
R_PPC_GOT_TLSLD16_HI :: 85
R_PPC_GOT_TLSLD16_HA :: 86
R_PPC_GOT_TPREL16 :: 87
R_PPC_GOT_TPREL16_LO :: 88
R_PPC_GOT_TPREL16_HI :: 89
R_PPC_GOT_TPREL16_HA :: 90
R_PPC_GOT_DTPREL16 :: 91
R_PPC_GOT_DTPREL16_LO :: 92
R_PPC_GOT_DTPREL16_HI :: 93
R_PPC_GOT_DTPREL16_HA :: 94
R_PPC_TLSGD :: 95
R_PPC_TLSLD :: 96
R_PPC_EMB_NADDR32 :: 101
R_PPC_EMB_NADDR16 :: 102
R_PPC_EMB_NADDR16_LO :: 103
R_PPC_EMB_NADDR16_HI :: 104
R_PPC_EMB_NADDR16_HA :: 105
R_PPC_EMB_SDAI16 :: 106
R_PPC_EMB_SDA2I16 :: 107
R_PPC_EMB_SDA2REL :: 108
R_PPC_EMB_SDA21 :: 109
R_PPC_EMB_MRKREF :: 110
R_PPC_EMB_RELSEC16 :: 111
R_PPC_EMB_RELST_LO :: 112
R_PPC_EMB_RELST_HI :: 113
R_PPC_EMB_RELST_HA :: 114
R_PPC_EMB_BIT_FLD :: 115
R_PPC_EMB_RELSDA :: 116
R_PPC_DIAB_SDA21_LO :: 180
R_PPC_DIAB_SDA21_HI :: 181
R_PPC_DIAB_SDA21_HA :: 182
R_PPC_DIAB_RELSDA_LO :: 183
R_PPC_DIAB_RELSDA_HI :: 184
R_PPC_DIAB_RELSDA_HA :: 185
R_PPC_IRELATIVE :: 248
R_PPC_REL16 :: 249
R_PPC_REL16_LO :: 250
R_PPC_REL16_HI :: 251
R_PPC_REL16_HA :: 252
R_PPC_TOC16 :: 255

// Relocation types of RISC-V.
R_RISCV_NONE :: 0
R_RISCV_32 :: 1
R_RISCV_64 :: 2
R_RISCV_RELATIVE :: 3
R_RISCV_COPY :: 4
R_RISCV_JUMP_SLOT :: 5
R_RISCV_TLS_DTPMOD32 :: 6
R_RISCV_TLS_DTPMOD64 :: 7
R_RISCV_TLS_DTPREL32 :: 8
R_RISCV_TLS_DTPREL64 :: 9
R_RISCV_TLS_TPREL32 :: 10
R_RISCV_TLS_TPREL64 :: 11
R_RISCV_BRANCH :: 16
R_RISCV_JAL :: 17
R_RISCV_CALL :: 18
R_RISCV_CALL_PLT :: 19
R_RISCV_GOT_HI20 :: 20
R_RISCV_TLS_GOT_HI20 :: 21
R_RISCV_TLS_GD_HI20 :: 22
R_RISCV_PCREL_HI20 :: 23
R_RISCV_PCREL_LO12_I :: 24
R_RISCV_PCREL_LO12_S :: 25
R_RISCV_HI20 :: 26
R_RISCV_LO12_I :: 27
R_RISCV_LO12_S :: 28
R_RISCV_TPREL_HI20 :: 29
R_RISCV_TPREL_LO12_I :: 30
R_RISCV_TPREL_LO12_S :: 31
R_RISCV_TPREL_ADD :: 32
R_RISCV_ADD8 :: 33
R_RISCV_ADD16 :: 34
R_RISCV_ADD32 :: 35
R_RISCV_ADD64 :: 36
R_RISCV_SUB8 :: 37
R_RISCV_SUB16 :: 38
R_RISCV_SUB32 :: 39
R_RISCV_SUB64 :: 40
R_RISCV_GNU_VTINHERIT :: 41
R_RISCV_GNU_VTENTRY :: 42
R_RISCV_ALIGN :: 43
R_RISCV_RVC_BRANCH :: 44
R_RISCV_RVC_JUMP :: 45
R_RISCV_RVC_LUI :: 46
R_RISCV_GPREL_I :: 47
R_RISCV_GPREL_S :: 48
R_RISCV_TPREL_I :: 49
R_RISCV_TPREL_S :: 50
R_RISCV_RELAX :: 51
R_RISCV_SUB6 :: 52
R_RISCV_SET6 :: 53
R_RISCV_SET8 :: 54
R_RISCV_SET16 :: 55
R_RISCV_SET32 :: 56
R_RISCV_32_PCREL :: 57
R_RISCV_IRELATIVE :: 58

// Relocation types of RX.
R_RX_NONE :: 0
R_RX_DIR32 :: 1
R_RX_DIR24S_PCREL :: 9

// Relocation types of SPARC.
R_SPARC_NONE :: 0
R_SPARC_8 :: 1
R_SPARC_16 :: 2
R_SPARC_32 :: 3
R_SPARC_DISP8 :: 4
R_SPARC_DISP16 :: 5
R_SPARC_DISP32 :: 6
R_SPARC_WDISP30 :: 7
R_SPARC_WDISP22 :: 8
R_SPARC_HI22 :: 9
R_SPARC_22 :: 10
R_SPARC_13 :: 11
R_SPARC_LO10 :: 12
R_SPARC_GOT10 :: 13
R_SPARC_GOT13 :: 14
R_SPARC_GOT22 :: 15
R_SPARC_PC10 :: 16
R_SPARC_PC22 :: 17
R_SPARC_WPLT30 :: 18
R_SPARC_COPY :: 19
R_SPARC_GLOB_DAT :: 20
R_SPARC_JMP_SLOT :: 21
R_SPARC_RELATIVE :: 22
R_SPARC_UA32 :: 23
R_SPARC_PLT32 :: 24
R_SPARC_HIPLT22 :: 25
R_SPARC_LOPLT10 :: 26
R_SPARC_PCPLT32 :: 27
R_SPARC_PCPLT22 :: 28
R_SPARC_PCPLT10 :: 29
R_SPARC_10 :: 30
R_SPARC_11 :: 31
R_SPARC_64 :: 32
R_SPARC_OLO10 :: 33
R_SPARC_HH22 :: 34
R_SPARC_HM10 :: 35
R_SPARC_LM22 :: 36
R_SPARC_PC_HH22 :: 37
R_SPARC_PC_HM10 :: 38
R_SPARC_PC_LM22 :: 39
R_SPARC_WDISP16 :: 40
R_SPARC_WDISP19 :: 41
R_SPARC_7 :: 43
R_SPARC_5 :: 44
R_SPARC_6 :: 45
R_SPARC_DISP64 :: 46
R_SPARC_PLT64 :: 47
R_SPARC_HIX22 :: 48
R_SPARC_LOX10 :: 49
R_SPARC_H44 :: 50
R_SPARC_M44 :: 51
R_SPARC_L44 :: 52
R_SPARC_REGISTER :: 53
R_SPARC_UA64 :: 54
R_SPARC_UA16 :: 55
R_SPARC_GOTDATA_HIX22 :: 80
R_SPARC_GOTDATA_LOX10 :: 81
R_SPARC_GOTDATA_OP_HIX22 :: 82
R_SPARC_GOTDATA_OP_LOX10 :: 83
R_SPARC_GOTDATA_OP :: 84
R_SPARC_H34 :: 85
R_SPARC_SIZE32 :: 86
R_SPARC_SIZE64 :: 87
R_SPARC_WDISP10 :: 88
R_SPARC_BITMASK_BYTE8 :: 255
R_SPARC_BITMASK_HALF16 :: 0xffff
R_SPARC_BITMASK_WORD32 :: 0xffffffff
R_SPARC_BITMASK_XWORD64 :: -1
R_SPARC_BITMASK_DISP19 :: 0x7ffff
R_SPARC_BITMASK_DISP22 :: 0x3fffff
R_SPARC_BITMASK_DISP30 :: 0x3fffffff
R_SPARC_BITMASK_DISP32 :: 0xffffffff
R_SPARC_BITMASK_D2_DISP8 :: 0x181fe0
R_SPARC_BITMASK_D2_DISP14 :: 0x303fff
R_SPARC_BITMASK_IMM5 :: 31
R_SPARC_BITMASK_IMM6 :: 63
R_SPARC_BITMASK_IMM7 :: 127
R_SPARC_BITMASK_IMM10 :: 0x3ff
R_SPARC_BITMASK_IMM13 :: 0x1fff
R_SPARC_BITMASK_IMM22 :: 0x3fffff
R_SPARC_BITMASK_SIMM10 :: 0x3ff
R_SPARC_BITMASK_SIMM11 :: 0x7ff
R_SPARC_BITMASK_SIMM13 :: 0x1fff
R_SPARC_BITMASK_SIMM22 :: 0x3fffff
