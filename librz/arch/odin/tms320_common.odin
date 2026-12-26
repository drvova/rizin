// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The decoded instructions of the TMS320 families, which their decoders fill and
// the printers, the analysis and the lifters read.
package rz_arch

import "core:c"
import il "rz:il/odin"

C55_MAX_OPERANDS :: 6
C28X_MAX_OPERANDS :: 10
C6X_MAX_OPERANDS :: 4

// The absolute address follows the instruction, the decoder has to add it.
C55_ABSOLUTE_EXTENSION :: max(u64)

C6X_WORD_SIZE :: 4
C6X_COMPACT_SIZE :: 2
C6X_FETCH_PACKET_SIZE :: 32
// Seven words of two compact instructions, and the header
C6X_FETCH_PACKET_SLOTS :: 15

// Family member (so shared code can special-case where unavoidable).
C55_Architecture :: enum c.int {
	C54x, // TMS320C54x
	C55x, // TMS320C55x
	C55xplus, // TMS320C55x+
	C2x, // TMS320C2x (legacy single-accumulator fixed-point)
	C5x, // TMS320C5x (second-generation fixed-point; C2x-compatible superset)
}

// Register class; family-wide superset, each arch uses only its subset.
C55_Register_Class :: enum c.int {
	None, // no register
	Ac, // accumulators: C54x A/B (0..1), C55x AC0..31 (40-bit)
	Ar, // 16-bit auxiliary regs ARn (C54x AR0..7; C55x low 16 of XARn)
	Xar, // 23-bit extended aux regs XARn (C55x/C55x+)
	T, // temp regs: C54x T (0); C55x T0..3
	Trn, // transition register(s) (Viterbi)
	Cdp, // coefficient data pointer (CDP / XCDP)
	Sp, // stack pointer
	Dp, // data-page pointer (C54x DP; C55x DPH:DP)
	Bk, // circular-buffer size reg(s) (BK; BK03/BK47/BKC)
	Arp, // aux-reg pointer (C54x indirect-mode selector)
	St, // status regs (C54x ST0/ST1/PMST; C55x ST0_55..ST3_55)
	Special, // anything else addressed by name (PC, RPTC, BRC, ...)
	Tc, // test-control status bits TC1/TC2 (the btst destination)
}

// Accumulator sub-field selector.
C55_Sub_Register :: enum c.int {
	None, // whole register
	Lo, // .l, bits 15:0
	Hi, // .h, bits 31:16
	Guard, // .g, bits 39:32 (accumulator guard)
}

// Register reference, resolved to name/IL-var/width by C55ArchDesc::reg_info().
C55_Register :: struct {
	// register class
	cls: C55_Register_Class,
	// index within the class (0 for singletons)
	num: u8,
	// accumulator sub-field selector
	sub: C55_Sub_Register,
}

// Per-arch register descriptor returned by C55ArchDesc::reg_info().
C55_Register_Info :: struct {
	// display name for the formatter ("ac0", "a", "xar15")
	name:   cstring,
	// RzIL global-variable name for the lifter (often == name)
	il_var: cstring,
	// IL bit-width (AR/T 16, XAR 23, AC 40, status 16, ...)
	width:  u8,
}

// Data-memory addressing mode (family-wide superset). EA-boundary contract: the GENERIC modes
// (above the divider) have an effective address of base +/- {const | index | scaled index} in
// linear space and are computed by c55_generic_ea() from C55_Memory_Model alone, with no arch
// state. The ARCH-SPECIFIC modes need paging / BK / ARP / reverse-carry state and are delegated
// to C55ArchDesc::ea(). Keeping this divider fixed is what lets a later C54x (DP-direct / MMR /
// circular) attach without touching shipped C55 code.
C55_Address_Mode :: enum c.int {
	None, // not a memory operand
	// generic: c55_generic_ea()
	Indirect, // *arN
	Postinc, // *arN+
	Postdec, // *arN-
	Preinc, // *+arN
	Predec, // *-arN
	Indexed, // *arN(short(#K)) / *sp(#K)
	Idxreg, // *arN(tM)
	Postadd, // *(arN+tM)
	Postsub, // *(arN-tM)
	Idxscale, // *arN(tM<<#1)
	Absolute, // *(#k) absolute address
	Const_Idx, // *arN(#K16) long const-index (2-byte extension, ARn unmodified)
	// *+arN(#K16) long const-index with pre-modify (2-byte extension, ARn += K16)
	Const_Idx_Pre,
	Abs16, // abs16(#k16) data-page absolute: DPH:k16 (2-byte extension, k16 unsigned)
	// arch-specific: C55ArchDesc::ea()
	Bitrev, // *(arN+t0b) reverse-carry (C54x *arN+0B)
	Xar15, // *arN(xar15)
	Direct, // C54x DP/SP-relative direct (@addr / addr)
	Mmr, // C54x memory-mapped register
	Circular, // explicit circular via BK/ARP
	Bitrev_Sub, // *(arN-t0b) reverse-carry (the decrement bit-reverse form)
}

// Parameters c55_generic_ea() needs; set per session, not baked in.
C55_Memory_Model :: struct {
	// 0 = byte-addressed; 1 = word-pointer (EA = reg<<1, C55x)
	addr_unit_log2: u8,
	// pointer-register width in bits (C54x AR 16, C55x XAR 23)
	ptr_width:      u8,
	// image endianness
	big_endian:     bool,
	// il_var of the data-page register for abs16 (DPH); NULL = page 0
	page_reg:       cstring,
}

// Operand kind; selects which of the fields below are meaningful.
C55_Operand_Kind :: enum c.int {
	None, // unused slot
	Reg, // register (optional sub-field, optional shift wrapper)
	Imm, // immediate (width + signedness, optional shift wrapper)
	Mem, // data-memory operand (base + amode + index + disp + access)
	Cond, // condition: reg <relop> 0|imm|reg (bcc/xcc/cmp/btst)
	Invalid, // operand the decoder cannot represent yet; forces legacy fallback
}

// Relational operator for C55_OP_COND.
C55_Relation :: enum c.int {
	Eq, // ==
	Ne, // !=
	Lt, // <
	Le, // <=
	Gt, // >
	Ge, // >=
}

// A decoded operand.
C55_Operand :: struct {
	// discriminates which fields below apply
	kind:               C55_Operand_Kind,
	// if set, the operand renders as this verbatim string (the un-decoded "Baddr" bit-address
	// placeholder of btstp); other fields ignored
	raw:                cstring,
	// REG / MEM base / COND subject register
	reg:                C55_Register,
	// IMM value or COND compare-constant
	imm:                u64,
	// IMM / disp is signed
	imm_signed:         bool,
	// IL width of the REG / IMM
	width:              u8,
	// MEM: addressing mode
	amode:              C55_Address_Mode,
	// MEM: index register (Tm) for indexed / post-modify modes
	index:              C55_Register,
	// MEM: signed displacement (INDEXED / DIRECT)
	disp:               i32,
	// MEM: address for ABSOLUTE / MMR
	abs_addr:           u64,
	// MEM: access width in bits (8/16/32 = byte/word/dbl)
	access:             u8,
	// MEM: uns() wrapper -> zero-extend on load
	uns:                bool,
	// MEM: 0 none, 1 high_byte(), 2 low_byte(), 3 byte() wrapper
	byte_sel:           u8,
	// REG/IMM: shift amount (when not sh_by_reg)
	shamt:              i8,
	// REG/IMM: shift left (else right)
	sh_left:            bool,
	// REG/IMM: shift amount is index register, not shamt
	sh_by_reg:          bool,
	// IMM: render the shift count as "<< 0x%X" (always, even 0) rather than "<< #%d"
	shamt_hex:          bool,
	// IMM: a negated-magnitude immediate, always rendered "-0x%X" (even -0); see opcode 0x3e
	neg_imm:            bool,
	// IMM: render joined to the previous operand by " << " (the "ACx << #SHIFTW" syntax) rather
	// than ", "
	shl_join:           bool,
	// render joined to the previous operand by " || " (the b/call ACx "|| local()/|| far()"
	// parallel qualifiers) rather than ", "
	qual_join:          bool,
	// render joined to the previous operand by " " (no comma); used for the first operand of the
	// C54x parallel second operation ("|| add Xmem, dst")
	space_join:         bool,
	// MEM: a register shift count Tx rendered as " << Tx" after the operand (the "Smem << Tx"
	// forms), distinct from index
	sh_mem_reg:         C55_Register,
	// MEM: sh_mem_reg is present
	sh_mem_reg_set:     bool,
	// MEM: render the whole memory operand wrapped in rnd(...) (the "mov rnd(Smem << Tx), ACx"
	// rounding forms)
	mem_round:          bool,
	// REG: 1 -> hi(...), 2 -> lo(...) wrapper around the (shifted) accumulator (the 0xb4 "mov
	// hi(ACx << Tx), Smem" store forms)
	wrap_half:          u8,
	// REG: render the (shifted) accumulator wrapped in rnd(...)
	wrap_round:         bool,
	// REG: render the (shifted) accumulator wrapped in uns(...)
	wrap_uns:           bool,
	// REG: rendered dbl(...) (full accumulator / pointer push-pop)
	dbl:                bool,
	// MEM: render the memory operand wrapped in dual(...) (the subadd dual-access form)
	dual_wrap:          bool,
	// IMM: rendered as a 24-bit address (#0x%06x), e.g. branch/call fields
	addr:               bool,
	// IMM: a bit number rendered with the '@#' prefix (the btst/bclr/bset/bnot/btstp bit operand)
	is_bit:             bool,
	// IMM: rendered as a signed decimal with a '#' prefix (#1 / #-1), e.g. the sftl fixed-shift
	// literal
	hash_dec:           bool,
	// IMM: a pc-relative branch offset used for target computation but rendered as a plain
	// immediate (not a 24-bit address)
	reltarget:          bool,
	// IMM: a reltarget whose offset is non-negative, so it is not sign-extended before being added
	// to pc
	reltarget_unsigned: bool,
	// IMM: an absolute branch target (the operand value is the target, not a pc-relative
	// displacement)
	abs_target:         bool,
	// COND: relational operator
	relop:              C55_Relation,
	// COND: compare to index register rather than imm
	cmp_to_reg:         bool,
	// COND: a status-bit flag expression rather than reg <relop> 0
	cond_is_flag:       bool,
	// COND: status-flag id (when cond_is_flag)
	cond_flag:          u8,
	// COND: compare to an explicit immediate (#0x..) vs literal #0
	cmp_imm:            bool,
	// COND: the left-hand side is a memory operand (cmp Smem <rel> #k)
	cmp_mem:            bool,
	// REG: omit this operand (and its separator) when it equals the immediately preceding operand
	// (mpyk/mack ACy defaulting to ACx)
	elide_if_eq_prev:   bool,
	// MEM: C54x circular-addressing variant (the '%' suffix: *arN+%, *arN+0%, ...)
	circular:           bool,
	// IMM: this operand is a standalone C54x shift count applied to the preceding value (shamt /
	// sh_left carry the amount/direction)
	is_shift:           bool,
}

// Lift operation for instructions whose RzAnalysis op type does not determine their RzIL
// semantics. For example neg maps to RZ_ANALYSIS_OP_TYPE_SUB (there is no dedicated NEG op
// type), so the lifter cannot tell it apart from a real sub by the op type alone; the decode
// table sets this field to select the lift explicitly. C55_LOP_NONE (the default) means the
// lifter dispatches on the op type as usual.
C55_Lift_Op :: enum c.int {
	None,
	Neg, // dst = -src
	Max, // dst = (src > dst) ? src : dst
	Min, // dst = (src < dst) ? src : dst
	Abs, // dst = (src < 0) ? -src : src
	Mac, // dst += product (multiply-accumulate, on the MUL path)
	Mas, // dst -= product (multiply-subtract, on the MUL path)
	Firsadd, // FIR symmetric: ACy += ACx.h*Cmem :: ACx = (Xmem<<16)+(Ymem<<16)
	Firssub, // FIR antisymmetric: ACy += ACx.h*Cmem :: ACx = (Xmem<<16)-(Ymem<<16)
	Sqdst, // square distance: ACy += ACx.h*ACx.h :: ACx = (Xmem<<16)-(Ymem<<16)
	Abdst, // absolute distance: ACy += |ACx.h| :: ACx = (Xmem<<16)-(Ymem<<16)
	Lms, // least mean square: ACy += Xmem*Ymem :: ACx = round(ACx + (Xmem<<16))
	Round, // dst = round(src) -- (src + 0x8000) with the low word cleared
	Sat, // dst = saturate(src) to the 32-bit signed range
	Addv, // dst = dst + |src(32-16)| (addition with absolute value)
	Sftl, // dst = sftl(src, Tx): logical shift, right by -Tx when Tx<0 else left by Tx
	Sfts, // dst = sfts(src, Tx): arithmetic right shift (sign-fill) / logical left
	Andshl, // dst = dst & (src << #SHIFTW)
	Orshl, // dst = dst | (src << #SHIFTW)
	Xorshl, // dst = dst ^ (src << #SHIFTW)
	Addshl, // dst = dst + (src << #SHIFTW)
	Subshl, // dst = dst - (src << #SHIFTW)
	Movshl, // dst = (src << #SHIFTW): load a shifted immediate (mov #k16 << #sh)
	Andmem, // ACy = ACx & sx(Smem)
	Ormem, // ACy = ACx | sx(Smem)
	Xormem, // ACy = ACx ^ sx(Smem)
	// STx = STx & ~(1 << #k4): clear a status-register bit (bclr); also the register bit ops with
	// an is_bit operand
	Bitclr,
	Bitset, // STx = STx | (1 << #k4): set a status-register bit (bset)
	Bitnot, // dst = dst ^ (1 << k): toggle a register bit (bnot)
	// st0_55 = ite(0, st0_55 | (1<<bit), st0_55 & ~(1<<bit)): clear an st0_55 named bit
	Stbitclr,
	// st0_55 = ite(1, st0_55 | (1<<bit), st0_55 & ~(1<<bit)): set an st0_55 named bit
	Stbitset,
	Amov, // dst = zero-extend(#k16): load a 16-bit constant/address (amov)
	Cmp, // TCz = (SRC <relop> DST): register compare writing a status TC bit
	Cmpand, // TCz = (SRC <relop> DST) && TCx
	Cmpor, // TCz = (SRC <relop> DST) || TCx
	Areg_Mov, // dst = cast(dst, src): register move with width conversion (amov ACx,ACy)
	Areg_Sub, // dst = dst - cast(dst, src): register address subtract (asub ACx,ACy)
	Areg_Add, // dst = dst + cast(dst, src): register/immediate address add (aadd #k,reg)
	Areg_And, // dst = dst & cast(dst, src): A-unit register and (and src, dst)
	Areg_Or, // dst = dst | cast(dst, src): A-unit register or (or src, dst)
	Areg_Xor, // dst = dst ^ cast(dst, src): A-unit register xor (xor src, dst)
	Nop, // no data effect: lift to nop (repeat/loop control etc.)
	// storew(Ymem, loadw(Xmem)): dual-memory move (Xmem=src, Ymem=dst); dbl operands move a 32-bit
	// word
	Movmem,
	Dualadd, // ACx = sx(Xmem) + sx(Ymem): dual-memory add into an accumulator
	Dualsub, // ACx = sx(Xmem) - sx(Ymem): dual-memory subtract into an accumulator
	Opaque, // decode + analyse only; data effect not modelled (no IL)
	Rol, // ACy = rotate-left(ACx) by one through a status bit (carry/tc2)
	Ror, // ACy = rotate-right(ACx) by one through a status bit (carry/tc2)
	Mpyk, // ACy = #k * ACx: multiply accumulator low word by a signed constant (mpyk/mpykr)
	// ACy = ACx + #k * Tx: multiply-accumulate a signed constant by a Tx coefficient (mack/mackr)
	Mack,
	Addk, // dst = ACx + zero-extend(#k16): immediate add (opcode 0x7b)
	Subk, // dst = ACx - zero-extend(#k16): immediate subtract (opcode 0x7c)
	Andk, // dst = ACx & zero-extend(#k16): immediate and (opcode 0x7d)
	Ork, // dst = ACx | zero-extend(#k16): immediate or (opcode 0x7e)
	Xork, // dst = ACx ^ zero-extend(#k16): immediate xor (opcode 0x7f)
	// CSR = CSR + src: single-repeat-counter add (rptadd CSR, src). The repeat loop itself (the
	// next instruction running CSR+1 times) is a control-flow effect that one-instruction RzIL
	// cannot express; only the named CSR write is modelled.
	Rptadd,
	// CSR = CSR - src: single-repeat-counter subtract (rptsub CSR, src). As with RPTADD, only the
	// CSR write is modelled, not the repeat loop.
	Rptsub,
}

// A fully decoded instruction: the single hand-off from decode to the consumers.
C55_Instruction :: struct {
	// producing family member
	arch:          C55_Architecture,
	// arch-local instruction id (TMS320C5{4,5}_INS_*); opaque to shared code
	id:            u16,
	// explicit lift op (C55_LOP_NONE => dispatch on the op type)
	lop:           C55_Lift_Op,
	// instruction length in bytes
	size:          u8,
	// operands, in assembly order
	ops:           [C55_MAX_OPERANDS]C55_Operand,
	// number of valid entries in ops
	n_ops:         u8,
	// rounding variant (r)
	round:         bool,
	// fractional-mode variant (f), rendered before the 'r' suffix (mpyk -> mpykf -> mpykfr)
	fract:         bool,
	// M40 / 40-bit mode (40)
	m40:           bool,
	// saturating variant ((saturate / sat)
	saturate:      bool,
	// memory-MAC side-load: also load Smem into T3 ([T3 = ]Smem)
	side_load:     bool,
	// squaring multiply: the (memory) multiplicand is multiplied by itself
	square:        bool,
	// has a "||" parallel companion slot
	parallel:      bool,
	// "::" paired form (dual MAC: two parallel sub-ops sharing Cmem)
	dual:          bool,
	// dual: lift op of the second sub-MAC (sub1 uses lop)
	lop2:          C55_Lift_Op,
	// dual: sub1 is an "amar" address-modify (no product)
	amar1:         bool,
	// dual: sub1 accumulates with the accumulator shifted right 16 (">> #16")
	shift1:        bool,
	// dual: sub2 accumulates with the accumulator shifted right 16 (">> #16")
	shift2:        bool,
	// single MAC: the accumulator term is shifted right 16 before the product (macm ... ACx >>
	// #16)
	shift16:       bool,
	// MAC :: parallel load: a Tx-coefficient MAC (ops[0..2]) with a parallel "mov Ymem << #16,
	// ACy" (ops[3..4])
	mac_mov:       bool,
	// "mant ACa, ACb :: nexp ACa, ACc": ops [0]=ACa [1]=ACb [2]=ACc, ACa shared by both halves
	mant_nexp:     bool,
	// C55x 0x87 parallel dual-MAC store: "MN Xmem, Tx, ACy :: mov hi(ACx << t2), Ymem" and the
	// add/sub/mov << #16 variants
	mac_store:     bool,
	// max/min-diff form: ops [0..3]=ACc,ACd,ACa,ACb [4]=trn; the trn is wrapped in pair() (the
	// non-d variants)
	diff_pair:     bool,
	// max/min/dmax/dmin-diff "ACc, ACd, ACa, ACb, [pair(]trn[)]" rendering
	diff_form:     bool,
	// whole-operation unsigned (mnemonic 'u' suffix, e.g. mpymu): operands multiplied unsigned, no
	// per-operand uns() wrapper rendered
	uns_all:       bool,
	// register-pair stack op (popboth / pshboth): pushed/popped as a pair, left unlifted by the
	// shared push/pop lifter
	both:          bool,
	// xccpart conditional-execute guard: in a "||" parallel pair the *other* sub-instruction
	// executes only when this one's condition holds
	xcc_guard:     bool,
	// swap4: exchange four consecutive register pairs (the XCHG lifter emits four XOR-swaps)
	quad:          bool,
	// branch_target is valid
	has_branch:    bool,
	// absolute target for B/BC/CALL/RPTB/... (precomputed)
	branch_target: u64,
	// net SP change for psh/pop/aadd sp / frame ops
	stack_delta:   i32,
	// carried a conditional-execution prefix (C55x+ 0x2e/0x2f if(!TC1)/if(TC1)); rendered/lifted
	// transparently, as the legacy decoder does
	cond_exec:     bool,
	// a "||" parallel pair of two independent sub-instructions (C55x+ 0x3N prefix): the two
	// sub-instructions are re-decoded on demand from par_bytes
	parallel_pair: bool,
	// raw instruction bytes (parallel pair only), so the two sub-instructions can be re-decoded by
	// the format / lift / analysis consumers
	par_bytes:     [16]u8,
	// byte offset of the first sub-instruction within par_bytes
	par_off1:      u8,
	// byte offset of the second sub-instruction within par_bytes
	par_off2:      u8,
	// render / sequence the second sub-instruction before the first (the legacy hash 0xF0/0xF1
	// ordering)
	par_swap:      bool,
}

// One operand slot in a C55_Instruction_Definition, mapping bits to an extractor.
C55_Operand_Definition :: struct {
	// bitfield start (LSB index within the packed instruction word)
	lo:    u8,
	// bitfield width
	width: u8,
	fn:    C55_Extract,
	// class selector / scale / width hint passed to fn
	param: u8,
}

// One row of a per-arch instruction table (data only; the engine is shared).
C55_Instruction_Definition :: struct {
	// opcode discriminator mask over the leading byte(s)
	mask:        u32,
	// required value under mask
	match:       u32,
	// arch-local instruction id
	id:          u16,
	// explicit lift op copied to C55_Instruction.lop (0 => dispatch on op type)
	lop:         C55_Lift_Op,
	// fixed length in bytes, or 0 => C55ArchDesc::insn_len()
	len:         u8,
	// operand slots
	ops:         [C55_MAX_OPERANDS]C55_Operand_Definition,
	// variant-flag bit positions, packed as 5-bit (position+1, 0=absent) fields: rounding in bits
	// 0-4, side-load (T3=) in 5-9, M40 in 10-14, fractional (f) in 15-19
	mods:        u32,
	// sub-discriminator bit position (in the full packed bits, LSB-counted) + 1, or 0 if absent:
	// when that bit is set the decode uses alt_id / alt_lop instead of id / lop (for variants
	// whose selector lies beyond the 4-byte match head)
	alt_bit:     u8,
	// instruction id when alt_bit fires
	alt_id:      u16,
	// lift op when alt_bit fires
	alt_lop:     C55_Lift_Op,
	// suppress the parallel-bit derivation (bit 0 of the leading byte is an operand/opcode field
	// here, not the parallel marker)
	no_parallel: bool,
	// squaring multiply: the (memory) multiplicand is multiplied by itself (sqrm / sqam / sqsm)
	square:      bool,
	// dual "::" MAC: operands filled by C55ArchDesc::fill_dual, not the ops[] extractors
	dual:        bool,
	// dual: lift op of the second sub-MAC (sub1 uses lop)
	lop2:        C55_Lift_Op,
	// dual: sub1 is an "amar" address-modify (no product, no Cmem/dst)
	amar1:       bool,
	// dual: sub1 accumulates with the accumulator shifted right 16 (">> #16")
	shift1:      bool,
	// dual: sub2 accumulates with the accumulator shifted right 16 (">> #16")
	shift2:      bool,
	// single MAC: the accumulator term is shifted right 16 before the product (macm ... ACx >>
	// #16)
	shift16:     bool,
	// MAC :: parallel load form (macm/masm Xmem, Tx, ACx :: mov Ymem << #16, ACy)
	mac_mov:     bool,
	// "mant ACa, ACb :: nexp ACa, ACc" dual form (copied to C55_Instruction.mant_nexp)
	mant_nexp:   bool,
	// C55x 0x87 parallel dual-MAC store form (copied to C55_Instruction.mac_store)
	mac_store:   bool,
	// max/min-diff: the trn operand is wrapped in pair() (copied to C55_Instruction.diff_pair)
	diff_pair:   bool,
	// max/min/dmax/dmin-diff rendering (copied to C55_Instruction.diff_form)
	diff_form:   bool,
	// whole-operation unsigned (mpymu): 'u' mnemonic suffix; multiplicand operands carry uns
	uns_all:     bool,
	// memory-MAC side-load: also load Smem into T3 ([T3 = ]Smem), copied to
	// C55_Instruction.side_load
	side_load:   bool,
	// register-pair stack op (popboth / pshboth): copied to C55_Instruction.both; the shared
	// push/pop lifter leaves it unlifted
	both:        bool,
	// xccpart parallel-slot guard form (copied to C55_Instruction.xcc_guard)
	xcc_guard:   bool,
	// swap4: copied to C55_Instruction.quad; the XCHG lifter exchanges four consecutive register
	// pairs
	quad:        bool,
}

// Fills an operand from the bits of an instruction, whose first byte is the
// highest one of `bits`.
C55_Extract :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand)

// What the shared code needs to know about C2x, C5x, C54x, C55x and C55x+.
C55_Family :: struct {
	arch:                          C55_Architecture,
	cpu_name:                  cstring,
	// In C these are a pointer and a length, which is the layout of a slice. A constant can not
	// have the address of a variable, so that the tables in Odin are in c55_instructions().
	table:                        []C55_Instruction_Definition,
	insn_len:                  proc "c" (buf: [^]u8, len: c.int) -> u8,
	reg_info:                  proc "c" (cls: C55_Register_Class, num: u8, sub: C55_Sub_Register) -> ^C55_Register_Info,
	mnemonic:                  proc "c" (id: u16) -> cstring,
	op_type:                    proc "c" (id: u16) -> u32,
	lift:                          proc "c" (insn: ^C55_Instruction, pc: u64) -> ^il.Effect,
	mem:                            C55_Memory_Model,
	// The address for the modes that only this family has
	ea:                              proc "c" (family: ^C55_Family, operand: ^C55_Operand) -> ^il.Pure,
	// Fills both halves of a dual "::" instruction
	fill_dual:                proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Instruction_Definition, out: ^C55_Instruction) -> bool,
	// The code consists of little endian words of 16 bits (C54x).
	words_le:                  bool,
	// 0x2e and 0x2f in front of an instruction are a condition (C55x+).
	cond_exec_prefix:  bool,
	// 0x30 to 0x3f in front of two instructions make them a parallel pair (C55x+).
	parallel_prefix:    bool,
}

// Named register operands.
C28x_Register :: enum c.int {
	None,
	Acc, // 32-bit accumulator
	Ah, // accumulator high half
	Al, // accumulator low half
	P, // 32-bit product register
	Ph, // product high half
	Pl, // product low half
	Xt, // 32-bit multiplicand register
	T, // XT high half (multiplicand / shift count)
	Tl, // XT low half
	Xar0, // 32-bit auxiliary registers
	Xar1,
	Xar2,
	Xar3,
	Xar4,
	Xar5,
	Xar6,
	Xar7,
	Ar0, // low halves of XAR0-XAR7
	Ar1,
	Ar2,
	Ar3,
	Ar4,
	Ar5,
	Ar6,
	Ar7,
	Sp, // stack pointer
	Dp, // data page pointer
	Pc, // program counter
	Rpc, // return program counter
	St0, // status register 0
	St1, // status register 1
	Ier, // interrupt enable register
	Ifr, // interrupt flag register
	Dbgier, // debug interrupt enable register
	Ovc, // overflow counter (ST0 field)
	// VCU (SPRUHS1): eight result registers and two status/shift registers,
	// present on the F2806x and F2837x parts that carry the co-processor
	Vr0,
	Vr1,
	Vr2,
	Vr3,
	Vr4,
	Vr5,
	Vr6,
	Vr7,
	Vr8,
	Vt0,
	Vt1,
	Pm, // product shift mode (ST0 field)
	Arp, // auxiliary register pointer (ST1 field)
	Acc_P, // the ACC:P 64-bit pair
	Ar1_Ar0, // register pairs pushed/popped as one
	Ar3_Ar2,
	Ar5_Ar4,
	Ar1h_Ar0h,
	Dp_St1,
	T_St0, // Operand names that are not architectural registers: single status bits
	// that SETC/CLRC address by name, and the two interrupt sources INTR takes
	// as a name rather than a vector number.
	Amode,
	Objmode,
	M0m1map,
	Xf,
	Nmi,
	Emuint, // FPU32: result registers R0H-R7H, the status register and the repeat-block
	// register. R0H-R7H stay consecutive for a 3-bit field.
	R0h,
	R1h,
	R2h,
	R3h,
	R4h,
	R5h,
	R6h,
	R7h,
	Stf,
	Rb, // FPU64 splits each result register into RaH:RaL and names the 64-bit whole
	// Ra. The fast integer division works on fixed pairs of result registers.
	R0l,
	R1l,
	R2l,
	R3l,
	R4l,
	R5l,
	R6l,
	R7l,
	R0,
	R1,
	R2,
	R3,
	R4,
	R5,
	R6,
	R7,
	R1h_R0h,
	R2h_R4h,
	R3h_R5h, // VCU registers that only moves and CRC set-up name
	Vcrc,
	Vstatus,
	Vcrcpoly,
	Vcrcdsize,
	Vcrcpsize,
	Vcrcsize,
}

// loc16/loc32 addressing modes, AMODE = 0 (SPRU430F Table 5-1).
C28x_Address_Mode :: enum c.int {
	None,
	Dp, // @6bit: DP-relative direct
	Sp, // *-SP[6bit]: stack-relative
	Sp_Postinc, // *SP++
	Sp_Predec, // *--SP
	Xar_None, // *XARn with no modification
	Xar_Postinc, // *XARn++
	Xar_Postdec, // *XARn--
	Xar_Mod_Inc, // XARn++ -- NORM adjusts the register, it does not read through it
	Xar_Mod_Dec, // XARn--
	Xar_Predec, // *--XARn
	Xar_Ar0, // *+XARn[AR0]
	Xar_Ar1, // *+XARn[AR1]
	Xar_Imm, // *+XARn[3bit]
	Arp, // * (C2xLP indirect through ARP)
	Arp_Postinc, // *++
	Arp_Postdec, // *--
	Arp_Idx_Inc, // *0++
	Arp_Idx_Dec, // *0--
	Arp_Br_Inc, // *BR0++
	Arp_Br_Dec, // *BR0--
	Arp_Set, // *,ARPn
	Circ, // *AR6%++ circular
	Reg, // @reg: register-direct (see C28x_Operand::reg)
}

// Operand kind within a decoded instruction.
C28x_Operand_Kind :: enum c.int {
	None,
	Reg_Low, // low half of a VCU register, spelled VRnL
	Reg, // named register in C28x_Operand::reg
	Mem, // loc16/loc32 access (see C28x_Address_Mode)
	Imm, // immediate constant in C28x_Operand::imm
	Shift, // shift amount, rendered as "<< #n"
	Cond, // condition code in C28x_Operand::imm
	Pcrel, // branch target, absolute address in C28x_Operand::imm
	Pma, // program-memory address, absolute
	Pma_Ind, // program memory read as data, "*(pma)"
	Pma_Dp, // the same through the page pointer, "0:pma"
	Dma, // data-memory address, absolute
	Port, // I/O space port address, rendered as "*(PA)"
	Mode, // ST0/ST1 mode bit mask for SETC/CLRC
	Intr, // interrupt selector for INTR, rendered by name
	Fcond, // FPU condition code in C28x_Operand::imm
	Fflags, // MOVST0 flag mask in C28x_Operand::imm
	Fsetflg, // SETFLG/SAVE flag values, for the flags in C28x_Operand::mask
	Fzero, // the constant #0.0
	Par, // start of the parallel half; its C28x_Instruction_Id in C28x_Operand::imm
	Reg_High, // high half of a VCU register, spelled VRnH
	Vsmpair, // state-metric pair VSM(2n+1):VSM(2n), n in C28x_Operand::imm
	Vshl, // "<< #n" after the register it shifts, zero included
	Vshr, // ">> #n" after the register it shifts, zero included
	Immdec, // immediate written in decimal
	Immcolon, // decimal immediate joined to the one before it by ":"
}

// One decoded operand.
C28x_Operand :: struct {
	kind:      C28x_Operand_Kind,
	// register operand, or the register named by C28X_AM_REG
	reg:       C28x_Register,
	// immediate / offset / branch target / condition code
	imm:       i64,
	// the immediate was sign-extended from its field
	is_signed: bool,
	// 1 = the operand is the register's ".LSB", 2 = its ".MSB"
	byte_sel:  u8,
	// memory operands (kind == C28X_OP_MEM)
	// addressing mode
	mode:      C28x_Address_Mode,
	// XARn / ARPn selected by the mode
	arn:       u8,
	// 6-bit DP or SP offset, or the 3-bit XARn index
	off:       u8,
	// loc32 (32-bit) rather than loc16 (16-bit) access
	wide:      bool,
	// SETFLG/SAVE: the flags whose values imm holds
	mask:      u16,
}

// Instruction identifier, one per mnemonic.
C28x_Instruction_Id :: enum c.int {
	Invalid,
	A_Vclrovfi,
	A_Vclrovfr,
	Aborti,
	Abs,
	Absf32,
	Absf64,
	Absi32div32,
	Absi32div32u,
	Absi64div32,
	Absi64div32u,
	Absi64div64,
	Absi64div64u,
	Abstc,
	Add,
	Addb,
	Addcl,
	Addcu,
	Addf32,
	Addf64,
	Addl,
	Addu,
	Addul,
	Adrk,
	And,
	Andb,
	Asp,
	Asr,
	Asr64,
	Asrl,
	Atanpuf32,
	B,
	Banz,
	Bar,
	Bf,
	Clrc,
	Cmp,
	Cmp64,
	Cmpb,
	Cmpf32,
	Cmpf64,
	Cmpl,
	Cmpr,
	Cospuf32,
	Csb,
	Dec,
	Dint,
	Div2pif32,
	Divf32,
	Dmac,
	Dmov,
	Eallow,
	Edis,
	Eint,
	Einvf32,
	Einvf64,
	Eisqrtf32,
	Eisqrtf64,
	Enegi32div32,
	Enegi64div32,
	Enegi64div64,
	Estop0,
	Estop1,
	F32dtof64,
	F32tof64,
	F32toi16,
	F32toi16r,
	F32toi32,
	F32toui16,
	F32toui16r,
	F32toui32,
	F64tof32,
	F64toi32,
	F64toi64,
	F64toui32,
	F64toui64,
	Ffc,
	Flip,
	Fracf32,
	Fracf64,
	I16tof32,
	I32tof32,
	I32tof64,
	I64tof64,
	Iack,
	Idle,
	Iexp2f32,
	Imacl,
	Impyal,
	Impyl,
	Impysl,
	Impyxul,
	In,
	Inc,
	Intr,
	Iret,
	Lb,
	Lc,
	Lcr,
	Log2f32,
	Loopnz,
	Loopz,
	Lpaddr,
	Lret,
	Lrete,
	Lretr,
	Lsl,
	Lsl64,
	Lsll,
	Lsr,
	Lsr64,
	Lsrl,
	Mac,
	Macf32,
	Macf64,
	Max,
	Maxcul,
	Maxf32,
	Maxf64,
	Maxl,
	Min,
	Mincul,
	Minf32,
	Minf64,
	Minl,
	Mnegi32div32,
	Mnegi64div32,
	Mnegi64div64,
	Mov,
	Mov16,
	Mov32,
	Mov64,
	Mova,
	Movad,
	Movb,
	Movd32,
	Movdd32,
	Movdl,
	Movh,
	Movix,
	Moviz,
	Movl,
	Movp,
	Movs,
	Movst0,
	Movu,
	Movw,
	Movx,
	Movxi,
	Movz,
	Mpy,
	Mpy2pif32,
	Mpya,
	Mpyb,
	Mpyf32,
	Mpyf64,
	Mpys,
	Mpyu,
	Mpyxu,
	Nasp,
	Neg,
	Neg64,
	Negf32,
	Negf64,
	Negi32div32,
	Negi64div32,
	Negi64div64,
	Negtc,
	Nop,
	Norm,
	Not,
	Or,
	Orb,
	Out,
	Pop,
	Postdivf64,
	Pread,
	Predivf64,
	Push,
	Pwrite,
	Qmacl,
	Qmpyal,
	Qmpyl,
	Qmpysl,
	Qmpyul,
	Qmpyxul,
	Quadf32,
	Restore,
	Rol,
	Ror,
	Rpt,
	Rptb,
	Sat,
	Sat64,
	Save,
	Sb,
	Sbbu,
	Sbf,
	Sbrk,
	Setc,
	Setflg,
	Sfr,
	Sinpuf32,
	Spm,
	Sqra,
	Sqrs,
	Sqrtf32,
	Sub,
	Subb,
	Subbl,
	Subc2ui64,
	Subc3f64,
	Subc4ui32,
	Subcu,
	Subcul,
	Subf32,
	Subf64,
	Subl,
	Subr,
	Subrl,
	Subu,
	Subul,
	Swapf,
	Sxtb,
	Tbit,
	Tclr,
	Test,
	Testtf,
	Trap,
	Tset,
	Ui16tof32,
	Ui32tof32,
	Ui32tof64,
	Ui64tof64,
	Uout,
	Vashl32,
	Vashr32,
	Vbitflip,
	Vcadd,
	Vccmac,
	Vccmpy,
	Vccon,
	Vcdadd16,
	Vcdsub16,
	Vcfft1,
	Vcfft10,
	Vcfft2,
	Vcfft3,
	Vcfft4,
	Vcfft5,
	Vcfft6,
	Vcfft7,
	Vcfft8,
	Vcfft9,
	Vcflip,
	Vclear,
	Vclearall,
	Vclrcpack,
	Vclrcrcmsgflip,
	Vclrdive,
	Vclropack,
	Vcmac,
	Vcmag,
	Vcmpy,
	Vcrc16p1h_1,
	Vcrc16p1l_1,
	Vcrc16p2h_1,
	Vcrc16p2l_1,
	Vcrc24h_1,
	Vcrc24l_1,
	Vcrc32h_1,
	Vcrc32l_1,
	Vcrc32p2h_1,
	Vcrc32p2l_1,
	Vcrc8h_1,
	Vcrc8l_1,
	Vcrcclr,
	Vcrch,
	Vcrcl,
	Vcshl16,
	Vcshr16,
	Vcsub,
	Vdec,
	Vgfacc,
	Vgfadd4,
	Vgfinit,
	Vgfmac4,
	Vgfmpy4,
	Vinc,
	Vitbm2,
	Vitbm3,
	Vitdhaddsub,
	Vitdhsubadd,
	Vitdladdsub,
	Vitdlsubadd,
	Vithsel,
	Vitlsel,
	Vitstage,
	Vlshl32,
	Vlshr32,
	Vmod32,
	Vmov16,
	Vmov32,
	Vmovd32,
	Vmovix,
	Vmovxi,
	Vmovzi,
	Vmpyadd,
	Vneg,
	Vnop,
	Vpack4,
	Vrevb,
	Vrndoff,
	Vrndon,
	Vsatoff,
	Vsaton,
	Vsetcpack,
	Vsetcrcmsgflip,
	Vsetcrcsize,
	Vsetk,
	Vsetopack,
	Vsetshl,
	Vsetshr,
	Vshlmb,
	Vsminit,
	Vswap32,
	Vswapcrc,
	Vtclear,
	Vtrace,
	Vxormov32,
	Xb,
	Xbanz,
	Xcall,
	Xmac,
	Xmacd,
	Xor,
	Xorb,
	Xpread,
	Xpwrite,
	Xret,
	Xretc,
	Zalr,
	Zap,
	Zapa,
	Zero,
	Zeroa,
}

// A fully decoded C28x instruction.
C28x_Instruction :: struct {
	// raw opcode, word0 in bits 31:16 and word1 in bits 15:0
	word:       u32,
	// instruction size in bytes (2 or 4)
	size:       u32,
	// which instruction this is; dispatch on this, not the mnemonic
	id:         C28x_Instruction_Id,
	// base mnemonic ("add", "movl", "sb", ...)
	mnemonic:   cstring,
	// analysis classification
	op_type:    c.int,
	ops:        [C28X_MAX_OPERANDS]C28x_Operand,
	// number of valid operands
	nops:       u8,
	// condition code when the row carries one, else C28X_COND_UNC
	cond:       u8,
	// the instruction may be prefixed by RPT
	repeatable: bool,
}

// Instruction id/opcode; c6x_ins_name() renders its mnemonic.
C6x_Instruction_Id :: enum c.int {
	Invalid, // not a recognised opcode
	Fphead,
	Abs,
	Abs2,
	Absdp,
	Abssp,
	Add,
	Add2,
	Add4,
	Addab,
	Addad,
	Addah,
	Addaw,
	Adddp,
	Addk,
	Addkpc,
	Addsp,
	Addsub,
	Addsub2,
	Addu,
	And,
	Andn,
	Avg2,
	Avgu4,
	B,
	Bdec,
	Bitc4,
	Bitr,
	Bnop,
	Bpos,
	Callp,
	Ccmatmpy,
	Ccmatmpyr1,
	Ccmpy32r1,
	Clr,
	Cmatmpy,
	Cmatmpyr1,
	Cmpeq,
	Cmpeq2,
	Cmpeq4,
	Cmpeqdp,
	Cmpeqsp,
	Cmpgt,
	Cmpgt2,
	Cmpgtdp,
	Cmpgtsp,
	Cmpgtu,
	Cmpgtu4,
	Cmplt,
	Cmpltdp,
	Cmpltsp,
	Cmpltu,
	Cmpy,
	Cmpy32r1,
	Cmpyr,
	Cmpyr1,
	Cmpysp,
	Crot270,
	Crot90,
	Dadd,
	Dadd2,
	Daddsp,
	Dapys2,
	Davg2,
	Davgnr2,
	Davgnru4,
	Davgu4,
	Dccmpy,
	Dccmpyr1,
	Dcmpeq2,
	Dcmpeq4,
	Dcmpgt2,
	Dcmpgtu4,
	Dcmpy,
	Dcmpyr1,
	Dcrot270,
	Dcrot90,
	Ddotp4,
	Ddotp4h,
	Ddotph2,
	Ddotph2r,
	Ddotpl2,
	Ddotpl2r,
	Ddotpsu4h,
	Deal,
	Dint,
	Dinthsp,
	Dinthspu,
	Dintsp,
	Dintspu,
	Dmax2,
	Dmaxu4,
	Dmin2,
	Dminu4,
	Dmpy2,
	Dmpysp,
	Dmpysu4,
	Dmpyu2,
	Dmpyu4,
	Dmv,
	Dmvd,
	Dotp2,
	Dotp4h,
	Dotpn2,
	Dotpnrsu2,
	Dotprsu2,
	Dotpsu4,
	Dotpsu4h,
	Dotpu4,
	Dpack2,
	Dpackh2,
	Dpackh4,
	Dpackhl2,
	Dpackl2,
	Dpackl4,
	Dpacklh2,
	Dpacklh4,
	Dpackx2,
	Dpint,
	Dpsp,
	Dptrunc,
	Dsadd,
	Dsadd2,
	Dshl,
	Dshl2,
	Dshr,
	Dshr2,
	Dshru,
	Dshru2,
	Dsmpy2,
	Dspacku4,
	Dspint,
	Dspinth,
	Dssub,
	Dssub2,
	Dsub,
	Dsub2,
	Dsubsp,
	Dxpnd2,
	Dxpnd4,
	Ext,
	Extu,
	Fadddp,
	Faddsp,
	Fmpydp,
	Fsubdp,
	Fsubsp,
	Gmpy,
	Gmpy4,
	Idle,
	Intdp,
	Intdpu,
	Intsp,
	Intspu,
	Land,
	Landn,
	Ldb,
	Ldbu,
	Lddw,
	Ldh,
	Ldhu,
	Ldndw,
	Ldnw,
	Ldw,
	Lmbd,
	Lor,
	Max2,
	Maxu4,
	Mfence,
	Min2,
	Minu4,
	Mpy,
	Mpy2,
	Mpy2ir,
	Mpy32,
	Mpy32su,
	Mpy32u,
	Mpy32us,
	Mpydp,
	Mpyh,
	Mpyhi,
	Mpyhir,
	Mpyhl,
	Mpyhlu,
	Mpyhslu,
	Mpyhsu,
	Mpyhu,
	Mpyhuls,
	Mpyhus,
	Mpyi,
	Mpyid,
	Mpylh,
	Mpylhu,
	Mpyli,
	Mpylir,
	Mpylshu,
	Mpyluhs,
	Mpysp,
	Mpysp2dp,
	Mpyspdp,
	Mpysu,
	Mpysu4,
	Mpyu,
	Mpyu2,
	Mpyu4,
	Mpyus,
	Mv,
	Mvc,
	Mvd,
	Mvk,
	Mvkh,
	Neg,
	Nop,
	Norm,
	Not,
	Or,
	Pack2,
	Packh2,
	Packh4,
	Packhl2,
	Packl4,
	Packlh2,
	Qmpy32,
	Qmpysp,
	Qsmpy32r1,
	Rcpdp,
	Rcpsp,
	Rint,
	Rotl,
	Rpack2,
	Rsqrdp,
	Rsqrsp,
	Sadd,
	Sadd2,
	Saddsub,
	Saddsub2,
	Saddu4,
	Saddus2,
	Sat,
	Set,
	Shfl,
	Shfl3,
	Shl,
	Shl2,
	Shlmb,
	Shr,
	Shr2,
	Shrmb,
	Shru,
	Shru2,
	Smpy,
	Smpy2,
	Smpy32,
	Smpyh,
	Smpyhl,
	Smpylh,
	Spack2,
	Spacku4,
	Spdp,
	Spint,
	Sploop,
	Sploopd,
	Sploopw,
	Spkernel,
	Spkernelr,
	Spmask,
	Spmaskr,
	Sptrunc,
	Sshl,
	Sshvl,
	Sshvr,
	Ssub,
	Ssub2,
	Stb,
	Stdw,
	Sth,
	Stndw,
	Stnw,
	Stw,
	Sub,
	Sub2,
	Sub4,
	Subab,
	Subabs4,
	Subah,
	Subaw,
	Subc,
	Subdp,
	Subsp,
	Subu,
	Swap4,
	Swe,
	Swenr,
	Unpkbu4,
	Unpkh2,
	Unpkhu2,
	Unpkhu4,
	Unpklu4,
	Xor,
	Xormpy,
	Xpnd2,
	Xpnd4,
	Zero,
	Last,
}

C6x_Generation :: enum c.int {
	C62x, // TMS320C62x (fixed-point base, 16+16 registers)
	C67x, // TMS320C67x/C67x+ (adds floating-point)
	C64x, // TMS320C64x/C64x+ (adds SIMD, 32+32 registers)
	C674x, // TMS320C674x (unified C64x+ and C67x+)
	C66x, // TMS320C66x (adds 4x SIMD / complex arithmetic)
}

// Register file an operand, unit or base register belongs to.
C6x_Side :: enum c.int {
	A, // A datapath (a0-a31, .x1 units)
	B, // B datapath (b0-b31, .x2 units)
}

// Functional unit an instruction issues on.
C6x_Unit :: enum c.int {
	None, // no unit (NOP, IDLE, loop buffer, emulation)
	L, // .L1 / .L2 (arithmetic, logical, compares)
	S, // .S1 / .S2 (shifts, branches, moves, field ops)
	M, // .M1 / .M2 (multiplies)
	D, // .D1 / .D2 (loads, stores, address arithmetic)
}

// Data-memory addressing modes for .D loads/stores (Table 3-11).
C6x_Address_Mode :: enum c.int {
	None,
	Neg_Cst, // *-R[ucst5]
	Pos_Cst, // *+R[ucst5]
	Neg_Reg, // *-R[offsetR]
	Pos_Reg, // *+R[offsetR]
	Predec_Cst, // *--R[ucst5]
	Preinc_Cst, // *++R[ucst5]
	Postdec_Cst, // *R--[ucst5]
	Postinc_Cst, // *R++[ucst5]
	Predec_Reg, // *--R[offsetR]
	Preinc_Reg, // *++R[offsetR]
	Postdec_Reg, // *R--[offsetR]
	Postinc_Reg, // *R++[offsetR]
	Base_Long, // *+B14/B15[ucst15] long-immediate offset
}

// Operand kind within a decoded instruction.
C6x_Operand_Kind :: enum c.int {
	None,
	Reg, // general-purpose register (side + num)
	Regpair, // register pair reg+1:reg (odd:even), 64-bit
	Regquad, // register quad reg+3:reg+2:reg+1:reg (C66x 128-bit ops)
	Imm, // immediate constant (signed value in the imm member)
	Ctrlreg, // control register named by the ctrl member (MVC)
	Mem, // *baseR addressing (see C6x_Address_Mode)
	Pcrel, // PC-relative branch target (absolute address in imm)
	Unitmask, // SPMASK unit list, one bit per functional unit
}

// Register operand: a single register, or the low member of a pair or quad.
C6x_Register_Operand :: struct {
	// register file the operand reads or writes
	side: C6x_Side,
	// register number
	num:  u8,
	// the field named a register a pair cannot start at
	odd:  bool,
}

// Immediate operand: a constant, a displacement, or a resolved branch target.
C6x_Immediate_Operand :: struct {
	value:   i64,
	// render as a count in decimal rather than a value in hex
	decimal: bool,
}

// Memory operand: *baseR addressing on the .D unit.
C6x_Memory_Operand :: struct {
	mode:      C6x_Address_Mode,
	// base register number
	base:      u8,
	// register file of the base register
	base_side: C6x_Side,
	// register offset number (register-offset modes)
	off_reg:   u8,
	// constant offset (ucst5 / ucst15), unscaled
	off_cst:   u32,
	// offset is scaled by the access size (bracket syntax)
	scaled:    bool,
}

// One decoded operand; the kind selects which union member is valid.
C6x_Operand :: struct {
	kind: C6x_Operand_Kind,
	v:    struct #raw_union {
		// C6X_OP_REG, C6X_OP_REGPAIR, C6X_OP_REGQUAD
		reg:   C6x_Register_Operand,
		// C6X_OP_IMM, C6X_OP_PCREL
		imm:   C6x_Immediate_Operand,
		// C6X_OP_MEM
		mem:   C6x_Memory_Operand,
		// C6X_OP_CTRLREG: control-register name
		ctrl:  cstring,
		// C6X_OP_UNITMASK: functional-unit bitmap
		units: u8,
	},
}

// A fully decoded C6000 instruction.
C6x_Instruction :: struct {
	// raw 32-bit opcode (little-endian host value)
	word:           u32,
	// C6X_WORD_SIZE, or C6X_COMPACT_SIZE in a compact packet
	size:           u32,
	// base mnemonic ("add", "ldw", "mpysp", ...)
	mnemonic:       cstring,
	// Instruction id/opcode.
	id:             C6x_Instruction_Id,
	// functional unit
	unit:           C6x_Unit,
	// datapath the unit belongs to
	unit_side:      C6x_Side,
	// src2 uses the register-file cross path (x bit)
	cross:          bool,
	// p-bit: the *following* instruction runs in parallel
	parallel:       bool,
	// this instruction continues the previous execute packet (renders "||")
	cont:           bool,
	// an SPMASK or SPMASKR before it in its execute packet masks its unit (renders "^")
	masked:         bool,
	// the operation is floating-point (selects the FPU family)
	is_fp:          bool,
	// predicate register code (bits 31:29); 0 = unconditional
	creg:           u8,
	// predicate sense (bit 28): 0 = nonzero, 1 = zero
	z:              bool,
	// analysis classification
	op_type:        c.int,
	ops:            [C6X_MAX_OPERANDS]C6x_Operand,
	// number of valid operands
	nops:           u8,
	// compact fetch-packet header word (renders as .fphead)
	is_header:      bool,
	// this slot sits in a packet that has a compact header
	compact_packet: bool,
	// a load in a fetch packet whose header protects loads: four NOP cycles follow it
	protected_load: bool,
}

C6x_Architecture :: struct {
	// which family member
	gen:      C6x_Generation,
	// registers per side (16 for C62x/C67x, 32 otherwise)
	num_regs: u8,
	// C6xFeature bitmap
	features: u32,
}

// One instruction slot of a fetch packet, before decoding.
C6x_Slot :: struct {
	// where the slot starts
	addr:     u64,
	// C6X_WORD_SIZE or C6X_COMPACT_SIZE
	size:     u8,
	// the raw opcode, 16 or 32 bits wide
	opcode:   u32,
	// runs in the same cycle as the following slot
	parallel: bool,
	// the compact fetch-packet header, not an instruction
	header:   bool,
}

// One execute packet: the instructions that issue in the same cycle.
C6x_Packet :: struct {
	// address of the first slot
	addr:  u64,
	// address of the execute packet after it
	next:  u64,
	slots: [C6X_FETCH_PACKET_SLOTS]C6x_Slot,
	n:     uint,
}
