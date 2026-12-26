// SPDX-FileCopyrightText: 2024 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2014 Ilya V. Matveychikov <i.matveychikov@milabs.ru>
// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The register profiles of the TMS320 families. The names are also those of the
// variables in the RzIL.
package rz_arch

import util "rz:util/odin"

// The accumulators have parts of 16 and 8 bits. The register classes put the general
// registers in front of the others.
@(private = "file")
C54X_PROFILE ::
	"=PC\tpc\n" +
	"=SP\tsp\n" +
	"=BP\tsp\n" +
	"=A0\tar0\n" +
	"=A1\tar1\n" +
	"=A2\tar2\n" +
	"=A3\tar3\n" +
	"=A4\tar4\n" +
	"=R0\ta\n" +
	"ctr a    .40 0  0 # Accumulator A\n" +
	"gpr al   .16 0  0 # A low word\n" +
	"gpr ah   .16 2  0 # A high word\n" +
	"gpr ag   .8  4  0 # A guard bits\n" +
	"ctr b    .40 5  0 # Accumulator B\n" +
	"gpr bl   .16 5  0 # B low word\n" +
	"gpr bh   .16 7  0 # B high word\n" +
	"gpr bg   .8  9  0 # B guard bits\n" +
	"gpr ar0  .16 10 0 # Auxiliary register 0\n" +
	"gpr ar1  .16 12 0 # Auxiliary register 1\n" +
	"gpr ar2  .16 14 0 # Auxiliary register 2\n" +
	"gpr ar3  .16 16 0 # Auxiliary register 3\n" +
	"gpr ar4  .16 18 0 # Auxiliary register 4\n" +
	"gpr ar5  .16 20 0 # Auxiliary register 5\n" +
	"gpr ar6  .16 22 0 # Auxiliary register 6\n" +
	"gpr ar7  .16 24 0 # Auxiliary register 7\n" +
	"ctr t    .16 26 0 # Temporary register\n" +
	"ctr trn  .16 28 0 # Transition register\n" +
	"ctr sp   .16 30 0 # Stack pointer\n" +
	"ctr dp   .16 32 0 # Data page pointer\n" +
	"ctr bk   .16 34 0 # Circular buffer size\n" +
	"ctr st0  .16 36 0 # Status register 0\n" +
	"ctr st1  .16 38 0 # Status register 1\n" +
	"ctr pmst .16 40 0 # Processor mode status\n" +
	"ctr brc  .16 42 0 # Block-repeat counter\n" +
	"ctr rsa  .16 44 0 # Block-repeat start address\n" +
	"ctr rea  .16 46 0 # Block-repeat end address\n" +
	"ctr imr  .16 48 0 # Interrupt mask register\n" +
	"ctr ifr  .16 50 0 # Interrupt flag register\n" +
	"ctr xpc  .16 52 0 # Extended program counter\n" +
	"ctr pc   .24 54 0 # Program counter\n"

// ARP has three bits and DP nine. SP is the pointer of the internal stack, which the
// IL has in memory, and the flags are bits of ST0 and ST1 on the hardware.
@(private = "file")
C2X_PROFILE ::
	"=PC\tpc\n" +
	"=SP\tsp\n" +
	"=BP\tsp\n" +
	"=A0\tar0\n" +
	"=A1\tar1\n" +
	"=A2\tar2\n" +
	"=A3\tar3\n" +
	"=R0\tacc\n" +
	"ctr acc  .32 0  0\n" + // Accumulator
	"gpr accl .16 0  0\n" + // Accumulator low word
	"gpr acch .16 2  0\n" + // Accumulator high word
	"ctr t    .16 4  0\n" + // Temporary register
	"ctr p    .32 6  0\n" + // Product register
	"gpr pl   .16 6  0\n" + // Product low word
	"gpr ph   .16 8  0\n" + // Product high word
	"gpr ar0  .16 10 0\n" + // Auxiliary register 0
	"gpr ar1  .16 12 0\n" + // Auxiliary register 1
	"gpr ar2  .16 14 0\n" + // Auxiliary register 2
	"gpr ar3  .16 16 0\n" + // Auxiliary register 3
	"gpr ar4  .16 18 0\n" + // Auxiliary register 4
	"gpr ar5  .16 20 0\n" + // Auxiliary register 5
	"gpr ar6  .16 22 0\n" + // Auxiliary register 6
	"gpr ar7  .16 24 0\n" + // Auxiliary register 7
	"ctr arp  .16 26 0\n" + // Auxiliary register pointer
	"ctr dp   .16 28 0\n" + // Data page pointer
	"ctr st0  .16 30 0\n" + // Status register 0
	"ctr st1  .16 32 0\n" + // Status register 1
	"ctr sp   .16 34 0\n" + // Stack pointer (synthetic)
	"ctr pc   .16 36 0\n" + // Program counter
	// status/mode bits modelled individually for the IL lifter (they
	// also live inside ST0/ST1 on real silicon; ST0/ST1 are composed
	// from / decomposed to these by SST/SST1/LST/LST1)
	"flg c    .1 38.0 0\n" + // Carry
	"flg ov   .1 39.0 0\n" + // Overflow (sticky until tested)
	"flg tc   .1 40.0 0\n" + // Test/control bit
	"gpr ovm  .1 41.0 0\n" + // Overflow saturation mode
	"gpr sxm  .1 42.0 0\n" + // Sign-extension mode
	"gpr pm   .2 43.0 0\n" + // Product shift mode
	"gpr arb  .16 44 0\n" + // Auxiliary register pointer backup
	"gpr rptc .16 46 0\n" // Repeat counter

// The registers of the C2x, the buffer of the accumulator, and the registers for
// circular buffers, repeated blocks and moves of blocks.
@(private = "file")
C5X_PROFILE ::
	"=PC\tpc\n" +
	"=SP\tsp\n" +
	"=BP\tsp\n" +
	"=A0\tar0\n" +
	"=A1\tar1\n" +
	"=A2\tar2\n" +
	"=A3\tar3\n" +
	"=R0\tacc\n" +
	"ctr acc   .32 0  0\n" + // Accumulator
	"gpr accl  .16 0  0\n" + // Accumulator low word
	"gpr acch  .16 2  0\n" + // Accumulator high word
	"ctr accb  .32 4  0\n" + // Accumulator buffer
	"ctr t     .16 8  0\n" + // Temporary/multiplicand register (TREG0)
	"ctr treg1 .16 10 0\n" + // TREG1 (dynamic shift count)
	"ctr treg2 .16 12 0\n" + // TREG2 (dynamic bit position)
	"ctr p     .32 14 0\n" + // Product register
	"gpr pl    .16 14 0\n" + // Product low word
	"gpr ph    .16 16 0\n" + // Product high word
	"gpr ar0   .16 18 0\n" + // Auxiliary register 0
	"gpr ar1   .16 20 0\n" + // Auxiliary register 1
	"gpr ar2   .16 22 0\n" + // Auxiliary register 2
	"gpr ar3   .16 24 0\n" + // Auxiliary register 3
	"gpr ar4   .16 26 0\n" + // Auxiliary register 4
	"gpr ar5   .16 28 0\n" + // Auxiliary register 5
	"gpr ar6   .16 30 0\n" + // Auxiliary register 6
	"gpr ar7   .16 32 0\n" + // Auxiliary register 7
	"ctr arp   .16 34 0\n" + // Auxiliary register pointer
	"ctr dp    .16 36 0\n" + // Data page pointer
	"ctr st0   .16 38 0\n" + // Status register 0
	"ctr st1   .16 40 0\n" + // Status register 1
	"ctr pmst  .16 42 0\n" + // Processor mode status register
	"ctr indx  .16 44 0\n" + // Index register
	"ctr arcr  .16 46 0\n" + // Auxiliary register compare register
	"ctr cbsr1 .16 48 0\n" + // Circular buffer 1 start address
	"ctr cber1 .16 50 0\n" + // Circular buffer 1 end address
	"ctr cbsr2 .16 52 0\n" + // Circular buffer 2 start address
	"ctr cber2 .16 54 0\n" + // Circular buffer 2 end address
	"ctr brcr  .16 56 0\n" + // Block repeat counter register
	"ctr pasr  .16 58 0\n" + // Block repeat program address start
	"ctr paer  .16 60 0\n" + // Block repeat program address end
	"ctr bmar  .16 62 0\n" + // Block move address register
	"ctr dbmr  .16 64 0\n" + // Dynamic bit manipulation register
	"ctr greg  .16 66 0\n" + // Global memory allocation register
	"ctr sp    .16 68 0\n" + // Stack pointer (synthetic)
	"ctr pc    .16 70 0\n" + // Program counter
	// status/mode bits modelled individually for the shared C2x-core
	// lifter (they also live inside ST0/ST1 on silicon)
	"flg c     .1 72.0 0\n" + // Carry
	"flg ov    .1 73.0 0\n" + // Overflow (sticky until tested)
	"flg tc    .1 74.0 0\n" + // Test/control bit
	"gpr ovm   .1 75.0 0\n" + // Overflow saturation mode
	"gpr sxm   .1 76.0 0\n" + // Sign-extension mode
	"gpr pm    .2 77.0 0\n" + // Product shift mode
	"gpr arb   .16 78 0\n" + // Auxiliary register pointer backup
	"gpr rptc  .16 80 0\n" // Repeat counter

// The arguments are the ones which SPRU514 (table 7-2 and section 7.3.1) has besides
// those in memory. A program address has 22 bits.
@(private = "file")
C28X_PROFILE ::
	"=PC\tpc\n" +
	"=SP\tsp\n" +
	"=BP\tsp\n" +
	// SPRU514AA Table 7-2 and section 7.3.1: remaining 16-bit arguments
	// go in AL, AH, XAR4, XAR5, and pointer arguments in XAR4 and XAR5
	"=A0\tal\n" +
	"=A1\tah\n" +
	"=A2\txar4\n" +
	"=A3\txar5\n" +
	"=R0\tacc\n" +
	"ctr acc    .32 0  0\n" + // Accumulator
	"gpr al     .16 0  0\n" + // Accumulator low half
	"gpr ah     .16 2  0\n" + // Accumulator high half
	"ctr p      .32 4  0\n" + // Product register
	"gpr pl     .16 4  0\n" + // Product low half
	"gpr ph     .16 6  0\n" + // Product high half
	"ctr xt     .32 8  0\n" + // Multiplicand register
	"gpr tl     .16 8  0\n" + // XT low half
	"gpr t      .16 10 0\n" + // XT high half (shift count)
	"gpr xar0   .32 12 0\n" + // Auxiliary register 0
	"gpr ar0    .16 12 0\n" +
	"gpr xar1   .32 16 0\n" + // Auxiliary register 1
	"gpr ar1    .16 16 0\n" +
	"gpr xar2   .32 20 0\n" + // Auxiliary register 2
	"gpr ar2    .16 20 0\n" +
	"gpr xar3   .32 24 0\n" + // Auxiliary register 3
	"gpr ar3    .16 24 0\n" +
	"gpr xar4   .32 28 0\n" + // Auxiliary register 4
	"gpr ar4    .16 28 0\n" +
	"gpr xar5   .32 32 0\n" + // Auxiliary register 5
	"gpr ar5    .16 32 0\n" +
	"gpr xar6   .32 36 0\n" + // Auxiliary register 6
	"gpr ar6    .16 36 0\n" +
	"gpr xar7   .32 40 0\n" + // Auxiliary register 7
	"gpr ar7    .16 40 0\n" +
	"ctr sp     .16 44 0\n" + // Stack pointer
	"ctr dp     .16 46 0\n" + // Data page pointer
	"ctr st0    .16 48 0\n" + // Status register 0
	"ctr st1    .16 50 0\n" + // Status register 1
	"ctr ier    .16 52 0\n" + // Interrupt enable register
	"ctr ifr    .16 54 0\n" + // Interrupt flag register
	"ctr dbgier .16 56 0\n" + // Debug interrupt enable register
	"ctr rpc    .32 58 0\n" + // Return program counter
	"ctr pc     .32 62 0\n" + // Program counter (22-bit on silicon)
	// ST0/ST1 bits modelled individually so the analysis layer and a
	// future lifter can address them by name
	"flg n      .1 66.0 0\n" + // Negative
	"flg z      .1 67.0 0\n" + // Zero
	"flg c      .1 68.0 0\n" + // Carry
	"flg v      .1 69.0 0\n" + // Overflow
	"flg tc     .1 70.0 0\n" + // Test/control
	"gpr ovm    .1 71.0 0\n" + // Overflow mode
	"gpr sxm    .1 72.0 0\n" + // Sign-extension mode
	"gpr intm   .1 73.0 0\n" + // Interrupt mask
	"gpr dbgm   .1 74.0 0\n" + // Debug mask
	"gpr page0  .1 75.0 0\n" + // Direct/stack addressing select
	"gpr vmap   .1 76.0 0\n" + // Vector map
	"gpr amode  .1 77.0 0\n" + // Addressing mode select
	"gpr objmode .1 78.0 0\n" + // Object compatibility mode
	"gpr m0m1map .1 79.0 0\n" + // M0/M1 map
	"gpr xf     .1 80.0 0\n" + // XF external flag
	"gpr spa    .1 81.0 0\n" + // Stack-pointer alignment record
	"gpr pm     .3 82.0 0\n" + // Product shift mode
	"gpr ovc    .6 83.0 0\n" // Overflow counter

// The registers of the unit for complex math, CRC and the Viterbi algorithm (VCU)
@(private = "file")
C28X_VCU_REGISTERS ::
	"gpr vr0    .32 88 0\n" + // VCU result register 0
	"gpr vr1    .32 92 0\n" + // VCU result register 1
	"gpr vr2    .32 96 0\n" + // VCU result register 2
	"gpr vr3    .32 100 0\n" + // VCU result register 3
	"gpr vr4    .32 104 0\n" + // VCU result register 4
	"gpr vr5    .32 108 0\n" + // VCU result register 5
	"gpr vr6    .32 112 0\n" + // VCU result register 6
	"gpr vr7    .32 116 0\n" + // VCU result register 7
	"gpr vr8    .32 120 0\n" + // VCU result register 8
	"gpr vt0    .32 124 0\n" + // VCU shift/status
	"gpr vt1    .32 128 0\n" +
	"gpr vstatus .32 280 0\n" + // VCU status and configuration
	"gpr vcrc   .32 284 0\n" + // CRC result
	"gpr vcrcpoly .32 288 0\n" + // CRC polynomial (VCU-II)
	"gpr vcrcsize .32 292 0\n" // CRC polynomial and data sizes (VCU-II)

// The state metrics of the Viterbi algorithm
@(private = "file")
C28X_STATE_METRICS ::
	"gpr vsm0   .16 296 0\n" + // Viterbi state metric (VCU-II)
	"gpr vsm1   .16 298 0\n" +
	"gpr vsm2   .16 300 0\n" +
	"gpr vsm3   .16 302 0\n" +
	"gpr vsm4   .16 304 0\n" +
	"gpr vsm5   .16 306 0\n" +
	"gpr vsm6   .16 308 0\n" +
	"gpr vsm7   .16 310 0\n" +
	"gpr vsm8   .16 312 0\n" +
	"gpr vsm9   .16 314 0\n" +
	"gpr vsm10  .16 316 0\n" +
	"gpr vsm11  .16 318 0\n" +
	"gpr vsm12  .16 320 0\n" +
	"gpr vsm13  .16 322 0\n" +
	"gpr vsm14  .16 324 0\n" +
	"gpr vsm15  .16 326 0\n" +
	"gpr vsm16  .16 328 0\n" +
	"gpr vsm17  .16 330 0\n" +
	"gpr vsm18  .16 332 0\n" +
	"gpr vsm19  .16 334 0\n" +
	"gpr vsm20  .16 336 0\n" +
	"gpr vsm21  .16 338 0\n" +
	"gpr vsm22  .16 340 0\n" +
	"gpr vsm23  .16 342 0\n" +
	"gpr vsm24  .16 344 0\n" +
	"gpr vsm25  .16 346 0\n" +
	"gpr vsm26  .16 348 0\n" +
	"gpr vsm27  .16 350 0\n" +
	"gpr vsm28  .16 352 0\n" +
	"gpr vsm29  .16 354 0\n" +
	"gpr vsm30  .16 356 0\n" +
	"gpr vsm31  .16 358 0\n" +
	"gpr vsm32  .16 360 0\n" +
	"gpr vsm33  .16 362 0\n" +
	"gpr vsm34  .16 364 0\n" +
	"gpr vsm35  .16 366 0\n" +
	"gpr vsm36  .16 368 0\n" +
	"gpr vsm37  .16 370 0\n" +
	"gpr vsm38  .16 372 0\n" +
	"gpr vsm39  .16 374 0\n" +
	"gpr vsm40  .16 376 0\n" +
	"gpr vsm41  .16 378 0\n" +
	"gpr vsm42  .16 380 0\n" +
	"gpr vsm43  .16 382 0\n" +
	"gpr vsm44  .16 384 0\n" +
	"gpr vsm45  .16 386 0\n" +
	"gpr vsm46  .16 388 0\n" +
	"gpr vsm47  .16 390 0\n" +
	"gpr vsm48  .16 392 0\n" +
	"gpr vsm49  .16 394 0\n" +
	"gpr vsm50  .16 396 0\n" +
	"gpr vsm51  .16 398 0\n" +
	"gpr vsm52  .16 400 0\n" +
	"gpr vsm53  .16 402 0\n" +
	"gpr vsm54  .16 404 0\n" +
	"gpr vsm55  .16 406 0\n" +
	"gpr vsm56  .16 408 0\n" +
	"gpr vsm57  .16 410 0\n" +
	"gpr vsm58  .16 412 0\n" +
	"gpr vsm59  .16 414 0\n" +
	"gpr vsm60  .16 416 0\n" +
	"gpr vsm61  .16 418 0\n" +
	"gpr vsm62  .16 420 0\n" +
	"gpr vsm63  .16 422 0\n"

// More state of the core, and the registers of the floating-point unit
@(private = "file")
C28X_FPU_REGISTERS ::
	"gpr arp    .3 84.0 0\n" + // Auxiliary register pointer
	"gpr rptc   .8 85.0 0\n" + // Repeat counter
	"gpr eallow .1 86.0 0\n" + // Protected-register write enable
	"gpr loop   .1 87.0 0\n" + // LOOPZ/LOOPNZ in progress
	"ctr dbgstat .16 132 0\n" + // Debug status, saved with IER on interrupts
	"gpr idlestat .1 134.0 0\n" + // IDLE in progress
	"fpu r0  .64 136 0\n" + // FPU register; RnH and RnL are its halves
	"fpu r0h .32 140 0\n" +
	"fpu r0l .32 136 0\n" +
	"fpu r1  .64 144 0\n" +
	"fpu r1h .32 148 0\n" +
	"fpu r1l .32 144 0\n" +
	"fpu r2  .64 152 0\n" +
	"fpu r2h .32 156 0\n" +
	"fpu r2l .32 152 0\n" +
	"fpu r3  .64 160 0\n" +
	"fpu r3h .32 164 0\n" +
	"fpu r3l .32 160 0\n" +
	"fpu r4  .64 168 0\n" +
	"fpu r4h .32 172 0\n" +
	"fpu r4l .32 168 0\n" +
	"fpu r5  .64 176 0\n" +
	"fpu r5h .32 180 0\n" +
	"fpu r5l .32 176 0\n" +
	"fpu r6  .64 184 0\n" +
	"fpu r6h .32 188 0\n" +
	"fpu r6l .32 184 0\n" +
	"fpu r7  .64 192 0\n" +
	"fpu r7h .32 196 0\n" +
	"fpu r7l .32 192 0\n" +
	"gpr lvf   .1 200.0 0\n" + // Latched overflow
	"gpr luf   .1 200.1 0\n" + // Latched underflow
	"gpr nf    .1 200.2 0\n" + // Negative float
	"gpr zf    .1 200.3 0\n" + // Zero float
	"gpr ni    .1 200.4 0\n" + // Negative integer
	"gpr zi    .1 200.5 0\n" + // Zero integer
	"gpr tf    .1 200.6 0\n" + // Test flag
	"gpr rnd32 .1 201.0 0\n" + // Round to nearest (else to zero), 32-bit
	"gpr rnd64 .1 201.1 0\n" + // The same for 64-bit
	"gpr shdws .1 201.2 0\n" + // Shadow registers hold SAVE state
	"gpr rb    .32 204 0\n" + // Repeat block
	"fpu r0s  .64 208 0\n" + // SAVE/RESTORE shadow of Rn
	"fpu r1s  .64 216 0\n" +
	"fpu r2s  .64 224 0\n" +
	"fpu r3s  .64 232 0\n" +
	"fpu r4s  .64 240 0\n" +
	"fpu r5s  .64 248 0\n" +
	"fpu r6s  .64 256 0\n" +
	"fpu r7s  .64 264 0\n" +
	"ctr stfs  .32 272 0\n" // SAVE/RESTORE shadow of STF

// The C55x, and the part of the C55x+ that both have.
@(private = "file")
C55X_PROFILE ::
	"=PC\tpc\n" +
	"=A0\tar0\n" +
	"=A1\tar1\n" +
	"=A2\tar2\n" +
	"=A3\tar3\n" +
	"=A4\tar4\n" +
	"=R0\tar0\n" +
	"ctr ac0    .40 496 0 # Accumulator 0\n" +
	"ctr ac1    .40 501 0 # Accumulator 1\n" +
	"ctr ac2    .40 506 0 # Accumulator 2\n" +
	"ctr ac3    .40 511 0 # Accumulator 3\n" +
	"gpr ar0    .16 516 0 # Auxiliary registers 0\n" +
	"gpr ar1    .16 518 0 # Auxiliary registers 1\n" +
	"gpr ar2    .16 520 0 # Auxiliary registers 2\n" +
	"gpr ar3    .16 522 0 # Auxiliary registers 3\n" +
	"gpr ar4    .16 524 0 # Auxiliary registers 4\n" +
	"gpr ar5    .16 526 0 # Auxiliary registers 5\n" +
	"gpr ar6    .16 528 0 # Auxiliary registers 6\n" +
	"gpr ar7    .16 530 0 # Auxiliary registers 7\n" +
	"gpr xar0   .23 532 0 # Extended auxiliary registers 0\n" +
	"gpr xar1   .23 535 0 # Extended auxiliary registers 1\n" +
	"gpr xar2   .23 538 0 # Extended auxiliary registers 2\n" +
	"gpr xar3   .23 541 0 # Extended auxiliary registers 3\n" +
	"gpr xar4   .23 544 0 # Extended auxiliary registers 4\n" +
	"gpr xar5   .23 547 0 # Extended auxiliary registers 5\n" +
	"gpr xar6   .23 550 0 # Extended auxiliary registers 6\n" +
	"gpr xar7   .23 553 0 # Extended auxiliary registers 7\n" +
	"ctr bk03   .16 556 0 # Circular buffer size registers\n" +
	"ctr bk47   .16 558 0 # Circular buffer size registers\n" +
	"ctr bkc    .16 560 0 # Circular buffer size registers\n" +
	"ctr brc0   .16 562 0 # Block-repeat counters 0\n" +
	"ctr brc1   .16 564 0 # Block-repeat counters 1\n" +
	"ctr brs1   .16 566 0 # BRC1 save register\n" +
	"ctr bsa01  .16 568 0 # Circular buffer start address registers\n" +
	"ctr bsa23  .16 570 0 # Circular buffer start address registers\n" +
	"ctr bsa45  .16 572 0 # Circular buffer start address registers\n" +
	"ctr bsa67  .16 574 0 # Circular buffer start address registers\n" +
	"ctr bsac   .16 576 0 # Circular buffer start address registers\n" +
	"ctr cdp    .16 578 0 # Coefficient data pointer (low part of XCDP)\n" +
	"ctr cdph   .7  580 0 # High part of XCDP\n" +
	"ctr cfct   .8  581 0 # Control-flow context register\n" +
	"ctr csr    .16 582 0 # Computed single-repeat register\n" +
	"ctr dbier0 .16 584 0 # Debug interrupt enable registers 0\n" +
	"ctr dbier1 .16 586 0 # Debug interrupt enable registers 1\n" +
	"ctr dp     .16 588 0 # Data page register (low part of XDP)\n" +
	"ctr dph    .7  590 0 # High part of XDP\n" +
	"ctr ier0   .16 591 0 # Interrupt enable registers 0\n" +
	"ctr ier1   .16 593 0 # Interrupt enable registers 1\n" +
	"ctr ifr0   .16 595 0 # Interrupt flag registers 0\n" +
	"ctr ifr1   .16 597 0 # Interrupt flag registers 1\n" +
	"ctr ivpd   .16 599 0 # Interrupt vector pointers\n" +
	"ctr ivph   .16 601 0 # Interrupt vector pointers\n" +
	"ctr pc     .24 603 0 # Program counter\n" +
	"ctr pdp    .9  606 0 # Peripheral data page register\n" +
	"ctr rea0   .24 608 0 # Block-repeat end address registers 0\n" +
	"ctr rea1   .24 611 0 # Block-repeat end address registers 1\n" +
	"ctr reta   .24 614 0 # Return address register\n" +
	"ctr rptc   .16 617 0 # Single-repeat counter\n" +
	"ctr rsa0   .24 619 0 # Block-repeat start address registers 0\n" +
	"ctr rsa1   .24 622 0 # Block-repeat start address registers 1\n" +
	"ctr sp     .16 625 0 # Data stack pointer (low part of XSP)\n" +
	"ctr sph    .7  627 0 # High part of XSP and XSSP\n" +
	"ctr ssp    .16 628 0 # System stack pointer (low part of XSSP)\n" +
	"ctr st0_55 .16 630 0 # Status registers 0\n" +
	"ctr st1_55 .16 632 0 # Status registers 1\n" +
	"ctr st2_55 .16 634 0 # Status registers 2\n" +
	"ctr st3_55 .16 636 0 # Status registers 3\n" +
	"ctr t0     .16 638 0 # Temporary register 0\n" +
	"ctr t1     .16 640 0 # Temporary register 1\n" +
	"ctr t2     .16 642 0 # Temporary register 2\n" +
	"ctr t3     .16 644 0 # Temporary register 3\n" +
	"ctr trn0   .16 646 0 # Transition registers 1\n" +
	"ctr trn1   .16 648 0 # Transition registers 1\n" +
	"ctr xcdp   .23 650 0 # Extended coefficient data pointer\n" +
	"ctr xdp    .23 653 0 # Extended data page register\n" +
	"ctr xsp    .23 656 0 # Extended data stack pointer\n" +
	"ctr xssp   .23 659 0 # Extended system stack pointer\n" +
	"ctr ac4    .40 664 0 # Accumulator 4\n" +
	"ctr ac5    .40 669 0 # Accumulator 5\n" +
	"ctr ac6    .40 674 0 # Accumulator 6\n" +
	"ctr ac7    .40 679 0 # Accumulator 7\n"

// The accumulators and auxiliary registers that only the C55x+ has.
@(private = "file")
C55XPLUS_REGISTERS ::
	"ctr ac8    .40 684 0 # Accumulator 8\n" +
	"ctr ac9    .40 689 0 # Accumulator 9\n" +
	"ctr ac10   .40 694 0 # Accumulator 10\n" +
	"ctr ac11   .40 699 0 # Accumulator 11\n" +
	"ctr ac12   .40 704 0 # Accumulator 12\n" +
	"ctr ac13   .40 709 0 # Accumulator 13\n" +
	"ctr ac14   .40 714 0 # Accumulator 14\n" +
	"ctr ac15   .40 719 0 # Accumulator 15\n" +
	"ctr ac16   .40 724 0 # Accumulator 16\n" +
	"ctr ac17   .40 729 0 # Accumulator 17\n" +
	"ctr ac18   .40 734 0 # Accumulator 18\n" +
	"ctr ac19   .40 739 0 # Accumulator 19\n" +
	"ctr ac20   .40 744 0 # Accumulator 20\n" +
	"ctr ac21   .40 749 0 # Accumulator 21\n" +
	"ctr ac22   .40 754 0 # Accumulator 22\n" +
	"ctr ac23   .40 759 0 # Accumulator 23\n" +
	"ctr ac24   .40 764 0 # Accumulator 24\n" +
	"ctr ac25   .40 769 0 # Accumulator 25\n" +
	"ctr ac26   .40 774 0 # Accumulator 26\n" +
	"ctr ac27   .40 779 0 # Accumulator 27\n" +
	"ctr ac28   .40 784 0 # Accumulator 28\n" +
	"ctr ac29   .40 789 0 # Accumulator 29\n" +
	"ctr ac30   .40 794 0 # Accumulator 30\n" +
	"ctr ac31   .40 799 0 # Accumulator 31\n" +
	"gpr ar8    .16 804 0 # Auxiliary register 8\n" +
	"gpr ar9    .16 806 0 # Auxiliary register 9\n" +
	"gpr ar10   .16 808 0 # Auxiliary register 10\n" +
	"gpr ar11   .16 810 0 # Auxiliary register 11\n" +
	"gpr ar12   .16 812 0 # Auxiliary register 12\n" +
	"gpr ar13   .16 814 0 # Auxiliary register 13\n" +
	"gpr ar14   .16 816 0 # Auxiliary register 14\n" +
	"gpr ar15   .16 818 0 # Auxiliary register 15\n" +
	"gpr xar8   .23 820 0 # Extended auxiliary register 8\n" +
	"gpr xar9   .23 823 0 # Extended auxiliary register 9\n" +
	"gpr xar10  .23 826 0 # Extended auxiliary register 10\n" +
	"gpr xar11  .23 829 0 # Extended auxiliary register 11\n" +
	"gpr xar12  .23 832 0 # Extended auxiliary register 12\n" +
	"gpr xar13  .23 835 0 # Extended auxiliary register 13\n" +
	"gpr xar14  .23 838 0 # Extended auxiliary register 14\n" +
	"gpr xar15  .23 841 0 # Extended auxiliary register 15\n"

@(private = "file")
Condition :: enum {
	All,
	Wide, // 32 registers on each side: not the C62x and the C67x
	Float, // with floating-point units
}

@(private = "file")
Profile_Part :: struct {
	condition: Condition,
	text:      cstring,
}

// The C6000 family
@(rodata, private = "file")
C6X_PROFILE := [?]Profile_Part {
	{
		.All,
		"=PC\tpce1\n" +
		"=SP\tb15\n" +
		"=BP\ta15\n" +
		"=SR\tcsr\n" +
		"=A0\ta4\n" +
		"=A1\tb4\n" +
		"=A2\ta6\n" +
		"=A3\tb6\n" +
		"=A4\ta8\n" +
		"=A5\tb8\n" +
		"=A6\ta10\n" +
		"=A7\tb10\n" +
		"=A8\ta12\n" +
		"=A9\tb12\n" +
		"=R0\ta4\n" +
		"gpr\ta0\t.32\t0 \t\t0\n" +
		"gpr\ta1\t.32\t4 \t\t0\n" +
		"gpr\ta2\t.32\t8 \t\t0\n" +
		"gpr\ta3\t.32\t12 \t\t0\n" +
		"gpr\ta4\t.32\t16 \t\t0\n" +
		"gpr\ta5\t.32\t20 \t\t0\n" +
		"gpr\ta6\t.32\t24 \t\t0\n" +
		"gpr\ta7\t.32\t28 \t\t0\n" +
		"gpr\ta8\t.32\t32 \t\t0\n" +
		"gpr\ta9\t.32\t36 \t\t0\n" +
		"gpr\ta10\t.32\t40 \t\t0\n" +
		"gpr\ta11\t.32\t44 \t\t0\n" +
		"gpr\ta12\t.32\t48 \t\t0\n" +
		"gpr\ta13\t.32\t52 \t\t0\n" +
		"gpr\ta14\t.32\t56 \t\t0\n" +
		"gpr\ta15\t.32\t60 \t\t0\n",
	},
	{
		.Wide,
		"gpr\ta16\t.32\t64 \t\t0\n" +
		"gpr\ta17\t.32\t68 \t\t0\n" +
		"gpr\ta18\t.32\t72 \t\t0\n" +
		"gpr\ta19\t.32\t76 \t\t0\n" +
		"gpr\ta20\t.32\t80 \t\t0\n" +
		"gpr\ta21\t.32\t84 \t\t0\n" +
		"gpr\ta22\t.32\t88 \t\t0\n" +
		"gpr\ta23\t.32\t92 \t\t0\n" +
		"gpr\ta24\t.32\t96 \t\t0\n" +
		"gpr\ta25\t.32\t100 \t0\n" +
		"gpr\ta26\t.32\t104 \t0\n" +
		"gpr\ta27\t.32\t108 \t0\n" +
		"gpr\ta28\t.32\t112 \t0\n" +
		"gpr\ta29\t.32\t116 \t0\n" +
		"gpr\ta30\t.32\t120 \t0\n" +
		"gpr\ta31\t.32\t124 \t0\n",
	},
	{
		.All,
		"gpr\tb0\t.32\t128 \t0\n" +
		"gpr\tb1\t.32\t132 \t0\n" +
		"gpr\tb2\t.32\t136 \t0\n" +
		"gpr\tb3\t.32\t140 \t0\n" +
		"gpr\tb4\t.32\t144 \t0\n" +
		"gpr\tb5\t.32\t148 \t0\n" +
		"gpr\tb6\t.32\t152 \t0\n" +
		"gpr\tb7\t.32\t156 \t0\n" +
		"gpr\tb8\t.32\t160 \t0\n" +
		"gpr\tb9\t.32\t164 \t0\n" +
		"gpr\tb10\t.32\t168 \t0\n" +
		"gpr\tb11\t.32\t172 \t0\n" +
		"gpr\tb12\t.32\t176 \t0\n" +
		"gpr\tb13\t.32\t180 \t0\n" +
		"gpr\tb14\t.32\t184 \t0\n" +
		"gpr\tb15\t.32\t188 \t0\n",
	},
	{
		.Wide,
		"gpr\tb16\t.32\t192 \t0\n" +
		"gpr\tb17\t.32\t196 \t0\n" +
		"gpr\tb18\t.32\t200 \t0\n" +
		"gpr\tb19\t.32\t204 \t0\n" +
		"gpr\tb20\t.32\t208 \t0\n" +
		"gpr\tb21\t.32\t212 \t0\n" +
		"gpr\tb22\t.32\t216 \t0\n" +
		"gpr\tb23\t.32\t220 \t0\n" +
		"gpr\tb24\t.32\t224 \t0\n" +
		"gpr\tb25\t.32\t228 \t0\n" +
		"gpr\tb26\t.32\t232 \t0\n" +
		"gpr\tb27\t.32\t236 \t0\n" +
		"gpr\tb28\t.32\t240 \t0\n" +
		"gpr\tb29\t.32\t244 \t0\n" +
		"gpr\tb30\t.32\t248 \t0\n" +
		"gpr\tb31\t.32\t252 \t0\n",
	},
	{
		.All,
		"ctr amr     .32 256 0  # Addressing mode register\n" +
		"ctr csr     .32 260 0  # Control status register\n" +
		"ctr gfpgfr  .32 264 0  # Galois field multiply control register\n" +
		"ctr icr     .32 268 0  # Interrupt clear register\n" +
		"ctr ier     .32 272 0  # Interrupt enable register\n" +
		"ctr ifr     .32 276 0  # Interrupt flag register\n" +
		"ctr irp     .32 280 0  # Interrupt return pointer register\n" +
		"ctr isr     .32 284 0  # Interrupt set register\n" +
		"ctr istp    .32 288 0  # Interrupt service table pointer register\n" +
		"ctr nrp     .32 292 0  # Nonmaskable interrupt return pointer register\n" +
		"ctr pce1    .32 296 0  # Program counter, E1 phase\n",
	},
	{
		.Wide,
		"ctr dier    .32 300 0  # Debug interrupt enable register\n" +
		"ctr dnum    .32 304 0  # DSP core number register\n" +
		"ctr ecr     .32 308 0  # Exception clear register\n" +
		"ctr efr     .32 312 0  # Exception flag register\n" +
		"ctr gplya   .32 316 0  # GMPY A-side polynomial register\n" +
		"ctr gplyb   .32 320 0  # GMPY B-side polynomial register\n" +
		"ctr ierr    .32 324 0  # Internal exception report register\n" +
		"ctr ilc     .32 328 0  # Inner loop count register\n" +
		"ctr itsr    .32 332 0  # Interrupt task state register\n" +
		"ctr ntsr    .32 336 0  # NMI/Exception task state register\n" +
		"ctr rep     .32 340 0  # Restricted entry point address register\n" +
		"ctr rilc    .32 344 0  # Reload inner loop count register\n" +
		"ctr ssr     .32 348 0  # Saturation status register\n" +
		"ctr tsch    .32 352 0  # Time-stamp counter (high 32) register\n" +
		"ctr tscl    .32 356 0  # Time-stamp counter (low 32) register\n" +
		"ctr tsr     .32 360 0  # Task state register\n",
	},
	{
		.Float,
		"ctr fadcr   .32 364 0  # Floating-point adder configuration register\n" +
		"ctr faucr   .32 368 0  # Floating-point auxiliary configuration register\n" +
		"ctr fmcr    .32 372 0  # Floating-point multiplier configuration register\n",
	},
	{
		.All,
		"gpr\ta0:a1  \t.64\t0\t0\n" +
		"gpr\ta2:a3  \t.64\t8\t0\n" +
		"gpr\ta4:a5  \t.64\t16\t0\n" +
		"gpr\ta6:a7  \t.64\t24\t0\n" +
		"gpr\ta8:a9  \t.64\t32\t0\n" +
		"gpr\ta10:a11\t.64\t40\t0\n" +
		"gpr\ta12:a13\t.64\t48\t0\n" +
		"gpr\ta14:a15\t.64\t56\t0\n",
	},
	{
		.Wide,
		"gpr\ta16:a17\t.64\t64\t0\n" +
		"gpr\ta18:a19\t.64\t72\t0\n" +
		"gpr\ta20:a21\t.64\t80\t0\n" +
		"gpr\ta22:a23\t.64\t88\t0\n" +
		"gpr\ta24:a25\t.64\t96\t0\n" +
		"gpr\ta26:a27\t.64\t104\t0\n" +
		"gpr\ta28:a29\t.64\t112\t0\n" +
		"gpr\ta30:a31\t.64\t120\t0\n",
	},
	{
		.All,
		"gpr\tb0:b1  \t.64\t128\t0\n" +
		"gpr\tb2:b3  \t.64\t136\t0\n" +
		"gpr\tb4:b5  \t.64\t144\t0\n" +
		"gpr\tb6:b7  \t.64\t152\t0\n" +
		"gpr\tb8:b9  \t.64\t160\t0\n" +
		"gpr\tb10:b11\t.64\t168\t0\n" +
		"gpr\tb12:b13\t.64\t176\t0\n" +
		"gpr\tb14:b15\t.64\t184\t0\n",
	},
	{
		.Wide,
		"gpr\tb16:b17\t.64\t192\t0\n" +
		"gpr\tb18:b19\t.64\t200\t0\n" +
		"gpr\tb20:b21\t.64\t208\t0\n" +
		"gpr\tb22:b23\t.64\t216\t0\n" +
		"gpr\tb24:b25\t.64\t224\t0\n" +
		"gpr\tb26:b27\t.64\t232\t0\n" +
		"gpr\tb28:b29\t.64\t240\t0\n" +
		"gpr\tb30:b31\t.64\t248\t0\n",
	},
}

@(private = "file")
c6x_profile :: proc "contextless" (cpu: cstring) -> cstring {
	architecture := c6x_desc_from_cpu(cpu)
	conditions := bit_set[Condition]{.All}
	if util.rz_str_casecmp(cpu, "c62x") != 0 && util.rz_str_casecmp(cpu, "c67x") != 0 {
		conditions += {.Wide}
	}
	if architecture != nil && architecture.features & C6X_FEATURE_FP != 0 {
		conditions += {.Float}
	}
	buffer: util.String_Buffer
	util.rz_strbuf_init(&buffer)
	for part in C6X_PROFILE {
		if part.condition in conditions {
			util.rz_strbuf_append(&buffer, part.text)
		}
	}
	return cstring(util.rz_strbuf_drain_nofree(&buffer))
}

// Returns the register profile for the cpu, which the caller frees. It is that of the
// C6000 for an unknown one.
tms320_register_profile :: proc "contextless" (analysis: ^Analysis) -> cstring {
	name := rz_analysis_get_cpu(analysis)
	cpu := tms320_cpu(name)
	// The default calling convention for 32 bits is that of the C55x. This runs whenever
	// the cpu changes.
	if analysis.bits == 32 {
		convention: cstring = "c55x"
		#partial switch cpu {
		case .C6x:
			convention = "c6x"
		case .C28x:
			convention = "c28x"
		}
		rz_analysis_set_cc_default(analysis, convention)
	}
	switch cpu {
	case .C54x:
		return util.rz_str_dup(C54X_PROFILE)
	case .C2x:
		return util.rz_str_dup(C2X_PROFILE)
	case .C5x:
		return util.rz_str_dup(C5X_PROFILE)
	case .C28x:
		return util.rz_str_dup(C28X_PROFILE + C28X_VCU_REGISTERS + C28X_STATE_METRICS + C28X_FPU_REGISTERS)
	case .C55x:
		return util.rz_str_dup(C55X_PROFILE)
	case .C55xplus:
		// The addresses have 24 instead of 23 bits.
		profile := util.rz_str_dup(C55X_PROFILE + C55XPLUS_REGISTERS)
		return cstring(util.rz_str_replace(([^]u8)(profile), ".23", ".24", 1)) if profile != nil else nil
	case .C6x, .Unknown:
	}
	return c6x_profile(name)
}
