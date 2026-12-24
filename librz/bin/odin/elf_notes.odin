// SPDX-FileCopyrightText: 2021 08A <dev@08a.re>
// SPDX-FileCopyrightText: 2008-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2020 alvaro_fe <alvaro.felipe91@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The notes in the segments of an ELF file, which have the registers and the
// mapped files of a core dump.
package rz_bin

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// Locations of the registers in the description of a note.
// Sources are the headers of Linux and OpenBSD, and elfcore_grok_*() in bfd/elf.c of binutils.

@(rodata, private = "file")
layout_x86 := Elf_Register_Layout{160, 0x48, 32, 0x3c}
@(rodata, private = "file")
layout_x86_64 := Elf_Register_Layout{216, 0x70, 64, 0x98}
@(rodata, private = "file")
layout_arm := Elf_Register_Layout{72, 0x48, 32, 0x34}
@(rodata, private = "file")
layout_aarch64 := Elf_Register_Layout{272, 0x70, 64, 0xf8}
// g0-g7, o0-o7, l0-l7, i0-i7, psr, pc, npc, y, wim, tbr. The stack pointer is o6.
@(rodata, private = "file")
layout_sparc32 := Elf_Register_Layout{38 * 4, 0x48, 32, 14 * 4}
// g0-g7, o0-o7, l0-l7, i0-i7, tstate, tpc, tnpc, y.
@(rodata, private = "file")
layout_sparc64 := Elf_Register_Layout{36 * 8, 0x70, 64, 14 * 8}
@(rodata, private = "file")
layout_sparc64_openbsd := Elf_Register_Layout{36 * 8, 0, 64, 14 * 8}
@(rodata, private = "file")
layout_mips32 := Elf_Register_Layout{45 * 4, 96, 0, 0}
@(rodata, private = "file")
layout_mips64 := Elf_Register_Layout{45 * 8, 112, 0, 0}
// r0-r30, pc, unique.
@(rodata, private = "file")
layout_alpha := Elf_Register_Layout{33 * 8, 0x70, 64, 30 * 8}
@(rodata, private = "file")
layout_parisc32 := Elf_Register_Layout{80 * 4, 0x48, 32, 30 * 4}
@(rodata, private = "file")
layout_parisc64 := Elf_Register_Layout{80 * 8, 0x70, 64, 30 * 8}
// pc, ra, sp, ...
@(rodata, private = "file")
layout_riscv32 := Elf_Register_Layout{32 * 4, 72, 32, 2 * 4}
@(rodata, private = "file")
layout_riscv64 := Elf_Register_Layout{32 * 8, 112, 64, 2 * 8}
@(rodata, private = "file")
layout_ppc64 := Elf_Register_Layout{48 * 8, 0x70, 64, 1 * 8}
// d1-d7, a0-a6, d0, usp, orig_d0, sr, pc, format/vector.
@(rodata, private = "file")
layout_m68k := Elf_Register_Layout{20 * 4, 0x46, 32, 15 * 4}
// psw, r0-r15, a0-a15, orig_gpr2.
@(rodata, private = "file")
layout_s390x := Elf_Register_Layout{216, 0x70, 64, 136}
// r0-r31, orig_a0, csr_era, csr_badv, 10 reserved.
@(rodata, private = "file")
layout_loongarch32 := Elf_Register_Layout{45 * 4, 0x48, 32, 3 * 4}
@(rodata, private = "file")
layout_loongarch64 := Elf_Register_Layout{45 * 8, 0x70, 64, 3 * 8}

@(rodata, private = "file")
layout_x86_float := Elf_Register_Layout{108, 0, 0, 0}
@(rodata, private = "file")
layout_x86_64_float := Elf_Register_Layout{512, 0, 0, 0}
// f0-f31, unused, fsr, qcnt, q_entrysize, en.
@(rodata, private = "file")
layout_sparc32_float := Elf_Register_Layout{32 * 4 + 4 + 4 + 3, 0, 0, 0}
// The registers are not known.
@(rodata, private = "file")
layout_sparc_v8plus_float := Elf_Register_Layout{0, 0, 0, 0}
@(rodata, private = "file")
layout_sparc64_float := Elf_Register_Layout{32 * 4 + 4 + 4 + 3 + 32 * 8, 0, 0, 0}
// f0-f63, fsr, gsr.
@(rodata, private = "file")
layout_sparc64_openbsd_float := Elf_Register_Layout{64 * 4 + 8 + 4, 0, 0, 0}
@(rodata, private = "file")
layout_mips32_float := Elf_Register_Layout{33 * 4, 4, 0, 0}
@(rodata, private = "file")
layout_mips64_float := Elf_Register_Layout{33 * 8, 8, 0, 0}
// fp0-fp7 with 96 bits, fpcr, fpsr, fpiar.
@(rodata, private = "file")
layout_m68k_float := Elf_Register_Layout{8 * 12 + 3 * 4, 0, 0, 0}

// The layout of the registers in NT_PRSTATUS, or nil.
@(private = "file")
main_register_layout :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> ^Elf_Register_Layout {
	class := object.ehdr.e_ident[EI_CLASS]
	switch object.ehdr.e_machine {
	case EM_AARCH64:
		return &layout_aarch64
	case EM_ARM:
		return &layout_arm
	case EM_386:
		return &layout_x86
	case EM_X86_64:
		return &layout_x86_64
	case EM_SPARC, EM_SPARC32PLUS:
		return &layout_sparc32
	case EM_SPARCV9:
		return &layout_sparc64
	case EM_RISCV:
		return &layout_riscv64 if class == ELFCLASS64 else &layout_riscv32
	case EM_MIPS, EM_MIPS_RS3_LE, EM_MIPS_X:
		return &layout_mips64 if class == ELFCLASS64 else &layout_mips32
	case EM_ALPHA:
		return &layout_alpha
	case EM_PPC64:
		return &layout_ppc64
	case EM_PARISC:
		if class == ELFCLASS64 {
			return &layout_parisc64
		}
		return &layout_parisc32 if class == ELFCLASS32 else nil
	case EM_68K:
		return &layout_m68k if class == ELFCLASS32 else nil
	case EM_S390:
		return &layout_s390x if class == ELFCLASS64 else nil
	case EM_LOONGARCH:
		if class == ELFCLASS64 {
			return &layout_loongarch64
		}
		return &layout_loongarch32 if class == ELFCLASS32 else nil
	}
	return nil
}

// The layout of the registers in a note of another type, or nil. These are the
// floating point registers, and all registers for OpenBSD.
@(private = "file")
extra_register_layout :: proc "contextless" (object: ^Elf_Object($A, $P, $S), type: u32) -> ^Elf_Register_Layout {
	machine := object.ehdr.e_machine
	if machine == EM_SPARCV9 {
		switch type {
		case NT_FPREGSET:
			return &layout_sparc64_float
		case NT_OPENBSD_REGS:
			return &layout_sparc64_openbsd
		}
		return &layout_sparc64_openbsd_float
	}
	if type != NT_FPREGSET {
		return nil
	}
	class := object.ehdr.e_ident[EI_CLASS]
	switch machine {
	case EM_386:
		return &layout_x86_float
	case EM_X86_64:
		return &layout_x86_64_float
	case EM_68K:
		return &layout_m68k_float if class == ELFCLASS32 else nil
	case EM_MIPS, EM_MIPS_RS3_LE, EM_MIPS_X:
		return &layout_mips64_float if class == ELFCLASS64 else &layout_mips32_float
	case EM_SPARC:
		return &layout_sparc32_float
	case EM_SPARC32PLUS:
		return &layout_sparc_v8plus_float
	}
	return nil
}

// Adds a note with the registers in the description at the offset.
@(private = "file")
read_registers :: proc "contextless" (object: ^Elf_Object($A, $P, $S), notes: ^util.Vector, type: u32, offset: u64) -> bool {
	PROCEDURE :: "parse_register_note"

	layout: ^Elf_Register_Layout
	if type == NT_PRSTATUS {
		layout = main_register_layout(object)
		if layout == nil {
			elf_log(.Warn, "Fetching registers from core file not supported for this architecture.\n", PROCEDURE)
			return false
		}
	} else {
		layout = extra_register_layout(object, type)
		if layout == nil {
			elf_log(.Warn, "Fetching FP registers from core file not supported for this architecture.\n", PROCEDURE)
			return false
		}
	}
	note: Elf_Note(A)
	note.type = type
	note.prstatus.regstate_size = c.size_t(layout.regsize)
	note.prstatus.regstate = ([^]u8)(util.calloc(1, note.prstatus.regstate_size))
	if note.prstatus.regstate == nil {
		return false
	}
	if util.rz_vector_push(notes, &note) == nil {
		release_note(&note)
		return false
	}
	if !elf_read_bytes(object, offset + layout.regdelta, note.prstatus.regstate[:layout.regsize]) {
		elf_log(.Warn, "Failed to read register state from CORE file\n", PROCEDURE)
		return false
	}
	return true
}

// Adds a note for each mapped file. The description has the number of files, the size of
// a page, the ranges of all files and then their names.
@(private = "file")
read_files :: proc "contextless" (object: ^Elf_Object($A, $P, $S), notes: ^util.Vector, size: u32, offset: u64) -> bool {
	count := elf_read(object, offset, A) or_return
	entries := offset + 2 * size_of(A)
	name_offset, is_too_large := intrinsics.overflow_mul(count, 3 * size_of(A))
	if is_too_large {
		return false
	}
	for i in 0 ..< count {
		if u64(name_offset) >= u64(size) {
			return false
		}
		name := cstring(util.rz_buf_get_nstring(object.b, entries + u64(name_offset), uint(size), false))
		if name == nil {
			return false
		}
		note: Elf_Note(A)
		note.type = NT_FILE
		note.file.file = name
		entry := entries + u64(i) * 3 * size_of(A)
		storage: [3 * size_of(A)]u8
		record, is_read := elf_read_record(object, entry, storage[:])
		if is_read {
			note.file.start_vaddr = elf_next(&record, A)
			note.file.end_vaddr = elf_next(&record, A)
			note.file.file_off = elf_next(&record, A)
		} else {
			elf_log_number(.Warn, "Failed to read NT_FILE at 0x%llx.\n", entry, "get_note_file")
		}
		if !is_read || util.rz_vector_push(notes, &note) == nil {
			release_note(&note)
			return false
		}
		name_offset += A(util.strlen(name)) + 1
	}
	return true
}

// Returns false if the notes behind this one can not be read.
@(private = "file")
read_note :: proc "contextless" (object: ^Elf_Object($A, $P, $S), notes: ^util.Vector, type, size: u32, offset: u64) -> bool {
	switch type {
	case NT_PRSTATUS, NT_FPREGSET, NT_OPENBSD_REGS, NT_OPENBSD_FPREGS, NT_OPENBSD_XFPREGS:
		if !read_registers(object, notes, type, offset) {
			util.rz_log("set_note", #file, #line, .Info, nil, "Failed to parse n_type %u.\n", type)
			return extra_register_layout(object, type) == nil
		}
	case NT_FILE:
		if !read_files(object, notes, size, offset) {
			elf_log(.Warn, "Failed to parse NT_FILE.\n", "set_note")
			return false
		}
	case:
		util.rz_log("set_note", #file, #line, .Info, nil, "n_type %u not handled.\n", type)
	}
	return true
}

@(private = "file")
round_up_4 :: #force_inline proc "contextless" (size: u32) -> u64 {
	return u64((size + 3) &~ 3)
}

@(private = "file")
read_segment :: proc "contextless" (object: ^Elf_Object($A, $P, $S), notes: ^util.Vector, data: ^P) -> bool {
	end := u64(data.p_offset + data.p_filesz)
	for offset := u64(data.p_offset); offset < end; {
		storage: [size_of(Elf_Nhdr)]u8
		record := elf_read_record(object, offset, storage[:]) or_return
		name_size := elf_next(&record, u32)
		size := elf_next(&record, u32)
		type := elf_next(&record, u32)
		offset += size_of(Elf_Nhdr) + round_up_4(name_size)
		read_note(object, notes, type, size, offset) or_return
		offset += round_up_4(size)
	}
	return true
}

@(private = "file")
release_note :: proc "contextless" (note: ^Elf_Note($A)) {
	switch note.type {
	case NT_FILE:
		elf_free_text(note.file.file)
	case NT_PRSTATUS, NT_FPREGSET, NT_OPENBSD_REGS, NT_OPENBSD_FPREGS, NT_OPENBSD_XFPREGS:
		util.free(note.prstatus.regstate)
	}
}

@(private = "file")
free_note_32 :: proc "c" (element, user: rawptr) {
	release_note((^Elf_Note(u32))(element))
}

@(private = "file")
free_note_64 :: proc "c" (element, user: rawptr) {
	release_note((^Elf_Note(u64))(element))
}

@(private = "file")
free_notes :: proc "c" (element, user: rawptr) {
	util.rz_vector_fini((^util.Vector)(element))
}

// Reads the notes of all segments, or returns nil if there are none or if any is invalid.
elf_read_notes :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> ^util.Vector {
	segments := util.rz_vector_new(size_of(util.Vector), free_notes, nil)
	if segments == nil {
		return nil
	}
	for &segment in elf_segments_of(object) {
		if !segment.is_valid || segment.data.p_type != PT_NOTE {
			continue
		}
		notes: util.Vector
		util.rz_vector_init(&notes, size_of(Elf_Note(A)), free_note_64 when size_of(A) == 8 else free_note_32, nil)
		if !read_segment(object, &notes, &segment.data) || util.rz_vector_push(segments, &notes) == nil {
			util.rz_vector_fini(&notes)
			util.rz_vector_free(segments)
			return nil
		}
	}
	if segments.len == 0 {
		util.rz_vector_free(segments)
		return nil
	}
	return segments
}

// The value of the stack pointer in a core dump, or max(u64).
elf_stack_pointer :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> u64 {
	layout := main_register_layout(object)
	if layout == nil || object.notes == nil {
		return max(u64)
	}
	for &notes in vector_elements(object.notes, util.Vector) {
		for &note in vector_elements(&notes, Elf_Note(A)) {
			if note.type != NT_PRSTATUS && note.type != NT_OPENBSD_REGS {
				continue
			}
			if layout.sp_offset + u64(layout.sp_size / 8) > u64(note.prstatus.regstate_size) {
				util.warn_if_reached()
				return max(u64)
			}
			record := Elf_Record{note.prstatus.regstate[layout.sp_offset:], bool(object.big_endian)}
			switch layout.sp_size {
			case 32:
				return u64(elf_next(&record, u32))
			case 64:
				return elf_next(&record, u64)
			}
			return max(u64)
		}
	}
	return max(u64)
}
