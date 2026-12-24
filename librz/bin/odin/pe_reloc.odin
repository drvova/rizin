// SPDX-FileCopyrightText: 2024 Roee Toledano <roeetoledano10@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// Appends the entries of all blocks. Fails if a part can not be read.
@(private = "file")
read_blocks :: proc "contextless" (
	bin: ^Pe_Object($A),
	directory: ^Pe_Data_Directory,
	relocs: ^util.Vector,
) -> bool {
	big_endian := bin.big_endian != 0
	offset := u64(pe_rva_to_paddr(bin, A(directory.virtual_address)))
	end := offset + u64(directory.size)
	for offset < end {
		block: Pe_Reloc_Block
		if !buffer_read_record(bin.b, offset, &block) {
			return false
		}
		page_rva := pe_byte_order(block.page_rva, big_endian)
		block_size := pe_byte_order(block.block_size, big_endian)
		if block_size < size_of(Pe_Reloc_Block) {
			// The address of the next block is unknown. Usually this is padding after
			// the last block.
			return true
		}
		block_end := offset + u64(block_size)
		offset += size_of(Pe_Reloc_Block)

		// Hot path: executables have many thousands of relocations.
		entries: [512]u16 = ---
		for offset < block_end {
			// An odd size includes the byte after the block.
			count := min((block_end - offset + 1) / size_of(u16), len(entries))
			read := util.rz_buf_read_at(bin.b, offset, ([^]u8)(&entries), count * size_of(u16))
			if read < i64(count) * size_of(u16) {
				return false
			}
			for entry in entries[:count] {
				reloc := Pe_Reloc{pe_byte_order(entry, big_endian), page_rva}
				util.rz_vector_push(relocs, &reloc)
			}
			offset += count * size_of(u16)
		}
	}
	return true
}

// Reads the base relocations. There are none if a part can not be read.
pe_init_relocs :: proc "contextless" (bin: ^Pe_Object($A)) {
	directory := &bin.data_directory[.Base_Reloc]
	if bin.nt_headers.file_header.characteristics & PE_FILE_RELOCS_STRIPPED != 0 || directory.virtual_address == 0 {
		return
	}
	relocs := util.rz_vector_new(size_of(Pe_Reloc), nil, nil)
	if relocs == nil {
		return
	}
	if !read_blocks(bin, directory, relocs) {
		util.rz_vector_free(relocs)
		return
	}
	bin.relocs = relocs
}

// Machines whose relocations with the same number have the same meaning.
@(private = "file")
Family :: enum {
	Other,
	Mips,
	Thumb,
	Arm,
	Riscv,
	Loongarch,
}

@(private = "file")
machine_family :: proc "contextless" (machine: u16) -> Family {
	switch machine {
	case PE_MACHINE_MIPS16, PE_MACHINE_MIPSFPU, PE_MACHINE_MIPSFPU16, PE_MACHINE_R4000, PE_MACHINE_WCEMIPSV2:
		return .Mips
	case PE_MACHINE_ARMNT, PE_MACHINE_THUMB:
		return .Thumb
	case PE_MACHINE_ARM, PE_MACHINE_ARM64:
		return .Arm
	case PE_MACHINE_RISCV32, PE_MACHINE_RISCV64, PE_MACHINE_RISCV128:
		return .Riscv
	case PE_MACHINE_LOONGARCH32, PE_MACHINE_LOONGARCH64:
		return .Loongarch
	}
	return .Other
}

// The names of relocations, which depend on the machine if the number has several
// meanings.
@(private = "file")
type_name :: proc "contextless" (type: u8, family: Family) -> cstring {
	format: cstring = "Unknown machine type for PE relocation type number: %d\n"
	switch type {
	case PE_RELOC_ABSOLUTE:
		return "IMAGE_REL_BASED_ABSOLUTE"
	case 1:
		return "IMAGE_REL_BASED_HIGH"
	case 2:
		return "IMAGE_REL_BASED_LOW"
	case 3:
		return "IMAGE_REL_BASED_HIGHLOW"
	case 4:
		return "IMAGE_REL_BASED_HIGHADJ"
	case 5:
		#partial switch family {
		case .Mips:
			return "IMAGE_REL_BASED_MIPS_JMPADDR"
		case .Thumb, .Arm:
			return "IMAGE_REL_BASED_ARM_MOV32"
		case .Riscv:
			return "IMAGE_REL_BASED_RISCV_HIGH20"
		}
	case 7:
		#partial switch family {
		case .Thumb:
			return "IMAGE_REL_BASED_THUMB_MOV32"
		case .Riscv:
			return "IMAGE_REL_BASED_RISCV_LOW12I"
		}
	case 8:
		#partial switch family {
		case .Riscv:
			return "IMAGE_REL_BASED_RISCV_LOW12S"
		case .Loongarch:
			return "IMAGE_REL_BASED_LOONGARCH32_MARK_LA"
		}
	case 9:
		if family == .Mips {
			return "IMAGE_REL_BASED_MIPS_JMPADDR16"
		}
	case 10:
		return "IMAGE_REL_BASED_DIR64"
	case:
		format = "Unknown PE relocation type number: %d\n"
	}
	util.rz_log("pe", #file, #line, .Warn, nil, format, c.int(type))
	return "IMAGE_REL_BASED_UNKNOWN"
}

// Returns a vector of ^Bin_Reloc, or nil if there are no relocations. They need no
// target because rizin always loads the image at its preferred address.
pe_new_bin_relocs :: proc "contextless" (bin: ^Pe_Object($A)) -> ^util.Pointer_Vector {
	if bin.relocs == nil || bin.relocs.len == 0 {
		return nil
	}
	relocs := util.rz_pvector_new(util.Pointer_Free(rz_bin_reloc_free))
	if relocs == nil {
		return nil
	}
	family := machine_family(bin.nt_headers.file_header.machine)
	// Hot path: executables have many thousands of relocations.
	for entry in vector_elements(bin.relocs, Pe_Reloc) {
		reloc := (^Bin_Reloc)(util.calloc(1, size_of(Bin_Reloc)))
		if reloc == nil {
			log_error("Failed to allocate PE RzBinReloc\n", #procedure)
			return relocs
		}
		type := u8(entry.raw_value >> 12)
		rva := u32(entry.raw_value & 0xfff) + entry.page_rva
		reloc.vaddr = u64(rva)
		reloc.paddr = u64(pe_rva_to_paddr(bin, A(rva)))
		reloc.type = Bin_Reloc_Type(type)
		reloc.print_name = type_name(type, family)
		// It only exists for the name.
		reloc.symbol = (^Bin_Symbol)(util.calloc(1, size_of(Bin_Symbol)))
		if reloc.symbol != nil {
			reloc.symbol.name = util.rz_str_newf("pe_%08llx", reloc.vaddr)
		}
		if reloc.symbol == nil || reloc.symbol.name == nil || !append_pointer(relocs, reloc) {
			rz_bin_reloc_free(reloc)
			return relocs
		}
	}
	return relocs
}
