// SPDX-FileCopyrightText: 2021 08A <dev@08a.re>
// SPDX-FileCopyrightText: 2008-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2020 alvaro_fe <alvaro.felipe91@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The sections with build attributes, which describe the CPU of ARM and RISC-V files.
package rz_bin

import "core:c"
import util "rz:util/odin"

Elf_Arm_Mode :: enum {
	Cortex_M,
	V8,
}
Elf_Arm_Modes :: bit_set[Elf_Arm_Mode]

@(private = "file")
Arm_Attribute :: struct {
	tag:  u8,
	// 0 if the attribute is a string.
	value: u64,
}

// Subsections start with their size, sub-subsections with a tag and their size.
@(private = "file")
SIZE_LENGTH :: 4
@(private = "file")
TAG_AND_SIZE_LENGTH :: 1 + SIZE_LENGTH

@(private = "file")
RISCV_DEFAULT_ARCH :: "rv64i2p0_c2p0_m2p0_a2p0_f2p0_d2p0_v2p0"

@(private = "file")
RISCV_MAX_ARCH_LENGTH :: 255

@(private = "file")
decode_uleb128 :: proc "contextless" (data: []u8, format: cstring) -> (value: u64, size: int, ok: bool) {
	error: cstring
	next := util.rz_uleb128(raw_data(data), c.int(len(data)), &value, &error)
	if error != nil {
		log_text(.Warn, format, error, "parse_arm_attribute")
		elf_free_text(error)
		return
	}
	return value, int(uintptr(next) - uintptr(raw_data(data))), next != nil
}

// Whether the attribute is a string. The other ones are numbers.
@(private = "file")
is_arm_string :: proc "contextless" (tag: u8) -> (is_string: bool, is_known: bool) {
	switch tag {
	case ELF_TAG_CPU_RAW_NAME, ELF_TAG_CPU_NAME, ELF_TAG_COMPATIBILITY:
		return true, true
	case ELF_TAG_CPU_ARCH ..= ELF_TAG_ABI_FP_OPTIMIZATION_GOALS:
		return false, true
	}
	// The lowest bit has the type of all tags which are not in the specification.
	return tag & 1 != 0, tag > 32
}

@(private = "file")
decode_arm_attribute :: proc "contextless" (data: []u8) -> (attribute: Arm_Attribute, size: int, ok: bool) {
	PROCEDURE :: "parse_arm_attribute"

	tag, tag_size := decode_uleb128(data, "ARM aeabi: cannot parse attribute tag: %s\n") or_return
	value := data[tag_size:]
	if len(value) == 0 {
		elf_log(.Warn, "ARM aeabi: missing data for attribute value\n", PROCEDURE)
		return
	}
	// A tag has the same properties as the tag modulo 128.
	attribute.tag = u8(tag % 128)
	is_string, is_known := is_arm_string(attribute.tag)
	if !is_known {
		util.rz_log(PROCEDURE, #file, #line, .Warn, nil, "ARM aeabi: unknown private attribute tag: %d\n", c.int(attribute.tag))
		return
	}
	if is_string {
		length := int(util.rz_str_nlen(raw_data(value), uint(len(value))))
		if length == len(value) {
			elf_log(.Warn, "ARM aeabi: cannot parse attribute value: missing terminating null byte\n", PROCEDURE)
			return
		}
		return attribute, tag_size + length + 1, true
	}
	value_size: int
	attribute.value, value_size = decode_uleb128(value, "ARM aeabi: cannot parse attribute value: %s\n") or_return
	return attribute, tag_size + value_size, true
}

@(private = "file")
modes_of_arm_attributes :: proc "contextless" (data: []u8) -> (modes: Elf_Arm_Modes) {
	data := data
	for len(data) != 0 {
		attribute, size, ok := decode_arm_attribute(data)
		if !ok {
			break
		}
		switch attribute.tag {
		case ELF_TAG_CPU_ARCH_PROFILE:
			if attribute.value == ELF_ARM_PROFILE_M {
				modes += {.Cortex_M}
			}
		case ELF_TAG_CPU_ARCH:
			// There is no mode for v9, which is closer to v8 than to older ones.
			if attribute.value >= ELF_ARM_VER_V9_A ||
			   attribute.value >= ELF_ARM_VER_V8_A && attribute.value <= ELF_ARM_VER_V8_1_M_MAINLINE {
				modes += {.V8}
			}
		}
		data = data[size:]
	}
	if len(data) != 0 {
		util.rz_log(
			"get_modes_from_arm_aeabi_attributes",
			#file,
			#line,
			.Warn,
			nil,
			"ARM aeabi: attributes not fully parsed (%d bytes left)\n",
			c.int(len(data)),
		)
	}
	return
}

// The modes in the sub-subsections of a subsection for the vendor aeabi.
@(private = "file")
modes_of_arm_subsection :: proc "contextless" (data: []u8, big_endian: bool) -> (modes: Elf_Arm_Modes) {
	PROCEDURE :: "get_modes_from_arm_aeabi_vendor_data"

	data := data
	for len(data) >= TAG_AND_SIZE_LENGTH {
		record := Elf_Record{raw_data(data), big_endian}
		tag := elf_next(&record, u8)
		size := int(elf_next(&record, u32))
		if tag != ELF_ARM_TAG_FILE && tag != ELF_ARM_TAG_SECTION && tag != ELF_ARM_TAG_SYMBOL {
			util.rz_log(PROCEDURE, #file, #line, .Warn, nil, "ARM aeabi: unknown sub-subsection tag=0x%02x\n", u32(tag))
			break
		}
		if size < TAG_AND_SIZE_LENGTH || size > len(data) {
			elf_log(.Warn, "ARM aeabi: sub-subsection size does not fit in subsection\n", PROCEDURE)
			break
		}
		if tag == ELF_ARM_TAG_FILE {
			modes += modes_of_arm_attributes(data[TAG_AND_SIZE_LENGTH:size])
		}
		data = data[size:]
	}
	if len(data) != 0 {
		util.rz_log(
			PROCEDURE,
			#file,
			#line,
			.Warn,
			nil,
			"ARM aeabi: subsection not fully parsed (%d bytes left)\n",
			c.int(len(data)),
		)
	}
	return
}

// The modes of the CPU in .ARM.attributes:
// https://github.com/ARM-software/abi-aa/blob/main/aaelf32/aaelf32.rst#536build-attributes
// https://github.com/ARM-software/abi-aa/blob/main/addenda32/addenda32.rst#32representing-build-attributes-in-elf-files
elf_arm_modes :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> (modes: Elf_Arm_Modes) {
	VENDOR :: "aeabi\x00"

	section := elf_find_section(object, ".ARM.attributes")
	if section == nil || section.type != SHT_ARM_ATTRIBUTES || section.size == 0 || section.size > object.size {
		return
	}
	storage := ([^]u8)(util.malloc(uint(section.size)))
	if storage == nil {
		return
	}
	defer util.free(storage)
	data := storage[:section.size]
	// The version of the format is always A.
	if !elf_read_bytes(object, section.offset, data) || data[0] != 'A' {
		return
	}
	big_endian := object.ehdr.e_ident[EI_DATA] == ELFDATA2MSB
	data = data[1:]
	for len(data) >= SIZE_LENGTH {
		record := Elf_Record{raw_data(data), big_endian}
		size := int(elf_next(&record, u32))
		if size <= SIZE_LENGTH || size > len(data) {
			elf_log(.Warn, "ARM aeabi: subsection size\n", "get_modes_from_arm_attributes_section")
			break
		}
		subsection := data[SIZE_LENGTH:size]
		if len(subsection) >= len(VENDOR) && string(subsection[:len(VENDOR)]) == VENDOR {
			modes += modes_of_arm_subsection(subsection[len(VENDOR):], big_endian)
		}
		data = data[size:]
	}
	return
}

// The buffer with the attributes and the position in it.
@(private = "file")
Riscv_Attributes :: struct {
	buffer:   ^util.Buffer,
	position: u64,
}

@(private = "file")
read_byte :: proc "contextless" (attributes: ^Riscv_Attributes) -> (value: u8, ok: bool) {
	util.rz_buf_read8_at(attributes.buffer, attributes.position, &value) or_return
	attributes.position += 1
	return value, true
}

@(private = "file")
skip_string :: proc "contextless" (attributes: ^Riscv_Attributes) -> bool {
	for {
		if value := read_byte(attributes) or_return; value == 0 {
			return true
		}
	}
}

@(private = "file")
read_uleb128 :: proc "contextless" (attributes: ^Riscv_Attributes) -> (value: u64, ok: bool) {
	util.rz_buf_seek(attributes.buffer, i64(attributes.position), util.BUFFER_SEEK_SET)
	size := util.rz_buf_uleb128(attributes.buffer, &value)
	if size < 0 {
		return
	}
	attributes.position += u64(size)
	return value, true
}

// The length of a subsection or sub-subsection.
@(private = "file")
read_length :: proc "contextless" (attributes: ^Riscv_Attributes) -> (length: u32, ok: bool) {
	value: u32le
	if util.rz_buf_read_at(attributes.buffer, attributes.position, ([^]u8)(&value), size_of(value)) != size_of(value) {
		return
	}
	attributes.position += size_of(value)
	return u32(value), true
}

// Moves to the value of the first attribute with this tag. Odd tags have a string,
// even ones a number.
@(private = "file")
find_riscv_attribute :: proc "contextless" (attributes: ^Riscv_Attributes, tag, end: u64) -> bool {
	for attributes.position < end {
		current := read_uleb128(attributes) or_return
		if current == tag {
			return attributes.position < end
		}
		if current & 1 != 0 {
			skip_string(attributes) or_return
		} else {
			_ = read_uleb128(attributes) or_return
		}
	}
	return false
}

// A new string with the value of the attribute for the whole file, or nil. The section
// has the format of the RISC-V ELF psABI:
//     'A' <length> <vendor name> <sub-subsection>...
//     sub-subsection: <tag> <length with tag and length> <attribute>...
@(private = "file")
read_riscv_string :: proc "contextless" (buffer: ^util.Buffer, tag: u64) -> cstring {
	PROCEDURE :: "get_riscv_string_attribute"

	attributes := Riscv_Attributes{buffer, 0}
	format, has_format := read_byte(&attributes)
	if !has_format || format != 'A' {
		elf_log(
			.Error,
			"Can't read the format byte of the RISCV attribute section or found a different format (expected 'A' at section start)\n",
			PROCEDURE,
		)
		return nil
	}
	if _, ok := read_length(&attributes); !ok {
		elf_log(.Error, "Can't read the subsection length of the RISCV attribute section\n", PROCEDURE)
		return nil
	}
	if !skip_string(&attributes) {
		elf_log(.Error, "Can't read vendor name in RISCV attribute section\n", PROCEDURE)
		return nil
	}
	size := util.rz_buf_size(buffer)
	for attributes.position < size {
		start := attributes.position
		scope, has_scope := read_uleb128(&attributes)
		length: u32
		has_length := false
		if has_scope {
			length, has_length = read_length(&attributes)
		}
		if !has_length || u64(length) < attributes.position - start {
			elf_log_number(
				.Warn,
				"Invalid sub-subsection of the RISCV attribute section at offset 0x%llx\n",
				start,
				PROCEDURE,
			)
			return nil
		}
		end := start + min(u64(length), size - start)
		if scope == ELF_T_RISCV_file && find_riscv_attribute(&attributes, tag, end) {
			return cstring(util.rz_buf_get_nstring(buffer, attributes.position, RISCV_MAX_ARCH_LENGTH, true))
		}
		attributes.position = end
	}
	return nil
}

// A new string with the base and the extensions in .riscv.attributes.
elf_riscv_arch :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> cstring {
	arch: cstring
	section := elf_find_section(object, ".riscv.attributes")
	buffer: ^util.Buffer
	if section != nil && section.type == SHT_RISCV_ATTRIBUTES {
		buffer = util.rz_buf_new_slice(object.b, section.offset, section.size)
	}
	if buffer != nil {
		arch = read_riscv_string(buffer, ELF_T_RISCV_arch)
		util.rz_buf_free(buffer)
	} else {
		elf_log(
			.Error,
			"Can't read the format byte of the RISCV attribute section or found a different format (expected 'A' at section start)\n",
			"get_riscv_string_attribute",
		)
	}
	return arch if arch != nil else cstring(util.rz_str_dup(RISCV_DEFAULT_ARCH))
}
