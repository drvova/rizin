// SPDX-FileCopyrightText: 2025 ahmed-kamal2004 <ahmedkamal200427@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef CRIS_CONTEXT_H
#define CRIS_CONTEXT_H

#include <rz_util.h>
#include <common_gnu/disas-asm.h>
#include <common_gnu/opcode/cris.h>

/* No instruction will be disassembled longer than this.  In theory, and
   in silicon, address prefixes can be cascaded.  In practice, cascading
   is not used by GCC, and not supported by the assembler.  */
#define MAX_BYTES_PER_CRIS_INSN 8

enum cris_disass_family {
	cris_dis_v0_v10,
	cris_dis_common_v10_v32,
	cris_dis_v32,
	CRIS_FAMILIES,
};

/**
 * \brief The prefixes which make a difference for the opcode of the instruction after them.
 */
enum cris_prefix_kind {
	cris_prefix_none,
	cris_prefix_dip,
	cris_prefix_bdapq_m1,
	cris_prefix_bdapq_m2,
	cris_prefix_bdapq_m4,
	cris_prefix_other,
	CRIS_PREFIX_KINDS,
};

/**
 * \brief The opcodes that were found before, by the first word of the instruction.
 *
 * Each table is allocated when it is needed. Release them with cris_opcode_tables_fini().
 */
struct cris_opcode_tables {
	const struct cris_opcode **opcodes[CRIS_FAMILIES][CRIS_PREFIX_KINDS];
};

/**
 * \brief A decoded instruction. The prefix changes how it addresses the memory.
 */
struct cris_insn {
	const struct cris_opcode *opcode; ///< NULL if there is no such instruction.
	const struct cris_opcode *prefix; ///< NULL without a prefix.
	unsigned int insn;
	unsigned int prefix_insn;
	unsigned int prefix_size; ///< Offset of the instruction itself in bytes.
	unsigned int size; ///< Number of bytes with prefix and operands.
	unsigned char bytes[MAX_BYTES_PER_CRIS_INSN]; ///< The rest is zero if fewer bytes were given.
};

/**
 * \brief Holds disassembly context and state for CRIS asm.
 */
typedef struct {
	RzStrBuf *buf_global;
	struct cris_opcode_tables tables;
	bool case_table; ///< Whether there is a table with the offsets of a switch.
	bfd_vma case_table_address; ///< The first offset of the table, all offsets are relative to it.
	long case_offset; ///< Value of first element in switch.
	long no_of_case_offsets; ///< Number of case offsets.
	long last_immediate; ///< Candidate for next case_offset.
} CrisContext;

RZ_IPI void cris_opcode_tables_fini(struct cris_opcode_tables *tables);
RZ_IPI bool cris_decode(struct cris_opcode_tables *tables, enum cris_disass_family distype, const unsigned char *buf, int len, struct cris_insn *decoded);
RZ_IPI int cris_print_insn(bfd_vma memaddr, const unsigned char *buf, int len, disassemble_info *info, CrisContext *ctx, enum cris_disass_family distype, bool with_reg_prefix);

/**
 * \brief The versions of CRIS that are meant by the name of a CPU.
 */
static inline enum cris_disass_family cris_family(RZ_NULLABLE const char *cpu) {
	if (RZ_STR_ISEMPTY(cpu) || strstr(cpu, "v32")) {
		return cris_dis_v32;
	}
	return strstr(cpu, "v10") ? cris_dis_common_v10_v32 : cris_dis_v0_v10;
}

#endif
