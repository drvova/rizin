// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/** \file
 * Interrupt tables of AVR ROMs and brainfuck programs.
 */

#include <rz_bin.h>
#include <rz_io.h>
#include "minunit.h"

#define RJMP(from, to)  (0xc000 | ((((to) - (from)) / 2 - 1) & 0xfff))
#define RCALL(from, to) (0xd000 | ((((to) - (from)) / 2 - 1) & 0xfff))
#define RETI            0x9518

static RzBin *new_bin(void) {
	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	return bin;
}

static void free_bin(RzBin *bin) {
	RzIO *io = bin->iob.io;
	rz_bin_free(bin);
	rz_io_free(io);
}

/** Opens the data without a hint for the format, returns NULL if it is not known */
static RzBinFile *open_data(RzBin *bin, const void *data, size_t len) {
	RzBuffer *buf = rz_buf_new_with_bytes(data, len);
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = "test";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	rz_buf_free(buf);
	return bf && bf->o && bf->o->plugin && strcmp(bf->o->plugin->name, "any") ? bf : NULL;
}

static ut64 symbol_address(RzBinFile *bf, const char *name) {
	void **it;
	rz_pvector_foreach (bf->o->symbols, it) {
		const RzBinSymbol *symbol = *it;
		if (!strcmp(symbol->name, name)) {
			return symbol->paddr;
		}
	}
	return UT64_MAX;
}

static ut64 special_address(RzBinFile *bf, RzBinSpecialSymbol type) {
	const RzBinAddr *addr = rz_bin_object_get_special_symbol(bf->o, type);
	return addr ? addr->paddr : UT64_MAX;
}

static bool test_avr_2_bytes(void) {
	// ATmega8: 19 vectors
	ut8 rom[0x200] = { 0 };
	const ut64 main_addr = 0x80, bad = 0x100;
	for (ut64 addr = 0; addr < 19 * 2; addr += 2) {
		rz_write_le16(rom + addr, addr ? RJMP(addr, bad) : RJMP(addr, main_addr));
	}
	rz_write_le16(rom + 4, RCALL(4, 0x90));
	rz_write_le16(rom + 6, RETI);
	rz_write_le16(rom + 8, RJMP(8, 0x90));
	rz_write_le16(rom + 10, RJMP(10, -0x100)); // wraps around in the flash
	rz_write_le16(rom + 19 * 2, 0x2411);
	rz_write_le16(rom + bad, RJMP(bad, 0));

	RzBin *bin = new_bin();
	RzBinFile *bf = open_data(bin, rom, sizeof(rom));
	mu_assert_notnull(bf, "rom");
	mu_assert_streq(bf->o->plugin->name, "avr", "format");
	mu_assert_streq(bf->o->info->machine, "ATmega8/L", "board");
	mu_assert_streq(bf->o->info->cpu, "ATmega8", "cpu");
	mu_assert_eq(rz_pvector_len(bf->o->entries), 2, "entries");
	mu_assert_eq(special_address(bf, RZ_BIN_SPECIAL_SYMBOL_ENTRY), 0, "entry");
	mu_assert_eq(special_address(bf, RZ_BIN_SPECIAL_SYMBOL_MAIN), main_addr, "main");
	mu_assert_eq(rz_pvector_len(bf->o->symbols), 1 + 19 + 3, "symbols");
	mu_assert_eq(symbol_address(bf, "__bad_interrupt"), bad, "handler of unused interrupts");
	mu_assert_eq(symbol_address(bf, "vector.RESET"), 0, "vector");
	mu_assert_eq(symbol_address(bf, "handler.RESET"), main_addr, "handler");
	mu_assert_eq(symbol_address(bf, "vector.EXT_INT1"), 4, "vector");
	mu_assert_eq(symbol_address(bf, "handler.EXT_INT1"), 0x90, "handler");
	mu_assert_eq(symbol_address(bf, "handler.TIM2_COMP"), UT64_MAX, "vector without a handler");
	mu_assert_eq(symbol_address(bf, "handler.TIM2_OVF"), UT64_MAX, "handler with a name");
	mu_assert_eq(symbol_address(bf, "handler.TIM1_CAPT"), 0x1f00, "handler at the end of the flash");
	mu_assert_eq(rz_pvector_len(rz_bin_object_get_strings(bf->o)), 0, "no strings");
	free_bin(bin);
	mu_end;
}

static bool test_avr_4_bytes(void) {
	// ATmega328p: 26 vectors
	ut8 rom[0x200] = { 0 };
	const ut32 main_addr = 0x100, bad = 0x180;
	for (ut32 addr = 0; addr < 26 * 4; addr += 4) {
		rz_write_le16(rom + addr, 0x940c);
		rz_write_le16(rom + addr + 2, (addr ? bad : main_addr) / 2);
	}
	rz_write_le16(rom + 4, 0x940c | 1 << 4 | 1); // 22 bits
	rz_write_le16(rom + 8, RJMP(8, 0x120));
	rz_write_le16(rom + 10, 0xffff);
	rz_write_le16(rom + 12, RCALL(12, 0x130));
	rz_write_le16(rom + 26 * 4, 0x2411);
	rz_write_le16(rom + bad, 0x940c);

	RzBin *bin = new_bin();
	RzBinFile *bf = open_data(bin, rom, sizeof(rom));
	mu_assert_notnull(bf, "rom");
	mu_assert_streq(bf->o->plugin->name, "avr", "format");
	mu_assert_streq(bf->o->info->machine, "ATmega328p", "board");
	mu_assert_eq(special_address(bf, RZ_BIN_SPECIAL_SYMBOL_MAIN), main_addr, "main");
	mu_assert_eq(symbol_address(bf, "__bad_interrupt"), bad, "handler of unused interrupts");
	void **it;
	size_t handlers = 0;
	rz_pvector_foreach (bf->o->symbols, it) {
		const RzBinSymbol *symbol = *it;
		if (rz_str_startswith(symbol->name, "handler.")) {
			const ut64 expected[] = { main_addr, 0x60000 + bad, 0x120, 0x130 };
			mu_assert_true(handlers < RZ_ARRAY_SIZE(expected), "number of handlers");
			mu_assert_eq(symbol->paddr, expected[handlers++], "handler");
		}
	}
	mu_assert_eq(handlers, 4, "handlers");
	free_bin(bin);
	mu_end;
}

static bool test_avr_unknown_board(void) {
	ut8 rom[0x40] = { 0 };
	rz_write_le16(rom, RJMP(0, 0x20));
	rz_write_le16(rom + 2, RJMP(2, 0x30));
	rz_write_le16(rom + 4, 0x2411);
	RzBin *bin = new_bin();
	RzBinFile *bf = open_data(bin, rom, sizeof(rom));
	mu_assert_notnull(bf, "rom");
	mu_assert_streq(bf->o->info->machine, "ATmel (unknown)", "board");
	mu_assert_eq(symbol_address(bf, "vector.unknown_1"), 2, "vector");
	mu_assert_eq(symbol_address(bf, "handler.unknown_1"), 0x30, "handler");
	mu_assert_null(rz_bin_object_get_special_symbol(bf->o, RZ_BIN_SPECIAL_SYMBOL_INIT), "no init function");

	// each instruction is a vector up to the end of the file
	for (size_t i = 0; i < sizeof(rom); i += 2) {
		rz_write_le16(rom + i, RJMP(0, 0x20));
	}
	bf = open_data(bin, rom, sizeof(rom));
	mu_assert_notnull(bf, "rom");
	mu_assert_null(open_data(bin, rom, 31), "too small");
	rom[0] = 0xfa;
	bf = open_data(bin, rom, sizeof(rom));
	mu_assert_true(!bf || strcmp(bf->o->plugin->name, "avr"), "c166 jump");
	rom[0] = 0x00;
	rom[1] = 0x00;
	mu_assert_null(open_data(bin, rom, sizeof(rom)), "no jump");
	free_bin(bin);
	mu_end;
}

static bool test_brainfuck(void) {
	static const char program[] = "++[>+<-]\r\n,. a++--<>";
	RzBin *bin = new_bin();
	RzBinFile *bf = open_data(bin, program, sizeof(program) - 1);
	mu_assert_null(bf, "other characters in the first 16 bytes");
	static const char program_2[] = "++[>+<-]\r\n,.    a++--<><";
	bf = open_data(bin, program_2, sizeof(program_2) - 1);
	mu_assert_notnull(bf, "program");
	mu_assert_streq(bf->o->plugin->name, "bf", "format");
	mu_assert_eq(bf->o->info->bits, 64, "bits");
	mu_assert_eq(rz_pvector_len(bf->o->entries), 1, "entries");
	mu_assert_eq(rz_pvector_len(bf->o->maps), 2, "maps");
	const RzBinMap *map = rz_pvector_at(bf->o->maps, 0);
	mu_assert_eq(map->psize, sizeof(program_2) - 1, "code");
	map = rz_pvector_at(bf->o->maps, 1);
	mu_assert_eq(map->vaddr, 0x10000, "memory");
	mu_assert_eq(map->vsize, 30000, "memory");
	char *json = rz_structured_data_to_json(bf->o->structured_data);
	mu_assert_notnull(strstr(json, "\"total_instructions\":17"), "total");
	mu_assert_notnull(strstr(json, "{\"increment\":5,\"decrement\":3,\"move_right\":2,\"move_left\":3,"
				       "\"loop_start\":1,\"loop_end\":1,\"input\":1,\"output\":1}"),
		"instructions");
	free(json);

	// more than one block of the reader
	const size_t len = 100001;
	char *big = malloc(len);
	memset(big, '+', len);
	bf = open_data(bin, big, len);
	mu_assert_notnull(bf, "big program");
	json = rz_structured_data_to_json(bf->o->structured_data);
	mu_assert_notnull(strstr(json, "\"increment\":100001"), "instructions");
	free(json);
	free(big);
	free_bin(bin);
	mu_end;
}

/** The instructions are only counted up to the first byte which can not be read */
static bool test_brainfuck_gap(void) {
	ut8 part[20];
	memset(part, '+', sizeof(part));
	RzBin *bin = new_bin();
	RzBuffer *buf = rz_buf_new_sparse(0xff);
	rz_buf_write_at(buf, 0, part, sizeof(part));
	rz_buf_write_at(buf, 40, part, sizeof(part));
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.pluginname = "bf";
	opt.filename = "test";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	rz_buf_free(buf);
	mu_assert_notnull(bf, "program");
	char *json = rz_structured_data_to_json(bf->o->structured_data);
	mu_assert_notnull(strstr(json, "\"total_instructions\":20,"), "total");
	free(json);
	free_bin(bin);
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_avr_2_bytes);
	mu_run_test(test_avr_4_bytes);
	mu_run_test(test_avr_unknown_board);
	mu_run_test(test_brainfuck);
	mu_run_test(test_brainfuck_gap);
	return tests_passed != tests_run;
}

mu_main(all_tests)
