// SPDX-FileCopyrightText: 2025 sl4y3r-07 <ayush_g@ee.iitr.ac.in>
// SPDX-License-Identifier: LGPL-3.0-only

#include "minunit.h"
#include <rz_syscall.h>

bool test_rz_syscall_get_num(void) {
	RzSyscall s = { 0 };
	Sdb *db = sdb_new(NULL, NULL, false);
	s.db = db;

	sdb_set(db, "_", "0");
	sdb_array_push(db, "foo", "5");
	sdb_array_push(db, "foo", "6");
	sdb_array_push(db, "foo", "7");

	int num = 0;
	bool ok = rz_syscall_get_num(&s, "foo", &num);
	mu_assert_true(ok, "rz_syscall_get_num should return true");
	mu_assert_eq(num, 6, "Expected syscall number 6");

	sdb_free(db);
	mu_end;
}

bool test_rz_syscall_get_num_negative_base(void) {
	RzSyscall s = { 0 };
	Sdb *db = sdb_new(NULL, NULL, false);
	s.db = db;

	sdb_set(db, "_", "-1");
	sdb_array_push(db, "foo", "5");
	sdb_array_push(db, "foo", "6");
	sdb_array_push(db, "foo", "7");

	int num = 0;
	bool ok = rz_syscall_get_num(&s, "foo", &num);
	mu_assert_true(ok, "rz_syscall_get_num should return true");
	mu_assert_eq(num, 7, "Expected syscall number 7");

	sdb_free(db);
	mu_end;
}

bool test_rz_syscall_get_num_without_database(void) {
	RzSyscall s = { 0 };
	int num = 1234;
	mu_assert_false(rz_syscall_get_num(&s, "foo", &num), "nothing is found without a database");
	mu_assert_eq(num, 1234, "the number is unchanged");
	mu_end;
}

bool test_rz_syscall_item_new_from_string(void) {
	RzSyscallItem *item = rz_syscall_item_new_from_string("open", "0x80,5,3,zdx");
	mu_assert_notnull(item, "a valid item");
	mu_assert_streq(item->name, "open", "name");
	mu_assert_eq(item->swi, 0x80, "interrupt");
	mu_assert_eq(item->num, 5, "number");
	mu_assert_eq(item->args, 3, "number of arguments");
	mu_assert_streq(item->sargs, "zdx", "types of the arguments");
	rz_syscall_item_free(item);

	item = rz_syscall_item_new_from_string("open", "0x80,5,2,zdx");
	mu_assert_notnull(item, "an item with too many types");
	mu_assert_streq(item->sargs, "zd", "only the types of the arguments");
	rz_syscall_item_free(item);

	mu_assert_null(rz_syscall_item_new_from_string("open", "0x80,5"), "too few columns");
	mu_assert_null(rz_syscall_item_new_from_string("open", "0x80,5,-1,zdxzdxzdxzdxzdxzdxzdxzdx"), "a negative number of arguments");
	mu_end;
}

bool test_rz_sysreg_load_sdb(void) {
	char *path = rz_file_temp("sysregs");
	Sdb *db = sdb_new(NULL, path, 0);
	sdb_set(db, "PORTA", "mmio");
	sdb_set(db, "PORTA.address", "0x20");
	sdb_set(db, "PORTA.comment", "first port");
	sdb_set(db, "PORTB", "mmio");
	sdb_set(db, "PORTB.address", "0x20");
	sdb_set(db, "PORTB.comment", "first port");
	mu_assert_true(sdb_sync(db), "write the database");
	sdb_free(db);

	RzSyscall *s = rz_syscall_new();
	mu_assert_true(rz_sysreg_load_sdb(s->srdb, path), "load two registers with the same address");
	mu_assert_streq(rz_sysreg_get(s, "mmio", 0x20), "first port", "comment of the register");
	mu_assert_null(rz_sysreg_get(s, "reg", 0x20), "register of another type");
	mu_assert_null(rz_sysreg_get(s, "mmio", 0x21), "unknown address");

	db = sdb_new(NULL, path, 0);
	sdb_set(db, "PORTC", "reg");
	mu_assert_true(sdb_sync(db), "add a register without address");
	sdb_free(db);
	mu_assert_false(rz_sysreg_load_sdb(s->srdb, path), "a register needs an address");

	rz_syscall_free(s);
	rz_file_rm(path);
	free(path);
	mu_end;
}

bool test_rz_syscall_layout(void) {
	mu_assert_eq(offsetof(RzSyscallItem, sargs), 3 * sizeof(void *), "layout of RzSyscallItem");
	mu_assert_eq(sizeof(RzSysregItem), 3 * sizeof(void *), "layout of RzSysregItem");
	mu_assert_eq(offsetof(RzSyscall, bits), 3 * sizeof(void *), "offset of the bits");
	mu_assert_eq(offsetof(RzSyscall, cpu), 4 * sizeof(void *), "offset of the CPU");
	mu_assert_eq(offsetof(RzSyscall, refs), 8 * sizeof(void *), "offset of the references");
	mu_end;
}

int all_tests() {
	mu_run_test(test_rz_syscall_get_num);
	mu_run_test(test_rz_syscall_get_num_negative_base);
	mu_run_test(test_rz_syscall_get_num_without_database);
	mu_run_test(test_rz_syscall_item_new_from_string);
	mu_run_test(test_rz_sysreg_load_sdb);
	mu_run_test(test_rz_syscall_layout);
	return tests_passed != tests_run;
}

int main(int argc, char **argv) {
	return all_tests();
}
