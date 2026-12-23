// SPDX-FileCopyrightText: 2019 xarkes
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_flag.h>
#include "minunit.h"

// The Odin version of the library declares the same layouts.
bool test_rz_flag_layout(void) {
	const size_t word = sizeof(void *);
	mu_assert_eq(offsetof(RzFlag, spaces), 0, "RzFlag.spaces");
	mu_assert_eq(offsetof(RzFlag, realnames), 5 * word, "RzFlag.realnames");
	mu_assert_eq(offsetof(RzFlag, tags), 6 * word, "RzFlag.tags");
	mu_assert_eq(offsetof(RzFlag, num), 7 * word, "RzFlag.num");
	mu_assert_eq(offsetof(RzFlag, by_off), 8 * word, "RzFlag.by_off");
	mu_assert_eq(offsetof(RzFlag, ht_name), 9 * word, "RzFlag.ht_name");
	mu_assert_eq(offsetof(RzFlag, zones), 10 * word, "RzFlag.zones");
	mu_assert_eq(sizeof(RzFlag), 11 * word, "RzFlag");

	mu_assert_eq(offsetof(RzFlagItem, name), 0, "RzFlagItem.name");
	mu_assert_eq(offsetof(RzFlagItem, realname), word, "RzFlagItem.realname");
	mu_assert_eq(offsetof(RzFlagItem, demangled), 2 * word, "RzFlagItem.demangled");
	mu_assert_eq(offsetof(RzFlagItem, size), offsetof(RzFlagItem, offset) + 8, "RzFlagItem.size");
	mu_assert_eq(offsetof(RzFlagItem, space), offsetof(RzFlagItem, offset) + 16, "RzFlagItem.space");
	mu_assert_eq(offsetof(RzFlagItem, color), offsetof(RzFlagItem, space) + word, "RzFlagItem.color");
	mu_assert_eq(offsetof(RzFlagItem, comment), offsetof(RzFlagItem, space) + 2 * word, "RzFlagItem.comment");
	mu_assert_eq(offsetof(RzFlagItem, alias), offsetof(RzFlagItem, space) + 3 * word, "RzFlagItem.alias");
	mu_assert_eq(offsetof(RzFlagItem, refcount), offsetof(RzFlagItem, space) + 4 * word, "RzFlagItem.refcount");
	if (word == 8) {
		mu_assert_eq(offsetof(RzFlagItem, offset), 24, "RzFlagItem.offset");
		mu_assert_eq(sizeof(RzFlagItem), 80, "RzFlagItem");
	}

	mu_assert_eq(offsetof(RzFlagsAtOffset, off), 0, "RzFlagsAtOffset.off");
	mu_assert_eq(offsetof(RzFlagsAtOffset, flags), 8, "RzFlagsAtOffset.flags");
	mu_assert_eq(offsetof(RzFlagZoneItem, from), 0, "RzFlagZoneItem.from");
	mu_assert_eq(offsetof(RzFlagZoneItem, to), 8, "RzFlagZoneItem.to");
	mu_assert_eq(offsetof(RzFlagZoneItem, name), 16, "RzFlagZoneItem.name");

	mu_assert_eq(offsetof(RzFlagBind, f), word, "RzFlagBind.f");
	mu_assert_eq(offsetof(RzFlagBind, exist_at), 2 * word, "RzFlagBind.exist_at");
	mu_assert_eq(offsetof(RzFlagBind, get), 3 * word, "RzFlagBind.get");
	mu_assert_eq(offsetof(RzFlagBind, get_at), 4 * word, "RzFlagBind.get_at");
	mu_assert_eq(offsetof(RzFlagBind, get_at_by_spaces), 5 * word, "RzFlagBind.get_at_by_spaces");
	mu_assert_eq(offsetof(RzFlagBind, get_list), 6 * word, "RzFlagBind.get_list");
	mu_assert_eq(offsetof(RzFlagBind, set), 7 * word, "RzFlagBind.set");
	mu_assert_eq(offsetof(RzFlagBind, unset), 8 * word, "RzFlagBind.unset");
	mu_assert_eq(offsetof(RzFlagBind, unset_name), 9 * word, "RzFlagBind.unset_name");
	mu_assert_eq(offsetof(RzFlagBind, unset_off), 10 * word, "RzFlagBind.unset_off");
	mu_assert_eq(offsetof(RzFlagBind, set_fs), 11 * word, "RzFlagBind.set_fs");
	mu_assert_eq(offsetof(RzFlagBind, push_fs), 12 * word, "RzFlagBind.push_fs");
	mu_assert_eq(offsetof(RzFlagBind, pop_fs), 13 * word, "RzFlagBind.pop_fs");
	mu_assert_eq(offsetof(RzFlagBind, rename), 14 * word, "RzFlagBind.rename");
	mu_assert_eq(sizeof(RzFlagBind), 15 * word, "RzFlagBind");
	mu_end;
}

bool test_rz_flag_get_set(void) {
	RzFlag *flags;
	RzFlagItem *fi;

	flags = rz_flag_new();
	mu_assert_notnull(flags, "rz_flag_new () failed");

	rz_flag_set(flags, "foo", 1024, 50);
	fi = rz_flag_get_i(flags, 1024);
	mu_assert_notnull(fi, "cannot find 'foo' flag at 1024");

	rz_flag_set(flags, "foo", 300LL, 0);
	fi = rz_flag_get_i(flags, 0);
	mu_assert_null(fi, "found a flag at 0 while there is none");
	fi = rz_flag_get_i(flags, 300LL);
	mu_assert_notnull(fi, "cannot find 'foo' flag at 300LL");

	fi = rz_flag_get(flags, "foo");
	mu_assert_notnull(fi, "cannot find 'foo' flag");

	rz_flag_free(flags);
	mu_end;
}

bool test_rz_flag_by_spaces(void) {
	RzFlag *flags;
	RzFlagItem *fi;

	flags = rz_flag_new();
	rz_flag_space_set(flags, "sp1");
	rz_flag_set(flags, "foo1", 1024, 50);
	rz_flag_set(flags, "foo2", 1024, 0);
	rz_flag_space_set(flags, "sp2");
	rz_flag_set(flags, "foo3", 1024, 50);
	rz_flag_set(flags, "foo4", 1024, 0);
	rz_flag_space_set(flags, "sp3");
	rz_flag_set(flags, "foo5", 1024, 50);
	rz_flag_set(flags, "foo6", 1024, 0);
	rz_flag_space_set(flags, "sp4");
	rz_flag_set(flags, "foo7", 1024, 50);

	fi = rz_flag_get_by_spaces(flags, 1024, "sp2", "sp4", NULL);
	mu_assert_notnull(fi, "should be retrieved");
	mu_assert_streq(fi->name, "foo3", "first defined in sp2 should be get");

	fi = rz_flag_get_by_spaces(flags, 1024, NULL);
	mu_assert_notnull(fi, "something should be retrieved");
	mu_assert_streq(fi->name, "foo1", "a random one should be get (the first)");

	fi = rz_flag_get_by_spaces(flags, 1024, "sp5", "sp8", "sp1", "sp3", "sp10", NULL);
	mu_assert_notnull(fi, "something should be retrieved");
	mu_assert_streq(fi->name, "foo1", "first defined in sp1 should be get");

	rz_flag_free(flags);
	mu_end;
}

bool test_rz_flag_get_at() {
	RzFlag *flag = rz_flag_new();

	rz_flag_space_set(flag, "sp1");
	RzFlagItem *foo = rz_flag_set(flag, "foo", 1024, 0);

	RzFlagItem *fi;
	fi = rz_flag_get_at(flag, 1024, false);
	mu_assert_ptreq(fi, foo, "flag at exact");
	fi = rz_flag_get_at(flag, 1023, false);
	mu_assert_null(fi, "no flag at -1");
	fi = rz_flag_get_at(flag, 1025, false);
	mu_assert_null(fi, "no flag at +1");

	fi = rz_flag_get_at(flag, 1024, true);
	mu_assert_ptreq(fi, foo, "flag at exact");
	fi = rz_flag_get_at(flag, 1023, true);
	mu_assert_null(fi, "no flag at -1");
	fi = rz_flag_get_at(flag, 1025, true);
	mu_assert_ptreq(fi, foo, "flag at +1");
	fi = rz_flag_get_at(flag, 1234, true);
	mu_assert_ptreq(fi, foo, "flag at +more");

	rz_flag_space_set(flag, "sp2");

	fi = rz_flag_get_at(flag, 1024, false);
	mu_assert_null(fi, "space mask");
	fi = rz_flag_get_at(flag, 1023, false);
	mu_assert_null(fi, "space mask");
	fi = rz_flag_get_at(flag, 1025, false);
	mu_assert_null(fi, "space mask");

	fi = rz_flag_get_at(flag, 1024, true);
	mu_assert_null(fi, "space mask");
	fi = rz_flag_get_at(flag, 1023, true);
	mu_assert_null(fi, "space mask");
	fi = rz_flag_get_at(flag, 1025, true);
	mu_assert_null(fi, "space mask");
	fi = rz_flag_get_at(flag, 1234, true);
	mu_assert_null(fi, "space mask");

	RzFlagItem *oof = rz_flag_set(flag, "oof", 1234, 0);

	fi = rz_flag_get_at(flag, 1234, false);
	mu_assert_ptreq(fi, oof, "other space");

	rz_flag_space_set(flag, "sp1");

	fi = rz_flag_get_at(flag, 1024, false);
	mu_assert_ptreq(fi, foo, "non-interference of spaces");
	fi = rz_flag_get_at(flag, 1023, false);
	mu_assert_null(fi, "non-interference of spaces");
	fi = rz_flag_get_at(flag, 1025, false);
	mu_assert_null(fi, "non-interference of spaces");

	fi = rz_flag_get_at(flag, 1024, true);
	mu_assert_ptreq(fi, foo, "non-interference of spaces");
	fi = rz_flag_get_at(flag, 1023, true);
	mu_assert_null(fi, "non-interference of spaces");
	fi = rz_flag_get_at(flag, 1025, true);
	mu_assert_ptreq(fi, foo, "non-interference of spaces");
	fi = rz_flag_get_at(flag, 1234, true);
	mu_assert_ptreq(fi, foo, "non-interference of spaces");
	fi = rz_flag_get_at(flag, 2048, true);
	mu_assert_ptreq(fi, foo, "non-interference of spaces");

	rz_flag_free(flag);
	mu_end;
}

bool test_rz_flag_set_next() {
	RzFlag *flag = rz_flag_new();

	RzFlagItem *fi = rz_flag_set_next(flag, "catastasis", 0x100, 0);
	mu_assert_notnull(fi, "set flag");
	mu_assert_streq(fi->name, "catastasis", "flag_name");
	RzFlagItem *fi2 = rz_flag_set_next(flag, "catastasis", 0xfa1afe1, 0);
	mu_assert_notnull(fi2, "set flag");
	mu_assert_streq(fi2->name, "catastasis.fa1afe1", "flag_name");
	fi = rz_flag_set_next(flag, "catastasis", (ut64)-1, 0);
	mu_assert_notnull(fi, "set flag");
	mu_assert_streq(fi->name, "catastasis.ffffffffffffffff", "flag_name");
	fi = rz_flag_set_next(flag, "catastasis", 0xfa1afe1, 0);
	mu_assert_ptreq(fi, fi2, "set matching");
	fi = rz_flag_set_next(flag, "catastasis", 0xfa1afe1, 10);
	mu_assert_notnull(fi, "set flag");
	mu_assert_streq(fi->name, "catastasis.0", "flag_name");
	fi = rz_flag_set_next(flag, "catastasis", 0xfa1afe1, 8);
	mu_assert_notnull(fi, "set flag");
	mu_assert_streq(fi->name, "catastasis.1", "flag_name");
	fi = rz_flag_set_next(flag, "catastasis.fa1afe1", 0x200, 0);
	mu_assert_notnull(fi, "set flag");
	mu_assert_streq(fi->name, "catastasis.fa1afe1.200", "flag_name");

	RzList *all = rz_flag_all_list(flag, false);
	mu_assert_eq(rz_list_length(all), 6, "all flags count");
	mu_assert_streq(((RzFlagItem *)rz_list_get_n(all, 0))->name, "catastasis", "flag name");
	mu_assert_streq(((RzFlagItem *)rz_list_get_n(all, 1))->name, "catastasis.fa1afe1.200", "flag name");
	mu_assert_streq(((RzFlagItem *)rz_list_get_n(all, 2))->name, "catastasis.fa1afe1", "flag name");
	mu_assert_streq(((RzFlagItem *)rz_list_get_n(all, 3))->name, "catastasis.0", "flag name");
	mu_assert_streq(((RzFlagItem *)rz_list_get_n(all, 4))->name, "catastasis.1", "flag name");
	mu_assert_streq(((RzFlagItem *)rz_list_get_n(all, 5))->name, "catastasis.ffffffffffffffff", "flag name");
	rz_list_free(all);

	rz_flag_free(flag);
	mu_end;
}

bool test_rz_flag_set_next_unfiltered(void) {
	RzFlag *flag = rz_flag_new();
	mu_assert_notnull(flag, "rz_flag_new() failed");

	RzFlagItem *fi1 = rz_flag_set_next(flag, "my-mod.str.hello", 0x100, 6);
	mu_assert_notnull(fi1, "first unfiltered flag");
	mu_assert_streq(fi1->name, "my_mod.str.hello", "first unfiltered flag name");
	mu_assert_eq(fi1->offset, 0x100, "first unfiltered flag offset");

	RzFlagItem *fi2 = rz_flag_set_next(flag, "my-mod.str.hello", 0x200, 6);
	mu_assert_notnull(fi2, "second unfiltered flag");
	mu_assert_streq(fi2->name, "my_mod.str.hello.200", "second unfiltered flag name");
	mu_assert_eq(fi2->offset, 0x200, "second unfiltered flag offset");
	mu_assert_eq(fi1->offset, 0x100, "first unfiltered flag preserved");

	RzFlagItem *fi_same = rz_flag_set_next(flag, "my-mod.str.hello", 0x200, 6);
	mu_assert_ptreq(fi_same, fi2, "idempotent unfiltered flag lookup");

	RzFlagItem *fi3 = rz_flag_set_next(flag, "foo-", 0x300, 4);
	mu_assert_notnull(fi3, "trailing filtered char flag 1");
	mu_assert_streq(fi3->name, "foo", "trailing filtered char trimmed");

	RzFlagItem *fi4 = rz_flag_set_next(flag, "foo-", 0x400, 4);
	mu_assert_notnull(fi4, "trailing filtered char flag 2");
	mu_assert_streq(fi4->name, "foo.400", "clean suffix without trailing underscore");

	mu_assert_null(rz_flag_set_next(flag, "   ", 0x500, 4), "whitespace-only rejected");
	mu_assert_null(rz_flag_set_next(flag, "", 0x500, 4), "empty rejected");

	rz_flag_free(flag);
	mu_end;
}

bool test_rz_flag_get_preferred_item() {
	RzFlag *flags = rz_flag_new();
	mu_assert_notnull(flags, "rz_flag_new() failed");

	ut64 off = 0x1337;
	rz_flag_space_set(flags, "symbols");
	rz_flag_set(flags, "sym.real_name", off, 0);
	rz_flag_space_set(flags, "custom");
	rz_flag_set(flags, "custom.name", off, 0);

	RzFlagItem *fi = rz_flag_get_preferred_item(flags, off);
	mu_assert_notnull(fi, "preferred flag should exist");
	mu_assert_streq(fi->name, "sym.real_name", "must prefer symbol space item");

	rz_flag_free(flags);
	mu_end;
}

bool test_rz_flag_get_preferred_item_fallback_non_aav() {
	RzFlag *flags = rz_flag_new();
	mu_assert_notnull(flags, "rz_flag_new() failed");

	ut64 off = 0x4242;
	rz_flag_space_set(flags, "symbols");
	rz_flag_set(flags, "aav.0x00004242", off, 0);
	rz_flag_space_set(flags, "custom");
	rz_flag_set(flags, "obj.__stack_chk_guard", off, 0);

	RzFlagItem *fi = rz_flag_get_preferred_item(flags, off);
	mu_assert_notnull(fi, "preferred flag should exist");
	mu_assert_streq(fi->name, "obj.__stack_chk_guard", "must fallback to non-aav item");

	rz_flag_free(flags);
	mu_end;
}

bool test_rz_flag_get_preferred_item_keep_aav_when_only_aav() {
	RzFlag *flags = rz_flag_new();
	mu_assert_notnull(flags, "rz_flag_new() failed");

	ut64 off = 0x5151;
	rz_flag_space_set(flags, "symbols");
	rz_flag_set(flags, "aav.0x00005151", off, 0);
	rz_flag_space_set(flags, "custom");
	rz_flag_set(flags, "aav.0x0000beef", off, 0);

	RzFlagItem *fi = rz_flag_get_preferred_item(flags, off);
	mu_assert_notnull(fi, "preferred flag should exist");
	mu_assert_streq(fi->name, "aav.0x00005151", "must keep preferred aav when no non-aav fallback exists");

	rz_flag_free(flags);
	mu_end;
}

bool test_rz_flag_unset_all_off(void) {
	RzFlag *flags = rz_flag_new();
	mu_assert_notnull(flags, "rz_flag_new() failed");

	mu_assert_false(rz_flag_unset_all_off(flags, 0x2000), "no flags at 0x2000");

	RzFlagItem *f1 = rz_flag_set(flags, "sym.alpha", 0x2000, 4);
	rz_flag_item_set_realname(flags, f1, "alpha::real");
	rz_flag_set(flags, "reloc.alpha", 0x2000, 8);
	rz_flag_set(flags, "sym.beta", 0x2010, 4);

	mu_assert_true(rz_flag_unset_all_off(flags, 0x2000), "unset multiple flags at 0x2000");
	mu_assert_null(rz_flag_get(flags, "sym.alpha"), "sym.alpha removed");
	mu_assert_null(rz_flag_get(flags, "alpha::real"), "realname removed");
	mu_assert_null(rz_flag_get(flags, "reloc.alpha"), "reloc.alpha removed");
	mu_assert_null(rz_flag_get_list(flags, 0x2000), "offset list removed");
	mu_assert_notnull(rz_flag_get(flags, "sym.beta"), "neighbor flag preserved");

	rz_flag_free(flags);
	mu_end;
}

bool test_rz_flag_realname_collision_unset(void) {
	RzFlag *flags = rz_flag_new();
	mu_assert_notnull(flags, "rz_flag_new() failed");

	RzFlagItem *a = rz_flag_set(flags, "foo", 0x1000, 4);
	RzFlagItem *b = rz_flag_set(flags, "bar", 0x2000, 4);
	RzFlagItem *c = rz_flag_set(flags, "baz", 0x3000, 4);
	RzFlagItem *d = rz_flag_set(flags, "qux", 0x4000, 4);
	mu_assert_notnull(a, "set foo");
	mu_assert_notnull(b, "set bar");
	mu_assert_notnull(c, "set baz");
	mu_assert_notnull(d, "set qux");

	rz_flag_item_set_realname(flags, b, "foo");
	rz_flag_item_set_realname(flags, c, "foo");
	rz_flag_item_set_realname(flags, d, "qux::real1");

	mu_assert_true(rz_flag_unset_all_off(flags, 0x2000), "unset bar at 0x2000");
	mu_assert_ptreq(rz_flag_get(flags, "foo"), a, "foo preserved after unset_all_off");
	const RzList *l1000 = rz_flag_get_list(flags, 0x1000);
	mu_assert_notnull(l1000, "list at 0x1000 preserved");
	mu_assert_streq(((RzFlagItem *)rz_list_first_val(l1000))->name, "foo", "foo item intact");

	mu_assert_true(rz_flag_unset(flags, c), "unset baz");
	mu_assert_ptreq(rz_flag_get(flags, "foo"), a, "foo preserved after rz_flag_unset");

	rz_flag_item_set_realname(flags, d, "qux::real2");
	mu_assert_null(rz_flag_get(flags, "qux::real1"), "old realname removed on replace");
	mu_assert_ptreq(rz_flag_get(flags, "qux::real2"), d, "new realname registered");

	rz_flag_item_set_realname(flags, d, "foo");
	rz_flag_item_set_realname(flags, d, "qux::real3");
	mu_assert_ptreq(rz_flag_get(flags, "foo"), a, "foo preserved when replacing colliding realname");
	mu_assert_ptreq(rz_flag_get(flags, "qux::real3"), d, "updated realname registered");

	mu_assert_true(rz_flag_rename(flags, d, "qux_renamed"), "rename flag with realname");
	mu_assert_null(rz_flag_get(flags, "qux::real3"), "old realname removed on rename");
	mu_assert_ptreq(rz_flag_get(flags, "qux_renamed"), d, "renamed flag registered");
	mu_assert_true(rz_flag_unset(flags, d), "unset renamed flag");
	mu_assert_null(rz_flag_get(flags, "qux_renamed"), "renamed flag unset");
	mu_assert_null(rz_flag_get(flags, "qux::real3"), "old realname stays gone after unset");

	RzFlagItem *s1 = rz_flag_set(flags, "same_x", 0x5000, 4);
	RzFlagItem *s2 = rz_flag_set(flags, "same_y", 0x5000, 4);
	mu_assert_notnull(s1, "set same_x");
	mu_assert_notnull(s2, "set same_y");
	rz_flag_item_set_realname(flags, s1, "same_y");
	mu_assert_true(rz_flag_unset_all_off(flags, 0x5000), "unset colliding flags at same offset");
	mu_assert_null(rz_flag_get(flags, "same_x"), "same_x unset");
	mu_assert_null(rz_flag_get(flags, "same_y"), "same_y unset");

	RzFlagItem *r1 = rz_flag_set(flags, "reuse_real", 0x6000, 4);
	RzFlagItem *r2 = rz_flag_set(flags, "reuse_orig", 0x6100, 4);
	mu_assert_notnull(r1, "set reuse_real");
	mu_assert_notnull(r2, "set reuse_orig");
	rz_flag_item_set_realname(flags, r2, "reuse_real");
	mu_assert_true(rz_flag_unset(flags, r1), "unset reuse_real");
	mu_assert_true(rz_flag_rename(flags, r2, "reuse_real"), "rename to freed colliding realname");
	mu_assert_ptreq(rz_flag_get(flags, "reuse_real"), r2, "renamed flag preserved");
	mu_assert_streq(r2->name, "reuse_real", "renamed flag name updated");
	mu_assert_streq(r2->realname, "reuse_real", "renamed flag realname updated");
	mu_assert_true(rz_flag_unset(flags, r2), "unset renamed flag");
	mu_assert_null(rz_flag_get(flags, "reuse_real"), "renamed flag removed");

	RzFlagItem *e_null = rz_flag_set(flags, "edge_null_real", 0x7000, 4);
	mu_assert_notnull(e_null, "set edge_null_real");
	rz_flag_item_set_realname(flags, e_null, NULL);
	mu_assert_null(e_null->realname, "cleared realname is NULL");
	mu_assert_true(rz_flag_unset(flags, e_null), "unset flag with NULL realname");

	RzFlagItem *e_same = rz_flag_set(flags, "edge_same_str", 0x7100, 4);
	mu_assert_notnull(e_same, "set edge_same_str");
	rz_flag_item_set_realname(flags, e_same, "edge_same_str");
	mu_assert_true(rz_flag_unset(flags, e_same), "unset flag with equal dup realname");

	RzFlagItem *e_nf = rz_flag_set(flags, "edge_null_flag", 0x7200, 4);
	mu_assert_notnull(e_nf, "set edge_null_flag");
	rz_flag_item_set_realname(flags, e_nf, "foo");
	rz_flag_item_set_realname(NULL, e_nf, "");
	mu_assert_null(e_nf->realname, "cleared realname with NULL RzFlag");
	mu_assert_ptreq(rz_flag_get(flags, "foo"), a, "foo preserved after NULL RzFlag realname clear");
	mu_assert_true(rz_flag_unset(flags, e_nf), "unset edge_null_flag");

	rz_flag_free(flags);
	mu_end;
}

bool test_rz_flag_get_at_by_spaces(void) {
	RzFlag *flags = rz_flag_new();
	mu_assert_notnull(flags, "rz_flag_new() failed");
	mu_assert_null(rz_flag_get_at_by_spaces(flags, true, 0x100, "sp1", NULL), "no flags");

	rz_flag_space_set(flags, "sp1");
	RzFlagItem *func = rz_flag_set(flags, "sym.a", 0x100, 1);
	RzFlagItem *other = rz_flag_set(flags, "other", 0x100, 1);
	rz_flag_space_set(flags, "sp2");
	RzFlagItem *second = rz_flag_set(flags, "second", 0x200, 1);
	RzFlagItem *zero = rz_flag_set(flags, "zero", 0, 1);

	mu_assert_ptreq(rz_flag_get_at_by_spaces(flags, false, 0x100, "sp1", NULL), other, "prefer the one which is not a function");
	mu_assert_ptreq(rz_flag_get_at_by_spaces(flags, false, 0x200, "sp1", "sp2", NULL), second, "second space");
	mu_assert_null(rz_flag_get_at_by_spaces(flags, false, 0x200, "sp1", NULL), "other space");
	mu_assert_null(rz_flag_get_at_by_spaces(flags, false, 0x201, "sp2", NULL), "not exact");
	mu_assert_ptreq(rz_flag_get_at_by_spaces(flags, true, 0x201, "sp1", NULL), func, "closest is the first one");
	mu_assert_ptreq(rz_flag_get_at_by_spaces(flags, true, 0x1ff, "sp2", NULL), zero, "closest at 0");
	mu_assert_null(rz_flag_get_at_by_spaces(flags, true, 0x1ff, "unknown", NULL), "unknown space");

	rz_flag_free(flags);
	mu_end;
}

bool test_rz_flag_alias(void) {
	RzFlag *flags = rz_flag_new();
	mu_assert_notnull(flags, "rz_flag_new() failed");

	// The alias changes the offset of the item while it is still indexed at the old one.
	RzFlagItem *item = rz_flag_set(flags, "foo", 0x100, 1);
	rz_flag_item_set_alias(item, "0x200");
	mu_assert_ptreq(rz_flag_get(flags, "foo"), item, "get alias");
	mu_assert_eq(item->offset, 0x200, "offset of the alias");
	mu_assert_ptreq(rz_flag_get_at(flags, 0x200, true), item, "get at the offset of the alias");
	mu_assert_true(rz_flag_unset(flags, item), "unset alias");
	mu_assert_eq(rz_flag_count(flags, NULL), 0, "no flag is left");
	mu_assert_null(rz_flag_get_list(flags, 0x100), "offset list removed");

	item = rz_flag_set(flags, "foo", 0x100, 1);
	rz_flag_item_set_alias(item, "0x200");
	mu_assert_ptreq(rz_flag_set(flags, "foo", 0x300, 1), item, "move alias");
	mu_assert_eq(rz_flag_count(flags, NULL), 1, "moved flag is indexed once");
	mu_assert_null(rz_flag_get_list(flags, 0x100), "old offset list removed");
	mu_assert_true(rz_flag_unset_all_off(flags, 0x300), "unset at the new offset");
	mu_assert_eq(rz_flag_count(flags, NULL), 0, "no flag is left");

	rz_flag_free(flags);
	mu_end;
}

bool test_rz_flag_relocate(void) {
	RzFlag *flags = rz_flag_new();
	mu_assert_notnull(flags, "rz_flag_new() failed");

	RzFlagItem *a = rz_flag_set(flags, "a", 0x10010, 1);
	RzFlagItem *b = rz_flag_set(flags, "b", 0x10020, 1);
	RzFlagItem *c = rz_flag_set(flags, "c", 0x20000, 1);
	mu_assert_eq(rz_flag_relocate(flags, 0x10000, 0xffff, 0x30000), 2, "relocate to another range");
	mu_assert_eq(a->offset, 0x30010, "a");
	mu_assert_eq(b->offset, 0x30020, "b");
	mu_assert_eq(c->offset, 0x20000, "c is not in the range");
	mu_assert_ptreq(rz_flag_get_i(flags, 0x30010), a, "index");
	mu_assert_null(rz_flag_get_i(flags, 0x10010), "old index");

	// The new offsets are in the range as well.
	mu_assert_eq(rz_flag_relocate(flags, 0x30000, 0xffff, 0x30018), 2, "relocate inside of the range");
	mu_assert_eq(a->offset, 0x30028, "a is moved once");
	mu_assert_eq(b->offset, 0x30038, "b is moved once");
	mu_assert_ptreq(rz_flag_get_i(flags, 0x30028), a, "index of a");
	mu_assert_ptreq(rz_flag_get_i(flags, 0x30038), b, "index of b");

	rz_flag_free(flags);
	mu_end;
}

bool test_rz_flag_move(void) {
	RzFlag *flags = rz_flag_new();
	mu_assert_notnull(flags, "rz_flag_new() failed");
	RzFlagItem *item = rz_flag_set(flags, "foo", 0x100, 1);
	item->size = 0x100000002;
	mu_assert_false(rz_flag_move(flags, 0x200, 0x300), "no flag to move");
	mu_assert_true(rz_flag_move(flags, 0x100, 0x200), "move");
	mu_assert_eq(item->offset, 0x200, "offset");
	mu_assert_eq(item->size, 0x100000002, "size is kept");
	rz_flag_free(flags);
	mu_end;
}

bool test_rz_flag_item(void) {
	RzFlag *flags = rz_flag_new();
	mu_assert_notnull(flags, "rz_flag_new() failed");
	RzFlagItem *item = rz_flag_set(flags, "foo", 0x100, 1);

	// The new value may be the current one.
	rz_flag_item_set_comment(item, "comment");
	rz_flag_item_set_comment(item, item->comment);
	mu_assert_streq(item->comment, "comment", "comment");
	rz_flag_item_set_alias(item, "0x100");
	rz_flag_item_set_alias(item, item->alias);
	mu_assert_streq(item->alias, "0x100", "alias");
	rz_flag_item_set_color(item, "red");
	mu_assert_streq(rz_flag_item_set_color(item, item->color), "red", "color");
	rz_flag_item_set_realname(flags, item, "real");
	rz_flag_item_set_realname(flags, item, item->realname);
	mu_assert_streq(item->realname, "real", "realname");
	mu_assert_ptreq(rz_flag_get(flags, "real"), item, "get by realname");

	item->demangled = true;
	RzFlagItem *clone = rz_flag_item_clone(item);
	mu_assert_notnull(clone, "clone");
	mu_assert_streq(clone->name, "foo", "name of clone");
	mu_assert_streq(clone->realname, "real", "realname of clone");
	mu_assert_streq(clone->comment, "comment", "comment of clone");
	mu_assert_streq(clone->alias, "0x100", "alias of clone");
	mu_assert_streq(clone->color, "red", "color of clone");
	mu_assert_true(clone->demangled, "demangled of clone");
	mu_assert_eq(clone->refcount, 1, "references of clone");
	rz_flag_item_free(clone);

	rz_flag_item_set_comment(item, "");
	mu_assert_null(item->comment, "no comment");
	rz_flag_item_set_alias(item, NULL);
	mu_assert_null(item->alias, "no alias");
	mu_assert_null(rz_flag_item_set_color(item, ""), "no color");

	rz_flag_free(flags);
	mu_end;
}

bool test_rz_flag_get_liststr(void) {
	RzFlag *flags = rz_flag_new();
	mu_assert_notnull(flags, "rz_flag_new() failed");
	mu_assert_null(rz_flag_get_liststr(flags, 0x100), "no flags");
	RzFlagItem *a = rz_flag_set(flags, "a", 0x100, 1);
	RzFlagItem *b = rz_flag_set(flags, "b", 0x100, 1);
	rz_flag_item_set_realname(flags, a, "A::a");
	rz_flag_item_set_realname(flags, b, NULL);
	char *names = rz_flag_get_liststr(flags, 0x100);
	mu_assert_streq_free(names, "A::a,b", "the name replaces a missing real name");
	rz_flag_free(flags);
	mu_end;
}

bool test_rz_flag_zones(void) {
	RzFlag *flags = rz_flag_new();
	mu_assert_notnull(flags, "rz_flag_new() failed");
	const char *prev, *next;
	mu_assert_true(rz_flag_zone_around(flags, 0x100, &prev, &next), "around without zones");
	mu_assert_null(prev, "no previous zone");
	mu_assert_null(next, "no next zone");
	mu_assert_false(rz_flag_zone_del(flags, "a"), "delete without zones");

	rz_flag_zone_add(flags, "top", UT64_MAX);
	rz_flag_zone_add(flags, "a", 0x200);
	rz_flag_zone_add(flags, "a", 0x100);
	rz_flag_zone_add(flags, "b", 0x300);
	rz_flag_zone_around(flags, 0x280, &prev, &next);
	mu_assert_streq(prev, "a", "previous zone");
	mu_assert_streq(next, "b", "next zone");
	rz_flag_zone_around(flags, UT64_MAX, &prev, &next);
	mu_assert_streq(prev, "top", "previous zone at the last address");
	mu_assert_null(next, "no zone after the last address");

	RzList *bars = rz_flag_zone_barlist(flags, 0x80, 0x100, 3);
	mu_assert_eq(rz_list_length(bars), 3, "rows");
	mu_assert_streq(rz_list_get_n(bars, 0), "a", "row 0");
	mu_assert_streq(rz_list_get_n(bars, 1), "", "row 1");
	mu_assert_streq(rz_list_get_n(bars, 2), "b", "row 2");
	rz_list_free(bars);

	mu_assert_true(rz_flag_zone_del(flags, "a"), "delete");
	mu_assert_false(rz_flag_zone_del(flags, "a"), "delete again");
	mu_assert_eq(rz_list_length(flags->zones), 2, "zones left");
	rz_flag_zone_reset(flags);
	mu_assert_eq(rz_list_length(flags->zones), 0, "reset");
	rz_flag_free(flags);
	mu_end;
}

bool test_rz_flag_tags(void) {
	RzFlag *flags = rz_flag_new();
	mu_assert_notnull(flags, "rz_flag_new() failed");
	rz_flag_set(flags, "sym.malloc", 0x200, 1);
	rz_flag_set(flags, "sym.free", 0x100, 1);
	rz_flag_set(flags, "main", 0x300, 1);
	rz_flag_tags_set(flags, "mem", "*.malloc *.free");

	RzList *tags = rz_flag_tags_list(flags);
	mu_assert_eq(rz_list_length(tags), 1, "tags");
	mu_assert_streq(rz_list_first_val(tags), "mem", "tag");
	rz_list_free(tags);

	RzList *items = rz_flag_tags_get(flags, "mem");
	mu_assert_eq(rz_list_length(items), 2, "flags with the tag");
	mu_assert_streq(((RzFlagItem *)rz_list_first_val(items))->name, "sym.free", "first flag");
	mu_assert_streq(((RzFlagItem *)rz_list_last_val(items))->name, "sym.malloc", "second flag");
	rz_list_free(items);
	items = rz_flag_tags_get(flags, "unknown");
	mu_assert_true(rz_list_empty(items), "unknown tag");
	rz_list_free(items);

	rz_flag_tags_reset(flags, NULL);
	tags = rz_flag_tags_list(flags);
	mu_assert_true(rz_list_empty(tags), "reset");
	rz_list_free(tags);
	rz_flag_free(flags);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_rz_flag_layout);
	mu_run_test(test_rz_flag_get_set);
	mu_run_test(test_rz_flag_by_spaces);
	mu_run_test(test_rz_flag_get_at);
	mu_run_test(test_rz_flag_set_next);
	mu_run_test(test_rz_flag_set_next_unfiltered);
	mu_run_test(test_rz_flag_get_preferred_item);
	mu_run_test(test_rz_flag_get_preferred_item_fallback_non_aav);
	mu_run_test(test_rz_flag_get_preferred_item_keep_aav_when_only_aav);
	mu_run_test(test_rz_flag_unset_all_off);
	mu_run_test(test_rz_flag_realname_collision_unset);
	mu_run_test(test_rz_flag_get_at_by_spaces);
	mu_run_test(test_rz_flag_alias);
	mu_run_test(test_rz_flag_relocate);
	mu_run_test(test_rz_flag_move);
	mu_run_test(test_rz_flag_item);
	mu_run_test(test_rz_flag_get_liststr);
	mu_run_test(test_rz_flag_zones);
	mu_run_test(test_rz_flag_tags);
	return tests_passed != tests_run;
}

mu_main(all_tests)
