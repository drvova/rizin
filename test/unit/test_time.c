// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include "minunit.h"

#define assert_time(actual, expected) \
	do { \
		char *str = (actual); \
		mu_assert_streq(str, expected, #actual); \
		free(str); \
	} while (0)

#if __UNIX__
static void set_time_zone(const char *tz) {
	rz_sys_setenv("TZ", tz);
	tzset();
}

static bool test_time_zone_dst(void) {
	set_time_zone("CET-1CEST,M3.5.0,M10.5.0/3");
	assert_time(rz_time_stamp_to_str(1593604800), "Wed Jul  1 14:00:00 2020 UTC+2");
	assert_time(rz_time_stamp_to_str(1577880000), "Wed Jan  1 13:00:00 2020 UTC+1");
	// 01:30 UTC, the second time at which local clocks show 02:30
	assert_time(rz_time_stamp_to_str(1603589400), "Sun Oct 25 02:30:00 2020 UTC+1");
	assert_time(rz_time_stamp_to_str(1603585800), "Sun Oct 25 02:30:00 2020 UTC+2");
	set_time_zone("EST5EDT,M3.2.0,M11.1.0");
	assert_time(rz_time_stamp_to_str(1593604800), "Wed Jul  1 08:00:00 2020 UTC-4");
	assert_time(rz_time_stamp_to_str(1577880000), "Wed Jan  1 07:00:00 2020 UTC-5");
	set_time_zone("UTC");
	mu_end;
}

static bool test_time_zone_sign(void) {
	set_time_zone("AAA0:44:30");
	assert_time(rz_time_stamp_to_str(0), "Wed Dec 31 23:15:30 1969 UTC-0:44:30");
	assert_time(rz_time_stamp_to_str(1577880000), "Wed Jan  1 11:15:30 2020 UTC-0:44:30");
	set_time_zone("AAA0:30");
	assert_time(rz_time_stamp_to_str(1577880000), "Wed Jan  1 11:30:00 2020 UTC-0:30");
	set_time_zone("AAA-0:30");
	assert_time(rz_time_stamp_to_str(1577880000), "Wed Jan  1 12:30:00 2020 UTC+0:30");
	set_time_zone("AAA3:30");
	assert_time(rz_time_stamp_to_str(1577880000), "Wed Jan  1 08:30:00 2020 UTC-3:30");
	set_time_zone("UTC");
	mu_end;
}

static bool test_time_zone_new_year(void) {
	set_time_zone("AAA5");
	assert_time(rz_time_stamp_to_str(1577836800), "Tue Dec 31 19:00:00 2019 UTC-5");
	assert_time(rz_time_stamp_to_str(1609459200), "Thu Dec 31 19:00:00 2020 UTC-5");
	set_time_zone("AAA-14");
	assert_time(rz_time_stamp_to_str(1577836799), "Wed Jan  1 13:59:59 2020 UTC+14");
	assert_time(rz_time_stamp_to_str(1609459199), "Fri Jan  1 13:59:59 2021 UTC+14");
	set_time_zone("UTC");
	mu_end;
}

static bool test_time_zone_change(void) {
	// Without tzset()
	rz_sys_setenv("TZ", "AAA-3");
	assert_time(rz_time_stamp_to_str(1577880000), "Wed Jan  1 15:00:00 2020 UTC+3");
	rz_sys_setenv("TZ", "UTC");
	assert_time(rz_time_stamp_to_str(1577880000), "Wed Jan  1 12:00:00 2020 UTC");
	mu_end;
}

static bool test_time_dos(void) {
	set_time_zone("AAA-3");
	mu_assert_eq(rz_time_dos_time_stamp_to_posix(0x5021645c), 1577871296, "the DOS date is local time");
	assert_time(rz_time_date_dos_to_string(0x5021645c), "Wed Jan  1 12:34:56 2020 UTC+3");
	set_time_zone("UTC");
	mu_assert_eq(rz_time_dos_time_stamp_to_posix(0), 315532800, "a missing month and day are 1");
	assert_time(rz_time_date_dos_to_string(0x5021645c), "Wed Jan  1 12:34:56 2020 UTC");
	mu_end;
}
#endif

static bool test_time_hfs(void) {
	assert_time(rz_time_date_hfs_to_string(3660724800u), "Wed Jan  1 12:00:00 2020 UTC");
	assert_time(rz_time_date_hfs_to_string(UT32_MAX), "Mon Feb  6 06:28:15 2040 UTC");
	assert_time(rz_time_date_hfs_to_string(2082844801u), "Thu Jan  1 00:00:01 1970 UTC");
	assert_time(rz_time_date_hfs_to_string(2082844800u), "Thu Jan  1 00:00:00 1970 UTC");
	assert_time(rz_time_date_hfs_to_string(0), "Thu Jan  1 00:00:00 1970 UTC");
	mu_end;
}

static bool test_time_w32(void) {
	assert_time(rz_time_date_w32_to_string(132223536000000000ull), "Wed Jan  1 12:00:00 2020 UTC");
	assert_time(rz_time_date_w32_to_string(116444736010000000ull), "Thu Jan  1 00:00:01 1970 UTC");
	assert_time(rz_time_date_w32_to_string(0), "Thu Jan  1 00:00:00 1970 UTC");
	mu_end;
}

static bool test_time_is_dos_format(void) {
	mu_assert_false(rz_time_stamp_is_dos_format(0x5e0c8f00, 0x5e0cffff), "close to each other");
	mu_assert_true(rz_time_stamp_is_dos_format(0x5e0c8f00, 0x5021645c), "far from each other");
	mu_end;
}

static bool test_time_now(void) {
	struct timeval tv = { 0 };
	mu_assert_eq(rz_time_gettimeofday(&tv), 0, "gettimeofday");
	ut64 now = rz_time_now();
	ut64 before = tv.tv_sec * RZ_USEC_PER_SEC + tv.tv_usec;
	mu_assert_true(now >= before && now - before < 60 * RZ_USEC_PER_SEC, "both use the same clock");
	ut64 mono = rz_time_now_mono();
	rz_sys_usleep(2000);
	ut64 passed = rz_time_now_mono() - mono;
	mu_assert_true(passed >= 2000 && passed < 60 * RZ_USEC_PER_SEC, "microseconds");
	mu_end;
}

static bool test_time_wrappers(void) {
	time_t ts = 1577880000;
	struct tm tm = { 0 };
	char buf[ASCTIME_BUF_MINLEN];
	mu_assert_ptreq(rz_gmtime_r(&ts, &tm), &tm, "gmtime_r");
	mu_assert_eq(tm.tm_hour, 12, "hour");
	mu_assert_ptreq(rz_asctime_r(&tm, buf), buf, "asctime_r");
	mu_assert_streq(buf, "Wed Jan  1 12:00:00 2020\n", "asctime_r");
	mu_assert_ptreq(rz_localtime_r(&ts, &tm), &tm, "localtime_r");
	mu_assert_eq(tm.tm_year, 120, "year");
	mu_assert_ptreq(rz_ctime_r(&ts, buf), buf, "ctime_r");
	mu_assert_streq(buf, "Wed Jan  1 12:00:00 2020\n", "ctime_r");
	mu_end;
}

int all_tests() {
	rz_sys_setenv("TZ", "UTC");
	tzset();
#if __UNIX__
	mu_run_test(test_time_zone_dst);
	mu_run_test(test_time_zone_sign);
	mu_run_test(test_time_zone_new_year);
	mu_run_test(test_time_zone_change);
	mu_run_test(test_time_dos);
#endif
	mu_run_test(test_time_hfs);
	mu_run_test(test_time_w32);
	mu_run_test(test_time_is_dos_format);
	mu_run_test(test_time_now);
	mu_run_test(test_time_wrappers);
	return tests_passed != tests_run;
}

mu_main(all_tests)
