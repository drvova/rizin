// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_syscall.h>
#include "../../librz/bin/format/mach0/kernelcache.h"
#include "minunit.h"
#include "macho_builder.h"

#define FILE_SIZE        0x10000
#define BASE             0xfffffff007000000ULL
#define THREAD_STARTS    0x1800
#define INFO             0x2000
#define INFO_SIZE        0x2000
#define PRELINK_TEXT     0x4000
#define KEXT_SIZE        0x1000
#define KEXT_TEXT        0x800
#define KEXT_STUBS       0x900
#define KEXT_GOT         0xa00
#define KEXT_INIT        0xa80
#define KEXT_SYMTAB      0xb00
#define KEXT_STRTAB      0xb80
#define PRELINK_DATA     0x8000
#define DATA_CONST       0x9000
#define DATA_CONST_SIZE  0x800
#define TEXT_EXEC        0xa000
#define TEXT_EXEC_SIZE   0x1000
#define KMOD_START       0xb000
#define KMOD_INFO        0xb100
#define KMOD_INFO_STRUCT 0xb200
#define SYMTAB           0xc000
#define STRTAB           0xc800
#define UNIXTHREAD_SIZE  288
#define ARM64_STATE_LEN  68

typedef struct {
	MachoBuilder m;
	ut32 n_symbols;
	ut32 strings_len;
	ut32 symtab_command;
	ut8 raw[FILE_SIZE];
} Kernel;

static void begin_kernel(Kernel *k, ut32 filetype, ut32 n_sections) {
	memset(k, 0, sizeof(*k));
	k->m.raw = k->raw;
	k->m.bits = 64;
	k->m.base = BASE;
	macho_begin(&k->m, 0, CPU_TYPE_ARM64, filetype, n_sections, FILE_SIZE);
	macho_w32(&k->m, 24, MH_PIE);
	const ut32 at = macho_command(&k->m, LC_UNIXTHREAD, UNIXTHREAD_SIZE);
	macho_w32(&k->m, at, ARM_THREAD_STATE64);
	macho_w32(&k->m, at + 4, ARM64_STATE_LEN);
}

static void add_symtab(MachoBuilder *m, ut32 symbols, ut32 n_symbols, ut32 strings, ut32 strings_size) {
	const ut32 at = macho_command(m, LC_SYMTAB, 24);
	macho_w32(m, at, symbols);
	macho_w32(m, at + 4, n_symbols);
	macho_w32(m, at + 8, strings);
	macho_w32(m, at + 12, strings_size);
}

static void write_nlist(ut8 *at, ut32 name, ut64 value) {
	rz_write_le32(at, name);
	at[4] = 0x0f; // N_SECT | N_EXT
	at[5] = 1;
	rz_write_le64(at + 8, value);
}

static void add_kernel_symbol(Kernel *k, const char *name, ut64 value) {
	write_nlist(k->raw + SYMTAB + k->n_symbols * 16, k->strings_len + 1, value);
	strcpy((char *)k->raw + STRTAB + k->strings_len + 1, name);
	k->strings_len += strlen(name) + 1;
	k->n_symbols++;
}

// A kernelcache of iOS 12: prelink info with a dict for each kext
static void init_prelinked(Kernel *k, const char *kexts) {
	begin_kernel(k, MH_EXECUTE, 6);
	macho_section(&k->m, "__TEXT_EXEC", "__text", TEXT_EXEC, TEXT_EXEC_SIZE);
	macho_section(&k->m, "__PRELINK_INFO", "__info", INFO, INFO_SIZE);
	macho_section(&k->m, "__PRELINK_TEXT", "__text", PRELINK_TEXT, 4 * KEXT_SIZE);
	macho_section(&k->m, "__PRELINK_DATA", "__data", PRELINK_DATA, 0x1000);
	macho_section(&k->m, "__DATA_CONST", "__const", DATA_CONST, DATA_CONST_SIZE);
	macho_section(&k->m, "__TEXT", "__other", 0x1000, 8);
	snprintf((char *)k->raw + INFO, INFO_SIZE, "<dict><key>_PrelinkInfoDictionary</key>%s</dict>", kexts);
	add_kernel_symbol(k, "_kernel_func", BASE + TEXT_EXEC + 0x10);
	add_kernel_symbol(k, "_enosys", BASE + TEXT_EXEC + 0x20);
	add_symtab(&k->m, SYMTAB, k->n_symbols, STRTAB, 0x100);
}

// adrp x16, page of `got`; ldr x16, [x16, offset of `got`]
static void write_stub(Kernel *k, ut32 at, ut32 got) {
	const ut32 page_delta = (got >> 12) - (at >> 12);
	rz_write_le32(k->raw + at, 0x90000010 | ((page_delta & 3) << 29) | ((page_delta >> 2) << 5));
	rz_write_le32(k->raw + at + 4, 0xf9400210 | (((got & 0xfff) >> 3) << 10));
}

static void init_kext(Kernel *k, ut32 index, ut64 text_size) {
	const ut32 at = PRELINK_TEXT + index * KEXT_SIZE;
	MachoBuilder kext = { .raw = k->raw + at, .bits = 64, .base = BASE + at };
	macho_begin(&kext, 0, CPU_TYPE_ARM64, 11, 4, KEXT_SIZE);
	macho_section(&kext, "__TEXT_EXEC", "__text", KEXT_TEXT, text_size);
	macho_section(&kext, "__TEXT_EXEC", "__stubs", KEXT_STUBS, 24);
	macho_section(&kext, "__DATA_CONST", "__got", KEXT_GOT, 16);
	macho_section(&kext, "__DATA_CONST", "__mod_init_func", KEXT_INIT, 8);
	rz_write_le64(k->raw + at + KEXT_INIT, BASE + at + KEXT_TEXT + 0x40);
	write_nlist(k->raw + at + KEXT_SYMTAB, 1, BASE + at + KEXT_TEXT + 0x20);
	// the name is outside of the string table
	write_nlist(k->raw + at + KEXT_SYMTAB + 16, 0x1000, BASE + at + KEXT_TEXT + 0x30);
	strcpy((char *)k->raw + at + KEXT_STRTAB + 1, "_kext_func");
	add_symtab(&kext, KEXT_SYMTAB, 2, KEXT_STRTAB, 0x20);
	const ut32 dysymtab = macho_command(&kext, LC_DYSYMTAB, 80);
	macho_w32(&kext, dysymtab + 12, 2); // both symbols are external ones
	write_stub(k, at + KEXT_STUBS, at + KEXT_GOT);
	write_stub(k, at + KEXT_STUBS + 12, at + KEXT_GOT + 8);
}

#define KEXT_INFO(name, address) \
	"<dict><key>CFBundlePackageType</key><string>KEXT</string>" \
	"<key>_PrelinkExecutableLoadAddr</key><integer>" address "</integer>" \
	"<key>_PrelinkExecutableSize</key><integer>0x1000</integer>" \
	"<key>_PrelinkKmodInfo</key><integer>0xfffffff007008000</integer>" \
	"<key>CFBundleIdentifier</key><string>" name "</string></dict>"

typedef struct {
	RzBin *bin;
	RzBinFile *bf;
} Parsed;

static bool parse_kernel(Parsed *p, const ut8 *raw, ut64 size) {
	RzBuffer *buf = rz_buf_new_with_bytes(raw, size);
	p->bin = rz_bin_new();
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = "kernelcache";
	p->bf = rz_bin_open_buf(p->bin, buf, &opt);
	rz_buf_free(buf);
	mu_assert_notnull(p->bf, "open");
	mu_assert_notnull(p->bf->o, "object");
	mu_assert_streq(p->bf->o->plugin->name, "kernelcache", "plugin");
	return true;
}

static RzBinSymbol *find_symbol(Parsed *p, const char *name) {
	void **it;
	rz_pvector_foreach (p->bf->o->symbols, it) {
		RzBinSymbol *sym = *it;
		if (!strcmp(sym->name, name)) {
			return sym;
		}
	}
	return NULL;
}

static bool check_symbol(Parsed *p, const char *name, ut64 vaddr, ut64 paddr) {
	RzBinSymbol *sym = find_symbol(p, name);
	mu_assert_notnull(sym, name);
	mu_assert_eq(sym->vaddr, vaddr, name);
	mu_assert_eq(sym->paddr, paddr, name);
	return true;
}

static size_t count_sections(Parsed *p, const char *text) {
	size_t count = 0;
	void **it;
	rz_pvector_foreach (p->bf->o->sections, it) {
		count += strstr(((RzBinSection *)*it)->name, text) != NULL;
	}
	return count;
}

static size_t count_symbols(Parsed *p, const char *text) {
	size_t count = 0;
	void **it;
	rz_pvector_foreach (p->bf->o->symbols, it) {
		count += strstr(((RzBinSymbol *)*it)->name, text) != NULL;
	}
	return count;
}

bool test_kernelcache_prelinked_kexts(void) {
	Kernel k;
	Parsed p;
	// the second kext comes first in the file
	init_prelinked(&k, "<array>" KEXT_INFO("com.apple.driver.Second", "0xfffffff007005000") KEXT_INFO("com.apple.driver.First", "0xfffffff007004000") "</array>");
	init_kext(&k, 0, 0x100);
	init_kext(&k, 1, 0x100);
	const ut32 first = PRELINK_TEXT, second = PRELINK_TEXT + KEXT_SIZE;
	// a function of the kernel and a function of the other kext
	rz_write_le64(k.raw + first + KEXT_GOT, BASE + TEXT_EXEC + 0x10);
	rz_write_le64(k.raw + first + KEXT_GOT + 8, BASE + second + KEXT_TEXT + 0x50);
	if (!parse_kernel(&p, k.raw, sizeof(k.raw)) ||
		!check_symbol(&p, "_kernel_func", BASE + TEXT_EXEC + 0x10, TEXT_EXEC + 0x10) ||
		!check_symbol(&p, "_kext_func", BASE + first + KEXT_TEXT + 0x20, first + KEXT_TEXT + 0x20) ||
		!check_symbol(&p, "stub._kernel_func", BASE + first + KEXT_STUBS, first + KEXT_STUBS) ||
		!check_symbol(&p, "exp.Second.0xfffffff007005850", BASE + second + KEXT_TEXT + 0x50, second + KEXT_TEXT + 0x50) ||
		!check_symbol(&p, "stub.Second.0xfffffff007005850", BASE + first + KEXT_STUBS + 12, first + KEXT_STUBS + 12) ||
		!check_symbol(&p, "First.init.0", BASE + first + KEXT_TEXT + 0x40, first + KEXT_INIT) ||
		!check_symbol(&p, "Second.init.0", BASE + second + KEXT_TEXT + 0x40, second + KEXT_INIT)) {
		return false;
	}
	mu_assert_eq(count_sections(&p, "com.apple.driver.First."), 4, "sections of the first kext");
	mu_assert_eq(count_sections(&p, "com.apple.driver.Second."), 4, "sections of the second kext");
	mu_assert_true(strstr(((RzBinSection *)rz_pvector_at(p.bf->o->sections, 0))->name, "First") != NULL, "sorted by address");
	rz_bin_free(p.bin);
	mu_end;
}

static bool check_no_kexts(const char *kexts) {
	Kernel k;
	Parsed p;
	init_prelinked(&k, kexts);
	init_kext(&k, 0, 0x100);
	if (!parse_kernel(&p, k.raw, sizeof(k.raw))) {
		return false;
	}
	mu_assert_eq(count_sections(&p, "com.apple"), 0, kexts);
	rz_bin_free(p.bin);
	return true;
}

bool test_kernelcache_prelink_info_types(void) {
	if (!check_no_kexts("<string>text</string>") ||
		!check_no_kexts("<dict><key>a</key><true/></dict>") ||
		!check_no_kexts("<array></array>") ||
		!check_no_kexts("<array><string>text</string><integer>1</integer><array/></array>") ||
		!check_no_kexts("<array><dict><key>CFBundlePackageType</key><string>KEXT</string></dict></array>") ||
		// without a name, but with as many known keys as a kext
		!check_no_kexts("<array><dict><key>CFBundlePackageType</key><string>KEXT</string>"
				"<key>_PrelinkExecutableLoadAddr</key><integer>0xfffffff007004000</integer>"
				"<key>_PrelinkExecutableSize</key><integer>1</integer>"
				"<key>_PrelinkExecutableSize</key><integer>1</integer>"
				"<key>_PrelinkKmodInfo</key><integer>1</integer></dict></array>")) {
		return false;
	}
	mu_end;
}

bool test_kernelcache_kext_without_macho(void) {
	Kernel k;
	Parsed p;
	// nothing is at the address of the first two
	init_prelinked(&k, "<array>" KEXT_INFO("com.apple.A", "0xfffffff007007000") KEXT_INFO("com.apple.B", "0xfffffff007006000") KEXT_INFO("com.apple.C", "0xfffffff007004000") "</array>");
	init_kext(&k, 0, 0x100);
	if (!parse_kernel(&p, k.raw, sizeof(k.raw))) {
		return false;
	}
	mu_assert_eq(count_sections(&p, "com.apple.A"), 0, "no kext at the address");
	mu_assert_eq(count_sections(&p, "com.apple.C"), 4, "valid kext");
	rz_bin_free(p.bin);
	mu_end;
}

bool test_kernelcache_far_apart_kexts(void) {
	Kernel k;
	Parsed p;
	init_prelinked(&k, "<array>" KEXT_INFO("com.apple.A", "0xfffffff007005000") KEXT_INFO("com.apple.B", "0xfffffff007004000") "</array>");
	init_kext(&k, 0, 0x100);
	init_kext(&k, 1, 0x100);
	// the text of A is 2 GiB after the one of B: the difference does not fit in an int
	const ut32 text = PRELINK_TEXT + KEXT_SIZE + 32 + 72 + 32;
	rz_write_le64(k.raw + text, rz_read_le64(k.raw + text) + 0x80000000ULL);
	if (!parse_kernel(&p, k.raw, sizeof(k.raw))) {
		return false;
	}
	mu_assert_true(strstr(((RzBinSection *)rz_pvector_at(p.bf->o->sections, 0))->name, "com.apple.B") != NULL, "lowest address first");
	rz_bin_free(p.bin);
	mu_end;
}

static void init_fileset(Kernel *k, ut32 cmdsize, const char *name) {
	begin_kernel(k, MH_FILESET, 4);
	macho_section(&k->m, "__TEXT_EXEC", "__text", TEXT_EXEC, TEXT_EXEC_SIZE);
	macho_section(&k->m, "__PRELINK_INFO", "__info", INFO, 0);
	macho_section(&k->m, "__PRELINK_TEXT", "__text", PRELINK_TEXT, KEXT_SIZE);
	macho_section(&k->m, "__PRELINK_DATA", "__data", PRELINK_DATA, 0x1000);
	const ut32 at = macho_command(&k->m, LC_FILESET_ENTRY, cmdsize);
	rz_write_le64(k->raw + at, BASE + PRELINK_TEXT);
	rz_write_le64(k->raw + at + 8, PRELINK_TEXT);
	macho_w32(&k->m, at + 16, 32);
	memcpy(k->raw + at + 24, name, strlen(name));

	// the offsets of the kext are relative to the whole file
	MachoBuilder kext = { .raw = k->raw, .bits = 64, .base = BASE };
	macho_begin(&kext, PRELINK_TEXT, CPU_TYPE_ARM64, 11, 1, FILE_SIZE);
	macho_section(&kext, "__TEXT_EXEC", "__text", PRELINK_TEXT + KEXT_TEXT, 0x100);
}

bool test_kernelcache_fileset(void) {
	Kernel k;
	Parsed p;
	// the name fills the command, no zero byte follows
	init_fileset(&k, 32 + 24, "com.apple.kext.WithoutEnd");
	macho_w32(&k.m, k.m.command_at, 0x41414141);
	if (!parse_kernel(&p, k.raw, sizeof(k.raw))) {
		return false;
	}
	mu_assert_eq(count_sections(&p, "com.apple.kext.WithoutEn."), 1, "name with the length of the command");
	rz_bin_free(p.bin);

	// a command with the size 0 after the entry
	init_fileset(&k, 32 + 24, "com.apple.kext.Name");
	macho_w32(&k.m, 16, UT32_MAX);
	if (!parse_kernel(&p, k.raw, sizeof(k.raw))) {
		return false;
	}
	mu_assert_eq(count_sections(&p, "com.apple.kext.Name."), 1, "entry before the invalid command");
	rz_bin_free(p.bin);
	mu_end;
}

bool test_kernelcache_carved_kexts(void) {
	Kernel k;
	Parsed p;
	begin_kernel(&k, MH_EXECUTE, 7);
	macho_section(&k.m, "__TEXT_EXEC", "__text", TEXT_EXEC, TEXT_EXEC_SIZE);
	macho_section(&k.m, "__DATA", "__data", PRELINK_DATA, 0x1000);
	macho_section(&k.m, "__PRELINK_INFO", "__info", INFO, 0);
	macho_section(&k.m, "__PRELINK_INFO", "__kmod_start", KMOD_START, 24);
	macho_section(&k.m, "__PRELINK_INFO", "__kmod_info", KMOD_INFO, 8);
	macho_section(&k.m, "__PRELINK_TEXT", "__text", PRELINK_TEXT, KEXT_SIZE);
	macho_section(&k.m, "__PRELINK_DATA", "__data", PRELINK_DATA, 0x1000);
	init_kext(&k, 0, 0x100);
	// the kext, an address without a Mach-O and one behind the end of the file
	rz_write_le64(k.raw + KMOD_START, BASE + PRELINK_TEXT);
	rz_write_le64(k.raw + KMOD_START + 8, BASE + PRELINK_DATA);
	rz_write_le64(k.raw + KMOD_START + 16, BASE + 2 * FILE_SIZE);
	rz_write_le64(k.raw + KMOD_INFO, BASE + KMOD_INFO_STRUCT);
	strcpy((char *)k.raw + KMOD_INFO_STRUCT + 0x10, "com.apple.Carved");
	rz_write_le64(k.raw + KMOD_INFO_STRUCT + 0xb4, BASE + PRELINK_TEXT + KEXT_TEXT + 8);
	if (!parse_kernel(&p, k.raw, sizeof(k.raw))) {
		return false;
	}
	mu_assert_eq(count_sections(&p, "com.apple.Carved."), 4, "carved kext");
	rz_bin_free(p.bin);
	mu_end;
}

static bool check_syscalls(ut32 data_size, ut32 enosys_at, bool expect) {
	Kernel k;
	Parsed p;
	init_prelinked(&k, "<array/>");
	rz_write_le64(k.raw + 32 + 72 + 4 * 80 + 40, data_size);
	for (ut32 at = 0; at < data_size + 8; at += 8) {
		// not an entry of sysent
		rz_write_le64(k.raw + DATA_CONST + at, 1);
	}
	for (ut32 i = 1; i < 6; i++) {
		ut8 *entry = k.raw + DATA_CONST + i * 24;
		rz_write_le64(entry, BASE + TEXT_EXEC + 0x100 * i);
		rz_write_le64(entry + 8, 0);
		rz_write_le64(entry + 16, 0x10001);
	}
	if (enosys_at) {
		rz_write_le64(k.raw + DATA_CONST + enosys_at, BASE + TEXT_EXEC + 0x20);
	}
	if (!parse_kernel(&p, k.raw, sizeof(k.raw))) {
		return false;
	}
	RzBinSymbol *sysent = find_symbol(&p, "sysent");
	if (!expect) {
		mu_assert_null(sysent, "no table");
		mu_assert_eq(count_symbols(&p, "syscall."), 0, "no system calls");
	} else if (!check_symbol(&p, "sysent", BASE + DATA_CONST + 24, DATA_CONST + 24) ||
		!check_symbol(&p, "syscall.1.exit", BASE + TEXT_EXEC + 0x200, BASE + TEXT_EXEC + 0x200)) {
		return false;
	}
	rz_bin_free(p.bin);
	return true;
}

bool test_kernelcache_syscalls(void) {
	if (!check_syscalls(0x200, 5 * 24, true) ||
		!check_syscalls(0x200, 0, false) ||
		// the section ends with a part of a pointer
		!check_syscalls(0x1fc, 0, false)) {
		return false;
	}
	mu_end;
}

bool test_kernelcache_mig(void) {
	Kernel k;
	Parsed p;
	init_prelinked(&k, "<array/>");
	ut8 *subsystem = k.raw + DATA_CONST + 0x40;
	rz_write_le64(subsystem, BASE + TEXT_EXEC + 8);
	rz_write_le32(subsystem + 8, 400);
	rz_write_le32(subsystem + 12, 403);
	rz_write_le64(subsystem + 32 + 8, BASE + TEXT_EXEC + 0x100);
	rz_write_le64(subsystem + 32 + 2 * 40 + 8, BASE + TEXT_EXEC + 0x300);
	// the routines of another one do not fit in the section
	subsystem = k.raw + DATA_CONST + DATA_CONST_SIZE - 32;
	rz_write_le64(subsystem, BASE + TEXT_EXEC + 8);
	rz_write_le32(subsystem + 8, 500);
	rz_write_le32(subsystem + 12, 501);
	if (!parse_kernel(&p, k.raw, sizeof(k.raw)) ||
		!check_symbol(&p, "mig.400.host_get_boot_info", BASE + TEXT_EXEC + 0x100, TEXT_EXEC + 0x100)) {
		return false;
	}
	mu_assert_eq(count_symbols(&p, "mig."), 2, "routines without an address are left out");
	rz_bin_free(p.bin);
	mu_end;
}

static void init_rebased(Kernel *k, ut32 n_starts) {
	begin_kernel(k, MH_EXECUTE, 6);
	macho_section(&k->m, "__TEXT_EXEC", "__text", TEXT_EXEC, TEXT_EXEC_SIZE);
	macho_section(&k->m, "__TEXT", "__thread_starts", THREAD_STARTS, n_starts * 4);
	macho_section(&k->m, "__PRELINK_INFO", "__info", INFO, 0);
	macho_section(&k->m, "__PRELINK_TEXT", "__text", PRELINK_TEXT, KEXT_SIZE);
	macho_section(&k->m, "__PRELINK_DATA", "__data", PRELINK_DATA, 0x1000);
	macho_section(&k->m, "__DATA_CONST", "__const", DATA_CONST, DATA_CONST_SIZE);
}

#define NEXT_POINTER(bytes) ((ut64)(bytes) / 4 << 51)

bool test_kernelcache_rebase(void) {
	Kernel k;
	Parsed p;
	init_rebased(&k, 3);
	rz_write_le32(k.raw + THREAD_STARTS + 4, DATA_CONST);
	rz_write_le32(k.raw + THREAD_STARTS + 8, PRELINK_DATA);
	rz_write_le64(k.raw + DATA_CONST, 1ULL << 63 | NEXT_POINTER(16) | 0x1234);
	rz_write_le64(k.raw + DATA_CONST + 8, 0x1122334455667788);
	rz_write_le64(k.raw + DATA_CONST + 16, NEXT_POINTER(8) | 0x40000000100);
	rz_write_le64(k.raw + DATA_CONST + 24, 1ULL << 62 | 5);
	rz_write_le64(k.raw + PRELINK_DATA, 0x5678);
	if (!parse_kernel(&p, k.raw, sizeof(k.raw))) {
		return false;
	}
	RzBinVirtualFile *vf = rz_bin_object_get_virtual_file(p.bf->o, "patched");
	mu_assert_notnull(vf, "patched file");
	ut64 value = 0;
	mu_assert_true(rz_buf_read_le64_at(vf->buf, DATA_CONST, &value), "read");
	mu_assert_eq(value, BASE + 0x1234, "authenticated pointer");
	mu_assert_true(rz_buf_read_le64_at(vf->buf, DATA_CONST + 8, &value), "read");
	mu_assert_eq(value, 0x1122334455667788, "between two pointers");
	mu_assert_true(rz_buf_read_le64_at(vf->buf, DATA_CONST + 16, &value), "read");
	mu_assert_eq(value, 0xfffc0000000000 | 0x40000000100, "plain pointer");
	mu_assert_true(rz_buf_read_le64_at(vf->buf, DATA_CONST + 24, &value), "read");
	mu_assert_eq(value, 1ULL << 62 | 5, "bound pointer");
	mu_assert_true(rz_buf_read_le64_at(vf->buf, PRELINK_DATA, &value), "read");
	mu_assert_eq(value, 0x5678, "second chain");
	rz_bin_free(p.bin);
	mu_end;
}

bool test_kernelcache_overlapping_chains(void) {
	// Each of the 64 Ki starts belongs to the same chain of 256 Ki pointers.
	// A walk over the whole chain for each of them takes 16 Gi steps.
	const ut32 n_starts = 0x10000;
	const ut32 size = 0x200000;
	Kernel *k = RZ_NEW0(Kernel);
	ut8 *raw = calloc(1, size);
	mu_assert_true(k && raw, "allocate");
	init_rebased(k, n_starts);
	const ut32 sections = 32 + 72;
	rz_write_le32(k->raw + sections + 80 + 48, FILE_SIZE); // file offset of the starts
	memcpy(raw, k->raw, FILE_SIZE);
	const ut32 chain = FILE_SIZE + 4 * n_starts;
	for (ut32 i = 1; i < n_starts; i++) {
		rz_write_le32(raw + FILE_SIZE + 4 * i, chain + (i - 1) * 8);
	}
	for (ut32 at = chain; at < size; at += 8) {
		rz_write_le64(raw + at, NEXT_POINTER(8) | 1ULL << 63 | (at - chain));
	}
	Parsed p;
	if (!parse_kernel(&p, raw, size)) {
		return false;
	}
	RzBinVirtualFile *vf = rz_bin_object_get_virtual_file(p.bf->o, "patched");
	mu_assert_notnull(vf, "patched file");
	ut64 value = 0;
	mu_assert_true(rz_buf_read_le64_at(vf->buf, chain, &value), "read");
	mu_assert_eq(value, BASE, "first pointer");
	mu_assert_true(rz_buf_read_le64_at(vf->buf, size - 8, &value), "read");
	mu_assert_eq(value, BASE + size - 8 - chain, "last pointer");
	rz_bin_free(p.bin);
	free(raw);
	free(k);
	mu_end;
}

bool test_kernelcache_layout(void) {
	mu_assert_eq(sizeof(RzXNUKernelCacheFileRange), 16, "range");
	mu_assert_eq(sizeof(RzXNUKernelCacheRebaseInfo), 32, "rebase info");
	mu_assert_eq(offsetof(RzXNUKernelCacheRebaseInfo, n_ranges), 8, "n_ranges");
	mu_assert_eq(offsetof(RzXNUKernelCacheRebaseInfo, multiplier), 16, "multiplier");
	mu_assert_eq(offsetof(RzXNUKernelCacheRebaseInfo, kernel_base), 24, "kernel_base");
	mu_assert_eq(sizeof(RzXNUKernelCacheParsedPointer), 8, "pointer");
	mu_assert_eq(sizeof(RzXNUKernelCacheObj), 80, "object");
	mu_assert_eq(offsetof(RzXNUKernelCacheObj, patched_buf), 8, "patched_buf");
	mu_assert_eq(offsetof(RzXNUKernelCacheObj, prelink_info), 16, "prelink_info");
	mu_assert_eq(offsetof(RzXNUKernelCacheObj, pa2va_exec), 24, "pa2va_exec");
	mu_assert_eq(offsetof(RzXNUKernelCacheObj, pa2va_data), 32, "pa2va_data");
	mu_assert_eq(offsetof(RzXNUKernelCacheObj, kexts), 40, "kexts");
	mu_assert_eq(offsetof(RzXNUKernelCacheObj, mach0), 48, "mach0");
	mu_assert_eq(offsetof(RzXNUKernelCacheObj, rebase_info), 56, "rebase_info");
	mu_assert_eq(offsetof(RzXNUKernelCacheObj, original_io_read), 64, "original_io_read");
	mu_assert_eq(offsetof(RzXNUKernelCacheObj, rebase_info_populated), 72, "rebase_info_populated");
	mu_assert_eq(offsetof(RzXNUKernelCacheObj, kexts_initialized), 73, "kexts_initialized");

	mu_assert_eq(offsetof(RzSyscallItem, swi), 8, "swi");
	mu_assert_eq(offsetof(RzSyscallItem, num), 12, "num");
	mu_assert_eq(offsetof(RzSyscallItem, sargs), 24, "sargs");
	mu_assert_eq(sizeof(RzSyscallItem), 32, "syscall item");
	mu_assert_eq(offsetof(RzSyscall, sysptr), 40, "sysptr");
	mu_assert_eq(offsetof(RzSyscall, db), 48, "db");
	mu_assert_eq(sizeof(RzSyscall), 72, "syscall");
	mu_end;
}

int all_tests() {
	mu_run_test(test_kernelcache_prelinked_kexts);
	mu_run_test(test_kernelcache_prelink_info_types);
	mu_run_test(test_kernelcache_kext_without_macho);
	mu_run_test(test_kernelcache_far_apart_kexts);
	mu_run_test(test_kernelcache_fileset);
	mu_run_test(test_kernelcache_carved_kexts);
	mu_run_test(test_kernelcache_syscalls);
	mu_run_test(test_kernelcache_mig);
	mu_run_test(test_kernelcache_rebase);
	mu_run_test(test_kernelcache_overlapping_chains);
	mu_run_test(test_kernelcache_layout);
	return tests_passed != tests_run;
}

mu_main(all_tests)
