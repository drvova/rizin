// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_crypto.h>
#include <rz_crypto/rz_rc4.h>
#include <rz_crypto/rz_sm4.h>
#include <rz_util/rz_hex.h>
#include "minunit.h"

typedef struct {
	const char *algo;
	const char *key;
	const char *plain;
	const char *cipher;
} CipherVector;

static const CipherVector vectors[] = {
	// Computed with RC2_set_key() of OpenSSL and 1024 effective key bits, for which RFC 2268 has no vectors.
	{ "rc2", "6b6579", "68656c6c6f776f726c64313233343536", "a9c85c7650456d8f5f369704ad1e339f" },
	{ "rc2", "000102030405060708090a0b0c0d0e0f", "0000000000000000", "50dc0162bd757f31" },
	// The ciphertext has a zero byte
	{ "rc2", "6b6579", "0c01020304050607", "5febea00f32b32b6" },
	// RFC 6229, the first 16 bytes of the key stream
	{ "rc4", "0102030405", "00000000000000000000000000000000", "b2396305f03dc027ccc3524a0a1118a8" },
	{ "rc4", "0102030405060708090a0b0c0d0e0f10", "00000000000000000000000000000000", "9ac7cc9a609d1ef7b2932899cde41b97" },
	{ "rc4", "4b6579", "506c61696e74657874", "bbf316e8d940af0ad3" },
	// The RC6 Block Cipher, test vectors
	{ "rc6", "00000000000000000000000000000000", "00000000000000000000000000000000", "8fc3a53656b1f778c129df4e9848a41e" },
	{ "rc6", "0123456789abcdef0112233445566778", "02132435465768798a9bacbdcedfe0f1", "524e192f4715c6231f51f6367ea43f18" },
	{ "rc6", "000000000000000000000000000000000000000000000000", "00000000000000000000000000000000", "6cd61bcb190b30384e8a3f168690ae82" },
	{ "rc6", "0123456789abcdef0112233445566778899aabbccddeeff0", "02132435465768798a9bacbdcedfe0f1", "688329d019e505041e52e92af95291d4" },
	{ "rc6", "0000000000000000000000000000000000000000000000000000000000000000", "00000000000000000000000000000000", "8f5fbd0510d15fa893fa3fda6e857ec2" },
	{ "rc6", "0123456789abcdef0112233445566778899aabbccddeeff01032547698badcfe", "02132435465768798a9bacbdcedfe0f1", "c8241816f0d7e48920ad16a1674e5d48" },
	// NESSIE, vector 0 of set 1 for each key size
	{ "serpent-ecb", "80000000000000000000000000000000", "00000000000000000000000000000000", "264e5481eff42a4606abda06c0bfda3d" },
	{ "serpent-ecb", "800000000000000000000000000000000000000000000000", "00000000000000000000000000000000", "9e274ead9b737bb21efcfca548602689" },
	{ "serpent-ecb", "8000000000000000000000000000000000000000000000000000000000000000", "00000000000000000000000000000000", "a223aa1288463c0e2be38ebd825616c0" },
	// Computed with libgcrypt
	{ "serpent-ecb", "000102030405060708090a0b0c0d0e0f", "00112233445566778899aabbccddeeff", "563e2cf8740a27c164804560391e9b27" },
	{ "serpent-ecb", "000102030405060708090a0b0c0d0e0f1011121314151617", "00112233445566778899aabbccddeeff", "6ab816c82de53b93005008afa2246a02" },
	{ "serpent-ecb", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "00112233445566778899aabbccddeeff", "2868b7a2d28ecd5e4fdefac3c4330074" },
	{ "cps2", "942a570205ac140e", "000000000000033244d31b9deba90ac1", "d5642832bc24ac560000fe020000fe02" },
	{ "rot", "3133", "48656c6c6f2c20576f726c6421", "55727979622c204a6265797121" },
	{ "xor", "ff00", "0102030405", "fe02fc04fa" },
};

static RzCrypto *cipher_new(const char *algo, const ut8 *key, int keylen, int direction) {
	RzCrypto *cry = rz_crypto_new();
	if (cry && rz_crypto_use(cry, algo) && rz_crypto_set_key(cry, key, keylen, 0, direction)) {
		return cry;
	}
	rz_crypto_free(cry);
	return NULL;
}

static bool check_direction(const CipherVector *v, int direction) {
	const char *from = direction == RZ_CRYPTO_DIR_ENCRYPT ? v->plain : v->cipher;
	const char *to = direction == RZ_CRYPTO_DIR_ENCRYPT ? v->cipher : v->plain;
	ut8 key[32], input[32];
	int keylen = rz_hex_str2bin(v->key, key);
	int len = rz_hex_str2bin(from, input);

	RzCrypto *cry = cipher_new(v->algo, key, keylen, direction);
	mu_assert_notnull(cry, v->algo);
	mu_assert_true(rz_crypto_update(cry, input, len), v->algo);
	int size = 0;
	const ut8 *output = rz_crypto_get_output(cry, &size);
	char *hex = rz_hex_bin2strdup(output, size);
	mu_assert_streq_free(hex, to, v->algo);
	rz_crypto_free(cry);
	return true;
}

bool test_vectors(void) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(vectors); i++) {
		if (!check_direction(&vectors[i], RZ_CRYPTO_DIR_ENCRYPT) || !check_direction(&vectors[i], RZ_CRYPTO_DIR_DECRYPT)) {
			return false;
		}
	}
	mu_end;
}

bool test_sm4_vector(void) {
	// GB/T 32907-2016, followed by the block which pads the input
	const ut8 key[] = "\x01\x23\x45\x67\x89\xab\xcd\xef\xfe\xdc\xba\x98\x76\x54\x32\x10";
	const ut8 cipher[] = "\x68\x1e\xdf\x34\xd2\x06\x96\x5e\x86\xb3\xe9\x4f\x53\x6e\x42\x46";
	RzCrypto *cry = cipher_new("sm4-ecb", key, 16, RZ_CRYPTO_DIR_ENCRYPT);
	mu_assert_notnull(cry, "sm4");
	mu_assert_true(rz_crypto_update(cry, key, 16), "encrypt");
	int size = 0;
	const ut8 *output = rz_crypto_get_output(cry, &size);
	mu_assert_eq(size, 32, "a complete input is padded with a block");
	mu_assert_memeq(output, cipher, 16, "ciphertext");
	rz_crypto_free(cry);

	cry = cipher_new("sm4-ecb", key, 16, RZ_CRYPTO_DIR_DECRYPT);
	mu_assert_notnull(cry, "sm4");
	mu_assert_true(rz_crypto_update(cry, cipher, 16), "decrypt");
	output = rz_crypto_get_output(cry, &size);
	mu_assert_eq(size, 16, "size");
	mu_assert_memeq(output, key, 16, "plaintext");
	rz_crypto_free(cry);

	// The first round keys of the same example
	const ut32 round_keys[] = { 0xf12186f9, 0x41662b61, 0x5a6ab19a, 0x7ba92077 };
	ut8 master_key[RZ_SM4_KEY_SIZE];
	rz_sm4_extract_master_key(round_keys, master_key);
	mu_assert_memeq(master_key, key, 16, "master key");
	mu_assert_eq(rz_sm4_round_key(0), 0xd6d6d6d6 ^ 0xdadadada ^ 0x6b6b6b6b, "round key of zero");
	mu_end;
}

bool test_rc4_one_shot(void) {
	ut8 data[] = "pedia";
	rz_rc4_crypt((const ut8 *)"Wiki", 4, data, data, 5);
	mu_assert_memeq(data, (const ut8 *)"\x10\x21\xbf\x04\x20", 5, "in place");
	rz_rc4_crypt((const ut8 *)"Wiki", 0, data, data, 5);
	mu_assert_memeq(data, (const ut8 *)"\x10\x21\xbf\x04\x20", 5, "an empty key changes nothing");
	mu_end;
}

bool test_rc4_update_continues(void) {
	RzCrypto *cry = cipher_new("rc4", (const ut8 *)"Key", 3, RZ_CRYPTO_DIR_ENCRYPT);
	mu_assert_notnull(cry, "rc4");
	mu_assert_true(rz_crypto_update(cry, (const ut8 *)"Plain", 5), "update succeeds");
	mu_assert_true(rz_crypto_final(cry, (const ut8 *)"text", 4), "final succeeds");
	mu_assert_memeq(rz_crypto_get_output(cry, NULL), (const ut8 *)"\xbb\xf3\x16\xe8\xd9\x40\xaf\x0a\xd3", 9, "output");
	rz_crypto_free(cry);
	mu_end;
}

bool test_rc2_partial_block(void) {
	const ut8 cipher[] = "\x41\x36\x79\x3b\xcf\xfd\x9d\x22";
	RzCrypto *cry = cipher_new("rc2", (const ut8 *)"key", 3, RZ_CRYPTO_DIR_ENCRYPT);
	mu_assert_notnull(cry, "rc2");
	mu_assert_true(rz_crypto_update(cry, (const ut8 *)"hello", 5), "encrypt");
	int size = 0;
	const ut8 *output = rz_crypto_get_output(cry, &size);
	mu_assert_eq(size, 8, "the whole padded block");
	mu_assert_memeq(output, cipher, 8, "ciphertext");
	rz_crypto_free(cry);

	cry = cipher_new("rc2", (const ut8 *)"key", 3, RZ_CRYPTO_DIR_DECRYPT);
	mu_assert_notnull(cry, "rc2");
	mu_assert_true(rz_crypto_update(cry, cipher, 8), "decrypt");
	mu_assert_memeq(rz_crypto_get_output(cry, NULL), (const ut8 *)"hello\0\0\0", 8, "plaintext");
	rz_crypto_free(cry);
	mu_end;
}

bool test_rot_key_unterminated(void) {
	ut8 *key = malloc(2);
	mu_assert_notnull(key, "key");
	memcpy(key, "13", 2);
	RzCrypto *cry = cipher_new("rot", key, 2, RZ_CRYPTO_DIR_ENCRYPT);
	free(key);
	mu_assert_notnull(cry, "rot");
	rz_crypto_update(cry, (const ut8 *)"hello", 5);
	mu_assert_memeq(rz_crypto_get_output(cry, NULL), (const ut8 *)"uryyb", 5, "rot 13");
	mu_assert_true(rz_crypto_set_key(cry, (const ut8 *)"13", 1, 0, RZ_CRYPTO_DIR_ENCRYPT), "only the first digit");
	rz_crypto_update(cry, (const ut8 *)"hello", 5);
	mu_assert_memeq(rz_crypto_get_output(cry, NULL), (const ut8 *)"uryybifmmp", 10, "rot 1");
	rz_crypto_free(cry);
	mu_end;
}

bool test_update_without_key(void) {
	const char *algos[] = { "rol", "ror", "xor", "serpent-ecb" };
	const ut8 data[16] = { 1, 2, 3 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(algos); i++) {
		RzCrypto *cry = rz_crypto_new();
		mu_assert_true(rz_crypto_use(cry, algos[i]), algos[i]);
		mu_assert_false(rz_crypto_set_key(cry, data, 0, 0, RZ_CRYPTO_DIR_ENCRYPT), "an empty key is rejected");
		mu_assert_false(rz_crypto_update(cry, data, sizeof(data)), algos[i]);
		int size = -1;
		rz_crypto_get_output(cry, &size);
		mu_assert_eq(size, 0, "no output");
		rz_crypto_free(cry);
	}
	mu_end;
}

bool test_padding_overflow(void) {
	const char *algos[] = { "rc2", "serpent-ecb", "sm4-ecb" };
	const ut8 data[16] = { 1, 2, 3 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(algos); i++) {
		RzCrypto *cry = cipher_new(algos[i], data, 16, RZ_CRYPTO_DIR_ENCRYPT);
		mu_assert_notnull(cry, algos[i]);
		// The padded length does not fit into an int, so the input must not be read.
		mu_assert_false(rz_crypto_update(cry, data, INT_MAX - 3), algos[i]);
		rz_crypto_free(cry);
	}
	mu_end;
}

bool test_null_input(void) {
	const char *algos[] = { "rc2", "rc4", "rc6", "rol", "ror", "rot", "serpent-ecb", "xor", "sm4-ecb", "cps2" };
	const ut8 key[16] = { '1' };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(algos); i++) {
		int keylen = !strcmp(algos[i], "cps2") || !strcmp(algos[i], "rot") ? 8 : 16;
		RzCrypto *cry = cipher_new(algos[i], key, keylen, RZ_CRYPTO_DIR_ENCRYPT);
		mu_assert_notnull(cry, algos[i]);
		mu_assert_false(rz_crypto_update(cry, NULL, 16), algos[i]);
		// The callers finish without more input this way.
		rz_crypto_final(cry, NULL, 0);
		int size = -1;
		rz_crypto_get_output(cry, &size);
		mu_assert_eq(size, 0, "no output");
		rz_crypto_free(cry);
	}
	mu_end;
}

bool test_xor_replace_key(void) {
	RzCrypto *cry = cipher_new("xor", (const ut8 *)"ABCD", 4, RZ_CRYPTO_DIR_ENCRYPT);
	mu_assert_notnull(cry, "xor");
	mu_assert_true(rz_crypto_set_key(cry, (const ut8 *)"ab", 2, 0, RZ_CRYPTO_DIR_ENCRYPT), "second key");
	rz_crypto_update(cry, (const ut8 *)"abab", 4);
	mu_assert_memeq(rz_crypto_get_output(cry, NULL), (const ut8 *)"\0\0\0\0", 4, "second key is used");
	rz_crypto_free(cry);
	mu_end;
}

bool test_key_size(void) {
	const struct {
		const char *algo;
		int keylen;
		int size;
	} sizes[] = {
		{ "rc2", 16, 1024 }, { "rc4", 5, 5 }, { "rc6", 16, 16 }, { "rc6", 24, 24 }, { "rc6", 32, 32 },
		{ "rol", 3, 3 }, { "ror", 3, 3 }, { "rot", 1, 1 }, { "serpent-ecb", 24, 192 }, { "xor", 7, 7 },
		{ "sm4-ecb", 16, 16 }, { "cps2", 8, 8 }
	};
	const ut8 key[32] = { '1' };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(sizes); i++) {
		RzCrypto *cry = cipher_new(sizes[i].algo, key, sizes[i].keylen, RZ_CRYPTO_DIR_ENCRYPT);
		mu_assert_notnull(cry, sizes[i].algo);
		mu_assert_eq(cry->h->get_key_size(cry), sizes[i].size, sizes[i].algo);
		rz_crypto_free(cry);
	}
	mu_end;
}

bool test_rotate_direction(void) {
	const ut8 key[] = { 0, 1, 9, 7 };
	const ut8 data[] = { 0x81, 0x81, 0x81, 0x81, 0x01 };
	RzCrypto *cry = cipher_new("rol", key, 4, RZ_CRYPTO_DIR_ENCRYPT);
	mu_assert_true(rz_crypto_update(cry, data, 5), "rol");
	mu_assert_memeq(rz_crypto_get_output(cry, NULL), (const ut8 *)"\x81\x03\x03\xc0\x01", 5, "rol output");
	rz_crypto_set_key(cry, key, 4, 0, RZ_CRYPTO_DIR_DECRYPT);
	mu_assert_false(rz_crypto_update(cry, data, 5), "rol can't decrypt");
	rz_crypto_free(cry);

	cry = cipher_new("ror", key, 4, RZ_CRYPTO_DIR_ENCRYPT);
	mu_assert_true(rz_crypto_update(cry, data, 5), "ror");
	mu_assert_memeq(rz_crypto_get_output(cry, NULL), (const ut8 *)"\x81\xc0\xc0\x03\x01", 5, "ror output");
	rz_crypto_set_key(cry, key, 4, 0, RZ_CRYPTO_DIR_DECRYPT);
	mu_assert_false(rz_crypto_update(cry, data, 5), "ror can't decrypt");
	rz_crypto_free(cry);
	mu_end;
}

bool test_cps2_limits(void) {
	// Only the first 4 MiB are encrypted, the rest is byte-swapped.
	const int limit = 0x400000;
	const int len = limit + 4;
	const ut8 key[] = { 1, 2, 3, 4, 5, 6, 7, 8 };
	ut8 *data = calloc(1, len);
	mu_assert_notnull(data, "data");
	for (int i = 0; i < len; i++) {
		data[i] = i * 7;
	}
	RzCrypto *cry = cipher_new("cps2", key, 8, RZ_CRYPTO_DIR_ENCRYPT);
	mu_assert_notnull(cry, "cps2");
	mu_assert_true(rz_crypto_update(cry, data, len), "encrypt");
	int size = 0;
	const ut8 *output = rz_crypto_get_output(cry, &size);
	mu_assert_eq(size, len, "size");
	mu_assert_eq(output[limit], data[limit + 1], "byte-swapped");
	mu_assert_eq(output[limit + 1], data[limit], "byte-swapped");
	mu_assert_eq(output[limit + 2], data[limit + 3], "byte-swapped");
	mu_assert_eq(output[limit + 3], data[limit + 2], "byte-swapped");

	RzCrypto *back = cipher_new("cps2", key, 8, RZ_CRYPTO_DIR_DECRYPT);
	mu_assert_notnull(back, "cps2");
	mu_assert_true(rz_crypto_update(back, output, len), "decrypt");
	mu_assert_memeq(rz_crypto_get_output(back, NULL), data, len, "round trip");
	rz_crypto_free(back);
	rz_crypto_free(cry);
	free(data);
	mu_end;
}

bool all_tests() {
	mu_run_test(test_vectors);
	mu_run_test(test_sm4_vector);
	mu_run_test(test_rc4_one_shot);
	mu_run_test(test_rc4_update_continues);
	mu_run_test(test_rc2_partial_block);
	mu_run_test(test_rot_key_unterminated);
	mu_run_test(test_update_without_key);
	mu_run_test(test_padding_overflow);
	mu_run_test(test_null_input);
	mu_run_test(test_xor_replace_key);
	mu_run_test(test_key_size);
	mu_run_test(test_rotate_direction);
	mu_run_test(test_cps2_limits);
	return tests_passed != tests_run;
}

mu_main(all_tests)
