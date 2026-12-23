// SPDX-FileCopyrightText: 2023 Riccardo Schirone <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_crypto.h>
#include <rz_util.h>
#include "minunit.h"

bool test_use(void) {
	RzCrypto *cry = rz_crypto_new();
	rz_crypto_use(cry, "xor");
	rz_crypto_set_key(cry, (ut8 *)"ABCD", 4, 0, RZ_CRYPTO_DIR_ENCRYPT);
	rz_crypto_final(cry, (ut8 *)"ABCD", 4);
	mu_assert_memeq(rz_crypto_get_output(cry, NULL), (ut8 *)"\x00\x00\x00\x00", 4, "xor same msg is 0");
	rz_crypto_free(cry);
	mu_end;
}

bool test_multi_use(void) {
	RzCrypto *cry = rz_crypto_new();
	rz_crypto_use(cry, "xor");
	rz_crypto_set_key(cry, (ut8 *)"ABCD", 4, 0, RZ_CRYPTO_DIR_ENCRYPT);
	rz_crypto_final(cry, (ut8 *)"ABCD", 4);
	rz_crypto_reset(cry);
	rz_crypto_use(cry, "xor");
	rz_crypto_set_key(cry, (ut8 *)"ABCD", 4, 0, RZ_CRYPTO_DIR_DECRYPT);
	rz_crypto_update(cry, (ut8 *)"\x00\x00\x00\x00", 4);
	mu_assert_memeq(rz_crypto_get_output(cry, NULL), (ut8 *)"ABCD", 4, "xor with 0 is msg");
	rz_crypto_free(cry);
	mu_end;
}

bool test_base16_decrypt_unterminated(void) {
	// The input is not NUL-terminated and is followed by more hex digits.
	// Only the first 4 bytes must be decoded.
	const char data[] = "41424344454647484950";
	RzCrypto *cry = rz_crypto_new();
	mu_assert_true(rz_crypto_use(cry, "base16"), "use base16");
	mu_assert_true(rz_crypto_set_key(cry, NULL, 0, 0, RZ_CRYPTO_DIR_DECRYPT), "set key");
	mu_assert_true(rz_crypto_update(cry, (const ut8 *)data, 4), "update");
	int out_len = 0;
	const ut8 *out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, 2, "only 4 hex digits decoded");
	mu_assert_memeq(out, (const ut8 *)"AB", 2, "decoded bytes");
	rz_crypto_free(cry);
	mu_end;
}

bool test_base16_decrypt_odd(void) {
	// 47 nibbles: 24 decoded bytes, followed by the NUL terminator.
	char data[48];
	memset(data, '4', 47);
	data[47] = '\0';
	RzCrypto *cry = rz_crypto_new();
	mu_assert_true(rz_crypto_use(cry, "base16"), "use base16");
	mu_assert_true(rz_crypto_set_key(cry, NULL, 0, 0, RZ_CRYPTO_DIR_DECRYPT), "set key");
	mu_assert_true(rz_crypto_update(cry, (const ut8 *)data, 47), "update");
	int out_len = 0;
	const ut8 *out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, 24, "odd nibble count padded");
	mu_assert_eq(out[23], 0x40, "last byte padded with a 0 nibble");
	rz_crypto_free(cry);
	mu_end;
}

typedef struct {
	const char *algo;
	const char *key;
	const char *iv;
	const char *input;
	const char *output;
} CryptoVector;

static bool check_crypto(const CryptoVector *vector, const char *input, const char *output, int direction) {
	ut8 key[64] = { 0 }, iv[16] = { 0 }, data[64] = { 0 }, expected[64] = { 0 };
	int key_len = rz_hex_str2bin(vector->key, key);
	int data_len = rz_hex_str2bin(input, data);
	int expected_len = rz_hex_str2bin(output, expected);

	RzCrypto *cry = rz_crypto_new();
	mu_assert_true(rz_crypto_use(cry, vector->algo), vector->algo);
	mu_assert_true(rz_crypto_set_key(cry, key, key_len, 0, direction), "set key");
	mu_assert_eq(cry->h->get_key_size(cry), key_len, "key size");
	if (vector->iv) {
		int iv_len = rz_hex_str2bin(vector->iv, iv);
		mu_assert_true(rz_crypto_set_iv(cry, iv, iv_len), "set iv");
	}
	// Twice the same blocks for ECB, the parts of one message for CBC
	int half = vector->iv ? data_len / 2 : data_len;
	mu_assert_true(rz_crypto_update(cry, data, half), "update");
	mu_assert_true(rz_crypto_final(cry, vector->iv ? data + half : data, half), "final");
	int out_len = 0;
	const ut8 *out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, 2 * half, "output length");
	mu_assert_memeq(out, expected, half, "first output");
	mu_assert_memeq(out + half, vector->iv ? expected + half : expected, half, "second output");
	mu_assert_eq(expected_len, data_len, "length of the vector");
	rz_crypto_free(cry);
	return true;
}

static bool test_cipher_vectors(void) {
	static const CryptoVector vectors[] = {
		// FIPS 197, appendix C
		{ "aes-ecb", "000102030405060708090a0b0c0d0e0f", NULL,
			"00112233445566778899aabbccddeeff", "69c4e0d86a7b0430d8cdb78070b4c55a" },
		{ "aes-ecb", "000102030405060708090a0b0c0d0e0f1011121314151617", NULL,
			"00112233445566778899aabbccddeeff", "dda97ca4864cdfe06eaf70a0ec0d7191" },
		{ "aes-ecb", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", NULL,
			"00112233445566778899aabbccddeeff", "8ea2b7ca516745bfeafc49904b496089" },
		// NIST SP 800-38A, sections F.2.1, F.2.3 and F.2.5
		{ "aes-cbc", "2b7e151628aed2a6abf7158809cf4f3c", "000102030405060708090a0b0c0d0e0f",
			"6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51",
			"7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2" },
		{ "aes-cbc", "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b", "000102030405060708090a0b0c0d0e0f",
			"6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51",
			"4f021db243bc633d7178183a9fa071e8b4d9ada9ad7dedf4e5e738763f69145a" },
		{ "aes-cbc", "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", "000102030405060708090a0b0c0d0e0f",
			"6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51",
			"f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d" },
		// NIST SP 800-17, tables A.1 to A.4, and a worked example
		{ "des-ecb", "133457799bbcdff1", NULL, "0123456789abcdef", "85e813540f0ab405" },
		{ "des-ecb", "0101010101010101", NULL, "8000000000000000", "95f8a5e5dd31d900" },
		{ "des-ecb", "8001010101010101", NULL, "0000000000000000", "95a8d72813daa94d" },
		{ "des-ecb", "7ca110454a1a6e57", NULL, "01a1d6d039776742", "690f5b0d9a26939b" },
		// Vectors of Eric Young, published by Bruce Schneier
		{ "blowfish", "0000000000000000", NULL, "0000000000000000", "4ef997456198dd78" },
		{ "blowfish", "ffffffffffffffff", NULL, "ffffffffffffffff", "51866fd5b85ecb8a" },
		{ "blowfish", "7ca110454a1a6e57", NULL, "01a1d6d039776742", "59c68245eb05282b" },
		{ "blowfish", "f0e1d2c3b4a5968778695a4b3c2d1e0f0011223344556677", NULL, "fedcba9876543210", "05044b62fa52d080" },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(vectors); i++) {
		const CryptoVector *vector = &vectors[i];
		if (!check_crypto(vector, vector->input, vector->output, RZ_CRYPTO_DIR_ENCRYPT) ||
			!check_crypto(vector, vector->output, vector->input, RZ_CRYPTO_DIR_DECRYPT)) {
			return false;
		}
	}
	mu_end;
}

static bool test_des_permute_key_inv(void) {
	// Without parity bits, which get lost
	ut32 low = 0x12345678 & 0xfefefefe, high = 0x9abcdef0 & 0xfefefefe;
	ut32 key_low = low, key_high = high;
	rz_des_permute_key(&key_low, &key_high);
	mu_assert_eq((key_low | key_high) >> 28, 0, "56 bits");
	rz_des_permute_key_inv(&key_low, &key_high);
	mu_assert_eq(key_low, high, "exchanged high half");
	mu_assert_eq(key_high, low, "exchanged low half");
	mu_end;
}

static bool check_codec(const char *algo, const char *text, const char *encoded) {
	RzCrypto *cry = rz_crypto_new();
	mu_assert_true(rz_crypto_use(cry, algo), algo);
	mu_assert_true(rz_crypto_set_key(cry, NULL, 0, 0, RZ_CRYPTO_DIR_ENCRYPT), "set key");
	mu_assert_true(rz_crypto_update(cry, (const ut8 *)text, strlen(text)), "encode");
	int out_len = 0;
	const ut8 *out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, strlen(encoded), "encoded length");
	mu_assert_memeq(out, (const ut8 *)encoded, out_len, "encoded");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, algo), algo);
	mu_assert_true(rz_crypto_set_key(cry, NULL, 0, 0, RZ_CRYPTO_DIR_DECRYPT), "set key");
	mu_assert_true(rz_crypto_update(cry, (const ut8 *)encoded, strlen(encoded)), "decode");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, strlen(text), "decoded length");
	mu_assert_memeq(out, (const ut8 *)text, out_len, "decoded");
	rz_crypto_free(cry);
	return true;
}

static bool test_codec_vectors(void) {
	static const struct {
		const char *algo, *text, *encoded;
	} vectors[] = {
		// RFC 4648, section 10
		{ "base16", "foobar", "666f6f626172" },
		{ "base32", "fooba", "MZXW6YTB" },
		{ "base32", "foob", "MZXW6YQ=" },
		{ "base64", "foob", "Zm9vYg==" },
		{ "base64", "foobar", "Zm9vYmFy" },
		{ "base36", "\x01\x02", "76" },
		{ "base85", "Man sure.", "9jqo^F*2M7/c" },
		{ "base91", "test", "fPNKd" },
		// RFC 3492, section 7.1 (R)
		{ "punycode", "\xe3\x81\x9d\xe3\x81\xae\xe3\x82\xb9\xe3\x83\x94\xe3\x83\xbc\xe3\x83\x89\xe3\x81\xa7", "d9juau41awczczp" },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(vectors); i++) {
		if (!check_codec(vectors[i].algo, vectors[i].text, vectors[i].encoded)) {
			return false;
		}
	}
	mu_end;
}

static bool test_layout(void) {
	mu_assert_eq(rz_offsetof(RzCrypto, h), 0, "h");
	mu_assert_eq(rz_offsetof(RzCrypto, key), sizeof(void *), "key");
	mu_assert_eq(rz_offsetof(RzCrypto, iv), 2 * sizeof(void *), "iv");
	mu_assert_eq(rz_offsetof(RzCrypto, key_len), 3 * sizeof(void *), "key_len");
	mu_assert_eq(rz_offsetof(RzCrypto, output), 4 * sizeof(void *), "output");
	mu_assert_eq(rz_offsetof(RzCrypto, output_len), 5 * sizeof(void *), "output_len");
	mu_assert_eq(rz_offsetof(RzCrypto, output_size), 5 * sizeof(void *) + sizeof(int), "output_size");
	mu_assert_eq(rz_offsetof(RzCrypto, dir), 5 * sizeof(void *) + 2 * sizeof(int), "dir");
	mu_assert_eq(rz_offsetof(RzCrypto, plugins), rz_offsetof(RzCrypto, user) + sizeof(void *), "plugins");
	mu_assert_eq(sizeof(RzCrypto), rz_offsetof(RzCrypto, plugins) + sizeof(void *), "RzCrypto");
	mu_assert_eq(rz_offsetof(RzCryptoPlugin, get_key_size), 4 * sizeof(void *), "get_key_size");
	mu_assert_eq(rz_offsetof(RzCryptoPlugin, use), 9 * sizeof(void *), "use");
	mu_assert_eq(rz_offsetof(RzCryptoPlugin, fini), 11 * sizeof(void *), "fini");
	mu_assert_eq(sizeof(RzCryptoPlugin), 12 * sizeof(void *), "RzCryptoPlugin");
	mu_end;
}

static bool test_use_unknown(void) {
	RzCrypto *cry = rz_crypto_new();
	mu_assert_true(rz_crypto_use(cry, "aes-ecb"), "use aes-ecb");
	mu_assert_false(rz_crypto_use(cry, "unknown"), "use of an unknown algorithm");
	mu_assert_null(cry->h, "no algorithm selected");
	mu_assert_false(rz_crypto_set_key(cry, (const ut8 *)"0123456789abcdef", 16, 0, RZ_CRYPTO_DIR_ENCRYPT), "set key");
	rz_crypto_free(cry);
	mu_end;
}

static bool failing_use(const char *algo) {
	return !strcmp(algo, "failing");
}

static bool failing_init(RzCrypto *cry) {
	return false;
}

static bool test_use_failing_init(void) {
	RzCryptoPlugin plugin = {
		.name = "failing",
		.use = failing_use,
		.init = failing_init,
	};
	RzCrypto *cry = rz_crypto_new();
	mu_assert_true(rz_crypto_plugin_add(cry, &plugin), "add plugin");
	mu_assert_false(rz_crypto_use(cry, "failing"), "use without a previous algorithm");
	mu_assert_null(cry->h, "no algorithm selected");
	mu_assert_true(rz_crypto_use(cry, "des-ecb"), "use des-ecb");
	mu_assert_false(rz_crypto_use(cry, "failing"), "use after another algorithm");
	mu_assert_null(cry->h, "no algorithm selected");
	mu_assert_true(rz_crypto_plugin_del(cry, &plugin), "delete plugin");
	rz_crypto_free(cry);
	mu_end;
}

static bool test_use_incomplete_plugin(void) {
	RzCryptoPlugin plugin = { .name = "incomplete" };
	RzCrypto *cry = rz_crypto_new();
	mu_assert_true(rz_crypto_plugin_add(cry, &plugin), "add plugin");
	mu_assert_false(rz_crypto_use(cry, "incomplete"), "plugin without use");
	mu_assert_true(rz_crypto_plugin_del(cry, &plugin), "delete plugin");
	rz_crypto_free(cry);
	mu_end;
}

static bool test_delete_used_plugin(void) {
	RzCrypto *cry = rz_crypto_new();
	mu_assert_true(rz_crypto_use(cry, "base64"), "use base64");
	mu_assert_true(rz_crypto_plugin_del(cry, cry->h), "delete a plugin without fini");
	mu_assert_null(cry->h, "no algorithm selected");
	mu_assert_false(rz_crypto_use(cry, "base64"), "use of the deleted plugin");
	mu_assert_true(rz_crypto_use(cry, "aes-cbc"), "use aes-cbc");
	mu_assert_true(rz_crypto_plugin_del(cry, cry->h), "delete a plugin with fini");
	mu_assert_null(cry->h, "no algorithm selected");
	rz_crypto_free(cry);
	mu_end;
}

static bool test_append_limits(void) {
	RzCrypto *cry = rz_crypto_new();
	mu_assert_eq(rz_crypto_append(cry, (const ut8 *)"abc", 3), 3, "append");
	mu_assert_eq(rz_crypto_append(cry, (const ut8 *)"abc", -1), 0, "negative length");
	int out_len = 0;
	mu_assert_memeq(rz_crypto_get_output(cry, &out_len), (const ut8 *)"abc", 3, "output is kept");
	mu_assert_eq(out_len, 3, "length is kept");

	// The length of the output does not fit in an int
	cry->output_len = ST32_MAX - 1;
	mu_assert_eq(rz_crypto_append(cry, (const ut8 *)"abc", 3), 0, "output too long");
	mu_assert_null(rz_crypto_get_output(cry, &out_len), "incomplete output is dropped");
	mu_assert_eq(out_len, 0, "incomplete output is dropped");
	mu_assert_eq(rz_crypto_append(cry, (const ut8 *)"abc", 3), 0, "append to incomplete output");
	mu_assert_null(rz_crypto_get_output(cry, NULL), "output stays incomplete");

	rz_crypto_reset(cry);
	mu_assert_eq(rz_crypto_append(cry, (const ut8 *)"", 0), 0, "append nothing after reset");
	mu_assert_notnull(rz_crypto_get_output(cry, &out_len), "empty output after reset");
	mu_assert_eq(rz_crypto_append(cry, (const ut8 *)"abc", 3), 3, "append after reset");
	mu_assert_memeq(rz_crypto_get_output(cry, &out_len), (const ut8 *)"abc", 3, "output after reset");
	rz_crypto_free(cry);
	mu_end;
}

static bool test_null_input(void) {
	const char *algos[] = { "aes-ecb", "aes-cbc", "des-ecb", "blowfish", "base16", "base32", "base36", "base64", "base85", "base91", "punycode" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(algos); i++) {
		RzCrypto *cry = rz_crypto_new();
		mu_assert_true(rz_crypto_use(cry, algos[i]), algos[i]);
		int key_len = strcmp(algos[i], "des-ecb") ? 16 : 8;
		mu_assert_true(rz_crypto_set_key(cry, (const ut8 *)"0123456789abcdef", key_len, 0, RZ_CRYPTO_DIR_DECRYPT), algos[i]);
		rz_crypto_set_iv(cry, (const ut8 *)"0123456789abcdef", 16);
		mu_assert_false(rz_crypto_update(cry, NULL, 8), algos[i]);
		rz_crypto_final(cry, NULL, 0);
		int out_len = -1;
		rz_crypto_get_output(cry, &out_len);
		mu_assert_eq(out_len, 0, algos[i]);
		rz_crypto_free(cry);
	}
	mu_end;
}

static bool test_aes_without_key(void) {
	RzCrypto *cry = rz_crypto_new();
	mu_assert_true(rz_crypto_use(cry, "aes-ecb"), "use aes-ecb");
	mu_assert_false(rz_crypto_update(cry, (const ut8 *)"0123456789abcdef", 16), "no key");
	mu_assert_false(rz_crypto_set_key(cry, (const ut8 *)"0123", 4, 0, RZ_CRYPTO_DIR_ENCRYPT), "invalid key");
	mu_assert_false(rz_crypto_update(cry, (const ut8 *)"0123456789abcdef", 16), "still no key");
	mu_assert_true(rz_crypto_use(cry, "aes-cbc"), "use aes-cbc");
	mu_assert_true(rz_crypto_set_iv(cry, (const ut8 *)"0123456789abcdef", 16), "set iv");
	mu_assert_false(rz_crypto_update(cry, (const ut8 *)"0123456789abcdef", 16), "no key");
	int out_len = -1;
	rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, 0, "no output");
	rz_crypto_free(cry);
	mu_end;
}

static bool test_aes_cbc_decrypt_partial(void) {
	const char *key = "0123456789abcdef";
	ut8 *data = malloc(17);
	memset(data, 'A', 17);
	RzCrypto *cry = rz_crypto_new();
	mu_assert_true(rz_crypto_use(cry, "aes-cbc"), "use aes-cbc");
	mu_assert_true(rz_crypto_set_key(cry, (const ut8 *)key, 16, 0, RZ_CRYPTO_DIR_DECRYPT), "set key");
	mu_assert_true(rz_crypto_set_iv(cry, (const ut8 *)key, 16), "set iv");
	mu_assert_true(rz_crypto_update(cry, data, 17), "partial last block");
	mu_assert_true(rz_crypto_update(cry, data, 16), "next block");

	// The next block is chained with the padded one
	ut8 padded[48] = { 0 };
	memset(padded, 'A', 17);
	padded[17] = 8;
	memset(padded + 32, 'A', 16);
	RzCrypto *expected = rz_crypto_new();
	mu_assert_true(rz_crypto_use(expected, "aes-cbc"), "use aes-cbc");
	mu_assert_true(rz_crypto_set_key(expected, (const ut8 *)key, 16, 0, RZ_CRYPTO_DIR_DECRYPT), "set key");
	mu_assert_true(rz_crypto_set_iv(expected, (const ut8 *)key, 16), "set iv");
	mu_assert_true(rz_crypto_update(expected, padded, 48), "padded input");
	int out_len = 0, expected_len = 0;
	const ut8 *out = rz_crypto_get_output(cry, &out_len);
	const ut8 *expected_out = rz_crypto_get_output(expected, &expected_len);
	mu_assert_eq(out_len, 48, "output length");
	mu_assert_eq(expected_len, 48, "expected length");
	mu_assert_memeq(out, expected_out, 48, "output");
	rz_crypto_free(expected);
	rz_crypto_free(cry);
	free(data);
	mu_end;
}

static bool test_base64_decrypt_padding_only(void) {
	ut8 *data = malloc(1);
	*data = '=';
	RzCrypto *cry = rz_crypto_new();
	mu_assert_true(rz_crypto_use(cry, "base64"), "use base64");
	mu_assert_true(rz_crypto_set_key(cry, NULL, 0, 0, RZ_CRYPTO_DIR_DECRYPT), "set key");
	mu_assert_true(rz_crypto_update(cry, data, 1), "update");
	int out_len = -1;
	rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, 0, "nothing decoded");
	rz_crypto_free(cry);
	free(data);
	mu_end;
}

static bool test_base91_large(void) {
	const int size = 100000;
	ut8 *data = malloc(size);
	for (int i = 0; i < size; i++) {
		data[i] = (ut8)(i * 31 + (i >> 8));
	}
	RzCrypto *cry = rz_crypto_new();
	mu_assert_true(rz_crypto_use(cry, "base91"), "use base91");
	mu_assert_true(rz_crypto_set_key(cry, NULL, 0, 0, RZ_CRYPTO_DIR_ENCRYPT), "set key");
	mu_assert_true(rz_crypto_update(cry, data, size), "encode");
	int encoded_len = 0;
	const ut8 *out = rz_crypto_get_output(cry, &encoded_len);
	mu_assert_true(encoded_len > size, "encoded length");
	ut8 *encoded = rz_mem_dup(out, encoded_len);

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "base91"), "use base91");
	mu_assert_true(rz_crypto_set_key(cry, NULL, 0, 0, RZ_CRYPTO_DIR_DECRYPT), "set key");
	mu_assert_true(rz_crypto_update(cry, encoded, encoded_len), "decode");
	int out_len = 0;
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, size, "decoded length");
	mu_assert_memeq(out, data, size, "decoded data");
	rz_crypto_free(cry);
	free(encoded);
	free(data);
	mu_end;
}

static bool test_punycode_invalid(void) {
	RzCrypto *cry = rz_crypto_new();
	mu_assert_true(rz_crypto_use(cry, "punycode"), "use punycode");
	mu_assert_true(rz_crypto_set_key(cry, NULL, 0, 0, RZ_CRYPTO_DIR_DECRYPT), "set key");
	mu_assert_false(rz_crypto_update(cry, (const ut8 *)"abc-\xff", 5), "invalid punycode");
	mu_assert_true(rz_crypto_set_key(cry, NULL, 0, 0, RZ_CRYPTO_DIR_ENCRYPT), "set key");
	mu_assert_false(rz_crypto_update(cry, (const ut8 *)"abc\xff", 4), "invalid UTF-8");
	int out_len = -1;
	rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, 0, "no output");
	rz_crypto_free(cry);
	mu_end;
}

static bool test_blowfish_invalid(void) {
	RzCrypto *cry = rz_crypto_new();
	mu_assert_true(rz_crypto_use(cry, "blowfish"), "use blowfish");
	mu_assert_false(rz_crypto_set_key(cry, (const ut8 *)"", 0, 0, RZ_CRYPTO_DIR_ENCRYPT), "empty key");
	mu_assert_false(rz_crypto_set_key(cry, (const ut8 *)"", -1, 0, RZ_CRYPTO_DIR_ENCRYPT), "empty string as key");
	mu_assert_true(rz_crypto_set_key(cry, (const ut8 *)"key", 3, 0, RZ_CRYPTO_DIR_ENCRYPT), "set key");
	mu_assert_false(rz_crypto_update(cry, (const ut8 *)"hello", 5), "encrypt a partial block");
	mu_assert_true(rz_crypto_set_key(cry, (const ut8 *)"key", 3, 0, RZ_CRYPTO_DIR_DECRYPT), "set key");
	mu_assert_false(rz_crypto_update(cry, (const ut8 *)"hello", 5), "decrypt a partial block");
	int out_len = -1;
	rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, 0, "no output");
	rz_crypto_free(cry);
	mu_end;
}

bool all_tests() {
	mu_run_test(test_use);
	mu_run_test(test_multi_use);
	mu_run_test(test_base16_decrypt_unterminated);
	mu_run_test(test_base16_decrypt_odd);
	mu_run_test(test_layout);
	mu_run_test(test_cipher_vectors);
	mu_run_test(test_des_permute_key_inv);
	mu_run_test(test_codec_vectors);
	mu_run_test(test_use_unknown);
	mu_run_test(test_use_failing_init);
	mu_run_test(test_use_incomplete_plugin);
	mu_run_test(test_delete_used_plugin);
	mu_run_test(test_append_limits);
	mu_run_test(test_null_input);
	mu_run_test(test_aes_without_key);
	mu_run_test(test_aes_cbc_decrypt_partial);
	mu_run_test(test_base64_decrypt_padding_only);
	mu_run_test(test_base91_large);
	mu_run_test(test_punycode_invalid);
	mu_run_test(test_blowfish_invalid);
	return tests_passed != tests_run;
}

mu_main(all_tests)
