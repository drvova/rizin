// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <rz_hash.h>
#include "minunit.h"

typedef struct {
	const ut8 *input;
	size_t input_size;
	const char *algo;
	const char *expected;
} hash_data_t;

typedef struct {
	const ut8 *input;
	size_t input_size;
	const ut8 *key;
	size_t key_size;
	const char *algo;
	const char *expected;
} hmac_data_t;

static hmac_data_t hmacs_to_test[] = {
#define INDATA(v, x) .v = (ut8 *)(x), .v##_size = (sizeof(x) - 1)
	{ INDATA(input, "HelloWorld"), INDATA(key, "SuperSecretKeyWithSoManyWordsThatCouldBeBad"), .algo = "md4", .expected = "5110f44d655399f9e0e9bc0182eac2ff" },
	{ INDATA(input, "HelloWorld"), INDATA(key, "SuperSecretKeyWithSoManyWordsThatCouldBeBad"), .algo = "md5", .expected = "d281b8d617a0917ba067048227a94833" },
	{ INDATA(input, "HelloWorld"), INDATA(key, "SuperSecretKeyWithSoManyWordsThatCouldBeBad"), .algo = "sha1", .expected = "1c6989f139c68b7f55ecf88c4a288b6a45062894" },
	{ INDATA(input, "HelloWorld"), INDATA(key, "SuperSecretKeyWithSoManyWordsThatCouldBeBad"), .algo = "sha256", .expected = "f44d2995b9a376a8bfa5250144e16970f0a4b11684c7dafd8b70718bcbd87bd9" },
	{ INDATA(input, "HelloWorld"), INDATA(key, "SuperSecretKeyWithSoManyWordsThatCouldBeBad"), .algo = "sha384", .expected = "726c71ed3a2f057c71b4c8bc4e2b0c53fa16e93671c45bb9587eb3f30468c3b56b2fe8845e7acf2b49fc68f6e3942040" },
	{ INDATA(input, "HelloWorld"), INDATA(key, "SuperSecretKeyWithSoManyWordsThatCouldBeBad"), .algo = "sha512", .expected = "610c4763276013ae15bdc3896cc9397027d3b69cd6b450e13a872c529750dd135e0ead3b23a3a4bde0e31d851eac33c0eb800dd9741235845c4ac1d8b51d6696" },
	{ INDATA(input, "HelloWorld"), INDATA(key, "SuperSecretKeyWithSoManyWordsThatCouldBeBad"), .algo = "sha3-224", .expected = "1d6f2333df4a435fb48ddb6df3e81a613b8f0b348ea45da6a2465bf3" },
	{ INDATA(input, "HelloWorld"), INDATA(key, "SuperSecretKeyWithSoManyWordsThatCouldBeBad"), .algo = "sha3-256", .expected = "742e23a9e17b9a712b283e2d280caa7d43c9e298656f37c4744096c194914614" },
	{ INDATA(input, "HelloWorld"), INDATA(key, "SuperSecretKeyWithSoManyWordsThatCouldBeBad"), .algo = "sha3-384", .expected = "1285af685ffd58fd556260ce5efe4e72e8232abd293a3d46bedb1fc68f8562acd62f5929cfb833390a8499726416e5a4" },
	{ INDATA(input, "HelloWorld"), INDATA(key, "SuperSecretKeyWithSoManyWordsThatCouldBeBad"), .algo = "sha3-512", .expected = "1919c4d0c58ab2375dc9b5aa8170a026db42e15b7d32cd89e3d55f302ddff13913c51fa99b715f7caa8bdb35eb504bbaa60041f0b4ae834648f398a0fd82a74c" },
	{ INDATA(input, "HelloWorld"), INDATA(key, "SuperSecretKeyWithSoManyWordsThatCouldBeBad"), .algo = "keccak-256", .expected = "5f606149b835b63bd33aba780307a8e1e50e7639632889b53af007eee5da2e4e" },
	{ INDATA(input, "HelloWorld"), INDATA(key, "SuperSecretKeyWithSoManyWordsThatCouldBeBad"), .algo = "keccak-384", .expected = "bd32febc09355ac121869071c0c7430f8439d6f1b8ceb61e7f63e9b44416d0cced61dc48859da85cb1f33de8c69464c7" },
	{ INDATA(input, "HelloWorld"), INDATA(key, "SuperSecretKeyWithSoManyWordsThatCouldBeBad"), .algo = "keccak-512", .expected = "405a62c2b44156181c8a786a8b7758039f962adb70df5b88061c429856c210373ec9adfae0b7968b4c2d0c87ca6dfe1cd972eae45f765507752e09855b934bb6" },
#undef INDATA
};

static hash_data_t hashes_to_test[] = {
#define INDATA(x) .input = (ut8 *)(x), .input_size = (sizeof(x) - 1)
	{ INDATA("password"), .algo = "md2", .expected = "f03881a88c6e39135f0ecc60efd609b9" },
	{ INDATA("password"), .algo = "md4", .expected = "8a9d093f14f8701df17732b2bb182c74" },
	{ INDATA("password"), .algo = "md5", .expected = "5f4dcc3b5aa765d61d8327deb882cf99" },
	{ INDATA("password"), .algo = "sha1", .expected = "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8" },
	{ INDATA("password"), .algo = "sha256", .expected = "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8" },
	{ INDATA("password"), .algo = "sha384", .expected = "a8b64babd0aca91a59bdbb7761b421d4f2bb38280d3a75ba0f21f2bebc45583d446c598660c94ce680c47d19c30783a7" },
	{ INDATA("password"), .algo = "sha512", .expected = "b109f3bbbc244eb82441917ed06d618b9008dd09b3befd1b5e07394c706a8bb980b1d7785e5976ec049b46df5f1326af5a2ea6d103fd07c95385ffab0cacbc86" },
	{ INDATA("password"), .algo = "sha3-224", .expected = "c3f847612c3780385a859a1993dfd9fe7c4e6d7f477148e527e9374c" },
	{ INDATA("password"), .algo = "sha3-256", .expected = "c0067d4af4e87f00dbac63b6156828237059172d1bbeac67427345d6a9fda484" },
	{ INDATA("password"), .algo = "sha3-384", .expected = "9c1565e99afa2ce7800e96a73c125363c06697c5674d59f227b3368fd00b85ead506eefa90702673d873cb2c9357eafc" },
	{ INDATA("password"), .algo = "sha3-512", .expected = "e9a75486736a550af4fea861e2378305c4a555a05094dee1dca2f68afea49cc3a50e8de6ea131ea521311f4d6fb054a146e8282f8e35ff2e6368c1a62e909716" },
	{ INDATA("password"), .algo = "murmur3-x86-32", .expected = "7cc00d26" },
	{ INDATA("password"), .algo = "murmur3-x86-128", .expected = "695a03df695a03df5bcfb52d38c8196c" },
	{ INDATA("password"), .algo = "murmur3-x64-128", .expected = "4f345112bc5a9590d5bd0cde2957bf46" },
	{ INDATA("password"), .algo = "keccak-256", .expected = "b68fe43f0d1a0d7aef123722670be50268e15365401c442f8806ef83b612976b" },
	{ INDATA("password"), .algo = "keccak-384", .expected = "e0779e9bb200a589bc70e499a9f7db1006e181519394990ef41800bebe452c23b4a8372fd89df8d5e0d951af240be7bc" },
	{ INDATA("password"), .algo = "keccak-512", .expected = "a6818b8188b36c44d17784c5551f63accc5deaf8786f9d0ad1ae3cd8d887cbab4f777286dbb315fb14854c8774dc0d10b5567e4a705536cc2a1d61ec0a16a7a6" },
	{ INDATA("password"), .algo = "shake-128", .expected = "0ac28ef634f3a8415ae5ef6e614bf11f1a18df4d1fa05a4dd1e6a0acd93bfc57" },
	{ INDATA("password"), .algo = "shake-256", .expected = "a5ee08f8e3abe7d592f6de77f1d3298a1149eba68b97f091c90b7736a1be63ab2d425f94c5346cac64807f20f654c5ad9063a4d12902c5e45533491215754883" },
	{ INDATA("password"), .algo = "sm3", .expected = "08594e140bcc046e345325435218f67a85c38c63de6443b197b544d70ee62f26" },
	{ INDATA(""), .algo = "md2", .expected = "8350e5a3e24c153df2275c9f80692773" },
	{ INDATA(""), .algo = "md4", .expected = "31d6cfe0d16ae931b73c59d7e0c089c0" },
	{ INDATA(""), .algo = "md5", .expected = "d41d8cd98f00b204e9800998ecf8427e" },
	{ INDATA(""), .algo = "sha1", .expected = "da39a3ee5e6b4b0d3255bfef95601890afd80709" },
	{ INDATA(""), .algo = "sha256", .expected = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" },
	{ INDATA(""), .algo = "sm3", .expected = "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b" },
	{ INDATA("12345678901234567890123456789012345678901234567890123456789012345678901234567890"), .algo = "md2", .expected = "d5976f79d83d3a0dc9806c3c66f3efd8" },
	{ INDATA("12345678901234567890123456789012345678901234567890123456789012345678901234567890"), .algo = "md4", .expected = "e33b4ddc9c38f2199c3e7b164fcc0536" },
	{ INDATA("12345678901234567890123456789012345678901234567890123456789012345678901234567890"), .algo = "md5", .expected = "57edf4a22be3c955ac49da2e2107b67a" },
	{ INDATA("0123456789abcdef0123456789abcdef"), .algo = "md2", .expected = "47c291dfc979fbae4a75cd477bc96cdd" },
	{ INDATA("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"), .algo = "sha1", .expected = "84983e441c3bd26ebaae4aa1f95129e5e54670f1" },
	{ INDATA("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"), .algo = "sha256", .expected = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1" },
	{ INDATA("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"), .algo = "sha384", .expected = "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039" },
	{ INDATA("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"), .algo = "sha512", .expected = "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909" },
	{ INDATA("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"), .algo = "sha3-224", .expected = "543e6868e1666c1a643630df77367ae5a62a85070a51c14cbf665cbc" },
	{ INDATA("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"), .algo = "sha3-256", .expected = "916f6061fe879741ca6469b43971dfdb28b1a32dc36cb3254e812be27aad1d18" },
	{ INDATA("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"), .algo = "sha3-384", .expected = "79407d3b5916b59c3e30b09822974791c313fb9ecc849e406f23592d04f625dc8c709b98b43b3852b337216179aa7fc7" },
	{ INDATA("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"), .algo = "sha3-512", .expected = "afebb2ef542e6579c50cad06d2e578f9f8dd6881d7dc824d26360feebf18a4fa73e3261122948efcfd492e74e82e2189ed0fb440d187f382270cb455f21dd185" },
	{ INDATA("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"), .algo = "keccak-256", .expected = "f519747ed599024f3882238e5ab43960132572b7345fbeb9a90769dafd21ad67" },
	{ INDATA("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"), .algo = "keccak-384", .expected = "cc063f34685135368b34f7449108f6d10fa727b09d696ec5331771da46a923b6c34dbd1d4f77e595689c1f3800681c28" },
	{ INDATA("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"), .algo = "keccak-512", .expected = "ac2fb35251825d3aa48468a9948c0a91b8256f6d97d8fa4160faff2dd9dfcc24f3f1db7a983dad13d53439ccac0b37e24037e7b95f80f59f37a2f683c4ba4682" },
	{ INDATA("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"), .algo = "shake-128", .expected = "7b6df6ff181173b6d7898d7ff63fb07b7c237daf471a5ae5602adbccef9ccf4b" },
	{ INDATA("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"), .algo = "shake-256", .expected = "98be04516c04cc73593fef3ed0352ea9f6443942d6950e29a372a681c3deaf4535423709b02843948684e029010badcc0acd8303fc85fdad3eabf4f78cae1656" },
	{ INDATA("abcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcd"), .algo = "sm3", .expected = "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732" },
	{ INDATA("password"), .algo = "blake3", .expected = "7f2611ba158b6dcea4a69c229c303358c5e04493abeadee106a4bfa464d55787" },
	{ INDATA("password"), .algo = "blake2b", .expected = "7c863950ac93c93692995e4732ce1e1466ad74a775352ffbaaf2a4a4ce9b549d0b414a1f3150452be6c7c72c694a7cb46f76452917298d33e67611f0a42addb8" },
	{ INDATA("password"), .algo = "blake2bp", .expected = "080da63448654deb2826ef1ba1d64757a86f4c244f2133b5d6d8f469d002817c13b84f8f13267a7e184e7376e4ba5474fe7d54d9c3f673db98082d3a474f7841" },
	{ INDATA("password"), .algo = "blake2xb", .expected = "67847f0ef823e963181c83c5e509d951eb4a1a913630712669305358e870af17e414adcd1c008c74d22df605f3cd62a754dfd89686685391a0ed00b955666b7f" },
	{ INDATA("password"), .algo = "blake2s", .expected = "4c81099df884bd6e14a639d648bccd808512e48af211ae4f44d545ea6d5e5f2b" },
	{ INDATA("password"), .algo = "blake2sp", .expected = "6aa61cf2fe9824e67d30317c353e4b6f9ecd6203db5b7679c9a1ceaab787f1b8" },
	{ INDATA("password"), .algo = "blake2xs", .expected = "666e7dfa9ce67d0b762f8abb4a66d361d744682f8df50d37cdb62ee469ad9b55" },
	{ INDATA("password"), .algo = "fletcher8", .expected = "76" },
	{ INDATA("password"), .algo = "fletcher16", .expected = "7698" },
	{ INDATA("password"), .algo = "fletcher32", .expected = "cda87d23" },
	{ INDATA("password"), .algo = "fletcher64", .expected = "e7d0e5d75732594b" },
	{ INDATA("password"), .algo = "fnv1a", .expected = "364b5f18" },
	{ INDATA("password"), .algo = "jenkins", .expected = "08d63509" },
	{ INDATA("password"), .algo = "adler32", .expected = "7403910f" },
	{ INDATA("password"), .algo = "crc8smbus", .expected = "4f" },
	{ INDATA("password"), .algo = "crc8cdma2000", .expected = "d6" },
	{ INDATA("password"), .algo = "crc8darc", .expected = "57" },
	{ INDATA("password"), .algo = "crc8dvbs2", .expected = "b0" },
	{ INDATA("password"), .algo = "crc8ebu", .expected = "ff" },
	{ INDATA("password"), .algo = "crc8icode", .expected = "8e" },
	{ INDATA("password"), .algo = "crc8itu", .expected = "1a" },
	{ INDATA("password"), .algo = "crc8maxim", .expected = "b5" },
	{ INDATA("password"), .algo = "crc8rohc", .expected = "f1" },
	{ INDATA("password"), .algo = "crc8wcdma", .expected = "ad" },
	{ INDATA("password"), .algo = "crc15can", .expected = "2dbc" },
	{ INDATA("password"), .algo = "crc16", .expected = "c877" },
	{ INDATA("password"), .algo = "crc16citt", .expected = "147a" },
	{ INDATA("password"), .algo = "crc16usb", .expected = "3cc8" },
	{ INDATA("password"), .algo = "crc16hdlc", .expected = "55a1" },
	{ INDATA("password"), .algo = "crc16augccitt", .expected = "c47d" },
	{ INDATA("password"), .algo = "crc16buypass", .expected = "7e5b" },
	{ INDATA("password"), .algo = "crc16cdma2000", .expected = "c1f8" },
	{ INDATA("password"), .algo = "crc16dds110", .expected = "70bb" },
	{ INDATA("password"), .algo = "crc16dectr", .expected = "c868" },
	{ INDATA("password"), .algo = "crc16dectx", .expected = "c869" },
	{ INDATA("password"), .algo = "crc16dnp", .expected = "8237" },
	{ INDATA("password"), .algo = "crc16en13757", .expected = "17f7" },
	{ INDATA("password"), .algo = "crc16genibus", .expected = "eb85" },
	{ INDATA("password"), .algo = "crc16maxim", .expected = "3788" },
	{ INDATA("password"), .algo = "crc16mcrf4xx", .expected = "aa5e" },
	{ INDATA("password"), .algo = "crc16riello", .expected = "8b92" },
	{ INDATA("password"), .algo = "crc16t10dif", .expected = "fe6b" },
	{ INDATA("password"), .algo = "crc16teledisk", .expected = "06b3" },
	{ INDATA("password"), .algo = "crc16tms37157", .expected = "d6a5" },
	{ INDATA("password"), .algo = "crca", .expected = "83e8" },
	{ INDATA("password"), .algo = "crc16kermit", .expected = "d6d2" },
	{ INDATA("password"), .algo = "crc16modbus", .expected = "c337" },
	{ INDATA("password"), .algo = "crc16x25", .expected = "55a1" },
	{ INDATA("password"), .algo = "crc16xmodem", .expected = "2544" },
	{ INDATA("password"), .algo = "crc24", .expected = "00c0b593" },
	{ INDATA("password"), .algo = "crc32", .expected = "35c246d5" },
	{ INDATA("password"), .algo = "crc32ecma267", .expected = "c052c9e1" },
	{ INDATA("password"), .algo = "crc32c", .expected = "7c3e8628" },
	{ INDATA("password"), .algo = "crc32bzip2", .expected = "4fa7edbb" },
	{ INDATA("password"), .algo = "crc32d", .expected = "e9eca318" },
	{ INDATA("password"), .algo = "crc32mpeg2", .expected = "b0581244" },
	{ INDATA("password"), .algo = "crc32posix", .expected = "26a356e2" },
	{ INDATA("password"), .algo = "crc32q", .expected = "6f0ccd44" },
	{ INDATA("password"), .algo = "crc32jamcrc", .expected = "ca3db92a" },
	{ INDATA("password"), .algo = "crc32xfer", .expected = "d393113f" },
	{ INDATA("password"), .algo = "crc64", .expected = "d58a75cf65cbba3c" },
	{ INDATA("password"), .algo = "crc64ecma182", .expected = "d58a75cf65cbba3c" },
	{ INDATA("password"), .algo = "crc64we", .expected = "d6d9348dc305ec51" },
	{ INDATA("password"), .algo = "crc64xz", .expected = "973e3e8df55a98d9" },
	{ INDATA("password"), .algo = "crc64iso", .expected = "f07dcc2aac6c740e" },
	{ INDATA("password"), .algo = "xor8", .expected = "1f" },
	{ INDATA("password"), .algo = "xor16", .expected = "740f" },
	{ INDATA("password"), .algo = "xxhash32", .expected = "ed6c6c10" },
	{ INDATA("password"), .algo = "xxhash64", .expected = "90007daf3980ef1f" },
	{ INDATA("password"), .algo = "parity", .expected = "01" },
	{ INDATA("password"), .algo = "entropy", .expected = "2.75000000" },
	{ INDATA("password"), .algo = "entropy_fract", .expected = "0.91666667" },
	{ INDATA("a"), .algo = "entropy_fract", .expected = "0.00000000" },
	{ INDATA("password"), .algo = "mod255", .expected = "76000000" },
	{ INDATA("\xff\xff"), .algo = "mod255", .expected = "00000000" },
	{ INDATA("abcdefgh"), .algo = "temperature", .expected = "1.00000000" },
	{ INDATA("a"), .algo = "temperature", .expected = "0.00000000" },
	{ INDATA("password"), .algo = "chisquare", .expected = "312.00000000" },
	{ INDATA("admin"), .algo = "chisquare", .expected = "251.00000000" },
	{ INDATA("password"), .algo = "ioc", .expected = "0.03571429" },
	{ INDATA("admin"), .algo = "ioc", .expected = "0.00000000" },
	{ INDATA("password"), .algo = "minentropy", .expected = "2.00000000" },
	{ INDATA("admin"), .algo = "minentropy", .expected = "2.32192809" },
	{ INDATA("password"), .algo = "serialcorr", .expected = "-0.16463233" },
	{ INDATA("admin"), .algo = "serialcorr", .expected = "-0.18296530" }
#undef INDATA
};

bool test_message_digest_configure() {
	bool boolean;
	RzHashCfg *md = NULL;
	RzHash *rh = rz_hash_new();

	md = rz_hash_cfg_new(rh);
	mu_assert_notnull(md, "rz_hash_cfg_new");

	boolean = rz_hash_cfg_configure(md, "gibberish");
	mu_assert_false(boolean, "rz_hash_cfg_configure 'gibberish'");

	boolean = rz_hash_cfg_configure(md, "");
	mu_assert_false(boolean, "rz_hash_cfg_configure ''");

	boolean = rz_hash_cfg_configure(md, "md5");
	mu_assert_true(boolean, "rz_hash_cfg_configure 'md5'");

	boolean = rz_hash_cfg_configure(md, "sha1");
	mu_assert_true(boolean, "rz_hash_cfg_configure 'sha1'");

	boolean = rz_hash_cfg_configure(md, "sha1");
	mu_assert_false(boolean, "rz_hash_cfg_configure 'sha1' again");

	boolean = rz_hash_cfg_configure(md, "all");
	mu_assert_false(boolean, "rz_hash_cfg_configure can't configure 'all' when other algos has been configured");

	rz_hash_cfg_free(md);

	md = rz_hash_cfg_new_with_algo2(rh, "gibberish");
	mu_assert_null(md, "rz_hash_cfg_new_with_algo2 with gibberish algo");

	md = rz_hash_cfg_new_with_algo2(rh, "");
	mu_assert_null(md, "rz_hash_cfg_new_with_algo2 with '' algo");

	rz_hash_free(rh);
	mu_end;
}

bool test_message_digest_hmac_stringified() {
	char message[256];
	char *result = NULL;
	bool boolean;
	RzHashSize size;
	RzHashCfg *md = NULL;
	RzHash *rh = rz_hash_new();

	for (size_t i = 0; i < RZ_ARRAY_SIZE(hmacs_to_test); ++i) {
		hmac_data_t *hd = &hmacs_to_test[i];

		md = rz_hash_cfg_new_with_algo(rh, hd->algo, hd->key, hd->key_size);
		snprintf(message, sizeof(message), "rz_hash_cfg_new_with_algo hmac-%s digest", hd->algo);
		mu_assert_notnull(md, message);

		boolean = rz_hash_cfg_update(md, hd->input, hd->input_size);
		snprintf(message, sizeof(message), "rz_hash_cfg_update hmac-%s digest", hd->algo);
		mu_assert_true(boolean, message);

		boolean = rz_hash_cfg_final(md);
		snprintf(message, sizeof(message), "rz_hash_cfg_final hmac-%s digest", hd->algo);
		mu_assert_true(boolean, message);

		result = rz_hash_cfg_get_result_string(md, hd->algo, &size, false);
		snprintf(message, sizeof(message), "rz_hash_cfg_get_result_string hmac-%s digest", hd->algo);
		mu_assert_streq(result, hd->expected, message);

		free(result);
		result = NULL;
		rz_hash_cfg_free(md);
	}
	free(result);
	rz_hash_free(rh);

	mu_end;
}

bool test_message_digest_api_stringified() {
	char message[256];
	char *result = NULL;
	bool boolean;
	RzHashSize size;
	RzHashCfg *md = NULL;
	RzHash *rh = rz_hash_new();

	for (size_t i = 0; i < RZ_ARRAY_SIZE(hashes_to_test); ++i) {
		hash_data_t *hd = &hashes_to_test[i];

		md = rz_hash_cfg_new_with_algo2(rh, hd->algo);
		snprintf(message, sizeof(message), "rz_hash_cfg_new_with_algo %s digest", hd->algo);
		mu_assert_notnull(md, message);

		boolean = rz_hash_cfg_update(md, hd->input, hd->input_size);
		snprintf(message, sizeof(message), "rz_hash_cfg_update %s digest", hd->algo);
		mu_assert_true(boolean, message);

		boolean = rz_hash_cfg_final(md);
		snprintf(message, sizeof(message), "rz_hash_cfg_final %s digest", hd->algo);
		mu_assert_true(boolean, message);

		result = rz_hash_cfg_get_result_string(md, hd->algo, &size, false);
		snprintf(message, sizeof(message), "rz_hash_cfg_get_result_string %s digest", hd->algo);
		mu_assert_streq(result, hd->expected, message);

		free(result);
		result = NULL;
		rz_hash_cfg_free(md);
	}
	free(result);
	rz_hash_free(rh);

	mu_end;
}

bool test_message_digest_small_block_stringified() {
	char message[256];
	char *result = NULL;
	RzHashSize size;
	RzHash *rh = rz_hash_new();

	for (size_t i = 0; i < RZ_ARRAY_SIZE(hashes_to_test); ++i) {
		hash_data_t *hd = &hashes_to_test[i];
		snprintf(message, sizeof(message), "calculate %s digest", hd->algo);
		result = rz_hash_cfg_calculate_small_block_string(rh, hd->algo, hd->input, hd->input_size, &size, false);
		mu_assert_streq(result, hd->expected, message);
		free(result);
		result = NULL;
	}
	free(result);
	rz_hash_free(rh);

	mu_end;
}

bool test_shake_edge_cases() {
	RzHash *rh = rz_hash_new();
	mu_assert_notnull(rh, "rz_hash_new");

	{
		ut8 data[170];
		for (size_t i = 0; i < 170; i++) {
			data[i] = (ut8)i;
		}

		RzHashCfg *md = rz_hash_cfg_new_with_algo2(rh, "shake-128");
		mu_assert_notnull(md, "shake-128 cfg");
		rz_hash_cfg_update(md, data, 3);
		rz_hash_cfg_update(md, data + 3, 2);
		rz_hash_cfg_update(md, data + 5, 6);
		rz_hash_cfg_update(md, data + 11, 152);
		rz_hash_cfg_update(md, data + 163, 6);
		rz_hash_cfg_update(md, data + 169, 1);
		rz_hash_cfg_final(md);

		RzHashCfg *md_ref = rz_hash_cfg_new_with_algo2(rh, "shake-128");
		mu_assert_notnull(md_ref, "shake-128 ref cfg");
		rz_hash_cfg_update(md_ref, data, 170);
		rz_hash_cfg_final(md_ref);

		RzHashSize size, size_ref;
		char *res = rz_hash_cfg_get_result_string(md, "shake-128", &size, false);
		char *res_ref = rz_hash_cfg_get_result_string(md_ref, "shake-128", &size_ref, false);
		mu_assert_streq(res, res_ref, "shake-128 chunked matches reference");

		free(res);
		free(res_ref);
		rz_hash_cfg_free(md);
		rz_hash_cfg_free(md_ref);
	}

	{
		ut8 data[138];
		for (size_t i = 0; i < 138; i++) {
			data[i] = (ut8)i;
		}

		RzHashCfg *md = rz_hash_cfg_new_with_algo2(rh, "shake-256");
		mu_assert_notnull(md, "shake-256 cfg");
		rz_hash_cfg_update(md, data, 3);
		rz_hash_cfg_update(md, data + 3, 2);
		rz_hash_cfg_update(md, data + 5, 6);
		rz_hash_cfg_update(md, data + 11, 120);
		rz_hash_cfg_update(md, data + 131, 6);
		rz_hash_cfg_update(md, data + 137, 1);
		rz_hash_cfg_final(md);

		RzHashCfg *md_ref = rz_hash_cfg_new_with_algo2(rh, "shake-256");
		mu_assert_notnull(md_ref, "shake-256 ref cfg");
		rz_hash_cfg_update(md_ref, data, 138);
		rz_hash_cfg_final(md_ref);

		RzHashSize size, size_ref;
		char *res = rz_hash_cfg_get_result_string(md, "shake-256", &size, false);
		char *res_ref = rz_hash_cfg_get_result_string(md_ref, "shake-256", &size_ref, false);
		mu_assert_streq(res, res_ref, "shake-256 chunked matches reference");

		free(res);
		free(res_ref);
		rz_hash_cfg_free(md);
		rz_hash_cfg_free(md_ref);
	}

	rz_hash_free(rh);
	mu_end;
}

bool test_hash_layout() {
	// The Odin version mirrors these structures.
	mu_assert_eq(rz_offsetof(RzHashPlugin, support_hmac), 4 * sizeof(void *), "RzHashPlugin.support_hmac");
	mu_assert_eq(rz_offsetof(RzHashPlugin, context_new), 5 * sizeof(void *), "RzHashPlugin.context_new");
	mu_assert_eq(rz_offsetof(RzHashPlugin, small_block), 12 * sizeof(void *), "RzHashPlugin.small_block");
	mu_assert_eq(sizeof(RzHashPlugin), 13 * sizeof(void *), "RzHashPlugin");
	mu_assert_eq(sizeof(RzHash), sizeof(void *), "RzHash");
	mu_assert_eq(rz_offsetof(RzHashCfg, status), sizeof(void *), "RzHashCfg.status");
	mu_assert_eq(rz_offsetof(RzHashCfg, hash), 2 * sizeof(void *), "RzHashCfg.hash");
	mu_assert_eq(sizeof(RzHashCfg), 3 * sizeof(void *), "RzHashCfg");
	mu_end;
}

bool test_message_digest_chunks() {
	const char *algos[] = {
		"xor8", "xor16", "parity", "mod255", "adler32", "fnv1a",
		"fletcher8", "fletcher16", "fletcher32", "fletcher64",
		"crc8smbus", "crc15can", "crc16", "crc24", "crc32", "crc64xz",
		"entropy", "entropy_fract", "temperature", "chisquare", "ioc", "minentropy", "serialcorr"
	};
	const size_t chunks[] = { 1, 2, 3, 5, 7, 358, 359, 5801 };
	const size_t size = 20011;
	ut8 *data = malloc(size);
	mu_assert_notnull(data, "malloc");
	// Large values are close to an overflow of the sums.
	for (size_t i = 0; i < size; i++) {
		data[i] = i % 13 ? 0xff : (ut8)i;
	}
	RzHash *rh = rz_hash_new();
	for (size_t i = 0; i < RZ_ARRAY_SIZE(algos); i++) {
		char *expected = rz_hash_cfg_calculate_small_block_string(rh, algos[i], data, size, NULL, false);
		mu_assert_notnull(expected, algos[i]);
		RzHashCfg *md = rz_hash_cfg_new(rh);
		mu_assert_true(rz_hash_cfg_configure(md, algos[i]), algos[i]);
		for (size_t j = 0; j < RZ_ARRAY_SIZE(chunks); j++) {
			mu_assert_true(rz_hash_cfg_init(md), "init");
			for (size_t k = 0; k < size; k += chunks[j]) {
				mu_assert_true(rz_hash_cfg_update(md, data + k, RZ_MIN(chunks[j], size - k)), "update");
			}
			mu_assert_true(rz_hash_cfg_final(md), "final");
			char *result = rz_hash_cfg_get_result_string(md, algos[i], NULL, false);
			mu_assert_streq_free(result, expected, algos[i]);
		}
		rz_hash_cfg_free(md);
		free(expected);
	}
	rz_hash_free(rh);
	free(data);
	mu_end;
}

bool test_message_digest_mod255_final() {
	RzHash *rh = rz_hash_new();
	const RzHashPlugin *plugin = rz_hash_plugin_by_name(rh, "mod255");
	mu_assert_notnull(plugin, "mod255");
	void *context = plugin->context_new();
	ut8 digest[4] = { 0xaa, 0xaa, 0xaa, 0xaa };
	const ut8 expected[4] = { 'a' };
	mu_assert_eq(plugin->digest_size(context), sizeof(digest), "digest size");
	mu_assert_true(plugin->init(context), "init");
	mu_assert_true(plugin->update(context, (const ut8 *)"a", 1), "update");
	mu_assert_true(plugin->final(context, digest), "final");
	mu_assert_memeq(digest, expected, sizeof(digest), "all bytes of the digest are set");
	plugin->context_free(context);
	rz_hash_free(rh);
	mu_end;
}

bool test_message_digest_hmac_replace_key() {
	const char *key = "SuperSecretKeyWithSoManyWordsThatCouldBeBad";
	RzHash *rh = rz_hash_new();
	RzHashCfg *md = rz_hash_cfg_new(rh);
	mu_assert_true(rz_hash_cfg_configure(md, "sha1"), "configure");
	mu_assert_true(rz_hash_cfg_hmac(md, (const ut8 *)"other", 5), "first key");
	mu_assert_true(rz_hash_cfg_hmac(md, (const ut8 *)key, strlen(key)), "second key");
	mu_assert_true(rz_hash_cfg_init(md), "init");
	mu_assert_true(rz_hash_cfg_update(md, (const ut8 *)"HelloWorld", 10), "update");
	mu_assert_true(rz_hash_cfg_final(md), "final");
	char *result = rz_hash_cfg_get_result_string(md, "sha1", NULL, false);
	mu_assert_streq_free(result, "1c6989f139c68b7f55ecf88c4a288b6a45062894", "the last key is used");
	rz_hash_cfg_free(md);
	rz_hash_free(rh);
	mu_end;
}

bool test_message_digest_iterate() {
	RzHash *rh = rz_hash_new();
	RzHashCfg *md = rz_hash_cfg_new_with_algo2(rh, "md5");
	mu_assert_true(rz_hash_cfg_update(md, (const ut8 *)"password", 8), "update");
	mu_assert_true(rz_hash_cfg_final(md), "final");
	mu_assert_true(rz_hash_cfg_iterate(md, 2), "iterate");
	char *result = rz_hash_cfg_get_result_string(md, "md5", NULL, false);
	mu_assert_streq_free(result, "89792a37233e3116d2c373cfaf34ee33", "md5(md5(md5()))");
	mu_assert_eq(rz_hash_cfg_size(md, "md5"), 16, "size");
	mu_assert_eq(rz_hash_cfg_size(md, "sha1"), 0, "size of an algorithm that is not configured");
	rz_hash_cfg_free(md);
	rz_hash_free(rh);
	mu_end;
}

bool test_message_digest_all() {
	RzHash *rh = rz_hash_new();
	RzHashCfg *md = rz_hash_cfg_new(rh);
	mu_assert_true(rz_hash_cfg_configure(md, "all"), "configure");
	mu_assert_eq(rz_list_length(md->configurations), ht_sp_size(rh->plugins), "all plugins are configured");
	mu_assert_false(rz_hash_cfg_configure(md, "crc32"), "crc32 is already configured");
	mu_assert_true(rz_hash_cfg_init(md), "init");
	mu_assert_true(rz_hash_cfg_update(md, (const ut8 *)"password", 8), "update");
	mu_assert_true(rz_hash_cfg_final(md), "final");
	RzHashSize size = 0;
	const ut8 *digest = rz_hash_cfg_get_result(md, "crc32", &size);
	mu_assert_eq(size, 4, "crc32 size");
	mu_assert_memeq(digest, (const ut8 *)"\x35\xc2\x46\xd5", 4, "crc32");
	char *result = rz_hash_cfg_get_result_string(md, "crc32", &size, true);
	mu_assert_streq_free(result, "d546c235", "inverted crc32");
	mu_assert_eq(size, 9, "size of the string");
	rz_hash_cfg_free(md);
	rz_hash_free(rh);
	mu_end;
}

bool test_hash_plugin_add() {
	RzHash *rh = rz_hash_new();
	RzHashPlugin plugin = *rz_hash_plugin_by_name(rh, "xor8");
	plugin.name = "custom";
	mu_assert_null(rz_hash_plugin_by_name(rh, "custom"), "not registered yet");
	mu_assert_true(rz_hash_plugin_add(rh, &plugin), "add");
	mu_assert_ptreq(rz_hash_plugin_by_name(rh, "custom"), &plugin, "find");
	char *result = rz_hash_cfg_calculate_small_block_string(rh, "custom", (const ut8 *)"password", 8, NULL, false);
	mu_assert_streq_free(result, "1f", "custom plugin");
	mu_assert_true(rz_hash_plugin_del(rh, &plugin), "delete");
	mu_assert_false(rz_hash_plugin_del(rh, &plugin), "delete again");
	mu_assert_null(rz_hash_plugin_by_name(rh, "custom"), "deleted");
	rz_hash_free(rh);
	mu_end;
}

bool test_hash_statistics() {
	const ut8 *data = (const ut8 *)"password";
	mu_assert_eqf(rz_hash_entropy(data, 8), 2.75, "entropy");
	mu_assert_eqf(rz_hash_entropy(data, 0), 0.0, "entropy of nothing");
	mu_assert_eqf(rz_hash_entropy_fraction(data, 1), 0.0, "fractional entropy of one byte");
	mu_assert_eqf(rz_hash_entropy_fraction(data, 0), 0.0, "fractional entropy of nothing");
	mu_assert_eqf(rz_hash_entropy_fraction((const ut8 *)"abcd", 4), 1.0, "fractional entropy");
	mu_assert_eqf(rz_hash_temperature((const ut8 *)"abcdefgh", 8), 1.0, "temperature");
	mu_assert_eqf(rz_hash_chisquare(data, 8), 312.0, "chisquare");
	mu_assert_eqf(rz_hash_ioc((const ut8 *)"aaaa", 4), 1.0, "ioc");
	mu_assert_eqf(rz_hash_min_entropy(data, 8), 2.0, "min-entropy");
	mu_assert_eqf(rz_hash_serial_correlation((const ut8 *)"\x00\x01\x00\x01", 4), -1.0, "serial correlation");
	mu_end;
}

bool test_randomart() {
	char *art = rz_hash_cfg_randomart((const ut8 *)"\x5f\x4d\xcc\x3b\x5a\xa7\x65\xd6\x1d\x83\x27\xde\xb8\x82\xcf\x99", 16, 0x1000);
	mu_assert_streq_free(art,
		"+--[0x00001000]---+\n"
		"|                 |\n"
		"|             o.  |\n"
		"|             o++ |\n"
		"|            .o=.=|\n"
		"|        S   .o=.B|\n"
		"|         ... o.B |\n"
		"|         ......  |\n"
		"|          o +    |\n"
		"|           E     |\n"
		"+-----------------+",
		"randomart");
	// The upper border grows with the address.
	art = rz_hash_cfg_randomart((const ut8 *)"\xff", 1, UT64_MAX);
	mu_assert_true(rz_str_startswith(art, "+--[0xffffffffffffffff]-+\n|"), "long address");
	free(art);
	mu_end;
}

/**
 * Compares digests of messages with several lengths, which are passed in pieces
 * from any alignment, with the digest of the whole message.
 */
bool test_digests_of_pieces() {
	static const char *algos[] = {
		"md2", "md4", "md5", "sha1", "sha256", "sha384", "sha512", "sha3-224", "sha3-256", "sha3-384",
		"sha3-512", "keccak-256", "keccak-384", "keccak-512", "shake-128", "shake-256", "sm3"
	};
	static const size_t sizes[] = { 0, 1, 15, 16, 32, 48, 55, 56, 63, 64, 65, 111, 112, 128, 135, 136, 168, 256, 272, 500 };
	static const size_t chunks[] = { 1, 7, 16, 33, 64, 128, 129, 500 };
	char message[256];
	ut8 data[512];
	for (size_t i = 0; i < sizeof(data); i++) {
		data[i] = (ut8)(i * 7);
	}
	ut8 unaligned[sizeof(data) + 1];
	memcpy(unaligned + 1, data, sizeof(data));

	RzHash *rh = rz_hash_new();
	for (size_t a = 0; a < RZ_ARRAY_SIZE(algos); a++) {
		for (size_t s = 0; s < RZ_ARRAY_SIZE(sizes); s++) {
			char *expected = rz_hash_cfg_calculate_small_block_string(rh, algos[a], data, sizes[s], NULL, false);
			mu_assert_notnull(expected, "digest of the whole message");
			for (size_t c = 0; c < RZ_ARRAY_SIZE(chunks); c++) {
				RzHashCfg *md = rz_hash_cfg_new_with_algo2(rh, algos[a]);
				mu_assert_notnull(md, "rz_hash_cfg_new_with_algo2");
				for (size_t offset = 0; offset < sizes[s]; offset += chunks[c]) {
					rz_hash_cfg_update(md, unaligned + 1 + offset, RZ_MIN(chunks[c], sizes[s] - offset));
				}
				rz_hash_cfg_final(md);
				char *result = rz_hash_cfg_get_result_string(md, algos[a], NULL, false);
				snprintf(message, sizeof(message), "%s of %" PFMTSZu " bytes in chunks of %" PFMTSZu, algos[a], sizes[s], chunks[c]);
				mu_assert_streq(result, expected, message);
				free(result);
				rz_hash_cfg_free(md);
			}
			free(expected);
		}
	}
	rz_hash_free(rh);
	mu_end;
}

/**
 * rz_hash_cfg_final() is allowed before rz_hash_cfg_init(). The sponges then work
 * on a zeroed context, which has no capacity and the padding of SHA-3, not Keccak.
 */
bool test_final_without_init() {
	static const struct {
		const char *algo;
		const char *expected;
	} tests[] = {
		{ "keccak-256", "4424dd46107b558773cecdd7dec826a8e2c6e69dd84c647fc2043196d86fdef6" },
		{ "shake-128", "31fa8f5956a29fe07a114fea67bd795057902d58e25d94e91164e0049459238f" },
	};
	RzHash *rh = rz_hash_new();
	for (size_t i = 0; i < RZ_ARRAY_SIZE(tests); i++) {
		RzHashCfg *md = rz_hash_cfg_new(rh);
		mu_assert_notnull(md, "rz_hash_cfg_new");
		mu_assert_true(rz_hash_cfg_configure(md, tests[i].algo), "configure");
		mu_assert_true(rz_hash_cfg_final(md), "final");
		char *result = rz_hash_cfg_get_result_string(md, tests[i].algo, NULL, false);
		mu_assert_streq_free(result, tests[i].expected, tests[i].algo);
		rz_hash_cfg_free(md);
	}
	rz_hash_free(rh);
	mu_end;
}

/**
 * The length of the message in bits does not fit in 32 bits.
 */
bool test_md5_long_message() {
	const size_t size = 1000003;
	ut8 *data = RZ_NEWS0(ut8, size);
	mu_assert_notnull(data, "data");
	RzHash *rh = rz_hash_new();
	RzHashCfg *md = rz_hash_cfg_new_with_algo2(rh, "md5");
	mu_assert_notnull(md, "md5 cfg");
	for (size_t i = 0; i < 537; i++) {
		rz_hash_cfg_update(md, data, size);
	}
	rz_hash_cfg_final(md);
	char *result = rz_hash_cfg_get_result_string(md, "md5", NULL, false);
	mu_assert_streq_free(result, "8d09f01afd026ce0d5566ba224cd5dc9", "md5 of 537001611 zeros");
	rz_hash_cfg_free(md);
	rz_hash_free(rh);
	free(data);
	mu_end;
}

static char *ssdeep_of(RzHashCfg *md, const ut8 *data, size_t size) {
	if (!rz_hash_cfg_init(md) || !rz_hash_cfg_update(md, data, size) || !rz_hash_cfg_final(md)) {
		return NULL;
	}
	return rz_hash_cfg_get_result_string(md, "ssdeep", NULL, false);
}

// A digest must not depend on what the context was used for before.
bool test_ssdeep_reuse(void) {
	const char *expected = "96:E1HNV9Ft3H31tVt3lt1HNV9Ft3H31tVt3lt1HNV9Ft3H31tVt3lt1HNVU:En9HHldFn9HHldFn9HHldFnU";
	const ut8 zeros[8] = { 0 };
	ut8 data[4096];
	for (ut32 i = 0; i < sizeof(data); i++) {
		data[i] = i * i * 7 + i / 5;
	}
	RzHash *rh = rz_hash_new();
	RzHashCfg *md = rz_hash_cfg_new(rh);
	mu_assert_true(rz_hash_cfg_configure(md, "ssdeep"), "configure ssdeep");
	char *digest = ssdeep_of(md, zeros, sizeof(zeros));
	mu_assert_streq_free(digest, "3::", "new context, zeros");
	digest = ssdeep_of(md, data, sizeof(data));
	mu_assert_streq_free(digest, expected, "used context, data");
	digest = ssdeep_of(md, zeros, sizeof(zeros));
	mu_assert_streq_free(digest, "3::", "used context, zeros");
	rz_hash_cfg_free(md);

	const RzHashPlugin *plugin = rz_hash_plugin_by_name(rh, "ssdeep");
	void *context = plugin->context_new();
	digest = RZ_NEWS0(char, plugin->digest_size(context));
	mu_assert_true(plugin->update(context, data, sizeof(data)), "update");
	for (int i = 0; i < 80; i++) {
		mu_assert_true(plugin->final(context, (ut8 *)digest), "final");
		mu_assert_streq(digest, expected, "repeated final");
	}
	free(digest);
	plugin->context_free(context);
	rz_hash_free(rh);
	mu_end;
}

// 3072 bytes are exactly 64 blocks of 48 bytes, so larger blocks are not needed.
bool test_ssdeep_exact_size(void) {
	const char *expected = "48:3HfSgFg+gqVOOJ1ZHmHGzvv/9Zja4HLrFkI72LgT5PgHmr/PvCWQ+3vmrIamxWiB:3HfSmgLGOk1xmHGzvv/9ZjaELrFkI72e";
	ut8 data[3072];
	for (ut32 i = 0; i < sizeof(data); i++) {
		data[i] = (i * i * 2 + i / 5) >> 1;
	}
	char *digest = rz_hash_ssdeep(data, sizeof(data));
	mu_assert_streq_free(digest, expected, "digest");
	mu_end;
}

bool test_ssdeep_compare(void) {
	const char *hash = "96:ABCDEFGHIJKLMNOP:QRSTUVWXYZ";
	mu_assert_eqf(rz_hash_ssdeep_compare(hash, hash), 1.0, "same");
	mu_assert_eqf(rz_hash_ssdeep_compare(hash, "96:ABCDEFGHIJKLMNO:QRSTUVWXYz"), 1.0 - 1.0 / 31, "one char removed");
	mu_assert_eqf(rz_hash_ssdeep_compare(hash, "192:QRSTUVWXYZ:abcdefghij"), 1.0, "larger blocks");
	mu_assert_eqf(rz_hash_ssdeep_compare(hash, "48:abcdefghij:ABCDEFGHIJKLMNOP"), 1.0, "smaller blocks");
	mu_assert_eqf(rz_hash_ssdeep_compare(hash, "192:ABCDEFGHIJKLMNOP:QRSTUVWXYZ"), 0.0, "larger blocks with other digests");
	mu_assert_eqf(rz_hash_ssdeep_compare(hash, "384:ABCDEFGHIJKLMNOP:QRSTUVWXYZ"), 0.0, "different block sizes");
	mu_assert_eqf(rz_hash_ssdeep_compare("3:ABCDEFGH:abcdefgh", "3:ABCDEFGH:abcdefgi"), 0.16, "limit of small blocks");
	mu_assert_eqf(rz_hash_ssdeep_compare("3:ABCDEFGH", hash), -1.0, "missing digest");
	mu_assert_eqf(rz_hash_ssdeep_compare("0:ABCDEFGH:abcdefgh", hash), -1.0, "no block size");

	// a digest has at most 64 chars after the repeated ones are removed
	char longest[4 + 64 + 1] = "96:";
	for (int i = 0; i < 64; i++) {
		longest[3 + i] = 'A' + (i * i) % 26;
	}
	char *valid = rz_str_newf("%s:abcdefgh", longest);
	char repetition[100] = { 0 };
	memset(repetition, 'P', sizeof(repetition) - 1);
	char *repeated = rz_str_newf("96:ABCDEFGHIJKLMNO%s:abcdefgi", repetition);
	char *invalid = rz_str_newf("%s%s:abcdefgi", longest, "abcdefghijklmnopqrstuvwxyz");
	mu_assert_eqf(rz_hash_ssdeep_compare(valid, valid), 1.0, "64 chars");
	mu_assert_eqf(rz_hash_ssdeep_compare(repeated, hash), 1.0 - 2.0 / 34, "more than 64 chars with a repetition");
	mu_assert_eqf(rz_hash_ssdeep_compare(invalid, hash), -1.0, "first hash is too long");
	mu_assert_eqf(rz_hash_ssdeep_compare(hash, invalid), -1.0, "second hash is too long");
	free(valid);
	free(repeated);
	free(invalid);
	mu_end;
}

// The size does not fit into an int.
bool test_murmur3_large(void) {
	static const char *const expected[][2] = {
		{ "murmur3-x86-32", "ca99b056" },
		{ "murmur3-x86-128", "a14cb67e3ebfc1da2362c9911e0824d9" },
		{ "murmur3-x64-128", "95c9b444b3de578e2521e3e2429eafca" },
	};
	const ut64 size = (1ull << 31) + 1;
	// pages which are only read do not need memory
	ut8 *zeros = sizeof(size_t) > 4 ? calloc(1, size) : NULL;
	if (!zeros) {
		mu_ignore;
	}
	RzHash *rh = rz_hash_new();
	for (size_t i = 0; i < RZ_ARRAY_SIZE(expected); i++) {
		char *digest = rz_hash_cfg_calculate_small_block_string(rh, expected[i][0], zeros, size, NULL, false);
		mu_assert_streq_free(digest, expected[i][1], expected[i][0]);
	}
	rz_hash_free(rh);
	free(zeros);
	mu_end;
}

bool test_murmur3_chunks(void) {
	static const char *const algorithms[] = { "murmur3-x86-32", "murmur3-x86-128", "murmur3-x64-128" };
	ut8 data[100];
	memset(data, 0xff, sizeof(data));
	RzHash *rh = rz_hash_new();
	for (size_t i = 0; i < RZ_ARRAY_SIZE(algorithms); i++) {
		for (size_t size = 0; size <= sizeof(data); size++) {
			char *expected = rz_hash_cfg_calculate_small_block_string(rh, algorithms[i], data, size, NULL, false);
			RzHashCfg *md = rz_hash_cfg_new_with_algo2(rh, algorithms[i]);
			for (size_t at = 0, length = 0; at <= size; at += length, length = (length + 1) % 23) {
				mu_assert_true(rz_hash_cfg_update(md, data + at, RZ_MIN(length, size - at)), "update");
			}
			mu_assert_true(rz_hash_cfg_final(md), "final");
			char *digest = rz_hash_cfg_get_result_string(md, algorithms[i], NULL, false);
			mu_assert_streq(digest, expected, algorithms[i]);
			free(digest);
			free(expected);
			rz_hash_cfg_free(md);
		}
	}
	rz_hash_free(rh);
	mu_end;
}

// A context has to be usable without init, because it can be added after rz_hash_cfg_init().
bool test_configure_after_init(void) {
	static const char *const algorithms[] = { "murmur3-x86-32", "murmur3-x86-128", "murmur3-x64-128", "jenkins", "ssdeep", "xxhash32", "xxhash64" };
	ut8 data[100];
	memset(data, 0xa5, sizeof(data));
	RzHash *rh = rz_hash_new();
	for (size_t i = 0; i < RZ_ARRAY_SIZE(algorithms); i++) {
		RzHashCfg *md = rz_hash_cfg_new(rh);
		mu_assert_true(rz_hash_cfg_init(md), "init");
		mu_assert_true(rz_hash_cfg_configure(md, algorithms[i]), "configure");
		mu_assert_true(rz_hash_cfg_update(md, data, sizeof(data)), "update");
		mu_assert_true(rz_hash_cfg_final(md), "final");
		char *digest = rz_hash_cfg_get_result_string(md, algorithms[i], NULL, false);
		char *expected = rz_hash_cfg_calculate_small_block_string(rh, algorithms[i], data, sizeof(data), NULL, false);
		mu_assert_streq(digest, expected, algorithms[i]);
		free(digest);
		free(expected);
		rz_hash_cfg_free(md);
	}
	rz_hash_free(rh);
	mu_end;
}

bool all_tests() {
	mu_run_test(test_hash_layout);
	mu_run_test(test_message_digest_configure);
	mu_run_test(test_message_digest_api_stringified);
	mu_run_test(test_message_digest_hmac_stringified);
	mu_run_test(test_message_digest_small_block_stringified);
	mu_run_test(test_shake_edge_cases);
	mu_run_test(test_message_digest_chunks);
	mu_run_test(test_message_digest_mod255_final);
	mu_run_test(test_message_digest_hmac_replace_key);
	mu_run_test(test_message_digest_iterate);
	mu_run_test(test_message_digest_all);
	mu_run_test(test_hash_plugin_add);
	mu_run_test(test_hash_statistics);
	mu_run_test(test_randomart);
	mu_run_test(test_digests_of_pieces);
	mu_run_test(test_final_without_init);
	mu_run_test(test_md5_long_message);
	mu_run_test(test_ssdeep_reuse);
	mu_run_test(test_ssdeep_exact_size);
	mu_run_test(test_ssdeep_compare);
	mu_run_test(test_murmur3_large);
	mu_run_test(test_murmur3_chunks);
	mu_run_test(test_configure_after_init);
	return tests_passed != tests_run;
}

mu_main(all_tests)
