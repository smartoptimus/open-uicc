/* SPDX-License-Identifier: CC-BY-SA-4.0 */
/* GSM-MILENAGE test data of 3GPP TS 55.205 V17.0.0 6.3, test sets 1 to 19:
 * Ki, RAND, OP, OPc, SRES#1 (SRES derivation function #1), SRES#2 (#2), Kc */

struct gsm_milenage_set {
	const char *ki, *rand, *op, *opc, *sres1, *sres2, *kc;
};

static const struct gsm_milenage_set gsm_milenage[] = {
	{ "465b5ce8b199b49faa5f0a2ee238a6bc", "23553cbe9637a89d218ae64dae47bf35", "cdc202d5123e20f62b6d676ac72cb318",
	  "cd63cb71954a9f4e48a5994e37a02baf", "46f8416a", "a54211d5", "eae4be823af9a08b" },
	{ "fec86ba6eb707ed08905757b1bb44b8f", "9f7c8d021accf4db213ccff0c7f71a6a", "dbc59adcb6f9a0ef735477b7fadf8374",
	  "1006020f0a478bf6b699f15c062e42b3", "8c308a5e", "8011c48c", "aa01739b8caa976d" },
	{ "9e5944aea94b81165c82fbf9f32db751", "ce83dbc54ac0274a157c17f80d017bd6", "223014c5806694c007ca1eeef57f004f",
	  "a64a507ae1a2a98bb88eb4210135dc87", "cfbce3fe", "f365cd68", "9a8ec95f408cc507" },
	{ "4ab1deb05ca6ceb051fc98e77d026a84", "74b0cd6031a1c8339b2b6ce2b8c4a186", "2d16c5cd1fdf6b22383584e3bef2a8d8",
	  "dcf07cbd51855290b92a07a9891e523e", "9655e265", "5860fc1b", "cdc1dc0841b81a22" },
	{ "6c38a116ac280c454f59332ee35c8c4f", "ee6466bc96202c5a557abbeff8babf63", "1ba00a1a7c6700ac8c3ff3e96ad08725",
	  "3803ef5363b947c6aaa225e58fae3934", "13688f17", "16c8233f", "df75bc5ea899879f" },
	{ "2d609d4db0ac5bf0d2c0de267014de0d", "194aa756013896b74b4a2a3b0af4539e", "460a48385427aa39264aac8efc9e73e8",
	  "c35a0ab0bcbfc9252caff15f24efbde0", "553d00b3", "8c25a16c", "84b417ae3aeab4f3" },
	{ "a530a7fe428fad1082c45eddfce13884", "3a4c2b3245c50eb5c71d08639395764d", "511c6c4e83e38c89b1c5d8dde62426fa",
	  "27953e49bc8af6dcc6e730eb80286be3", "59f1a44a", "a63241e1", "3b4e244cdc60ce03" },
	{ "d9151cf04896e25830bf2e08267b8360", "f761e5e93d603feb730e27556cb8a2ca", "75fc2233a44294ee8e6de25c4353d26b",
	  "c4c93effe8a08138c203d4c27ce4e3d9", "50588861", "4a90b217", "8d4ec01de597acfe" },
	{ "a0e2971b6822e8d354a18cc235624ecb", "08eff828b13fdb562722c65c7f30a9b2", "323792faca21fb4d5d6f13c145a9d2c1",
	  "82a26f22bba9e9488f949a10d98e9cc4", "cde6b027", "4bc2212d", "d8debc4ffbcd60aa" },
	{ "0da6f7ba86d5eac8a19cf563ac58642d", "679ac4dbacd7d233ff9d6806f4149ce3", "4b9a26fa459e3acbff36f4015de3bdc1",
	  "0db1071f8767562ca43a0a64c41e8d08", "02d13acd", "6fc30fee", "f0eaa50a1edcebb7" },
	{ "77b45843c88e58c10d202684515ed430", "4c47eb3076dc55fe5106cb2034b8cd78", "bf3286c7a51409ce95724d503bfe6e70",
	  "d483afae562409a326b5bb0b20c4d762", "44389d01", "aefa357b", "82dbab7f83f063da" },
	{ "729b17729270dd87ccdf1bfe29b4e9bb", "311c4c929744d675b720f3b7e9b1cbd0", "d04c9c35bd2262fa810d2924d036fd13",
	  "228c2f2f06ac3268a9e616ee16db4ba1", "03e0fd84", "98dbbd09", "3c66cb98cab2d33d" },
	{ "d32dd23e89dc662354ca12eb79dd32fa", "cf7d0ab1d94306950bf12018fbd46887", "fe75905b9da47d356236d0314e09c32e",
	  "d22a4b4180a5325708a5ff70d9f67ec7", "be73b3dc", "af4a411e", "9612b5d88a4130bb" },
	{ "af7c65e1927221de591187a2c5987a53", "1f0f8578464fd59b64bed2d09436b57a", "0c7acb8d95b7d4a31c5aca6d26345a88",
	  "a4cf5c8155c08a7eff418e5443b98e55", "8fe019c7", "7bffa5c2", "75a150df3c6aed08" },
	{ "5bd7ecd3d3127a41d12539bed4e7cf71", "59b75f14251c75031d0bcbac1c2c04c7", "f967f76038b920a9cd25e10c08b49924",
	  "76089d3c0ff3efdc6e36721d4fceb747", "27202b82", "7e3f44c7", "b7f92e426a36fec5" },
	{ "6cd1c6ceb1e01e14f1b82316a90b7f3d", "f69b78f300a0568bce9f0cb93c4be4c9", "078bfca9564659ecd8851e84e6c59b48",
	  "a219dc37f1dc7d66738b5843c799f206", "ddd7efe6", "70f6bdb9", "88d9de10a22004c5" },
	{ "b73a90cbcf3afb622dba83c58a8415df", "b120f1c1a0102a2f507dd543de68281f", "b672047e003bb952dca6cb8af0e5b779",
	  "df0c67868fa25f748b7044c6e7c245b8", "67e4ff3f", "479dd25c", "a819e577a8d6175b" },
	{ "5122250214c33e723a5dd523fc145fc0", "81e92b6c0ee0e12ebceba8d92a99dfa5", "c9e8763286b5b9ffbdf56e1297d0887b",
	  "981d464c7c52eb6e5036234984ad0bcf", "8a3b8d17", "28d7b0f2", "9a8d0e883ff0887a" },
	{ "90dca4eda45b53cf0f12d7c9c3bc6a89", "9fddc72092c6ad036b6e464789315b78", "3ffcfe5b7b1111589920d3528e84e655",
	  "cb9cccc4b9258e6dca4760379fb82581", "df58522f", "a95100e2", "ed29b2f1c27f9f34" },
};

/* COMP128-1: Ki, RAND, SRES, Kc; from another implementation of the
 * published algorithm (ss_comp128.c) */
struct comp128_set {
	const char *ki, *rand, *sres, *kc;
};

static const struct comp128_set comp128v1[] = {
	{ "00000000000000000000000000000000", "00000000000000000000000000000000", "09e55da4", "174757783dc40400" },
	{ "ffffffffffffffffffffffffffffffff", "ffffffffffffffffffffffffffffffff", "fe65fd52", "8ed6680a9b77c400" },
	{ "3eaa63d57f793a8654c4bc7697c993fa", "83e15b7db3892e43e37e2d62de6fe6d1", "d3b40388", "a1f88dcefd50c000" },
	{ "6ab3ff4a3b07f2b871c5a99019b03f7e", "a4cd887ec4758e467c2e3b4059acaaa9", "62478595", "935e18b022de7000" },
	{ "4e77b9cb856a60be9f00be89e983e3d2", "314dc1f5d27723d2834990d739280131", "e149dcde", "6e1bfd3a8dc5cc00" },
	{ "327e0ae11c076e4e4857dedd1af0622f", "49ec49904b7cc50e4e06e0c761fdc295", "75662889", "e89e91f873bc1c00" },
};
