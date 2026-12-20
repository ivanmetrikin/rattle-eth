//! BLS12-381 operations for EIP-2537 precompiles.
//!
//! Field elements use the 64-byte encoding: 16 zero bytes followed by a
//! 48-byte big-endian value. Gas is charged by the caller.


#[derive(Clone, Copy, PartialEq, Eq)]
struct Fp {
    l: [u64; 6],
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Fp2 {
    c0: Fp,
    c1: Fp,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Fp6 {
    c0: Fp2,
    c1: Fp2,
    c2: Fp2,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Fp12 {
    c0: Fp6,
    c1: Fp6,
}

#[derive(Clone, Copy)]
struct G1 {
    x: Fp,
    y: Fp,
    z: Fp,
}

#[derive(Clone, Copy)]
struct G2 {
    x: Fp2,
    y: Fp2,
    z: Fp2,
}


const MOD: [u64; 6] = [0xb9feffffffffaaab, 0x1eabfffeb153ffff, 0x6730d2a0f6b0f624, 0x64774b84f38512bf, 0x4b1ba7b6434bacd7, 0x1a0111ea397fe69a];
const R2: [u64; 6] = [0xf4df1f341c341746, 0x0a76e6a609d104f1, 0x8de5476c4c95b6d5, 0x67eb88a9939d83c0, 0x9a793e85b519952d, 0x11988fe592cae3aa];
const MONT_ONE: Fp = Fp { l: [0x760900000002fffd, 0xebf4000bc40c0002, 0x5f48985753c758ba, 0x77ce585370525745, 0x5c071a97a256ec6d, 0x15f65ec3fa80e493] };
const N0: u64 = 0x89f3fffcfffcfffd;
const P_MINUS_2: [u64; 6] = [0xb9feffffffffaaa9, 0x1eabfffeb153ffff, 0x6730d2a0f6b0f624, 0x64774b84f38512bf, 0x4b1ba7b6434bacd7, 0x1a0111ea397fe69a];
const P_MINUS_3_DIV_4: [u64; 6] = [0xee7fbfffffffeaaa, 0x07aaffffac54ffff, 0xd9cc34a83dac3d89, 0xd91dd2e13ce144af, 0x92c6e9ed90d2eb35, 0x0680447a8e5ff9a6];
const P_M_9_16: [u64; 12] = [0xb26aa00001c718e3, 0xd7ced6b1d76382ea, 0x3162c338362113cf, 0x966bf91ed3e71b74, 0xb292e85a87091a04, 0x11d68619c86185c7, 0xef53149330978ef0, 0x050a62cfd16ddca6, 0x466e59e49349e8bd, 0x9e2dc90e50e7046b, 0x74bd278eaa22f25e, 0x002a437a4b8c35fc];
const CURVE_ORDER: [u64; 4] = [0xffffffff00000001, 0x53bda402fffe5bfe, 0x3339d80809a1d805, 0x73eda753299d7d48];
const H_EFF_G1: u64 = 0xd201000000010001;
const H_EFF_G2: [u64; 10] = [0xe8020005aaa95551, 0x59894c0adebbf6b4, 0xe954cbc06689f6a3, 0x2ec0ec69d7477c1a, 0x6d82bf015d1212b0, 0x329c2f178731db95, 0x9986ff031508ffe1, 0x88e2a8e9145ad768, 0x584c6a0ea91b3528, 0x0bc69f08f2ee75b3];
const BLS_X: u64 = 0xd201000000010000;
const G1_X: Fp = Fp { l: [0x5cb38790fd530c16, 0x7817fc679976fff5, 0x154f95c7143ba1c1, 0xf0ae6acdf3d0e747, 0xedce6ecc21dbf440, 0x120177419e0bfb75] };
const G1_Y: Fp = Fp { l: [0xbaac93d50ce72271, 0x8c22631a7918fd8e, 0xdd595f13570725ce, 0x51ac582950405194, 0x0e1c8c3fad0059c0, 0x0bbc3efc5008a26a] };
const G2_X: Fp2 = Fp2 { c0: Fp { l: [0xf5f28fa202940a10, 0xb3f5fb2687b4961a, 0xa1a893b53e2ae580, 0x9894999d1a3caee9, 0x6f67b7631863366b, 0x058191924350bcd7] }, c1: Fp { l: [0xa5a9c0759e23f606, 0xaaa0c59dbccd60c3, 0x3bb17e18e2867806, 0x1b1ab6cc8541b367, 0xc2b6ed0ef2158547, 0x11922a097360edf3] } };
const G2_Y: Fp2 = Fp2 { c0: Fp { l: [0x4c730af860494c4a, 0x597cfa1f5e369c5a, 0xe7e6856caa0a635a, 0xbbefb5e96e0d495f, 0x07d3a975f0ef25a2, 0x0083fd8e7e80dae5] }, c1: Fp { l: [0xadc0fc92df64b05d, 0x18aa270a2b1461dc, 0x86adac6a3be4eba0, 0x79495c4ec93da33a, 0xe7175850a43ccaed, 0x0b2bc2a163de1bf2] } };
const ISO11_A: Fp = Fp { l: [0x2f65aa0e9af5aa51, 0x86464c2d1e8416c3, 0xb85ce591b7bd31e2, 0x27e11c91b5f24e7c, 0x28376eda6bfc1835, 0x155455c3e5071d85] };
const ISO11_B: Fp = Fp { l: [0xfb996971fe22a1e0, 0x9aa93eb35b742d6f, 0x8c476013de99c5c4, 0x873e27c3a221e571, 0xca72b5e45a52d888, 0x06824061418a386b] };
const SQRT_M11_CUBED: Fp = Fp { l: [0x43b571cad3215f1f, 0xccb460ef1c702dc2, 0x742d884f4f97100b, 0xdb2c3e3238a3382b, 0xe40f3fa13fce8f88, 0x0073a2af9892a2ff] };
const ISO11_XN: [Fp; 12] = [
    Fp { l: [0x4d18b6f3af00131c, 0x19fa219793fee28c, 0x3f2885f1467f19ae, 0x23dcea34f2ffb304, 0xd15b58d2ffc00054, 0x0913be200a20bef4] },
    Fp { l: [0x898985385cdbbd8b, 0x3c79e43cc7d966aa, 0x1597e193f4cd233a, 0x8637ef1e4d6623ad, 0x11b22deed20d827b, 0x07097bc5998784ad] },
    Fp { l: [0xa542583a480b664b, 0xfc7169c026e568c6, 0x5ba2ef314ed8b5a6, 0x5b5491c05102f0e7, 0xdf6e99707d2a0079, 0x0784151ed7605524] },
    Fp { l: [0x494e212870f72741, 0xab9be52fbda43021, 0x26f5577994e34c3d, 0x049dfee82aefbd60, 0x65dadd7828505289, 0x0e93d431ea011aeb] },
    Fp { l: [0x90ee774bd6a74d45, 0x7ada1c8a41bfb185, 0x0f1a8953b325f464, 0x104c24211be4805c, 0x169139d319ea7a8f, 0x09f20ead8e532bf6] },
    Fp { l: [0x6ddd93e2f43626b7, 0xa5482c9aa1ccd7bd, 0x143245631883f4bd, 0x2e0a94ccf77ec0db, 0xb0282d480e56489f, 0x18f4bfcbb4368929] },
    Fp { l: [0x23c5f0c953402dfd, 0x7a43ff6958ce4fe9, 0x2c390d3d2da5df63, 0xd0df5c98e1f9d70f, 0xffd89869a572b297, 0x1277ffc72f25e8fe] },
    Fp { l: [0x79f4f0490f06a8a6, 0x85f894a88030fd81, 0x12da3054b18b6410, 0xe2a57f6505880d65, 0xbba074f260e400f1, 0x08b76279f621d028] },
    Fp { l: [0xe67245ba78d5b00b, 0x8456ba9a1f186475, 0x7888bff6e6b33bb4, 0xe21585b9a30f86cb, 0x05a69cdcef55feee, 0x09e699dd9adfa5ac] },
    Fp { l: [0x0de5c357bff57107, 0x0a0db4ae6b1a10b2, 0xe256bb67b3b3cd8d, 0x8ad456574e9db24f, 0x0443915f50fd4179, 0x098c4bf7de8b6375] },
    Fp { l: [0xe6b0617e7dd929c7, 0xfe6e37d442537375, 0x1dafdeda137a489e, 0xe4efd1ad3f767ceb, 0x4a51d8667f0fe1cf, 0x054fdf4bbf1d821c] },
    Fp { l: [0x72db2a50658d767b, 0x8abf91faa257b3d5, 0xe969d6833764ab47, 0x464170142a1009eb, 0xb14f01aadb30be2f, 0x18ae6a856f40715d] },
];
const ISO11_XD: [Fp; 11] = [
    Fp { l: [0xb962a077fdb0f945, 0xa6a9740fefda13a0, 0xc14d568c3ed6c544, 0xb43fc37b908b133e, 0x9c0b3ac929599016, 0x0165aa6c93ad115f] },
    Fp { l: [0x23279a3ba506c1d9, 0x92cfca0a9465176a, 0x3b294ab13755f0ff, 0x116dda1c5070ae93, 0xed4530924cec2045, 0x083383d6ed81f1ce] },
    Fp { l: [0x9885c2a6449fecfc, 0x4a2b54ccd37733f0, 0x17da9ffd8738c142, 0xa0fba72732b3fafd, 0xff364f36e54b6812, 0x0f29c13c660523e2] },
    Fp { l: [0xe349cc118278f041, 0xd487228f2f3204fb, 0xc9d325849ade5150, 0x43a92bd69c15c2df, 0x1c2c7844bc417be4, 0x12025184f407440c] },
    Fp { l: [0x587f65ae6acb057b, 0x1444ef325140201f, 0xfbf995e71270da49, 0xccda066072436a42, 0x7408904f0f186bb2, 0x13b93c63edf6c015] },
    Fp { l: [0xfb918622cd141920, 0x4a4c64423ecaddb4, 0x0beb232927f7fb26, 0x30f94df6f83a3dc2, 0xaeedd424d780f388, 0x06cc402dd594bbeb] },
    Fp { l: [0xd41f761151b23f8f, 0x32a92465435719b3, 0x64f436e888c62cb9, 0xdf70a9a1f757c6e4, 0x6933a38d5b594c81, 0x0c6f7f7237b46606] },
    Fp { l: [0x693c08747876c8f7, 0x22c9850bf9cf80f0, 0x8e9071dab950c124, 0x89bc62d61c7baf23, 0xbc6be2d8dad57c23, 0x17916987aa14a122] },
    Fp { l: [0x1be3ff439c1316fd, 0x9965243a7571dfa7, 0xc7f7f62962f5cd81, 0x32c6aa9af394361c, 0xbbc2ee18e1c227f4, 0x0c102cbac531bb34] },
    Fp { l: [0x997614c97bacbf07, 0x61f86372b99192c0, 0x5b8c95fc14353fc3, 0xca2b066c2a87492f, 0x16178f5bbf698711, 0x12a6dcd7f0f4e0e8] },
    Fp { l: [0x760900000002fffd, 0xebf4000bc40c0002, 0x5f48985753c758ba, 0x77ce585370525745, 0x5c071a97a256ec6d, 0x15f65ec3fa80e493] },
];
const ISO11_YN: [Fp; 16] = [
    Fp { l: [0x2b567ff3e2837267, 0x1d4d9e57b958a767, 0xce028fea04bd7373, 0xcc31a30a0b6cd3df, 0x7d7b18a682692693, 0x0d300744d42a0310] },
    Fp { l: [0x99c2555fa542493f, 0xfe7f53cc4874f878, 0x5df0608b8f97608a, 0x14e03832052b49c8, 0x706326a6957dd5a4, 0x0a8dadd9c2414555] },
    Fp { l: [0x13d942922a5cf63a, 0x357e33e36e261e7d, 0xcf05a27c8456088d, 0x0000bd1de7ba50f0, 0x83d0c7532f8c1fde, 0x13f70bf38bbf2905] },
    Fp { l: [0x5c57fd95bfafbdbb, 0x28a359a65e541707, 0x3983ceb4f6360b6d, 0xafe19ff6f97e6d53, 0xb3468f4550192bf7, 0x0bb6cde49d8ba257] },
    Fp { l: [0x590b62c7ff8a513f, 0x314b4ce372cacefd, 0x6bef32ce94b8a800, 0x6ddf84a095713d5f, 0x64eace4cb0982191, 0x0386213c651b888d] },
    Fp { l: [0xa5310a31111bbcdd, 0xa14ac0f5da148982, 0xf9ad9cc95423d2e9, 0xaa6ec095283ee4a7, 0xcf5b1f022e1c9107, 0x01fddf5aed881793] },
    Fp { l: [0x65a572b0d7a7d950, 0xe25c2d8183473a19, 0xc2fcebe7cb877dbd, 0x05b2d36c769a89b0, 0xba12961be86e9efb, 0x07eb1b29c1dfde1f] },
    Fp { l: [0x93e09572f7c4cd24, 0x364e929076795091, 0x8569467e68af51b5, 0xa47da89439f5340f, 0xf4fa918082e44d64, 0x0ad52ba3e6695a79] },
    Fp { l: [0x911429844e0d5f54, 0xd03f51a3516bb233, 0x3d587e5640536e66, 0xfa86d2a3a9a73482, 0xa90ed5adf1ed5537, 0x149c9c326a5e7393] },
    Fp { l: [0x462bbeb03c12921a, 0xdc9af5fa0a274a17, 0x9a558ebde836ebed, 0x649ef8f11a4fae46, 0x8100e1652b3cdc62, 0x1862bd62c291dacb] },
    Fp { l: [0x05c9b8ca89f12c26, 0x0194160fa9b9ac4f, 0x6a643d5a6879fa2c, 0x14665bdd8846e19d, 0xbb1d0d53af3ff6bf, 0x12c7e1c3b28962e5] },
    Fp { l: [0xb55ebf900b8a3e17, 0xfedc77ec1a9201c4, 0x1f07db10ea1a4df4, 0x0dfbd15dc41a594d, 0x389547f2334a5391, 0x02419f98165871a4] },
    Fp { l: [0xb416af000745fc20, 0x8e563e9d1ea6d0f5, 0x7c763e17763a0652, 0x01458ef0159ebbef, 0x8346fe421f96bb13, 0x0d2d7b829ce324d2] },
    Fp { l: [0x93096bb538d64615, 0x6f2a2619951d823a, 0x8f66b3ea59514fa4, 0xf563e63704f7092f, 0x724b136c4cf2d9fa, 0x046959cfcfd0bf49] },
    Fp { l: [0xea748d4b6e405346, 0x91e9079c2c02d58f, 0x41064965946d9b59, 0xa06731f1d2bbe1ee, 0x07f897e267a33f1b, 0x1017290919210e5f] },
    Fp { l: [0x872aa6c17d985097, 0xeecc53161264562a, 0x07afe37afff55002, 0x54759078e5be6838, 0xc4b92d15db8acca8, 0x106d87d1b51d13b9] },
];
const ISO11_YD: [Fp; 16] = [
    Fp { l: [0xeb6c359d47e52b1c, 0x18ef5f8a10634d60, 0xddfa71a0889d5b7e, 0x723e71dcc5fc1323, 0x52f45700b70d5c69, 0x0a8b981ee47691f1] },
    Fp { l: [0x616a3c4f5535b9fb, 0x6f5f037395dbd911, 0xf25f4cc5e35c65da, 0x3e50dffea3c62658, 0x6a33dca523560776, 0x0fadeff77b6bfe3e] },
    Fp { l: [0x2be9b66df470059c, 0x24a2c159a3d36742, 0x115dbe7ad10c2a37, 0xb6634a652ee5884d, 0x04fe8bb2b8d81af4, 0x01c2a7a256fe9c41] },
    Fp { l: [0xf27bf8ef3b75a386, 0x898b367476c9073f, 0x24482e6b8c2f4e5f, 0xc8e0bbd6fe110806, 0x59b0c17f7631448a, 0x11037cd58b3dbfbd] },
    Fp { l: [0x31c7912ea267eec6, 0x1dbf6f1c5fcdb700, 0xd30d4fe3ba86fdb1, 0x3cae528fbee9a2a4, 0xb1cce69b6aa9ad9a, 0x044393bb632d94fb] },
    Fp { l: [0xc66ef6efeeb5c7e8, 0x9824c289dd72bb55, 0x71b1a4d2f119981d, 0x104fc1aafb0919cc, 0x0e49df01d942a628, 0x096c3a09773272d4] },
    Fp { l: [0x9abc11eb5fadeff4, 0x32dca50a885728f0, 0xfb1fa3721569734c, 0xc4b76271ea6506b3, 0xd466a75599ce728e, 0x0c81d4645f4cb6ed] },
    Fp { l: [0x4199f10e5b8be45b, 0xda64e495b1e87930, 0xcb353efe9b33e4ff, 0x9e9efb24aa6424c6, 0xf08d33680a237465, 0x0d3378023e4c7406] },
    Fp { l: [0x7eb4ae92ec74d3a5, 0xc341b4aa9fac3497, 0x5be603899e907687, 0x03bfd9cca75cbdeb, 0x564c2935a96bfa93, 0x0ef3c33371e2fdb5] },
    Fp { l: [0x7ee91fd449f6ac2e, 0xe5d5bd5cb9357a30, 0x773a8ca5196b1380, 0xd0fda172174ed023, 0x6cb95e0fa776aead, 0x0d22d5a40cec7cff] },
    Fp { l: [0xf727e09285fd8519, 0xdc9d55a83017897b, 0x7549d8bd057894ae, 0x178419613d90d8f8, 0xfce95ebdeb5b490a, 0x0467ffaef23fc49e] },
    Fp { l: [0xc1769e6a7c385f1b, 0x79bc930deac01c03, 0x5461c75a23ede3b5, 0x6e20829e5c230c45, 0x828e0f1e772a53cd, 0x116aefa749127bff] },
    Fp { l: [0x101c10bf2744c10a, 0xbbf18d053a6a3154, 0xa0ecf39ef026f602, 0xfc009d4996dc5153, 0xb9000209d5bd08d3, 0x189e5fe4470cd73c] },
    Fp { l: [0x7ebd546ca1575ed2, 0xe47d5a981d081b55, 0x57b2b625b6d4ca21, 0xb0a1ba04228520cc, 0x98738983c2107ff3, 0x13dddbc4799d81d6] },
    Fp { l: [0x09319f2e39834935, 0x039e952cbdb05c21, 0x55ba77a9a2f76493, 0xfd04e3dfc6086467, 0xfb95832e7d78742e, 0x0ef9c24eccaf5e0e] },
    Fp { l: [0x760900000002fffd, 0xebf4000bc40c0002, 0x5f48985753c758ba, 0x77ce585370525745, 0x5c071a97a256ec6d, 0x15f65ec3fa80e493] },
];
const ISO3_XN: [Fp2; 4] = [
    Fp2 { c0: Fp { l: [0x47f671c71ce05e62, 0x06dd57071206393e, 0x7c80cd2af3fd71a2, 0x048103ea9e6cd062, 0xc54516acc8d037f6, 0x13808f550920ea41] }, c1: Fp { l: [0x47f671c71ce05e62, 0x06dd57071206393e, 0x7c80cd2af3fd71a2, 0x048103ea9e6cd062, 0xc54516acc8d037f6, 0x13808f550920ea41] } },
    Fp2 { c0: Fp { l: [0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000] }, c1: Fp { l: [0x5fe55555554c71d0, 0x873fffdd236aaaa3, 0x6a6b4619b26ef918, 0x21c2888408874945, 0x2836cda7028cabc5, 0x0ac73310a7fd5abd] } },
    Fp2 { c0: Fp { l: [0x0a0c5555555971c3, 0xdb0c00101f9eaaae, 0xb1fb2f941d797997, 0xd3960742ef416e1c, 0xb70040e2c20556f4, 0x149d7861e581393b] }, c1: Fp { l: [0xaff2aaaaaaa638e8, 0x439fffee91b55551, 0xb535a30cd9377c8c, 0x90e144420443a4a2, 0x941b66d3814655e2, 0x0563998853fead5e] } },
    Fp2 { c0: Fp { l: [0x40aac71c71c725ed, 0x190955557a84e38e, 0xd817050a8f41abc3, 0xd86485d4c87f6fb1, 0x696eb479f885d059, 0x198e1a74328002d2] }, c1: Fp { l: [0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000] } },
];
const ISO3_XD: [Fp2; 4] = [
    Fp2 { c0: Fp { l: [0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000] }, c1: Fp { l: [0x1f3affffff13ab97, 0xf25bfc611da3ff3e, 0xca3757cb3819b208, 0x3e6427366f8cec18, 0x03977bc86095b089, 0x04f69db13f39a952] } },
    Fp2 { c0: Fp { l: [0x447600000027552e, 0xdcb8009a43480020, 0x6f7ee9ce4a6e8b59, 0xb10330b7c0a95bc6, 0x6140b1fcfb1e54b7, 0x0381be097f0bb4e1] }, c1: Fp { l: [0x7588ffffffd8557d, 0x41f3ff646e0bffdf, 0xf7b1e8d2ac426aca, 0xb3741acd32dbb6f8, 0xe9daf5b9482d581f, 0x167f53e0ba7431b8] } },
    Fp2 { c0: Fp { l: [0x760900000002fffd, 0xebf4000bc40c0002, 0x5f48985753c758ba, 0x77ce585370525745, 0x5c071a97a256ec6d, 0x15f65ec3fa80e493] }, c1: Fp { l: [0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000] } },
    Fp2 { c0: Fp { l: [0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000] }, c1: Fp { l: [0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000] } },
];
const ISO3_YN: [Fp2; 4] = [
    Fp2 { c0: Fp { l: [0x96d8f684bdfc77be, 0xb530e4f43b66d0e2, 0x184a88ff379652fd, 0x57cb23ecfae804e1, 0x0fd2e39eada3eba9, 0x08c8055e31c5d5c3] }, c1: Fp { l: [0x96d8f684bdfc77be, 0xb530e4f43b66d0e2, 0x184a88ff379652fd, 0x57cb23ecfae804e1, 0x0fd2e39eada3eba9, 0x08c8055e31c5d5c3] } },
    Fp2 { c0: Fp { l: [0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000] }, c1: Fp { l: [0xbf0a71c71c91b406, 0x4d6d55d28b7638fd, 0x9d82f98e5f205aee, 0xa27aa27b1d1a18d5, 0x02c3b2b2d2938e86, 0x0c7d13420b09807f] } },
    Fp2 { c0: Fp { l: [0xd7f9555555531c74, 0x21cffff748daaaa8, 0x5a9ad1866c9bbe46, 0x4870a2210221d251, 0x4a0db369c0a32af1, 0x02b1ccc429ff56af] }, c1: Fp { l: [0xe205aaaaaaac8e37, 0xfcdc000768795556, 0x0c96011a8a1537dd, 0x1c06a963f163406e, 0x010df44c82a881e6, 0x174f45260f808feb] } },
    Fp2 { c0: Fp { l: [0xa470bda12f67f35c, 0xc0fe38e23327b425, 0xc9d3d0f2c6f0678d, 0x1c55c9935b5a982e, 0x27f6c0e2f0746764, 0x117c5e6e28aa9054] }, c1: Fp { l: [0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000] } },
];
const ISO3_YD: [Fp2; 4] = [
    Fp2 { c0: Fp { l: [0x0162fffffa765adf, 0x8f7bea480083fb75, 0x561b3c2259e93611, 0x11e19fc1a9c875d5, 0xca713efc00367660, 0x03c6a03d41da1151] }, c1: Fp { l: [0x0162fffffa765adf, 0x8f7bea480083fb75, 0x561b3c2259e93611, 0x11e19fc1a9c875d5, 0xca713efc00367660, 0x03c6a03d41da1151] } },
    Fp2 { c0: Fp { l: [0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000] }, c1: Fp { l: [0x5db0fffffd3b02c5, 0xd713f52358ebfdba, 0x5ea60761a84d161a, 0xbb2c75a34ea6c44a, 0x0ac6735921c1119b, 0x0ee3d913bdacfbf6] } },
    Fp2 { c0: Fp { l: [0x66b10000003affc5, 0xcb1400e764ec0030, 0xa73e5eb56fa5d106, 0x8984c913a0fe09a9, 0x11e10afb78ad7f13, 0x05429d0e3e918f52] }, c1: Fp { l: [0x534dffffffc4aae6, 0x5397ff174c67ffcf, 0xbff273eb870b251d, 0xdaf2827152870915, 0x393a9cbaca9e2dc3, 0x14be74dbfaee5748] } },
    Fp2 { c0: Fp { l: [0x760900000002fffd, 0xebf4000bc40c0002, 0x5f48985753c758ba, 0x77ce585370525745, 0x5c071a97a256ec6d, 0x15f65ec3fa80e493] }, c1: Fp { l: [0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000] } },
];
const ETAS: [Fp2; 4] = [
    Fp2 { c0: Fp { l: [0x05e514668ac736d2, 0x9089b4d6b84f3ea5, 0x603c384c224a8b32, 0xf3257909536afea6, 0x5c5cdbabae656d81, 0x075bfa0863c987e9] }, c1: Fp { l: [0x338d9bfe08087330, 0x7b8e48b2bd83cefe, 0x530dad5d306b5be7, 0x5a4d7e8e6c408b6d, 0x6258f7a6232cab9b, 0x0b985811cce14db5] } },
    Fp2 { c0: Fp { l: [0x86716401f7f7377b, 0xa31db74bf3d03101, 0x14232543c6459a3c, 0x0a29ccf687448752, 0xe8c2b010201f013c, 0x0e68b9d86c9e98e4] }, c1: Fp { l: [0x05e514668ac736d2, 0x9089b4d6b84f3ea5, 0x603c384c224a8b32, 0xf3257909536afea6, 0x5c5cdbabae656d81, 0x075bfa0863c987e9] } },
    Fp2 { c0: Fp { l: [0x718fdad24ee1d90f, 0xa58c025bed8276af, 0x0c3a10230ab7976f, 0xf0c54df5c8f275e1, 0x4ec2478c28baf465, 0x1129373a90c508e6] }, c1: Fp { l: [0x019af5f980a3680c, 0x4ed7da0e66063afa, 0x600354723b5d9972, 0x8b2f958b20d09d72, 0x0474938f02d461db, 0x0dcf8b9e0684ab1c] } },
    Fp2 { c0: Fp { l: [0xb8640a067f5c429f, 0xcfd425f04b4dc505, 0x072d7e2ebb535cb1, 0xd947b5f9d2b4754d, 0x46a7142740774afb, 0x0c31864c32fb3b7e] }, c1: Fp { l: [0x718fdad24ee1d90f, 0xa58c025bed8276af, 0x0c3a10230ab7976f, 0xf0c54df5c8f275e1, 0x4ec2478c28baf465, 0x1129373a90c508e6] } },
];
const EIGHTH_ROOTS: [Fp2; 4] = [
    Fp2 { c0: Fp { l: [0x760900000002fffd, 0xebf4000bc40c0002, 0x5f48985753c758ba, 0x77ce585370525745, 0x5c071a97a256ec6d, 0x15f65ec3fa80e493] }, c1: Fp { l: [0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000] } },
    Fp2 { c0: Fp { l: [0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000] }, c1: Fp { l: [0x760900000002fffd, 0xebf4000bc40c0002, 0x5f48985753c758ba, 0x77ce585370525745, 0x5c071a97a256ec6d, 0x15f65ec3fa80e493] } },
    Fp2 { c0: Fp { l: [0x7bcfa7a25aa30fda, 0xdc17dec12a927e7c, 0x2f088dd86b4ebef1, 0xd1ca2087da74d4a7, 0x2da2596696cebc1d, 0x0e2b7eedbbfd87d2] }, c1: Fp { l: [0x7bcfa7a25aa30fda, 0xdc17dec12a927e7c, 0x2f088dd86b4ebef1, 0xd1ca2087da74d4a7, 0x2da2596696cebc1d, 0x0e2b7eedbbfd87d2] } },
    Fp2 { c0: Fp { l: [0x7bcfa7a25aa30fda, 0xdc17dec12a927e7c, 0x2f088dd86b4ebef1, 0xd1ca2087da74d4a7, 0x2da2596696cebc1d, 0x0e2b7eedbbfd87d2] }, c1: Fp { l: [0x3e2f585da55c9ad1, 0x4294213d86c18183, 0x382844c88b623732, 0x92ad2afd19103e18, 0x1d794e4fac7cf0b9, 0x0bd592fc7d825ec8] } },
];
const FP6_FROB_C1: Fp2 = Fp2 { c0: Fp { l: [0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000] }, c1: Fp { l: [0xcd03c9e48671f071, 0x5dab22461fcda5d2, 0x587042afd3851b95, 0x8eb60ebe01bacb9e, 0x03f97d6e83d050d2, 0x18f0206554638741] } };
const FP6_FROB_C2: Fp2 = Fp2 { c0: Fp { l: [0x890dc9e4867545c3, 0x2af322533285a5d5, 0x50880866309b7e2c, 0xa20d1b8c7e881024, 0x14e4f04fe2db9068, 0x14e56d3f1564853a] }, c1: Fp { l: [0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000] } };
const FP12_FROB_C: Fp2 = Fp2 { c0: Fp { l: [0x07089552b319d465, 0xc6695f92b50a8313, 0x97e83cccd117228f, 0xa35baecab2dc29ee, 0x1ce393ea5daace4d, 0x08f2220fb0fb66eb] }, c1: Fp { l: [0xb2f66aad4ce5d646, 0x5842a06bfc497cec, 0xcf4895d42599d394, 0xc11b9cba40a8e8d0, 0x2e3813cbe5a0de89, 0x110eefda88847faf] } };
const BETA: Fp = Fp { l: [0x30f1361b798a64e8, 0xf3b8ddab7ece5a2a, 0x16a8ca3ac61577f7, 0xc26a2ff874fd029b, 0x3636b76660701c6e, 0x051ba4ab241b6160] };
const ISO3_A: Fp2 = Fp2 { c0: Fp { l: [0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000] }, c1: Fp { l: [0xe53a000003135242, 0x01080c0fdef80285, 0xe7889edbe340f6bd, 0x0b51375126310601, 0x02d6985717c744ab, 0x1220b4e979ea5467] } };
const ISO3_B: Fp2 = Fp2 { c0: Fp { l: [0x22ea00000cf89db2, 0x6ec832df71380aa4, 0x6e1b94403db5a66e, 0x75bf3c53a79473ba, 0x3dd3a569412c0a34, 0x125cdb5e74dc4fd1] }, c1: Fp { l: [0x22ea00000cf89db2, 0x6ec832df71380aa4, 0x6e1b94403db5a66e, 0x75bf3c53a79473ba, 0x3dd3a569412c0a34, 0x125cdb5e74dc4fd1] } };
const ISO3_Z: Fp2 = Fp2 { c0: Fp { l: [0x87ebfffffff9555c, 0x656fffe5da8ffffa, 0x0fd0749345d33ad2, 0xd951e663066576f4, 0xde291a3d41e980d3, 0x0815664c7dfe040d] }, c1: Fp { l: [0x43f5fffffffcaaae, 0x32b7fff2ed47fffd, 0x07e83a49a2e99d69, 0xeca8f3318332bb7a, 0xef148d1ea0f4c069, 0x040ab3263eff0206] } };
const ISO11_Z: Fp = Fp { l: [0x886c00000023ffdc, 0x0f70008d3090001d, 0x77672417ed5828c3, 0x9dac23e943dc1740, 0x50553f1b9c131521, 0x078c712fbe0ab6e8] };
const B2_C0: Fp = Fp { l: [0xaa270000000cfff3, 0x53cc0032fc34000a, 0x478fe97a6b0a807f, 0xb1d37ebee6ba24d7, 0x8ec9733bbf78ab2f, 0x09d645513d83de7e] };

fn fp_zero() -> Fp {
    Fp { l: [0, 0, 0, 0, 0, 0] }
}
fn fp_is_zero(a: Fp) -> bool {
    a.l[0] == 0 && a.l[1] == 0 && a.l[2] == 0 && a.l[3] == 0 && a.l[4] == 0 && a.l[5] == 0
}

fn gte6(a: [u64; 6], b: [u64; 6]) -> bool {
    let mut i = 5;
    loop {
        if a[i] > b[i] {
            return true;
        }
        if a[i] < b[i] {
            return false;
        }
        if i == 0 {
            return true;
        }
        i -= 1;
    }
}

fn add6(a: [u64; 6], b: [u64; 6]) -> ([u64; 6], u64) {
    let mut r = [0u64; 6];
    let mut carry = 0u128;
    let mut i = 0;
    while i < 6 {
        let s = a[i] as u128 + b[i] as u128 + carry;
        r[i] = s as u64;
        carry = s >> 64;
        i += 1;
    }
    (r, carry as u64)
}

fn sub6(a: [u64; 6], b: [u64; 6]) -> ([u64; 6], u64) {
    let mut r = [0u64; 6];
    let mut borrow = 0u128;
    let mut i = 0;
    while i < 6 {
        let bi = b[i] as u128 + borrow;
        if (a[i] as u128) < bi {
            r[i] = ((a[i] as u128) + (1u128 << 64) - bi) as u64;
            borrow = 1;
        } else {
            r[i] = (a[i] as u128 - bi) as u64;
            borrow = 0;
        }
        i += 1;
    }
    (r, borrow as u64)
}

fn fp_add(a: Fp, b: Fp) -> Fp {
    let (s, c) = add6(a.l, b.l);
    if c != 0 || gte6(s, MOD) {
        Fp { l: sub6(s, MOD).0 }
    } else {
        Fp { l: s }
    }
}

fn fp_sub(a: Fp, b: Fp) -> Fp {
    let (d, br) = sub6(a.l, b.l);
    if br != 0 {
        Fp { l: add6(d, MOD).0 }
    } else {
        Fp { l: d }
    }
}

fn fp_neg(a: Fp) -> Fp {
    if fp_is_zero(a) {
        a
    } else {
        fp_sub(fp_zero(), a)
    }
}

#[inline(always)]
fn mul_wide6(a: [u64; 6], b: [u64; 6]) -> [u64; 12] {
    let (t0, c) = a[0].carrying_mul(b[0], 0);
    let (t1, c) = a[0].carrying_mul(b[1], c);
    let (t2, c) = a[0].carrying_mul(b[2], c);
    let (t3, c) = a[0].carrying_mul(b[3], c);
    let (t4, c) = a[0].carrying_mul(b[4], c);
    let (t5, c) = a[0].carrying_mul(b[5], c);
    let t6 = c;
    let (t1, c) = a[1].carrying_mul_add(b[0], 0, t1);
    let (t2, c) = a[1].carrying_mul_add(b[1], c, t2);
    let (t3, c) = a[1].carrying_mul_add(b[2], c, t3);
    let (t4, c) = a[1].carrying_mul_add(b[3], c, t4);
    let (t5, c) = a[1].carrying_mul_add(b[4], c, t5);
    let (t6, c) = a[1].carrying_mul_add(b[5], c, t6);
    let t7 = c;
    let (t2, c) = a[2].carrying_mul_add(b[0], 0, t2);
    let (t3, c) = a[2].carrying_mul_add(b[1], c, t3);
    let (t4, c) = a[2].carrying_mul_add(b[2], c, t4);
    let (t5, c) = a[2].carrying_mul_add(b[3], c, t5);
    let (t6, c) = a[2].carrying_mul_add(b[4], c, t6);
    let (t7, c) = a[2].carrying_mul_add(b[5], c, t7);
    let t8 = c;
    let (t3, c) = a[3].carrying_mul_add(b[0], 0, t3);
    let (t4, c) = a[3].carrying_mul_add(b[1], c, t4);
    let (t5, c) = a[3].carrying_mul_add(b[2], c, t5);
    let (t6, c) = a[3].carrying_mul_add(b[3], c, t6);
    let (t7, c) = a[3].carrying_mul_add(b[4], c, t7);
    let (t8, c) = a[3].carrying_mul_add(b[5], c, t8);
    let t9 = c;
    let (t4, c) = a[4].carrying_mul_add(b[0], 0, t4);
    let (t5, c) = a[4].carrying_mul_add(b[1], c, t5);
    let (t6, c) = a[4].carrying_mul_add(b[2], c, t6);
    let (t7, c) = a[4].carrying_mul_add(b[3], c, t7);
    let (t8, c) = a[4].carrying_mul_add(b[4], c, t8);
    let (t9, c) = a[4].carrying_mul_add(b[5], c, t9);
    let t10 = c;
    let (t5, c) = a[5].carrying_mul_add(b[0], 0, t5);
    let (t6, c) = a[5].carrying_mul_add(b[1], c, t6);
    let (t7, c) = a[5].carrying_mul_add(b[2], c, t7);
    let (t8, c) = a[5].carrying_mul_add(b[3], c, t8);
    let (t9, c) = a[5].carrying_mul_add(b[4], c, t9);
    let (t10, c) = a[5].carrying_mul_add(b[5], c, t10);
    let t11 = c;
    [t0, t1, t2, t3, t4, t5, t6, t7, t8, t9, t10, t11]
}

#[inline(always)]
fn mont_reduce(t: [u64; 12]) -> [u64; 6] {
    let mut r0 = t[0];
    let mut r1 = t[1];
    let mut r2 = t[2];
    let mut r3 = t[3];
    let mut r4 = t[4];
    let mut r5 = t[5];
    let mut r6 = t[6];
    let mut r7 = t[7];
    let mut r8 = t[8];
    let mut r9 = t[9];
    let mut r10 = t[10];
    let mut r11 = t[11];
    let mut r12 = 0u64;
    let m = r0.wrapping_mul(N0);
    let (lo, mut carry) = m.carrying_mul(MOD[0], 0);
    let s = (r0 as u128) + (lo as u128);
    r0 = s as u64;
    carry = carry.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(MOD[1], carry);
    let s = (r1 as u128) + (lo as u128);
    r1 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(MOD[2], carry);
    let s = (r2 as u128) + (lo as u128);
    r2 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(MOD[3], carry);
    let s = (r3 as u128) + (lo as u128);
    r3 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(MOD[4], carry);
    let s = (r4 as u128) + (lo as u128);
    r4 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(MOD[5], carry);
    let s = (r5 as u128) + (lo as u128);
    r5 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let s = (r6 as u128) + (carry as u128);
    r6 = s as u64;
    let mut c2 = (s >> 64) as u64;
    let s = (r7 as u128) + (c2 as u128);
    r7 = s as u64;
    c2 = (s >> 64) as u64;
    let s = (r8 as u128) + (c2 as u128);
    r8 = s as u64;
    c2 = (s >> 64) as u64;
    let s = (r9 as u128) + (c2 as u128);
    r9 = s as u64;
    c2 = (s >> 64) as u64;
    let s = (r10 as u128) + (c2 as u128);
    r10 = s as u64;
    c2 = (s >> 64) as u64;
    let s = (r11 as u128) + (c2 as u128);
    r11 = s as u64;
    c2 = (s >> 64) as u64;
    let s = (r12 as u128) + (c2 as u128);
    r12 = s as u64;
    c2 = (s >> 64) as u64;
    let m = r1.wrapping_mul(N0);
    let (lo, mut carry) = m.carrying_mul(MOD[0], 0);
    let s = (r1 as u128) + (lo as u128);
    r1 = s as u64;
    carry = carry.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(MOD[1], carry);
    let s = (r2 as u128) + (lo as u128);
    r2 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(MOD[2], carry);
    let s = (r3 as u128) + (lo as u128);
    r3 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(MOD[3], carry);
    let s = (r4 as u128) + (lo as u128);
    r4 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(MOD[4], carry);
    let s = (r5 as u128) + (lo as u128);
    r5 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(MOD[5], carry);
    let s = (r6 as u128) + (lo as u128);
    r6 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let s = (r7 as u128) + (carry as u128);
    r7 = s as u64;
    let mut c2 = (s >> 64) as u64;
    let s = (r8 as u128) + (c2 as u128);
    r8 = s as u64;
    c2 = (s >> 64) as u64;
    let s = (r9 as u128) + (c2 as u128);
    r9 = s as u64;
    c2 = (s >> 64) as u64;
    let s = (r10 as u128) + (c2 as u128);
    r10 = s as u64;
    c2 = (s >> 64) as u64;
    let s = (r11 as u128) + (c2 as u128);
    r11 = s as u64;
    c2 = (s >> 64) as u64;
    let s = (r12 as u128) + (c2 as u128);
    r12 = s as u64;
    c2 = (s >> 64) as u64;
    let m = r2.wrapping_mul(N0);
    let (lo, mut carry) = m.carrying_mul(MOD[0], 0);
    let s = (r2 as u128) + (lo as u128);
    r2 = s as u64;
    carry = carry.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(MOD[1], carry);
    let s = (r3 as u128) + (lo as u128);
    r3 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(MOD[2], carry);
    let s = (r4 as u128) + (lo as u128);
    r4 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(MOD[3], carry);
    let s = (r5 as u128) + (lo as u128);
    r5 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(MOD[4], carry);
    let s = (r6 as u128) + (lo as u128);
    r6 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(MOD[5], carry);
    let s = (r7 as u128) + (lo as u128);
    r7 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let s = (r8 as u128) + (carry as u128);
    r8 = s as u64;
    let mut c2 = (s >> 64) as u64;
    let s = (r9 as u128) + (c2 as u128);
    r9 = s as u64;
    c2 = (s >> 64) as u64;
    let s = (r10 as u128) + (c2 as u128);
    r10 = s as u64;
    c2 = (s >> 64) as u64;
    let s = (r11 as u128) + (c2 as u128);
    r11 = s as u64;
    c2 = (s >> 64) as u64;
    let s = (r12 as u128) + (c2 as u128);
    r12 = s as u64;
    c2 = (s >> 64) as u64;
    let m = r3.wrapping_mul(N0);
    let (lo, mut carry) = m.carrying_mul(MOD[0], 0);
    let s = (r3 as u128) + (lo as u128);
    r3 = s as u64;
    carry = carry.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(MOD[1], carry);
    let s = (r4 as u128) + (lo as u128);
    r4 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(MOD[2], carry);
    let s = (r5 as u128) + (lo as u128);
    r5 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(MOD[3], carry);
    let s = (r6 as u128) + (lo as u128);
    r6 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(MOD[4], carry);
    let s = (r7 as u128) + (lo as u128);
    r7 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(MOD[5], carry);
    let s = (r8 as u128) + (lo as u128);
    r8 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let s = (r9 as u128) + (carry as u128);
    r9 = s as u64;
    let mut c2 = (s >> 64) as u64;
    let s = (r10 as u128) + (c2 as u128);
    r10 = s as u64;
    c2 = (s >> 64) as u64;
    let s = (r11 as u128) + (c2 as u128);
    r11 = s as u64;
    c2 = (s >> 64) as u64;
    let s = (r12 as u128) + (c2 as u128);
    r12 = s as u64;
    c2 = (s >> 64) as u64;
    let m = r4.wrapping_mul(N0);
    let (lo, mut carry) = m.carrying_mul(MOD[0], 0);
    let s = (r4 as u128) + (lo as u128);
    r4 = s as u64;
    carry = carry.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(MOD[1], carry);
    let s = (r5 as u128) + (lo as u128);
    r5 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(MOD[2], carry);
    let s = (r6 as u128) + (lo as u128);
    r6 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(MOD[3], carry);
    let s = (r7 as u128) + (lo as u128);
    r7 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(MOD[4], carry);
    let s = (r8 as u128) + (lo as u128);
    r8 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(MOD[5], carry);
    let s = (r9 as u128) + (lo as u128);
    r9 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let s = (r10 as u128) + (carry as u128);
    r10 = s as u64;
    let mut c2 = (s >> 64) as u64;
    let s = (r11 as u128) + (c2 as u128);
    r11 = s as u64;
    c2 = (s >> 64) as u64;
    let s = (r12 as u128) + (c2 as u128);
    r12 = s as u64;
    c2 = (s >> 64) as u64;
    let m = r5.wrapping_mul(N0);
    let (lo, mut carry) = m.carrying_mul(MOD[0], 0);
    let s = (r5 as u128) + (lo as u128);
    r5 = s as u64;
    carry = carry.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(MOD[1], carry);
    let s = (r6 as u128) + (lo as u128);
    r6 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(MOD[2], carry);
    let s = (r7 as u128) + (lo as u128);
    r7 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(MOD[3], carry);
    let s = (r8 as u128) + (lo as u128);
    r8 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(MOD[4], carry);
    let s = (r9 as u128) + (lo as u128);
    r9 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let (lo, c) = m.carrying_mul(MOD[5], carry);
    let s = (r10 as u128) + (lo as u128);
    r10 = s as u64;
    carry = c.wrapping_add((s >> 64) as u64);
    let s = (r11 as u128) + (carry as u128);
    r11 = s as u64;
    let mut c2 = (s >> 64) as u64;
    let s = (r12 as u128) + (c2 as u128);
    r12 = s as u64;
    c2 = (s >> 64) as u64;
    let mut out = [r6, r7, r8, r9, r10, r11];
    let mut hi = r12;
    while hi != 0 || gte6(out, MOD) {
        let (d, br) = sub6(out, MOD);
        out = d;
        if br != 0 {
            hi = hi.wrapping_sub(1);
        }
    }
    out
}

#[inline(always)]
fn fp_mul(a: Fp, b: Fp) -> Fp {
    Fp {
        l: mont_reduce(mul_wide6(a.l, b.l)),
    }
}
fn fp_sqr(a: Fp) -> Fp {
    fp_mul(a, a)
}

fn fp_to_mont(raw: [u64; 6]) -> Fp {
    Fp {
        l: mont_reduce(mul_wide6(raw, R2)),
    }
}
fn fp_from_mont(a: Fp) -> [u64; 6] {
    let mut t = [0u64; 12];
    let mut i = 0;
    while i < 6 {
        t[i] = a.l[i];
        i += 1;
    }
    mont_reduce(t)
}

fn fp_pow(base: Fp, exp: &[u64]) -> Fp {
    let mut acc = MONT_ONE;
    let mut seen = false;
    let mut li = exp.len();
    while li > 0 {
        li -= 1;
        let mut bit = 64;
        while bit > 0 {
            bit -= 1;
            if seen {
                acc = fp_sqr(acc);
            }
            if ((exp[li] >> bit) & 1) == 1 {
                if seen {
                    acc = fp_mul(acc, base);
                } else {
                    acc = base;
                    seen = true;
                }
            }
        }
    }
    if !seen {
        MONT_ONE
    } else {
        acc
    }
}

fn is_zero6(a: [u64; 6]) -> bool {
    a[0] == 0 && a[1] == 0 && a[2] == 0 && a[3] == 0 && a[4] == 0 && a[5] == 0
}

fn is_one6(a: [u64; 6]) -> bool {
    a[0] == 1 && a[1] == 0 && a[2] == 0 && a[3] == 0 && a[4] == 0 && a[5] == 0
}

fn shr1_6(a: [u64; 6]) -> [u64; 6] {
    [
        (a[0] >> 1) | (a[1] << 63),
        (a[1] >> 1) | (a[2] << 63),
        (a[2] >> 1) | (a[3] << 63),
        (a[3] >> 1) | (a[4] << 63),
        (a[4] >> 1) | (a[5] << 63),
        a[5] >> 1,
    ]
}

fn shr1_6_carry(a: [u64; 6], carry: u64) -> [u64; 6] {
    [
        (a[0] >> 1) | (a[1] << 63),
        (a[1] >> 1) | (a[2] << 63),
        (a[2] >> 1) | (a[3] << 63),
        (a[3] >> 1) | (a[4] << 63),
        (a[4] >> 1) | (a[5] << 63),
        (a[5] >> 1) | (carry << 63),
    ]
}

fn inv_mod6(a: [u64; 6], m: [u64; 6]) -> Option<[u64; 6]> {
    if is_zero6(a) || gte6(a, m) {
        return None;
    }
    let mut u = a;
    let mut v = m;
    let mut x1 = [1u64, 0, 0, 0, 0, 0];
    let mut x2 = [0u64, 0, 0, 0, 0, 0];
    while !is_one6(u) && !is_one6(v) {
        if is_zero6(u) || is_zero6(v) {
            return None;
        }
        while (u[0] & 1) == 0 {
            u = shr1_6(u);
            if (x1[0] & 1) == 0 {
                x1 = shr1_6(x1);
            } else {
                let (sum, carry) = add6(x1, m);
                x1 = shr1_6_carry(sum, carry);
            }
        }
        while (v[0] & 1) == 0 {
            v = shr1_6(v);
            if (x2[0] & 1) == 0 {
                x2 = shr1_6(x2);
            } else {
                let (sum, carry) = add6(x2, m);
                x2 = shr1_6_carry(sum, carry);
            }
        }
        if gte6(u, v) {
            u = sub6(u, v).0;
            if !gte6(x1, x2) {
                x1 = add6(x1, m).0;
            }
            x1 = sub6(x1, x2).0;
        } else {
            v = sub6(v, u).0;
            if !gte6(x2, x1) {
                x2 = add6(x2, m).0;
            }
            x2 = sub6(x2, x1).0;
        }
    }
    if is_one6(u) {
        Some(x1)
    } else if is_one6(v) {
        Some(x2)
    } else {
        None
    }
}

const M62: u64 = u64::MAX >> 2;

#[derive(Clone, Copy)]
struct Signed62 {
    v: [i64; 7],
}

const BLS_MODINFO_MOD: Signed62 = Signed62 {
    v: [
        0x39feffffffffaaab,
        0x3aaffffac54ffffe,
        0x330d2a0f6b0f6241,
        0x1dd2e13ce144afd9,
        0x1ba7b6434bacd764,
        0x0447a8e5ff9a692c,
        0x1a0,
    ],
};
const BLS_INV62: u64 = 0x360c000300030003;

fn limbs_to_signed62(a: [u64; 6]) -> Signed62 {
    let mut v = [0i64; 7];
    let mut word = 0u128;
    let mut bits = 0u32;
    let mut src = 0usize;
    let mut dst = 0usize;
    while dst < 7 {
        while bits < 62 && src < 6 {
            word |= (a[src] as u128) << bits;
            bits += 64;
            src += 1;
        }
        v[dst] = (word as u64 & M62) as i64;
        word >>= 62;
        bits = bits.saturating_sub(62);
        dst += 1;
    }
    Signed62 { v }
}

fn signed62_to_limbs(a: Signed62) -> [u64; 6] {
    let mut out = [0u64; 6];
    let mut word = 0u128;
    let mut bits = 0u32;
    let mut dst = 0usize;
    let mut src = 0usize;
    while src < 7 {
        word |= (a.v[src] as u64 as u128) << bits;
        bits += 62;
        src += 1;
        while bits >= 64 && dst < 6 {
            out[dst] = word as u64;
            word >>= 64;
            bits -= 64;
            dst += 1;
        }
    }
    if dst < 6 {
        out[dst] = word as u64;
    }
    out
}

fn i128_mul_i64(a: i64, b: i64) -> i128 {
    (a as i128) * (b as i128)
}

fn divsteps_62_var(eta_in: i64, f0: u64, g0: u64) -> (i64, i64, i64, i64, i64) {
    let mut eta = eta_in;
    let mut u = 1u64;
    let mut v = 0u64;
    let mut q = 0u64;
    let mut r = 1u64;
    let mut f = f0;
    let mut g = g0;
    let mut i = 62i32;
    loop {
        let zeros = (g | (u64::MAX << (i as u32))).trailing_zeros() as i32;
        g >>= zeros as u32;
        u <<= zeros as u32;
        v <<= zeros as u32;
        eta -= zeros as i64;
        i -= zeros;
        if i == 0 {
            break;
        }
        let w: u64;
        if eta < 0 {
            eta = -eta;
            let tmpf = f;
            f = g;
            g = tmpf.wrapping_neg();
            let tmpu = u;
            u = q;
            q = tmpu.wrapping_neg();
            let tmpv = v;
            v = r;
            r = tmpv.wrapping_neg();
            let mut limit = (eta as i32) + 1;
            if limit > i {
                limit = i;
            }
            let m = (u64::MAX >> ((64 - limit) as u32)) & 63;
            w = f.wrapping_mul(g).wrapping_mul(f.wrapping_mul(f).wrapping_sub(2)) & m;
        } else {
            let mut limit = (eta as i32) + 1;
            if limit > i {
                limit = i;
            }
            let m = (u64::MAX >> ((64 - limit) as u32)) & 15;
            let w0 = f.wrapping_add((f.wrapping_add(1) & 4) << 1);
            w = w0.wrapping_neg().wrapping_mul(g) & m;
        }
        g = g.wrapping_add(f.wrapping_mul(w));
        q = q.wrapping_add(u.wrapping_mul(w));
        r = r.wrapping_add(v.wrapping_mul(w));
    }
    (eta, u as i64, v as i64, q as i64, r as i64)
}

fn update_fg_62(len: usize, f: &mut Signed62, g: &mut Signed62, u: i64, v: i64, q: i64, r: i64) {
    let mut cf = i128_mul_i64(u, f.v[0]) + i128_mul_i64(v, g.v[0]);
    let mut cg = i128_mul_i64(q, f.v[0]) + i128_mul_i64(r, g.v[0]);
    cf >>= 62;
    cg >>= 62;
    let mut i = 1;
    while i < len {
        cf += i128_mul_i64(u, f.v[i]) + i128_mul_i64(v, g.v[i]);
        cg += i128_mul_i64(q, f.v[i]) + i128_mul_i64(r, g.v[i]);
        f.v[i - 1] = ((cf as u64) & M62) as i64;
        g.v[i - 1] = ((cg as u64) & M62) as i64;
        cf >>= 62;
        cg >>= 62;
        i += 1;
    }
    f.v[len - 1] = cf as i64;
    g.v[len - 1] = cg as i64;
}

fn update_de_62(d: &mut Signed62, e: &mut Signed62, u: i64, v: i64, q: i64, r: i64) {
    let modulus = BLS_MODINFO_MOD.v;
    let sd = d.v[6] >> 63;
    let se = e.v[6] >> 63;
    let mut md = (u & sd).wrapping_add(v & se);
    let mut me = (q & sd).wrapping_add(r & se);
    let mut cd = i128_mul_i64(u, d.v[0]) + i128_mul_i64(v, e.v[0]);
    let mut ce = i128_mul_i64(q, d.v[0]) + i128_mul_i64(r, e.v[0]);
    md = md.wrapping_sub(((BLS_INV62.wrapping_mul(cd as u64).wrapping_add(md as u64)) & M62) as i64);
    me = me.wrapping_sub(((BLS_INV62.wrapping_mul(ce as u64).wrapping_add(me as u64)) & M62) as i64);
    cd += i128_mul_i64(modulus[0], md);
    ce += i128_mul_i64(modulus[0], me);
    cd >>= 62;
    ce >>= 62;
    let mut i = 1;
    while i < 7 {
        cd += i128_mul_i64(u, d.v[i]) + i128_mul_i64(v, e.v[i]);
        ce += i128_mul_i64(q, d.v[i]) + i128_mul_i64(r, e.v[i]);
        if modulus[i] != 0 {
            cd += i128_mul_i64(modulus[i], md);
            ce += i128_mul_i64(modulus[i], me);
        }
        d.v[i - 1] = ((cd as u64) & M62) as i64;
        e.v[i - 1] = ((ce as u64) & M62) as i64;
        cd >>= 62;
        ce >>= 62;
        i += 1;
    }
    d.v[6] = cd as i64;
    e.v[6] = ce as i64;
}

fn normalize_62(r: &mut Signed62, sign: i64) {
    let modulus = BLS_MODINFO_MOD.v;
    let mut i = 0;
    let cond_add = r.v[6] >> 63;
    while i < 7 {
        r.v[i] = r.v[i].wrapping_add(modulus[i] & cond_add);
        i += 1;
    }
    let cond_negate = sign >> 63;
    i = 0;
    while i < 7 {
        r.v[i] = (r.v[i] ^ cond_negate).wrapping_sub(cond_negate);
        i += 1;
    }
    i = 0;
    while i < 6 {
        r.v[i + 1] = r.v[i + 1].wrapping_add(r.v[i] >> 62);
        r.v[i] &= M62 as i64;
        i += 1;
    }
    let cond_add = r.v[6] >> 63;
    i = 0;
    while i < 7 {
        r.v[i] = r.v[i].wrapping_add(modulus[i] & cond_add);
        i += 1;
    }
    i = 0;
    while i < 6 {
        r.v[i + 1] = r.v[i + 1].wrapping_add(r.v[i] >> 62);
        r.v[i] &= M62 as i64;
        i += 1;
    }
}

fn modinv62_var(x: Signed62) -> Signed62 {
    let mut d = Signed62 { v: [0, 0, 0, 0, 0, 0, 0] };
    let mut e = Signed62 { v: [1, 0, 0, 0, 0, 0, 0] };
    let mut f = BLS_MODINFO_MOD;
    let mut g = x;
    let mut eta = -1i64;
    let mut len = 7usize;
    let mut steps = 0;
    loop {
        let (eta_n, u, v, q, r) = divsteps_62_var(eta, f.v[0] as u64, g.v[0] as u64);
        eta = eta_n;
        update_de_62(&mut d, &mut e, u, v, q, r);
        update_fg_62(len, &mut f, &mut g, u, v, q, r);
        if g.v[0] == 0 {
            let mut cond = 0i64;
            let mut j = 1;
            while j < len {
                cond |= g.v[j];
                j += 1;
            }
            if cond == 0 {
                break;
            }
        }
        let fn_ = f.v[len - 1];
        let gn = g.v[len - 1];
        let mut cond = ((len as i64) - 2) >> 63;
        cond |= fn_ ^ (fn_ >> 63);
        cond |= gn ^ (gn >> 63);
        if cond == 0 {
            f.v[len - 2] |= ((fn_ as u64) << 62) as i64;
            g.v[len - 2] |= ((gn as u64) << 62) as i64;
            len -= 1;
        }
        steps += 1;
        if steps > 24 {
            break;
        }
    }
    normalize_62(&mut d, f.v[len - 1]);
    d
}

fn fp_inv(a: Fp) -> Fp {
    if a.l == [0, 0, 0, 0, 0, 0] {
        return fp_zero();
    }
    let raw = fp_from_mont(a);
    let inv = signed62_to_limbs(modinv62_var(limbs_to_signed62(raw)));
    fp_to_mont(inv)
}

fn fp2_zero() -> Fp2 {
    Fp2 {
        c0: fp_zero(),
        c1: fp_zero(),
    }
}
fn fp2_one() -> Fp2 {
    Fp2 {
        c0: MONT_ONE,
        c1: fp_zero(),
    }
}
fn fp2_is_zero(a: Fp2) -> bool {
    fp_is_zero(a.c0) && fp_is_zero(a.c1)
}
fn fp2_add(a: Fp2, b: Fp2) -> Fp2 {
    Fp2 {
        c0: fp_add(a.c0, b.c0),
        c1: fp_add(a.c1, b.c1),
    }
}
fn fp2_sub(a: Fp2, b: Fp2) -> Fp2 {
    Fp2 {
        c0: fp_sub(a.c0, b.c0),
        c1: fp_sub(a.c1, b.c1),
    }
}
fn fp2_neg(a: Fp2) -> Fp2 {
    Fp2 {
        c0: fp_neg(a.c0),
        c1: fp_neg(a.c1),
    }
}
fn fp2_mul(a: Fp2, b: Fp2) -> Fp2 {
    let ac = fp_mul(a.c0, b.c0);
    let bd = fp_mul(a.c1, b.c1);
    let ad = fp_mul(a.c0, b.c1);
    let bc = fp_mul(a.c1, b.c0);
    Fp2 {
        c0: fp_sub(ac, bd),
        c1: fp_add(ad, bc),
    }
}
fn fp2_sqr(a: Fp2) -> Fp2 {
    let t = fp_add(a.c0, a.c1);
    let u = fp_sub(a.c0, a.c1);
    Fp2 {
        c0: fp_mul(t, u),
        c1: fp_mul(fp_add(a.c0, a.c0), a.c1),
    }
}
fn fp2_conj(a: Fp2) -> Fp2 {
    Fp2 {
        c0: a.c0,
        c1: fp_neg(a.c1),
    }
}
fn fp2_mul_xi(a: Fp2) -> Fp2 {
    // (c0 + c1 u)(1+u) = (c0-c1) + (c0+c1)u
    Fp2 {
        c0: fp_sub(a.c0, a.c1),
        c1: fp_add(a.c0, a.c1),
    }
}
fn fp2_mul_fp(a: Fp2, k: Fp) -> Fp2 {
    Fp2 {
        c0: fp_mul(a.c0, k),
        c1: fp_mul(a.c1, k),
    }
}
fn fp2_inv(a: Fp2) -> Fp2 {
    let n = fp_add(fp_sqr(a.c0), fp_sqr(a.c1));
    let inv = fp_inv(n);
    Fp2 {
        c0: fp_mul(a.c0, inv),
        c1: fp_neg(fp_mul(a.c1, inv)),
    }
}
fn fp2_pow(base: Fp2, exp: &[u64]) -> Fp2 {
    let mut acc = fp2_one();
    let mut seen = false;
    let mut li = exp.len();
    while li > 0 {
        li -= 1;
        let mut bit = 64;
        while bit > 0 {
            bit -= 1;
            if seen {
                acc = fp2_sqr(acc);
            }
            if ((exp[li] >> bit) & 1) == 1 {
                if seen {
                    acc = fp2_mul(acc, base);
                } else {
                    acc = base;
                    seen = true;
                }
            }
        }
    }
    if !seen {
        fp2_one()
    } else {
        acc
    }
}

fn fp6_zero() -> Fp6 {
    Fp6 {
        c0: fp2_zero(),
        c1: fp2_zero(),
        c2: fp2_zero(),
    }
}
fn fp6_one() -> Fp6 {
    Fp6 {
        c0: fp2_one(),
        c1: fp2_zero(),
        c2: fp2_zero(),
    }
}
fn fp6_add(a: Fp6, b: Fp6) -> Fp6 {
    Fp6 {
        c0: fp2_add(a.c0, b.c0),
        c1: fp2_add(a.c1, b.c1),
        c2: fp2_add(a.c2, b.c2),
    }
}
fn fp6_sub(a: Fp6, b: Fp6) -> Fp6 {
    Fp6 {
        c0: fp2_sub(a.c0, b.c0),
        c1: fp2_sub(a.c1, b.c1),
        c2: fp2_sub(a.c2, b.c2),
    }
}
fn fp6_neg(a: Fp6) -> Fp6 {
    Fp6 {
        c0: fp2_neg(a.c0),
        c1: fp2_neg(a.c1),
        c2: fp2_neg(a.c2),
    }
}
fn fp6_mul(a: Fp6, b: Fp6) -> Fp6 {
    let a_a = fp2_mul(a.c0, b.c0);
    let b_b = fp2_mul(a.c1, b.c1);
    let c_c = fp2_mul(a.c2, b.c2);
    Fp6 {
        c0: fp2_add(a_a, fp2_mul_xi(fp2_sub(fp2_mul(fp2_add(a.c1, a.c2), fp2_add(b.c1, b.c2)), fp2_add(b_b, c_c)))),
        c1: fp2_add(fp2_sub(fp2_mul(fp2_add(a.c0, a.c1), fp2_add(b.c0, b.c1)), fp2_add(a_a, b_b)), fp2_mul_xi(c_c)),
        c2: fp2_add(fp2_sub(fp2_mul(fp2_add(a.c0, a.c2), fp2_add(b.c0, b.c2)), fp2_add(a_a, c_c)), b_b),
    }
}
fn fp6_sqr(a: Fp6) -> Fp6 {
    fp6_mul(a, a)
}
fn fp6_mul_v(a: Fp6) -> Fp6 {
    Fp6 {
        c0: fp2_mul_xi(a.c2),
        c1: a.c0,
        c2: a.c1,
    }
}
fn fp6_mul_fp2(a: Fp6, k: Fp2) -> Fp6 {
    Fp6 {
        c0: fp2_mul(a.c0, k),
        c1: fp2_mul(a.c1, k),
        c2: fp2_mul(a.c2, k),
    }
}
fn fp6_inv(a: Fp6) -> Fp6 {
    let c0 = fp2_sub(fp2_sqr(a.c0), fp2_mul_xi(fp2_mul(a.c1, a.c2)));
    let c1 = fp2_sub(fp2_mul_xi(fp2_sqr(a.c2)), fp2_mul(a.c0, a.c1));
    let c2 = fp2_sub(fp2_sqr(a.c1), fp2_mul(a.c0, a.c2));
    let t = fp2_add(fp2_mul(a.c0, c0), fp2_mul_xi(fp2_add(fp2_mul(a.c1, c2), fp2_mul(a.c2, c1))));
    let inv = fp2_inv(t);
    Fp6 {
        c0: fp2_mul(c0, inv),
        c1: fp2_mul(c1, inv),
        c2: fp2_mul(c2, inv),
    }
}
fn fp6_frobenius(a: Fp6) -> Fp6 {
    Fp6 {
        c0: fp2_conj(a.c0),
        c1: fp2_mul(fp2_conj(a.c1), FP6_FROB_C1),
        c2: fp2_mul(fp2_conj(a.c2), FP6_FROB_C2),
    }
}

fn fp12_one() -> Fp12 {
    Fp12 {
        c0: fp6_one(),
        c1: fp6_zero(),
    }
}
fn fp12_mul(a: Fp12, b: Fp12) -> Fp12 {
    let aa = fp6_mul(a.c0, b.c0);
    let bb = fp6_mul(a.c1, b.c1);
    Fp12 {
        c0: fp6_add(aa, fp6_mul_v(bb)),
        c1: fp6_sub(fp6_sub(fp6_mul(fp6_add(a.c0, a.c1), fp6_add(b.c0, b.c1)), aa), bb),
    }
}
fn fp12_sqr(a: Fp12) -> Fp12 {
    // Complex squaring: (c0 + c1 v)^2 = c0^2 + c1^2 v + 2 c0 c1 v, with v^2 the Fp6 twist.
    let t0 = fp6_sqr(a.c0);
    let t1 = fp6_sqr(a.c1);
    let t2 = fp6_mul(a.c0, a.c1);
    Fp12 {
        c0: fp6_add(t0, fp6_mul_v(t1)),
        c1: fp6_add(t2, t2),
    }
}
fn fp12_conj(a: Fp12) -> Fp12 {
    Fp12 {
        c0: a.c0,
        c1: fp6_neg(a.c1),
    }
}
fn fp12_inv(a: Fp12) -> Fp12 {
    let t = fp6_sub(fp6_sqr(a.c0), fp6_mul_v(fp6_sqr(a.c1)));
    let inv = fp6_inv(t);
    Fp12 {
        c0: fp6_mul(a.c0, inv),
        c1: fp6_neg(fp6_mul(a.c1, inv)),
    }
}
fn fp12_is_one(a: Fp12) -> bool {
    a.c0.c0 == fp2_one()
        && fp2_is_zero(a.c0.c1)
        && fp2_is_zero(a.c0.c2)
        && fp2_is_zero(a.c1.c0)
        && fp2_is_zero(a.c1.c1)
        && fp2_is_zero(a.c1.c2)
}
fn fp12_frobenius(a: Fp12) -> Fp12 {
    Fp12 {
        c0: fp6_frobenius(a.c0),
        c1: fp6_mul_fp2(fp6_frobenius(a.c1), FP12_FROB_C),
    }
}
fn fp12_frobenius2(a: Fp12) -> Fp12 {
    let gamma = BETA;
    let delta = fp_add(gamma, MONT_ONE);
    Fp12 {
        c0: Fp6 {
            c0: a.c0.c0,
            c1: fp2_mul_fp(a.c0.c1, gamma),
            c2: fp2_mul_fp(a.c0.c2, fp_neg(delta)),
        },
        c1: Fp6 {
            c0: fp2_mul_fp(a.c1.c0, delta),
            c1: fp2_neg(a.c1.c1),
            c2: fp2_mul_fp(a.c1.c2, fp_neg(gamma)),
        },
    }
}

fn fp4_square(a: Fp2, b: Fp2) -> (Fp2, Fp2) {
    let t0 = fp2_sqr(a);
    let t1 = fp2_sqr(b);
    let t2 = fp2_mul_xi(t1);
    let c0 = fp2_add(t2, t0);
    let t = fp2_sqr(fp2_add(a, b));
    let c1 = fp2_sub(fp2_sub(t, t0), t1);
    (c0, c1)
}

fn cyclotomic_square(f: Fp12) -> Fp12 {
    let mut z0 = f.c0.c0;
    let mut z4 = f.c0.c1;
    let mut z3 = f.c0.c2;
    let mut z2 = f.c1.c0;
    let mut z1 = f.c1.c1;
    let mut z5 = f.c1.c2;

    let (t0, t1) = fp4_square(z0, z1);
    z0 = fp2_sub(t0, z0);
    z0 = fp2_add(fp2_add(z0, z0), t0);
    z1 = fp2_add(t1, z1);
    z1 = fp2_add(fp2_add(z1, z1), t1);

    let (t0b, t1b) = fp4_square(z2, z3);
    let (t2, t3) = fp4_square(z4, z5);

    z4 = fp2_sub(t0b, z4);
    z4 = fp2_add(fp2_add(z4, z4), t0b);
    z5 = fp2_add(t1b, z5);
    z5 = fp2_add(fp2_add(z5, z5), t1b);

    let t0c = fp2_mul_xi(t3);
    z2 = fp2_add(t0c, z2);
    z2 = fp2_add(fp2_add(z2, z2), t0c);
    z3 = fp2_sub(t2, z3);
    z3 = fp2_add(fp2_add(z3, z3), t2);

    Fp12 {
        c0: Fp6 {
            c0: z0,
            c1: z4,
            c2: z3,
        },
        c1: Fp6 {
            c0: z2,
            c1: z1,
            c2: z5,
        },
    }
}

fn cyclotomic_exp_x(f: Fp12) -> Fp12 {
    let mut tmp = fp12_one();
    let mut found = false;
    let mut bit = 64;
    while bit > 0 {
        bit -= 1;
        let b = ((BLS_X >> bit) & 1) == 1;
        if found {
            tmp = cyclotomic_square(tmp);
        } else {
            found = b;
        }
        if b {
            tmp = fp12_mul(tmp, f);
        }
    }
    fp12_conj(tmp)
}

fn final_exp(f: Fp12) -> Fp12 {
    let inv = fp12_inv(f);
    let unitary = fp12_mul(fp12_conj(f), inv);
    let mut t2 = fp12_mul(fp12_frobenius2(unitary), unitary);

    let mut t1 = fp12_conj(cyclotomic_square(t2));
    let mut t3 = cyclotomic_exp_x(t2);
    let mut t4 = fp12_mul(t1, t3);
    t1 = cyclotomic_exp_x(t4);
    t4 = fp12_conj(t4);
    let mut ff = fp12_mul(t2, t4);
    t4 = cyclotomic_square(t3);
    let t0 = cyclotomic_exp_x(t1);
    t3 = fp12_mul(t3, t0);
    t3 = fp12_frobenius2(t3);
    ff = fp12_mul(ff, t3);
    t4 = fp12_mul(t4, cyclotomic_exp_x(t0));
    ff = fp12_mul(ff, cyclotomic_exp_x(t4));
    t4 = fp12_mul(t4, fp12_conj(t2));
    t2 = fp12_mul(t2, t1);
    t2 = fp12_frobenius2(fp12_frobenius(t2));
    ff = fp12_mul(ff, t2);
    t4 = fp12_frobenius(t4);
    fp12_mul(ff, t4)
}

fn g1_inf() -> G1 {
    G1 {
        x: MONT_ONE,
        y: MONT_ONE,
        z: fp_zero(),
    }
}
fn g1_is_inf(p: G1) -> bool {
    fp_is_zero(p.z)
}
fn g1_from_affine(x: Fp, y: Fp) -> G1 {
    G1 {
        x,
        y,
        z: MONT_ONE,
    }
}

fn g1_double(p: G1) -> G1 {
    if g1_is_inf(p) || fp_is_zero(p.y) {
        return g1_inf();
    }
    let xx = fp_sqr(p.x);
    let yy = fp_sqr(p.y);
    let yyyy = fp_sqr(yy);
    let s = {
        let t = fp_add(p.x, yy);
        let t = fp_sqr(t);
        let t = fp_sub(t, xx);
        let t = fp_sub(t, yyyy);
        fp_add(t, t)
    };
    let m = fp_add(fp_add(xx, xx), xx);
    let x3 = fp_sub(fp_sqr(m), fp_add(s, s));
    let y3 = {
        let eight = {
            let t = fp_add(yyyy, yyyy);
            let t = fp_add(t, t);
            fp_add(t, t)
        };
        fp_sub(fp_mul(m, fp_sub(s, x3)), eight)
    };
    let z3 = {
        let t = fp_add(p.y, p.z);
        let t = fp_sqr(t);
        let t = fp_sub(t, yy);
        fp_sub(t, fp_sqr(p.z))
    };
    G1 {
        x: x3,
        y: y3,
        z: z3,
    }
}

fn g1_add_pts(p: G1, q: G1) -> G1 {
    if g1_is_inf(p) {
        return q;
    }
    if g1_is_inf(q) {
        return p;
    }
    let z1z1 = fp_sqr(p.z);
    let z2z2 = fp_sqr(q.z);
    let u1 = fp_mul(p.x, z2z2);
    let u2 = fp_mul(q.x, z1z1);
    let s1 = fp_mul(p.y, fp_mul(q.z, z2z2));
    let s2 = fp_mul(q.y, fp_mul(p.z, z1z1));
    if u1 == u2 {
        if s1 == s2 {
            return g1_double(p);
        }
        return g1_inf();
    }
    let h = fp_sub(u2, u1);
    let rr = fp_sub(s2, s1);
    let hh = fp_sqr(h);
    let hhh = fp_mul(h, hh);
    let v = fp_mul(u1, hh);
    let x3 = fp_sub(fp_sub(fp_sqr(rr), hhh), fp_add(v, v));
    let y3 = fp_sub(fp_mul(rr, fp_sub(v, x3)), fp_mul(s1, hhh));
    let z3 = fp_mul(fp_mul(h, p.z), q.z);
    G1 {
        x: x3,
        y: y3,
        z: z3,
    }
}

fn bit_len(limbs: &[u64]) -> usize {
    let mut i = limbs.len();
    while i > 0 {
        i -= 1;
        if limbs[i] != 0 {
            let mut b = 64;
            while b > 0 {
                b -= 1;
                if ((limbs[i] >> b) & 1) == 1 {
                    return i * 64 + b + 1;
                }
            }
        }
    }
    0
}
fn bit_get(limbs: &[u64], i: usize) -> bool {
    let limb = i / 64;
    if limb >= limbs.len() {
        return false;
    }
    ((limbs[limb] >> (i % 64)) & 1) == 1
}

fn g1_mul(p: G1, k: &[u64]) -> G1 {
    let n = bit_len(k);
    if n == 0 || g1_is_inf(p) {
        return g1_inf();
    }
    let mut acc = g1_inf();
    let mut i = n;
    while i > 0 {
        i -= 1;
        acc = g1_double(acc);
        if bit_get(k, i) {
            acc = g1_add_pts(acc, p);
        }
    }
    acc
}

fn g1_affine(p: G1) -> (Fp, Fp, bool) {
    if g1_is_inf(p) {
        return (fp_zero(), fp_zero(), true);
    }
    let zinv = fp_inv(p.z);
    let z2 = fp_sqr(zinv);
    let z3 = fp_mul(z2, zinv);
    (fp_mul(p.x, z2), fp_mul(p.y, z3), false)
}

fn g1_on_curve_affine(x: Fp, y: Fp) -> bool {
    let y2 = fp_sqr(y);
    let x3 = fp_mul(fp_sqr(x), x);
    let four = fp_add(fp_add(MONT_ONE, MONT_ONE), fp_add(MONT_ONE, MONT_ONE));
    y2 == fp_add(x3, four)
}

fn g2_inf() -> G2 {
    G2 {
        x: fp2_one(),
        y: fp2_one(),
        z: fp2_zero(),
    }
}
fn g2_is_inf(p: G2) -> bool {
    fp2_is_zero(p.z)
}
fn g2_from_affine(x: Fp2, y: Fp2) -> G2 {
    G2 {
        x,
        y,
        z: fp2_one(),
    }
}
fn g2_b() -> Fp2 {
    Fp2 {
        c0: B2_C0,
        c1: B2_C0,
    }
}

fn g2_double(p: G2) -> G2 {
    if g2_is_inf(p) || fp2_is_zero(p.y) {
        return g2_inf();
    }
    let xx = fp2_sqr(p.x);
    let yy = fp2_sqr(p.y);
    let yyyy = fp2_sqr(yy);
    let s = {
        let t = fp2_add(p.x, yy);
        let t = fp2_sqr(t);
        let t = fp2_sub(t, xx);
        let t = fp2_sub(t, yyyy);
        fp2_add(t, t)
    };
    let m = fp2_add(fp2_add(xx, xx), xx);
    let x3 = fp2_sub(fp2_sqr(m), fp2_add(s, s));
    let y3 = {
        let eight = {
            let t = fp2_add(yyyy, yyyy);
            let t = fp2_add(t, t);
            fp2_add(t, t)
        };
        fp2_sub(fp2_mul(m, fp2_sub(s, x3)), eight)
    };
    let z3 = {
        let t = fp2_add(p.y, p.z);
        let t = fp2_sqr(t);
        let t = fp2_sub(t, yy);
        fp2_sub(t, fp2_sqr(p.z))
    };
    G2 {
        x: x3,
        y: y3,
        z: z3,
    }
}

fn g2_add_pts(p: G2, q: G2) -> G2 {
    if g2_is_inf(p) {
        return q;
    }
    if g2_is_inf(q) {
        return p;
    }
    let z1z1 = fp2_sqr(p.z);
    let z2z2 = fp2_sqr(q.z);
    let u1 = fp2_mul(p.x, z2z2);
    let u2 = fp2_mul(q.x, z1z1);
    let s1 = fp2_mul(p.y, fp2_mul(q.z, z2z2));
    let s2 = fp2_mul(q.y, fp2_mul(p.z, z1z1));
    if u1 == u2 {
        if s1 == s2 {
            return g2_double(p);
        }
        return g2_inf();
    }
    let h = fp2_sub(u2, u1);
    let rr = fp2_sub(s2, s1);
    let hh = fp2_sqr(h);
    let hhh = fp2_mul(h, hh);
    let v = fp2_mul(u1, hh);
    let x3 = fp2_sub(fp2_sub(fp2_sqr(rr), hhh), fp2_add(v, v));
    let y3 = fp2_sub(fp2_mul(rr, fp2_sub(v, x3)), fp2_mul(s1, hhh));
    let z3 = fp2_mul(fp2_mul(h, p.z), q.z);
    G2 {
        x: x3,
        y: y3,
        z: z3,
    }
}

fn g2_mul(p: G2, k: &[u64]) -> G2 {
    let n = bit_len(k);
    if n == 0 || g2_is_inf(p) {
        return g2_inf();
    }
    let mut acc = g2_inf();
    let mut i = n;
    while i > 0 {
        i -= 1;
        acc = g2_double(acc);
        if bit_get(k, i) {
            acc = g2_add_pts(acc, p);
        }
    }
    acc
}

fn g2_affine(p: G2) -> (Fp2, Fp2, bool) {
    if g2_is_inf(p) {
        return (fp2_zero(), fp2_zero(), true);
    }
    let zinv = fp2_inv(p.z);
    let z2 = fp2_sqr(zinv);
    let z3 = fp2_mul(z2, zinv);
    (fp2_mul(p.x, z2), fp2_mul(p.y, z3), false)
}

fn g2_on_curve_affine(x: Fp2, y: Fp2) -> bool {
    let y2 = fp2_sqr(y);
    let x3 = fp2_mul(fp2_sqr(x), x);
    y2 == fp2_add(x3, g2_b())
}

fn read_fp(input: &[u8], off: usize) -> Result<Fp, ()> {
    if off + 64 > input.len() {
        return Err(());
    }
    let mut i = 0;
    while i < 16 {
        if input[off + i] != 0 {
            return Err(());
        }
        i += 1;
    }
    let mut raw = [0u64; 6];
    i = 0;
    while i < 6 {
        let mut v = 0u64;
        let mut j = 0;
        while j < 8 {
            v = (v << 8) | input[off + 16 + i * 8 + j] as u64;
            j += 1;
        }
        raw[5 - i] = v;
        i += 1;
    }
    if gte6(raw, MOD) {
        return Err(());
    }
    Ok(fp_to_mont(raw))
}

fn read_fp2(input: &[u8], off: usize) -> Result<Fp2, ()> {
    Ok(Fp2 {
        c0: read_fp(input, off)?,
        c1: read_fp(input, off + 64)?,
    })
}

fn write_fp(out: &mut [u8], off: usize, a: Fp) {
    let raw = fp_from_mont(a);
    let mut i = 0;
    while i < 16 {
        out[off + i] = 0;
        i += 1;
    }
    i = 0;
    while i < 6 {
        let v = raw[5 - i];
        let mut j = 0;
        while j < 8 {
            out[off + 16 + i * 8 + j] = (v >> (56 - 8 * j)) as u8;
            j += 1;
        }
        i += 1;
    }
}

fn write_fp2(out: &mut [u8], off: usize, a: Fp2) {
    write_fp(out, off, a.c0);
    write_fp(out, off + 64, a.c1);
}

fn read_g1(input: &[u8], off: usize, subgroup: bool) -> Result<G1, ()> {
    let x = read_fp(input, off)?;
    let y = read_fp(input, off + 64)?;
    if fp_is_zero(x) && fp_is_zero(y) {
        return Ok(g1_inf());
    }
    if !g1_on_curve_affine(x, y) {
        return Err(());
    }
    let p = g1_from_affine(x, y);
    if subgroup && !g1_in_subgroup(p) {
        return Err(());
    }
    Ok(p)
}

fn read_g2(input: &[u8], off: usize, subgroup: bool) -> Result<G2, ()> {
    let x = read_fp2(input, off)?;
    let y = read_fp2(input, off + 128)?;
    if fp2_is_zero(x) && fp2_is_zero(y) {
        return Ok(g2_inf());
    }
    if !g2_on_curve_affine(x, y) {
        return Err(());
    }
    let p = g2_from_affine(x, y);
    if subgroup {
        let q = g2_mul(p, &CURVE_ORDER);
        if !g2_is_inf(q) {
            return Err(());
        }
    }
    Ok(p)
}

fn encode_g1(p: G1) -> Vec<u8> {
    let mut out = vec![0u8; 128];
    let (x, y, inf) = g1_affine(p);
    if !inf {
        write_fp(&mut out, 0, x);
        write_fp(&mut out, 64, y);
    }
    out
}

fn encode_g2(p: G2) -> Vec<u8> {
    let mut out = vec![0u8; 256];
    let (x, y, inf) = g2_affine(p);
    if !inf {
        write_fp2(&mut out, 0, x);
        write_fp2(&mut out, 128, y);
    }
    out
}

fn read_scalar(input: &[u8], off: usize) -> [u64; 4] {
    let mut l = [0u64; 4];
    let mut i = 0;
    while i < 4 {
        let mut v = 0u64;
        let mut j = 0;
        while j < 8 {
            v = (v << 8) | input[off + i * 8 + j] as u64;
            j += 1;
        }
        l[3 - i] = v;
        i += 1;
    }
    l
}

fn fp_sgn0(a: Fp) -> bool {
    let raw = fp_from_mont(a);
    (raw[0] & 1) == 1
}

fn fp_lex_larger(a: Fp) -> bool {
    let raw = fp_from_mont(a);
    // (p - 1) / 2
    let half = [
        0xdcff7fffffffd555u64,
        0x0f55ffff58a9ffff,
        0xb39869507b587b12,
        0xb23ba5c279c2895f,
        0x258dd3db21a5d66b,
        0x0d0088f51cbff34d,
    ];
    let mut i = 6;
    while i > 0 {
        i -= 1;
        if raw[i] > half[i] {
            return true;
        }
        if raw[i] < half[i] {
            return false;
        }
    }
    false
}
fn fp2_sgn0(a: Fp2) -> bool {
    let s0 = fp_sgn0(a.c0);
    let z0 = fp_is_zero(a.c0);
    let s1 = fp_sgn0(a.c1);
    s0 || (z0 && s1)
}

fn eval_fp_poly(coeffs: &[Fp], x: Fp, zpow: &[Fp]) -> Fp {
    // Horner matching py_ecc iso_map: start from last coeff, then
    // for reversed(coeffs[:-1]): acc = acc * x + z_powers[j] * k
    let n = coeffs.len();
    let mut acc = coeffs[n - 1];
    let mut j = 0;
    let mut idx = n - 1;
    while idx > 0 {
        idx -= 1;
        acc = fp_add(fp_mul(acc, x), fp_mul(zpow[j], coeffs[idx]));
        j += 1;
    }
    acc
}

fn eval_fp2_poly(coeffs: &[Fp2], x: Fp2, zpow: &[Fp2]) -> Fp2 {
    let n = coeffs.len();
    let mut acc = coeffs[n - 1];
    let mut j = 0;
    let mut idx = n - 1;
    while idx > 0 {
        idx -= 1;
        acc = fp2_add(fp2_mul(acc, x), fp2_mul(zpow[j], coeffs[idx]));
        j += 1;
    }
    acc
}

fn map_g1(u: Fp) -> G1 {
    let t2 = fp_sqr(u);
    let z_t2 = fp_mul(ISO11_Z, t2);
    let mut temp = fp_add(z_t2, fp_sqr(z_t2));
    let mut den = fp_neg(fp_mul(ISO11_A, temp));
    temp = fp_add(temp, MONT_ONE);
    let mut num = fp_mul(ISO11_B, temp);
    if fp_is_zero(den) {
        den = fp_mul(ISO11_Z, ISO11_A);
    }
    let v = fp_mul(fp_sqr(den), den);
    let u_rhs = fp_add(
        fp_add(fp_mul(fp_sqr(num), num), fp_mul(fp_mul(ISO11_A, num), fp_sqr(den))),
        fp_mul(ISO11_B, v),
    );
    // sqrt_division: result = u*v * (u*v * v^2)^((p-3)/4)
    let temp_sd = fp_mul(u_rhs, v);
    let mut y = fp_mul(temp_sd, fp_pow(fp_mul(temp_sd, fp_sqr(v)), &P_MINUS_3_DIV_4));
    let valid = fp_sub(fp_mul(fp_sqr(y), v), u_rhs);
    if !fp_is_zero(valid) {
        y = fp_mul(fp_mul(y, fp_mul(t2, u)), SQRT_M11_CUBED);
        num = fp_mul(num, z_t2);
    }
    if fp_sgn0(u) != fp_sgn0(y) {
        y = fp_neg(y);
    }
    y = fp_mul(y, den);

    // isogeny
    let mut zpow = [fp_zero(); 15];
    zpow[0] = den;
    let mut i = 1;
    while i < 15 {
        zpow[i] = fp_mul(zpow[i - 1], den);
        i += 1;
    }
    let mut x_num = eval_fp_poly(&ISO11_XN, num, &zpow);
    let mut x_den = eval_fp_poly(&ISO11_XD, num, &zpow);
    let mut y_num = eval_fp_poly(&ISO11_YN, num, &zpow);
    let mut y_den = eval_fp_poly(&ISO11_YD, num, &zpow);
    x_den = fp_mul(x_den, den);
    y_num = fp_mul(y_num, y);
    y_den = fp_mul(y_den, den);
    // py_ecc returns homogeneous (X:Y:Z) with affine x=X/Z, y=Y/Z.
    let z = fp_mul(x_den, y_den);
    let x = fp_mul(x_num, y_den);
    let yy = fp_mul(y_num, x_den);
    let p = if fp_is_zero(z) {
        g1_inf()
    } else {
        let zi = fp_inv(z);
        g1_from_affine(fp_mul(x, zi), fp_mul(yy, zi))
    };
    g1_mul(p, &[H_EFF_G1])
}

fn map_g2(t: Fp2) -> G2 {
    let t2 = fp2_sqr(t);
    let z_t2 = fp2_mul(ISO3_Z, t2);
    let mut temp = fp2_add(z_t2, fp2_sqr(z_t2));
    let mut den = fp2_neg(fp2_mul(ISO3_A, temp));
    temp = fp2_add(temp, fp2_one());
    let mut num = fp2_mul(ISO3_B, temp);
    if fp2_is_zero(den) {
        den = fp2_mul(ISO3_Z, ISO3_A);
    }
    let v = fp2_mul(fp2_sqr(den), den);
    let u_rhs = fp2_add(
        fp2_add(fp2_mul(fp2_sqr(num), num), fp2_mul(fp2_mul(ISO3_A, num), fp2_sqr(den))),
        fp2_mul(ISO3_B, v),
    );

    // sqrt_division_FQ2
    let v2 = fp2_sqr(v);
    let v4 = fp2_sqr(v2);
    let v7 = fp2_mul(fp2_mul(v4, v2), v);
    let v8 = fp2_mul(v4, v4);
    let temp1 = fp2_mul(u_rhs, v7);
    let temp2 = fp2_mul(temp1, v8);
    let mut gamma = fp2_pow(temp2, &P_M_9_16);
    gamma = fp2_mul(gamma, temp1);
    let mut y = gamma;
    let mut success = false;
    let mut ri = 0;
    while ri < 4 {
        let cand = fp2_mul(EIGHTH_ROOTS[ri], gamma);
        let chk = fp2_sub(fp2_mul(fp2_sqr(cand), v), u_rhs);
        if fp2_is_zero(chk) && !success {
            success = true;
            y = cand;
        }
        ri += 1;
    }

    let mut sqrt_cand = fp2_mul(y, fp2_mul(t2, t));
    let u2 = fp2_mul(fp2_mul(fp2_sqr(z_t2), z_t2), u_rhs);
    let mut success2 = false;
    let mut ei = 0;
    while ei < 4 {
        let eta_sqrt = fp2_mul(ETAS[ei], sqrt_cand);
        let chk = fp2_sub(fp2_mul(fp2_sqr(eta_sqrt), v), u2);
        if fp2_is_zero(chk) && !success && !success2 {
            y = eta_sqrt;
            success2 = true;
        }
        ei += 1;
    }
    let _ = sqrt_cand;
    if !success {
        num = fp2_mul(num, z_t2);
    }
    if fp2_sgn0(t) != fp2_sgn0(y) {
        y = fp2_neg(y);
    }
    y = fp2_mul(y, den);

    let mut zpow = [fp2_zero(); 3];
    zpow[0] = den;
    zpow[1] = fp2_sqr(den);
    zpow[2] = fp2_mul(zpow[1], den);
    let x_num = eval_fp2_poly(&ISO3_XN, num, &zpow);
    let x_den = eval_fp2_poly(&ISO3_XD, num, &zpow);
    let mut y_num = eval_fp2_poly(&ISO3_YN, num, &zpow);
    let mut y_den = eval_fp2_poly(&ISO3_YD, num, &zpow);
    y_num = fp2_mul(y_num, y);
    y_den = fp2_mul(y_den, den);
    // py_ecc returns homogeneous (X:Y:Z) with affine x=X/Z, y=Y/Z.
    let z = fp2_mul(x_den, y_den);
    let x = fp2_mul(x_num, y_den);
    let yy = fp2_mul(y_num, x_den);
    let p = if fp2_is_zero(z) {
        g2_inf()
    } else {
        let zi = fp2_inv(z);
        g2_from_affine(fp2_mul(x, zi), fp2_mul(yy, zi))
    };
    g2_mul(p, &H_EFF_G2)
}

// Pairing (zkcrypto / ePrint 2010/354 algorithms 26 and 27)
fn doubling_step(r: &mut G2) -> (Fp2, Fp2, Fp2) {
    let tmp0 = fp2_sqr(r.x);
    let tmp1 = fp2_sqr(r.y);
    let tmp2 = fp2_sqr(tmp1);
    let mut tmp3 = fp2_sub(fp2_sub(fp2_sqr(fp2_add(tmp1, r.x)), tmp0), tmp2);
    tmp3 = fp2_add(tmp3, tmp3);
    let tmp4 = fp2_add(fp2_add(tmp0, tmp0), tmp0);
    let tmp6 = fp2_add(r.x, tmp4);
    let tmp5 = fp2_sqr(tmp4);
    let zsquared = fp2_sqr(r.z);
    r.x = fp2_sub(fp2_sub(tmp5, tmp3), tmp3);
    r.z = fp2_sub(fp2_sub(fp2_sqr(fp2_add(r.z, r.y)), tmp1), zsquared);
    r.y = fp2_mul(fp2_sub(tmp3, r.x), tmp4);
    let mut t2 = fp2_add(tmp2, tmp2);
    t2 = fp2_add(t2, t2);
    t2 = fp2_add(t2, t2);
    r.y = fp2_sub(r.y, t2);
    let mut line1 = fp2_mul(tmp4, zsquared);
    line1 = fp2_add(line1, line1);
    line1 = fp2_neg(line1);
    let mut line2 = fp2_sub(fp2_sub(fp2_sqr(tmp6), tmp0), tmp5);
    let mut t1 = fp2_add(tmp1, tmp1);
    t1 = fp2_add(t1, t1);
    line2 = fp2_sub(line2, t1);
    let mut line0 = fp2_mul(r.z, zsquared);
    line0 = fp2_add(line0, line0);
    (line0, line1, line2)
}

fn addition_step(r: &mut G2, q: G2) -> (Fp2, Fp2, Fp2) {
    let zsquared = fp2_sqr(r.z);
    let ysquared = fp2_sqr(q.y);
    let t0 = fp2_mul(zsquared, q.x);
    let t1 = fp2_mul(
        fp2_sub(fp2_sub(fp2_sqr(fp2_add(q.y, r.z)), ysquared), zsquared),
        zsquared,
    );
    let t2 = fp2_sub(t0, r.x);
    let t3 = fp2_sqr(t2);
    let mut t4 = fp2_add(t3, t3);
    t4 = fp2_add(t4, t4);
    let t5 = fp2_mul(t4, t2);
    let t6 = fp2_sub(fp2_sub(t1, r.y), r.y);
    let t9 = fp2_mul(t6, q.x);
    let t7 = fp2_mul(t4, r.x);
    r.x = fp2_sub(fp2_sub(fp2_sqr(t6), t5), fp2_add(t7, t7));
    r.z = fp2_sub(fp2_sub(fp2_sqr(fp2_add(r.z, t2)), zsquared), t3);
    let t10a = fp2_add(q.y, r.z);
    let t8 = fp2_mul(fp2_sub(t7, r.x), t6);
    let mut t0y = fp2_mul(r.y, t5);
    t0y = fp2_add(t0y, t0y);
    r.y = fp2_sub(t8, t0y);
    let mut t10 = fp2_sub(fp2_sqr(t10a), ysquared);
    let ztsquared = fp2_sqr(r.z);
    t10 = fp2_sub(t10, ztsquared);
    let mut line2 = fp2_sub(fp2_add(t9, t9), t10);
    let line0 = fp2_add(r.z, r.z);
    let t6n = fp2_neg(t6);
    let line1 = fp2_add(t6n, t6n);
    let _ = line2;
    line2 = fp2_sub(fp2_add(t9, t9), t10);
    (line0, line1, line2)
}

fn ell(f: Fp12, coeffs: (Fp2, Fp2, Fp2), px: Fp, py: Fp) -> Fp12 {
    let c0 = fp2_mul_fp(coeffs.0, py);
    let c1 = fp2_mul_fp(coeffs.1, px);
    let line = Fp12 {
        c0: Fp6 {
            c0: coeffs.2,
            c1,
            c2: fp2_zero(),
        },
        c1: Fp6 {
            c0: fp2_zero(),
            c1: c0,
            c2: fp2_zero(),
        },
    };
    fp12_mul(f, line)
}

fn miller(p: G1, q: G2) -> Fp12 {
    if g1_is_inf(p) || g2_is_inf(q) {
        return fp12_one();
    }
    let (px, py, _) = g1_affine(p);
    let (qx, qy, _) = g2_affine(q);
    let base = g2_from_affine(qx, qy);
    let mut cur = base;
    let mut f = fp12_one();
    let mut found = false;
    let mut bit = 64;
    while bit > 0 {
        bit -= 1;
        let b = (((BLS_X >> 1) >> bit) & 1) == 1;
        if !found {
            found = b;
            continue;
        }
        let coeffs = doubling_step(&mut cur);
        f = ell(f, coeffs, px, py);
        if b {
            let coeffs = addition_step(&mut cur, base);
            f = ell(f, coeffs, px, py);
        }
        f = fp12_sqr(f);
    }
    let coeffs = doubling_step(&mut cur);
    f = ell(f, coeffs, px, py);
    fp12_conj(f)
}

pub fn g1_add(input: &[u8]) -> Result<Vec<u8>, ()> {
    if input.len() != 256 {
        return Err(());
    }
    let a = read_g1(input, 0, false)?;
    let b = read_g1(input, 128, false)?;
    Ok(encode_g1(g1_add_affine(a, b)))
}

/// Add two affine G1 points. `read_g1` always returns z = 1 or infinity.
fn g1_add_affine(p: G1, q: G1) -> G1 {
    if g1_is_inf(p) {
        return q;
    }
    if g1_is_inf(q) {
        return p;
    }
    if p.x == q.x {
        if p.y == q.y {
            return g1_double(p);
        }
        return g1_inf();
    }
    let h = fp_sub(q.x, p.x);
    let rr = fp_sub(q.y, p.y);
    let hh = fp_sqr(h);
    let hhh = fp_mul(h, hh);
    let v = fp_mul(p.x, hh);
    let x3 = fp_sub(fp_sub(fp_sqr(rr), hhh), fp_add(v, v));
    let y3 = fp_sub(fp_mul(rr, fp_sub(v, x3)), fp_mul(p.y, hhh));
    G1 {
        x: x3,
        y: y3,
        z: h,
    }
}

pub fn g1_msm(input: &[u8]) -> Result<Vec<u8>, ()> {
    if input.is_empty() || input.len() % 160 != 0 {
        return Err(());
    }
    let mut acc = g1_inf();
    let mut off = 0;
    while off < input.len() {
        let p = read_g1(input, off, true)?;
        let k = read_scalar(input, off + 128);
        acc = g1_add_pts(acc, g1_mul(p, &k));
        off += 160;
    }
    Ok(encode_g1(acc))
}

pub fn g1_map(input: &[u8]) -> Result<Vec<u8>, ()> {
    if input.len() != 64 {
        return Err(());
    }
    let u = read_fp(input, 0)?;
    Ok(encode_g1(map_g1(u)))
}

pub fn g2_add(input: &[u8]) -> Result<Vec<u8>, ()> {
    if input.len() != 512 {
        return Err(());
    }
    let a = read_g2(input, 0, false)?;
    let b = read_g2(input, 256, false)?;
    Ok(encode_g2(g2_add_pts(a, b)))
}

pub fn g2_msm(input: &[u8]) -> Result<Vec<u8>, ()> {
    if input.is_empty() || input.len() % 288 != 0 {
        return Err(());
    }
    let mut acc = g2_inf();
    let mut off = 0;
    while off < input.len() {
        let p = read_g2(input, off, true)?;
        let k = read_scalar(input, off + 256);
        acc = g2_add_pts(acc, g2_mul(p, &k));
        off += 288;
    }
    Ok(encode_g2(acc))
}

pub fn g2_map(input: &[u8]) -> Result<Vec<u8>, ()> {
    if input.len() != 128 {
        return Err(());
    }
    let u = read_fp2(input, 0)?;
    Ok(encode_g2(map_g2(u)))
}

pub fn pairing(input: &[u8]) -> Result<bool, ()> {
    if input.is_empty() || input.len() % 384 != 0 {
        return Err(());
    }
    let mut acc = fp12_one();
    let mut off = 0;
    while off < input.len() {
        let p = read_g1(input, off, true)?;
        let q = read_g2(input, off + 128, true)?;
        acc = fp12_mul(acc, miller(p, q));
        off += 384;
    }
    Ok(fp12_is_one(final_exp(acc)))
}

const BLS_MODULUS_BE: [u8; 32] = [
    0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05,
    0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
];

fn scalar_from_be(bytes: &[u8]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut i = 0;
    while i < 4 {
        let mut v = 0u64;
        let mut j = 0;
        while j < 8 {
            v = (v << 8) | bytes[i * 8 + j] as u64;
            j += 1;
        }
        out[3 - i] = v;
        i += 1;
    }
    out
}

fn scalar_neg(s: &[u8; 32]) -> [u64; 4] {
    // (r - s) mod r, with s already reduced.
    let mut borrow = 0u64;
    let mut out = [0u64; 4];
    let sl = scalar_from_be(s);
    let mut i = 0;
    while i < 4 {
        let (d1, b1) = CURVE_ORDER[i].overflowing_sub(sl[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        out[i] = d2;
        borrow = (b1 as u64) + (b2 as u64);
        i += 1;
    }
    out
}

fn be_lt_modulus(bytes: &[u8]) -> bool {
    let mut i = 0;
    while i < 32 {
        if bytes[i] < BLS_MODULUS_BE[i] {
            return true;
        }
        if bytes[i] > BLS_MODULUS_BE[i] {
            return false;
        }
        i += 1;
    }
    false
}

fn decompress_g1(bytes: &[u8]) -> Result<G1, ()> {
    if bytes.len() != 48 {
        return Err(());
    }
    let compressed = bytes[0] & 0x80 != 0;
    let infinity = bytes[0] & 0x40 != 0;
    let sign = bytes[0] & 0x20 != 0;
    if !compressed {
        return Err(());
    }
    if infinity {
        if sign || bytes[0] != 0xc0 {
            return Err(());
        }
        let mut i = 1;
        while i < 48 {
            if bytes[i] != 0 {
                return Err(());
            }
            i += 1;
        }
        return Ok(g1_inf());
    }
    let mut enc = [0u8; 64];
    enc[16..64].copy_from_slice(bytes);
    enc[16] &= 0x1f;
    let x = read_fp(&enc, 0)?;
    // p % 4 == 3, so sqrt(a) = a^((p+1)/4).
    let y2 = fp_add(fp_mul(fp_sqr(x), x), fp_add(fp_add(MONT_ONE, MONT_ONE), fp_add(MONT_ONE, MONT_ONE)));
    let mut y = fp_pow(y2, &P_MINUS_3_DIV_4);
    y = fp_mul(y, y2);
    if fp_sqr(y) != y2 {
        return Err(());
    }
    // Zcash/EIP-4844 compression: the sign bit is set when y is the
    // lexicographically larger root, i.e. y > (p - 1) / 2.
    if fp_lex_larger(y) != sign {
        y = fp_neg(y);
    }
    if !g1_on_curve_affine(x, y) {
        return Err(());
    }
    let p = g1_from_affine(x, y);
    if !g1_in_subgroup(p) {
        return Err(());
    }
    Ok(p)
}

fn g1_neg(p: G1) -> G1 {
    G1 {
        x: p.x,
        y: fp_neg(p.y),
        z: p.z,
    }
}

fn g1_eq(p: G1, q: G1) -> bool {
    if g1_is_inf(p) || g1_is_inf(q) {
        return g1_is_inf(p) && g1_is_inf(q);
    }
    let z1z1 = fp_sqr(p.z);
    let z2z2 = fp_sqr(q.z);
    if fp_mul(p.x, z2z2) != fp_mul(q.x, z1z1) {
        return false;
    }
    let z1z1z1 = fp_mul(z1z1, p.z);
    let z2z2z2 = fp_mul(z2z2, q.z);
    fp_mul(p.y, z2z2z2) == fp_mul(q.y, z1z1z1)
}

/// Multiply by the BLS parameter |x| = 0xd201000000010000, then negate because x is negative.
fn g1_mul_by_x(p: G1) -> G1 {
    let mut acc = g1_inf();
    let mut tmp = p;
    let mut x = BLS_X >> 1;
    while x != 0 {
        tmp = g1_double(tmp);
        if x & 1 == 1 {
            acc = g1_add_pts(acc, tmp);
        }
        x >>= 1;
    }
    g1_neg(acc)
}

/// Fast G1 subgroup check: φ(P) == [-x²]P.
fn g1_in_subgroup(p: G1) -> bool {
    if g1_is_inf(p) {
        return true;
    }
    let phi = G1 {
        x: fp_mul(p.x, BETA),
        y: p.y,
        z: p.z,
    };
    let minus_x2 = g1_neg(g1_mul_by_x(g1_mul_by_x(p)));
    g1_eq(phi, minus_x2)
}

#[derive(Clone, Copy)]
struct G1Affine {
    x: Fp,
    y: Fp,
    inf: bool,
}

#[derive(Clone, Copy)]
struct G2Affine {
    x: Fp2,
    y: Fp2,
    inf: bool,
}

fn scalar_byte(k: &[u64], window: usize) -> usize {
    let bit = window * 8;
    let limb = bit / 64;
    let shift = bit % 64;
    if limb >= k.len() {
        return 0;
    }
    let mut v = k[limb] >> shift;
    if shift > 56 && limb + 1 < k.len() {
        v |= k[limb + 1] << (64 - shift);
    }
    (v & 0xff) as usize
}

fn g1_to_affine(p: G1) -> G1Affine {
    let (x, y, inf) = g1_affine(p);
    G1Affine { x, y, inf }
}

fn g2_to_affine(p: G2) -> G2Affine {
    let (x, y, inf) = g2_affine(p);
    G2Affine { x, y, inf }
}

fn g1_add_mixed(p: G1, q: G1Affine) -> G1 {
    if q.inf {
        return p;
    }
    if g1_is_inf(p) {
        return g1_from_affine(q.x, q.y);
    }
    let z1z1 = fp_sqr(p.z);
    let u2 = fp_mul(q.x, z1z1);
    let s2 = fp_mul(q.y, fp_mul(p.z, z1z1));
    if p.x == u2 {
        if p.y == s2 {
            return g1_double(p);
        }
        return g1_inf();
    }
    let h = fp_sub(u2, p.x);
    let rr = fp_sub(s2, p.y);
    let hh = fp_sqr(h);
    let hhh = fp_mul(h, hh);
    let v = fp_mul(p.x, hh);
    let x3 = fp_sub(fp_sub(fp_sqr(rr), hhh), fp_add(v, v));
    let y3 = fp_sub(fp_mul(rr, fp_sub(v, x3)), fp_mul(p.y, hhh));
    let z3 = fp_mul(h, p.z);
    G1 { x: x3, y: y3, z: z3 }
}

fn g2_add_mixed(p: G2, q: G2Affine) -> G2 {
    if q.inf {
        return p;
    }
    if g2_is_inf(p) {
        return g2_from_affine(q.x, q.y);
    }
    let z1z1 = fp2_sqr(p.z);
    let u2 = fp2_mul(q.x, z1z1);
    let s2 = fp2_mul(q.y, fp2_mul(p.z, z1z1));
    if p.x == u2 {
        if p.y == s2 {
            return g2_double(p);
        }
        return g2_inf();
    }
    let h = fp2_sub(u2, p.x);
    let rr = fp2_sub(s2, p.y);
    let hh = fp2_sqr(h);
    let hhh = fp2_mul(h, hh);
    let v = fp2_mul(p.x, hh);
    let x3 = fp2_sub(fp2_sub(fp2_sqr(rr), hhh), fp2_add(v, v));
    let y3 = fp2_sub(fp2_mul(rr, fp2_sub(v, x3)), fp2_mul(p.y, hhh));
    let z3 = fp2_mul(h, p.z);
    G2 { x: x3, y: y3, z: z3 }
}

fn g1_comb_table() -> &'static Vec<G1Affine> {
    static TABLE: std::sync::OnceLock<Vec<G1Affine>> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = vec![G1Affine { x: fp_zero(), y: fp_zero(), inf: true }; 32 * 256];
        let mut base = g1_generator();
        let mut w = 0;
        while w < 32 {
            let mut acc = g1_inf();
            let mut d = 1;
            while d < 256 {
                acc = g1_add_pts(acc, base);
                table[w * 256 + d] = g1_to_affine(acc);
                d += 1;
            }
            let mut i = 0;
            while i < 8 {
                base = g1_double(base);
                i += 1;
            }
            w += 1;
        }
        table
    })
}

fn g2_comb_table() -> &'static Vec<G2Affine> {
    static TABLE: std::sync::OnceLock<Vec<G2Affine>> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = vec![G2Affine { x: fp2_zero(), y: fp2_zero(), inf: true }; 32 * 256];
        let mut base = g2_generator();
        let mut w = 0;
        while w < 32 {
            let mut acc = g2_inf();
            let mut d = 1;
            while d < 256 {
                acc = g2_add_pts(acc, base);
                table[w * 256 + d] = g2_to_affine(acc);
                d += 1;
            }
            let mut i = 0;
            while i < 8 {
                base = g2_double(base);
                i += 1;
            }
            w += 1;
        }
        table
    })
}

fn g1_mul_gen(k: &[u64]) -> G1 {
    let table = g1_comb_table();
    let mut acc = g1_inf();
    let mut w = 0;
    while w < 32 {
        let digit = scalar_byte(k, w);
        if digit != 0 {
            acc = g1_add_mixed(acc, table[w * 256 + digit]);
        }
        w += 1;
    }
    acc
}

fn g2_mul_gen(k: &[u64]) -> G2 {
    let table = g2_comb_table();
    let mut acc = g2_inf();
    let mut w = 0;
    while w < 32 {
        let digit = scalar_byte(k, w);
        if digit != 0 {
            acc = g2_add_mixed(acc, table[w * 256 + digit]);
        }
        w += 1;
    }
    acc
}

fn g1_generator() -> G1 {
    g1_from_affine(G1_X, G1_Y)
}

fn g2_generator() -> G2 {
    g2_from_affine(G2_X, G2_Y)
}

fn g2_setup() -> G2 {
    let x = Fp2 {
        c0: fp_to_mont([0xc98edada20c1def2, 0x087041de621000ed, 0xa36851477ba4c60b, 0x3926c911cceceac9, 0x734429b7b38608e2, 0x185cbfee53492714]),
        c1: fp_to_mont([0xafaaab24f3499f72, 0x2914e5870cb452d2, 0x1009a2ce615ac53d, 0x26187075cbfbefa8, 0x843bc287230af389, 0x15bfd7dd8cdeb128]),
    };
    let y = Fp2 {
        c0: fp_to_mont([0xee689bfbbb832a99, 0x4ce26d105941f383, 0xe82451a496a9c979, 0x131569490e28de18, 0xd7d5ee8599d1fca2, 0x014353bdb96b626d]),
        c1: fp_to_mont([0x23048ef30d0a154f, 0x9495346f3d7ac9cd, 0xda5ed1ba9bfa0789, 0xef79de09fc63671f, 0x03432fcae0181b4b, 0x1666c54b0a325295]),
    };
    g2_from_affine(x, y)
}

fn g2_neg(p: G2) -> G2 {
    G2 {
        x: p.x,
        y: fp2_neg(p.y),
        z: p.z,
    }
}

fn miller_lines(q: G2) -> Vec<(Fp2, Fp2, Fp2)> {
    let mut lines = Vec::new();
    if g2_is_inf(q) {
        return lines;
    }
    let (qx, qy, _) = g2_affine(q);
    let base = g2_from_affine(qx, qy);
    let mut cur = base;
    let mut found = false;
    let mut bit = 64;
    while bit > 0 {
        bit -= 1;
        let b = (((BLS_X >> 1) >> bit) & 1) == 1;
        if !found {
            found = b;
            continue;
        }
        lines.push(doubling_step(&mut cur));
        if b {
            lines.push(addition_step(&mut cur, base));
        }
    }
    lines.push(doubling_step(&mut cur));
    lines
}

fn neg_g2_lines() -> &'static Vec<(Fp2, Fp2, Fp2)> {
    static LINES: std::sync::OnceLock<Vec<(Fp2, Fp2, Fp2)>> = std::sync::OnceLock::new();
    LINES.get_or_init(|| miller_lines(g2_neg(g2_generator())))
}

/// One shared Miller loop for e(p1, -G2) * e(p2, q2), with fixed lines for -G2.
fn kzg_miller_product(p1: G1, p2: G1, q2: G2) -> Fp12 {
    let p1_inf = g1_is_inf(p1);
    let p2_inf = g1_is_inf(p2) || g2_is_inf(q2);
    if p1_inf && p2_inf {
        return fp12_one();
    }
    if p2_inf {
        return miller(p1, g2_neg(g2_generator()));
    }
    if p1_inf {
        return miller(p2, q2);
    }
    let (x1, y1, _) = g1_affine(p1);
    let (x2, y2, _) = g1_affine(p2);
    let (qx, qy, _) = g2_affine(q2);
    let base = g2_from_affine(qx, qy);
    let mut cur = base;
    let lines = neg_g2_lines();
    let mut line_at = 0usize;
    let mut f = fp12_one();
    let mut found = false;
    let mut bit = 64;
    while bit > 0 {
        bit -= 1;
        let b = (((BLS_X >> 1) >> bit) & 1) == 1;
        if !found {
            found = b;
            continue;
        }
        f = ell(f, lines[line_at], x1, y1);
        line_at += 1;
        f = ell(f, doubling_step(&mut cur), x2, y2);
        if b {
            f = ell(f, lines[line_at], x1, y1);
            line_at += 1;
            f = ell(f, addition_step(&mut cur, base), x2, y2);
        }
        f = fp12_sqr(f);
    }
    f = ell(f, lines[line_at], x1, y1);
    f = ell(f, doubling_step(&mut cur), x2, y2);
    fp12_conj(f)
}

/// Verify an EIP-4844 KZG opening proof.
pub fn kzg_point_evaluation(input: &[u8]) -> Result<Vec<u8>, ()> {
    if input.len() != 192 {
        return Err(());
    }
    let commitment = &input[96..144];
    let mut hashed = crate::sha256::sha256(commitment);
    hashed[0] = 0x01;
    if hashed != input[0..32] {
        return Err(());
    }
    if !be_lt_modulus(&input[32..64]) || !be_lt_modulus(&input[64..96]) {
        return Err(());
    }
    let z = &input[32..64];
    let y = &input[64..96];
    let proof = decompress_g1(&input[144..192])?;
    let commit = decompress_g1(commitment)?;
    let mut y32 = [0u8; 32];
    y32.copy_from_slice(y);
    let mut z32 = [0u8; 32];
    z32.copy_from_slice(z);
    let y_neg = if y32.iter().all(|b| *b == 0) {
        [0u64; 4]
    } else {
        scalar_neg(&y32)
    };
    let z_neg = if z32.iter().all(|b| *b == 0) {
        [0u64; 4]
    } else {
        scalar_neg(&z32)
    };
    let p_minus_y = g1_add_pts(commit, g1_mul_gen(&y_neg));
    let x_minus_z = g2_add_pts(g2_setup(), g2_mul_gen(&z_neg));
    let acc = kzg_miller_product(p_minus_y, proof, x_minus_z);
    // The final exponentiation fixes 1, so a Miller product of 1 already verifies.
    if !fp12_is_one(acc) && !fp12_is_one(final_exp(acc)) {
        return Err(());
    }
    let mut out = vec![0u8; 64];
    out[30] = 0x10;
    out[31] = 0x00;
    out[32..64].copy_from_slice(&BLS_MODULUS_BE);
    Ok(out)
}
