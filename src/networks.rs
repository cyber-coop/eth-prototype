use std::error::Error;

// Networks
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Network {
    pub genesis_hash: [u8; 32],
    pub head_td: u64,
    pub fork_id: [u32; 2],
    pub network_id: u64,
    /// Fork hashes accepted from peers: the current one (plus the next one around
    /// a hard fork). Peers still syncing or on another chain announce a different
    /// hash and are rejected. Must be updated at every fork. Empty skips the check.
    pub accepted_fork_hashes: &'static [u32],
    /// EIP-1459 DNS tree listing peers for this network, if one is published.
    pub dns_tree: Option<&'static str>,
    /// discv4 bootnodes. Empty disables discv4 for this network.
    pub bootnodes: &'static [&'static str],
    /// Lowest block indexed: the initial sync stops there instead of genesis.
    /// Used for chains that forked off another one we already index.
    pub stop_block: u32,
}

impl Network {
    // Ethereum Rospten
    pub const ETHEREUM_ROPSTEN: Network = Network {
        genesis_hash: [
            65, 148, 16, 35, 104, 9, 35, 224, 254, 77, 116, 163, 75, 218, 200, 20, 31, 37, 64, 227,
            174, 144, 98, 55, 24, 228, 125, 102, 209, 202, 74, 45,
        ],
        head_td: 50000820485795157,
        fork_id: [0x7119b6b3, 0],
        network_id: 0x03,
        accepted_fork_hashes: &[],
        dns_tree: None,
        bootnodes: &[],
        stop_block: 0,
    };

    // Ethereum Rinkeby
    pub const ETHEREUM_RINKEBY: Network = Network {
        genesis_hash: [
            99, 65, 253, 61, 175, 148, 183, 72, 199, 44, 237, 90, 91, 38, 2, 143, 36, 116, 245,
            240, 13, 130, 69, 4, 228, 250, 55, 167, 87, 103, 225, 119,
        ],
        head_td: 20304096,
        fork_id: [0x8e29f2f3, 0],
        network_id: 0x04,
        accepted_fork_hashes: &[],
        dns_tree: None,
        bootnodes: &[],
        stop_block: 0,
    };

    // Ethereum Goerli
    pub const ETHEREUM_GOERLI: Network = Network {
        genesis_hash: [
            191, 126, 51, 31, 127, 124, 29, 210, 224, 81, 89, 102, 107, 59, 248, 188, 122, 138, 58,
            158, 177, 213, 24, 150, 158, 171, 82, 157, 217, 184, 140, 26,
        ],
        head_td: 10790000,
        fork_id: [0x70cc14e2, 0],
        network_id: 0x05,
        accepted_fork_hashes: &[],
        dns_tree: None,
        bootnodes: &[],
        stop_block: 0,
    };

    // Ethereum Sepolia
    pub const ETHEREUM_SEPOLIA: Network = Network {
        genesis_hash: [
            37, 165, 204, 16, 110, 234, 113, 56, 172, 171, 51, 35, 29, 113, 96, 214, 156, 183, 119,
            238, 12, 44, 85, 63, 205, 223, 81, 56, 153, 62, 109, 217,
        ],
        head_td: 0,
        // Seen on live peers (2026-12-04).
        fork_id: [0x6c1d9423, 0],
        network_id: 0xaa36a7,
        accepted_fork_hashes: &[0x6c1d9423],
        dns_tree: Some("all.sepolia.ethdisco.net"),
        bootnodes: SEPOLIA_BOOTNODES,
        stop_block: 0,
    };

    // Ethereum Holesky
    pub const ETHEREUM_HOLESKY: Network = Network {
        genesis_hash: [
            181, 247, 249, 18, 68, 60, 148, 15, 33, 253, 97, 31, 18, 130, 141, 117, 181, 52, 54,
            78, 217, 233, 92, 164, 227, 7, 114, 154, 70, 97, 189, 228,
        ],
        head_td: 1,
        fork_id: [0xdfbd9bed, 0],
        network_id: 0x4268,
        accepted_fork_hashes: &[],
        dns_tree: Some("all.holesky.ethdisco.net"),
        bootnodes: &[],
        stop_block: 0,
    };

    // Ethereum Hoodi
    pub const ETHEREUM_HOODI: Network = Network {
        genesis_hash: [
            187, 227, 18, 134, 139, 55, 106, 48, 1, 105, 42, 100, 109, 210, 215, 209, 228, 64, 99,
            128, 223, 216, 107, 152, 170, 138, 52, 209, 85, 124, 151, 27,
        ],
        head_td: 0,
        // Seen on live peers (2026-12-04), with the fork at 1797361944 (2026-12-15)
        // announced and accepted, so peers still take us after it.
        fork_id: [0x23aa1351, 1797361944],
        network_id: 0x88bb0,
        accepted_fork_hashes: &[0x23aa1351, 0x3ae0b2e6],
        dns_tree: Some("all.hoodi.ethdisco.net"),
        bootnodes: HOODI_BOOTNODES,
        stop_block: 0,
    };

    // Ethereum Mainnet
    pub const ETHEREUM_MAINNET: Network = Network {
        genesis_hash: [
            212, 229, 103, 64, 248, 118, 174, 248, 192, 16, 184, 106, 64, 213, 245, 103, 69, 161,
            24, 208, 144, 106, 52, 230, 154, 236, 140, 13, 177, 203, 143, 163,
        ],
        head_td: 0,
        // Frontier hash + Homestead block: every mainnet node accepts it as a peer
        // still syncing, so it keeps working across hard forks (same as Puddle).
        fork_id: [0xfc64ec04, 1150000],
        network_id: 1,
        accepted_fork_hashes: &[0x07c9462e],
        dns_tree: Some("all.mainnet.ethdisco.net"),
        bootnodes: ETHEREUM_BOOTNODES,
        stop_block: 0,
    };

    // Ethereum Classic: same genesis and network id as mainnet, told apart by the
    // fork hash. It split from mainnet at the DAO fork, so the blocks before it
    // are mainnet's and are not indexed again.
    pub const ETHEREUM_CLASSIC: Network = Network {
        genesis_hash: Self::ETHEREUM_MAINNET.genesis_hash,
        head_td: 0,
        fork_id: [0xfc64ec04, 1150000],
        network_id: 1,
        accepted_fork_hashes: &[0xbe46d57c],
        dns_tree: Some("all.classic.etcdisco.net"),
        bootnodes: CLASSIC_BOOTNODES,
        stop_block: 1_920_000,
    };

    // Gnosis: AuRa (POSDAO) before the merge, so pre-merge headers carry step and
    // signature where mix digest and nonce are, and a difficulty near 2^128.
    pub const GNOSIS_MAINNET: Network = Network {
        genesis_hash: [
            79, 29, 210, 49, 136, 170, 179, 167, 107, 70, 62, 74, 248, 1, 181, 43, 18, 72, 239, 7,
            60, 100, 140, 189, 196, 201, 51, 61, 61, 167, 151, 86,
        ],
        head_td: 0,
        // Genesis hash + first fork block, like a node still syncing.
        fork_id: [0xf64909b1, 1604400],
        network_id: 100,
        // Fusaka (2026-04-14), counting Gnosis's own Balancer fork (2025-12-22).
        accepted_fork_hashes: &[0xcfca387c],
        dns_tree: None,
        bootnodes: GNOSIS_BOOTNODES,
        stop_block: 0,
    };

    // Gnosis Chiado testnet (AuRa before the merge, like Gnosis).
    pub const GNOSIS_CHIADO: Network = Network {
        genesis_hash: [
            173, 164, 79, 216, 210, 236, 171, 139, 8, 242, 86, 175, 7, 173, 62, 119, 127, 23, 251,
            67, 79, 143, 142, 103, 139, 49, 47, 87, 98, 18, 186, 154,
        ],
        head_td: 0,
        // Genesis hash + first fork (Shanghai timestamp), like a node still syncing.
        fork_id: [0x50d39d7b, 1684934220],
        network_id: 10200,
        // Fusaka (2026-03-16).
        accepted_fork_hashes: &[0x71c457cd],
        dns_tree: None,
        bootnodes: CHIADO_BOOTNODES,
        stop_block: 0,
    };

    // Binance Mainnet
    pub const BINANCE_MAINNET: Network = Network {
        genesis_hash: [
            13, 33, 132, 10, 191, 244, 107, 150, 200, 75, 42, 201, 225, 14, 79, 92, 218, 235, 86,
            147, 203, 102, 93, 182, 42, 47, 59, 2, 210, 213, 123, 91,
        ],
        head_td: 585970,
        // Seen on live peers (2026-12-04), with the fork at 1796697000 (2026-12-08)
        // announced and accepted, so peers still take us after it.
        fork_id: [0xd38cc282, 1796697000],
        network_id: 0x38,
        accepted_fork_hashes: &[0xd38cc282, 0x23d35e07],
        dns_tree: None,
        bootnodes: BINANCE_BOOTNODES,
        stop_block: 0,
    };

    // Polygon Mainnet
    pub const POLYGON_MAINNET: Network = Network {
        genesis_hash: [
            169, 194, 140, 226, 20, 27, 86, 196, 116, 241, 220, 80, 75, 238, 155, 1, 235, 27, 215,
            209, 165, 7, 88, 13, 85, 25, 212, 67, 122, 151, 222, 27,
        ],
        head_td: 0,
        fork_id: [0x22d523b2, 0],
        network_id: 0x89,
        // Announced by every live Bor peer checked (2026-11-29), no next fork.
        accepted_fork_hashes: &[0x22d523b2],
        dns_tree: Some("pos.polygon-peers.io"),
        bootnodes: POLYGON_BOOTNODES,
        stop_block: 0,
    };

    // Ethereum Classic Mordor testnet
    pub const ETHEREUM_MORDOR: Network = Network {
        genesis_hash: [
            166, 142, 189, 231, 147, 46, 204, 177, 119, 211, 141, 85, 220, 198, 70, 26, 1, 157,
            215, 149, 166, 129, 229, 155, 90, 62, 79, 58, 114, 89, 163, 241,
        ],
        head_td: 0,
        // Seen on live peers (2026-12-04).
        fork_id: [0x3a6b00d7, 0],
        network_id: 7,
        accepted_fork_hashes: &[0x3a6b00d7],
        dns_tree: Some("all.mordor.blockd.info"),
        bootnodes: MORDOR_BOOTNODES,
        stop_block: 0,
    };

    // Polygon Amoy testnet
    pub const POLYGON_AMOY: Network = Network {
        genesis_hash: [
            114, 2, 178, 181, 60, 90, 8, 54, 231, 115, 227, 25, 209, 137, 34, 204, 117, 109, 214,
            116, 50, 249, 161, 246, 83, 82, 182, 31, 68, 6, 198, 151,
        ],
        head_td: 0,
        // Seen on live peers at the tip (2026-12-04): newer Bor counts its own forks
        // in the fork ID (dbfe071c), older Bor does not (8b7e4175).
        fork_id: [0xdbfe071c, 0],
        network_id: 80002,
        accepted_fork_hashes: &[0xdbfe071c, 0x8b7e4175],
        dns_tree: Some("amoy.polygon-peers.io"),
        bootnodes: AMOY_BOOTNODES,
        stop_block: 0,
    };

    // BNB Chain Chapel testnet
    pub const BINANCE_CHAPEL: Network = Network {
        genesis_hash: [
            109, 60, 102, 197, 53, 126, 201, 29, 92, 67, 175, 71, 226, 52, 169, 57, 178, 37, 87,
            203, 181, 82, 220, 69, 190, 187, 206, 238, 217, 15, 190, 52,
        ],
        head_td: 0,
        // Seen on live peers (2026-12-04).
        fork_id: [0x283fedb7, 0],
        network_id: 97,
        accepted_fork_hashes: &[0x283fedb7],
        dns_tree: None,
        bootnodes: CHAPEL_BOOTNODES,
        stop_block: 0,
    };

    // Base Mainnet
    pub const BASE_MAINNET: Network = Network {
        genesis_hash: [
            247, 18, 170, 146, 65, 204, 36, 54, 155, 20, 60, 246, 220, 232, 95, 9, 2, 169, 115, 30,
            112, 214, 104, 24, 163, 165, 132, 91, 41, 108, 115, 221,
        ],
        head_td: 0,
        fork_id: [0x1cfeafc9, 0],
        network_id: 0x2105,
        accepted_fork_hashes: &[],
        dns_tree: None,
        bootnodes: &[],
        stop_block: 0,
    };

    /// Polygon chains run Bor, whose eth69 STATUS differs from the standard one.
    pub fn is_bor(&self) -> bool {
        [137, 80002].contains(&self.network_id)
    }

    /// BNB chains expect an extra "upgrade status" message after STATUS.
    pub fn is_bsc(&self) -> bool {
        [56, 97].contains(&self.network_id)
    }

    pub fn find(network: &str) -> Result<Self, Box<dyn Error>> {
        match network {
            "ethereum_ropsten" => Ok(Self::ETHEREUM_ROPSTEN),
            "ethereum_rinkeby" => Ok(Self::ETHEREUM_RINKEBY),
            "ethereum_goerli" => Ok(Self::ETHEREUM_GOERLI),
            "ethereum_sepolia" => Ok(Self::ETHEREUM_SEPOLIA),
            "ethereum_holesky" => Ok(Self::ETHEREUM_HOLESKY),
            "ethereum_hoodi" => Ok(Self::ETHEREUM_HOODI),
            "ethereum_mainnet" => Ok(Self::ETHEREUM_MAINNET),
            "ethereum_classic" => Ok(Self::ETHEREUM_CLASSIC),
            "gnosis_mainnet" => Ok(Self::GNOSIS_MAINNET),
            "gnosis_chiado" => Ok(Self::GNOSIS_CHIADO),
            "binance_mainnet" => Ok(Self::BINANCE_MAINNET),
            "polygon_mainnet" => Ok(Self::POLYGON_MAINNET),
            "base_mainnet" => Ok(Self::BASE_MAINNET),
            "ethereum_mordor" => Ok(Self::ETHEREUM_MORDOR),
            "polygon_amoy" => Ok(Self::POLYGON_AMOY),
            "binance_chapel" => Ok(Self::BINANCE_CHAPEL),
            _ => Err("not matching available networks.".into()),
        }
    }

    pub fn to_string(&self) -> String {
        match self {
            &Self::ETHEREUM_ROPSTEN => "ethereum_ropsten",
            &Self::ETHEREUM_RINKEBY => "ethereum_rinkeby",
            &Self::ETHEREUM_GOERLI => "ethereum_goerli",
            &Self::ETHEREUM_SEPOLIA => "ethereum_sepolia",
            &Self::ETHEREUM_HOLESKY => "ethereum_holesky",
            &Self::ETHEREUM_HOODI => "ethereum_hoodi",
            &Self::ETHEREUM_MAINNET => "ethereum_mainnet",
            &Self::ETHEREUM_CLASSIC => "ethereum_classic",
            &Self::GNOSIS_MAINNET => "gnosis_mainnet",
            &Self::GNOSIS_CHIADO => "gnosis_chiado",
            &Self::BINANCE_MAINNET => "binance_mainnet",
            &Self::POLYGON_MAINNET => "polygon_mainnet",
            &Self::BASE_MAINNET => "base_mainnet",
            &Self::ETHEREUM_MORDOR => "ethereum_mordor",
            &Self::POLYGON_AMOY => "polygon_amoy",
            &Self::BINANCE_CHAPEL => "binance_chapel",
            _ => panic!("Unknown network"),
        }
        .to_string()
    }
}

// Bootnode lists copied from Puddle.
// From core-geth (params/bootnodes_classic.go).
pub const CLASSIC_BOOTNODES: &[&str] = &[
    "enode://6b6ea53a498f0895c10269a3a74b777286bd467de6425c3b512740fcc7fbc8cd281dca4ab041dd97d62b38f3d0b5b05e71f48d28a3a2f4b5de40fe1f6bf05531@157.245.77.211:30303",
    "enode://16264d48df59c3492972d96bf8a39dd38bab165809a3a4bb161859a337de38b2959cc98efea94355c7a7177cd020867c683aed934dbd6bc937d9e6b61d94d8d9@64.225.0.245:30303",
    "enode://55bbc7f0ffa2af2ceca997ec195a98768144a163d389ae87b808dff8a861618405c2582451bbb6022e429e4bcd6b0e895e86160db6e93cdadbcfd80faacf6f06@164.90.144.106:30303",
];

// From Nethermind (Chains/gnosis.json).
pub const GNOSIS_BOOTNODES: &[&str] = &[
    "enode://6765fff89db92aa8d923e28c438af626c8ae95a43093cdccbd6f550a7b6ce6ab5d1a3dc60dd79af3e6d2c2e6731bae629f0e54446a0d9da408c4eca7ebcd8485@3.75.159.31:30303",
    "enode://9a7c98e8ee8cdd3199db68092b48868847d4743a471b26afc2ff878bafaa829ed43ee405f9aff58ae13fce53b898f7c2e3c30cb80af8eb111682c3c13f686dbb@18.198.130.54:30303",
    "enode://2c4307831914c237801993eac4f9596d8b2f78e1e76830419b64cb23f0933e52cb1e2bb3009cb4af76454bb5bc296135b36869fd6c13e2c2e536a0780e60fe82@3.64.242.196:30303",
    "enode://074f68e1a7df5b0859314ff721d55b59d9690e93249c941660609a29b302f02864df4f93ee48884f7ede57dc7f7646379d017a43c9745e34baff049749896b50@3.126.169.151:30303",
    "enode://d239697375d7586c7ea1de790401c310b0b1d389326849fa3b7c7005833c7a6b9020e49dfb3b61abfa39135237ffc4ff219cb84ca7653069e8548497527aa432@107.22.4.120:30303",
    "enode://d5852bf415d89b756faa809f4ff3f8beb661dc7d60cfb4a5542f9a5fcdf41e1ed0708a210db64b8c7ca32426e04ef0a50da58974124fdf562a8510314d11e28c@3.26.206.142:30303",
    "enode://01d372392bb22dd8a91f8b10b6bbb8d80d2dbe98d695801e0df9e4bd4825781df84bba88361f24d1b6580a61313f64e6cec82e8d842ad5f1b3d7cf8d6d132da7@15.152.45.82:30303",
    "enode://aee88e803b8e54925081957965b2527961cd90f4d6d14664884580b429da44729678a1258a8b49a42d1582c9c7c5ded05733622f7ab442ad9c6f655545a5ecdd@54.207.220.169:30303",
    "enode://fb14d72321ee823fcf21e163091849ee42e0f6ac0cddc737d79e324b0a734c4fc51823ef0a96b749c954483c25e8d2e534d1d5fc2619ea22d58671aff96f5188@65.109.103.148:30303",
    "enode://40f40acd78004650cce57aa302de9acbf54becf91b609da93596a18979bb203ba79fcbee5c2e637407b91be23ce72f0cc13dfa38d13e657005ce842eafb6b172@65.109.103.149:30303",
    "enode://9e50857aa48a7a31bc7b46957e8ced0ef69a7165d3199bea924cb6d02b81f1f35bd8e29d21a54f4a331316bf09bb92716772ea76d3ef75ce027699eccfa14fad@141.94.97.22:30303",
    "enode://96dc133ce3aeb5d9430f1dce1d77a36418c8789b443ae0445f06f73c6b363f5b35c019086700a098c3e6e54974d64f37e97d72a5c711d1eae34dc06e3e00eed5@141.94.97.74:30303",
    "enode://516cbfbe9bbf26b6395ed68b24e383401fc33e7fe96b9d235ebca86c9f812fde8d33a7dbebc0fb5595459d2c5cc6381595d96507af89e6b48b5bdd0ebf8af0c0@141.94.97.84:30303",
    "enode://fc86a93545c56322dd861180b76632b9baeb65af8f304269b489b4623ae060847569c3c3c10c4b39baf221a2cdefea66efabce061a542cdcda374cbba45aa3d4@51.68.39.206:30303",
    "enode://0e6dd3815a627893515465130c1e95aa73b18fe2f723b2467f3abf94df9be036f27595f301b5e78750ad128e59265f980c92033ae903330c0460c40ae088c04a@35.210.37.245:30303",
    "enode://b72d6233d50bef7b31c09f3ea39459257520178f985a872bbaa4e371ed619455b7671053ffe985af1b5fb3270606e2a49e4e67084debd75e6c9b93e227c5b01c@35.210.156.59:30303",
];

// From Nethermind (Chains/chiado.json), converted from ENR.
pub const CHIADO_BOOTNODES: &[&str] = &[
    "enode://d17214473afab4811e2efcb927f58440c74d22982dfbf4a1aff6c0ddaf700a701c4b967438be65fcb47f468896ae3b0274ec1608961d692740185ce8032692eb@51.75.246.2:30303",
    "enode://31081f090180118a0a220b89cb520060d35bdf1f0bf4bce36ba2d9363ecfd56bfe12537dae62f0a964167b61cd1624fd8b206df07e7ca93ce4db2a730125e319@57.129.70.222:30303",
    "enode://4e10cb0cacc3b0a54f36ed306e7e59741f552c48b38d1a2603f7f8c853537b916156d928a2c479fe06cf48ffeec34c075871688babe136b969395fe08f1132ac@57.128.252.123:30303",
    "enode://26c8f288ca7579cac9f1cef98c1357f82b2a9305381587884b9a0d17fd42c2e2b7832867ca3f57fcb91f21ca3498ba36bb6beb1d9f732a673b8ea4794f9d31d6@54.39.148.98:30303",
];

// From core-geth (params/bootnodes_mordor.go).
pub const MORDOR_BOOTNODES: &[&str] = &[
    "enode://4539a067ae1f6a7ffac509603ba37baf772fc832880ddc67c53f292b6199fb048267f0311c820bc90bfd39ec663bc6b5256bdf787ec38425c82bde6bc2bcfe3c@24.199.107.164:30303",
];

// From Bor (params/bootnodes.go).
pub const AMOY_BOOTNODES: &[&str] = &[
    "enode://c9c8c18cde48b41d46ced0c564496aef721a9b58f8724025a0b1f3f26f1b826f31786f890f8f8781e18b16dbb3c7bff805c7304d1273ac11630ed25a3f0dc41c@34.89.39.114:30303",
    "enode://0ef8758cafc0063405f3f31fe22f2a3b566aa871bd7cd405e35954ec8aa7237c21e1ccc1f65f1b6099ab36db029362bc2fecf001a771b3d9803bbf1968508cef@35.197.249.21:30303",
];

// From the BSC release's testnet config.toml.
pub const CHAPEL_BOOTNODES: &[&str] = &[
    "enode://db1e2c76e34f85b75fdc2460aad25a64947acc4adabb60b4c95f50c03066a4884f44f2d4d4c1607190712a0315681d30caa8a1c7d850e7aa643e29a6c1692739@52.199.214.252:30311",
    "enode://e5c4320eaa3357286cdde303df8b5b84f81013d86a72f91ecb2efc59b48a376bf16904d0a4e8ca44981c8d201bef439e1fb91c551d24aa39b65d930f03fc1823@52.51.80.128:30311",
    "enode://75601809401e4dedf6477fa9b74170d932b76aba0d1de1c19b27ff0a424ede294b5fc235af64f41dd4003a43793f63f321082b4de6d6a0588b5c84215f909af9@3.209.122.123:30311",
    "enode://665cf77ca26a8421cfe61a52ac312958308d4912e78ce8e0f61d6902e4494d4cc38f9b0dd1b23a427a7a5734e27e5d9729231426b06bb9c73b56a142f83f6b68@52.72.123.113:30311",
];

// From go-ethereum (params/bootnodes.go).
pub const SEPOLIA_BOOTNODES: &[&str] = &[
    "enode://4e5e92199ee224a01932a377160aa432f31d0b351f84ab413a8e0a42f4f36476f8fb1cbe914af0d9aef0d51665c214cf653c651c4bbd9d5550a934f241f1682b@138.197.51.181:30303",
    "enode://143e11fb766781d22d92a2e33f8f104cddae4411a122295ed1fdb6638de96a6ce65f5b7c964ba3763bba27961738fef7d3ecc739268f3e5e771fb4c87b6234ba@146.190.1.103:30303",
    "enode://8b61dc2d06c3f96fddcbebb0efb29d60d3598650275dc469c22229d3e5620369b0d3dedafd929835fe7f489618f19f456fe7c0df572bf2d914a9f4e006f783a9@170.64.250.88:30303",
    "enode://10d62eff032205fcef19497f35ca8477bea0eadfff6d769a147e895d8b2b8f8ae6341630c645c30f5df6e67547c03494ced3d9c5764e8622a26587b083b028e8@139.59.49.206:30303",
    "enode://9e9492e2e8836114cc75f5b929784f4f46c324ad01daf87d956f98b3b6c5fcba95524d6e5cf9861dc96a2c8a171ea7105bb554a197455058de185fa870970c7c@138.68.123.152:30303",
];

// From go-ethereum (params/bootnodes.go).
pub const HOODI_BOOTNODES: &[&str] = &[
    "enode://2112dd3839dd752813d4df7f40936f06829fc54c0e051a93967c26e5f5d27d99d886b57b4ffcc3c475e930ec9e79c56ef1dbb7d86ca5ee83a9d2ccf36e5c240c@134.209.138.84:30303",
    "enode://60203fcb3524e07c5df60a14ae1c9c5b24023ea5d47463dfae051d2c9f3219f309657537576090ca0ae641f73d419f53d8e8000d7a464319d4784acd7d2abc41@209.38.124.160:30303",
    "enode://8ae4a48101b2299597341263da0deb47cc38aa4d3ef4b7430b897d49bfa10eb1ccfe1655679b1ed46928ef177fbf21b86837bd724400196c508427a6f41602cd@134.199.184.23:30303",
];

pub const BINANCE_BOOTNODES: &[&str] = &[
    "enode://433c8bfdf53a3e2268ccb1b829e47f629793291cbddf0c76ae626da802f90532251fc558e2e0d10d6725e759088439bf1cd4714716b03a259a35d4b2e4acfa7f@52.69.102.73:30311",
    "enode://571bee8fb902a625942f10a770ccf727ae2ba1bab2a2b64e121594a99c9437317f6166a395670a00b7d93647eacafe598b6bbcef15b40b6d1a10243865a3e80f@35.73.84.120:30311",
    "enode://fac42fb0ba082b7d1eebded216db42161163d42e4f52c9e47716946d64468a62da4ba0b1cac0df5e8bf1e5284861d757339751c33d51dfef318be5168803d0b5@18.203.152.54:30311",
    "enode://3063d1c9e1b824cfbb7c7b6abafa34faec6bb4e7e06941d218d760acdd7963b274278c5c3e63914bd6d1b58504c59ec5522c56f883baceb8538674b92da48a96@34.250.32.100:30311",
    "enode://ad78c64a4ade83692488aa42e4c94084516e555d3f340d9802c2bf106a3df8868bc46eae083d2de4018f40e8d9a9952c32a0943cd68855a9bc9fd07aac982a6d@34.204.214.24:30311",
    "enode://5db798deb67df75d073f8e2953dad283148133acb520625ea804c9c4ad09a35f13592a762d8f89056248f3889f6dcc33490c145774ea4ff2966982294909b37a@107.20.191.97:30311",
];

// Source: 0xPolygon/bor params/bootnodes.go (BorMainnetBootnodes).
pub const POLYGON_BOOTNODES: &[&str] = &[
    "enode://e4fb013061eba9a2c6fb0a41bbd4149f4808f0fb7e88ec55d7163f19a6f02d64d0ce5ecc81528b769ba552a7068057432d44ab5e9e42842aff5b4709aa2c3f3b@34.89.75.187:30303",
    "enode://a49da6300403cf9b31e30502eb22c142ba4f77c9dda44990bccce9f2121c3152487ee95ee55c6b92d4cdce77845e40f59fd927da70ea91cf935b23e262236d75@34.142.43.249:30303",
];

pub const ETHEREUM_BOOTNODES: &[&str] = &[
    "enode://d860a01f9722d78051619d1e2351aba3f43f943f6f00718d1b9baa4101932a1f5011f16bb2b1bb35db20d6fe28fa0bf09636d26a87d31de9ec6203eeedb1f666@18.138.108.67:30303", // bootnode-aws-ap-southeast-1-001
    "enode://22a8232c3abc76a16ae9d6c3b164f98775fe226f0917b0ca871128a74a8e9630b458460865bab457221f1d448dd9791d24c4e5d88786180ac185df813a68d4de@3.209.45.79:30303", // bootnode-aws-us-east-1-001
    "enode://2b252ab6a1d0f971d9722cb839a42cb81db019ba44c08754628ab4a823487071b5695317c8ccd085219c3a03af063495b2f1da8d18218da2d6a82981b45e6ffc@65.108.70.101:30303", // bootnode-hetzner-hel
    "enode://4aeb4ab6c14b23e2c4cfdce879c04b0748a20d8e9b59e25ded2a08143e265c6c25936e74cbc8e641e3312ca288673d91f2f93f8e277de3cfa444ecdaaf982052@157.90.35.166:30303", // bootnode-hetzner-fsn
];
