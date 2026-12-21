// SPDX-License-Identifier: Apache-2.0
//! Known-answer vectors of the digest transcript.
//!
//! Every expected value came out of an independent implementation of the
//! three functions: the Python 3 standard library `hashlib` for SHA2-512,
//! SHA3-512, and BLAKE2b-512, over the framing of the construction. The
//! test recomputes each case through the crate and compares.

use multi_codec::Codec;
use multi_sponge::{
    AnyTranscript, BLAKE2B_512_SIGIL, SHA2_512_SIGIL, SHA3_512_SIGIL, UnsupportedHash,
};

/// The names of the three supported functions
/// The name explains the row that a failure message prints.
const NAMES: [&str; 3] = ["sha2-512", "sha3-512", "blake2b-512"];

/// The codecs of the three supported functions, one per `NAMES` row
const CODECS: [Codec; 3] = [SHA2_512_SIGIL, SHA3_512_SIGIL, BLAKE2B_512_SIGIL];

/// One operation of a vector: an absorb of labeled data, or a squeeze
/// under one label
#[derive(Debug, Clone, Copy)]
enum Op {
    Absorb(&'static [u8], &'static [u8]),
    Squeeze(&'static [u8]),
}

const DOMAIN: &[u8] = b"multi-sponge-kat";

// the five knowledge cases of the construction
const CASE_NO_ABSORB: [Op; 1] = [Op::Squeeze(b"challenge")];

const CASE_ONE_ABSORB: [Op; 2] = [Op::Absorb(b"statement", b"body"), Op::Squeeze(b"challenge")];

const CASE_TWO_ABSORBS: [Op; 3] = [
    Op::Absorb(b"a", b"bc"),
    Op::Absorb(b"ab", b"c"),
    Op::Squeeze(b"challenge"),
];

const CASE_TWO_SQUEEZES: [Op; 3] = [
    Op::Absorb(b"statement", b"body"),
    Op::Squeeze(b"first"),
    Op::Squeeze(b"second"),
];

const CASE_EMPTY_LABEL: [Op; 2] = [Op::Absorb(b"statement", b"body"), Op::Squeeze(b"")];

// the expected challenge hex of each case, one row per function, and the
// challenges of each squeeze in run order
const EXPECTED_NO_ABSORB: [&str; 3] = [
    "a3e61d46d91b57bb9689396c68cf224181292f6a517902cf56b681664799fcedf38c02b1476171ae01e07a1500baf2df6e8026c31d713fabe60ce11cd3238055",
    "6a4f6a32b6ed4fe2a1606c1719dce0fe6d44483c417761d84cc6f0c15e0dddc6dd30fd829db8b17aa1857100ce5e522b8dda01391cb78c6a7a3d1cffd5a4ec91",
    "08d3dc57bf4c14b811b5bf66ff85a329a59e650fd0320f53edfa291d465c84b6086e21ed8ad62ec219d1df2e6e56b981db08881d49b0698857a66e003ef872d8",
];

const EXPECTED_ONE_ABSORB: [&str; 3] = [
    "e29fa4da83ae707dcdfaa37f7bd158714bd7a5a1766bf83a433aa7779223a74828aed8f46159b6a514572fc98a8f76a91f207f8bd947dd5e4c213b94624c3a73",
    "fb28905706de3f37397e3e883322be1b552659eaad297f553e12abc76fed26ad5e63b009f01cc4ab141e84c4f6763931e24f5283f26517ab3eac25a529c532b4",
    "fa00950a30f399dcfc90510f3ec37249e65deca87735ef060da43db1a272a03f0d2e17ee533705401bac5ada9acfe9e280e81a4559548eb8eb092ae4620b7828",
];

const EXPECTED_TWO_ABSORBS: [&str; 3] = [
    "ec267df8ac5e827cd57677408ae04475832e64ac3f3ee58f50b313327b893b6d324dbf60ab03a631a6dcbfdf90e22618b8ceb09b5c5bcbb3d7d3e3753db68d47",
    "6e9fb77717763a0562c52e903be67a77a4e6a932682477c96d69fff339f93a26576a0025905bbc0beba584691d5e2bb3f870f54fd80a3a19b30b1465ee717228",
    "76bf4673ae2652d4a260c9151ff2bb3ede0e177e2b6fe04382ec5329b72771db9ba7d4ed2196c4979da490237068e623080ed699f029a9f8a17baecbf15bb1d6",
];

const EXPECTED_TWO_SQUEEZES: [[&str; 2]; 3] = [
    [
        "15c6cfde862290581a306b7fd730f62766065cceabc636e3ea97e51b85e99b2ecd5243e71033d28efacaaba0f2770e9825259eaf738e677a24885af76439ed19",
        "7c508de6370fc53695c9bb4705eda78cac68ae2c156b99b127f81d42a5787f77fa26c3d7ac32e7b5df8060de1f1b14493357cd30483ccf4a8194f5e6084fabaa",
    ],
    [
        "7a70d922a10e6fe9dae65b270d8d5602a04cc21cd0e8345c3951bde9bc70d2ba56000d8c0739ff4945e57458fd3f7076d3cea4a7d4a63f2fa06b76f7102a7edf",
        "5d38aeab4b33b6ba63fa7a95f91e7293206afb4fd041de37d5c06be909d8ead4b60ce47d0e90a0394df9f3c1bdf2d92fe570fa4e93ad66b4e149f7d1e2db00c6",
    ],
    [
        "a65e7647eaef8cec957bc9da335ed1bf7017a02b5d1594151bd0523401eee9040c500f2149ac357bc7c8fd895b4538c81f0b7cee94e07545ef74239ec8f32e3b",
        "bdcbef7c7d0286b2f0e046214c958cb67b5d831d4bd6546f4a0d81aff93af3ebe6f9267ff863726a131e80ee9586a3226809d689fcce6e88b3c260aaa8b4fd44",
    ],
];

const EXPECTED_EMPTY_LABEL: [&str; 3] = [
    "8540aef5be52ddbe13b86bb01172923c138179bc838846c1c36841d3f832d01df96b881f111bd89edddfcaa54eecdee19b38e0b82fa9fa5d9a434cc181cc2442",
    "e43698519fd67892faa304bebc504c058e50c3ca54bde629dedb0f2140ab8b0ff7d2a06bb3cceba46b36633cb465cd737e3f84ba95e6eff9b76164a2272b28b2",
    "cbdd7ae3830c054f4d877eb650695829de7c8a3fba1889a113cfc09c1f2e3d76c166f1ed864edd69fc2fad154946814952dbcee75737eb54cd81df6905b228f1",
];

/// Runs one case over one function. Returns `None` for a function the
/// build does not compile with, so a feature-off build exercises the
/// functions it has.
fn run(ops: &[Op], domain: &[u8], codec: Codec) -> Option<Vec<[u8; 64]>> {
    let mut transcript = AnyTranscript::from_codec(codec, domain).ok()?;
    let mut outputs = Vec::new();
    for op in ops {
        match *op {
            Op::Absorb(label, data) => transcript.absorb(label, data),
            Op::Squeeze(label) => outputs.push(transcript.squeeze(label)),
        }
    }
    Some(outputs)
}

/// every case of the table reproduces its independent values
#[test]
fn test_knowledge_cases() {
    // each name turns into its codec through the multi-codec table
    for (name, codec) in NAMES.iter().copied().zip(CODECS) {
        assert!(
            matches!(Codec::try_from(name), Ok(found) if found == codec),
            "the codec of {name}"
        );
    }

    // a squeeze with no absorb
    for (name, codec, expected) in NAMES
        .iter()
        .zip(CODECS)
        .zip(EXPECTED_NO_ABSORB)
        .map(|((name, codec), expected)| (*name, codec, expected))
    {
        let Some(outputs) = run(&CASE_NO_ABSORB, DOMAIN, codec) else {
            continue;
        };
        assert_eq!(
            hex::encode(outputs[0]),
            expected,
            "case squeeze with no absorb under {name}"
        );
    }

    // one absorb
    for (name, codec, expected) in NAMES
        .iter()
        .zip(CODECS)
        .zip(EXPECTED_ONE_ABSORB)
        .map(|((name, codec), expected)| (*name, codec, expected))
    {
        let Some(outputs) = run(&CASE_ONE_ABSORB, DOMAIN, codec) else {
            continue;
        };
        assert_eq!(
            hex::encode(outputs[0]),
            expected,
            "case one absorb under {name}"
        );
    }

    // two absorbs
    for (name, codec, expected) in NAMES
        .iter()
        .zip(CODECS)
        .zip(EXPECTED_TWO_ABSORBS)
        .map(|((name, codec), expected)| (*name, codec, expected))
    {
        let Some(outputs) = run(&CASE_TWO_ABSORBS, DOMAIN, codec) else {
            continue;
        };
        assert_eq!(
            hex::encode(outputs[0]),
            expected,
            "case two absorbs under {name}"
        );
    }

    // two squeezes
    for (name, codec, expected) in NAMES
        .iter()
        .zip(CODECS)
        .zip(EXPECTED_TWO_SQUEEZES)
        .map(|((name, codec), expected)| (*name, codec, expected))
    {
        let Some(outputs) = run(&CASE_TWO_SQUEEZES, DOMAIN, codec) else {
            continue;
        };
        assert_eq!(
            hex::encode(outputs[0]),
            expected[0],
            "case two squeezes, first squeeze, under {name}"
        );
        assert_eq!(
            hex::encode(outputs[1]),
            expected[1],
            "case two squeezes, second squeeze, under {name}"
        );
    }

    // an empty label
    for (name, codec, expected) in NAMES
        .iter()
        .zip(CODECS)
        .zip(EXPECTED_EMPTY_LABEL)
        .map(|((name, codec), expected)| (*name, codec, expected))
    {
        let Some(outputs) = run(&CASE_EMPTY_LABEL, DOMAIN, codec) else {
            continue;
        };
        assert_eq!(
            hex::encode(outputs[0]),
            expected,
            "case empty label under {name}"
        );
    }
}

/// two absorbs of the same bytes in two labels give different challenges
/// from two absorbs in the swapped order
#[test]
fn test_absorb_order_separates() {
    const FIRST: [Op; 3] = CASE_TWO_ABSORBS;
    const SECOND: [Op; 3] = [
        Op::Absorb(b"ab", b"c"),
        Op::Absorb(b"a", b"bc"),
        Op::Squeeze(b"challenge"),
    ];
    for (name, codec) in NAMES.iter().zip(CODECS) {
        let (Some(left), Some(right)) = (run(&FIRST, DOMAIN, codec), run(&SECOND, DOMAIN, codec))
        else {
            continue;
        };
        assert_ne!(left[0], right[0], "absorb order must separate under {name}");
    }
}

/// the same inputs over two domains give different challenges
#[test]
fn test_domain_separates() {
    for (name, codec) in NAMES.iter().zip(CODECS) {
        let (Some(left), Some(right)) = (
            run(&CASE_NO_ABSORB, DOMAIN, codec),
            run(&CASE_NO_ABSORB, b"multi-sponge-kat-2", codec),
        ) else {
            continue;
        };
        assert_ne!(left[0], right[0], "domain must separate under {name}");
    }
}

/// a second squeeze with no absorb between gives a different challenge
/// from the first
#[test]
fn test_squeezes_differ() {
    for (name, codec) in NAMES.iter().zip(CODECS) {
        let Some(outputs) = run(&CASE_TWO_SQUEEZES, DOMAIN, codec) else {
            continue;
        };
        assert_ne!(
            outputs[0], outputs[1],
            "the second squeeze must differ from the first under {name}"
        );
    }
}

/// the codecs of functions with a 32-byte output give the
/// unsupported-hash error: sha2-256 has the code 0x12, blake3 has 0x1e
#[test]
fn test_unsupported_output_sigils() {
    for codec in [Codec::Sha2256, Codec::Blake3] {
        assert!(
            matches!(
                AnyTranscript::from_codec(codec, DOMAIN),
                Err(UnsupportedHash { .. })
            ),
            "the codec {codec} must reject at any feature set"
        );
    }
}

/// a codec that names no digest function gives the unsupported-hash
/// error: ed25519-pub is a public-key codec, not a hash
#[test]
fn test_unsupported_non_digest_codec() {
    assert!(matches!(
        AnyTranscript::from_codec(Codec::Ed25519Pub, DOMAIN),
        Err(UnsupportedHash { .. })
    ));
}

/// the codec of SHA3-512 gives the unsupported-hash error on a build
/// without the `sha3` feature
#[cfg(not(feature = "sha3"))]
#[test]
fn test_unsupported_sha3_sigil_without_feature() {
    assert!(matches!(
        AnyTranscript::from_codec(SHA3_512_SIGIL, DOMAIN),
        Err(UnsupportedHash { .. })
    ));
}

/// the codec of BLAKE2b-512 gives the unsupported-hash error on a build
/// without the `blake2` feature
#[cfg(not(feature = "blake2"))]
#[test]
fn test_unsupported_blake2_sigil_without_feature() {
    assert!(matches!(
        AnyTranscript::from_codec(BLAKE2B_512_SIGIL, DOMAIN),
        Err(UnsupportedHash { .. })
    ));
}
