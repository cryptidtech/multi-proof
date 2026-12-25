#![no_main]

use libfuzzer_sys::fuzz_target;
use multi_proof::Multiproof;

// MP-14: the strict decode rule of the multiformats wire form. A byte
// string that decodes re-encodes and decodes back to the same value; a
// byte string that does not decode rejects as a structured `Error`,
// never a panic.
fuzz_target!(|data: &[u8]| {
    if let Ok((multiproof, _rest)) = Multiproof::<u8, u8>::try_decode_from(data) {
        let wire = multiproof.encode();
        let (again, _rest) =
            Multiproof::<u8, u8>::try_decode_from(wire.as_slice())
                .expect("a container that decoded re-encodes and decodes back");
        assert_eq!(again, multiproof);
    }
});
