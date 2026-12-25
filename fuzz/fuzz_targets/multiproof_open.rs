#![no_main]

use libfuzzer_sys::fuzz_target;
use multi_proof::Multiproof;
use multi_util::Varbytes;

// MP-14: the sealed decode rule of the VBARE wire form. A byte string
// whose body and envelope open to a container re-seals and opens back
// to the same value; every other input rejects as a container `Error`,
// never a panic.
fuzz_target!(|data: &[u8]| {
    if let Ok(multiproof) = Multiproof::<Varbytes, Varbytes>::open(data) {
        let sealed = multiproof
            .seal()
            .expect("a container that opens re-seals");
        let again = Multiproof::<Varbytes, Varbytes>::open(&sealed)
            .expect("a container that re-seals opens back");
        assert_eq!(again, multiproof);
    }
});
