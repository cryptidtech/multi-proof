// SPDX-License-Identifier: Apache-2.0

//! Gate-accounting cost benchmarks of the ML-KEM key-generation circuits.
//!
//! Two benches walk the full gate emission of each suite through the
//! allocation-free tally collector, so the recorded gate counts are exact
//! in release mode and the walk cost itself stands in for the prove-time
//! share of gate emission. The G1 feasibility report derives the proof
//! size from the measured counts and the KKW18 framing arithmetic, and
//! records why no wall-clock prove or verify measurement exists for
//! these suites.

use criterion::{Criterion, criterion_group, criterion_main};
use multi_mpcith::{MlKemSuite, circuit_gate_stats};
use std::hint::black_box;

/// tally walk of the key-generation circuit of one suite
fn bench_gate_accounts(group: &mut Criterion) {
    let mut group = group.benchmark_group("gate-accounts");
    group.sample_size(10);
    group.bench_function("ml-kem-768", |b| {
        b.iter(|| black_box(circuit_gate_stats(black_box(MlKemSuite::MlKem768))));
    });
    group.bench_function("ml-kem-1024", |b| {
        b.iter(|| black_box(circuit_gate_stats(black_box(MlKemSuite::MlKem1024))));
    });
    group.finish();
}

criterion_group!(benches, bench_gate_accounts);
criterion_main!(benches);
