// SPDX-License-Identifier: Apache-2.0
#![no_std]

//! The canonical proof-of-possession prover (unlock) script.
//!
//! The component binds the `multiproof-pop-prover` world of
//! `wit/pop.wit` and imports `cryptid:wacc/host@2.0.0`: every operation
//! the script runs is a host operation of the v2 host interface. The
//! export sequences the uniform pipeline's unlock flow for one evidence of
//! kind 1 (proof of possession), which the script checks before anything
//! else runs. No cryptography happens in the script and no secret key
//! material crosses the boundary: the host decodes, gates, and traces, and
//! the script only sequences the calls over its own evidence and the
//! caller's position record.
//!
//! The export returns the sealed transcript state of the run: the paired
//! `are-belong-to-us` lock script opens that blob before it re-traces the
//! same evidence. One paired script run binds one transcript namespace,
//! and the prover and lock scripts of one pair pass the same namespace
//! name to the host.

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use dlmalloc::GlobalDlmalloc;

#[global_allocator]
static ALLOCATOR: GlobalDlmalloc = GlobalDlmalloc;

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    core::arch::wasm32::unreachable()
}

// The component canonical ABI allocates host-to-guest return buffers through a
// `cabi_realloc` core export. wit-bindgen's runtime omits this export for
// wasm32-wasip2 targets, so the guest supplies it over its global allocator.
/// # Safety
///
/// The canonical ABI calls `cabi_realloc` with a valid allocation state:
/// `old_ptr` is live for `old_len` bytes when `old_len` is not zero, and
/// `new_len` is the new allocation size. The allocator pointer arithmetic
/// here is the component's own allocation surface, so the safety contract
/// is the ABI's caller contract, not script data.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cabi_realloc(
    old_ptr: *mut u8,
    old_len: usize,
    align: usize,
    new_len: usize,
) -> *mut u8 {
    use core::alloc::{GlobalAlloc, Layout};

    let ptr = if old_len == 0 {
        if new_len == 0 {
            return align as *mut u8;
        }
        unsafe { ALLOCATOR.alloc(Layout::from_size_align_unchecked(new_len, align)) }
    } else {
        debug_assert_ne!(new_len, 0, "non-zero old_len requires non-zero new_len!");
        unsafe {
            ALLOCATOR.realloc(
                old_ptr,
                Layout::from_size_align_unchecked(old_len, align),
                new_len,
            )
        }
    };
    if ptr.is_null() {
        core::arch::wasm32::unreachable();
    }
    ptr
}

wit_bindgen::generate!({ world: "multiproof-pop-prover", path: "wit", generate_all });

use crate::cryptid::wacc::host::{
    ProofRole, VerifyResult, evidence_decode, evidence_step_values, evidence_validate,
    transcript_append, transcript_init, transcript_seal,
};

/// the transcript namespace name of one paired script run
///
/// The prover and the lock script of one pair pass the same name: the host
/// binds the namespace of a run at its first transcript operation, and the
/// lock script's open pairs with the seal of the bound namespace only.
const NAMESPACE: &str = "wacc-pop";

/// the script reason for an evidence that decodes to another kind
///
/// The export serves the proof-of-possession kind; the kind is the
/// proof-role attribute's raw id 1, and an export rejects every other
/// kind, site-local kinds included.
const WRONG_KIND: &str = "evidence kind does not match this export";

/// the script reason for a seal the host rejects
const SEAL_REJECTED: &str = "the transcript seal rejected";

struct Component;

impl Guest for Component {
    /// the canonical proof-of-possession prover export
    fn all_your_base(evidence: Vec<u8>, position: UpdatePosition) -> Result<Vec<u8>, String> {
        prover_run(&evidence, &position)
    }
}

/// the unlock flow of the proof-of-possession prover export
///
/// The flow gates the evidence's kind, runs the host's statement gate,
/// traces the evidence's labeled steps into the run's namespace one host
/// call per step, and seals the namespace. The seal blob is the
/// prover-state the paired lock script opens. Every failure exits early
/// with a short ASCII reason.
fn prover_run(evidence: &[u8], position: &UpdatePosition) -> Result<Vec<u8>, String> {
    // the export serves the proof-of-possession kind: an evidence of any
    // other kind rejects before any state is touched
    match evidence_decode(evidence) {
        Ok(ProofRole::ProofOfPossession) => {}
        Ok(_) => return Err(WRONG_KIND.to_string()),
        Err(reason) => return Err(reason),
    }

    // the host's statement gate: the container and statement rules, the
    // kind's codec consult, and the freshness attribute against the
    // caller's position record
    match evidence_validate(evidence, position) {
        VerifyResult::Valid => {}
        VerifyResult::Invalid(reason) => return Err(reason),
    }

    // the run's namespace: the fresh domain-seeded state, one per run
    transcript_init(NAMESPACE);

    // the labeled steps in the host's reported order, one host call per
    // step; the host validates each step against the trace's expected next
    // step before it absorbs
    for step in evidence_step_values(evidence)? {
        match transcript_append(NAMESPACE, &step.label, &step.data) {
            VerifyResult::Valid => {}
            VerifyResult::Invalid(reason) => return Err(reason),
        }
    }

    // the sealed state pairs the prover's finish with the lock script's
    // handoff; an empty blob reports a rejected seal
    let blob = transcript_seal(NAMESPACE);
    if blob.is_empty() {
        return Err(SEAL_REJECTED.to_string());
    }
    Ok(blob)
}

export!(Component);
