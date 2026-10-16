// SPDX-License-Identifier: Apache-2.0
#![no_std]

//! The canonical proof-of-possession verifier (lock) script.
//!
//! The component binds the `multiproof-pop-verifier` world of
//! `wit/pop.wit` and imports `cryptid:wacc/host@2.0.0`: every operation
//! the script runs is a host operation of the v2 host interface. The
//! export sequences the uniform pipeline's lock flow for one evidence of
//! kind 1 (proof of possession), which the script checks before anything
//! else runs. No cryptography happens in the script and no secret key
//! material crosses the boundary: the host decodes, binds, and verifies,
//! and the script only sequences the calls over its own evidence, the
//! caller's position record, and the prover-state blob its paired prover
//! script sealed.
//!
//! The export re-traces the run of its paired prover script: it opens the
//! sealed prover-state blob into the run's namespace first, appends the
//! labeled steps of the evidence one host call per step in the host's
//! reported order, and derives its verification challenge from the
//! re-traced state. The binding checks then compare the evidence against
//! the caller's position record: the freshness digest, the key path, and
//! the published key that the proof-of-possession kind exists to bind.
//! The last check verifies the evidence's signature over the derived
//! challenge, and the host rejects a challenge that does not pair with
//! the re-traced namespace. A failed operation exits early with its
//! reason, and a failed append absorbs nothing.

extern crate alloc;

use alloc::string::ToString;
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

wit_bindgen::generate!({ world: "multiproof-pop-verifier", path: "wit", generate_all });

use crate::cryptid::wacc::host::{
    ProofRole, check_sig, evidence_check_freshness, evidence_check_key, evidence_check_path,
    evidence_decode, evidence_step_values, transcript_append, transcript_challenge,
    transcript_open,
};

/// the transcript namespace name of one paired script run
///
/// The prover and the lock script of one pair pass the same name: the host
/// binds the namespace of a run at its first transcript operation, and the
/// lock script's open pairs with the seal of the bound namespace only.
const NAMESPACE: &str = "wacc-pop";

/// the label the protocol derives the verification challenge under
///
/// The prover and lock scripts of one pair derive the challenge under this
/// label, and the host's check-sig cross-check pairs the challenge with
/// the namespace's last squeeze.
const SIGN_MESSAGE_LABEL: &[u8] = b"sign-message";

/// the challenge length in bytes the signature check verifies over
const CHALLENGE_LEN: u32 = 32;

/// the script reason for an evidence that decodes to another kind
///
/// The export serves the proof-of-possession kind; the kind is the
/// proof-role attribute's raw id 1, and an export rejects every other
/// kind, site-local kinds included.
const WRONG_KIND: &str = "evidence kind does not match this export";

/// the script reason for a challenge squeeze the host rejects
const NO_CHALLENGE: &str = "the challenge derivation rejected";

struct Component;

impl Guest for Component {
    /// the canonical proof-of-possession verifier export
    fn are_belong_to_us(
        evidence: Vec<u8>,
        position: UpdatePosition,
        prover_state: Vec<u8>,
    ) -> VerifyResult {
        verifier_run(&evidence, &position, &prover_state)
    }
}

/// the lock flow of the proof-of-possession verifier export
///
/// The flow gates the evidence's kind, opens the sealed prover-state blob
/// of the paired prover script into the run's namespace, re-traces the
/// evidence's labeled steps one host call per step in the host's reported
/// order, and derives the verification challenge from the re-traced
/// state. The binding checks then compare the evidence against the
/// caller's position record: the freshness digest, the key path, and the
/// published key. The last check verifies the evidence's signature over
/// the derived challenge, and its result is the export verdict. Every
/// failure exits early with a short ASCII reason.
fn verifier_run(evidence: &[u8], position: &UpdatePosition, prover_state: &[u8]) -> VerifyResult {
    // the export serves the proof-of-possession kind: an evidence of any
    // other kind rejects before any state is touched
    match evidence_decode(evidence) {
        Ok(ProofRole::ProofOfPossession) => {}
        Ok(_) => return VerifyResult::Invalid(WRONG_KIND.to_string()),
        Err(reason) => return VerifyResult::Invalid(reason),
    }

    // the prover-state blob of the paired prover script: the state handoff
    // is the re-trace's precondition, because a host open failure is a
    // state error the export surfaces through its one result channel
    if let Err(reason) = transcript_open(NAMESPACE, prover_state) {
        return VerifyResult::Invalid(reason);
    }

    // the labeled steps in the host's reported order, one host call per
    // step; the host validates each step against the trace's expected next
    // step before it absorbs, and a failed append absorbs nothing
    let steps = match evidence_step_values(evidence) {
        Ok(steps) => steps,
        Err(reason) => return VerifyResult::Invalid(reason),
    };
    for step in &steps {
        if let VerifyResult::Invalid(reason) = transcript_append(NAMESPACE, &step.label, &step.data)
        {
            return VerifyResult::Invalid(reason);
        }
    }

    // the verification challenge the signature check verifies over: the
    // label and length pair with the host's check-sig challenge
    // cross-check, and an empty squeeze reports a rejected derivation
    let challenge = transcript_challenge(NAMESPACE, SIGN_MESSAGE_LABEL, CHALLENGE_LEN);
    if challenge.is_empty() {
        return VerifyResult::Invalid(NO_CHALLENGE.to_string());
    }

    // the binding checks against the caller's position record, in order:
    // the freshness digest, the key path, and the published key whose
    // binding the proof-of-possession kind exists to confirm
    if let VerifyResult::Invalid(reason) = evidence_check_freshness(evidence, position) {
        return VerifyResult::Invalid(reason);
    }
    if let VerifyResult::Invalid(reason) = evidence_check_path(evidence, position) {
        return VerifyResult::Invalid(reason);
    }
    if let VerifyResult::Invalid(reason) = evidence_check_key(evidence, position) {
        return VerifyResult::Invalid(reason);
    }

    // the signature check over the derived challenge: the host verifies
    // the evidence's signature and cross-checks the challenge against the
    // namespace's last squeeze, and its result is the export verdict
    check_sig(evidence, position, &challenge)
}

export!(Component);
