// SPDX-License-Identifier: Apache-2.0
#![no_std]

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

wit_bindgen::generate!({ world: "all-your-base-script", path: "wit/pop.wit" });

// The container wire is `<varuint sigil> <varuint proof-system> <varbytes
// comment> <varuint attribute-count> (<varuint attr-id> <varbytes attr-value>)*`,
// as `From<Multiproof> for Vec<u8>` writes it, with the proof-role attribute
// carrying the varuint of its role id. This guest is a thin relay: it only
// self-identifies the container and its key-publication role before
// delegating, and carries no cryptography. Statement rules beyond the header
// — attribute order, duplicates, unknown attribute ids, the proof-system
// family, and trailing bytes — are host-verifier territory.

/// multicodec code of the container sigil
const SIGIL_CODEC: u64 = 0xd0_13_30;
/// wire attr id of the self-identifying proof-role attribute
const ATTR_PROOF_ROLE: u64 = 0x01;
/// fail-fast attribute-count bound of the container format
const MAX_ATTRIBUTES: u64 = 256;
/// the canonical encoding of the proof-role attribute value of key-publication
const KEY_PUBLICATION_WIRE: &[u8] = &[0x01];

/// a truncated, non-minimal, or overlong varint, or an unparsable header
const MALFORMED_HEADER: &str = "malformed multiproof header";
/// the container sigil codec is not the multiproof code
const NOT_A_MULTI: &str = "not a multiproof";
/// the header carries no proof-role attribute
const MISSING_ROLE: &str = "missing proof role";
/// the proof-role attribute is not the canonical key-publication encoding
const NOT_KEY_PUBLICATION: &str = "not a key-publication proof";

/// bounds-checked scanner over header bytes
///
/// Every access is checked, so a malformed input yields a reason and never a
/// panic.
struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    /// one byte past `pos`, or `reason` at the end of input
    fn next(&mut self, reason: &'static str) -> Result<u8, &'static str> {
        if self.pos >= self.bytes.len() {
            return Err(reason);
        }
        let byte = self.bytes[self.pos];
        self.pos += 1;
        Ok(byte)
    }

    /// one canonical unsigned varint (LEB128)
    ///
    /// An unsigned varint encodes little-endian base 128 in at most 10 bytes
    /// for u64, minimally, with no bits above bit 63.
    fn varuint(&mut self, reason: &'static str) -> Result<u64, &'static str> {
        let mut value: u64 = 0;
        let mut shift: u32 = 0;
        loop {
            if shift == 63 {
                // the 10th byte is the last possible group for u64: only bit
                // 63 may carry data here
                let byte = self.next(reason)?;
                if (byte & 0x7f) > 1 || (byte & 0x80) != 0 {
                    // bits above bit 63, or an 11th byte: overlong
                    return Err(reason);
                }
                if byte == 0x00 {
                    // a zero final group is a non-minimal encoding
                    return Err(reason);
                }
                return Ok(value | (1u64 << 63));
            }
            let byte = self.next(reason)?;
            value |= u64::from(byte & 0x7f) << shift;
            if (byte & 0x80) == 0 {
                if shift > 0 && byte == 0x00 {
                    // a zero final group is a non-minimal encoding
                    return Err(reason);
                }
                return Ok(value);
            }
            shift += 7;
        }
    }

    /// one length-prefixed value: varuint length, then those bytes
    fn varbytes(&mut self, reason: &'static str) -> Result<&'a [u8], &'static str> {
        let len = usize::try_from(self.varuint(reason)?).map_err(|_| reason)?;
        let rest = self.bytes.len() - self.pos;
        if len > rest {
            // the declared length overruns the input: truncated
            return Err(reason);
        }
        let end = self.pos + len;
        let value = self.bytes.get(self.pos..end).ok_or(reason)?;
        self.pos = end;
        Ok(value)
    }
}

/// the first `proof-role` attribute value of the header, or the first reason
/// the header is malformed
///
/// Structural rules only: unknown attribute ids, unordered or duplicate
/// attributes, and trailing bytes are left to the host verifier.
fn scan_proof_role<'a>(multiproof: &'a [u8]) -> Result<Option<&'a [u8]>, &'static str> {
    let mut cursor = Cursor { bytes: multiproof, pos: 0 };
    if cursor.varuint(MALFORMED_HEADER)? != SIGIL_CODEC {
        return Err(NOT_A_MULTI);
    }
    // the proof-system codec is not checked here: family dispatch is host work
    let _ = cursor.varuint(MALFORMED_HEADER)?;
    // the utf8 comment is content the relay gate does not inspect
    let _ = cursor.varbytes(MALFORMED_HEADER)?;
    let count = cursor.varuint(MALFORMED_HEADER)?;
    if count > MAX_ATTRIBUTES {
        return Err(MALFORMED_HEADER);
    }
    let mut role_value: Option<&'a [u8]> = None;
    for _ in 0..count {
        let id = cursor.varuint(MALFORMED_HEADER)?;
        let value = cursor.varbytes(MALFORMED_HEADER)?;
        if id == ATTR_PROOF_ROLE && role_value.is_none() {
            role_value = Some(value);
        }
    }
    Ok(role_value)
}

struct Component;

impl Guest for Component {
    /// the canonical relay entry point the host calls per pending publication
    fn all_your_base(
        published_key: Vec<u8>,
        published_path: String,
        multiproof: Vec<u8>,
    ) -> crate::cryptid::multiproof::pop::VerifyResult {
        use crate::cryptid::multiproof::pop::{ProofRole, VerifyResult, transcript_append, verify_pop};

        // Relay gate, a header-only precheck with no cryptography: accept
        // only containers that self-identify as key-publication multiproofs.
        match scan_proof_role(&multiproof) {
            Err(reason) => return VerifyResult::Invalid(reason.to_string()),
            Ok(None) => return VerifyResult::Invalid(MISSING_ROLE.to_string()),
            Ok(Some(value)) => {
                if value != KEY_PUBLICATION_WIRE {
                    return VerifyResult::Invalid(NOT_KEY_PUBLICATION.to_string());
                }
            }
        }

        // The host supplies the publication record values from its pending
        // entry, so the script cannot substitute or omit them. Namespaced
        // labels keep this script's data out of other transcript domains.
        if let VerifyResult::Invalid(reason) =
            transcript_append(b"published-path", published_path.as_bytes())
        {
            return VerifyResult::Invalid(reason);
        }
        if let VerifyResult::Invalid(reason) = transcript_append(b"published-key", &published_key)
        {
            return VerifyResult::Invalid(reason);
        }

        // Delegation: the host runs the native multi-proof verifier. The
        // guest returns the host verdict as is.
        verify_pop(&multiproof, ProofRole::KeyPublication)
    }
}

export!(Component);