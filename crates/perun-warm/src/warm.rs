// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Compact semantic state required by the independent warm-OTP executor.
//!
//! This is not a heap/RW dump. Shared lookup/layout values live in
//! `warm_static`; each provisioning record supplies only its entry registers,
//! one 384-byte direct-copy source and, when required, the 32-byte source-32
//! field. Legacy auxiliary fields remain optional for PERUNST v1 wire
//! compatibility but are not required for host-independent execution.

use crate::warm_static;
use crate::warmvm::CaseBundle;

/// Size of the direct-copy source used by warm OTP.
pub const DIRECT_COPY_LEN: usize = 384;
/// Size of the optional source-32 field.
pub const SOURCE32_LEN: usize = 32;
/// Size of the first optional auxiliary field.
pub const AUXILIARY_A_LEN: usize = 3;
/// Size of the second optional auxiliary field.
pub const AUXILIARY_B_LEN: usize = 23;

const DIRECT_COPY_ADDRESS: u64 = 0x7ffff78d9180;
const SOURCE32_ADDRESS: u64 = 0x7ffff780f2a4;
const AUXILIARY_A_ADDRESS: u64 = 0x7ffff7877d48;
const AUXILIARY_B_ADDRESS: u64 = 0x7ffff7877d7f;
const ENTRY_IP: u64 = 0x7ffff75f13c0;
const TSC_BASE: u64 = 0xd5f6dda000000;
const OTP_ADDRESS: u64 = 0x7ffff78b0340;
const OTP_LEN: usize = 28;

/// Semantic warm state, without the native state file or full memory dumps.
#[derive(Clone, PartialEq, Eq)]
pub struct WarmState {
    /// Entry general-purpose registers of the OTP wrapper.
    pub registers: [u64; 16],
    /// Entry XMM registers of the OTP wrapper.
    pub xmm: [[u8; 16]; 16],
    /// The 384-byte source used by the measured direct-copy producer.
    pub direct_copy: [u8; DIRECT_COPY_LEN],
    /// Optional source-32 bytes required by some provisioned states.
    pub source32: Option<[u8; SOURCE32_LEN]>,
    /// Legacy optional field retained for PERUNST v1 wire compatibility.
    /// Host-independent execution derives the stat timestamp canonically, so
    /// new warm states do not need it.
    pub auxiliary_a: Option<[u8; AUXILIARY_A_LEN]>,
    /// Legacy optional field retained for PERUNST v1 wire compatibility.
    pub auxiliary_b: Option<[u8; AUXILIARY_B_LEN]>,
}

impl core::fmt::Debug for WarmState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WarmState")
            .field("direct_copy_len", &self.direct_copy.len())
            .field("has_source32", &self.source32.is_some())
            .field("has_auxiliary_a", &self.auxiliary_a.is_some())
            .field("has_auxiliary_b", &self.auxiliary_b.is_some())
            .finish_non_exhaustive()
    }
}

impl WarmState {
    /// Build the semantic case bundle consumed by [`crate::otp::run_otp`].
    /// Static lookup ranges are shared; per-state fields are overlaid last.
    /// Only the four public OTP output arguments, DS_ID and RSP affect the
    /// measured computation. Other GP values and every XMM register are
    /// canonicalized to zero; PERUNST retains the original entry state for a
    /// lossless container round-trip.
    pub fn to_case_bundle(&self) -> CaseBundle {
        let mut registers = self.registers;
        for (index, value) in registers.iter_mut().enumerate() {
            if !matches!(index, 2 | 3 | 4 | 5 | 7 | 8) {
                *value = 0;
            }
        }
        let mut seeds = warm_static::seed_ranges();
        seeds.push((DIRECT_COPY_ADDRESS, self.direct_copy.to_vec()));
        if let Some(source32) = self.source32 {
            seeds.push((SOURCE32_ADDRESS, source32.to_vec()));
        }
        if let Some(auxiliary) = self.auxiliary_a {
            seeds.push((AUXILIARY_A_ADDRESS, auxiliary.to_vec()));
        }
        if let Some(auxiliary) = self.auxiliary_b {
            seeds.push((AUXILIARY_B_ADDRESS, auxiliary.to_vec()));
        }
        CaseBundle {
            entry_ip: ENTRY_IP,
            stop_rec: 0,
            tsc_base: TSC_BASE,
            otp_addr: OTP_ADDRESS,
            otp: vec![0; OTP_LEN],
            gpr: registers,
            xmm: [[0; 16]; 16],
            seeds,
            stubs: Vec::new(),
            mem: Vec::new(),
        }
    }
}

/// Base64-encode bytes with the standard alphabet (no new dependency).
pub fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Format the two Anisette token headers from a MID/OTP pair:
/// `X-Apple-I-MD` carries the 28-byte OTP and `X-Apple-I-MD-M` carries
/// the 60-byte MID, matching the Android oracle's printed headers.
pub fn anisette_header_lines(mid: &[u8], otp: &[u8]) -> String {
    format!(
        "X-Apple-I-MD: {}\nX-Apple-I-MD-M: {}\n",
        base64_encode(otp),
        base64_encode(mid)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loader_canonicalizes_unused_entry_registers() {
        let state = WarmState {
            registers: core::array::from_fn(|index| index as u64 + 1),
            xmm: [[0xA5; 16]; 16],
            direct_copy: [0; DIRECT_COPY_LEN],
            source32: None,
            auxiliary_a: None,
            auxiliary_b: None,
        };
        let bundle = state.to_case_bundle();
        for (index, value) in bundle.gpr.iter().enumerate() {
            if matches!(index, 2 | 3 | 4 | 5 | 7 | 8) {
                assert_eq!(*value, index as u64 + 1);
            } else {
                assert_eq!(*value, 0);
            }
        }
        assert!(bundle.xmm.iter().all(|value| *value == [0; 16]));
    }

    #[test]
    fn base64_matches_known_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foob"), "Zm9vYg==");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn header_lines_put_otp_in_md_and_mid_in_mdm() {
        let lines = anisette_header_lines(&[1, 2, 3], &[4, 5]);
        assert_eq!(lines, "X-Apple-I-MD: BAU=\nX-Apple-I-MD-M: AQID\n");
    }
}
