// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! perun-warm: the standalone pure-Rust warm ADI lane.
//!
//! Nothing in this crate depends on the cold Start/End ladder, planter
//! genesis, `perun-adi-core`, Apple images, Bionic, capture files or a native
//! subprocess. It packages the four pieces needed to mint Anisette headers
//! from a compact provisioned state:
//!
//! * [`identity`] -- the 16-byte `adi_identifier`;
//! * [`state`] -- PERUNST v1 container and optional tag-8 [`warm::WarmState`];
//! * [`warmvm`] -- the lifted warm-OTP instruction program and memory model;
//! * [`otp`] -- semantic native ABI execution returning OTP and MID;
//! * [`warm`] -- compact warm state, header formatting, base64;
//! * [`warm_source`] / [`warm_source32`] -- pure-Rust producers for the
//!   384-byte direct-copy and 32-byte source fields over explicit inputs.

pub mod identity;
pub mod otp;
pub mod sha256;
pub mod state;
pub mod warm;
pub mod warm_source;
pub mod warm_source32;
mod warm_source32_final_core;
mod warm_source32_final_tables;
mod warm_source32_initial_core;
mod warm_source32_initial_tables;
mod warm_source32_two_pass_core;
mod warm_source32_two_pass_tables;
mod warm_source_core;
mod warm_source_tables;
mod warm_static;
pub mod warmvm;
