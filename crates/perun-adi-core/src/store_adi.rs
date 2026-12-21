#![allow(clippy::needless_range_loop, clippy::type_complexity, clippy::chunks_exact_to_as_chunks, clippy::too_many_arguments, clippy::manual_range_contains, clippy::needless_borrow, clippy::redundant_closure, clippy::unnecessary_cast, clippy::single_char_pattern)]
// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust Android ADI (Anisette Data Interface) profiles and OTP generation.
//!
//! Two Android profile kinds are implemented, both without any native code:
//!
//! * [`StoreProfile`] — the Android Apple Music *Store* profile
//!   (`profile = 0xFFFF_FFFF_FFFF_FFFF`, 272-byte secondary). Its headers are
//!   `X-Apple-AMD-M` (the 60-byte machine id, base64) and `X-Apple-AMD` (a
//!   24-byte version-4 envelope carrying a 16-byte OTP, base64). This is
//!   the profile Apple's Android `authenticateAccount` accepts.
//! * [`AndroidProfile`] — the Android *GrandSlam* profile
//!   (`profile = 0xFFFF_FFFF_FFFF_FFFE`, 384-byte secondary). Its headers are
//!   `X-Apple-I-MD-M` and a 28-byte version-5 envelope carrying the OTP and a
//!   platform trailer (`4` = Android).
//!
//! All constants are the live-verified Android tables in
//! [`crate::store_adi_tables`]. The algorithms mirror the Android ADI
//! implementation (secondary cipher, matrix-coded device key, arithmetic hash
//! and OTP MAC, seed cipher).

use crate::store_adi_tables::{
    ADI_ARITH_HASH_INITIAL, ADI_ARITH_HASH_ROUND_CONSTS, ADI_DECODED_KEY_OFFSETS,
    ADI_ENCODED_KEY_OFFSETS, ADI_PARAM_STATE_DATA, ADI_PARAM_STORE_DATA, ADI_STATE_SEED_IV,
    ADI_STATE_SEED_KEY, ANDROID_HASH_INITIAL, ANDROID_HASH_ROUND_CONSTS, ANDROID_KEY_MAP,
    ANDROID_KEY_OFFSETS, ANDROID_KEY_SOURCES, ANDROID_MIXING_POSITIONS, ANDROID_SECONDARY_CIPHER,
    STORE_KEY_OUTPUT_MAPS, STORE_MATRIX_CODECS,
};
use crate::store_crypto::{
    aes128_decrypt, expand_aes128_key, recover_aes128_key,
};

/// Android Store profile identifier (`u64::MAX`).
pub const PROFILE_STORE: u64 = 0xffff_ffff_ffff_ffff;
/// Android GrandSlam profile identifier (`u64::MAX - 1`).
pub const PROFILE_GRANDSLAM: u64 = 0xffff_ffff_ffff_fffe;

/// Length of the profile data (machine id) field.
pub const PROFILE_DATA_LEN: usize = 60;
/// Length of the encrypted seed field.
pub const ENCRYPTED_SEED_LEN: usize = 32;
/// Length of the extra data field.
pub const EXTRA_DATA_LEN: usize = 8;
/// Length of the Android Store secondary block.
pub const STORE_SECONDARY_LEN: usize = 272;
/// Length of the Android GrandSlam secondary block.
pub const ANDROID_SECONDARY_LEN: usize = 384;

const COUNTER_MODULI: [u32; 4] = [0x3b9a_cf71, 0x9672_bb99, 0x0425_1cd7, 0x345d_3da7];
const STORE_WORD_MASK: [u8; 4] = [0x84, 0x87, 0xec, 0x68];

/// Apply a GF(2) linear byte map (8 basis columns).
pub fn apply_linear(basis: &[u8], value: u8) -> u8 {
    let mut result = 0u8;
    for bit in 0..8 {
        if (value >> bit) & 1 != 0 {
            result ^= basis[bit];
        }
    }
    result
}

/// The ADI state body (compatible with the Android `adi.pb` body layout).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateBody {
    pub profile: u64,
    pub profile_data: [u8; PROFILE_DATA_LEN],
    pub secondary: Vec<u8>,
    pub encrypted_seed: [u8; ENCRYPTED_SEED_LEN],
    pub extra_data: [u8; EXTRA_DATA_LEN],
    pub option: Option<u32>,
}

impl StateBody {
    /// Validate the profile id and band lengths.
    pub fn validate(&self) -> Result<(), AdiError> {
        match self.profile {
            PROFILE_STORE => {
                if self.secondary.len() != STORE_SECONDARY_LEN {
                    return Err(AdiError::InvalidFormat(format!(
                        "store profile needs a {STORE_SECONDARY_LEN}-byte secondary, got {}",
                        self.secondary.len()
                    )));
                }
            }
            PROFILE_GRANDSLAM => {
                if self.secondary.len() != ANDROID_SECONDARY_LEN {
                    return Err(AdiError::InvalidFormat(format!(
                        "Android GrandSlam profile needs a {ANDROID_SECONDARY_LEN}-byte secondary, got {}",
                        self.secondary.len()
                    )));
                }
            }
            other => {
                return Err(AdiError::InvalidFormat(format!(
                    "unsupported Android ADI profile 0x{other:016x}"
                )));
            }
        }
        Ok(())
    }

    /// Decrypt the 32-byte seed under the Android seed cipher.
    pub fn seed(&self) -> Result<[u8; 32], AdiError> {
        let mut previous = ADI_STATE_SEED_IV;
        let mut output = [0u8; 32];
        for offset in (0..32).step_by(16) {
            let block: [u8; 16] = self.encrypted_seed[offset..offset + 16]
                .try_into()
                .expect("32-byte seed");
            let plain = aes128_decrypt(&ADI_STATE_SEED_KEY, &block);
            for index in 0..16 {
                output[offset + index] = plain[index] ^ previous[index];
            }
            previous = block;
        }
        Ok(output)
    }
}

/// Parse the raw 276-byte Android state parameter table into its fields.
///
/// Returns `(seed_key, seed_iv, secondary_key, secondary_iv, secondary_whitening,
/// secondary_maps)` where the maps are four 8-byte bases.
pub(crate) fn parse_store_cipher() -> ([u8; 16], [u8; 16], [u8; 16], [u8; 16], [u8; 16], [[u8; 8]; 4])
{
    let mut key = [0u8; 16];
    let mut iv = [0u8; 16];
    let mut whitening = [0u8; 16];
    let mut maps = [[0u8; 8]; 4];
    key.copy_from_slice(&ADI_PARAM_STORE_DATA[0..16]);
    iv.copy_from_slice(&ADI_PARAM_STORE_DATA[16..32]);
    whitening.copy_from_slice(&ADI_PARAM_STORE_DATA[32..48]);
    for i in 0..4 {
        maps[i].copy_from_slice(&ADI_PARAM_STORE_DATA[48 + i * 8..48 + (i + 1) * 8]);
    }
    // Cross-check that the extracted seed cipher matches the state table.
    debug_assert_eq!(&ADI_STATE_SEED_KEY, &ADI_PARAM_STATE_DATA[92..108]);
    debug_assert_eq!(&ADI_STATE_SEED_IV, &ADI_PARAM_STATE_DATA[108..124]);
    (key, iv, key, iv, whitening, maps)
}

/// Decrypt and byte-decode the 272-byte Android Store secondary block.
pub fn decode_store_secondary(ciphertext: &[u8]) -> Result<[u8; STORE_SECONDARY_LEN], AdiError> {
    if ciphertext.len() != STORE_SECONDARY_LEN {
        return Err(AdiError::InvalidFormat(format!(
            "store secondary must be {STORE_SECONDARY_LEN} bytes, got {}",
            ciphertext.len()
        )));
    }
    let (_sk, _siv, key, iv, whitening, maps) = parse_store_cipher();
    let mut previous = iv;
    let mut output = [0u8; STORE_SECONDARY_LEN];
    for offset in (0..STORE_SECONDARY_LEN).step_by(16) {
        let block: [u8; 16] = ciphertext[offset..offset + 16]
            .try_into()
            .expect("16-byte block");
        let plain = aes128_decrypt(&key, &block);
        for index in 0..16 {
            let decoded = plain[index] ^ previous[index] ^ whitening[index];
            output[offset + (index ^ 3)] = apply_linear(&maps[index % 4], decoded);
        }
        previous = block;
    }
    Ok(output)
}

/// Decode the 272-byte decoded Store secondary block into the AES-128 device key.
pub fn decode_store_device_key(
    decoded: &[u8; STORE_SECONDARY_LEN],
) -> Result<[u8; 16], AdiError> {
    let parameters = &decoded[208..272];
    let mut bases = [[0u8; 8]; 4];
    for (index, codec) in STORE_MATRIX_CODECS.iter().enumerate() {
        let mut basis = codec.basis_offset;
        for column in &codec.columns {
            if column.source_byte >= parameters.len() {
                return Err(AdiError::InvalidFormat(
                    "store matrix source byte out of range".into(),
                ));
            }
            let image = apply_linear(&column.column_map, parameters[column.source_byte]);
            for bit in 0..8 {
                if (column.row_mask >> bit) & 1 != 0 {
                    basis[bit] ^= image;
                }
            }
        }
        if index < 4 {
            bases[index] = basis;
        }
    }
    let mut final_round_key = [0u8; 16];
    for index in 0..16 {
        let position = 160 + index;
        let encoded = decoded[position]
            ^ decoded[176 + position % 32]
            ^ STORE_WORD_MASK[index % 4]
            ^ ADI_ENCODED_KEY_OFFSETS[index];
        let intermediate = apply_linear(&bases[index % 4], encoded);
        final_round_key[index ^ 3] =
            apply_linear(&STORE_KEY_OUTPUT_MAPS[8 * (index % 4)..8 * (index % 4) + 8], intermediate)
                ^ ADI_DECODED_KEY_OFFSETS[index];
    }
    Ok(recover_aes128_key(&final_round_key))
}

/// Expand a 32-byte ADI digest into the 64-byte arithmetic expansion.
pub fn expand_arithmetic_digest(digest: &[u8; 32]) -> [u8; 64] {
    let mut output = [0u8; 64];
    for index in 0..64 {
        let left = (5 * index + 7) % 32;
        let right = (5 * index * index + 9) % 32;
        output[index] = digest[left] ^ digest[right].wrapping_add(42);
    }
    output
}

/// Build the 55-byte Store counter message.
pub fn store_counter_message(seed: &[u8; 32], counter: u32) -> [u8; 55] {
    let mut message = [0u8; 55];
    for (index, modulus) in COUNTER_MODULI.iter().enumerate() {
        let remainder = counter % modulus;
        message[index * 2] = (remainder >> 8) as u8;
        message[index * 2 + 1] = remainder as u8;
    }
    let mut rolling = 0x6b53_2d89u32;
    for index in 0..seed.len() * 3 {
        let destination = (index + 7) % 55;
        let mixed =
            ((rolling ^ 0x1a) as u8).wrapping_add(seed[(index * 2 + 1) % seed.len()]);
        message[destination] ^= mixed;
        rolling ^= (message[destination] as u32).wrapping_mul(0x5d80_9044);
    }
    message
}

/// Compute the OTP MAC from three 32-byte digests and the device key.
pub fn compute_otp_mac(hashes: &[[u8; 32]; 3], device_key: &[u8; 16]) -> [u8; 16] {
    let schedule = expand_aes128_key(device_key);
    let mut state = [0u8; 16];
    for digest in hashes {
        for offset in (0..32).step_by(16) {
            for index in 0..16 {
                state[index] ^= digest[offset + index];
            }
            state = crate::store_crypto::aes_encrypt_block(&state, &schedule);
        }
    }
    state
}

/// The Android Store arithmetic hash (a custom SHA-like compression function).
pub fn arithmetic_hash(message: &[u8]) -> [u8; 32] {
    let mut state = ADI_ARITH_HASH_INITIAL;
    let complete = message.len() - message.len() % 64;
    for chunk in message[..complete].chunks_exact(64) {
        state = arithmetic_hash_compress(state, chunk.try_into().expect("64-byte block"));
    }
    let mut tail = [0u8; 128];
    let remaining = message.len() - complete;
    tail[..remaining].copy_from_slice(&message[complete..]);
    tail[remaining] = 0x80;
    let padded = if remaining < 56 { 64 } else { 128 };
    tail[padded - 8..padded]
        .copy_from_slice(&((message.len() as u64).wrapping_mul(8)).to_be_bytes());
    for chunk in tail[..padded].chunks_exact(64) {
        state = arithmetic_hash_compress(state, chunk.try_into().expect("64-byte block"));
    }
    let mut output = [0u8; 32];
    for (index, word) in state.iter().enumerate() {
        output[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    output
}

fn arithmetic_hash_compress(initial: [u32; 8], block: &[u8; 64]) -> [u32; 8] {
    let mut words = [0u32; 64];
    for index in 0..16 {
        words[index] = u32::from_be_bytes([
            block[index * 4],
            block[index * 4 + 1],
            block[index * 4 + 2],
            block[index * 4 + 3],
        ]);
    }
    for index in 16..64 {
        let fifteen = words[index - 15];
        let two = words[index - 2];
        let first = fifteen.rotate_right(7)
            .wrapping_add(fifteen.rotate_right(18))
            .wrapping_sub(fifteen >> 3);
        let second = two
            .rotate_right(17)
            .wrapping_sub(two.rotate_right(19))
            .wrapping_sub(two >> 10);
        words[index] = words[index - 7]
            .wrapping_sub(words[index - 16])
            .wrapping_add(first ^ second);
    }
    let mut state = initial;
    for index in 0..64 {
        let [a, b, c, d, e, f, g, h] = state;
        let first = h
            .wrapping_add(e.rotate_right(25))
            .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11))
            .wrapping_add(g.wrapping_mul(2))
            .wrapping_add(e)
            .wrapping_add(f ^ e)
            .wrapping_add(words[index])
            .wrapping_add(ADI_ARITH_HASH_ROUND_CONSTS[index]);
        let second = c
            .wrapping_sub(a)
            .wrapping_sub(a ^ c)
            .wrapping_add(b.wrapping_mul(2))
            .wrapping_add(a.rotate_right(2))
            .wrapping_sub(a.rotate_right(13))
            .wrapping_sub(a.rotate_right(22));
        state = [
            first.wrapping_add(second),
            a,
            b,
            c,
            d.wrapping_add(first),
            e,
            f,
            g,
        ];
    }
    [
        state[0].wrapping_sub(initial[0]),
        state[1].wrapping_sub(initial[1]),
        state[2].wrapping_sub(initial[2]),
        state[3].wrapping_add(initial[3]),
        state[4].wrapping_sub(initial[4]),
        state[5].wrapping_add(initial[5]),
        state[6] ^ initial[6],
        state[7] ^ initial[7],
    ]
}

/// Decode the 384-byte Android GrandSlam secondary block into its AES-128 key.
pub fn decode_android_device_key(opaque: &[u8]) -> Result<[u8; 16], AdiError> {
    if opaque.len() != ANDROID_SECONDARY_LEN {
        return Err(AdiError::InvalidFormat(format!(
            "Android secondary must be {ANDROID_SECONDARY_LEN} bytes, got {}",
            opaque.len()
        )));
    }
    let mut key = [0u8; 16];
    let mut iv = [0u8; 16];
    let mut whitening = [0u8; 16];
    let mut maps = [[0u8; 8]; 4];
    key.copy_from_slice(&ANDROID_SECONDARY_CIPHER[0..16]);
    iv.copy_from_slice(&ANDROID_SECONDARY_CIPHER[16..32]);
    whitening.copy_from_slice(&ANDROID_SECONDARY_CIPHER[32..48]);
    for i in 0..4 {
        maps[i].copy_from_slice(&ANDROID_SECONDARY_CIPHER[48 + i * 8..48 + (i + 1) * 8]);
    }
    let mut previous = iv;
    let mut decoded = [0u8; ANDROID_SECONDARY_LEN];
    for offset in (0..ANDROID_SECONDARY_LEN).step_by(16) {
        let block: [u8; 16] = opaque[offset..offset + 16].try_into().expect("16-byte block");
        let plain = aes128_decrypt(&key, &block);
        for index in 0..16 {
            let value = plain[index] ^ previous[index] ^ whitening[index];
            decoded[offset + index] = apply_linear(&maps[index % 4], value);
        }
        previous = block;
    }
    // Mix the decoded 384-byte state.
    let mut mixed = [0u8; ANDROID_SECONDARY_LEN];
    for index in 0..ANDROID_SECONDARY_LEN {
        mixed[index] = decoded[index] ^ 0x46;
    }
    let mut feedback = mixed[378]
        .wrapping_add(mixed[286])
        .wrapping_add(mixed[106])
        .wrapping_add(mixed[93]);
    mixed[74] = mixed[74].wrapping_sub(feedback);
    for &destination in &ANDROID_MIXING_POSITIONS {
        let value = &mut mixed[destination];
        match feedback & 3 {
            0 => *value = value.wrapping_add(feedback),
            1 => *value = value.wrapping_sub(feedback),
            2 => *value ^= feedback,
            _ => {}
        }
        feedback = (*value ^ feedback).wrapping_add(0x1b);
    }
    for byte in mixed.iter_mut() {
        *byte ^= 0x46;
    }
    let mut round_key = ANDROID_KEY_OFFSETS;
    for index in 0..16 {
        let sources = ANDROID_KEY_SOURCES[index];
        round_key[index] ^= mixed[sources[0]]
            ^ apply_linear(&ANDROID_KEY_MAP, mixed[sources[1]] ^ mixed[sources[2]]);
    }
    Ok(recover_aes128_key(&round_key))
}

/// Android GrandSlam custom hash.
pub fn android_hash(message: &[u8]) -> [u8; 32] {
    let mut state = ANDROID_HASH_INITIAL;
    let complete = message.len() - message.len() % 64;
    for chunk in message[..complete].chunks_exact(64) {
        state = android_hash_compress(state, chunk.try_into().expect("64-byte block"));
    }
    let mut tail = [0u8; 128];
    let remaining = message.len() - complete;
    tail[..remaining].copy_from_slice(&message[complete..]);
    tail[remaining] = 0x80;
    let padded = if remaining < 56 { 64 } else { 128 };
    tail[padded - 8..padded]
        .copy_from_slice(&((message.len() as u64).wrapping_mul(8)).to_be_bytes());
    for chunk in tail[..padded].chunks_exact(64) {
        state = android_hash_compress(state, chunk.try_into().expect("64-byte block"));
    }
    let mut output = [0u8; 32];
    for (index, word) in state.iter().enumerate() {
        output[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    output
}

fn android_hash_compress(initial: [u32; 8], block: &[u8; 64]) -> [u32; 8] {
    let mut words = [0u32; 64];
    for index in 0..16 {
        words[index] = u32::from_be_bytes([
            block[index * 4],
            block[index * 4 + 1],
            block[index * 4 + 2],
            block[index * 4 + 3],
        ]);
    }
    for index in 16..64 {
        let oldest = words[index - 16];
        let fifteen = words[index - 15];
        let seven = words[index - 7];
        let two = words[index - 2];
        let first = (fifteen.rotate_right(7) ^ fifteen.rotate_right(18))
            .wrapping_add(fifteen >> 3);
        let second = two
            .rotate_right(17)
            .wrapping_sub(two.rotate_right(19))
            ^ (two >> 10);
        words[index] = (first ^ seven ^ second).wrapping_sub(oldest);
    }
    let mut state = initial;
    for index in 0..64 {
        let [a, b, c, d, e, f, g, h] = state;
        let sigma_e = e
            .rotate_right(25)
            .wrapping_sub(e.rotate_right(6))
            .wrapping_sub(e.rotate_right(11));
        let mixed_efg = (e.wrapping_add(g)) ^ (e.wrapping_add(f)) ^ g;
        let first = h
            .wrapping_add(sigma_e)
            .wrapping_add(mixed_efg)
            .wrapping_add(words[index])
            .wrapping_add(ANDROID_HASH_ROUND_CONSTS[index]);
        let sigma_a = (a.rotate_right(2).wrapping_sub(a.rotate_right(13))) ^ a.rotate_right(22);
        let mixed_abc = (b ^ c).wrapping_add((a ^ b) ^ a.wrapping_add(c));
        let second = sigma_a ^ mixed_abc;
        state = [
            first.wrapping_add(second),
            a,
            b,
            c,
            d.wrapping_add(first),
            e,
            f,
            g,
        ];
    }
    [
        state[0].wrapping_sub(initial[0]),
        state[1].wrapping_add(initial[1]),
        state[2].wrapping_add(initial[2]),
        state[3].wrapping_add(initial[3]),
        state[4] ^ initial[4],
        state[5].wrapping_sub(initial[5]),
        state[6].wrapping_add(initial[6]),
        state[7] ^ initial[7],
    ]
}

/// Compute the Android GrandSlam OTP payload (16 bytes).
pub fn generate_android_otp(
    seed: &[u8; 32],
    counter: u32,
    device_key: &[u8; 16],
) -> [u8; 16] {
    let seed_hash = android_hash(seed);
    let expanded = expand_arithmetic_digest(&seed_hash);
    let counter_message = store_counter_message(seed, counter);
    let hashes = [
        seed_hash,
        android_hash(&expanded),
        android_hash(&counter_message),
    ];
    compute_otp_mac(&hashes, device_key)
}

/// Compute the Android Store OTP payload (16 bytes).
pub fn generate_store_otp(seed: &[u8; 32], counter: u32, device_key: &[u8; 16]) -> [u8; 16] {
    let seed_hash = arithmetic_hash(seed);
    let expanded = expand_arithmetic_digest(&seed_hash);
    let counter_message = store_counter_message(seed, counter);
    let hashes = [
        seed_hash,
        arithmetic_hash(&expanded),
        arithmetic_hash(&counter_message),
    ];
    compute_otp_mac(&hashes, device_key)
}

/// 30-second OTP counter for a Unix timestamp.
pub fn time_counter(unix_seconds: i64) -> Result<u32, AdiError> {
    if unix_seconds < 0 || (unix_seconds as u64 / 30) > u32::MAX as u64 {
        return Err(AdiError::InvalidFormat(
            "timestamp outside the OTP counter range".into(),
        ));
    }
    Ok((unix_seconds / 30) as u32)
}

/// A provisioned Store profile ready to mint `X-Apple-AMD*` headers.
#[derive(Clone)]
pub struct StoreProfile {
    pub state: StateBody,
    pub storefront: String,
    pub store_guid: String,
    pub device_id: String,
    pub android_id: String,
    pub user_agent: String,
}

/// A provisioned Android GrandSlam profile ready to mint `X-Apple-I-MD*` headers.
#[derive(Clone)]
pub struct AndroidProfile {
    pub state: StateBody,
    pub android_id: String,
    pub device_id: String,
    pub user_agent: String,
    pub client_info: String,
    pub local_user_hash: String,
    pub routing_info: String,
}

/// The two Anisette token headers plus MID, in raw and encoded form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenHeaders {
    /// Base64 of the 60-byte machine ID.
    pub mid_b64: String,
    /// Base64 of the envelope (version 4 or 5) carrying the OTP.
    pub otp_b64: String,
    pub mid_raw: [u8; PROFILE_DATA_LEN],
    /// Envelope length: 24 for Store, 28 for Android GrandSlam.
    pub envelope_len: usize,
}

impl StoreProfile {
    /// Compute the Store device key from the secondary block.
    pub fn device_key(&self) -> Result<[u8; 16], AdiError> {
        self.state.validate()?;
        let decoded = decode_store_secondary(&self.state.secondary)?;
        decode_store_device_key(&decoded)
    }

    /// Mint `X-Apple-AMD-M` (MID) and `X-Apple-AMD` (OTP envelope, version 4).
    pub fn headers(&self, unix_seconds: i64) -> Result<TokenHeaders, AdiError> {
        let seed = self.state.seed()?;
        let counter = time_counter(unix_seconds)?;
        let device_key = self.device_key()?;
        let payload = generate_store_otp(&seed, counter, &device_key);
        let mut envelope = [0u8; 24];
        envelope[3] = 4;
        envelope[7] = 16;
        envelope[8..24].copy_from_slice(&payload);
        let mut raw = Vec::with_capacity(24);
        raw.extend_from_slice(&envelope);
        Ok(TokenHeaders {
            mid_b64: base64_encode(&self.state.profile_data),
            otp_b64: base64_encode(&raw),
            mid_raw: self.state.profile_data,
            envelope_len: 24,
        })
    }
}

impl AndroidProfile {
    /// Compute the Android GrandSlam device key from the secondary block.
    pub fn device_key(&self) -> Result<[u8; 16], AdiError> {
        self.state.validate()?;
        decode_android_device_key(&self.state.secondary)
    }

    /// Mint `X-Apple-I-MD-M` (MID) and `X-Apple-I-MD` (OTP envelope, version 5,
    /// Android platform trailer = 4).
    pub fn headers(&self, unix_seconds: i64) -> Result<TokenHeaders, AdiError> {
        let seed = self.state.seed()?;
        let counter = time_counter(unix_seconds)?;
        let device_key = self.device_key()?;
        let payload = generate_android_otp(&seed, counter, &device_key);
        let mut envelope = [0u8; 28];
        envelope[3] = 5;
        envelope[7] = 16;
        envelope[8..24].copy_from_slice(&payload);
        envelope[27] = 4;
        Ok(TokenHeaders {
            mid_b64: base64_encode(&self.state.profile_data),
            otp_b64: base64_encode(&envelope),
            mid_raw: self.state.profile_data,
            envelope_len: 28,
        })
    }
}

/// Standard base64 (no line wrapping).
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

/// Standard base64 decode (whitespace tolerated).
pub fn base64_decode(input: &str) -> Result<Vec<u8>, AdiError> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut rev = [255u8; 256];
    for (i, c) in TABLE.iter().enumerate() {
        rev[*c as usize] = i as u8;
    }
    let mut acc = 0u32;
    let mut bits = 0u32;
    let mut out = Vec::new();
    for byte in input.bytes() {
        if byte.is_ascii_whitespace() || byte == b'=' {
            continue;
        }
        let value = rev[byte as usize];
        if value == 255 {
            return Err(AdiError::InvalidFormat("invalid base64 data".into()));
        }
        acc = (acc << 6) | value as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Ok(out)
}

/// Errors of the pure-Rust ADI/SAP/Store lane.
#[derive(Debug)]
pub enum AdiError {
    InvalidFormat(String),
    Crypto(String),
    Rejected(String),
}

impl core::fmt::Display for AdiError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            AdiError::InvalidFormat(message) => write!(f, "invalid ADI data: {message}"),
            AdiError::Crypto(message) => write!(f, "ADI crypto error: {message}"),
            AdiError::Rejected(message) => write!(f, "ADI request rejected: {message}"),
        }
    }
}

impl std::error::Error for AdiError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn from_hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn store_hash_and_otp_vectors() {
        let seed_vec = from_hex(
            "101316191c1f2225282b2e3134373a3d404346494c4f5255585b5e6164676a6d",
        );
        let seed: [u8; 32] = seed_vec.try_into().unwrap();
        let dk_vec = from_hex("a0a5aaafb4b9bec3c8cdd2d7dce1e6eb");
        let dk: [u8; 16] = dk_vec.try_into().unwrap();
        let counter = 58123456u32;
        let msg56: Vec<u8> = (0..56).map(|i| 1u8.wrapping_add((i as u8).wrapping_mul(7))).collect();
        let msg64: Vec<u8> = (0..64).map(|i| 2u8.wrapping_add((i as u8).wrapping_mul(0x0b))).collect();
        assert_eq!(
            to_hex(&arithmetic_hash(&seed)),
            "2aa746edbee390a8543afe5a49f8e6919373c19abecaab83150c1e3ec5398fc6"
        );
        assert_eq!(
            to_hex(&arithmetic_hash(&msg56)),
            "b8f8e82aef4973994274e0db580c3e9a645d27b76a807e84982a50f65a00cce3"
        );
        assert_eq!(
            to_hex(&arithmetic_hash(&msg64)),
            "0195e5ed57a6acece41b6d241547d93453715237d3b373bdaecd67b6e6a20568"
        );
        assert_eq!(
            to_hex(&generate_store_otp(&seed, counter, &dk)),
            "06d0ea6c539a983abae5fe6d490ff293"
        );
        assert_eq!(
            to_hex(&expand_arithmetic_digest(&arithmetic_hash(&seed))),
            "cc59107e08908047f5076f35db819bd1e7d5c4456c29a9a7a207595cacc05a56\
             cc59107e08908047f5076f35db819bd1e7d5c4456c29a9a7a207595cacc05a56"
        );
        assert_eq!(
            to_hex(&store_counter_message(&seed, counter)),
            "42f40e58daec66f6ea56d2b65ab652564a1652f6da76d236ea56d2b65ab65256\
             4a1652f6da76d236ea56d2b65ab65256946a886e8c8200"
        );
    }

    #[test]
    fn store_secondary_decoding_vectors() {
        let secondary: Vec<u8> = (0..272).map(|i| (i * 17 + 5) as u8).collect();
        let decoded = decode_store_secondary(&secondary).unwrap();
        let key = decode_store_device_key(&decoded).unwrap();
        assert_eq!(to_hex(&key), "3cdab46dab6a5f837f851ea5ea2ef4c3");

        let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
        let dk: [u8; 16] = std::array::from_fn(|i| (16 + i) as u8);
        assert_eq!(
            to_hex(&arithmetic_hash(&seed)),
            "d9a9fc1a9856ce095dc0bd918967db7ea5d2d8628a22b63d84f434db37c0ab69"
        );
        assert_eq!(
            to_hex(&generate_store_otp(&seed, 56666666, &dk)),
            "a5c371a19e8bacbf69fe0b7699fa8b41"
        );
    }

    #[test]
    fn android_hash_and_otp_vectors() {
        let seed_vec = from_hex(
            "101316191c1f2225282b2e3134373a3d404346494c4f5255585b5e6164676a6d",
        );
        let seed: [u8; 32] = seed_vec.try_into().unwrap();
        let dk_vec = from_hex("a0a5aaafb4b9bec3c8cdd2d7dce1e6eb");
        let dk: [u8; 16] = dk_vec.try_into().unwrap();
        assert_eq!(
            to_hex(&android_hash(&[])),
            "7f687a5423b2726f8c71a5ca6526a811dcf58b70a8f0c87b21ac983c51cddf13"
        );
        assert_eq!(
            to_hex(&android_hash(&seed)),
            "1cc71e58d36d2b5d1ce43700c5e7415c80cfbd386fc471718c71848a9ee36c5f"
        );
        assert_eq!(
            to_hex(&generate_android_otp(&seed, 58123456, &dk)),
            "03a391c4b08c8abfd959d057ef95e1c0"
        );
        let secondary: Vec<u8> = (0..384).map(|i| (0x33u8).wrapping_add((i as u8).wrapping_mul(0x17))).collect();
        let key = decode_android_device_key(&secondary).unwrap();
        assert_eq!(to_hex(&key), "e32031b11bebd23803c08d45ae7a6087");
    }

    #[test]
    fn store_state_seed_and_headers_from_reference() {
        // Reference Store state after Finish (see amcore-hiro-go tests).
        let mut state = StateBody {
            profile: PROFILE_STORE,
            profile_data: from_hex(
                "c5200925a754ce4f7efd2ed1d20d1af0a020d9d8d0d5dadfe4e9eef3f8fd02070c11161b20252a2f34393e43484d52575c61666b70757a7f84898e93",
            )
            .try_into()
            .unwrap(),
            secondary: vec![0u8; 272],
            encrypted_seed: from_hex(
                "f58bdb1dab9aecd327e9ada54111ca77323a3d8a2ce0254e891cf5e0c1a215d7",
            )
            .try_into()
            .unwrap(),
            extra_data: [0u8; 8],
            option: None,
        };
        // Use the seed/device-key pair directly to pin the header envelope.
        let seed = state.seed().unwrap();
        assert_eq!(to_hex(&seed), "d580bc475fa1bb8e8eca86945b22d5ef9607d1f17d64c9788bccc2612f38a72b");
        let dk = from_hex("a1d9fe8fa1e80a73cc8a4069f30d0d15");
        let dk: [u8; 16] = dk.try_into().unwrap();
        let payload = generate_store_otp(&seed, 58123456, &dk);
        assert_eq!(to_hex(&payload), "e6b7c8e949a6c07a7c311b21bfad32c4");
        state.secondary = vec![0u8; 272];
        // Envelope formatting check.
        let mut envelope = vec![0u8; 24];
        envelope[3] = 4;
        envelope[7] = 16;
        envelope[8..].copy_from_slice(&payload);
        assert_eq!(base64_encode(&envelope), "AAAABAAAABDmt8jpSabAenwxGyG/rTLE");
    }
}
