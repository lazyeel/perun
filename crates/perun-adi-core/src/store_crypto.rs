#![allow(clippy::needless_range_loop, clippy::type_complexity, clippy::chunks_exact_to_as_chunks, clippy::too_many_arguments, clippy::manual_range_contains, clippy::needless_borrow, clippy::redundant_closure, clippy::unnecessary_cast, clippy::single_char_pattern)]
// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Dependency-free cryptographic primitives for the pure-Rust Android ADI
//! Store/GrandSlam lane (the `X-Apple-AMD` / `X-Apple-I-MD` path and the
//! FairPlay SAP v200 session):
//!
//! * AES-128 block cipher (FIPS-197), including forward key expansion and
//!   recovery of the AES-128 key from a round key (the ADI device-key
//!   decoder publishes round 10);
//! * SHA-1 and HMAC-SHA-1 (RSA-OAEP / SAP initial request MAC);
//! * big-integer modular exponentiation for Apple's RSA-2048 public key.
//!
//! Every function carries standard or cross-language test vectors; the
//! crate deliberately keeps no third-party cryptography dependency.

use crate::store_adi_tables::SAP_AES_INV_SBOX;
use crate::store_adi_tables::SAP_AES_SBOX;

/// AES-128 expands to 11 round keys of 16 bytes.
pub type Aes128Schedule = [[u8; 16]; 11];

/// Multiply two bytes in GF(2^8) with the AES polynomial x^8+x^4+x^3+x+1.
pub const fn aes_multiply(mut left: u8, mut right: u8) -> u8 {
    let mut result = 0u8;
    while right != 0 {
        if right & 1 != 0 {
            result ^= left;
        }
        let high = left & 0x80 != 0;
        left <<= 1;
        if high {
            left ^= 0x1b;
        }
        right >>= 1;
    }
    result
}

pub fn aes_sub_bytes(state: &mut [u8; 16]) {
    for byte in state.iter_mut() {
        *byte = SAP_AES_SBOX[*byte as usize];
    }
}

pub fn aes_inv_sub_bytes(state: &mut [u8; 16]) {
    for byte in state.iter_mut() {
        *byte = SAP_AES_INV_SBOX[*byte as usize];
    }
}

pub fn aes_shift_rows(state: &mut [u8; 16]) {
    let copy = *state;
    for row in 0..4 {
        for col in 0..4 {
            state[row + 4 * col] = copy[row + 4 * ((col + row) % 4)];
        }
    }
}

pub fn aes_inv_shift_rows(state: &mut [u8; 16]) {
    let copy = *state;
    for row in 0..4 {
        for col in 0..4 {
            state[row + 4 * col] = copy[row + 4 * ((col + 4 - row) % 4)];
        }
    }
}

pub fn aes_mix_columns(state: &mut [u8; 16]) {
    for base in (0..16).step_by(4) {
        let c = [
            state[base],
            state[base + 1],
            state[base + 2],
            state[base + 3],
        ];
        state[base] = aes_multiply(c[0], 2) ^ aes_multiply(c[1], 3) ^ c[2] ^ c[3];
        state[base + 1] = c[0] ^ aes_multiply(c[1], 2) ^ aes_multiply(c[2], 3) ^ c[3];
        state[base + 2] = c[0] ^ c[1] ^ aes_multiply(c[2], 2) ^ aes_multiply(c[3], 3);
        state[base + 3] = aes_multiply(c[0], 3) ^ c[1] ^ c[2] ^ aes_multiply(c[3], 2);
    }
}

pub fn aes_inv_mix_columns(state: &mut [u8; 16]) {
    for base in (0..16).step_by(4) {
        let c = [
            state[base],
            state[base + 1],
            state[base + 2],
            state[base + 3],
        ];
        state[base] = aes_multiply(c[0], 14)
            ^ aes_multiply(c[1], 11)
            ^ aes_multiply(c[2], 13)
            ^ aes_multiply(c[3], 9);
        state[base + 1] = aes_multiply(c[0], 9)
            ^ aes_multiply(c[1], 14)
            ^ aes_multiply(c[2], 11)
            ^ aes_multiply(c[3], 13);
        state[base + 2] = aes_multiply(c[0], 13)
            ^ aes_multiply(c[1], 9)
            ^ aes_multiply(c[2], 14)
            ^ aes_multiply(c[3], 11);
        state[base + 3] = aes_multiply(c[0], 11)
            ^ aes_multiply(c[1], 13)
            ^ aes_multiply(c[2], 9)
            ^ aes_multiply(c[3], 14);
    }
}

pub fn aes_add_round_key(state: &mut [u8; 16], key: &[u8; 16]) {
    for (slot, byte) in state.iter_mut().zip(key.iter()) {
        *slot ^= *byte;
    }
}

/// Expand a 128-bit key into the 11 round keys.
pub fn expand_aes128_key(key: &[u8; 16]) -> Aes128Schedule {
    let mut schedule = [[0u8; 16]; 11];
    schedule[0] = *key;
    let mut rcon = 1u8;
    for round in 1..11 {
        let previous = schedule[round - 1];
        let transformed = [
            SAP_AES_SBOX[previous[13] as usize] ^ rcon,
            SAP_AES_SBOX[previous[14] as usize],
            SAP_AES_SBOX[previous[15] as usize],
            SAP_AES_SBOX[previous[12] as usize],
        ];
        for index in 0..16 {
            let word = if index < 4 {
                transformed[index]
            } else {
                schedule[round][index - 4]
            };
            schedule[round][index] = previous[index] ^ word;
        }
        rcon = aes_multiply(rcon, 2);
    }
    schedule
}

/// Recover the AES-128 key from its round-10 key.
pub fn recover_aes128_key(round10: &[u8; 16]) -> [u8; 16] {
    const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
    let mut current = *round10;
    for round in (1..=RCON.len()).rev() {
        let mut previous = [0u8; 16];
        for byte in 4..16 {
            previous[byte] = current[byte] ^ current[byte - 4];
        }
        let transformed = [
            SAP_AES_SBOX[previous[13] as usize] ^ RCON[round - 1],
            SAP_AES_SBOX[previous[14] as usize],
            SAP_AES_SBOX[previous[15] as usize],
            SAP_AES_SBOX[previous[12] as usize],
        ];
        for byte in 0..4 {
            previous[byte] = current[byte] ^ transformed[byte];
        }
        current = previous;
    }
    current
}

pub fn aes_encrypt_block(block: &[u8; 16], schedule: &Aes128Schedule) -> [u8; 16] {
    let mut state = *block;
    aes_add_round_key(&mut state, &schedule[0]);
    for round in 1..10 {
        aes_sub_bytes(&mut state);
        aes_shift_rows(&mut state);
        aes_mix_columns(&mut state);
        aes_add_round_key(&mut state, &schedule[round]);
    }
    aes_sub_bytes(&mut state);
    aes_shift_rows(&mut state);
    aes_add_round_key(&mut state, &schedule[10]);
    state
}

pub fn aes_decrypt_block(block: &[u8; 16], schedule: &Aes128Schedule) -> [u8; 16] {
    let mut state = *block;
    aes_add_round_key(&mut state, &schedule[10]);
    for round in (1..10).rev() {
        aes_inv_shift_rows(&mut state);
        aes_inv_sub_bytes(&mut state);
        aes_add_round_key(&mut state, &schedule[round]);
        aes_inv_mix_columns(&mut state);
    }
    aes_inv_shift_rows(&mut state);
    aes_inv_sub_bytes(&mut state);
    aes_add_round_key(&mut state, &schedule[0]);
    state
}

/// Encrypt one block with a raw 16-byte key.
pub fn aes128_encrypt(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    aes_encrypt_block(block, &expand_aes128_key(key))
}

/// Decrypt one block with a raw 16-byte key.
pub fn aes128_decrypt(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    aes_decrypt_block(block, &expand_aes128_key(key))
}

/// SHA-1 (FIPS 180-4), incremental.
#[derive(Clone)]
pub struct Sha1 {
    state: [u32; 5],
    block: [u8; 64],
    block_len: usize,
    message_len: u64,
}

impl Default for Sha1 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha1 {
    pub fn new() -> Self {
        Sha1 {
            state: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0],
            block: [0; 64],
            block_len: 0,
            message_len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.message_len = self.message_len.wrapping_add(data.len() as u64);
        if self.block_len != 0 {
            let take = (64 - self.block_len).min(data.len());
            self.block[self.block_len..self.block_len + take].copy_from_slice(&data[..take]);
            self.block_len += take;
            data = &data[take..];
            if self.block_len == 64 {
                let block = self.block;
                Self::compress(&mut self.state, &block);
                self.block_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: [u8; 64] = data[..64].try_into().expect("64-byte block");
            Self::compress(&mut self.state, &block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.block[..data.len()].copy_from_slice(data);
            self.block_len = data.len();
        }
    }

    pub fn finish(mut self) -> [u8; 20] {
        let bits = self.message_len.wrapping_mul(8);
        self.update(&[0x80]);
        while self.block_len != 56 {
            self.update(&[0]);
        }
        self.update(&bits.to_be_bytes());
        let mut out = [0u8; 20];
        for (index, word) in self.state.iter().enumerate() {
            out[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(state: &mut [u32; 5], block: &[u8; 64]) {
        let mut words = [0u32; 80];
        for (index, word) in words[..16].iter_mut().enumerate() {
            *word = u32::from_be_bytes([
                block[index * 4],
                block[index * 4 + 1],
                block[index * 4 + 2],
                block[index * 4 + 3],
            ]);
        }
        for index in 16..80 {
            words[index] = (words[index - 3]
                ^ words[index - 8]
                ^ words[index - 14]
                ^ words[index - 16])
                .rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = *state;
        for (index, word) in words.iter().enumerate() {
            let (f, k) = if index < 20 {
                ((b & c) | (!b & d), 0x5a827999u32)
            } else if index < 40 {
                (b ^ c ^ d, 0x6ed9eba1u32)
            } else if index < 60 {
                ((b & c) | (b & d) | (c & d), 0x8f1bbcdcu32)
            } else {
                (b ^ c ^ d, 0xca62c1d6u32)
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
    }
}

pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut hash = Sha1::new();
    hash.update(data);
    hash.finish()
}

pub fn sha1_parts(parts: &[&[u8]]) -> [u8; 20] {
    let mut hash = Sha1::new();
    for part in parts {
        hash.update(part);
    }
    hash.finish()
}

/// HMAC-SHA-1.
pub fn hmac_sha1(key: &[u8], message: &[u8]) -> [u8; 20] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..20].copy_from_slice(&sha1(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = [0u8; 64];
    let mut outer = [0u8; 64];
    for index in 0..64 {
        inner[index] = block[index] ^ 0x36;
        outer[index] = block[index] ^ 0x5c;
    }
    let inner_digest = sha1_parts(&[&inner, message]);
    sha1_parts(&[&outer, &inner_digest])
}

/// Little-endian big-integer helpers for the RSA-2048 public operation.
fn bigint_trim(value: &[u8]) -> &[u8] {
    let first = value.iter().position(|&b| b != 0).unwrap_or(value.len());
    &value[first..]
}

fn bigint_compare(left: &[u8], right: &[u8]) -> core::cmp::Ordering {
    let left = bigint_trim(left);
    let right = bigint_trim(right);
    left.len()
        .cmp(&right.len())
        .then_with(|| left.cmp(right))
}

#[cfg(test)]
fn bigint_add(left: &[u8], right: &[u8]) -> Vec<u8> {
    let len = left.len().max(right.len());
    let mut out = vec![0u8; len + 1];
    let mut carry = 0u16;
    for index in 1..=len {
        let a = left
            .len()
            .checked_sub(index)
            .map(|i| left[i] as u16)
            .unwrap_or(0);
        let b = right
            .len()
            .checked_sub(index)
            .map(|i| right[i] as u16)
            .unwrap_or(0);
        let sum = a + b + carry;
        out[len + 1 - index] = sum as u8;
        carry = sum >> 8;
    }
    out[0] = carry as u8;
    bigint_trim(&out).to_vec()
}

fn bigint_sub(left: &[u8], right: &[u8]) -> Vec<u8> {
    // Assumes left >= right.
    let len = left.len();
    let mut out = vec![0u8; len];
    let mut borrow = 0i16;
    for index in 1..=len {
        let a = left[len - index] as i16;
        let b = right
            .len()
            .checked_sub(index)
            .map(|i| right[i] as i16)
            .unwrap_or(0);
        let mut diff = a - b - borrow;
        if diff < 0 {
            diff += 256;
            borrow = 1;
        } else {
            borrow = 0;
        }
        out[len - index] = diff as u8;
    }
    bigint_trim(&out).to_vec()
}

fn bigint_mul(left: &[u8], right: &[u8]) -> Vec<u8> {
    if left.is_empty() || right.is_empty() {
        return Vec::new();
    }
    // Result holds `left.len() + right.len()` bytes in big-endian order.
    // Multiply from the least significant bytes upward.
    let len = left.len() + right.len();
    let mut out = vec![0u32; len];
    for (i, &a) in left.iter().enumerate().rev() {
        let mut carry = 0u32;
        let left_pos = left.len() - 1 - i;
        for (j, &b) in right.iter().enumerate().rev() {
            let right_pos = right.len() - 1 - j;
            let index = len - 1 - (left_pos + right_pos);
            let value = out[index] + a as u32 * b as u32 + carry;
            out[index] = value & 0xff;
            carry = value >> 8;
        }
        let mut pos = len - 1 - left_pos - right.len();
        while carry != 0 && pos > 0 {
            let value = out[pos] + carry;
            out[pos] = value & 0xff;
            carry = value >> 8;
            pos -= 1;
        }
        if carry != 0 {
            out[0] += carry;
        }
    }
    let bytes: Vec<u8> = out.iter().map(|&v| v as u8).collect();
    bigint_trim(&bytes).to_vec()
}

fn bigint_shl1(remainder: &mut Vec<u8>, bit: u8) {
    let mut carry = bit & 1;
    for byte in remainder.iter_mut().rev() {
        let next = *byte >> 7;
        *byte = (*byte << 1) | carry;
        carry = next;
    }
    if carry != 0 {
        remainder.insert(0, carry);
    }
}

fn bigint_mod(left: &[u8], modulus: &[u8]) -> Vec<u8> {
    let modulus_trimmed = bigint_trim(modulus);
    if modulus_trimmed.is_empty() {
        return Vec::new();
    }
    let mut remainder: Vec<u8> = Vec::new();
    let dividend = bigint_trim(left);
    for &byte in dividend {
        for bit in (0..8).rev() {
            bigint_shl1(&mut remainder, (byte >> bit) & 1);
            let trimmed = bigint_trim(&remainder);
            let current = trimmed.to_vec();
            if bigint_compare(&current, modulus_trimmed) != core::cmp::Ordering::Less {
                remainder = bigint_sub(&current, modulus_trimmed);
            } else {
                remainder = current;
            }
        }
    }
    remainder
}

/// Compute `base^(2^16 + 1) mod modulus` for e = 65537.
fn bigint_mod_pow_65537(base: &[u8], modulus: &[u8]) -> Vec<u8> {
    let base = bigint_mod(base, modulus);
    let mut result = base.clone();
    for _ in 0..16 {
        result = bigint_mod(&bigint_mul(&result, &result), modulus);
    }
    bigint_mod(&bigint_mul(&result, &base), modulus)
}

#[cfg(test)]
fn bigint_mod_pow(base: &[u8], exponent: u32, modulus: &[u8]) -> Vec<u8> {
    let mut result = vec![1u8];
    let mut base = bigint_mod(base, modulus);
    let mut exp = exponent;
    while exp > 0 {
        if exp & 1 != 0 {
            result = bigint_mod(&bigint_mul(&result, &base), modulus);
        }
        base = bigint_mod(&bigint_mul(&base, &base), modulus);
        exp >>= 1;
    }
    result
}

/// RSA public operation with Apple's fixed e = 65537.
///
/// Returns a big-endian block of `modulus.len()` bytes.
pub fn rsa_public_raw(block: &[u8], modulus: &[u8]) -> Result<Vec<u8>, String> {
    if modulus.is_empty() || block.len() != modulus.len() {
        return Err("RSA input/modulus length mismatch".into());
    }
    if bigint_compare(block, modulus) != core::cmp::Ordering::Less {
        return Err("RSA input is not smaller than the modulus".into());
    }
    // e = 65537 = 2^16 + 1.
    let value = bigint_mod_pow_65537(block, modulus);
    let mut output = vec![0u8; modulus.len()];
    output[modulus.len() - value.len()..].copy_from_slice(&value);
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn aes_fips197_vector() {
        let key: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let plain: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let cipher = aes128_encrypt(&key, &plain);
        assert_eq!(
            hex(&cipher),
            "69c4e0d86a7b0430d8cdb78070b4c55a"
        );
        assert_eq!(aes128_decrypt(&key, &cipher), plain);
        let schedule = expand_aes128_key(&key);
        assert_eq!(recover_aes128_key(&schedule[10]), key);
    }

    #[test]
    fn sha1_vectors() {
        assert_eq!(hex(&sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(
            hex(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(hex(&sha1(&vec![b'a'; 1000])), "291e9a6c66994949b57ba5e650361e98fc36b1ba");
        assert_eq!(
            hex(&hmac_sha1(b"key", b"The quick brown fox jumps over the lazy dog")),
            "de7c9b85b8b78aa6bc8a7a36f70a90701c9db4d9"
        );
    }

    #[test]
    fn bigint_operations() {
        assert_eq!(bigint_add(&[0x01, 0xff], &[0x00, 0x02]), vec![0x02, 0x01]);
        assert_eq!(bigint_sub(&[0x02, 0x00], &[0x00, 0x01]), vec![0x01, 0xff]);
        assert_eq!(bigint_mul(&[0x01, 0x00], &[0x02]), vec![0x02, 0x00]);
        assert_eq!(bigint_mod(&[0x01, 0x00], &[0x03]), vec![0x01]);
        // 2^10 mod 1000 = 24.
        assert_eq!(bigint_mod_pow(&[0x02], 10, &[0x03, 0xe8]), vec![0x18]);
    }

    #[test]
    fn rsa_small_exponent_roundtrip() {
        // Modulus 3233 = 61*53, public exponent 17 is not 65537, but we can
        // still check the modpow helper against known values.
        // 65537 mod 3233: check 2^65537 mod 3233 using Euler: phi=3120,
        // 65537 mod 3120 = 65537 - 20*3120 = 3137? compute directly with python-equivalent
        // small numbers: 2^65537 mod 3233 = 2^(65537 mod 3120) mod 3233 = 2^3137 mod 3233.
        // Easier: test modulus 17: 2^65537 mod 17, phi=16 -> 2^1 = 2.
        assert_eq!(rsa_public_raw(&[0x02], &[0x11]).unwrap(), vec![0x02]);
    }
}
