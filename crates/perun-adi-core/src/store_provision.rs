// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust Android ADI provisioning (State/Store/Android GrandSlam).
//!
//! Implements the complete Android ADI provisioning handshake and state
//! derivation without any Apple binary:
//!
//! * the two hardware-state adjustment circuits that turn the 384-byte
//!   mixed hardware state into the hardware seed / mixer output;
//! * hardware digest derivation (20-byte SHA-1 over the hardware hash);
//! * Store provisioning session (`startMachineProvisioning` SPIM ->
//!   `amd-finish-provisioning` PTM/TK -> 272-byte Store secondary);
//! * Android GrandSlam provisioning session (SPIM -> CPIM -> PTM/TK ->
//!   384-byte Android secondary).
//!
//! Constants come from the live-verified tables in
//! [`crate::store_adi_tables`].

#![allow(clippy::all, unused_parens, dead_code, unused_variables, unused_assignments, non_snake_case)]

use perun_warm::sha256;
use crate::store_adi::{
    apply_linear, AdiError, StateBody, ANDROID_SECONDARY_LEN, PROFILE_GRANDSLAM, PROFILE_STORE,
};
use crate::store_adi_tables::{ADI_PARAM_END_DATA, ADI_PARAM_REQUEST_DATA};
use crate::store_crypto::{aes128_decrypt, aes128_encrypt, expand_aes128_key, sha1};

const PROV_STATE_SIZE: usize = 384;
const PROV_STORE_PKT_LEN: usize = 260;
const PROV_GSA_PKT_LEN: usize = 276;
const PROV_CHALLENGE_MIN: usize = 324;
const PROV_PTM_MARKER: u32 = 0xED92_81D8;
const PLATFORM_MAC: u32 = 1;
const PLATFORM_WINDOWS: u32 = 2;
const PLATFORM_ANDROID: u32 = 4;

#[inline]
fn byte_i(value: i64) -> i64 {
    value & 0xFF
}
#[inline]
fn u_i(value: i64) -> i64 {
    value & 0xFF
}
#[inline]
fn prov_cube(value: i64) -> i64 {
    let v = value & 0xFF;
    (v * v * v) & 0xFF
}
#[inline]
fn prov_maj(a: i64, b: i64, c: i64) -> i64 {
    let (a, b, c) = (a & 0xFF, b & 0xFF, c & 0xFF);
    ((a & b) | (c & (a | b))) & 0xFF
}
#[inline]
fn prov_mux(selector: i64, t: i64, f: i64) -> i64 {
    let (s, t, f) = (selector & 0xFF, t & 0xFF, f & 0xFF);
    ((s & t) | ((s ^ 0xFF) & f)) & 0xFF
}
#[inline]
fn prov_rotl8(value: i64, count: i64) -> i64 {
    let v = value & 0xFF;
    let c = count & 7;
    ((v << c) | (v >> ((8 - c) & 7))) & 0xFF
}
#[inline]
fn prov_shift_xor(value: i64, shift: i64) -> i64 {
    let v = value & 0xFF;
    let r = shift & 7;
    (((v << r) & 0xFF) ^ (v >> ((8 - r) & 7))) & 0xFF
}
#[inline]
fn prov_shift_xor_inv(value: i64, shift: i64) -> i64 {
    let v = value & 0xFF;
    let r = shift & 7;
    (((v << ((8 - r) & 7)) & 0xFF) ^ (v >> r)) & 0xFF
}

fn adjust_hardware_seed(state: &mut [i64; PROV_STATE_SIZE], output: &mut [i64], parameters: &[i64; 128]) {
    let initial = *state;
    let mut working = crate::store_adi_tables::ADI_PROV_SEED_WORKING_BASE.map(|v| v as i64);
    let mut local = [0i64; 64];
    let mut fixed = [0i64; 64];
    for index in 0..64usize {
        local[(index) as usize] = (parameters[(64+index) as usize] ^ 0x78) & 0xFF;
        fixed[(index) as usize] = (byte_i(parameters[(index) as usize] + 0xE9)) & 0xFF;
    }
    let _ = u_i;
    let table26 = u_i(fixed[(initial[90]&0x3F) as usize]);
    working[26] = (byte_i(((u_i(initial[75]) * table26) >> 1) & 0xFF)) & 0xFF;
    state[197] = (initial[69] + initial[197]) & 0xFF;
    working[40] = (initial[231] ^ 0xF3) & 0xFF;
    state[239] = (initial[239] + 0xE1) & 0xFF;
    let stateBits = (initial[153] & 0x1A) | (initial[194] & 0xE4);
    local[23] = (stateBits >> 1) & 0xFF;
    local[6] = (0x28) & 0xFF;
    let table5 = u_i(working[(initial[153]&0x3F) as usize]);
    working[5] = (byte_i((0x55 - (table5 & 0x18)) & 0xFF)) & 0xFF;
    local[5] = (byte_i(((u_i(fixed[(initial[17]&0x3F) as usize]) / 5) * 2) & 0xFF)) & 0xFF;
    let shiftedConstant = prov_shift_xor(0x77, u_i(initial[230]));
    working[11] = (byte_i(shiftedConstant & 0x10)) & 0xFF;
    let table22Shift = u_i(working[(initial[112]&0x3F) as usize]);
    state[64] = (working[(initial[103]&0x3F) as usize] + initial[64]) & 0xFF;
    state[11] = (initial[121] >> 1) & 0xFF;
    working[32] = (0xE5) & 0xFF;
    working[52] = (0xFE) & 0xFF;
    let table45 = u_i(working[(initial[59]&0x3F) as usize]);
    let shiftedLookup = ((((u_i(local[(initial[51]&0x3F) as usize]) & 0x90) | 0x2A) >> ((table22Shift & 2) | 1)) ^ ((table22Shift << 5) & 0x40));
    local[22] = (byte_i((shiftedLookup + 0x62) & 0xFF)) & 0xFF;
    working[45] = (byte_i((0x9B - ((table45 >> 1) & 0x1C)) & 0xFF)) & 0xFF;
    working[53] = (0x5E) & 0xFF;
    local[12] = (0x84) & 0xFF;
    let output8 = u_i(local[(initial[75]&0x3F) as usize]);
    let table2Left = u_i(fixed[(initial[198]&0x3F) as usize]);
    let table2Right = u_i(fixed[(initial[163]&0x3F) as usize]);
    working[2] = (byte_i(((((table2Left | table2Right) & 0xC8) | ((table2Left & table2Right) & 0x04) | (u_i(initial[65]) & 0x33)) + 0x7C) & 0xFF)) & 0xFF;
    state[81] = (byte_i(((u_i(state[239]) * 2) + 0xA4) & 0xFF)) & 0xFF;
    let differenceRight = u_i(working[(initial[83]&0x3F) as usize]);
    working[41] = (byte_i(((((u_i(state[64]) ^ 0xFF) * u_i(initial[151]^0x2D)) & 0xFF) ^ 0xA1) & 0xFF)) & 0xFF;
    let state192Shift = u_i(working[(initial[158]&0x3F) as usize]);
    state[192] = (initial[192] ^ byte_i(prov_shift_xor(0x50, state192Shift))) & 0xFF;
    let combinedLeft = u_i(working[(initial[191]&0x3F) as usize]);
    let combinedRight = u_i(fixed[(initial[175]&0x3F) as usize]);
    state[76] = (0x42) & 0xFF;
    working[49] = (0xC3) & 0xFF;
    state[131] = (byte_i((u_i(initial[131]) + (-((u_i(fixed[(initial[160]&0x3F) as usize]) / 3) & 0x76))) & 0xFF)) & 0xFF;
    let state10 = u_i(local[(initial[210]&0x3F) as usize]);
    state[10] = (byte_i((u_i(initial[10]) + ((state10 & 0xCA) + 6)) & 0xFF)) & 0xFF;
    let w22 = ((u_i(working[(initial[72]&0x3F) as usize]) & u_i(initial[139])) & 0xA7) ^ (u_i(initial[139]) & 0x85);
    working[22] = (byte_i((0xE6 - w22) & 0xFF)) & 0xFF;
    let lookupDifference = (((-u_i(local[(initial[130]&0x3F) as usize]) + differenceRight) & 0xFF) | 8);
    let lookupBias = (0xF3 - lookupDifference) & 0xFF;
    let l14 = 0xDA - (((u_i(fixed[(lookupBias&0x3F) as usize]) ^ 0x94) & (u_i(working[11]) ^ 0xFF)) ^ 0x94);
    local[14] = (byte_i((u_i(local[(initial[48]&0x3F) as usize]) + l14) & 0xFF)) & 0xFF;
    let combinedLookups = (((combinedLeft ^ 0x7D) & (combinedRight ^ 0x7D)) ^ 0x7D);
    let foldedBits = prov_rotl8(combinedLookups, 1);
    working[51] = (byte_i(foldedBits ^ 0xC1)) & 0xFF;
    let output9Shift = u_i(local[(initial[146]&0x3F) as usize]);
    let squareLookup = u_i(working[(initial[247]&0x3F) as usize]);
    working[32] = (byte_i(u_i(working[32]) ^ (((u_i(initial[203]) & 0xE1) + 0xDA) & 0xFF))) & 0xFF;
    let output21 = u_i(local[(initial[211]&0x3F) as usize]);
    let state77Left = u_i(fixed[(initial[180]&0x3F) as usize]);
    let state77Right = u_i(fixed[(initial[194]&0x3F) as usize]);
    let state77Bits = (u_i(initial[23]) | state77Left) & 0xB9;
    state[77] = (byte_i(prov_maj((u_i(initial[23])&state77Left)|state77Bits, (state77Right*3)&0xFF, 0x75))) & 0xFF;
    working[57] = (byte_i((lookupDifference + 0xBA) & 0xFF)) & 0xFF;
    local[53] = (initial[238]) & 0xFF;
    local[41] = (byte_i(prov_cube(u_i(fixed[(lookupBias&0x3F) as usize]) & 0x63))) & 0xFF;
    working[29] = (byte_i((0x9C - u_i(initial[207])) & 0xFF)) & 0xFF;
    local[49] = (byte_i(((u_i(initial[115]) & 0x75) ^ 0x9C) ^ (u_i(fixed[(initial[113]&0x3F) as usize]) & 0x8A))) & 0xFF;
    let table36Mask = u_i(local[(initial[242]&0x3F) as usize]);
    working[36] = (byte_i((u_i(fixed[(working[(initial[185]&0x3F) as usize]&0x3F) as usize]) ^ 0xC5) ^ (table36Mask & 0x7A))) & 0xFF;
    local[46] = (byte_i((((prov_shift_xor_inv(0xF6, u_i(initial[128]))) & 0x1C) ^ 0x4B) & 0xFF)) & 0xFF;
    local[48] = (0xD4) & 0xFF;
    let table10 = u_i(working[(initial[166]&0x3F) as usize]);
    working[10] = (byte_i((table10 & 0xF6) ^ 0xD8)) & 0xFF;
    let squareInput = (((u_i(local[6]) ^ 0xFF) & (squareLookup ^ 0x69)) ^ 0x69);
    let squaredLookup = (squareInput * squareInput) & 0xFF;
    let table34Mask = u_i(working[(initial[147]&0x3F) as usize]);
    working[34] = (byte_i((u_i(working[((squaredLookup&0x3F)^0x0B) as usize]) + ((((u_i(initial[53]) ^ 0x33) & (table34Mask ^ 0x33)) ^ 0x33) + 0xD5)) & 0xFF)) & 0xFF;
    let state163Right = u_i(local[(initial[56]&0x3F) as usize]);
    let squareAdjustment = squaredLookup ^ 0xCB;
    state[163] = (byte_i((u_i(initial[163]) - (((u_i(working[(initial[143]&0x3F) as usize]) * 3) & 0x26) | (prov_mux(squareAdjustment, u_i(local[(initial[116]&0x3F) as usize]), state163Right) & 0xD9))) & 0xFF)) & 0xFF;
    local[8] = (0x2F) & 0xFF;
    let table7 = u_i(fixed[(state[76]&0x3F) as usize]);
    working[7] = (byte_i((0xA8 - prov_maj(u_i(working[51]), table7, 0x18)) & 0xFF)) & 0xFF;
    working[2] = (byte_i(((lookupBias | 0xC3) / 5) & 0xFF)) & 0xFF;
    working[23] = (0x1A) & 0xFF;
    let output0 = u_i(fixed[(initial[130]&0x3F) as usize]);
    let table11Left = u_i(local[(initial[32]&0x3F) as usize]);
    let table11Right = u_i(fixed[(state[10]&0x3F) as usize]);
    working[11] = (initial[237] & byte_i(prov_maj(table11Left, table11Right, 0xDE))) & 0xFF;
    state[32] = (byte_i((u_i(initial[32]) + (-(((u_i(initial[111]) / 5) & (foldedBits ^ 0x3E)) | (u_i(working[51]) & 0x19)))) & 0xFF)) & 0xFF;
    let outputDelta = (u_i(initial[180]) & 0xC3) | 0x10;
    let adjustments: [i64; 32] = [
        (byte_i((0xE7 - (((output0 & 0x88) | 0x17) * ((output0 & 0x88) | 0x17))) & 0xFF)) & 0xFF,
        (0x78) & 0xFF,
        (0xDD) & 0xFF,
        (0x6F) & 0xFF,
        (0x79) & 0xFF,
        (0xB2) & 0xFF,
        (byte_i((0xB3 - lookupDifference) & 0xFF)) & 0xFF,
        (0x88) & 0xFF,
        (byte_i(((shiftedConstant & 0x92) + (0x1D - prov_maj((output8+0xCF)&0xFF, outputDelta, 0x2D))) & 0xFF)) & 0xFF,
        (byte_i(prov_shift_xor(u_i(fixed[(initial[127]&0x3F) as usize]), output9Shift+6))) & 0xFF,
        (0xA7) & 0xFF,
        (byte_i(squareAdjustment)) & 0xFF,
        (0x3F) & 0xFF,
        (0x41) & 0xFF,
        (0xB9) & 0xFF,
        (6) & 0xFF,
        (0xE0) & 0xFF,
        (0xBB) & 0xFF,
        (working[51]) & 0xFF,
        (0xB1) & 0xFF,
        (0x63) & 0xFF,
        (byte_i((u_i(fixed[(initial[187]&0x3F) as usize]) + ((output21 & 0x61) + 0xC8)) & 0xFF)) & 0xFF,
        (0xC3) & 0xFF,
        (0x3B) & 0xFF,
        (0x7D) & 0xFF,
        (byte_i((shiftedLookup + 0x62) & 0xFF)) & 0xFF,
        (0xC3) & 0xFF,
        (0xD3) & 0xFF,
        (0xA5) & 0xFF,
        (0x93) & 0xFF,
        (0x94) & 0xFF,
        (0xDE) & 0xFF,
    ];
    for (index, adj) in adjustments.iter().enumerate() {
        let slot = index % output.len();
        output[slot] = (output[slot] + adj) & 0xFF;
    }
    for index in 0..64usize {
        let slot = index % output.len();
        output[slot] = (output[slot] ^ working[(index) as usize] ^ local[(index) as usize]) & 0xFF;
    }
}

fn adjust_hardware_mixer(state: &mut [i64; PROV_STATE_SIZE], output: &mut [i64], parameters: &[i64; 128]) {
    let initial = *state;
    let mut working = crate::store_adi_tables::ADI_PROV_MIXER_WORKING_BASE.map(|v| v as i64);
    let mut local = [0i64; 64];
    let mut fixed = [0i64; 64];
    for index in 0..64usize {
        local[(index) as usize] = (parameters[(64+index) as usize] ^ 0x7D) & 0xFF;
        fixed[(index) as usize] = (byte_i(parameters[(index) as usize] + 0xBA)) & 0xFF;
    }
    let _ = u_i;
    working[26] = (initial[54] ^ 0x73) & 0xFF;
    working[40] = (0xFA) & 0xFF;
    local[25] = (0x4B) & 0xFF;
    local[47] = (byte_i((((0x13 - (u_i(local[(initial[144]&0x3F) as usize]) & 0xEE)) & 0xFF) ^ 0xCA) & 0xFF)) & 0xFF;
    local[58] = (byte_i((0xE8 - u_i(initial[97])) & 0xFF)) & 0xFF;
    state[227] = (initial[63]) & 0xFF;
    local[26] = (byte_i((0xB1 - ((u_i(initial[148]) + 0x6B) & 0xED)) & 0xFF)) & 0xFF;
    state[34] = (byte_i((u_i(working[(initial[28]&0x3F) as usize]) + (u_i(initial[34]) + 0x4B)) & 0xFF)) & 0xFF;
    local[8] = ((fixed[(initial[41]&0x3F) as usize] & 0x12) ^ 0x12) & 0xFF;
    let rotationSource = u_i(fixed[(initial[191]&0x3F) as usize]);
    let table2Left = u_i(working[(initial[103]&0x3F) as usize]);
    let table2Right = u_i(working[(initial[24]&0x3F) as usize]);
    working[2] = (byte_i(prov_maj((u_i(initial[80])*table2Left)&0xFF, (table2Right*0x9A)&0xFF, 0x76))) & 0xFF;
    state[199] = (byte_i((u_i(initial[199]) + (-(u_i(initial[178]) & 0xA5) + (-((u_i(initial[114]) * 3) & 0x5A)))) & 0xFF)) & 0xFF;
    working[38] = (byte_i((u_i(fixed[(initial[29]&0x3F) as usize]) + 0x41) & 0xFF)) & 0xFF;
    state[95] = (byte_i((u_i(initial[95]) - u_i(local[(initial[5]&0x3F) as usize])) & 0xFF)) & 0xFF;
    working[15] = (byte_i((((u_i(working[(initial[52]&0x3F) as usize]) * 2) + (0xEB - prov_cube(u_i(initial[54])))) & 0xFF))) & 0xFF;
    working[10] = (byte_i((u_i(initial[148]) + 0xCD) & 0xFF)) & 0xFF;
    working[50] = (0x42) & 0xFF;
    let table11Lookup = u_i(working[(initial[184]&0x3F) as usize]);
    let table11Shift = u_i(working[(initial[65]&0x3F) as usize]);
    local[14] = (byte_i(((((u_i(local[58]) | 0x92) * (u_i(local[58]) | 0x92)) + 0x26) & 0xFF))) & 0xFF;
    local[28] = (byte_i((((-u_i(initial[51]) + (u_i(initial[158]) & u_i(local[(initial[37]&0x3F) as usize]))) & 0xFF) ^ 0xAD) & 0xFF)) & 0xFF;
    local[11] = (byte_i(((((table11Lookup & 0x81) << ((table11Shift & 4) ^ 5)) & 0xFF) ^ ((table11Lookup & 0x81) >> ((table11Shift & 4) | 3))) & 0xFF)) & 0xFF;
    let output2Shift = u_i(working[(initial[109]&0x3F) as usize]);
    let majorityLeft = u_i(fixed[(initial[245]&0x3F) as usize]);
    let majorityRight = u_i(fixed[(initial[45]&0x3F) as usize]);
    local[62] = (byte_i(((u_i(initial[69]) & 0x10) ^ (((u_i(initial[112]) << 1) & 0x6C) ^ 0x6B)) & 0xFF)) & 0xFF;
    let rotatedBits = (((u_i(initial[162]) & prov_rotl8(rotationSource, 7)) | ((u_i(initial[162]) | ((rotationSource >> 1) ^ 0x64)) & 0x18)) ^ 0x63) & 0xFF;
    working[42] = (0x96) & 0xFF;
    state[24] = (byte_i(((u_i(fixed[(rotatedBits&0x3F) as usize]) & 0x32) ^ 0x6D) ^ (u_i(local[(initial[24]&0x3F) as usize]) & 0x47))) & 0xFF;
    let state95Bits = (((u_i(initial[95]) & 0x16) ^ 0x31) + 0x63) & 0xFF;
    working[3] = (byte_i((state95Bits & 0x8A) | 0x64)) & 0xFF;
    let combinedLeft = u_i(local[(initial[74]&0x3F) as usize]);
    let cubedBits = prov_cube(((u_i(initial[200]) ^ 0x7F) & (state95Bits ^ 0xFF)) ^ 0xFF);
    let combinedRight = u_i(local[((0x16-cubedBits)&0x3F) as usize]);
    local[40] = (byte_i((prov_cube((u_i(initial[245])&0x18)|0x63) + 0xAE) & 0xFF)) & 0xFF;
    state[174] = (byte_i(((-u_i(fixed[(working[(initial[92]&0x3F) as usize]&0x3F) as usize])) + ((-u_i(fixed[(initial[6]&0x3F) as usize])) + u_i(initial[174]))) & 0xFF)) & 0xFF;
    let state103Lookup = u_i(working[(initial[59]&0x3F) as usize]);
    let majorityBits = prov_maj(majorityLeft, majorityRight, state95Bits);
    let tableBits = (((u_i(local[26]) ^ 0x99) & (majorityBits ^ 0x99)) ^ 0x27) & 0xFF;
    let selectedBits = (((state103Lookup ^ 0x2C) & (tableBits ^ 0x2C)) ^ 0x2C) & 0xFF;
    let shiftSource = u_i(initial[21]) | u_i(fixed[(state[34]&0x3F) as usize]);
    state[103] = (initial[103] ^ byte_i(prov_shift_xor(selectedBits, shiftSource))) & 0xFF;
    working[60] = (0x9B) & 0xFF;
    let state23Bits = ((u_i(initial[45]) & 0xF4) ^ ((u_i(fixed[(initial[173]&0x3F) as usize]) / 3) & 9)) & 0xFF;
    state[23] = (byte_i((state23Bits ^ 2) & 0xFF)) & 0xFF;
    let shiftedLookup = prov_shift_xor_inv(u_i(fixed[8]), u_i(initial[120]));
    let scaledBits = ((((rotatedBits * 3) & 0x3D) + rotatedBits) & 0xFF);
    state[235] = (initial[235] ^ byte_i(prov_maj(scaledBits, shiftedLookup, 0xDE))) & 0xFF;
    working[15] = (byte_i((u_i(working[15]) + 0x32) & 0xFF)) & 0xFF;
    working[53] = (byte_i(((((u_i(working[38]) & 0x1C) ^ 0x1C) | (((0 - cubedBits) + 0x96) & u_i(working[38]))) ^ 0x13) & 0xFF)) & 0xFF;
    state[126] = (initial[126] ^ byte_i((((u_i(local[(initial[74]&0x3F) as usize]) * 3) + 0xB1) & 0xFF))) & 0xFF;
    state[224] = (0xEE) & 0xFF;
    state[253] = (initial[146]) & 0xFF;
    let table36Left = u_i(local[(state[235]&0x3F) as usize]);
    state[10] = (byte_i((u_i(initial[10]) + 0x7D) & 0xFF)) & 0xFF;
    working[36] = (byte_i(((u_i(initial[99]) * 2) & 0xFF) ^ (((table36Left & 0x0F) ^ 0xE1) ^ (u_i(working[(initial[111]&0x3F) as usize]) & 0xF0)))) & 0xFF;
    let output30Left = u_i(working[(initial[9]&0x3F) as usize]);
    let output30Right = u_i(local[(initial[168]&0x3F) as usize]);
    let combinedLookups = (((combinedLeft ^ 0x2D) & (combinedRight ^ 0x2D)) ^ 0x2C);
    let lookupIndex = ((combinedLookups >> 1) ^ 6) & 0xFF;
    working[13] = (0x0A) & 0xFF;
    let table2Mask = u_i(local[(initial[53]&0x3F) as usize]);
    let table2Bits = (u_i(fixed[(initial[105]&0x3F) as usize]) | 0x48) & 0xFF;
    working[2] = (byte_i((((table2Bits ^ 0xE8) & (table2Mask ^ 0x17)) ^ 0xE8) & 0xFF)) & 0xFF;
    let product = ((u_i(local[(initial[22]&0x3F) as usize]) * u_i(fixed[(initial[165]&0x3F) as usize])) & 0xFF);
    working[55] = (byte_i((product * product) & 0xFF)) & 0xFF;
    let output7Lookup = u_i(fixed[(working[(initial[62]&0x3F) as usize]&0x3F) as usize]);
    state[252] = (initial[252] ^ 0x5C) & 0xFF;
    working[51] = (byte_i(((u_i(initial[210]) | (u_i(local[58]) + u_i(local[((output7Lookup/5)^0x34) as usize]))) + 0xFA) & 0xFF)) & 0xFF;
    state[33] = (byte_i((u_i(initial[33]) + (-((u_i(working[(initial[249]&0x3F) as usize]) * 0xA1) >> 1))) & 0xFF)) & 0xFF;
    local[27] = (byte_i(((u_i(initial[217]) * u_i(initial[217])) + 0xDC) & 0xFF)) & 0xFF;
    state[172] = ((initial[172] ^ 0xD5) ^ (initial[40] & 0x51)) & 0xFF;
    working[56] = (byte_i((((((u_i(initial[106]) & lookupIndex) ^ 0x83) ^ ((u_i(initial[22]) & lookupIndex) & 0x24)) ^ (u_i(initial[106]) & 0x18)) ^ (u_i(initial[22]) & 0x24)) ^ (lookupIndex & 0x8B))) & 0xFF;
    let table32Lookup = u_i(fixed[(initial[181]&0x3F) as usize]);
    working[32] = (byte_i(((((u_i(local[(initial[130]&0x3F) as usize]) & 0x32) | (u_i(fixed[(initial[213]&0x3F) as usize]) & 0xCD)) & (((u_i(local[8]) ^ 0xBA) & (table32Lookup ^ 0xBA)) ^ 0xBA)) + 0xE8) & 0xFF)) & 0xFF;
    local[1] = (local[(initial[35]&0x3F) as usize] ^ 0x3C) & 0xFF;
    let adjustments: [i64; 32] = [
        (byte_i(lookupIndex ^ 0xE7)) & 0xFF,
        (0x46) & 0xFF,
        (byte_i(prov_shift_xor((u_i(fixed[(initial[254]&0x3F) as usize])*3)&0xFF, output2Shift))) & 0xFF,
        (0xFA) & 0xFF,
        (0x0F) & 0xFF,
        (0x2C) & 0xFF,
        (0x0C) & 0xFF,
        (byte_i((output7Lookup / 5) ^ 0x74)) & 0xFF,
        (0x26) & 0xFF,
        (byte_i((u_i(fixed[(initial[136]&0x3F) as usize]) + 0x25) & 0xFF)) & 0xFF,
        (0xBC) & 0xFF,
        (0x6B) & 0xFF,
        (0x48) & 0xFF,
        (byte_i(state95Bits)) & 0xFF,
        (0x48) & 0xFF,
        (0xA1) & 0xFF,
        (0xD0) & 0xFF,
        (byte_i(scaledBits)) & 0xFF,
        (byte_i(((u_i(working[(initial[165]&0x3F) as usize]) << 1) & 0xA0) ^ (u_i(local[(initial[85]&0x3F) as usize]) & 0x5E))) & 0xFF,
        (0x3A) & 0xFF,
        (byte_i(tableBits)) & 0xFF,
        (0x7B) & 0xFF,
        (0x6B) & 0xFF,
        (byte_i((0x96 - cubedBits) & 0xFF)) & 0xFF,
        (0xEE) & 0xFF,
        (0x42) & 0xFF,
        (0x77) & 0xFF,
        (initial[105]) & 0xFF,
        (0xFA) & 0xFF,
        (2) & 0xFF,
        (byte_i(((output30Left & output30Right) & 0x80) | ((output30Left | output30Right) & 0x56))) & 0xFF,
        (0x67) & 0xFF,
    ];
    for (index, adj) in adjustments.iter().enumerate() {
        let slot = index % output.len();
        output[slot] = (output[slot] + adj) & 0xFF;
    }
    for index in 0..64usize {
        let slot = index % output.len();
        output[slot] = (output[slot] ^ working[(index) as usize] ^ local[(index) as usize]) & 0xFF;
    }
}

fn take_selector_entropy(random_bytes: &[u8]) -> Result<[u8; 32], AdiError> {
    let mut output = [0u8; 32];
    let mut accepted = 0usize;
    for &byte in random_bytes {
        if byte != 0 {
            output[accepted] = byte;
            accepted += 1;
            if accepted == 32 {
                return Ok(output);
            }
        }
    }
    Err(AdiError::InvalidFormat(
        "provisioning selector needs 32 nonzero random bytes".into(),
    ))
}

fn encrypt_prov_input(
    data: &[u8; 32],
    key: &[u8; 16],
    iv: &[u8; 16],
    input_mask: &[u8; 16],
) -> [u8; 32] {
    let schedule = expand_aes128_key(key);
    let mut previous = *iv;
    let mut output = [0u8; 32];
    for offset in (0..32).step_by(16) {
        let mut block = [0u8; 16];
        for index in 0..16 {
            block[index] = data[offset + index] ^ input_mask[index] ^ previous[index];
        }
        previous = crate::store_crypto::aes_encrypt_block(&block, &schedule);
        output[offset..offset + 16].copy_from_slice(&previous);
    }
    output
}

/// Rotate left a byte by `count` bits (count masked to 0..7).
fn rotl8(value: u8, count: u8) -> u8 {
    let count = count & 7;
    value.rotate_left(count as u32)
}

/// Mix a 384-byte hardware state in place (forward/backward variants).
fn prov_mix_state(state: &mut [u8; PROV_STATE_SIZE], distance_forward: bool) {
    for index in 0..1536usize {
        let (first, second, third) = if distance_forward {
            (
                state[(index + PROV_STATE_SIZE - 13) % PROV_STATE_SIZE],
                state[(index + PROV_STATE_SIZE - 57) % PROV_STATE_SIZE],
                state[(index + PROV_STATE_SIZE - 155) % PROV_STATE_SIZE],
            )
        } else {
            let wrapped = |value: usize, distance: usize| -> usize {
                (value as u32).wrapping_sub(distance as u32) as usize % PROV_STATE_SIZE
            };
            (
                state[wrapped(index, 13)],
                state[wrapped(index, 57)],
                state[wrapped(index, 155)],
            )
        };
        let slot = index % PROV_STATE_SIZE;
        let current = state[slot];
        let value = (current ^ rotl8(first, 3))
            .wrapping_add(rotl8(second, 5))
            .wrapping_sub(rotl8(third, 7));
        state[slot] = value;
    }
}

fn adjust_seed(state: &mut [u8; PROV_STATE_SIZE], output: &mut [u8], parameters: &[u8; 128]) {
    let mut state_i = [0i64; PROV_STATE_SIZE];
    for (slot, value) in state_i.iter_mut().zip(state.iter()) {
        *slot = *value as i64;
    }
    let mut output_i: Vec<i64> = output.iter().map(|&v| v as i64).collect();
    let mut params_i = [0i64; 128];
    for (slot, value) in params_i.iter_mut().zip(parameters.iter()) {
        *slot = *value as i64;
    }
    adjust_hardware_seed(&mut state_i, &mut output_i, &params_i);
    for (slot, value) in state.iter_mut().zip(state_i.iter()) {
        *slot = (*value as i64 & 0xFF) as u8;
    }
    for (slot, value) in output_i.iter().enumerate() {
        output[slot] = (*value & 0xFF) as u8;
    }
}

fn adjust_mixer(state: &mut [u8; PROV_STATE_SIZE], output: &mut [u8], parameters: &[u8; 128]) {
    let mut state_i = [0i64; PROV_STATE_SIZE];
    for (slot, value) in state_i.iter_mut().zip(state.iter()) {
        *slot = *value as i64;
    }
    let mut output_i: Vec<i64> = output.iter().map(|&v| v as i64).collect();
    let mut params_i = [0i64; 128];
    for (slot, value) in params_i.iter_mut().zip(parameters.iter()) {
        *slot = *value as i64;
    }
    adjust_hardware_mixer(&mut state_i, &mut output_i, &params_i);
    for (slot, value) in state.iter_mut().zip(state_i.iter()) {
        *slot = (*value as i64 & 0xFF) as u8;
    }
    for (slot, value) in output_i.iter().enumerate() {
        output[slot] = (*value & 0xFF) as u8;
    }
}

/// Build the 80..256-byte hardware seed from the 20-byte hardware hash.
pub fn make_provisioning_hardware_seed(
    hardware_hash: &[u8; 20],
    parameters: &[u8; 128],
) -> Vec<u8> {
    let mut length_sum = 43usize;
    for index in 0..146usize {
        length_sum = (length_sum + 14 * ((hardware_hash[index % 20] % 177) as usize)) % 177;
    }
    let mut output = vec![0xE5u8; 80 + length_sum];
    let mut state = [0u8; PROV_STATE_SIZE];
    for index in 0..PROV_STATE_SIZE {
        state[index] = hardware_hash[index % 20];
    }
    prov_mix_state(&mut state, true);
    adjust_seed(&mut state, &mut output, parameters);
    let size = output.len();
    for index in 0..PROV_STATE_SIZE {
        output[index % size] ^= state[index];
    }
    for index in 0..256usize {
        let first = output[(index + size - (7 % size)) % size];
        let second = output[(index + size - (37 % size)) % size];
        let third = output[(index + size - (177 % size)) % size];
        output[index % size] ^=
            rotl8(first, 1) ^ rotl8(second, 6) ^ rotl8(third, 5);
    }
    for byte in output.iter_mut() {
        *byte = byte.wrapping_sub(0x92);
    }
    output
}

/// Mix the hardware seed into the 20..64-byte mixer input.
pub fn mix_provisioning_hardware_seed(
    data: &[u8],
    parameters: &[u8; 128],
) -> Result<Vec<u8>, AdiError> {
    if data.len() < 80 || data.len() > 256 {
        return Err(AdiError::InvalidFormat(
            "provisioning hardware seed must contain 80 to 256 bytes".into(),
        ));
    }
    let size = data.len();
    let mut length_sum = 11usize;
    for index in 0..size + 172 {
        let decoded = data[index % size].wrapping_add(0x92);
        length_sum = (length_sum + 34 * ((decoded % 41) as usize)) % 41;
    }
    let mut output = vec![0x87u8; 20 + length_sum];
    let mut state = [0u8; PROV_STATE_SIZE];
    for index in 0..PROV_STATE_SIZE {
        state[index] = data[index % size].wrapping_add(0x92);
    }
    prov_mix_state(&mut state, false);
    adjust_mixer(&mut state, &mut output, parameters);
    let out_size = output.len();
    for index in 0..PROV_STATE_SIZE {
        output[index % out_size] ^= state[index];
    }
    for index in 0..256usize {
        let wrapped = |value: usize, distance: usize| -> usize {
            (value as u32).wrapping_sub(distance as u32) as usize % out_size
        };
        let first = output[wrapped(index, 7)];
        let second = output[wrapped(index, 37)];
        let third = output[wrapped(index, 177)];
        output[index % out_size] ^=
            rotl8(first, 1) ^ rotl8(second, 6) ^ rotl8(third, 5);
    }
    Ok(output)
}

/// Compute the 20-byte hardware digest (SHA-1 over the mixed seed).
pub fn make_provisioning_hardware_digest(
    hardware_hash: &[u8; 20],
    parameters: &[u8; 256],
) -> [u8; 20] {
    let first: [u8; 128] = parameters[..128].try_into().expect("128 bytes");
    let seed = make_provisioning_hardware_seed(hardware_hash, &first);
    let second: [u8; 128] = parameters[128..].try_into().expect("128 bytes");
    let mixed = mix_provisioning_hardware_seed(&seed, &second).expect("seed length");
    sha1(&mixed)
}

/// Compute the 20-byte hardware tag used in provisioning Start bodies.
pub fn make_provisioning_hardware_tag(
    hardware_hash: &[u8; 20],
    parameters: &[u8; 272],
) -> [u8; 20] {
    let first: [u8; 256] = parameters[..256].try_into().expect("256 bytes");
    let digest = make_provisioning_hardware_digest(hardware_hash, &first);
    let key: [u8; 16] = parameters[256..].try_into().expect("16 bytes");
    let mut block = [0u8; 16];
    block.copy_from_slice(&digest[..16]);
    let encrypted = aes128_encrypt(&key, &block);
    let mut tag = [0u8; 20];
    tag[..16].copy_from_slice(&encrypted);
    tag[16..].copy_from_slice(&digest[16..]);
    tag
}

// ---- provisioning parameter parsing ----

#[derive(Clone, Copy)]
struct MatrixColumn {
    source_byte: usize,
    row_mask: u8,
    column_map: [u8; 8],
}

#[derive(Clone, Copy)]
struct MatrixCodec {
    offset: u8,
    basis_offset: [u8; 8],
    columns: [MatrixColumn; 8],
}

#[derive(Clone)]
struct ResponseKeyParams {
    input_matrix_codecs: [MatrixCodec; 4],
    encoded_key_maps: [[u8; 8]; 4],
    decoded_key_maps: [[u8; 8]; 4],
    round_key_masks: [u8; 176],
}

#[derive(Clone, Copy)]
struct SpimParams {
    key: [u8; 16],
    iv: [u8; 16],
}

#[derive(Clone, Copy)]
struct SelectorParams {
    key: [u8; 16],
    iv: [u8; 16],
    input_mask: [u8; 16],
}

struct ProvStartParams {
    selector: SelectorParams,
    hardware: [u8; 272],
    spim: SpimParams,
    response_key: ResponseKeyParams,
    hash_suffix: [u8; 24],
    digest_key: [u8; 16],
}

struct ProvEndParams {
    spim: SpimParams,
    response_key: ResponseKeyParams,
    key_derivation_key: [u8; 16],
    auth_key: [u8; 16],
}

struct Reader<'a> {
    data: &'a [u8],
    cursor: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Reader { data, cursor: 0 }
    }
    fn read(&mut self, len: usize) -> Result<&'a [u8], AdiError> {
        if len > self.data.len() - self.cursor {
            return Err(AdiError::InvalidFormat(
                "truncated algorithm parameters".into(),
            ));
        }
        let slice = &self.data[self.cursor..self.cursor + len];
        self.cursor += len;
        Ok(slice)
    }
    fn byte(&mut self) -> Result<u8, AdiError> {
        Ok(self.read(1)?[0])
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], AdiError> {
        Ok(self.read(N)?.try_into().expect("fixed-length slice"))
    }
}

fn read_matrix_codec(reader: &mut Reader<'_>) -> Result<MatrixCodec, AdiError> {
    let offset = reader.byte()?;
    let basis_offset = reader.array::<8>()?;
    let mut columns = [MatrixColumn {
        source_byte: 0,
        row_mask: 0,
        column_map: [0; 8],
    }; 8];
    for column in columns.iter_mut() {
        column.source_byte = reader.byte()? as usize;
        column.row_mask = reader.byte()?;
        column.column_map = reader.array::<8>()?;
    }
    Ok(MatrixCodec {
        offset,
        basis_offset,
        columns,
    })
}

fn read_response_key_params(reader: &mut Reader<'_>) -> Result<ResponseKeyParams, AdiError> {
    let mut input_matrix_codecs = [MatrixCodec {
        offset: 0,
        basis_offset: [0; 8],
        columns: [MatrixColumn {
            source_byte: 0,
            row_mask: 0,
            column_map: [0; 8],
        }; 8],
    }; 4];
    for codec in input_matrix_codecs.iter_mut() {
        *codec = read_matrix_codec(reader)?;
    }
    let mut encoded_key_maps = [[0u8; 8]; 4];
    for map in encoded_key_maps.iter_mut() {
        *map = reader.array::<8>()?;
    }
    let mut decoded_key_maps = [[0u8; 8]; 4];
    for map in decoded_key_maps.iter_mut() {
        *map = reader.array::<8>()?;
    }
    let round_key_masks = reader.array::<176>()?;
    Ok(ResponseKeyParams {
        input_matrix_codecs,
        encoded_key_maps,
        decoded_key_maps,
        round_key_masks,
    })
}

fn parse_prov_start_params() -> Result<ProvStartParams, AdiError> {
    let mut reader = Reader::new(&ADI_PARAM_REQUEST_DATA);
    let selector = SelectorParams {
        key: reader.array::<16>()?,
        iv: reader.array::<16>()?,
        input_mask: reader.array::<16>()?,
    };
    let hardware = reader.array::<272>()?;
    let spim = SpimParams {
        key: reader.array::<16>()?,
        iv: reader.array::<16>()?,
    };
    let response_key = read_response_key_params(&mut reader)?;
    let hash_suffix = reader.array::<24>()?;
    let digest_key = reader.array::<16>()?;
    if reader.cursor != 988 {
        return Err(AdiError::InvalidFormat(format!(
            "request params cursor {} != 988",
            reader.cursor
        )));
    }
    Ok(ProvStartParams {
        selector,
        hardware,
        spim,
        response_key,
        hash_suffix,
        digest_key,
    })
}

fn parse_prov_end_params() -> Result<ProvEndParams, AdiError> {
    let mut reader = Reader::new(&ADI_PARAM_END_DATA);
    let spim = SpimParams {
        key: reader.array::<16>()?,
        iv: reader.array::<16>()?,
    };
    let response_key = read_response_key_params(&mut reader)?;
    let key_derivation_key = reader.array::<16>()?;
    let auth_key = reader.array::<16>()?;
    if reader.cursor != ADI_PARAM_END_DATA.len() {
        return Err(AdiError::InvalidFormat(
            "unread bytes in end parameters".into(),
        ));
    }
    Ok(ProvEndParams {
        spim,
        response_key,
        key_derivation_key,
        auth_key,
    })
}

fn invert_byte_map(basis: &[u8; 8]) -> Result<[u8; 8], AdiError> {
    let mut rows = [0u16; 8];
    for row in 0..8 {
        let mut value = 1u16 << (8 + row);
        for col in 0..8 {
            if (basis[col] & (1 << row)) != 0 {
                value |= 1u16 << col;
            }
        }
        rows[row] = value;
    }
    for col in 0..8 {
        let mut pivot = col;
        while pivot < 8 && (rows[pivot] & (1 << col)) == 0 {
            pivot += 1;
        }
        if pivot == 8 {
            return Err(AdiError::InvalidFormat("singular linear map".into()));
        }
        rows.swap(col, pivot);
        for row in 0..8 {
            if row != col && (rows[row] & (1 << col)) != 0 {
                rows[row] ^= rows[col];
            }
        }
    }
    let mut inverse = [0u8; 8];
    for col in 0..8 {
        for row in 0..8 {
            if (rows[row] & (1 << (8 + col))) != 0 {
                inverse[col] |= 1 << row;
            }
        }
    }
    Ok(inverse)
}

fn decode_response_key(
    material: &[u8; 240],
    params: &ResponseKeyParams,
) -> Result<[u8; 16], AdiError> {
    let encoded_material = &material[176..240];
    let mut inverses = [[0u8; 8]; 4];
    for (index, codec) in params.input_matrix_codecs.iter().enumerate() {
        let mut basis = codec.basis_offset;
        for column in &codec.columns {
            if column.source_byte >= encoded_material.len() {
                return Err(AdiError::InvalidFormat(
                    "invalid SPIM matrix source byte".into(),
                ));
            }
            let image = apply_linear(&column.column_map, encoded_material[column.source_byte]);
            for bit in 0..8 {
                if (column.row_mask >> bit) & 1 != 0 {
                    basis[bit] ^= image;
                }
            }
        }
        inverses[index] = invert_byte_map(&basis)?;
    }
    let mut schedule = [[0u8; 16]; 11];
    for position in 0..176 {
        let row = position % 4;
        let encoded = apply_linear(&params.encoded_key_maps[row], material[position])
            ^ params.round_key_masks[position];
        let decoded = apply_linear(&inverses[row], encoded);
        schedule[position / 16][position % 16] =
            apply_linear(&params.decoded_key_maps[row], decoded);
    }
    let expanded = expand_aes128_key(&schedule[0]);
    if expanded != schedule {
        return Err(AdiError::InvalidFormat(
            "SPIM response round keys do not form an AES-128 schedule".into(),
        ));
    }
    Ok(schedule[0])
}

fn decode_spim_material(
    ciphertext: &[u8],
    params: &SpimParams,
) -> Result<[u8; 240], AdiError> {
    if ciphertext.len() != 240 {
        return Err(AdiError::InvalidFormat(format!(
            "expected 240B SPIM ciphertext, got {}",
            ciphertext.len()
        )));
    }
    let schedule = expand_aes128_key(&params.key);
    let mut previous = params.iv;
    let mut output = [0u8; 240];
    for offset in (0..240).step_by(16) {
        let block: [u8; 16] = ciphertext[offset..offset + 16].try_into().expect("block");
        let plain = crate::store_crypto::aes_decrypt_block(&block, &schedule);
        for index in 0..16 {
            output[offset + index] = plain[index] ^ previous[index];
        }
        previous = block;
    }
    Ok(output)
}

fn transform_end_digest(digest: &[u8; 20], key: &[u8; 16]) -> [u8; 20] {
    let mut block = [0u8; 16];
    block.copy_from_slice(&digest[..16]);
    let encrypted = aes128_encrypt(key, &block);
    let mut output = [0u8; 20];
    output[..16].copy_from_slice(&encrypted);
    output[16..].copy_from_slice(&digest[16..]);
    output
}

fn verify_challenge(spim: &[u8], auth_key: &[u8; 16]) -> bool {
    if spim.len() != 347 {
        return false;
    }
    let word = |offset: usize| -> u32 {
        u32::from_be_bytes(spim[offset..offset + 4].try_into().expect("word"))
    };
    if word(0) != 4 || word(4) != 240 || word(264) != 52 || word(268) != 4 || word(320) != PROV_PTM_MARKER {
        return false;
    }
    let sum = sha1(&spim[4..324]);
    let tag = transform_end_digest(&sum, auth_key);
    tag == spim[324..344]
}

fn has_end_packet_format(packet: &[u8]) -> bool {
    if !matches!(packet.len(), 311 | 375 | 487 | 503) {
        return false;
    }
    let word = |offset: usize| -> u32 {
        u32::from_be_bytes(packet[offset..offset + 4].try_into().expect("word"))
    };
    word(0) == 4
        && word(20) as usize == packet.len() - 55
        && word(packet.len() - 31) == PROV_PTM_MARKER
}

fn verify_end_packet(packet: &[u8], auth_key: &[u8; 16]) -> bool {
    if !has_end_packet_format(packet) {
        return false;
    }
    let sum = sha1(&packet[4..packet.len() - 27]);
    let expected = transform_end_digest(&sum, auth_key);
    expected == packet[packet.len() - 27..packet.len() - 7]
}

fn verify_provisioning_profile_challenge(spim: &[u8], auth_key: &[u8; 16]) -> bool {
    verify_challenge(spim, auth_key)
}

/// Entropy inputs of one provisioning Start body.
#[derive(Clone)]
pub struct BodyEntropy {
    pub session_random: [u8; 32],
    pub first_nonce: [u8; 20],
    pub second_nonce: [u8; 20],
    pub padding: [u8; 12],
    pub nonce: [u8; 16],
}

fn random_bytes(len: usize) -> Result<Vec<u8>, AdiError> {
    use std::io::Read;
    let mut buffer = vec![0u8; len];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut buffer))
        .map_err(|e| AdiError::Crypto(format!("random: {e}")))?;
    Ok(buffer)
}

/// Generate random bodies entropy and selector bytes (64 bytes for skipping zeros).
pub fn random_body_entropy() -> Result<(Vec<u8>, BodyEntropy), AdiError> {
    let selector = random_bytes(64)?;
    let mut session_random = [0u8; 32];
    let mut first_nonce = [0u8; 20];
    let mut second_nonce = [0u8; 20];
    let mut padding = [0u8; 12];
    let mut nonce = [0u8; 16];
    session_random.copy_from_slice(&random_bytes(32)?);
    first_nonce.copy_from_slice(&random_bytes(20)?);
    let temp = random_bytes(20)?;
    second_nonce.copy_from_slice(&temp);
    padding.copy_from_slice(&random_bytes(12)?);
    nonce.copy_from_slice(&random_bytes(16)?);
    Ok((
        selector,
        BodyEntropy {
            session_random,
            first_nonce,
            second_nonce,
            padding,
            nonce,
        },
    ))
}

fn build_start_body(
    selected: &[u8; 32],
    hardware_hash: &[u8; 20],
    entropy: &BodyEntropy,
    unix_seconds: u32,
    platform: u32,
    dsid: u64,
    start: &ProvStartParams,
) -> Result<[u8; 160], AdiError> {
    let source_key: [u8; 16] = ADI_PARAM_REQUEST_DATA[988..1004]
        .try_into()
        .expect("source key");
    let source_iv: [u8; 16] = ADI_PARAM_REQUEST_DATA[1004..1020]
        .try_into()
        .expect("source iv");
    let zero_mask = [0u8; 16];
    let mut selector_input = encrypt_prov_input(selected, &source_key, &source_iv, &zero_mask);
    for index in 0..32 {
        selector_input[index] ^= start.selector.input_mask[index % 16];
    }
    let encrypted = encrypt_prov_input(
        &selector_input,
        &start.selector.key,
        &start.selector.iv,
        &start.selector.input_mask,
    );
    let hardware_digest = make_provisioning_hardware_digest(hardware_hash, &start.hardware[..256].try_into().expect("256"));
    let hardware_key: [u8; 16] = start.hardware[256..272].try_into().expect("hardware key");
    let mut digest_block = [0u8; 16];
    digest_block.copy_from_slice(&hardware_digest[..16]);
    let hardware_encrypted = aes128_encrypt(&hardware_key, &digest_block);
    let mut hardware_tag = [0u8; 20];
    hardware_tag[..16].copy_from_slice(&hardware_encrypted);
    hardware_tag[16..].copy_from_slice(&hardware_digest[16..]);
    let mut body = [0u8; 160];
    body[0..4].copy_from_slice(&32u32.to_be_bytes());
    body[4..36].copy_from_slice(&encrypted);
    body[36..40].copy_from_slice(&32u32.to_be_bytes());
    body[40..72].copy_from_slice(&entropy.session_random);
    body[72..92].copy_from_slice(&hardware_tag);
    body[92..112].copy_from_slice(&entropy.first_nonce);
    body[112..132].copy_from_slice(&entropy.second_nonce);
    body[132..140].copy_from_slice(&dsid.to_be_bytes());
    body[140..144].copy_from_slice(&unix_seconds.to_be_bytes());
    body[144..148].copy_from_slice(&platform.to_be_bytes());
    body[148..160].copy_from_slice(&entropy.padding);
    Ok(body)
}

/// A Store provisioning session (`amd-finish-provisioning` handshake).
pub struct StoreProvisioningSession {
    challenge: Vec<u8>,
    start_body: [u8; 160],
    packet: [u8; PROV_STORE_PKT_LEN],
}

impl StoreProvisioningSession {
    /// Create the 260-byte clientData packet for `amd-finish-provisioning`.
    pub fn new(
        challenge: &[u8],
        selector_random: &[u8],
        hardware_hash: &[u8; 20],
        entropy: &BodyEntropy,
        unix_seconds: u32,
    ) -> Result<Self, AdiError> {
        if challenge.len() < PROV_CHALLENGE_MIN {
            return Err(AdiError::InvalidFormat(
                "provisioning challenge truncated".into(),
            ));
        }
        let word = |offset: usize| -> u32 {
            u32::from_be_bytes(challenge[offset..offset + 4].try_into().expect("word"))
        };
        if word(0) != 4 || word(4) != 240 || word(264) != 52 || word(268) != 4 {
            return Err(AdiError::InvalidFormat(
                "unsupported provisioning challenge layout".into(),
            ));
        }
        let start = parse_prov_start_params()?;
        let selected = take_selector_entropy(selector_random)?;
        let start_body = build_start_body(
            &selected,
            hardware_hash,
            entropy,
            unix_seconds,
            PLATFORM_WINDOWS,
            u64::MAX,
            &start,
        )?;
        let material = decode_spim_material(&challenge[8..248], &start.spim)?;
        let response_key = decode_response_key(&material, &start.response_key)?;
        let schedule = expand_aes128_key(&response_key);
        let mut previous = entropy.nonce;
        let mut ciphertext = [0u8; 144];
        for offset in (0..144).step_by(16) {
            let mut block = [0u8; 16];
            for index in 0..16 {
                block[index] = previous[index] ^ start_body[offset + index];
            }
            previous = crate::store_crypto::aes_encrypt_block(&block, &schedule);
            ciphertext[offset..offset + 16].copy_from_slice(&previous);
        }
        let digest_param = aes128_decrypt(
            &start.digest_key,
            &challenge[248..264].try_into().expect("digest param"),
        );
        let mut tag_input = Vec::with_capacity(184);
        tag_input.extend_from_slice(&ciphertext);
        tag_input.extend_from_slice(&digest_param);
        tag_input.extend_from_slice(&start.hash_suffix);
        let tag = sha256::digest(&tag_input);
        let mut packet = [0u8; PROV_STORE_PKT_LEN];
        packet[3] = 4;
        packet[4..20].copy_from_slice(&entropy.nonce);
        packet[23] = 144;
        packet[24..168].copy_from_slice(&ciphertext);
        packet[168..200].copy_from_slice(&tag);
        packet[200..260].copy_from_slice(&challenge[264..324]);
        Ok(StoreProvisioningSession {
            challenge: challenge.to_vec(),
            start_body,
            packet,
        })
    }

    /// The 260-byte clientData request packet.
    pub fn request(&self) -> &[u8; PROV_STORE_PKT_LEN] {
        &self.packet
    }

    /// Decrypt `settingInfo` with `transportKey` and return the Store state.
    pub fn finish(&self, ptm: &[u8], trust_key: &[u8; 16]) -> Result<StateBody, AdiError> {
        let end = parse_prov_end_params()?;
        if !verify_end_packet(ptm, &end.auth_key) {
            return Err(AdiError::InvalidFormat(
                "PTM packet framing or authentication is invalid".into(),
            ));
        }
        let material = decode_spim_material(&self.challenge[8..248], &end.spim)?;
        let response_key = decode_response_key(&material, &end.response_key)?;
        let intermediate = aes128_encrypt(&response_key, trust_key);
        let payload_key = aes128_encrypt(&end.key_derivation_key, &intermediate);
        let size = ptm.len().checked_sub(55).ok_or_else(|| {
            AdiError::InvalidFormat("PTM packet too short".into())
        })?;
        let mut payload = vec![0u8; size];
        let mut previous: [u8; 16] = ptm[4..20].try_into().expect("ptm iv");
        let schedule = expand_aes128_key(&payload_key);
        for offset in (0..size).step_by(16) {
            let block: [u8; 16] = ptm[24 + offset..24 + offset + 16].try_into().expect("block");
            let plain = crate::store_crypto::aes_decrypt_block(&block, &schedule);
            let count = (size - offset).min(16);
            for index in 0..count {
                payload[offset + index] = plain[index] ^ previous[index];
            }
            previous = block;
        }
        if payload.len() != 320 {
            return Err(AdiError::InvalidFormat(format!(
                "unsupported store provisioning payload length {}",
                payload.len()
            )));
        }
        if u32::from_be_bytes(payload[0..4].try_into().expect("word")) != 272
            || u32::from_be_bytes(payload[276..280].try_into().expect("word")) != 32
        {
            return Err(AdiError::InvalidFormat(
                "unsupported store provisioning payload fields".into(),
            ));
        }
        if self.start_body[40..72] != payload[280..312] {
            return Err(AdiError::InvalidFormat(
                "store response belongs to a different start session".into(),
            ));
        }
        let state = StateBody {
            profile: PROFILE_STORE,
            profile_data: self.start_body[72..132].try_into().expect("profile data"),
            secondary: payload[4..276].to_vec(),
            encrypted_seed: self.start_body[4..36].try_into().expect("seed"),
            extra_data: [0u8; 8],
            option: None,
        };
        state.validate()?;
        Ok(state)
    }
}

fn gsa_secondary_size_for_platform(platform: u32) -> Option<usize> {
    match platform {
        PLATFORM_MAC => Some(400),
        PLATFORM_WINDOWS => Some(208),
        PLATFORM_ANDROID => Some(ANDROID_SECONDARY_LEN),
        _ => None,
    }
}

/// A GrandSlam provisioning session (Android platform by default).
pub struct GrandSlamProvisioningSession {
    challenge: Vec<u8>,
    platform: u32,
    start_body: [u8; 160],
    packet: Vec<u8>,
}

impl GrandSlamProvisioningSession {
    /// Create the Android CPIM packet (`platform = 4`, 384-byte secondary).
    pub fn new_android(
        spim: &[u8],
        selector_random: &[u8],
        hardware_hash: &[u8; 20],
        entropy: &BodyEntropy,
        unix_seconds: u32,
    ) -> Result<Self, AdiError> {
        Self::new(spim, selector_random, hardware_hash, entropy, unix_seconds, PLATFORM_ANDROID)
    }

    /// Create a GrandSlam provisioning session for one of the ADI platforms.
    pub fn new(
        spim: &[u8],
        selector_random: &[u8],
        hardware_hash: &[u8; 20],
        entropy: &BodyEntropy,
        unix_seconds: u32,
        platform: u32,
    ) -> Result<Self, AdiError> {
        if gsa_secondary_size_for_platform(platform).is_none() {
            return Err(AdiError::InvalidFormat(format!(
                "unsupported GrandSlam provisioning platform {platform}"
            )));
        }
        let end = parse_prov_end_params()?;
        if !verify_provisioning_profile_challenge(spim, &end.auth_key) {
            return Err(AdiError::InvalidFormat(
                "SPIM challenge framing or authentication is invalid".into(),
            ));
        }
        let start = parse_prov_start_params()?;
        let selected = take_selector_entropy(selector_random)?;
        let start_body = build_start_body(
            &selected,
            hardware_hash,
            entropy,
            unix_seconds,
            platform,
            u64::MAX - 1,
            &start,
        )?;
        let material = decode_spim_material(&spim[8..248], &start.spim)?;
        let response_key = decode_response_key(&material, &start.response_key)?;
        let schedule = expand_aes128_key(&response_key);
        let mut previous = entropy.nonce;
        let mut ciphertext = [0u8; 160];
        for offset in (0..160).step_by(16) {
            let mut block = [0u8; 16];
            for index in 0..16 {
                block[index] = previous[index] ^ start_body[offset + index];
            }
            previous = crate::store_crypto::aes_encrypt_block(&block, &schedule);
            ciphertext[offset..offset + 16].copy_from_slice(&previous);
        }
        let digest_param = aes128_decrypt(
            &start.digest_key,
            &spim[248..264].try_into().expect("digest param"),
        );
        let mut tag_input = Vec::with_capacity(200);
        tag_input.extend_from_slice(&ciphertext);
        tag_input.extend_from_slice(&digest_param);
        tag_input.extend_from_slice(&start.hash_suffix);
        let tag = sha256::digest(&tag_input);
        let mut packet = vec![0u8; PROV_GSA_PKT_LEN];
        packet[3] = 5;
        packet[4..20].copy_from_slice(&entropy.nonce);
        packet[23] = 160;
        packet[24..184].copy_from_slice(&ciphertext);
        packet[184..216].copy_from_slice(&tag);
        packet[216..276].copy_from_slice(&spim[264..324]);
        Ok(GrandSlamProvisioningSession {
            challenge: spim.to_vec(),
            platform,
            start_body,
            packet,
        })
    }

    /// The 276-byte CPIM request packet.
    pub fn request(&self) -> &[u8] {
        &self.packet
    }

    /// Decrypt `ptm` with `trust_key` and return the GrandSlam state.
    pub fn finish(&self, ptm: &[u8], trust_key: &[u8; 16]) -> Result<StateBody, AdiError> {
        let end = parse_prov_end_params()?;
        if !verify_provisioning_profile_challenge(&self.challenge, &end.auth_key) {
            return Err(AdiError::InvalidFormat(
                "SPIM challenge framing or authentication is invalid".into(),
            ));
        }
        let material = decode_spim_material(&self.challenge[8..248], &end.spim)?;
        let response_key = decode_response_key(&material, &end.response_key)?;
        let intermediate = aes128_encrypt(&response_key, trust_key);
        let payload_key = aes128_encrypt(&end.key_derivation_key, &intermediate);
        let size = ptm
            .len()
            .checked_sub(55)
            .ok_or_else(|| AdiError::InvalidFormat("PTM packet too short".into()))?;
        let mut payload = vec![0u8; size];
        let mut previous: [u8; 16] = ptm[4..20].try_into().expect("ptm iv");
        let schedule = expand_aes128_key(&payload_key);
        for offset in (0..size).step_by(16) {
            let block: [u8; 16] = ptm[24 + offset..24 + offset + 16].try_into().expect("block");
            let plain = crate::store_crypto::aes_decrypt_block(&block, &schedule);
            let count = (size - offset).min(16);
            for index in 0..count {
                payload[offset + index] = plain[index] ^ previous[index];
            }
            previous = block;
        }
        let secondary_size = gsa_secondary_size_for_platform(self.platform)
            .ok_or_else(|| AdiError::InvalidFormat("unsupported platform".into()))?;
        let word = |offset: usize| -> u32 {
            u32::from_be_bytes(payload[offset..offset + 4].try_into().expect("word"))
        };
        if (self.platform != PLATFORM_MAC && self.platform != PLATFORM_WINDOWS && self.platform != PLATFORM_ANDROID)
            || payload.len() != secondary_size + 48
            || u32::from_be_bytes(self.start_body[0..4].try_into().expect("word")) != 32
            || u32::from_be_bytes(self.start_body[36..40].try_into().expect("word")) != 32
            || u64::from_be_bytes(self.start_body[132..140].try_into().expect("dsid")) != u64::MAX - 1
            || word(0) as usize != secondary_size
            || word(secondary_size + 4) != 32
        {
            return Err(AdiError::InvalidFormat(
                "unsupported fresh GrandSlam profile fields".into(),
            ));
        }
        if self.start_body[40..72] != payload[secondary_size + 8..secondary_size + 40] {
            return Err(AdiError::InvalidFormat(
                "provisioning response belongs to a different start session".into(),
            ));
        }
        let state = StateBody {
            profile: PROFILE_GRANDSLAM,
            profile_data: self.start_body[72..132].try_into().expect("profile data"),
            secondary: payload[4..4 + secondary_size].to_vec(),
            encrypted_seed: self.start_body[4..36].try_into().expect("seed"),
            extra_data: [0u8; 8],
            option: None,
        };
        state.validate()?;
        Ok(state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    fn encode_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn hardware_adjustment_vectors() {
        let cases = [
            (true,
             "d4430ec7c2a48c5efc0cf0504ff33d0d40485cac3e577977e41f8cac02a356acb6c9cea49d55b0f889e128f483555590f68e2b33c1dceef175fd7235e4d4d7717fba6ec32b9e1e6e33d8040cdb6881dbf96fd8b47d53d803c239f871eebf97384d0c0d5d19ee426a72a5bd48a13468ebea08928b7eb4315f4446244e27bf330de05f8bd1665761e2ce45f433387b86cc1e9dc7d95e814209fe15a9edcd544349a5dc7071b6fc35937a6f8d991c5ae42aebda47a3252f40377d734702a6fd0bd1cb4a861de3ed2d144ceb669d858968dfde9e047a8bdf3ef0e40bad07808a79bce0e51ba1f8befeae465a2d899ae60c0b8e27c13c5b8a41522e3e598b93022af7f535137870ef72e98fca9a2065357dea624eb76ebbad0285605ee2f658a8a0317307e52be63d05b1d8b30eeb70afb284d977e839419aeef7faa0dee827922a55f8d1821eb63745bbff77e18dd7fd3c32850f9fccd78b9fbaf567e2331aca022b13ff6fb27457d8227f1253b1d285a1288ff672d51d344bb0b18a883c12b85cb5",
             "d352ac0b33d37a6aea822af01e4f25fb5815d21bce3e08e5af883e805090d2abfbc811e8b90032350005178a3980703bd4eb587835e0c5aed80261be08977244",
             "aff6a97144159733350849888357e0e3951a48fc1a469cf18138bd5dafed098aeb98dff30abc35f01c390a5322b5a917371953235df3a72f70ac6aa3b5d1e437931710a09657879d1efecda2736fae92e9228bb7ebcbd9c8b58b210b3f7523c8321506f4004c0c4b026b9c9df805c3600ad09ddff28391a6fb7d007fbd15d1e8",
             "d4430ec7c2a48c5efc0cc0234ff33d0d40485cac3e577977e41f8cac02a356ac9dc9cea49d55b0f889e128f483555590f68e2b33c1dceef175fd7235e4d4d771b2ba6ec32b9e1e6e33d8040c42b581dbf97cd8b47d53d803c239f871eebf97384d0c0d5d19ee426a72a5bd48a13468ebea08928b7eb4315f4446244e27bf330de05f8b9b665761e2ce45f433387b86cc1e9dc7d95e814209fe15a9edcd544349a5dc70e7b6fc35937a6f8d991c5ae42aebda47a3252f40377d734702a6fd0bd1ce4a861de38b2d144ceb669d858968dfde9e047a8bdf3ef0e40bad07808a79bce0e51ba1f8befeae465a2d899ae60cec8e27c13c5b8a41522e3e598b93022af7f535137870ef72e98fca9a2065357dea624eb76ebbad0285605ee2f658a8a0317307e52be63d05b1d8b30eeb70afb284d977e839419aeef7faa0dee827922a55f8d1821eb63745bbff77e18dd7fd3c32850f9fccd78b9fbaf567e2331aca022b13ff6fb27457d8227f1253b1d285a1288ff672d51d344bb0b18a883c12b85cb5",
             "9074c67ec2dc2999fd54eaf0e8a6e70eb01432b8beea9f703d804ef93a93c1a40f1fd200a30dfdfc2770c0c3406efe02a2bf30e141b22f919de195bb3f5d3e62"),
        ];
        for (seed_case, state_hex, output_hex, params_hex, want_state, want_output) in cases {
            let mut state_vec = decode_hex(state_hex);
            let mut state = [0i64; PROV_STATE_SIZE];
            for (i, v) in state_vec.iter_mut().enumerate() { state[i] = *v as i64; }
            let output_vec = decode_hex(output_hex);
            let mut output: Vec<i64> = output_vec.iter().map(|&v| v as i64).collect();
            let params_vec = decode_hex(params_hex);
            let mut params = [0i64; 128];
            for (i, v) in params_vec.iter().enumerate() { params[i] = *v as i64; }
            if seed_case {
                adjust_hardware_seed(&mut state, &mut output, &params);
            } else {
                adjust_hardware_mixer(&mut state, &mut output, &params);
            }
            let state_bytes: Vec<u8> = state.iter().map(|&v| (v & 0xFF) as u8).collect();
            let out_bytes: Vec<u8> = output.iter().map(|&v| (v & 0xFF) as u8).collect();
            assert_eq!(encode_hex(&state_bytes), want_state);
            assert_eq!(encode_hex(&out_bytes), want_output);
        }
    }

    #[test]
    fn hardware_digest_vector() {
        let hw: [u8; 20] = std::array::from_fn(|i| i as u8);
        let start = parse_prov_start_params().unwrap();
        let params: [u8; 256] = start.hardware[..256].try_into().unwrap();
        let digest = make_provisioning_hardware_digest(&hw, &params);
        assert_eq!(encode_hex(&digest), "449ecba50794c26b710a5a59f30e417159a2349e");
    }

    const REF_SPIM: &str = "00000004000000f03ea2f4301b83567fe95f547db9efbfbe3469df821bcb33a10f792796f813c50e3ad0da465d682a191f8d81ad5a3ee4fdbcf97073bcf887e9bec4bfd976fa01d015b02b4e41be97b059acfbf69e1bf6146215c7259170758868c3178777d0053fbcec8cbbe9ffef573c1d7254126ba4a5eace963902fe1e314ce8c160c0a89aa3ed88603bc04ee00758bff7795d878fb2df56203bf0c9f8fa852a473726695953c4abc7f4b22062087823c5cc3c4cb360032ae54125b6330a2c932da1118a5ce8e2eddb51e60e0ab1851bbfda47c6d035a9597de9cf18e8534fa41e574037ba32af251e870365ca54f7b26af45bb0415c44494e53585d62676c71767b80858a8f00000034000000048f9295989b9ea1a4a7aaadb0b3b6b9bcbfc2c5c8cbced1d4d7dadde0e3e6e9eceff2f5f8fbfe0104070a0d101316191ced9281d8896f603cf15dcb7461b423f2c6070ac5a9838a16aabbcc";
    const REF_STORE_CPIM: &str = "00000004c0c3c6c9cccfd2d5d8dbdee1e4e7eaed00000090162556ff5d7674d8e1d9af045b4f86d7e39b37a9649bbd8508916f4f302781ce1de1c7fa08a3fbb74865dc8d2d7d564f2df374268f7e0c7d194d187d48028814c8d251b6cd677b1aa343e98a90ceff3f0bd689b4e0aa765006560bf33800ccc4c0dc2385007cd99652b43ecb751f561974a9212979e73bc7cdff9cbe7fd227d88f71c92d096c2aca191254e55c631f0d5a9a1d5fd14daed212464968a243857d24f2dc3cb4e493d194bf1d78f81c207600000034000000048f9295989b9ea1a4a7aaadb0b3b6b9bcbfc2c5c8cbced1d4d7dadde0e3e6e9eceff2f5f8fbfe0104070a0d101316191ced9281d8";
    const REF_STORE_PTM: &str = "00000004b1b6bbc0c5cacfd4d9dee3e8edf2f7fc000001400e447b6ed068030790ee636c7ce50a6784011c52726a6de417e022c4641259fb6fb844fd741c64e37817e5d259589e88ac7b0dd606da826f957e3d3a69329a639f1c7143504ed026d79525b30315498a893e228fb0ace2cba69f531ea2462f46b14d6a5b13e97aea77fe099ac2b51e160b51e62eb5ebcfb17f114589aa6df535f45e4a6fba1eaa580d4d530f08aa6a6ce2e1c110bdb6bed63ed24801b19090a7b576b91e1494459d781138ce233c50bf3d390bd8ff863995b715b1bd1ee4c8dfa89cfed6c4edbb093e36a316e250f00982f90eeff1e04f114a883c87c296d022521ac5deb7c8c318b97819b409a58c56fe95cd100cc5201ed622f13762405cfe4258a4dd3e3a88ebe9235379d37aae68c7b8a3673cccb73fa5a316ce38114a0da49864a2f37a282654229ce2682c845f3ae7e311976d792afda1263f291287afed9281d83ae7b4e259ef8b06e0265b542a2f7d2890a5743e50515253545556";
    const REF_ANDROID_CPIM: &str = "00000005c0c3c6c9cccfd2d5d8dbdee1e4e7eaed000000a0162556ff5d7674d8e1d9af045b4f86d7e39b37a9649bbd8508916f4f302781ce1de1c7fa08a3fbb74865dc8d2d7d564f2df374268f7e0c7d194d187d48028814c8d251b6cd677b1aa343e98a90ceff3f0bd689b4e0aa765006560bf33800ccc4c0dc2385007cd99652b43ecb751f561974a9212979e73bc7cdff9cbe7fd227d850170e1f306977cc1c65810ef3e51ea7b02cda6e8ae54ab90b0d6193e8844e4b27a31c071866071e8b62e4e99487753214e65516f368e8173abf9869ffa7ddf400000034000000048f9295989b9ea1a4a7aaadb0b3b6b9bcbfc2c5c8cbced1d4d7dadde0e3e6e9eceff2f5f8fbfe0104070a0d101316191ced9281d8";
    const REF_ANDROID_PTM: &str = "00000004b1b6bbc0c5cacfd4d9dee3e8edf2f7fc000001b01f0bd2904191dddcb1de516ddd12aad53133f51996d3f2a6f7f909ea4a9f7c6733bf2fd072639a074bc4264cbfe869ee83b2498cf27c4e33f73180ecfd71e40900f67a4b034b085888dc6b9217ebfc47b38dd36ed79e4b4a97a2fbf5f64f5c9906dd68272831dd8b1743952ebc9ab77e4dbe45700b97ecda3baa014ccfd2be2a28ec68829971a12122068a620b64b71da0f13cdb03a57eb2d70b0f9c892da018ff29675bfc1ad284c0d4b3ae825ea774a4acf11aa08957aa40635cf365d3dc530434d50aab6d084e3cc2d10445b4cef03eb81d2f7fe47ce8fac0d06a56b1e228a08ee59d601aa5f6732153581f2922ccf3d9477941dbe684db4abaf03f2fdc19cc813ad1d74542b4c067ad9bc2d677dd3b6a0e0a86f7738ce2025966532cfc1fa0920e4f064e7b727cfefe7d09d6545a4bca4887b1c5b289c4b31539b2bc6d936323883b4421c58a79827769326c854efaf5c23c96a9ea58938142c9be524dd4618838729474eadceff33282be78daaf5a75acac9135792098ed44fe5788794de6129b4fe77ac270136ca1e8cbb26d2a53c826e1f10cbfac1ed26d8de6d87ad621722c01651dc87051ec7a3e40a93c0ded9281d823b1b750b7e2237a688d6d640c86004f4b28a45f50515253545556";
    const ENT_SELECTOR: &str = "050c001a21282f363d4400525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7be";
    const HW_HASH: &str = "61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6";
    const ENT_BODY: &str = "30353a3f44494e53585d62676c71767b80858a8f94999ea3a8adb2b7bcc1c6cbd0d5dadfe4e9eef3f8fd02070c11161b20252a2f34393e43484d52575c61666b70757a7f84898e93989da2a7acb1b6bbc0c5cacf";
    const ENT_NONCE: &str = "c0c3c6c9cccfd2d5d8dbdee1e4e7eaed";
    const TRUST_KEY: &str = "e1e4e7eaedf0f3f6f9fcff0205080b0e";

    fn body_entropy() -> BodyEntropy {
        let raw = decode_hex(ENT_BODY);
        BodyEntropy {
            session_random: raw[..32].try_into().unwrap(),
            first_nonce: raw[32..52].try_into().unwrap(),
            second_nonce: raw[52..72].try_into().unwrap(),
            padding: raw[72..84].try_into().unwrap(),
            nonce: decode_hex(ENT_NONCE).try_into().unwrap(),
        }
    }

    #[test]
    fn store_provisioning_reference_vectors() {
        let challenge = decode_hex(REF_SPIM);
        let selector = decode_hex(ENT_SELECTOR);
        let hw: [u8; 20] = decode_hex(HW_HASH).try_into().unwrap();
        let session = StoreProvisioningSession::new(
            &challenge, &selector, &hw, &body_entropy(), 1743703500,
        )
        .unwrap();
        assert_eq!(encode_hex(session.request()), REF_STORE_CPIM);
        let trust: [u8; 16] = decode_hex(TRUST_KEY).try_into().unwrap();
        let state = session.finish(&decode_hex(REF_STORE_PTM), &trust).unwrap();
        assert_eq!(state.profile, PROFILE_STORE);
        assert_eq!(state.secondary.len(), 272);
        assert_eq!(
            encode_hex(&state.encrypted_seed),
            "f58bdb1dab9aecd327e9ada54111ca77323a3d8a2ce0254e891cf5e0c1a215d7"
        );
        let profile = crate::store_adi::StoreProfile {
            state,
            storefront: "143441-1,29".into(),
            store_guid: "AABBCCDDEEFF".into(),
            device_id: String::new(),
            android_id: String::new(),
            user_agent: String::new(),
        };
        let headers = profile.headers(58123456 * 30).unwrap();
        assert_eq!(headers.otp_b64, "AAAABAAAABDmt8jpSabAenwxGyG/rTLE");
        assert_eq!(
            headers.mid_b64,
            "xSAJJadUzk9+/S7R0g0a8KAg2djQ1drf5Onu8/j9AgcMERYbICUqLzQ5PkNITVJXXGFma3B1en+EiY6T"
        );
    }

    #[test]
    fn android_provisioning_reference_vectors() {
        let challenge = decode_hex(REF_SPIM);
        let selector = decode_hex(ENT_SELECTOR);
        let hw: [u8; 20] = decode_hex(HW_HASH).try_into().unwrap();
        let session = GrandSlamProvisioningSession::new_android(
            &challenge, &selector, &hw, &body_entropy(), 1743703500,
        )
        .unwrap();
        assert_eq!(encode_hex(session.request()), REF_ANDROID_CPIM);
        let trust: [u8; 16] = decode_hex(TRUST_KEY).try_into().unwrap();
        let state = session.finish(&decode_hex(REF_ANDROID_PTM), &trust).unwrap();
        assert_eq!(state.profile, PROFILE_GRANDSLAM);
        assert_eq!(state.secondary.len(), 384);
    }
}
