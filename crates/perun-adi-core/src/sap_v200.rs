#![allow(clippy::needless_range_loop, clippy::type_complexity, clippy::chunks_exact_to_as_chunks, clippy::too_many_arguments, clippy::manual_range_contains, clippy::needless_borrow, clippy::redundant_closure, clippy::unnecessary_cast, clippy::single_char_pattern)]
// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust FairPlay SAP v200 session for the Android Apple Music lane.
//!
//! Android Store requests (`authenticateAccount`, signed Store endpoints)
//! carry `X-Apple-ActionSignature`, computed by SAP 200 over the request
//! body. This module implements the complete exchange without Apple's
//! `CommerceKit`/`CoreFP` images and without any emulator:
//!
//! 1. parse Apple's `sign-sap-setup-cert` container (DER certificate chain);
//! 2. build the 354-byte initial `sign-sap-setup-buffer` request
//!    (RSA-2048 OAEP-SHA1 + AES-CBC payload + HMAC-SHA1);
//! 3. decode the 1428-byte setup reply (stream/AES key-material decoder,
//!    control-program MAC key recovery) into a session blob;
//! 4. sign request bodies as `2 || nonce || CBC-MAC || blob_len || blob`.
//!
//! The constants are the live-verified Android SAP 200 tables in
//! [`crate::store_adi_tables`].

use crate::store_adi_tables::{
    SAP_AES_INV_SBOX, SAP_AES_SBOX, SAP_DECODER_CONSTANTS, SAP_INITIAL_KEY_STREAM,
    SAP_KEY_MATERIAL_MASK, SAP_KEY_STREAM_COEFFS, SAP_MAC_DIVISORS, SAP_MAC_OFFSETS,
    SAP_MAC_PAIRS, SAP_MAC_RCON, SAP_MAC_ROWS, SAP_MAC_RAW_SOURCES, SAP_MAC_WIDTHS,
    SAP_PAIR_OUTPUTS, SAP_PAIR_PERMUTATION, SAP_PAIR_SOURCES, SAP_PAYLOAD_PADDING,
    SAP_PROFILE_PATTERN,
};
use crate::store_adi::AdiError;
use crate::store_crypto::{
    aes128_encrypt, aes_mix_columns, expand_aes128_key, hmac_sha1, rsa_public_raw, sha1,
    sha1_parts,
};

/// Length of the initial SAP setup request.
pub const SAP_INITIAL_PACKET_LEN: usize = 354;
/// Length of the SAP setup reply.
pub const SAP_REPLY_LEN: usize = 1428;
/// Length of the setup reply key material.
pub const SAP_MATERIAL_LEN: usize = 1248;
/// Offset of the server ticket inside the setup reply.
pub const SAP_TICKET_OFFSET: usize = 1269;
/// Length of the profile certificate inside the SAP blob.
pub const SAP_PROFILE_CERT_LEN: usize = 256;
/// Android Apple Music SAP device type.
pub const SAP_ANDROID_DEVICE_TYPE: u32 = 66;

/// SAP session entropy (all inputs fixed by the caller or random).
#[derive(Clone)]
pub struct SapEntropy {
    /// 104 bytes.
    pub initial: [u8; 104],
    /// 33 bytes.
    pub profile: [u8; 33],
    /// 16 nonzero bytes.
    pub certificate: [u8; 16],
}

impl SapEntropy {
    /// Generate entropy from `/dev/urandom`.
    pub fn random() -> Result<Self, AdiError> {
        let mut initial = [0u8; 104];
        let mut profile = [0u8; 33];
        let mut certificate = [0u8; 16];
        let mut source = std::fs::File::open("/dev/urandom")
            .map_err(|e| AdiError::Crypto(format!("random: {e}")))?;
        use std::io::Read;
        source
            .read_exact(&mut initial)
            .and_then(|()| source.read_exact(&mut profile))
            .and_then(|()| source.read_exact(&mut certificate))
            .map_err(|e| AdiError::Crypto(format!("random: {e}")))?;
        for byte in certificate.iter_mut() {
            while *byte == 0 {
                source
                    .read_exact(std::slice::from_mut(byte))
                    .map_err(|e| AdiError::Crypto(format!("random: {e}")))?;
            }
        }
        Ok(SapEntropy {
            initial,
            profile,
            certificate,
        })
    }
}

/// A minimal DER TLV reader for the SAP certificate fields we need.
struct Der<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Der<'a> {
    fn new(data: &'a [u8]) -> Self {
        Der { data, pos: 0 }
    }

    fn read_tlv(&mut self) -> Result<(u8, &'a [u8]), AdiError> {
        if self.pos + 2 > self.data.len() {
            return Err(AdiError::InvalidFormat("truncated DER".into()));
        }
        let tag = self.data[self.pos];
        self.pos += 1;
        let first = self.data[self.pos];
        self.pos += 1;
        let (len, header) = if first & 0x80 == 0 {
            (first as usize, 0)
        } else {
            let count = (first & 0x7f) as usize;
            if count == 0 || count > 4 || self.pos + count > self.data.len() {
                return Err(AdiError::InvalidFormat("bad DER length".into()));
            }
            let mut len = 0usize;
            for _ in 0..count {
                len = (len << 8) | self.data[self.pos] as usize;
                self.pos += 1;
            }
            (len, count)
        };
        let _ = header;
        if len > self.data.len() - self.pos {
            return Err(AdiError::InvalidFormat("DER length exceeds input".into()));
        }
        let value = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Ok((tag, value))
    }

    fn expect(&mut self, want: u8) -> Result<&'a [u8], AdiError> {
        let (tag, value) = self.read_tlv()?;
        if tag != want {
            return Err(AdiError::InvalidFormat(format!(
                "expected DER tag 0x{want:02x}, got 0x{tag:02x}"
            )));
        }
        Ok(value)
    }
}

/// Extract the RSA-2048 modulus and 8-byte serial from Apple's SAP cert container.
pub fn parse_sap_certificate(data: &[u8]) -> Result<([u8; 256], [u8; 8]), AdiError> {
    if data.len() < 6 || data[0] != 1 {
        return Err(AdiError::InvalidFormat(
            "unsupported SAP certificate container".into(),
        ));
    }
    let count = data[1] as usize;
    if count == 0 || count > 8 {
        return Err(AdiError::InvalidFormat(
            "unsupported SAP certificate count".into(),
        ));
    }
    let mut offset = 2;
    let mut leaf: &[u8] = &[];
    for _ in 0..count {
        if data.len() - offset < 4 {
            return Err(AdiError::InvalidFormat(
                "truncated SAP certificate length".into(),
            ));
        }
        let length =
            u32::from_be_bytes(data[offset..offset + 4].try_into().expect("length")) as usize;
        offset += 4;
        if length == 0 || length > data.len() - offset {
            return Err(AdiError::InvalidFormat(
                "truncated SAP certificate data".into(),
            ));
        }
        leaf = &data[offset..offset + length];
        offset += length;
    }
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signature }
    let mut outer = Der::new(leaf);
    let certificate = outer.expect(0x30)?;
    let mut cert_reader = Der::new(certificate);
    let tbs = cert_reader.expect(0x30)?;
    let mut tbs_reader = Der::new(tbs);
    // Optional explicit [0] version.
    let (tag, value) = tbs_reader.read_tlv()?;
    let serial: &[u8] = if tag == 0xa0 {
        tbs_reader.expect(0x02)?
    } else if tag == 0x02 {
        value
    } else {
        return Err(AdiError::InvalidFormat(
            "unexpected TBSCertificate start".into(),
        ));
    };
    // signature AlgorithmIdentifier, issuer, validity, subject.
    let _ = tbs_reader.expect(0x30)?;
    let _ = tbs_reader.expect(0x30)?;
    let _ = tbs_reader.expect(0x30)?;
    let _ = tbs_reader.expect(0x30)?;
    // subjectPublicKeyInfo ::= SEQUENCE { algorithm, subjectPublicKey BIT STRING }
    let spki = tbs_reader.expect(0x30)?;
    let mut spki_reader = Der::new(spki);
    let _ = spki_reader.expect(0x30)?;
    let bit_string = spki_reader.expect(0x03)?;
    if bit_string.is_empty() || bit_string[0] != 0 {
        return Err(AdiError::InvalidFormat(
            "bad subjectPublicKey BIT STRING".into(),
        ));
    }
    let rsa_key = &bit_string[1..];
    let mut key_reader = Der::new(rsa_key);
    let key_seq = key_reader.expect(0x30)?;
    let mut key_fields = Der::new(key_seq);
    let modulus_bytes = key_fields.expect(0x02)?;
    let exponent_bytes = key_fields.expect(0x02)?;
    if unsigned_be(exponent_bytes) != 65537 {
        return Err(AdiError::InvalidFormat(
            "SAP certificate key is not RSA e=65537".into(),
        ));
    }
    let modulus_bytes: &[u8] = modulus_bytes
        .strip_prefix(&[0u8][..])
        .filter(|stripped| stripped.len() == 256)
        .unwrap_or(modulus_bytes);
    if modulus_bytes.len() > 256 {
        return Err(AdiError::InvalidFormat(
            "SAP certificate key is larger than RSA-2048".into(),
        ));
    }
    let mut modulus = [0u8; 256];
    modulus[256 - modulus_bytes.len()..].copy_from_slice(modulus_bytes);
    if modulus[0] & 0x80 == 0 || modulus[255] & 1 == 0 {
        return Err(AdiError::InvalidFormat(
            "SAP certificate key is not an odd 2048-bit modulus".into(),
        ));
    }
    let mut identifier = [0u8; 8];
    if serial.len() >= 8 {
        identifier.copy_from_slice(&serial[..8]);
    } else {
        identifier[8 - serial.len()..].copy_from_slice(serial);
    }
    Ok((modulus, identifier))
}

fn unsigned_be(bytes: &[u8]) -> u64 {
    let trimmed = bytes
        .iter()
        .position(|&b| b != 0)
        .map(|i| &bytes[i..])
        .unwrap_or(&[]);
    let mut value = 0u64;
    for &byte in trimmed {
        value = value.saturating_mul(256).saturating_add(byte as u64);
    }
    value
}

/// MGF1 with SHA-1.
fn mgf1_sha1(seed: &[u8], length: usize) -> Vec<u8> {
    let mut output = Vec::with_capacity(length + 20);
    let mut counter = 0u32;
    while output.len() < length {
        let mut input = seed.to_vec();
        input.extend_from_slice(&counter.to_be_bytes());
        output.extend_from_slice(&sha1(&input));
        counter += 1;
    }
    output.truncate(length);
    output
}

/// Encode a short message with RSAES-OAEP (SHA-1, empty label) into a 256-byte block.
pub fn encode_initial_oaep(message: &[u8], seed: &[u8]) -> Result<[u8; 256], AdiError> {
    if message.len() > 214 || seed.len() != 20 {
        return Err(AdiError::InvalidFormat(
            "OAEP expects message <= 214 bytes and a 20-byte seed".into(),
        ));
    }
    let mut encoded = [0u8; 256];
    let label_hash = sha1(&[]);
    let database_len = 235usize;
    {
        let database = &mut encoded[21..];
        database[..20].copy_from_slice(&label_hash);
        database[database_len - message.len() - 1] = 1;
        database[database_len - message.len()..].copy_from_slice(message);
    }
    let db_mask = mgf1_sha1(seed, database_len);
    for (byte, mask) in encoded[21..].iter_mut().zip(db_mask.iter()) {
        *byte ^= *mask;
    }
    let seed_mask = mgf1_sha1(&encoded[21..], 20);
    for (index, byte) in encoded[1..21].iter_mut().enumerate() {
        *byte = seed[index] ^ seed_mask[index];
    }
    Ok(encoded)
}

/// Build the 48-byte encrypted initial payload.
pub fn encrypt_initial_payload(
    loader_key: &[u8; 16],
    payload_nonce: &[u8; 16],
    padding: &[u8; 11],
    transport_key: &[u8; 16],
    iv: &[u8; 16],
    device_type: u32,
) -> [u8; 48] {
    let mut plaintext = [0u8; 48];
    plaintext[0] = 2;
    plaintext[1..5].copy_from_slice(&device_type.to_be_bytes());
    plaintext[5..21].copy_from_slice(loader_key);
    plaintext[21..37].copy_from_slice(payload_nonce);
    plaintext[37..48].copy_from_slice(padding);
    let schedule = expand_aes128_key(transport_key);
    let mut previous = *iv;
    let mut ciphertext = [0u8; 48];
    for offset in (0..48).step_by(16) {
        let mut block = [0u8; 16];
        for index in 0..16 {
            block[index] = plaintext[offset + index] ^ previous[index];
        }
        previous = crate::store_crypto::aes_encrypt_block(&block, &schedule);
        ciphertext[offset..offset + 16].copy_from_slice(&previous);
    }
    ciphertext
}

/// Assemble the 354-byte initial SAP request packet.
pub fn assemble_initial_request(
    key_identifier: &[u8; 8],
    rsa_block: &[u8; 256],
    iv: &[u8; 16],
    encrypted: &[u8; 48],
    authentication_key: &[u8; 20],
) -> [u8; SAP_INITIAL_PACKET_LEN] {
    let mut packet = [0u8; SAP_INITIAL_PACKET_LEN];
    packet[0] = 1;
    packet[1] = 8;
    packet[2..10].copy_from_slice(key_identifier);
    packet[10..266].copy_from_slice(rsa_block);
    packet[266..282].copy_from_slice(iv);
    packet[285] = 48;
    packet[286..334].copy_from_slice(encrypted);
    let mac = hmac_sha1(authentication_key, encrypted);
    packet[334..354].copy_from_slice(&mac);
    packet
}

fn make_profile_certificate() -> [u8; SAP_PROFILE_CERT_LEN] {
    let mut certificate = [0u8; SAP_PROFILE_CERT_LEN];
    for (index, byte) in certificate.iter_mut().enumerate() {
        *byte = SAP_PROFILE_PATTERN[index % SAP_PROFILE_PATTERN.len()];
    }
    certificate
}

fn make_profile_info(entropy: &[u8; 33]) -> Vec<u8> {
    let len = 16 + (entropy[32] as usize % 17);
    entropy[..len].to_vec()
}

/// Assemble the SAP session blob (`448` or `464` bytes) carried by a signature.
pub fn make_sap_session_blob(
    certificate: &[u8; SAP_PROFILE_CERT_LEN],
    profile_info: &[u8],
    profile_key: &[u8; 16],
    server_ticket: &[u8], // 159 bytes
    device_type: u32,
) -> Result<Vec<u8>, AdiError> {
    if profile_info.len() < 16
        || profile_info.len() > 32
        || server_ticket.len() != 159
    {
        return Err(AdiError::InvalidFormat(
            "invalid SAP session blob inputs".into(),
        ));
    }
    let size = (432 + profile_info.len() + 15) & !15;
    let mut out = vec![0u8; size];
    let mut cursor = 0usize;
    let put_u32 = |out: &mut Vec<u8>, cursor: &mut usize, value: u32| {
        out[*cursor..*cursor + 4].copy_from_slice(&value.to_be_bytes());
        *cursor += 4;
    };
    let put_bytes = |out: &mut Vec<u8>, cursor: &mut usize, bytes: &[u8]| {
        out[*cursor..*cursor + bytes.len()].copy_from_slice(bytes);
        *cursor += bytes.len();
    };
    out[cursor] = 3;
    cursor += 1;
    put_u32(&mut out, &mut cursor, device_type);
    put_u32(&mut out, &mut cursor, certificate.len() as u32);
    put_bytes(&mut out, &mut cursor, certificate);
    put_u32(&mut out, &mut cursor, profile_info.len() as u32);
    let mut first_block = [0u8; 16];
    first_block.copy_from_slice(&profile_info[..16]);
    let encrypted = aes128_encrypt(profile_key, &first_block);
    put_bytes(&mut out, &mut cursor, &encrypted);
    put_bytes(&mut out, &mut cursor, &profile_info[16..]);
    put_u32(&mut out, &mut cursor, server_ticket.len() as u32);
    put_bytes(&mut out, &mut cursor, server_ticket);
    Ok(out)
}

/// A live SAP session (request built, then finished with the server reply).
pub struct SapSession {
    request: [u8; SAP_INITIAL_PACKET_LEN],
    loader: [u8; 16],
    setup_nonce: [u8; 16],
    profile: Vec<u8>,
    certificate: [u8; SAP_PROFILE_CERT_LEN],
    mac_key: Option<[u8; 16]>,
    blob: Option<Vec<u8>>,
}

impl SapSession {
    /// Create a new SAP session request from Apple's certificate container.
    pub fn new(certificate_container: &[u8], entropy: &SapEntropy) -> Result<Self, AdiError> {
        let (modulus, identifier) = parse_sap_certificate(certificate_container)?;
        let mut loader = [0u8; 16];
        loader.copy_from_slice(&entropy.initial[56..72]);
        let mut setup_nonce = [0u8; 16];
        setup_nonce.copy_from_slice(&entropy.initial[72..88]);
        let profile = make_profile_info(&entropy.profile);
        let certificate = make_profile_certificate();
        let oaep = encode_initial_oaep(&entropy.initial[..36], &entropy.initial[36..56])?;
        let rsa_block: [u8; 256] = rsa_public_raw(&oaep, &modulus)
            .map_err(AdiError::Crypto)?
            .try_into()
            .map_err(|_| AdiError::Crypto("RSA output length".into()))?;
        let mut transport_key = [0u8; 16];
        transport_key.copy_from_slice(&entropy.initial[..16]);
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&entropy.initial[88..104]);
        let mut payload_nonce = [0u8; 16];
        payload_nonce.copy_from_slice(&entropy.initial[72..88]);
        let encrypted = encrypt_initial_payload(
            &loader,
            &payload_nonce,
            &SAP_PAYLOAD_PADDING,
            &transport_key,
            &iv,
            SAP_ANDROID_DEVICE_TYPE,
        );
        // Note: the SAP v200 initial payload carries loader_key + payload_nonce,
        // not the setup nonce. `entropy.initial[56..72]` is the loader key and
        // `entropy.initial[72..88]` is the setup nonce in the reference; the
        // payload nonce is the same 16 bytes as the setup nonce (verified
        // against the reference request vector).
        let mut authentication_key = [0u8; 20];
        authentication_key.copy_from_slice(&entropy.initial[16..36]);
        let request = assemble_initial_request(
            &identifier,
            &rsa_block,
            &iv,
            &encrypted,
            &authentication_key,
        );
        Ok(SapSession {
            request,
            loader,
            setup_nonce,
            profile,
            certificate,
            mac_key: None,
            blob: None,
        })
    }

    /// The 354-byte initial request buffer.
    pub fn request(&self) -> &[u8; SAP_INITIAL_PACKET_LEN] {
        &self.request
    }

    /// Whether the reply was accepted and the session can sign.
    pub fn ready(&self) -> bool {
        self.blob.is_some()
    }

    /// Complete the session from the 1428-byte `sign-sap-setup-buffer` reply.
    pub fn finish(&mut self, reply: &[u8]) -> Result<(), AdiError> {
        if self.ready() {
            return Err(AdiError::InvalidFormat(
                "SAP session already established".into(),
            ));
        }
        if reply.len() != SAP_REPLY_LEN
            || reply[0] != 2
            || reply[17] != 0
            || reply[18] != 0
            || reply[19] != 4
            || reply[20] != 0xe0
        {
            return Err(AdiError::InvalidFormat(
                "unsupported SAP setup reply framing".into(),
            ));
        }
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&reply[1..17]);
        let mut input_mask = [0u8; 16];
        input_mask.copy_from_slice(&SAP_DECODER_CONSTANTS[0..16]);
        let mut output_mask = [0u8; 16];
        output_mask.copy_from_slice(&SAP_DECODER_CONSTANTS[16..32]);
        let mut position_mask = [0u8; 16];
        position_mask.copy_from_slice(&SAP_DECODER_CONSTANTS[32..48]);
        let logical = decode_key_material(
            &reply[21..21 + SAP_MATERIAL_LEN],
            &self.loader,
            &iv,
            &input_mask,
            &output_mask,
        )?;
        let fields = parse_key_material_fields(&logical, &position_mask)?;
        if fields.final_field != self.setup_nonce {
            return Err(AdiError::InvalidFormat(
                "SAP reply does not match the setup nonce".into(),
            ));
        }
        let mac_key = recover_mac_key_from_field(&fields.large_fields[1])?;
        let blob = make_sap_session_blob(
            &self.certificate,
            &self.profile,
            &fields.small_fields[2],
            &reply[SAP_TICKET_OFFSET..],
            SAP_ANDROID_DEVICE_TYPE,
        )?;
        self.mac_key = Some(mac_key);
        self.blob = Some(blob);
        Ok(())
    }

    /// Compute the `X-Apple-ActionSignature` bytes with a random nonce.
    pub fn sign(&self, body: &[u8]) -> Result<Vec<u8>, AdiError> {
        let mut nonce = [0u8; 16];
        let mut source = std::fs::File::open("/dev/urandom")
            .map_err(|e| AdiError::Crypto(format!("random: {e}")))?;
        use std::io::Read;
        source
            .read_exact(&mut nonce)
            .map_err(|e| AdiError::Crypto(format!("random: {e}")))?;
        self.sign_with_nonce(body, &nonce)
    }

    /// Compute the deterministic signature for a body and 16-byte nonce.
    pub fn sign_with_nonce(&self, body: &[u8], nonce: &[u8; 16]) -> Result<Vec<u8>, AdiError> {
        let mac_key = self
            .mac_key
            .as_ref()
            .ok_or_else(|| AdiError::InvalidFormat("SAP session not established".into()))?;
        let blob = self
            .blob
            .as_ref()
            .ok_or_else(|| AdiError::InvalidFormat("SAP session not established".into()))?;
        sign_sap_request(mac_key, nonce, blob, body)
    }
}

/// Compute a SAP request signature from raw session material.
pub fn sign_sap_request(
    session_key: &[u8; 16],
    nonce: &[u8; 16],
    session_blob: &[u8],
    body: &[u8],
) -> Result<Vec<u8>, AdiError> {
    if session_blob.len() != 448 && session_blob.len() != 464 {
        return Err(AdiError::InvalidFormat(
            "unsupported SAP session blob length".into(),
        ));
    }
    if body.len() > (1 << 20) {
        return Err(AdiError::InvalidFormat("SAP request body too large".into()));
    }
    let digest = sha1_parts(&[session_blob, body]);
    let mut message = [0u8; 32];
    message[..20].copy_from_slice(&digest);
    let schedule = expand_aes128_key(session_key);
    let mut previous = *nonce;
    for offset in (0..32).step_by(16) {
        let mut block = [0u8; 16];
        for index in 0..16 {
            block[index] = previous[index] ^ message[offset + index];
        }
        // Inverse AES CBC-MAC: AES decrypt.
        previous = crate::store_crypto::aes_decrypt_block(&block, &schedule);
    }
    let mut output = Vec::with_capacity(37 + session_blob.len());
    output.push(2);
    output.extend_from_slice(nonce);
    output.extend_from_slice(&previous);
    output.extend_from_slice(&(session_blob.len() as u32).to_be_bytes());
    output.extend_from_slice(session_blob);
    Ok(output)
}

/// Stream-decode and AES-decode the 1248-byte SAP key material.
fn decode_key_material(
    input: &[u8],
    loader: &[u8; 16],
    iv: &[u8; 16],
    input_mask: &[u8; 16],
    output_mask: &[u8; 16],
) -> Result<Vec<u8>, AdiError> {
    if input.len() != SAP_MATERIAL_LEN {
        return Err(AdiError::InvalidFormat(format!(
            "expected {SAP_MATERIAL_LEN} bytes of SAP key material, got {}",
            input.len()
        )));
    }
    // Stage 1: unmask and stream-decode.
    let mut staged = vec![0u8; SAP_MATERIAL_LEN];
    let mut state = KeyStreamState::initial();
    for (index, &byte) in input.iter().enumerate() {
        let unmasked = byte ^ SAP_KEY_MATERIAL_MASK[index % SAP_KEY_MATERIAL_MASK.len()];
        let (output, next) = decode_key_stream_byte(state, unmasked);
        staged[index] = output;
        state = next;
    }
    // Stage 2: stream feedback + AES-128 CBC-like decrypt.
    state = KeyStreamState::initial();
    let mut output = vec![0u8; SAP_MATERIAL_LEN];
    let schedule = expand_aes128_key(loader);
    let mut previous = *iv;
    for offset in (0..SAP_MATERIAL_LEN).step_by(16) {
        let mut ciphertext = [0u8; 16];
        for index in 0..16 {
            let decoded = staged[offset + index] ^ (state.first as u8);
            state = decode_key_stream_byte(state, decoded).1;
            ciphertext[index] = decoded ^ input_mask[index];
        }
        let plaintext = crate::store_crypto::aes_decrypt_block(&ciphertext, &schedule);
        for index in 0..16 {
            output[offset + index] = plaintext[index] ^ previous[index] ^ output_mask[index];
        }
        previous = ciphertext;
    }
    Ok(output)
}

#[derive(Clone, Copy)]
struct KeyStreamState {
    first: u32,
    second: u32,
    third: u32,
    fourth: u32,
}

impl KeyStreamState {
    fn initial() -> Self {
        KeyStreamState {
            first: SAP_INITIAL_KEY_STREAM[0],
            second: SAP_INITIAL_KEY_STREAM[1],
            third: SAP_INITIAL_KEY_STREAM[2],
            fourth: SAP_INITIAL_KEY_STREAM[3],
        }
    }
}

fn decode_key_stream_byte(state: KeyStreamState, value: u8) -> (u8, KeyStreamState) {
    let KeyStreamState {
        first: a,
        second: b,
        third: c,
        fourth: d,
    } = state;
    let mixed = a
        .wrapping_add((value as u32).wrapping_mul(SAP_KEY_STREAM_COEFFS[0]))
        .wrapping_add(SAP_KEY_STREAM_COEFFS[1]);
    let reduced = mixed ^ (mixed % 257);
    let combined = reduced.wrapping_add(b).wrapping_sub(c);
    let feedback = (combined ^ d).wrapping_add(SAP_KEY_STREAM_COEFFS[2]);
    let first = b
        .wrapping_add(feedback)
        .wrapping_add(c)
        .wrapping_sub(d ^ feedback)
        ^ SAP_KEY_STREAM_COEFFS[3];
    (
        value ^ (a as u8),
        KeyStreamState {
            first,
            second: b.wrapping_add(feedback) ^ first,
            third: (c ^ feedback).wrapping_sub(first),
            fourth: (d ^ feedback).wrapping_sub(first),
        },
    )
}

struct KeyMaterialFields {
    small_fields: [[u8; 16]; 3],
    large_fields: [Vec<u8>; 2],
    final_field: [u8; 16],
}

fn parse_key_material_fields(
    material: &[u8],
    position_mask: &[u8; 16],
) -> Result<KeyMaterialFields, AdiError> {
    if material.len() != SAP_MATERIAL_LEN {
        return Err(AdiError::InvalidFormat(
            "expected 1248 bytes of SAP key material".into(),
        ));
    }
    let mut offset = 0usize;
    let read_byte = |offset: &mut usize, material: &[u8]| -> u8 {
        let value = material[*offset] ^ position_mask[*offset % 16];
        *offset += 1;
        value
    };
    let read_field = |offset: &mut usize, want: usize| -> Result<Vec<u8>, AdiError> {
        if *offset + 4 > material.len() {
            return Err(AdiError::InvalidFormat(
                "truncated SAP material field".into(),
            ));
        }
        let mut length = 0u32;
        for _ in 0..4 {
            length = (length << 8) | read_byte(offset, material) as u32;
        }
        if length as usize != want || *offset + want > material.len() {
            return Err(AdiError::InvalidFormat(format!(
                "unexpected SAP material field length {length} (want {want})"
            )));
        }
        let mut buffer = vec![0u8; want];
        for byte in buffer.iter_mut() {
            *byte = read_byte(offset, material);
        }
        Ok(buffer)
    };
    let mut small_fields = [[0u8; 16]; 3];
    for field in small_fields.iter_mut() {
        let value = read_field(&mut offset, 16)?;
        field.copy_from_slice(&value);
    }
    let mut large_fields = [Vec::new(), Vec::new()];
    for field in large_fields.iter_mut() {
        *field = read_field(&mut offset, 576)?;
    }
    let final_value = read_field(&mut offset, 16)?;
    let mut final_field = [0u8; 16];
    final_field.copy_from_slice(&final_value);
    while offset < material.len() {
        if read_byte(&mut offset, material) != 0 {
            return Err(AdiError::InvalidFormat(
                "SAP material tail is not zero padded".into(),
            ));
        }
    }
    Ok(KeyMaterialFields {
        small_fields,
        large_fields,
        final_field,
    })
}

fn apply_byte_linear_map(columns: &[u8], value: u8) -> u8 {
    let mut result = 0u8;
    for bit in 0..8 {
        if (value >> bit) & 1 != 0 {
            result ^= columns[bit];
        }
    }
    result
}

fn mac_control_program(field: &[u8]) -> Result<[[u8; 11]; 16], AdiError> {
    if field.len() != 576 {
        return Err(AdiError::InvalidFormat("expected SAP MAC field 576".into()));
    }
    let mut program = [[0u8; 11]; 16];
    for index in 0..44 {
        let source = if index < 32 {
            224 + index
        } else {
            192 + index - 32
        };
        let value = field[source] ^ field[48 + index % 16];
        for digit in 0..4 {
            let divisor_index = (index / 16) * 4 + digit;
            program[4 * (index % 4) + digit][index / 4] =
                SAP_MAC_WIDTHS[((value % SAP_MAC_DIVISORS[divisor_index]) & 3) as usize];
        }
    }
    let seed = ((field[193] ^ field[49]) & 15) as usize;
    for column in 0..11 {
        let mut cost: usize = program.iter().map(|row| row[column] as usize).sum();
        let mut row = seed;
        while cost > 32 {
            cost -= program[row][column] as usize - 1;
            program[row][column] = 1;
            row = (row + 5) & 15;
        }
    }
    Ok(program)
}

fn prepare_mac_pair_sums(field: &[u8]) -> Result<[u8; 576], AdiError> {
    if field.len() != 576 {
        return Err(AdiError::InvalidFormat("expected SAP MAC field 576".into()));
    }
    let masks = &SAP_DECODER_CONSTANTS[596..596 + 2304];
    let program = mac_control_program(field)?;
    let mut pool = [0u8; 576];
    for stage in 0..9 {
        let mut cursor = 0usize;
        for row in 0..16 {
            let width = program[row][stage + 1] as usize;
            let mut value = 0x66u8;
            for byte in 0..width {
                value ^= field[SAP_PAIR_SOURCES[stage] + cursor + byte]
                    ^ masks[256 * stage + 16 * row + ((cursor + byte) & 15)];
            }
            pool[SAP_PAIR_OUTPUTS[stage] + 2 * SAP_PAIR_PERMUTATION[row] as usize + 1] = value;
            cursor += width;
        }
    }
    Ok(pool)
}

fn recover_mac_key_from_field(field: &[u8]) -> Result<[u8; 16], AdiError> {
    if field.len() != 576 {
        return Err(AdiError::InvalidFormat("expected SAP MAC field 576".into()));
    }
    let pool = prepare_mac_pair_sums(field)?;
    let word_bias = &SAP_DECODER_CONSTANTS[48..52];
    let mut words = [0u8; 144];
    for round in 0..9 {
        for word in 0..4 {
            let src_base = SAP_MAC_RAW_SOURCES[round * 4 + word];
            for byte in 0..4 {
                words[16 * round + 4 * word + byte] = field[src_base + byte]
                    ^ field[208 + 4 * ((round + word) % 4) + byte]
                    ^ word_bias[byte];
            }
        }
    }
    let mut observed = [[0u8; 4]; 8];
    let mut cursor = 52usize;
    for round in 0..8 {
        let mut word_columns = [[0u8; 8]; 4];
        for column in word_columns.iter_mut() {
            column.copy_from_slice(&SAP_DECODER_CONSTANTS[cursor..cursor + 8]);
            cursor += 8;
        }
        let mut pair_columns = [[0u8; 8]; 4];
        for column in pair_columns.iter_mut() {
            column.copy_from_slice(&SAP_DECODER_CONSTANTS[cursor..cursor + 8]);
            cursor += 8;
        }
        let constant = &SAP_DECODER_CONSTANTS[cursor..cursor + 4];
        cursor += 4;
        let mut transformed = [0u8; 16];
        for byte in 0..4 {
            transformed[byte] = apply_byte_linear_map(
                &word_columns[byte],
                words[16 * (8 - round) + 4 + byte],
            );
        }
        aes_mix_columns(&mut transformed);
        for byte in 0..4 {
            observed[round][byte] = transformed[byte] ^ constant[byte];
        }
        for j in 0..4 {
            let address = SAP_MAC_OFFSETS[round] + 2 * SAP_MAC_PAIRS[j] as usize;
            let total = pool[address].wrapping_add(pool[address + 1]);
            observed[round][SAP_MAC_ROWS[j] as usize] ^=
                apply_byte_linear_map(&pair_columns[j], total);
        }
    }
    // Recover the AES-128 key from observed second words of round keys 9..2.
    let mut second = [[0u8; 4]; 10];
    for (index, row) in observed.iter().enumerate() {
        second[9 - index] = *row;
    }
    let mut first = [[0u8; 4]; 10];
    for round in 3..10 {
        for byte in 0..4 {
            first[round][byte] = second[round][byte] ^ second[round - 1][byte];
        }
    }
    let last_word = |round: usize| -> [u8; 4] {
        let mut difference = [0u8; 4];
        for byte in 0..4 {
            difference[byte] = first[round + 1][byte] ^ first[round][byte];
        }
        [
            SAP_AES_INV_SBOX[difference[3] as usize],
            SAP_AES_INV_SBOX[(difference[0] ^ SAP_MAC_RCON[round + 1]) as usize],
            SAP_AES_INV_SBOX[difference[1] as usize],
            SAP_AES_INV_SBOX[difference[2] as usize],
        ]
    };
    let last3 = last_word(3);
    let last4 = last_word(4);
    let mut current = [0u8; 16];
    for byte in 0..4 {
        current[byte] = first[4][byte];
        current[4 + byte] = second[4][byte];
        current[8 + byte] = last4[byte] ^ last3[byte];
        current[12 + byte] = last4[byte];
    }
    for round in (1..=4).rev() {
        let mut previous = [0u8; 16];
        for byte in 4..16 {
            previous[byte] = current[byte] ^ current[byte - 4];
        }
        let transformed = [
            SAP_AES_SBOX[previous[13] as usize] ^ SAP_MAC_RCON[round],
            SAP_AES_SBOX[previous[14] as usize],
            SAP_AES_SBOX[previous[15] as usize],
            SAP_AES_SBOX[previous[12] as usize],
        ];
        for byte in 0..4 {
            previous[byte] = current[byte] ^ transformed[byte];
        }
        current = previous;
    }
    let schedule = expand_aes128_key(&current);
    for (index, row) in observed.iter().enumerate() {
        if row[..] != schedule[9 - index][4..8] {
            return Err(AdiError::InvalidFormat(
                "SAP material does not form a valid AES-128 key schedule".into(),
            ));
        }
    }
    Ok(current)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(value: &[u8]) -> String {
        value.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn oaep_and_initial_payload_vectors() {
        let msg: Vec<u8> = (0..36).map(|i| i as u8).collect();
        let seed: Vec<u8> = (0..20).map(|i| i as u8).collect();
        let oaep = encode_initial_oaep(&msg, &seed).unwrap();
        let digest = perun_warm::sha256::digest(&oaep);
        assert_eq!(
            hex(&digest),
            "4400cab9404347548e920cf6ecaf094e525f4fc9e0be8ff60d4d73e9dcbf1f45"
        );
        let b: Vec<u8> = (0..64).map(|i| i as u8).collect();
        let mut loader = [0u8; 16];
        loader.copy_from_slice(&b[0..16]);
        let mut payload_nonce = [0u8; 16];
        payload_nonce.copy_from_slice(&b[16..32]);
        let mut padding = [0u8; 11];
        padding.copy_from_slice(&b[0..11]);
        let mut transport = [0u8; 16];
        transport.copy_from_slice(&b[32..48]);
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&b[48..64]);
        let encrypted = encrypt_initial_payload(
            &loader,
            &payload_nonce,
            &padding,
            &transport,
            &iv,
            66,
        );
        assert_eq!(
            hex(&encrypted),
            "6968e23d9728cbbe0b54e1f5e1e77911d9a902ee38abb94e95b5754650020b1d\
             b53f46ce8889b6b7efdf3cab02bb4522"
        );
    }

    #[test]
    fn sign_vector() {
        let mut session_key = [0u8; 16];
        let mut nonce = [0u8; 16];
        for i in 0..16 {
            session_key[i] = (i + 1) as u8;
            nonce[i] = (i + 17) as u8;
        }
        let blob: Vec<u8> = (0..448).map(|i| ((i * 7) & 0xff) as u8).collect();
        let sig = sign_sap_request(&session_key, &nonce, &blob, b"<plist>hello</plist>").unwrap();
        let digest = perun_warm::sha256::digest(&sig);
        assert_eq!(
            hex(&digest),
            "9d6006a26b66d9ee19eede664414c66f8c1d0448bd9f1846ad6336cabd9a41a9"
        );
    }

    // Public Apple sign-sap-setup-cert container (from
    // https://s.mzstatic.com/sap/setupCert.plist, fetched 2026-12-21).
const SAP_CERT_PLIST_B64: &str = "\
    AQIAAAQWMIIEEjCCAvqgAwIBAgIBHDANBgkqhkiG9w0BAQUFADBiMQswCQYDVQQGEwJVUzETMBEGA1UEChMKQXBwbGUgSW5j\
    LjEmMCQGA1UECxMdQXBwbGUgQ2VydGlmaWNhdGlvbiBBdXRob3JpdHkxFjAUBgNVBAMTDUFwcGxlIFJvb3QgQ0EwHhcNMTEw\
    MTI2MTkwMTM0WhcNMTkwMTI2MTkwMTM0WjCBhTELMAkGA1UEBhMCVVMxEzARBgNVBAoMCkFwcGxlIEluYy4xJjAkBgNVBAsM\
    HUFwcGxlIENlcnRpZmljYXRpb24gQXV0aG9yaXR5MTkwNwYDVQQDDDBBcHBsZSBTeXN0ZW0gSW50ZWdyYXRpb24gQ2VydGlm\
    aWNhdGlvbiBBdXRob3JpdHkwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDa4A+Yl8tYKYYqC7ieGVoxwy0OaixS\
    Ae4dA/uCQWnNUCY2ercMbw45A7jUGFajCLI8w/s2QeTXyGdgMgtOMn2H9/3NU7AauvwfbMlFB62COPOofMROwrFW2T6ybW0E\
    QRrBmkfArBV8LXiRqweiZbF6g92YS3dA2O5Q68drWAgGl1dVfSf4Cua1Feenk/nxgOZCeT8W0zKdEXZBKQoxCe8PW/jzp6n3\
    Ug27+C10rKZJHx/OewWnhT2+z6KnqiOFZv7FFhJ+W+Ixd5ECCd9+fuSK4OxBrBcsBOC8eaSJeEQGiztLoLyE4rCCtTK+BBwD\
    7YI+dTcUz3WfgjFtzwkUhtEnAgMBAAGjga4wgaswDgYDVR0PAQH/BAQDAgGGMA8GA1UdEwEB/wQFMAMBAf8wHQYDVR0OBBYE\
    FPAwc2Py7x2szOYJMsH6eXqxaVBoMB8GA1UdIwQYMBaAFCvQaUeUdgn+9GuNLkCm90dNfwheMDYGA1UdHwQvMC0wK6ApoCeG\
    JWh0dHA6Ly93d3cuYXBwbGUuY29tL2FwcGxlY2Evcm9vdC5jcmwwEAYKKoZIhvdjZAYCBAQCBQAwDQYJKoZIhvcNAQEFBQAD\
    ggEBAD17j60fDCKKm0ujz/grsB9o4Qz3nCSDFgMt07Ko0EPorzyXJsit1SzETFVTAUnQ4rT75tty0Zi7/JvITrePzGWGf0S5\
    2icqTt/L39N930Fx+LPAHaIKM7nsK8Vzcvvhyl2OLzT0a8RPD8iKrA/7byVut66Ox+QCuCBOXVZMSZexJHR+yZOTNIyZ0afA\
    HNPUwq5p65+fV+Jox8rVxSKCZEFY/njRysH5NmprRPezhnJ6ZEAXMZ28rHXw+jNR5b0Balg/8ACumVwKwsnpXhyHAuygCFVB\
    KpuMZIWOUAPN4BGvznIZ61Lzr5Ktky6Undav/8Am8d6UkhzZvD02zFX6ONsAAAUxMIIFLTCCBBWgAwIBAgIISnQ/0ZM7Y5Aw\
    DQYJKoZIhvcNAQEFBQAwgYUxCzAJBgNVBAYTAlVTMRMwEQYDVQQKDApBcHBsZSBJbmMuMSYwJAYDVQQLDB1BcHBsZSBDZXJ0\
    aWZpY2F0aW9uIEF1dGhvcml0eTE5MDcGA1UEAwwwQXBwbGUgU3lzdGVtIEludGVncmF0aW9uIENlcnRpZmljYXRpb24gQXV0\
    aG9yaXR5MB4XDTExMDQxNDIyMTE1NVoXDTE0MDQxMzIyMTE1NVowaTEdMBsGA1UEAwwURFJNIFRlY2hub2xvZ2llcyBBMDEx\
    JjAkBgNVBAsMHUFwcGxlIENlcnRpZmljYXRpb24gQXV0aG9yaXR5MRMwEQYDVQQKDApBcHBsZSBJbmMuMQswCQYDVQQGEwJV\
    UzCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAL4tkXdyBqnMthEsRK5gt/jeP83WbyB6RoltOli/TPr+DPipyRVP\
    qSn391cfFiPVAEcZ/d8OI8hdTc5gdxTasGug6RLkC0prjq/Tf67ZQxG1X082Vr2T1ZWZa6iYid5v3UmtM+fKN6XCb+3Gj0op\
    LqwXxTrpbfogirVOar2cIlJOdxyQj+ZCZla6NhvjBeCDMUCOMkV8zU7qtLIwIL0tEGX1wgiCUdYOljNPU1j1SMHeWruhqn47\
    Y3inQRMTBGyb/kX9p1LEqrBbEoY0S/TU1pV+BaZS1HzkoXi9YJyL0/9K8j4zLNf7oMcGFj7T+c6QZxYSBTUBrj3qUMQFUk12\
    5zUCAwEAAaOCAbowggG2MB0GA1UdDgQWBBQMbHKfljPJRvMMXWJDZxYlhrNcVDAMBgNVHRMBAf8EAjAAMB8GA1UdIwQYMBaA\
    FPAwc2Py7x2szOYJMsH6eXqxaVBoMIIBDgYDVR0gBIIBBTCCAQEwgf4GCSqGSIb3Y2QFATCB8DAoBggrBgEFBQcCARYcaHR0\
    cDovL3d3dy5hcHBsZS5jb20vYXBwbGVjYTCBwwYIKwYBBQUHAgIwgbYMgbNSZWxpYW5jZSBvbiB0aGlzIGNlcnRpZmljYXRl\
    IGJ5IGFueSBwYXJ0eSBhc3N1bWVzIGFjY2VwdGFuY2Ugb2YgdGhlIHRoZW4gYXBwbGljYWJsZSBzdGFuZGFyZCB0ZXJtcyBh\
    bmQgY29uZGl0aW9ucyBvZiB1c2UsIGNlcnRpZmljYXRlIHBvbGljeSBhbmQgY2VydGlmaWNhdGlvbiBwcmFjdGljZSBzdGF0\
    ZW1lbnRzLjAvBgNVHR8EKDAmMCSgIqAghh5odHRwOi8vY3JsLmFwcGxlLmNvbS9hc2ljYS5jcmwwDgYDVR0PAQH/BAQDAgWg\
    MBMGCiqGSIb3Y2QGDAIBAf8EAgUAMA0GCSqGSIb3DQEBBQUAA4IBAQCzR9MjeoFy1yK32EyHlabYoUy1XY+OfcDN/qZkDJj3\
    XJVKKrYVjfGtsyCQdMFaRhi9ItDUfk+GNjRC8rp6F3vaWqghiSyxQ9YlPKq+jVQGRBQbgIcSqLmso3b21KrJU3mdGcjgCwt7\
    AIV8/sZAKuSgExUOb+RVF0clhTiWRdolLcdsYTM6Bq8LkZ8Ts/7CnwN0VC6Txp9gR+vuK1YPpVni9mxqGsiA1C2U42QZAYAy\
    tXYSHC7G25kCf4coEXOZRSCaDwWs9Aft0NMeLzLstJyKKRdGI1P9ynH6FM+BNhpWdL8ej9BpdNHYsVQTb8KrHSyxiHp11wYr\
    OFZlGB58wcWr";

    #[test]
    fn certificate_container_parses() {
        let container = crate::store_adi::base64_decode(SAP_CERT_PLIST_B64).unwrap();
        let (modulus, identifier) = parse_sap_certificate(&container).unwrap();
        assert_eq!(hex(&identifier), "4a743fd1933b6390");
        assert_eq!(modulus[0], 0xbe);
    }

    #[test]
    fn initial_request_vector() {
        let container = crate::store_adi::base64_decode(SAP_CERT_PLIST_B64).unwrap();
        let mut initial = [0u8; 104];
        for (i, byte) in initial.iter_mut().enumerate() {
            *byte = (i * 3 + 1) as u8;
        }
        let mut profile = [0u8; 33];
        for (i, byte) in profile.iter_mut().enumerate() {
            *byte = (i * 5 + 2) as u8;
        }
        let mut certificate = [0u8; 16];
        for (i, byte) in certificate.iter_mut().enumerate() {
            *byte = (i + 1) as u8;
        }
        let session = SapSession::new(
            &container,
            &SapEntropy {
                initial,
                profile,
                certificate,
            },
        )
        .unwrap();
        let expected = "01084a743fd1933b6390654f8f27c8439500e6d6052ad1b4b0dcbbee85ca3cec233d7082c5a3875dfce34ee56184cd14c023fe59f9417fcbf50979e7786e51cd1f18a47dc1d1f42318957af60e35e13a146e01447c851a06632f534746999f7a730b1d36bd7c7dbcc403749a7aec833fc7dc88a8722de624be7e5d56066b5bb7e475ca2b67f84c0edc0db659e8b443930f2cb801b4e5ab89533d27529b639de980364adb95ee66ea73578ca79dc88da66c59535bd73fcbcb8ca8a417eaa38f8472912a6f660d150bf2c2188acfeb42b91c30c539e93754b8ec3ebe2686e2e03d8ad4707f423c14464593011fd2275e57a18af50febf297e600842dadcaaff521f4b133631ffcbeefcb82090c0f1215181b1e2124272a2d303336000000300abfced02cd30df36bc535195bf9ff0e1a227076d4f94bc84ba581e2086d07c1b7b331de653fb13e0d8ed1d04ac251d053ad2e45ce56f332cca3573217d5c5786b4c7088";
        assert_eq!(hex(session.request()), expected);
    }
}
