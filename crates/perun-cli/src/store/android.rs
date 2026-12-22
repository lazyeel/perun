#![allow(clippy::needless_range_loop, clippy::type_complexity, clippy::chunks_exact_to_as_chunks, clippy::too_many_arguments, clippy::manual_range_contains, clippy::needless_borrow, clippy::redundant_closure, clippy::unnecessary_cast, clippy::single_char_pattern)]
// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust Android ADI path: Android Apple Music Store provisioning,
//! FairPlay SAP v200 signing and `authenticateAccount` login, plus the
//! Android GrandSlam provisioning fallback.
//!
//! This lane uses no Apple binary, no Bionic linker, no capture and no
//! subprocess. It is the production replacement for the native Android
//! oracle used during the research campaign:
//!
//! * Android Store ADI profile (`X-Apple-AMD` / `X-Apple-AMD-M`) is
//!   provisioned through `gsa.apple.com/grandslam/GsService2/lookup` ->
//!   `midStartProvisioning` -> the bag's `amd-finish-provisioning`;
//! * the Store request signature is produced by the pure-Rust SAP v200
//!   session (`sign-sap-setup-cert` + `sign-sap-setup`);
//! * the login posts to the bag's `authenticateAccount`
//!   (`auth.itunes.apple.com/auth/v1/native`) and persists the Store
//!   session;
//! * the Android GrandSlam profile (384-byte secondary, `X-Apple-I-MD`)
//!   is provisioned through `midFinishProvisioning` as a fallback identity.
//!
//! All state files are private (`0600` in a `0700` directory).

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use perun_adi_core::sap_v200::{SapEntropy, SapSession};
use perun_adi_core::store_adi::{
    base64_decode, base64_encode, AdiError, AndroidProfile, StateBody, StoreProfile,
    ENCRYPTED_SEED_LEN, EXTRA_DATA_LEN, PROFILE_DATA_LEN,
};
use perun_adi_core::store_crypto::sha1;
use perun_adi_core::store_provision::{
    random_body_entropy, GrandSlamProvisioningSession, StoreProvisioningSession,
};
use ureq::tls::{Certificate, RootCerts, TlsConfig};

use super::json::{self, Json};
use super::plist::{self, Plist};

const STORE_BAG_URL: &str = "https://init.itunes.apple.com/bag.xml?ix=6";
const GSA_LOOKUP_URL: &str = "https://gsa.apple.com/grandslam/GsService2/lookup";
const DEFAULT_LOCALE: &str = "en-US";
const DEFAULT_STOREFRONT: &str = "143441-1,29";
const ANDROID_CONTROL_UA: &str = "AppleMusic/6.0";
const ANDROID_DEVICE_MODELS: [(&str, &str, &str); 10] = [
    ("Pixel 7", "13", "TQ3A.230805.001"),
    ("Pixel 8", "14", "UQ1A.240205.004"),
    ("Pixel 8 Pro", "14", "UQ1A.240205.004"),
    ("SM-S918B", "14", "UP1A.231005.007"),
    ("SM-G991B", "13", "TP1A.220624.014"),
    ("22081212C", "13", "TP1A.220624.014"),
    ("V2134A", "13", "TP1A.220624.014"),
    ("SM-A536B", "14", "UP1A.231005.007"),
    ("moto g84 5G", "14", "U1SMS34.102-13-6"),
    ("CPH2451", "13", "TP1A.220905.001"),
];

#[derive(Debug)]
pub enum AndroidError {
    Io(String),
    Format(String),
    Http(String),
    Rejected(String),
    Crypto(String),
}

impl std::fmt::Display for AndroidError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AndroidError::Io(message) => write!(f, "I/O: {message}"),
            AndroidError::Format(message) => write!(f, "format: {message}"),
            AndroidError::Http(message) => write!(f, "HTTP: {message}"),
            AndroidError::Rejected(message) => write!(f, "rejected: {message}"),
            AndroidError::Crypto(message) => write!(f, "crypto: {message}"),
        }
    }
}

impl std::error::Error for AndroidError {}

impl From<AdiError> for AndroidError {
    fn from(error: AdiError) -> Self {
        match error {
            AdiError::InvalidFormat(message) => AndroidError::Format(message),
            AdiError::Crypto(message) => AndroidError::Crypto(message),
            AdiError::Rejected(message) => AndroidError::Rejected(message),
        }
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(text: &str) -> Result<Vec<u8>, AndroidError> {
    let text = text.trim();
    if !text.len().is_multiple_of(2) {
        return Err(AndroidError::Format("odd hex length".into()));
    }
    (0..text.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&text[i..i + 2], 16)
                .map_err(|_| AndroidError::Format("invalid hex".into()))
        })
        .collect()
}

/// The persistent Android device identity and derived headers.
#[derive(Clone, Debug)]
pub struct AndroidIdentity {
    pub android_id: String,
    pub store_guid: String,
    pub device_id: String,
    pub hardware_hash: [u8; 20],
    pub user_agent: String,
    pub client_info: String,
    pub local_user_hash: String,
}

impl AndroidIdentity {
    /// Derive a fresh identity from 16 lowercase-hex Android ID characters.
    pub fn from_android_id(android_id: &str) -> Result<Self, AndroidError> {
        let android_id = android_id.trim().to_ascii_lowercase();
        if android_id.len() != 16 || !android_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(AndroidError::Format(
                "android_id must be 16 lowercase hex characters".into(),
            ));
        }
        let store_guid = uppercase(&hex_encode(
            &sha1(format!("hiro:store-guid:v1:{android_id}").as_bytes())[..6],
        ));
        let device_digest = hex_encode(&sha1(
            format!("hiro:device-id:v1:{android_id}").as_bytes(),
        ));
        let hx = &device_digest[..32];
        let device_id = format!(
            "{}-{}-{}-{}-{}",
            &hx[0..8],
            &hx[8..12],
            &hx[12..16],
            &hx[16..20],
            &hx[20..32]
        );
        let model_hash = sha1(format!("hiro:ua-model:v1:{android_id}").as_bytes());
        let mut index = 0usize;
        for byte in model_hash {
            index = (index * 256 + byte as usize) % ANDROID_DEVICE_MODELS.len();
        }
        let (model, os, build) = ANDROID_DEVICE_MODELS[index];
        let user_agent = format!("Music/6.0 Android/{os} model/{model} build/{build} (dt:66)");
        let client_info = format!(
            "<{model}> <Android;{os};{build}> <com.apple.AuthKit/1 (com.apple.android.music/6.0)>"
        );
        let hardware_hash: [u8; 20] =
            sha1(format!("hiro:hardware:v1:{android_id}").as_bytes());
        let local_user_hash = hex_encode(&perun_adi_core::sha256::digest(device_id.as_bytes()));
        Ok(AndroidIdentity {
            android_id,
            store_guid,
            device_id,
            hardware_hash,
            user_agent,
            client_info,
            local_user_hash,
        })
    }

    /// Generate a fresh random identity (8 random bytes / 64-bit Android ID).
    pub fn random() -> Result<Self, AndroidError> {
        let bytes = random_bytes(8)?;
        Self::from_android_id(&hex_encode(&bytes))
    }
}

fn uppercase(text: &str) -> String {
    text.to_ascii_uppercase()
}

fn random_bytes(len: usize) -> Result<Vec<u8>, AndroidError> {
    let mut buffer = vec![0u8; len];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut buffer))
        .map_err(|e| AndroidError::Io(format!("random: {e}")))?;
    Ok(buffer)
}

/// A private state directory for the Android Store lane.
#[derive(Clone, Debug)]
pub struct AndroidPaths {
    pub dir: PathBuf,
}

impl AndroidPaths {
    pub fn default_dir() -> Result<Self, AndroidError> {
        let root = super::state_dir().map_err(AndroidError::Io)?;
        Ok(Self {
            dir: root.join("android"),
        })
    }

    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn ensure(&self) -> Result<(), AndroidError> {
        std::fs::create_dir_all(&self.dir)
            .map_err(|e| AndroidError::Io(format!("create {}: {e}", self.dir.display())))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700));
        }
        Ok(())
    }

    pub fn identity_file(&self) -> PathBuf {
        self.dir.join("identity.json")
    }
    pub fn store_state_file(&self) -> PathBuf {
        self.dir.join("store.json")
    }
    pub fn gsa_state_file(&self) -> PathBuf {
        self.dir.join("gsa.json")
    }
    pub fn session_file(&self) -> PathBuf {
        self.dir.join("session.json")
    }

    fn write_private(&self, path: &Path, data: &[u8]) -> Result<(), AndroidError> {
        use std::io::Write;
        #[cfg(unix)]
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options
            .open(path)
            .map_err(|e| AndroidError::Io(format!("open {}: {e}", path.display())))?;
        file.write_all(data)
            .map_err(|e| AndroidError::Io(format!("write {}: {e}", path.display())))?;
        #[cfg(unix)]
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        Ok(())
    }

    pub fn save_identity(&self, identity: &AndroidIdentity) -> Result<(), AndroidError> {
        self.ensure()?;
        let body = format!(
            "{{\"android_id\":\"{}\",\"store_guid\":\"{}\",\"device_id\":\"{}\",\"hardware_hash\":\"{}\",\"user_agent\":\"{}\",\"client_info\":\"{}\",\"local_user_hash\":\"{}\"}}",
            identity.android_id,
            identity.store_guid,
            identity.device_id,
            hex_encode(&identity.hardware_hash),
            json_escape(&identity.user_agent),
            json_escape(&identity.client_info),
            identity.local_user_hash,
        );
        self.write_private(&self.identity_file(), body.as_bytes())
    }

    pub fn load_identity(&self) -> Result<AndroidIdentity, AndroidError> {
        let text = std::fs::read_to_string(self.identity_file())
            .map_err(|e| AndroidError::Io(format!("read identity: {e}")))?;
        let value = json::parse(&text).map_err(AndroidError::Format)?;
        let get = |key: &str| -> Result<String, AndroidError> {
            value
                .get(key)
                .and_then(Json::as_str)
                .map(str::to_owned)
                .ok_or_else(|| AndroidError::Format(format!("identity missing {key}")))
        };
        let hardware = hex_decode(&get("hardware_hash")?)?;
        let hardware_hash: [u8; 20] = hardware
            .try_into()
            .map_err(|_| AndroidError::Format("hardware hash length".into()))?;
        Ok(AndroidIdentity {
            android_id: get("android_id")?,
            store_guid: get("store_guid")?,
            device_id: get("device_id")?,
            hardware_hash,
            user_agent: get("user_agent")?,
            client_info: get("client_info")?,
            local_user_hash: get("local_user_hash")?,
        })
    }

    pub fn load_or_create_identity(&self) -> Result<AndroidIdentity, AndroidError> {
        match self.load_identity() {
            Ok(identity) => Ok(identity),
            Err(_) => {
                let identity = AndroidIdentity::random()?;
                self.save_identity(&identity)?;
                Ok(identity)
            }
        }
    }

    fn save_state(&self, path: &Path, state: &StateBody) -> Result<(), AndroidError> {
        self.ensure()?;
        let body = format!(
            "{{\"profile\":\"{}\",\"profile_data\":\"{}\",\"secondary\":\"{}\",\"encrypted_seed\":\"{}\",\"extra_data\":\"{}\"}}",
            state.profile,
            hex_encode(&state.profile_data),
            hex_encode(&state.secondary),
            hex_encode(&state.encrypted_seed),
            hex_encode(&state.extra_data),
        );
        self.write_private(path, body.as_bytes())
    }

    fn load_state(&self, path: &Path) -> Result<StateBody, AndroidError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| AndroidError::Io(format!("read state {}: {e}", path.display())))?;
        let value = json::parse(&text).map_err(AndroidError::Format)?;
        let profile = value
            .get("profile")
            .and_then(|v| v.as_str().or_else(|| v.as_number()))
            .and_then(|text| text.parse::<u64>().ok())
            .ok_or_else(|| AndroidError::Format("state missing profile".into()))?;
        let get_bytes = |key: &str| -> Result<Vec<u8>, AndroidError> {
            let text = value
                .get(key)
                .and_then(Json::as_str)
                .ok_or_else(|| AndroidError::Format(format!("state missing {key}")))?;
            hex_decode(text)
        };
        let profile_data: [u8; PROFILE_DATA_LEN] = get_bytes("profile_data")?
            .try_into()
            .map_err(|_| AndroidError::Format("profile_data length".into()))?;
        let secondary = get_bytes("secondary")?;
        let encrypted_seed: [u8; ENCRYPTED_SEED_LEN] = get_bytes("encrypted_seed")?
            .try_into()
            .map_err(|_| AndroidError::Format("encrypted_seed length".into()))?;
        let extra_data: [u8; EXTRA_DATA_LEN] = get_bytes("extra_data")?
            .try_into()
            .map_err(|_| AndroidError::Format("extra_data length".into()))?;
        let state = StateBody {
            profile,
            profile_data,
            secondary,
            encrypted_seed,
            extra_data,
            option: None,
        };
        state.validate()?;
        Ok(state)
    }

    pub fn save_store_state(&self, state: &StateBody) -> Result<(), AndroidError> {
        self.save_state(&self.store_state_file(), state)
    }
    pub fn load_store_state(&self) -> Result<StateBody, AndroidError> {
        self.load_state(&self.store_state_file())
    }
    pub fn save_gsa_state(&self, state: &StateBody) -> Result<(), AndroidError> {
        self.save_state(&self.gsa_state_file(), state)
    }
    pub fn save_gsa_routing_info(&self, info: &str) -> Result<(), AndroidError> {
        self.ensure()?;
        self.write_private(
            &self.dir.join("gsa_rinfo.txt"),
            info.trim().as_bytes(),
        )
    }
    pub fn load_gsa_routing_info(&self) -> String {
        std::fs::read_to_string(self.dir.join("gsa_rinfo.txt"))
            .map(|text| text.trim().to_string())
            .unwrap_or_default()
    }
    pub fn load_gsa_state(&self) -> Result<StateBody, AndroidError> {
        self.load_state(&self.gsa_state_file())
    }

    pub fn save_session(&self, session: &StoreSession) -> Result<(), AndroidError> {
        self.ensure()?;
        let cookies: Vec<String> = session
            .cookies
            .iter()
            .map(|c| {
                format!(
                    "{{\"name\":\"{}\",\"value\":\"{}\",\"domain\":\"{}\",\"path\":\"{}\",\"expires\":{}}}",
                    json_escape(&c.name),
                    json_escape(&c.value),
                    json_escape(&c.domain),
                    json_escape(&c.path),
                    c.expires
                )
            })
            .collect();
        let body = format!(
            "{{\"dsid\":\"{}\",\"password_token\":\"{}\",\"storefront\":\"{}\",\"guid\":\"{}\",\"store_guid\":\"{}\",\"cookies\":[{}]}}",
            json_escape(&session.dsid),
            json_escape(&session.password_token),
            json_escape(&session.storefront),
            json_escape(&session.guid),
            json_escape(&session.store_guid),
            cookies.join(",")
        );
        self.write_private(&self.session_file(), body.as_bytes())
    }

    pub fn load_session(&self) -> Result<StoreSession, AndroidError> {
        let text = std::fs::read_to_string(self.session_file())
            .map_err(|e| AndroidError::Io(format!("read session: {e}")))?;
        let value = json::parse(&text).map_err(AndroidError::Format)?;
        let get = |key: &str| -> Result<String, AndroidError> {
            value
                .get(key)
                .and_then(Json::as_str)
                .map(str::to_owned)
                .ok_or_else(|| AndroidError::Format(format!("session missing {key}")))
        };
        let mut cookies = Vec::new();
        if let Some(Json::Array(items)) = value.get("cookies") {
            for item in items {
                let getc = |key: &str| {
                    item.get(key)
                        .and_then(Json::as_str)
                        .unwrap_or("")
                        .to_string()
                };
                cookies.push(StoreCookie {
                    name: getc("name"),
                    value: getc("value"),
                    domain: getc("domain"),
                    path: getc("path"),
                    expires: item.get("expires").and_then(Json::as_i64).unwrap_or(0),
                });
            }
        }
        Ok(StoreSession {
            dsid: get("dsid")?,
            password_token: get("password_token")?,
            storefront: get("storefront")?,
            guid: get("guid")?,
            store_guid: get("store_guid")?,
            cookies,
        })
    }

    #[allow(dead_code)]
    pub fn has_store_profile(&self) -> bool {
        self.store_state_file().is_file()
    }
}

fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// One Store cookie.
#[derive(Clone, Debug)]
pub struct StoreCookie {
    pub name: String,
    pub value: String,
    pub domain: String,
    pub path: String,
    pub expires: i64,
}

/// A logged-in Store session.
#[derive(Clone, Debug)]
pub struct StoreSession {
    pub dsid: String,
    pub password_token: String,
    pub storefront: String,
    pub guid: String,
    pub store_guid: String,
    pub cookies: Vec<StoreCookie>,
}

impl StoreSession {
    fn cookie_header(&self, url: &str) -> String {
        let Some((host, path)) = url_host_path(url) else {
            return String::new();
        };
        let now = now_unix();
        let mut matching: Vec<&StoreCookie> = self
            .cookies
            .iter()
            .filter(|cookie| {
                if cookie.expires > 0 && cookie.expires <= now {
                    return false;
                }
                let domain = cookie.domain.trim_start_matches('.');
                let host_ok = host == domain || host.ends_with(&format!(".{domain}"));
                let path_ok = path.starts_with(&cookie.path)
                    || (cookie.path.ends_with('/')
                        && path.starts_with(cookie.path.trim_end_matches('/')));
                host_ok && path_ok
            })
            .collect();
        matching.sort_by_key(|cookie| std::cmp::Reverse(cookie.path.len()));
        matching
            .iter()
            .map(|cookie| format!("{}={}", cookie.name, cookie.value))
            .collect::<Vec<_>>()
            .join("; ")
    }

    fn update_from_headers(&mut self, url: &str, headers: &[(String, String)]) {
        let Some((host, path)) = url_host_path(url) else {
            return;
        };
        for (name, value) in headers {
            if name != "set-cookie" {
                continue;
            }
            if let Some(cookie) = parse_set_cookie(value, &host, &path) {
                self.cookies.retain(|existing| {
                    !(existing.name == cookie.name
                        && existing.domain == cookie.domain
                        && existing.path == cookie.path)
                });
                if cookie.expires == 0 || cookie.expires > now_unix() {
                    self.cookies.push(cookie);
                }
            }
        }
    }
}

fn parse_set_cookie(header: &str, host: &str, default_path: &str) -> Option<StoreCookie> {
    let mut parts = header.split(';');
    let pair = parts.next()?.trim();
    let (name, value) = pair.split_once('=')?;
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    let mut cookie = StoreCookie {
        name: name.to_string(),
        value: value.trim().to_string(),
        domain: host.to_ascii_lowercase(),
        path: default_path.to_string(),
        expires: 0,
    };
    if !cookie.path.starts_with('/') {
        cookie.path = "/".into();
    }
    for attribute in parts {
        let attribute = attribute.trim();
        let (key, val) = attribute
            .split_once('=')
            .map(|(k, v)| (k.trim(), v.trim()))
            .unwrap_or((attribute, ""));
        match key.to_ascii_lowercase().as_str() {
            "domain" => {
                let domain = val.trim_start_matches('.').to_ascii_lowercase();
                if !domain.is_empty() {
                    cookie.domain = domain;
                }
            }
            "path" => {
                if val.starts_with('/') {
                    cookie.path = val.to_string();
                }
            }
            "max-age" => {
                if let Ok(seconds) = val.parse::<i64>() {
                    cookie.expires = if seconds <= 0 {
                        1
                    } else {
                        now_unix().saturating_add(seconds)
                    };
                }
            }
            "expires" => {
                if let Some(ts) = parse_http_date(val)
                    && cookie.expires == 0
                {
                    cookie.expires = ts;
                }
            }
            _ => {}
        }
    }
    Some(cookie)
}

fn parse_http_date(text: &str) -> Option<i64> {
    // RFC 1123: "Wed, 01 Jan 2031 00:00:00 GMT". Only saleable absolute
    // dates are used here as a fallback; Max-Age takes precedence.
    let parts: Vec<&str> = text.split_whitespace().collect();
    if parts.len() < 5 {
        return None;
    }
    let day: i64 = parts[1].parse().ok()?;
    let month = match parts[2].to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };
    let year: i64 = parts[3].parse().ok()?;
    let time: Vec<&str> = parts[4].split(':').collect();
    if time.len() != 3 {
        return None;
    }
    let hour: i64 = time[0].parse().ok()?;
    let minute: i64 = time[1].parse().ok()?;
    let second: i64 = time[2].parse().ok()?;
    // Days from civil (Howard Hinnant's algorithm).
    let (y, m) = if month <= 2 {
        (year - 1, month + 12)
    } else {
        (year, month)
    };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m - 3) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + hour * 3600 + minute * 60 + second)
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn url_host_path(url: &str) -> Option<(String, String)> {
    let rest = url.split_once("://")?.1;
    let host_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let host = rest[..host_end].to_ascii_lowercase();
    let path = match rest.find('/') {
        Some(index) => rest[index..].split(['?', '#']).next().unwrap_or("/"),
        None => "/",
    };
    Some((host, path.to_string()))
}

// ---- HTTP ----

#[derive(Debug)]
struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers
            .iter()
            .rev()
            .find(|(k, _)| k.eq_ignore_ascii_case(&lower))
            .map(|(_, v)| v.as_str())
    }
}

pub struct Http {
    store_agent: ureq::Agent,
    gsa_agent: ureq::Agent,
}

impl Http {
    fn new() -> Result<Self, AndroidError> {
        let store_agent: ureq::Agent = ureq::Agent::config_builder()
            .max_redirects(0)
            .timeout_connect(Some(Duration::from_secs(15)))
            .timeout_recv_body(Some(Duration::from_secs(60)))
            .timeout_send_body(Some(Duration::from_secs(60)))
            .http_status_as_error(false)
            .build()
            .into();
        // gsa.apple.com is served under Apple's private roots, absent from
        // the public webpki bundle. Combine the pinned GSA root and
        // intermediate from `assets/`.
        let mut certificates: Vec<Certificate<'static>> = Vec::new();
        for pem in [
            include_str!("../../../../assets/gsa_root.pem"),
            include_str!("../../../../assets/gsa_intermediate.pem"),
            include_str!("../../../../assets/apple_root_g2.pem"),
            include_str!("../../../../assets/apple_root_g3.pem"),
        ] {
            for item in ureq::tls::parse_pem(pem.as_bytes()) {
                if let Ok(ureq::tls::PemItem::Certificate(cert)) = item {
                    certificates.push(cert);
                }
            }
        }
        if certificates.is_empty() {
            return Err(AndroidError::Format("no GSA root certificates".into()));
        }
        let tls = TlsConfig::builder()
            .root_certs(RootCerts::new_with_certs(&certificates))
            .build();
        let gsa_agent: ureq::Agent = ureq::Agent::config_builder()
            .max_redirects(0)
            .tls_config(tls)
            .timeout_connect(Some(Duration::from_secs(15)))
            .timeout_recv_body(Some(Duration::from_secs(60)))
            .timeout_send_body(Some(Duration::from_secs(60)))
            .http_status_as_error(false)
            .build()
            .into();
        Ok(Http {
            store_agent,
            gsa_agent,
        })
    }

    fn agent_for(&self, url: &str) -> &ureq::Agent {
        if is_gsa_host(url) {
            &self.gsa_agent
        } else {
            &self.store_agent
        }
    }

    fn send(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse, AndroidError> {
        let agent = self.agent_for(url);
        let mut response = if method == "GET" {
            let mut request = agent.get(url);
            for (name, value) in headers {
                request = request.header(name, value);
            }
            request.call()
        } else {
            let mut request = agent.post(url);
            for (name, value) in headers {
                request = request.header(name, value);
            }
            match body {
                Some(data) => request.send(data.to_vec()),
                None => request.send(Vec::new()),
            }
        }
        .map_err(|e| AndroidError::Http(format!("{method} {url}: {e}")))?;
        let status = response.status().as_u16();
        let mut response_headers = Vec::new();
        for name in response.headers().keys() {
            for value in response.headers().get_all(name) {
                if let Ok(value) = value.to_str() {
                    response_headers.push((name.as_str().to_ascii_lowercase(), value.to_string()));
                }
            }
        }
        let mut bytes = Vec::new();
        response
            .body_mut()
            .as_reader()
            .read_to_end(&mut bytes)
            .map_err(|e| AndroidError::Http(format!("read body: {e}")))?;
        Ok(HttpResponse {
            status,
            headers: response_headers,
            body: bytes,
        })
    }
}

fn is_gsa_host(url: &str) -> bool {
    let host = url
        .split_once("://")
        .map(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or(""))
        .unwrap_or("")
        .to_ascii_lowercase();
    host == "gsa.apple.com"
        || host == "gsad.apple.com"
        || host == "gsd.apple.com"
        || host == "gsas.apple.com"
        || host.ends_with(".gsa.apple.com")
        || host.ends_with(".gsd.apple.com")
}

// ---- bag parsing ----

/// The subset of the Apple Store URL bag used by the Android lane.
#[derive(Clone, Debug)]
pub struct UrlBag {
    pub authenticate_account: String,
    pub amd_finish_provisioning: String,
    pub sign_sap_setup: String,
    pub sign_sap_setup_cert: String,
    #[allow(dead_code)]
    pub sap_version: String,
    pub storefront: String,
    /// The full parsed bag document, for resolving arbitrary endpoint keys.
    pub raw: Json,
}

impl UrlBag {
    /// Resolve a bag endpoint key to its URL. A full `https://` URL is
    /// passed through unchanged.
    pub fn endpoint(&self, target: &str) -> Option<String> {
        if target.starts_with("https://") {
            return Some(target.to_string());
        }
        bag_string(&self.raw, target)
    }
}

fn decode_bag(body: &[u8]) -> Result<Json, AndroidError> {
    let text = String::from_utf8_lossy(body);
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    if trimmed.starts_with('{') {
        return json::parse(trimmed).map_err(AndroidError::Format);
    }
    // XML plist: convert to Json for uniform lookup.
    let doc = plist::parse_xml(body).map_err(AndroidError::Format)?;
    let mut entries = Vec::new();
    if let Plist::Dict(items) = doc {
        for (key, value) in items {
            entries.push((key, plist_to_json(&value)));
        }
    }
    Ok(Json::Object(entries))
}

fn plist_to_json(value: &Plist) -> Json {
    match value {
        Plist::Dict(entries) => Json::Object(
            entries
                .iter()
                .map(|(k, v)| (k.clone(), plist_to_json(v)))
                .collect(),
        ),
        Plist::Array(items) => Json::Array(items.iter().map(plist_to_json).collect()),
        Plist::String(text) => Json::String(text.clone()),
        Plist::Integer(number) => Json::Number(number.to_string()),
        Plist::Real(number) => Json::Number(number.to_string()),
        Plist::Boolean(flag) => Json::Bool(*flag),
        Plist::Data(data) => Json::String(base64_encode(data)),
        Plist::Date(text) => Json::String(text.clone()),
    }
}


/// Extract a binary plist field: accepts `<data>` or a base64 `<string>`
/// (Apple's provisioning endpoints emit the SPIM as a base64 string).
fn plist_bytes(value: &Plist, key: &str) -> Result<Vec<u8>, AndroidError> {
    let field = value
        .get(key)
        .ok_or_else(|| AndroidError::Format(format!("missing plist field {key:?}")))?;
    match field {
        Plist::Data(data) => Ok(data.clone()),
        Plist::String(text) => base64_decode(text).map_err(|_| {
            AndroidError::Format(format!("plist field {key:?} is not valid base64"))
        }),
        _ => Err(AndroidError::Format(format!(
            "plist field {key:?} has an unexpected type"
        ))),
    }
}

fn bag_get<'a>(value: &'a Json, key: &str) -> Option<&'a Json> {
    value
        .get("urlBag")
        .and_then(|bag| bag.get(key))
        .or_else(|| value.get(key))
}

fn bag_string(value: &Json, key: &str) -> Option<String> {
    match bag_get(value, key)? {
        Json::String(text) => Some(text.clone()),
        Json::Number(number) => Some(number.clone()),
        _ => None,
    }
}

impl UrlBag {
    fn fetch(http: &Http, user_agent: &str) -> Result<Self, AndroidError> {
        let response = http.send(
            "GET",
            STORE_BAG_URL,
            &[
                ("User-Agent".into(), user_agent.to_string()),
                ("Accept-Language".into(), DEFAULT_LOCALE.to_string()),
            ],
            None,
        )?;
        if response.status != 200 {
            return Err(AndroidError::Http(format!(
                "bag HTTP {}",
                response.status
            )));
        }
        let doc = decode_bag(&response.body)?;
        let authenticate_account = bag_string(&doc, "authenticateAccount")
            .ok_or_else(|| AndroidError::Format("bag missing authenticateAccount".into()))?;
        let amd_finish_provisioning = bag_string(&doc, "amd-finish-provisioning")
            .ok_or_else(|| AndroidError::Format("bag missing amd-finish-provisioning".into()))?;
        let sign_sap_setup = bag_string(&doc, "sign-sap-setup")
            .ok_or_else(|| AndroidError::Format("bag missing sign-sap-setup".into()))?;
        let sign_sap_setup_cert = bag_string(&doc, "sign-sap-setup-cert")
            .ok_or_else(|| AndroidError::Format("bag missing sign-sap-setup-cert".into()))?;
        let sap_version = bag_string(&doc, "sign-sap-version").unwrap_or_else(|| "200".into());
        let storefront = match (bag_string(&doc, "storeFrontId"), bag_string(&doc, "storefront-header-suffix")) {
            (Some(id), suffix) => format!("{id}{}", suffix.unwrap_or_default()),
            _ => DEFAULT_STOREFRONT.to_string(),
        };
        for (label, url) in [
            ("authenticateAccount", &authenticate_account),
            ("amd-finish-provisioning", &amd_finish_provisioning),
            ("sign-sap-setup", &sign_sap_setup),
            ("sign-sap-setup-cert", &sign_sap_setup_cert),
        ] {
            if !url.starts_with("https://") {
                return Err(AndroidError::Format(format!(
                    "bag {label} is not HTTPS: {url}"
                )));
            }
        }
        Ok(UrlBag {
            authenticate_account,
            amd_finish_provisioning,
            sign_sap_setup,
            sign_sap_setup_cert,
            sap_version,
            storefront,
            raw: doc,
        })
    }
}

// ---- provisioning ----

/// Provision an Android Store profile (`X-Apple-AMD*`), returning its state.
pub fn provision_store_profile(
    http: &Http,
    identity: &AndroidIdentity,
    bag: &UrlBag,
) -> Result<StateBody, AndroidError> {
    let now = now_unix() as u32;
    let client_time = utc_time(now_unix());
    let control_headers = vec![
        ("User-Agent".to_string(), ANDROID_CONTROL_UA.to_string()),
        (
            "Content-Type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        ),
        ("X-Mme-Device-Id".to_string(), identity.device_id.clone()),
        (
            "X-Apple-I-MD-LU".to_string(),
            identity.local_user_hash.clone(),
        ),
        ("X-Apple-Client-App-Name".to_string(), "Music".to_string()),
        ("X-Apple-I-Client-Time".to_string(), client_time.clone()),
        ("X-Apple-I-TimeZone".to_string(), "UTC".to_string()),
        ("X-Apple-Locale".to_string(), "en_US".to_string()),
        ("X-MMe-Client-Info".to_string(), identity.client_info.clone()),
    ];
    let lookup = http.send("GET", GSA_LOOKUP_URL, &control_headers, None)?;
    if lookup.status != 200 {
        return Err(AndroidError::Http(format!(
            "GSA lookup HTTP {}",
            lookup.status
        )));
    }
    let lookup_doc =
        plist::parse_xml(&lookup.body).map_err(|e| AndroidError::Format(format!("lookup: {e}")))?;
    let urls = lookup_doc
        .get("urls")
        .ok_or_else(|| AndroidError::Format("lookup missing urls".into()))?;
    let start_url = urls
        .get("midStartProvisioning")
        .and_then(Plist::as_str)
        .ok_or_else(|| AndroidError::Format("lookup missing midStartProvisioning".into()))?;
    let mut start_req = Plist::dict();
    start_req.set("Header", Plist::dict());
    start_req.set("Request", Plist::dict());
    let start_body = plist::to_xml(&start_req);
    let started = http.send(
        "POST",
        start_url,
        &control_headers,
        Some(start_body.as_bytes()),
    )?;
    if started.status != 200 {
        return Err(AndroidError::Http(format!(
            "start provisioning HTTP {}",
            started.status
        )));
    }
    let start_doc = plist::parse_xml(&started.body)
        .map_err(|e| AndroidError::Format(format!("start reply: {e}")))?;
    let response = start_doc
        .get("Response")
        .ok_or_else(|| AndroidError::Format("start missing Response".into()))?;
    if let Some(status) = response.get("Status")
        && let Some(ec) = status.get("ec").and_then(Plist::as_i64)
        && ec != 0
    {
        return Err(AndroidError::Rejected(format!(
            "start provisioning ec={ec}"
        )));
    }
    let spim = plist_bytes(response, "spim")?;
    let (selector, entropy) = random_body_entropy()?;
    let session =
        StoreProvisioningSession::new(&spim, &selector, &identity.hardware_hash, &entropy, now)?;
    let adi_headers = vec![
        ("User-Agent".to_string(), identity.user_agent.clone()),
        (
            "Content-Type".to_string(),
            "application/x-apple-plist".to_string(),
        ),
        ("Accept-Language".to_string(), DEFAULT_LOCALE.to_string()),
    ];
    let mut finish = Plist::dict();
    finish.set(
        "clientData",
        Plist::Data(session.request().to_vec()),
    );
    finish.set("guid", Plist::string(identity.store_guid.clone()));
    let finish_xml = plist::to_xml(&finish);
    let finished = http.send(
        "POST",
        &bag.amd_finish_provisioning,
        &adi_headers,
        Some(finish_xml.as_bytes()),
    )?;
    if finished.status != 200 {
        return Err(AndroidError::Http(format!(
            "finish provisioning HTTP {}",
            finished.status
        )));
    }
    let finish_doc = plist::parse_xml(&finished.body)
        .map_err(|e| AndroidError::Format(format!("finish reply: {e}")))?;
    let trust_key = plist_bytes(&finish_doc, "transportKey")?;
    let setting_info = plist_bytes(&finish_doc, "settingInfo")?;
    let trust: [u8; 16] = trust_key
        .try_into()
        .map_err(|_| AndroidError::Format("trustKey length".into()))?;
    let state = session.finish(&setting_info, &trust)?;
    Ok(state)
}

/// Provision an Android GrandSlam profile (`X-Apple-I-MD*`, 384-byte secondary).
pub struct GsaProvisioned {
    pub state: StateBody,
    pub routing_info: String,
}

pub fn provision_gsa_profile(
    http: &Http,
    identity: &AndroidIdentity,
) -> Result<GsaProvisioned, AndroidError> {
    let now = now_unix() as u32;
    let client_time = utc_time(now_unix());
    let control_headers = vec![
        ("User-Agent".to_string(), ANDROID_CONTROL_UA.to_string()),
        (
            "Content-Type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        ),
        ("X-Mme-Device-Id".to_string(), identity.device_id.clone()),
        (
            "X-Apple-I-MD-LU".to_string(),
            identity.local_user_hash.clone(),
        ),
        ("X-Apple-Client-App-Name".to_string(), "Music".to_string()),
        ("X-Apple-I-Client-Time".to_string(), client_time),
        ("X-Apple-I-TimeZone".to_string(), "UTC".to_string()),
        ("X-Apple-Locale".to_string(), "en_US".to_string()),
        ("X-MMe-Client-Info".to_string(), identity.client_info.clone()),
    ];
    let lookup = http.send("GET", GSA_LOOKUP_URL, &control_headers, None)?;
    if lookup.status != 200 {
        return Err(AndroidError::Http(format!(
            "GSA lookup HTTP {}",
            lookup.status
        )));
    }
    let lookup_doc =
        plist::parse_xml(&lookup.body).map_err(|e| AndroidError::Format(format!("lookup: {e}")))?;
    let urls = lookup_doc
        .get("urls")
        .ok_or_else(|| AndroidError::Format("lookup missing urls".into()))?;
    let start_url = urls
        .get("midStartProvisioning")
        .and_then(Plist::as_str)
        .ok_or_else(|| AndroidError::Format("lookup missing midStartProvisioning".into()))?;
    let finish_url = urls
        .get("midFinishProvisioning")
        .and_then(Plist::as_str)
        .ok_or_else(|| AndroidError::Format("lookup missing midFinishProvisioning".into()))?;
    let mut start_req = Plist::dict();
    start_req.set("Header", Plist::dict());
    start_req.set("Request", Plist::dict());
    let start_xml = plist::to_xml(&start_req);
    let started = http.send(
        "POST",
        start_url,
        &control_headers,
        Some(start_xml.as_bytes()),
    )?;
    if started.status != 200 {
        return Err(AndroidError::Http(format!(
            "start provisioning HTTP {}",
            started.status
        )));
    }
    let start_doc = plist::parse_xml(&started.body)
        .map_err(|e| AndroidError::Format(format!("start reply: {e}")))?;
    let response = start_doc
        .get("Response")
        .ok_or_else(|| AndroidError::Format("start missing Response".into()))?;
    if let Some(status) = response.get("Status")
        && let Some(ec) = status.get("ec").and_then(Plist::as_i64)
        && ec != 0
    {
        return Err(AndroidError::Rejected(format!(
            "start provisioning ec={ec}"
        )));
    }
    let spim = plist_bytes(response, "spim")?;
    let (selector, entropy) = random_body_entropy()?;
    let session = GrandSlamProvisioningSession::new_android(
        &spim,
        &selector,
        &identity.hardware_hash,
        &entropy,
        now,
    )?;
    let mut finish = Plist::dict();
    finish.set("Header", Plist::dict());
    let mut request = Plist::dict();
    // The native Android client sends the CPIM as a base64 <string>.
    request.set(
        "cpim",
        Plist::string(base64_encode(session.request())),
    );
    finish.set("Request", request);
    let finish_xml = plist::to_xml(&finish);
    let finished = http.send(
        "POST",
        finish_url,
        &control_headers,
        Some(finish_xml.as_bytes()),
    )?;
    if finished.status != 200 {
        return Err(AndroidError::Http(format!(
            "finish provisioning HTTP {}",
            finished.status
        )));
    }
    let finish_doc = plist::parse_xml(&finished.body)
        .map_err(|e| AndroidError::Format(format!("finish reply: {e}")))?;
    let response = finish_doc
        .get("Response")
        .ok_or_else(|| AndroidError::Format("finish missing Response".into()))?;
    if let Some(status) = response.get("Status")
        && let Some(ec) = status.get("ec").and_then(Plist::as_i64)
        && ec != 0
    {
        return Err(AndroidError::Rejected(format!(
            "finish provisioning ec={ec}"
        )));
    }
    let trust_key = plist_bytes(response, "tk")?;
    let ptm = plist_bytes(response, "ptm")?;
    let trust: [u8; 16] = trust_key
        .try_into()
        .map_err(|_| AndroidError::Format("trust key length".into()))?;
    let state = session.finish(&ptm, &trust)?;
    let routing_info = response
        .get("X-Apple-I-MD-RINFO")
        .and_then(Plist::as_str)
        .unwrap_or("")
        .to_string();
    Ok(GsaProvisioned {
        state,
        routing_info,
    })
}

// ---- SAP ----

/// Open a SAP v200 session against the bag's setup endpoints.
pub fn open_sap_session(
    http: &Http,
    identity: &AndroidIdentity,
    bag: &UrlBag,
) -> Result<SapSession, AndroidError> {
    let common = vec![
        ("User-Agent".to_string(), identity.user_agent.clone()),
        (
            "Content-Type".to_string(),
            "application/x-apple-plist".to_string(),
        ),
        ("Accept-Language".to_string(), DEFAULT_LOCALE.to_string()),
    ];
    // Best-effort registration probe real Android clients send first.
    let _ = http.send(
        "GET",
        "https://xp.apple.com/register",
        &[("User-Agent".to_string(), identity.user_agent.clone())],
        None,
    );
    let cert_response = http.send("GET", &bag.sign_sap_setup_cert, &common, None)?;
    if cert_response.status != 200 {
        return Err(AndroidError::Http(format!(
            "SAP cert HTTP {}",
            cert_response.status
        )));
    }
    let cert_doc = plist::parse_xml(&cert_response.body)
        .map_err(|e| AndroidError::Format(format!("SAP cert reply: {e}")))?;
    let cert = plist_bytes(&cert_doc, "sign-sap-setup-cert")?;
    let entitlement = SapEntropy::random()?;
    let mut session = SapSession::new(&cert, &entitlement)?;
    let mut request = Plist::dict();
    request.set(
        "sign-sap-setup-buffer",
        Plist::Data(session.request().to_vec()),
    );
    let setup_xml = plist::to_xml(&request);
    let setup_response = http.send(
        "POST",
        &bag.sign_sap_setup,
        &common,
        Some(setup_xml.as_bytes()),
    )?;
    if setup_response.status != 200 {
        return Err(AndroidError::Http(format!(
            "SAP setup HTTP {}",
            setup_response.status
        )));
    }
    let setup_doc = plist::parse_xml(&setup_response.body)
        .map_err(|e| AndroidError::Format(format!("SAP setup reply: {e}")))?;
    let reply = plist_bytes(&setup_doc, "sign-sap-setup-buffer")?;
    session.finish(&reply)?;
    Ok(session)
}

// ---- login ----

/// Result of a Store login.
pub struct LoginOutcome {
    pub session: StoreSession,
    pub two_factor_required: bool,
    pub code_rejected: bool,
}

/// Log in through the bag's `authenticateAccount` with a Store ADI profile.
pub struct AndroidStoreClient {
    http: Http,
    identity: AndroidIdentity,
    bag: UrlBag,
    store_state: Option<StateBody>,
    session_cookies: Vec<StoreCookie>,
}

impl AndroidStoreClient {
    pub fn new(
        identity: AndroidIdentity,
        bag: UrlBag,
        store_state: Option<StateBody>,
    ) -> Result<Self, AndroidError> {
        Ok(AndroidStoreClient {
            http: Http::new()?,
            identity,
            bag,
            store_state,
            session_cookies: Vec::new(),
        })
    }

    /// The Store ADI state adopted during login (including an
    /// `AMD-Action::SP` challenge provisioning), if any.
    pub fn store_state(&self) -> Option<&StateBody> {
        self.store_state.as_ref()
    }

    fn store_headers(&self, unix_seconds: i64) -> Result<Vec<(String, String)>, AndroidError> {
        let mut headers = vec![
            ("User-Agent".to_string(), self.identity.user_agent.clone()),
            (
                "Content-Type".to_string(),
                "application/x-apple-plist".to_string(),
            ),
            ("Accept-Language".to_string(), DEFAULT_LOCALE.to_string()),
            (
                "X-Apple-Store-Front".to_string(),
                self.bag.storefront.clone(),
            ),
        ];
        if let Some(state) = self.store_state.clone() {
            let profile = StoreProfile {
                state,
                storefront: self.bag.storefront.clone(),
                store_guid: self.identity.store_guid.clone(),
                device_id: self.identity.device_id.clone(),
                android_id: self.identity.android_id.clone(),
                user_agent: self.identity.user_agent.clone(),
            };
            let tokens = profile.headers(unix_seconds)?;
            headers.push(("X-Apple-AMD-M".to_string(), tokens.mid_b64));
            headers.push(("X-Apple-AMD".to_string(), tokens.otp_b64));
        }
        Ok(headers)
    }

    /// Perform the login exchange. `two_factor` supplies a 6-digit code
    /// when Apple asks for one.
    pub fn login(
        &mut self,
        email: &str,
        password: &str,
        code: &mut String,
    ) -> Result<LoginOutcome, AndroidError> {
        let initial_url = std::env::var("PERUN_ANDROID_AUTH_URL")
            .ok()
            .filter(|value| value.starts_with("https://"))
            .unwrap_or_else(|| self.bag.authenticate_account.clone());
        // Fallback chain between the two Android native auth spellings: if
        // Apple retires or reshapes one path, retry on the other.
        let alternate_url = if initial_url.ends_with("/auth/v1/native/fast") {
            initial_url
                .strip_suffix("/fast")
                .map(str::to_string)
        } else if initial_url.ends_with("/auth/v1/native") {
            Some(format!("{initial_url}/fast"))
        } else {
            None
        };
        let mut url = initial_url.clone();
        let mut tried_alternate = false;
        let mut redirects = 0u32;
        let mut retried = false;
        // Provision the SAP session lazily on the first request.
        let sap = open_sap_session(&self.http, &self.identity, &self.bag)?;
        loop {
            let attempt = if code.is_empty() && !retried { "1" } else { "2" };
            let mut body = Plist::dict();
            body.set("attempt", Plist::string(attempt));
            body.set("appleId", Plist::string(email));
            body.set(
                "password",
                Plist::string(format!("{password}{code}")),
            );
            body.set("rmp", Plist::string("0"));
            body.set("createSession", Plist::string("true"));
            body.set("why", Plist::string("signIn"));
            body.set("guid", Plist::string(self.identity.store_guid.clone()));
            let body_xml = plist::to_xml(&body);
            let body_bytes = body_xml.as_bytes();
            let mut headers = self.store_headers(now_unix())?;
            let signature = sap.sign(body_bytes)?;
            headers.push((
                "X-Apple-ActionSignature".to_string(),
                base64_encode(&signature),
            ));
            let cookie_header = StoreSession {
                dsid: String::new(),
                password_token: String::new(),
                storefront: String::new(),
                guid: String::new(),
                store_guid: String::new(),
                cookies: self.session_cookies.clone(),
            }
            .cookie_header(&url);
            if !cookie_header.is_empty() {
                headers.push(("Cookie".to_string(), cookie_header));
            }
            let response = self
                .http
                .send("POST", &url, &headers, Some(body_bytes))?;
            if std::env::var_os("PERUN_ANDROID_HTTP_DEBUG").is_some() {
                eprintln!(
                    "[android] POST {url} status={} amd-action={:?} body_len={}",
                    response.status,
                    response.header("x-apple-amd-action"),
                    response.body.len()
                );
            }
            // Update cookies from response.
            let cookie_headers: Vec<(String, String)> = response
                .headers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            {
                let mut jar = StoreSession {
                    dsid: String::new(),
                    password_token: String::new(),
                    storefront: String::new(),
                    guid: String::new(),
                    store_guid: String::new(),
                    cookies: self.session_cookies.clone(),
                };
                jar.update_from_headers(&url, &cookie_headers);
                self.session_cookies = jar.cookies;
            }
            if response.status == 302 || response.status == 307 {
                let location = response
                    .header("location")
                    .ok_or_else(|| AndroidError::Http("redirect without location".into()))?;
                redirects += 1;
                if redirects > 3 {
                    return Err(AndroidError::Http("too many auth redirects".into()));
                }
                if let Some(path) = location.strip_prefix('/') {
                    let base = url
                        .split_once("://")
                        .map(|(_, rest)| rest.split('/').next().unwrap_or(""))
                        .unwrap_or("");
                    url = format!("https://{base}/{path}");
                } else {
                    url = location.to_string();
                }
                continue;
            }
            if response.status != 200 {
                if matches!(response.status, 400 | 404 | 405)
                    && !tried_alternate
                    && let Some(alternate) = &alternate_url
                {
                    tried_alternate = true;
                    url = alternate.clone();
                    continue;
                }
                return Err(AndroidError::Http(format!(
                    "authenticate HTTP {}",
                    response.status
                )));
            }
            let doc = plist::parse_xml(&response.body)
                .map_err(|e| AndroidError::Format(format!("auth reply: {e}")))?;
            // AMD-Action::SP challenge: Apple asks to provision from the
            // SPIM carried in X-Apple-AMD-Data.
            let is_sp_challenge = response
                .header("x-apple-amd-action")
                .is_some_and(|v| v.eq_ignore_ascii_case("SP"))
                || doc
                    .get("customerMessage")
                    .and_then(Plist::as_str)
                    .is_some_and(|v| v.starts_with("AMD-Action::SP"));
            if is_sp_challenge
                && let Some(data) = response.header("x-apple-amd-data")
            {
                    let spim = base64_decode(data)?;
                    let (selector, entropy) = random_body_entropy()?;
                    let session = StoreProvisioningSession::new(
                        &spim,
                        &selector,
                        &self.identity.hardware_hash,
                        &entropy,
                        now_unix() as u32,
                    )?;
                    let adi_headers = vec![
                        ("User-Agent".to_string(), self.identity.user_agent.clone()),
                        (
                            "Content-Type".to_string(),
                            "application/x-apple-plist".to_string(),
                        ),
                        (
                            "Accept-Language".to_string(),
                            DEFAULT_LOCALE.to_string(),
                        ),
                    ];
                    let mut finish = Plist::dict();
                    finish.set("clientData", Plist::Data(session.request().to_vec()));
                    finish.set("guid", Plist::string(self.identity.store_guid.clone()));
                    let finish_xml = plist::to_xml(&finish);
                    let finished = self.http.send(
                        "POST",
                        &self.bag.amd_finish_provisioning,
                        &adi_headers,
                        Some(finish_xml.as_bytes()),
                    )?;
                    if finished.status != 200 {
                        return Err(AndroidError::Http(format!(
                            "SP finish provisioning HTTP {}",
                            finished.status
                        )));
                    }
                    let finish_doc = plist::parse_xml(&finished.body)
                        .map_err(|e| AndroidError::Format(format!("SP finish: {e}")))?;
                    let trust_key = plist_bytes(&finish_doc, "transportKey")?;
                    let setting_info = plist_bytes(&finish_doc, "settingInfo")?;
                    let trust: [u8; 16] = trust_key
                        .try_into()
                        .map_err(|_| AndroidError::Format("SP trust key length".into()))?;
                    self.store_state = Some(session.finish(&setting_info, &trust)?);
                    continue;
            }
            let action_kind = doc
                .get("action")
                .and_then(|action| action.get("kind"))
                .and_then(Plist::as_str)
                .unwrap_or("");
            let allowed = matches!(doc.get("m-allowed"), Some(Plist::Boolean(true)));
            let actionless = action_kind.is_empty()
                && url.starts_with("https://auth.itunes.apple.com/auth/v1/native")
                && doc.get("status").and_then(Plist::as_i64) == Some(0);
            let accepted = allowed && (action_kind == "SetUserAndReset" || actionless);
            let dsid = doc
                .get("dsPersonId")
                .and_then(Plist::as_str)
                .unwrap_or("")
                .to_string();
            let password_token = doc
                .get("passwordToken")
                .and_then(Plist::as_str)
                .unwrap_or("")
                .to_string();
            if accepted && !dsid.is_empty() && !password_token.is_empty() {
                let storefront = response
                    .header("x-set-apple-store-front")
                    .or_else(|| response.header("x-apple-store-front"))
                    .unwrap_or(&self.bag.storefront)
                    .to_string();
                return Ok(LoginOutcome {
                    session: StoreSession {
                        dsid,
                        password_token,
                        storefront,
                        guid: self.identity.store_guid.clone(),
                        store_guid: self.identity.store_guid.clone(),
                        cookies: self.session_cookies.clone(),
                    },
                    two_factor_required: false,
                    code_rejected: false,
                });
            }
            let failure = doc
                .get("failureType")
                .and_then(Plist::as_str)
                .unwrap_or("")
                .to_string();
            let error_code = doc
                .get("errorCode")
                .and_then(Plist::as_str)
                .unwrap_or("")
                .to_string();
            let customer_message = doc
                .get("customerMessage")
                .and_then(Plist::as_str)
                .unwrap_or("")
                .to_string();
            let needs_code = error_code == "-22947"
                || (failure.is_empty()
                    && customer_message == "MZFinance.BadLogin.Configurator_message");
            if needs_code {
                if !code.is_empty() {
                    return Ok(LoginOutcome {
                        session: StoreSession {
                            dsid: String::new(),
                            password_token: String::new(),
                            storefront: String::new(),
                            guid: self.identity.store_guid.clone(),
                            store_guid: self.identity.store_guid.clone(),
                            cookies: self.session_cookies.clone(),
                        },
                        two_factor_required: false,
                        code_rejected: true,
                    });
                }
                return Ok(LoginOutcome {
                    session: StoreSession {
                        dsid: String::new(),
                        password_token: String::new(),
                        storefront: String::new(),
                        guid: self.identity.store_guid.clone(),
                        store_guid: self.identity.store_guid.clone(),
                        cookies: self.session_cookies.clone(),
                    },
                    two_factor_required: true,
                    code_rejected: false,
                });
            }
            if failure == "-5000" && !retried && code.is_empty() {
                retried = true;
                continue;
            }
            return Err(AndroidError::Rejected(format!(
                "store authentication rejected (failure {}, errorCode {}, customerMessage {:?}, action {:?})",
                if failure.is_empty() { "-" } else { &failure },
                if error_code.is_empty() { "-" } else { &error_code },
                customer_message,
                if action_kind.is_empty() { "-" } else { action_kind },
            )));
        }
    }
}

/// An authenticated Store response.
#[derive(Clone, Debug)]
pub struct StoreResponse {
    pub status: u16,
    #[allow(dead_code)]
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl AndroidStoreClient {
    /// Perform a signed Store request under a saved login session.
    ///
    /// `target` is either a full `https://` URL or a key of the Store URL
    /// bag (for example `account-flags`). The request carries the Android
    /// Store ADI headers (`X-Apple-AMD-M` / `X-Apple-AMD`) when a Store
    /// profile is present, `X-Dsid` / `X-Token` from the session, the
    /// session cookies, and a fresh SAP `X-Apple-ActionSignature` over the
    /// body. Redirects (307/308 for any method, 301/302/303 for GET) are
    /// followed up to three hops with a fresh signature per hop, mirroring
    /// the Android client's behaviour. Session cookies and the storefront
    /// header returned in the response are folded back into `session`.
    pub fn request(
        &mut self,
        session: &mut StoreSession,
        method: &str,
        target: &str,
        body: Option<&[u8]>,
    ) -> Result<StoreResponse, AndroidError> {
        if method != "GET" && method != "POST" {
            return Err(AndroidError::Format(format!(
                "unsupported Store request method {method:?}"
            )));
        }
        let mut url = self
            .bag
            .endpoint(target)
            .ok_or_else(|| AndroidError::Rejected(format!("unknown bag endpoint {target:?}")))?;
        if !url.starts_with("https://") {
            return Err(AndroidError::Format(format!(
                "Store endpoint is not HTTPS: {url}"
            )));
        }
        let sap = open_sap_session(&self.http, &self.identity, &self.bag)?;
        let mut redirects = 0u32;
        loop {
            let request_body: &[u8] = body.unwrap_or(&[]);
            let mut headers = self.store_headers(now_unix())?;
            if method == "GET" {
                headers.retain(|(name, _)| !name.eq_ignore_ascii_case("Content-Type"));
            }
            if !session.storefront.is_empty() {
                for (name, value) in headers.iter_mut() {
                    if name.eq_ignore_ascii_case("X-Apple-Store-Front") {
                        *value = session.storefront.clone();
                    }
                }
            }
            if !session.dsid.is_empty() {
                headers.push(("X-Dsid".to_string(), session.dsid.clone()));
            }
            if !session.password_token.is_empty() {
                headers.push(("X-Token".to_string(), session.password_token.clone()));
            }
            let cookie = session.cookie_header(&url);
            if !cookie.is_empty() {
                headers.push(("Cookie".to_string(), cookie));
            }
            let signature = sap.sign(request_body)?;
            headers.push((
                "X-Apple-ActionSignature".to_string(),
                base64_encode(&signature),
            ));
            let response = self.http.send(method, &url, &headers, body)?;
            session.update_from_headers(&url, &response.headers);
            if let Some(storefront) = response.header("x-set-apple-store-front") {
                session.storefront = storefront.to_string();
            }
            let redirect = response.status == 307
                || response.status == 308
                || (method == "GET" && (301..=303).contains(&response.status));
            if !redirect {
                return Ok(StoreResponse {
                    status: response.status,
                    headers: response.headers,
                    body: response.body,
                });
            }
            let location = response
                .header("location")
                .ok_or_else(|| AndroidError::Http("redirect without location".into()))?
                .to_string();
            redirects += 1;
            if redirects > 3 {
                return Err(AndroidError::Http("too many Store redirects".into()));
            }
            url = if let Some(path) = location.strip_prefix('/') {
                let authority = url
                    .split_once("://")
                    .map(|(_, rest)| rest.split('/').next().unwrap_or(""))
                    .unwrap_or("");
                format!("https://{authority}/{path}")
            } else {
                location
            };
            if !url.starts_with("https://") {
                return Err(AndroidError::Http(format!(
                    "unsupported redirect target {url:?}"
                )));
            }
        }
    }
}

// ---- time formatting ----

fn utc_time(seconds: i64) -> String {
    let days = seconds.div_euclid(86400);
    let rem = seconds.rem_euclid(86400);
    let (hour, minute, second) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // Civil-from-days (Howard Hinnant).
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Resolve the current Store state directory and provision a Store profile
/// if missing. Returns the identity and bag alongside.
#[allow(dead_code)]
pub fn prepare_store_client(
    paths: &AndroidPaths,
    http: &Http,
) -> Result<(AndroidIdentity, UrlBag, StateBody), AndroidError> {
    let identity = paths.load_or_create_identity()?;
    let bag = UrlBag::fetch(http, &identity.user_agent)?;
    let state = match paths.load_store_state() {
        Ok(state) => state,
        Err(_) => {
            let state = provision_store_profile(http, &identity, &bag)?;
            paths.save_store_state(&state)?;
            state
        }
    };
    Ok((identity, bag, state))
}

/// Mint the Store token headers for a stored profile.
pub fn mint_store_headers(
    paths: &AndroidPaths,
    unix_seconds: i64,
) -> Result<(String, String), AndroidError> {
    let identity = paths.load_identity()?;
    let state = paths.load_store_state()?;
    let profile = StoreProfile {
        state,
        storefront: String::new(),
        store_guid: identity.store_guid.clone(),
        device_id: identity.device_id.clone(),
        android_id: identity.android_id.clone(),
        user_agent: identity.user_agent.clone(),
    };
    let tokens = profile.headers(unix_seconds)?;
    Ok((tokens.otp_b64, tokens.mid_b64))
}

/// Mint the Android GrandSlam token headers for a stored GSA profile.
pub fn mint_gsa_headers(
    paths: &AndroidPaths,
    unix_seconds: i64,
) -> Result<(String, String), AndroidError> {
    let identity = paths.load_identity()?;
    let state = paths.load_gsa_state()?;
    let profile = AndroidProfile {
        state,
        android_id: identity.android_id.clone(),
        device_id: identity.device_id.clone(),
        user_agent: identity.user_agent.clone(),
        client_info: identity.client_info.clone(),
        local_user_hash: identity.local_user_hash.clone(),
        routing_info: paths.load_gsa_routing_info(),
    };
    let tokens = profile.headers(unix_seconds)?;
    Ok((tokens.otp_b64, tokens.mid_b64))
}

/// Full Android GrandSlam header bundle (`X-Apple-I-MD*` plus device and
/// client identity headers) from a stored GSA profile.
pub fn gsa_header_lines(
    paths: &AndroidPaths,
    unix_seconds: i64,
) -> Result<Vec<(String, String)>, AndroidError> {
    let identity = paths.load_identity()?;
    let state = paths.load_gsa_state()?;
    let profile = AndroidProfile {
        state,
        android_id: identity.android_id.clone(),
        device_id: identity.device_id.clone(),
        user_agent: identity.user_agent.clone(),
        client_info: identity.client_info.clone(),
        local_user_hash: identity.local_user_hash.clone(),
        routing_info: paths.load_gsa_routing_info(),
    };
    let tokens = profile.headers(unix_seconds)?;
    Ok(vec![
        ("X-Apple-I-MD".to_string(), tokens.otp_b64),
        ("X-Apple-I-MD-M".to_string(), tokens.mid_b64),
        ("X-Mme-Device-Id".to_string(), identity.device_id.clone()),
        (
            "X-Apple-I-MD-LU".to_string(),
            identity.local_user_hash.clone(),
        ),
        ("X-MMe-Client-Info".to_string(), identity.client_info.clone()),
        (
            "X-Apple-Client-App-Name".to_string(),
            "Music".to_string(),
        ),
        ("User-Agent".to_string(), identity.user_agent.clone()),
        ("X-Apple-I-MD-RINFO".to_string(), profile.routing_info.clone()),
    ])
}

pub fn http_new() -> Result<Http, AndroidError> {
    Http::new()
}

pub fn fetch_bag(http: &Http, user_agent: &str) -> Result<UrlBag, AndroidError> {
    UrlBag::fetch(http, user_agent)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_derivations_are_stable() {
        let id = AndroidIdentity::from_android_id("0123456789abcdef").unwrap();
        assert_eq!(id.store_guid.len(), 12);
        assert_eq!(id.device_id.len(), 36);
        assert!(id.user_agent.starts_with("Music/6.0 Android/"));
        assert!(id.client_info.starts_with('<'));
        assert_eq!(id.hardware_hash.len(), 20);
        assert_eq!(id.local_user_hash.len(), 64);
    }

    #[test]
    fn state_roundtrip_is_private() {
        let dir = std::env::temp_dir().join(format!(
            "perun-android-test-{}-{}",
            std::process::id(),
            now_unix()
        ));
        let paths = AndroidPaths::new(&dir);
        let identity = AndroidIdentity::from_android_id("0123456789abcdef").unwrap();
        paths.save_identity(&identity).unwrap();
        let loaded = paths.load_identity().unwrap();
        assert_eq!(loaded.android_id, identity.android_id);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(paths.identity_file())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
            let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cookie_parsing_and_matching() {
        let mut session = StoreSession {
            dsid: String::new(),
            password_token: String::new(),
            storefront: String::new(),
            guid: String::new(),
            store_guid: String::new(),
            cookies: Vec::new(),
        };
        session.update_from_headers(
            "https://auth.itunes.apple.com/auth/v1/native",
            &[
                (
                    "set-cookie".into(),
                    "itspod=42; Domain=.apple.com; Path=/".into(),
                ),
                (
                    "set-cookie".into(),
                    "mz_at0-1=tok; Domain=.itunes.apple.com; Path=/auth".into(),
                ),
            ],
        );
        let header = session.cookie_header("https://auth.itunes.apple.com/auth/v1/native");
        assert!(header.contains("itspod=42"));
        assert!(header.contains("mz_at0-1=tok"));
    }

    #[test]
    fn bag_endpoint_resolution() {
        let bag = UrlBag {
            authenticate_account: "https://auth.itunes.apple.com/auth/v1/native".into(),
            amd_finish_provisioning: "https://auth.itunes.apple.com/auth/v1/otp/1.5/finish".into(),
            sign_sap_setup: "https://fpinit.itunes.apple.com/v1/signSapSetup".into(),
            sign_sap_setup_cert: "https://s.mzstatic.com/sap/setupCert.plist".into(),
            sap_version: "200".into(),
            storefront: "143441-1,29".into(),
            raw: Json::Object(vec![(
                "urlBag".into(),
                Json::Object(vec![(
                    "account-flags".into(),
                    Json::String("https://buy.itunes.apple.com/commerce/account/flags".into()),
                )]),
            )]),
        };
        assert_eq!(
            bag.endpoint("account-flags").as_deref(),
            Some("https://buy.itunes.apple.com/commerce/account/flags")
        );
        assert_eq!(
            bag.endpoint("https://example.apple.com/x").as_deref(),
            Some("https://example.apple.com/x")
        );
        assert_eq!(bag.endpoint("no-such-key"), None);
        let identity = AndroidIdentity::from_android_id("0123456789abcdef").unwrap();
        let mut client = AndroidStoreClient::new(identity, bag, None).unwrap();
        let mut session = StoreSession {
            dsid: "123".into(),
            password_token: "tok".into(),
            storefront: "143441-1,29".into(),
            guid: "GUID".into(),
            store_guid: "GUID".into(),
            cookies: Vec::new(),
        };
        // Unknown keys and non-HTTPS targets are rejected before any I/O.
        let err = client
            .request(&mut session, "GET", "no-such-key", None)
            .unwrap_err();
        assert!(matches!(err, AndroidError::Rejected(_)), "{err:?}");
        let err = client
            .request(&mut session, "DELETE", "account-flags", None)
            .unwrap_err();
        assert!(matches!(err, AndroidError::Format(_)), "{err:?}");
    }

    #[test]
    fn utc_time_formats_unix_epochs() {
        assert_eq!(utc_time(0), "1970-01-01T00:00:00Z");
        assert_eq!(utc_time(1743703500), "2025-04-03T18:05:00Z");
    }
}
