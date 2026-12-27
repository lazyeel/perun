// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! warm_headers: mint Anisette token headers with the independent Rust
//! warm-OTP executor (Android lane; no native image, Bionic or capture
//! execution at generation time beyond the lifted program and the
//! selected case/state inputs).
//!
//! ```text
//! warm_headers --case <case>.bin [--epoch N | --now] --out <file>
//! warm_headers --state <perunst> --identity <16-byte file> --now --out <file>
//! ```
//!
//! The header block is written to `--out` with mode 0600; stdout prints
//! only lengths. With `--console-log`, the generated MID/OTP are also
//! compared against an Android oracle capture's recorded headers and
//! only the boolean outcomes are printed.

use perun_warm::identity::Identity;
use perun_warm::otp::run_otp_headers;
use perun_warm::state;
use perun_warm::warm::anisette_header_lines;
use perun_warm::warmvm::{CaseBundle, Program};
use std::io::Write;
use std::process::ExitCode;

fn usage() -> ! {
    eprintln!(
        "usage: warm_headers [--lift <dir> | --program <program.bin>] \
         (--case <case>.bin | --state <perunst> --identity <file>) \
         [--epoch <secs> | --now] --out <file> [--console-log <console.log>]"
    );
    std::process::exit(2);
}

fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let mut rev = [255u8; 256];
    let table = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (i, c) in table.iter().enumerate() {
        rev[*c as usize] = i as u8;
    }
    let mut acc = 0u32;
    let mut bits = 0u32;
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    for c in s.bytes() {
        if c.is_ascii_whitespace() || c == b'=' {
            continue;
        }
        let v = rev[c as usize];
        if v == 255 {
            return None;
        }
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

fn header_value(log: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}:");
    for line in log.lines() {
        if let Some(rest) = line.trim().strip_prefix(&prefix) {
            return Some(rest.trim().to_string());
        }
    }
    None
}

fn main() -> ExitCode {
    let mut lift: Option<String> = None;
    let mut program_path: Option<String> = None;
    let mut case: Option<String> = None;
    let mut state_path: Option<String> = None;
    let mut identity_path: Option<String> = None;
    let mut epoch: Option<u64> = None;
    let mut out_path: Option<String> = None;
    let mut console_log: Option<String> = None;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--lift" => {
                i += 1;
                lift = args.get(i).cloned();
            }
            "--program" => {
                i += 1;
                program_path = args.get(i).cloned();
            }
            "--case" => {
                i += 1;
                case = args.get(i).cloned();
            }
            "--state" => {
                i += 1;
                state_path = args.get(i).cloned();
            }
            "--identity" => {
                i += 1;
                identity_path = args.get(i).cloned();
            }
            "--epoch" => {
                i += 1;
                epoch = args.get(i).and_then(|v| v.parse().ok());
            }
            "--now" => {
                epoch = Some(
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0),
                );
            }
            "--out" => {
                i += 1;
                out_path = args.get(i).cloned();
            }
            "--console-log" => {
                i += 1;
                console_log = args.get(i).cloned();
            }
            "-h" | "--help" => usage(),
            other => {
                eprintln!("warm_headers: unknown argument {other}");
                usage();
            }
        }
        i += 1;
    }
    let (Some(epoch), Some(out_path)) = (epoch, out_path) else {
        usage();
    };
    let program_path = program_path.or_else(|| lift.map(|dir| format!("{dir}/program.bin")));
    let program = match program_path.as_deref() {
        Some(path) => match Program::load(path) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("warm_headers: program: {e}");
                return ExitCode::FAILURE;
            }
        },
        None => match Program::embedded() {
            Ok(p) => p,
            Err(e) => {
                eprintln!("warm_headers: embedded program: {e}");
                return ExitCode::FAILURE;
            }
        },
    };

    let bundle = if let Some(case_path) = &case {
        match CaseBundle::load(case_path) {
            Ok(mut b) => {
                b.stop_rec = 0;
                b.stubs.clear();
                b.mem.clear();
                b.otp.fill(0);
                b
            }
            Err(e) => {
                eprintln!("warm_headers: case: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else if let (Some(state_file), Some(identity_file)) = (&state_path, &identity_path) {
        let identity_bytes = match std::fs::read(identity_file) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("warm_headers: identity: {e}");
                return ExitCode::FAILURE;
            }
        };
        let identity = match identity_bytes.as_slice().try_into() {
            Ok(bytes) => Identity::from_bytes(bytes),
            Err(_) => {
                eprintln!("warm_headers: identity: expected 16 bytes");
                return ExitCode::FAILURE;
            }
        };
        let sealed = match std::fs::read(state_file) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("warm_headers: state: {e}");
                return ExitCode::FAILURE;
            }
        };
        match state::open(&sealed, &identity) {
            Ok(record) => match record.warm {
                Some(warm) => warm.to_case_bundle(),
                None => {
                    eprintln!("warm_headers: state has no warm component");
                    return ExitCode::FAILURE;
                }
            },
            Err(e) => {
                eprintln!("warm_headers: state open: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        usage();
    };

    let (mid, otp) = match run_otp_headers(program, &bundle, epoch) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("warm_headers: run failed: {e:?}");
            return ExitCode::FAILURE;
        }
    };

    let block = anisette_header_lines(&mid, &otp);
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = match std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&out_path)
        {
            Ok(f) => f,
            Err(e) => {
                eprintln!("warm_headers: out: {e}");
                return ExitCode::FAILURE;
            }
        };
        if file.write_all(block.as_bytes()).is_err() {
            eprintln!("warm_headers: out write failed");
            return ExitCode::FAILURE;
        }
        let _ = std::fs::set_permissions(&out_path, std::fs::Permissions::from_mode(0o600));
    }
    println!(
        "wrote {out_path}: mid_len={} otp_len={}",
        mid.len(),
        otp.len()
    );

    if let Some(log_path) = &console_log
        && let Ok(log) = std::fs::read_to_string(log_path)
    {
        let expected_md = header_value(&log, "X-Apple-I-MD").and_then(|v| b64_decode(&v));
        let expected_mid = header_value(&log, "X-Apple-I-MD-M").and_then(|v| b64_decode(&v));
        println!(
            "mid_match={}",
            expected_mid.as_deref() == Some(mid.as_slice())
        );
        println!(
            "otp_match_at_epoch={}",
            expected_md.as_deref() == Some(otp.as_slice())
        );
    }
    ExitCode::SUCCESS
}
