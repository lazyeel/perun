// Copyright 2026 lazyeel (https://github.com/lazyeel)
// SPDX-License-Identifier: Apache-2.0

//! Development-only warm read-set minimization and sparse replay gate.

use perun_adi_core::otp::{run_otp, run_otp_read_set};
use perun_adi_core::warmvm::{CaseBundle, Program};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const CASES: [(&str, u64); 7] = [
    ("tM", 1794862800),
    ("tI", 1794864600),
    ("tE1794862200", 1794862200),
    ("tE1794863400", 1794863400),
    ("tE1794865200", 1794865200),
    ("tb-end1", 1794862800),
    ("tb-end2", 1794862800),
];
const SEED_NAMES: [&str; 7] = [
    "ca_rodata",
    "ca_rw",
    "ss_ro",
    "ss_rw",
    "stack",
    "heap",
    "main_data",
];

fn sparse_bundle(bundle: &CaseBundle, reads: &BTreeSet<u64>) -> CaseBundle {
    let mut seeds = Vec::new();
    for (address, original) in &bundle.seeds {
        let mut sparse = vec![0u8; original.len()];
        for (index, byte) in sparse.iter_mut().enumerate() {
            if reads.contains(&(address + index as u64)) {
                *byte = original[index];
            }
        }
        seeds.push((*address, sparse));
    }
    CaseBundle {
        entry_ip: bundle.entry_ip,
        stop_rec: 0,
        tsc_base: bundle.tsc_base,
        otp_addr: bundle.otp_addr,
        otp: vec![0; bundle.otp.len()],
        gpr: bundle.gpr,
        xmm: bundle.xmm,
        seeds,
        stubs: Vec::new(),
        mem: Vec::new(),
    }
}

fn write_sparse(root: &Path, case: &str, bundle: &CaseBundle) {
    let dir = root.join(case);
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    for (name, (address, bytes)) in SEED_NAMES.iter().zip(&bundle.seeds) {
        let path = dir.join(format!("{name}.bin"));
        std::fs::write(&path, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        eprintln!("  {name}: base {address:#x}, {} bytes", bytes.len());
    }
}

fn substitute_native_state(bundle: &CaseBundle, target: &CaseBundle, state: &[u8]) -> CaseBundle {
    const STATE_ADDRESS: u64 = 0x7ffff7833580;
    let mut seeds = bundle.seeds.clone();
    for (address, bytes) in &mut seeds {
        let start = STATE_ADDRESS.max(*address);
        let end = (STATE_ADDRESS + state.len() as u64).min(*address + bytes.len() as u64);
        if start < end {
            let source_start = (start - STATE_ADDRESS) as usize;
            let destination_start = (start - *address) as usize;
            bytes[destination_start..destination_start + (end - start) as usize]
                .copy_from_slice(&state[source_start..source_start + (end - start) as usize]);
        }
    }
    CaseBundle {
        entry_ip: bundle.entry_ip,
        stop_rec: 0,
        tsc_base: bundle.tsc_base,
        otp_addr: bundle.otp_addr,
        otp: vec![0; bundle.otp.len()],
        gpr: target.gpr,
        xmm: target.xmm,
        seeds,
        stubs: Vec::new(),
        mem: Vec::new(),
    }
}

fn substitute_dynamic(
    canonical: &CaseBundle,
    target: &CaseBundle,
    heap: bool,
    stack: bool,
) -> CaseBundle {
    let mut seeds = canonical.seeds.clone();
    if heap {
        seeds[5] = target.seeds[5].clone();
    }
    if stack {
        seeds[4] = target.seeds[4].clone();
    }
    CaseBundle {
        entry_ip: canonical.entry_ip,
        stop_rec: 0,
        tsc_base: canonical.tsc_base,
        otp_addr: canonical.otp_addr,
        otp: vec![0; canonical.otp.len()],
        gpr: target.gpr,
        xmm: target.xmm,
        seeds,
        stubs: Vec::new(),
        mem: Vec::new(),
    }
}

#[test]
#[ignore = "development-only dynamic warm-state localization"]
fn dynamic_warm_state_regions_are_minimal() {
    let root = PathBuf::from(std::env::var_os("PERUN_OTP_LIFT").expect("PERUN_OTP_LIFT"));
    let canonical = CaseBundle::load(root.join("case_tM.bin").to_str().unwrap()).unwrap();
    for case in ["tb-end1", "tb-end2"] {
        let target = CaseBundle::load(root.join(format!("case_{case}.bin")).to_str().unwrap())
            .expect("load target state");
        let bundle = substitute_dynamic(&canonical, &target, true, false);
        let program = Program::load(root.join("program.bin").to_str().unwrap()).unwrap();
        let actual = run_otp(program, &bundle, 1794862800).expect("dynamic-state warm run");
        assert!(
            actual == target.otp,
            "{case}: heap-only dynamic-state OTP mismatch"
        );
        eprintln!("{case}: heap-only dynamic substitution matched");
    }
}

#[test]
#[ignore = "development-only sparse dynamic warm-state localization"]
fn sparse_heap_is_sufficient_for_dynamic_warm_state() {
    let root = PathBuf::from(std::env::var_os("PERUN_OTP_LIFT").expect("PERUN_OTP_LIFT"));
    let sparse_root =
        PathBuf::from(std::env::var_os("PERUN_WARM_SPARSE_OUT").expect("PERUN_WARM_SPARSE_OUT"));
    let canonical = CaseBundle::load(root.join("case_tM.bin").to_str().unwrap()).unwrap();
    for case in ["tb-end1", "tb-end2"] {
        let mut target = CaseBundle::load(root.join(format!("case_{case}.bin")).to_str().unwrap())
            .expect("load target state");
        target.seeds[5].1 = std::fs::read(sparse_root.join(case).join("heap.bin")).unwrap();
        let bundle = substitute_dynamic(&canonical, &target, true, false);
        let program = Program::load(root.join("program.bin").to_str().unwrap()).unwrap();
        let actual = run_otp(program, &bundle, 1794862800).expect("sparse dynamic-state warm run");
        assert!(actual == target.otp, "{case}: sparse heap OTP mismatch");
        eprintln!("{case}: sparse heap-only dynamic substitution matched");
    }
}

fn overlay_dynamic_addresses(
    canonical: &CaseBundle,
    target: &CaseBundle,
    addresses: &[usize],
) -> CaseBundle {
    let mut seeds = canonical.seeds.clone();
    for index in addresses {
        seeds[5].1[*index] = target.seeds[5].1[*index];
    }
    CaseBundle {
        entry_ip: canonical.entry_ip,
        stop_rec: 0,
        tsc_base: canonical.tsc_base,
        otp_addr: canonical.otp_addr,
        otp: vec![0; canonical.otp.len()],
        gpr: target.gpr,
        xmm: target.xmm,
        seeds,
        stubs: Vec::new(),
        mem: Vec::new(),
    }
}

fn ranges(addresses: &[usize]) -> Vec<(usize, usize)> {
    let mut out: Vec<(usize, usize)> = Vec::new();
    for &address in addresses {
        if let Some(last) = out.last_mut() {
            if address == last.1 + 1 {
                last.1 = address;
                continue;
            }
        }
        out.push((address, address));
    }
    out
}

#[test]
#[ignore = "development-only dynamic warm-state delta minimization"]
fn dynamic_warm_state_delta_is_minimal() {
    let root = PathBuf::from(std::env::var_os("PERUN_OTP_LIFT").expect("PERUN_OTP_LIFT"));
    let canonical = CaseBundle::load(root.join("case_tM.bin").to_str().unwrap()).unwrap();
    for case in ["tb-end1", "tb-end2"] {
        let mut target = CaseBundle::load(root.join(format!("case_{case}.bin")).to_str().unwrap())
            .expect("load target state");
        target.stop_rec = 0;
        target.stubs.clear();
        target.mem.clear();
        target.otp.fill(0);
        let expected = std::fs::read(format!("/home/admin/rig/cases/{case}/cap/otp.bin")).unwrap();
        let program = Program::load(root.join("program.bin").to_str().unwrap()).unwrap();
        let (actual, reads) = run_otp_read_set(program, &target, 1794862800).unwrap();
        assert!(actual == expected, "{case}: baseline target OTP mismatch");

        let mut addresses: Vec<usize> = target.seeds[5]
            .1
            .iter()
            .enumerate()
            .filter(|(index, byte)| {
                **byte != canonical.seeds[5].1[*index]
                    && reads.contains(&(target.seeds[5].0 + *index as u64))
            })
            .map(|(index, _)| index)
            .collect();
        eprintln!("{case}: {} differing read bytes", addresses.len());
        let bundle = overlay_dynamic_addresses(&canonical, &target, &addresses);
        let program = Program::load(root.join("program.bin").to_str().unwrap()).unwrap();
        let actual = run_otp(program, &bundle, 1794862800).unwrap();
        assert!(
            actual == expected,
            "{case}: all differing bytes were insufficient"
        );

        let mut chunk = addresses.len();
        while chunk > 0 {
            let mut reduced = false;
            for start in (0..addresses.len()).step_by(chunk) {
                let end = (start + chunk).min(addresses.len());
                let mut candidate = addresses[..start].to_vec();
                candidate.extend_from_slice(&addresses[end..]);
                let bundle = overlay_dynamic_addresses(&canonical, &target, &candidate);
                let program = Program::load(root.join("program.bin").to_str().unwrap()).unwrap();
                let actual = run_otp(program, &bundle, 1794862800);
                if matches!(actual, Ok(ref value) if value == &expected) {
                    addresses = candidate;
                    reduced = true;
                    break;
                }
            }
            if reduced {
                chunk = addresses.len();
            } else if chunk == 1 {
                break;
            } else {
                chunk /= 2;
            }
        }
        let grouped = ranges(&addresses);
        eprintln!(
            "{case}: minimal dynamic set has {} bytes in {} ranges: {:?}",
            addresses.len(),
            grouped.len(),
            grouped
        );
        let bundle = overlay_dynamic_addresses(&canonical, &target, &addresses);
        let program = Program::load(root.join("program.bin").to_str().unwrap()).unwrap();
        let actual = run_otp(program, &bundle, 1794862800).unwrap();
        assert!(actual == expected, "{case}: minimized dynamic set failed");
    }
}

struct WarmFields {
    direct_copy: [u8; 384],
    source32: Option<[u8; 32]>,
    auxiliary_a: Option<[u8; 3]>,
    auxiliary_b: Option<[u8; 23]>,
}

fn warm_fields(case: &str) -> WarmFields {
    let root =
        PathBuf::from(std::env::var_os("PERUN_WARM_SPARSE_OUT").expect("PERUN_WARM_SPARSE_OUT"));
    let heap = std::fs::read(root.join(case).join("heap.bin")).unwrap();
    let direct_copy = heap[0xda180..0xda300].try_into().unwrap();
    let (source32, auxiliary_a, auxiliary_b) = if case == "tb-end2" {
        (
            Some(heap[0x102a4..0x102c4].try_into().unwrap()),
            Some(heap[0x78d48..0x78d4b].try_into().unwrap()),
            Some(heap[0x78d7f..0x78d96].try_into().unwrap()),
        )
    } else {
        (None, None, None)
    };
    WarmFields {
        direct_copy,
        source32,
        auxiliary_a,
        auxiliary_b,
    }
}

fn construct_warm_bundle(
    canonical: &CaseBundle,
    target: &CaseBundle,
    union_reads: &BTreeSet<u64>,
    fields: &WarmFields,
) -> CaseBundle {
    let mut seeds = Vec::new();
    for (address, original) in &canonical.seeds {
        let mut sparse = vec![0u8; original.len()];
        for (index, byte) in sparse.iter_mut().enumerate() {
            if union_reads.contains(&(address + index as u64)) {
                *byte = original[index];
            }
        }
        seeds.push((*address, sparse));
    }
    seeds[5].1[0xda180..0xda300].copy_from_slice(&fields.direct_copy);
    if let Some(source32) = fields.source32 {
        seeds[5].1[0x102a4..0x102c4].copy_from_slice(&source32);
    }
    if let Some(auxiliary) = fields.auxiliary_a {
        seeds[5].1[0x78d48..0x78d4b].copy_from_slice(&auxiliary);
    }
    if let Some(auxiliary) = fields.auxiliary_b {
        seeds[5].1[0x78d7f..0x78d96].copy_from_slice(&auxiliary);
    }
    CaseBundle {
        entry_ip: canonical.entry_ip,
        stop_rec: 0,
        tsc_base: canonical.tsc_base,
        otp_addr: canonical.otp_addr,
        otp: vec![0; canonical.otp.len()],
        gpr: target.gpr,
        xmm: target.xmm,
        seeds,
        stubs: Vec::new(),
        mem: Vec::new(),
    }
}

#[test]
#[ignore = "development-only compact warm-state constructor"]
fn compact_warm_state_constructor_matches_on_all_states() {
    let root = PathBuf::from(std::env::var_os("PERUN_OTP_LIFT").expect("PERUN_OTP_LIFT"));
    let canonical = CaseBundle::load(root.join("case_tM.bin").to_str().unwrap()).unwrap();
    let mut union_reads = BTreeSet::new();
    for (case, epoch) in CASES {
        let mut target = CaseBundle::load(root.join(format!("case_{case}.bin")).to_str().unwrap())
            .expect("load target state");
        target.stop_rec = 0;
        target.stubs.clear();
        target.mem.clear();
        target.otp.fill(0);
        let program = Program::load(root.join("program.bin").to_str().unwrap()).unwrap();
        let (_, reads) = run_otp_read_set(program, &target, epoch).unwrap();
        union_reads.extend(reads);
    }
    eprintln!("union read set: {} byte addresses", union_reads.len());
    if let Some(output) = std::env::var_os("PERUN_WARM_STATIC_OUT").map(PathBuf::from) {
        write_sparse(&output, "layout", &sparse_bundle(&canonical, &union_reads));
    }

    for (case, epoch) in CASES {
        let target = CaseBundle::load(root.join(format!("case_{case}.bin")).to_str().unwrap())
            .expect("load target state");
        let bundle = construct_warm_bundle(&canonical, &target, &union_reads, &warm_fields(case));
        let program = Program::load(root.join("program.bin").to_str().unwrap()).unwrap();
        let actual = run_otp(program, &bundle, epoch).expect("compact warm-state run");
        assert!(
            actual == target.otp,
            "{case}: compact warm-state OTP mismatch"
        );
        eprintln!("{case}: compact WarmState matched");
    }
}

#[test]
#[ignore = "development-only canonical-layout substitution experiment"]
fn canonical_layout_needs_only_native_state_substitution() {
    let root = PathBuf::from(std::env::var_os("PERUN_OTP_LIFT").expect("PERUN_OTP_LIFT"));
    let canonical = CaseBundle::load(root.join("case_tM.bin").to_str().unwrap()).unwrap();
    for case in ["tI", "tb-end1", "tb-end2"] {
        let native =
            std::fs::read(format!("/home/admin/rig/cases/{case}/adi-data/adi.pb")).unwrap();
        let expected = std::fs::read(format!("/home/admin/rig/cases/{case}/cap/otp.bin")).unwrap();
        let epoch = if case == "tI" { 1794864600 } else { 1794862800 };
        let target = CaseBundle::load(root.join(format!("case_{case}.bin")).to_str().unwrap())
            .expect("load target entry state");
        let bundle = substitute_native_state(&canonical, &target, &native);
        let program = Program::load(root.join("program.bin").to_str().unwrap()).unwrap();
        let (actual, reads) =
            run_otp_read_set(program, &bundle, epoch).expect("canonical-layout warm run");
        eprintln!(
            "{case}: {} reads in canonical state range",
            reads
                .range(0x7ffff7833580..0x7ffff7833580 + native.len() as u64)
                .count()
        );
        assert!(actual == expected, "{case}: canonical-layout OTP mismatch");
        eprintln!("{case}: canonical layout with native-state substitution matched");
    }
}

#[test]
#[ignore = "development-only sparse warm-state minimization"]
fn sparse_warm_bundles_match_on_all_seven_states() {
    let root = PathBuf::from(std::env::var_os("PERUN_OTP_LIFT").expect("PERUN_OTP_LIFT"));
    let output = std::env::var_os("PERUN_WARM_SPARSE_OUT").map(PathBuf::from);
    for (case, epoch) in CASES {
        let program = Program::load(root.join("program.bin").to_str().unwrap()).unwrap();
        let mut full = CaseBundle::load(root.join(format!("case_{case}.bin")).to_str().unwrap())
            .expect("load full warm bundle");
        let expected = full.otp.clone();
        full.stop_rec = 0;
        full.stubs.clear();
        full.mem.clear();
        full.otp.fill(0);
        let (actual, reads) = run_otp_read_set(program, &full, epoch).expect("tracked warm run");
        assert!(
            actual == expected,
            "{case}: tracked full-state OTP mismatch"
        );
        eprintln!("{case}: {} unique byte addresses read", reads.len());

        let sparse = sparse_bundle(&full, &reads);
        let program = Program::load(root.join("program.bin").to_str().unwrap()).unwrap();
        let actual = run_otp(program, &sparse, epoch).expect("sparse warm run");
        assert!(actual == expected, "{case}: sparse-state OTP mismatch");
        if let Some(output) = &output {
            write_sparse(output, case, &sparse);
        }
    }
}
