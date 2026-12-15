//! Fixed PK6 v1 conformance vectors (SPEC §§1–3). No paperkey6 library calls.
//! See tests/fixtures/v1/README.md for the independent sq and selection oracles.
mod paper;
mod search;

use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

const DIR: &str = "tests/fixtures/v1";

#[derive(Clone, Copy, Debug)]
struct Fixture {
    name: &'static str,
    tsk_sha256: &'static str,
}

const fn fixture(name: &'static str, tsk_sha256: &'static str) -> Fixture {
    Fixture { name, tsk_sha256 }
}

const CV: Fixture = fixture(
    "cv25519",
    "1935737f40407ba5a5dd620727bd9fe80e3a7ef3aa994f3a733c933a3084bcfe",
);
const PRIMARY: Fixture = fixture(
    "primary",
    "eb33e4781d7afad6e08a65878f4032b4cb75c947c0388d59aa0a501b692ca950",
);
const FIXTURES: &[Fixture] = &[
    CV,
    PRIMARY,
    fixture(
        "subkeys",
        "f737efc9bcec46740395a267d90ae7a478f70254382bea78c4013597e3d8db37",
    ),
    fixture(
        "mlkem768",
        "849b82d9d3cc4c2ad9cbf7e6125811ad7a6750e63549aff17221cffa44427e9e",
    ),
    fixture(
        "mldsa65",
        "9f3d97feaa5f02e297905ef3d7826dedfffbab2db027b5b33793bdbde32521cb",
    ),
    fixture(
        "mldsa87",
        "7fb716203737085691261bc29031b45014c1150f3e77ebc2d46324fe09b38a34",
    ),
    fixture(
        "slhdsa",
        "ffaeb201560f1274977d8df029c21ab330a7f928d67a64baffee219a5410f0ad",
    ),
    fixture(
        "rsa2k",
        "8ed150242db29a3164fb53e114baa32a24726b3262fa5b716337945a4f612638",
    ),
    fixture(
        "clear",
        "d9f515ed6f18a5435660d2e26b37112b0d56d7a488375aa697ec9219191156a6",
    ),
];

fn cli(args: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_paperkey6"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    // Large PQC keys can exceed pipe capacity. Drain both output streams concurrently.
    std::thread::scope(|scope| {
        let writer = scope.spawn(move || stdin.write_all(input));
        let out = child.wait_with_output().unwrap();
        let written = writer.join().unwrap();
        if out.status.success() {
            written.unwrap();
        }
        out
    })
}

fn ok(args: &[&str], input: &[u8]) -> Vec<u8> {
    let out = cli(args, input);
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn reject(args: &[&str], input: &[u8]) -> String {
    let out = cli(args, input);
    let err = String::from_utf8(out.stderr).unwrap();
    assert_eq!(out.status.code(), Some(1), "{args:?}: {err}");
    assert!(out.stdout.is_empty() && !err.is_empty(), "{args:?}: {err}");
    err
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn unhex(hex: &str) -> impl Iterator<Item = u8> + '_ {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
}

// Only read canonical, intact fixture rows. No paperkey6 parser or RS code.
fn rows(text: &str) -> Vec<(&str, String)> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let (label, hex) = line.split_once(':').unwrap();
            (label, hex.split_whitespace().collect())
        })
        .collect()
}

fn raw(paper: &str) -> Vec<u8> {
    let mut raw = Vec::new();
    for (label, hex) in rows(paper) {
        if !label.starts_with('P') {
            raw.extend(unhex(&hex[..hex.len() - 6]));
        }
    }
    raw
}

impl Fixture {
    fn file(self) -> String {
        format!("{DIR}/{}.txt", self.name)
    }

    fn paper(self) -> String {
        fs::read_to_string(self.file()).unwrap()
    }

    fn cert(self) -> String {
        match self.name {
            "primary" | "subkeys" => format!("{DIR}/cv25519.asc"),
            name => format!("{DIR}/{name}.pgp"),
        }
    }

    fn restore(self, backup: &[u8]) -> Vec<u8> {
        let tsk = ok(&["restore", "-B", "-p", &self.cert()], backup);
        assert_eq!(sha256(&tsk), self.tsk_sha256, "{}", self.name);
        tsk
    }
}

#[test]
fn canonical_paper_and_raw_exports_match_the_original_keys() {
    for &f in FIXTURES {
        let paper = f.paper();
        let binary = raw(&paper);
        assert_eq!(
            binary[6..8],
            (binary.len() as u16).to_be_bytes(),
            "{}",
            f.name
        );
        let tsk = f.restore(paper.as_bytes());
        f.restore(&binary);
        let mut args = vec!["extract"];
        if f.name == "clear" {
            assert!(reject(&args, &tsk).contains("--allow-unencrypted"));
            args.push("--allow-unencrypted");
        }
        let mut raw_args = args.clone();
        raw_args.extend(["-f", "raw"]);
        assert_eq!(ok(&raw_args, &tsk), binary, "raw: {}", f.name);
        let default = String::from_utf8(ok(&args, &tsk)).unwrap();
        let expected = rows(&paper);
        assert_eq!(
            rows(&default),
            &expected[..expected.len() - 4],
            "default: {}",
            f.name
        );
        f.restore(default.as_bytes());
        args.extend(["--parity", "4"]);
        let printed = String::from_utf8(ok(&args, &tsk)).unwrap();
        // Freeze labels, data, RS suffixes and parity, not version banners or typography.
        assert_eq!(rows(&printed), expected, "paper: {}", f.name);
        for text in [&default, &printed] {
            assert_eq!(text.contains("Passphrase hint:"), f.name != "clear");
            assert_eq!(text.contains("UNENCRYPTED"), f.name == "clear");
            for required in [
                "paperkey6 restore",
                "--pubring",
                "--secrets",
                "Total raw length",
                "SHA-256",
                "0x11D",
            ] {
                assert!(text.contains(required), "{} missing {required}", f.name);
            }
        }
    }
}

#[test]
fn inspect_identifies_every_fingerprint_and_secret_without_a_pubring() {
    for &f in FIXTURES {
        let binary = raw(&f.paper());
        let summary = String::from_utf8(ok(&["inspect", &f.file()], &[])).unwrap();
        let compact: String = summary.split_whitespace().collect();
        assert!(compact.contains("Integrity:OK"));
        assert!(compact.contains(&format!("Payload:{}bytes", binary.len())));
        assert!(compact.contains(&format!("Subkeys:{}", binary[5])));
        assert_eq!(compact.contains("offlineprimary"), binary[4] == 0);
        let protection = if f.name == "clear" {
            "UNENCRYPTED"
        } else {
            "AEAD"
        };
        assert_eq!(
            summary.matches(protection).count(),
            usize::from(binary[4] + binary[5])
        );
        for (i, fpr) in binary[16..48 + 32 * usize::from(binary[5])]
            .chunks_exact(32)
            .enumerate()
        {
            let label = if i == 0 {
                "Primary".to_string()
            } else {
                format!("Subkey{i}")
            };
            let hex: String = fpr.iter().map(|b| format!("{b:02X}")).collect();
            assert!(
                compact.contains(&format!("{label}:{hex}")),
                "{}: {summary}",
                f.name
            );
        }
    }
}

#[test]
fn every_nonempty_primary_and_subkey_selection() {
    let paper = CV.paper();
    let tsk = CV.restore(paper.as_bytes());
    let binary = raw(&paper);
    let fingerprints: Vec<String> = binary[16..144]
        .chunks_exact(32)
        .map(|fp| fp.iter().map(|b| format!("{b:02x}")).collect())
        .collect();
    let table = include_str!("../fixtures/v1/selections.tsv");
    assert_eq!(table.lines().count(), 15);
    for (index, line) in table.lines().enumerate() {
        let mask = index + 1;
        let fields: Vec<_> = line.split_whitespace().collect();
        assert_eq!(fields[0], mask.to_string());
        let mut args = vec!["extract", "-f", "raw"];
        // Deliberately select out of order, alternating full fingerprints and prefixes.
        for i in (0..4).rev().filter(|i| mask & (1 << i) != 0) {
            args.extend([
                "--key",
                &fingerprints[i][..if i % 2 == 0 { 64 } else { 16 }],
            ]);
        }
        let selected = ok(&args, &tsk);
        assert_eq!(sha256(&selected), fields[1], "PK6 mask {mask:04b}");
        let partial = ok(
            &["restore", "-B", "-p", &CV.cert(), "--input-format", "raw"],
            &selected,
        );
        assert_eq!(sha256(&partial), fields[2], "TSK mask {mask:04b}");
        assert_eq!(ok(&["extract", "-f", "raw"], &partial), selected);
        if mask == 1 {
            assert_eq!(
                ok(&["extract", "--primary-only", "-f", "raw"], &tsk),
                selected
            );
        }
    }
}

#[test]
fn invalid_raw_is_rejected_even_with_a_valid_checksum() {
    let original = raw(&CV.paper());
    let cert = CV.cert();
    let inspect = ["inspect", "--input-format", "raw"];
    let restore = ["restore", "-B", "-p", &cert, "--input-format", "raw"];
    let mut bad_checksum = original.clone();
    bad_checksum[8] ^= 1;
    for args in [&inspect[..], &restore] {
        assert!(reject(args, &bad_checksum).contains("checksum"));
    }

    // The four cv25519 blobs start at 144, 225, 306 and 387. Repair T ourselves
    // so the structural checks cannot pass merely by rejecting a stale checksum.
    let check = |mut data: Vec<u8>, reason: &str| {
        let digest = Sha256::new()
            .chain_update(&data[..8])
            .chain_update(&data[16..])
            .finalize();
        data[8..16].copy_from_slice(&digest[..8]);
        // inspect may report a valid checksum before rejecting an invalid S2K.
        // restore must never emit any part of the key.
        let report = cli(&inspect, &data);
        assert_eq!(report.status.code(), Some(1), "{reason}");
        for err in [
            String::from_utf8(report.stderr).unwrap(),
            reject(&restore, &data),
        ] {
            assert!(err.contains(reason), "expected {reason}: {err}");
        }
    };
    for (offset, replacement, reason) in [
        (3, &[0][..], "magic"),
        (4, &[0, 0], "secret"),
        (4, &[0x81], "reserved"),
        (6, &467u16.to_be_bytes(), "length"),
        (6, &469u16.to_be_bytes(), "length"),
        (48, &original[16..48], "duplicate"),
        (80, &original[48..80], "duplicate"),
        (144, &[0, 0], "zero-length"),
        (146, &[255], "S2K"),
        (387, &[0xff, 0xff], "truncated"),
    ] {
        let mut data = original.clone();
        data[offset..offset + replacement.len()].copy_from_slice(replacement);
        check(data, reason);
    }
    // Keep the outer length valid so each case reaches its own structural check.
    for (mut data, reason) in [
        (original[..original.len() - 1].to_vec(), "truncated"),
        ([original.as_slice(), &[0]].concat(), "trailing"),
        (original[..48].to_vec(), "short"),
    ] {
        let len = u16::try_from(data.len()).unwrap();
        data[6..8].copy_from_slice(&len.to_be_bytes());
        check(data, reason);
    }
}

struct Scratch(PathBuf);
impl Scratch {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("pk6-v1-{name}-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn printed_restore_command_and_armored_round_trip() {
    let scratch = Scratch::new("printed");
    let dst = scratch.0.join("sec.asc");
    let dst = dst.to_str().unwrap();
    let paper = CV.paper();
    let file = CV.file();
    let args: Vec<_> = paper
        .lines()
        .find_map(|line| line.strip_prefix("# Restore: paperkey6 "))
        .unwrap()
        .split_whitespace()
        .map(|arg| match arg {
            "<PUB.asc>" => "tests/fixtures/v1/cv25519.asc",
            "<FILE>" => &file,
            "sec.asc" => dst,
            _ => arg,
        })
        .collect();
    assert!(ok(&args, &[]).is_empty());
    let armor = fs::read_to_string(dst).unwrap();
    let payload = armor
        .trim()
        .strip_prefix("-----BEGIN PGP PRIVATE KEY BLOCK-----")
        .unwrap()
        .strip_suffix("-----END PGP PRIVATE KEY BLOCK-----")
        .unwrap();
    // SHA-256 of the independently base64-encoded sq TSK, excluding line breaks.
    // This also catches CRC24 trailers and dropped non-key packets.
    assert_eq!(
        sha256(payload.split_whitespace().collect::<String>().as_bytes()),
        "51df8547ac8a1e26d5105b9cd989d6d43e327816ff0db17008efff42a8d6f57d"
    );
    assert_eq!(ok(&["extract", "-f", "raw", dst], &[]), raw(&paper));
    reject(&args, &[]);
    assert_eq!(fs::read_to_string(dst).unwrap(), armor);
}

#[test]
fn later_public_certificate_matches_by_fingerprint_not_position() {
    let scratch = Scratch::new("cert");
    let cert = scratch.0.join("updated.pgp");
    let full = CV.paper();
    let secret = CV.restore(full.as_bytes());
    let public = fs::read(CV.cert()).unwrap();
    // Frozen cv25519 packet boundaries: primary + UID, then three subkey/binding pairs.
    let args = ["restore", "-B", "-p", cert.to_str().unwrap()];
    fs::write(
        &cert,
        [&public[..416], &public[985..], &public[416..985]].concat(),
    )
    .unwrap();
    assert_eq!(
        ok(&args, full.as_bytes()),
        [&secret[..495], &secret[1222..], &secret[495..1222]].concat()
    );
    fs::write(&cert, &public[..985]).unwrap();
    assert_eq!(
        ok(&args, PRIMARY.paper().as_bytes()),
        [&secret[..495], &public[416..985]].concat()
    );
    let output = scratch.0.join("not-created.pgp");
    let mut to_file = args.to_vec();
    to_file.extend(["-o", output.to_str().unwrap()]);
    assert!(reject(&to_file, full.as_bytes()).contains("not found"));
    assert!(!output.exists());
    for f in FIXTURES
        .iter()
        .filter(|f| !matches!(f.name, "cv25519" | "primary" | "subkeys"))
    {
        assert!(
            reject(&["restore", "-p", &f.cert()], full.as_bytes()).contains("fingerprint mismatch")
        );
    }
}

#[test]
fn both_spec_manual_recovery_scripts_reproduce_the_sq_digests() {
    fn script(spec: &str) -> &str {
        spec.split_once("```python\n")
            .unwrap()
            .1
            .split_once("```")
            .unwrap()
            .0
    }
    let en = fs::read_to_string("SPEC.md").unwrap().replace("\r\n", "\n");
    let zh = fs::read_to_string("SPEC.zh-CN.md")
        .unwrap()
        .replace("\r\n", "\n");
    assert_eq!(script(&en), script(&zh));
    if let Err(e) = Command::new("python3").arg("--version").output() {
        assert_eq!(e.kind(), std::io::ErrorKind::NotFound);
        eprintln!("skipping execution of SPEC scripts: python3 is unavailable");
        return;
    }
    let scratch = Scratch::new("manual");
    for &f in FIXTURES {
        let dst = scratch.0.join(format!("{}.pgp", f.name));
        let out = Command::new("python3")
            .args(["-I", "-B", "-c", script(&en), &f.file(), &f.cert()])
            .arg(&dst)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}: {}",
            f.name,
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(sha256(&fs::read(dst).unwrap()), f.tsk_sha256, "{}", f.name);
    }
}
