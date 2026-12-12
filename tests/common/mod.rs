#![allow(dead_code)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use paperkey6::openpgp::{
    TAG_PUBLIC_KEY, TAG_PUBLIC_SUBKEY, TAG_SECRET_KEY, TAG_SECRET_SUBKEY, encode_new_format_packet,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub fn new(prefix: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("paperkey6-test-{prefix}-{pid}-{id}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Returns true when CI enforces that all external OpenPGP clients (`sq`, `rsop`, `gosop`)
/// must be installed instead of silently skipping tests.
pub fn require_all_clients() -> bool {
    matches!(
        std::env::var("PAPERKEY6_REQUIRE_ALL_CLIENTS")
            .ok()
            .as_deref()
            .map(str::trim),
        Some("1" | "true" | "TRUE" | "yes" | "YES")
    )
}

pub fn sq_available() -> bool {
    let ok = Command::new("sq")
        .arg("version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !ok && require_all_clients() {
        panic!("PAPERKEY6_REQUIRE_ALL_CLIENTS is set, but `sq` was not found in PATH");
    }
    ok
}

pub fn run_sq(args: &[&str]) -> Output {
    let output = Command::new("sq")
        .args(args)
        .output()
        .expect("failed to execute sq");
    assert!(
        output.status.success(),
        "sq {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

pub fn run_paperkey6(args: &[&str], stdin_data: Option<&[u8]>) -> Output {
    let bin = env!("CARGO_BIN_EXE_paperkey6");
    let mut cmd = Command::new(bin);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().expect("failed to spawn paperkey6");
    if let Some(data) = stdin_data {
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(data)
            .expect("write stdin");
    }
    child.wait_with_output().expect("wait paperkey6")
}

/// Build a synthetic RFC 9580 v6 Public-Key / Public-Subkey packet body.
pub fn make_v6_pub_body(alg: u8, pub_material: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(10 + pub_material.len());
    body.push(6); // version 6
    body.extend_from_slice(&1_735_689_600u32.to_be_bytes());
    body.push(alg);
    body.extend_from_slice(&(pub_material.len() as u32).to_be_bytes());
    body.extend_from_slice(pub_material);
    body
}

/// Build a synthetic RFC 9580 v6 AEAD (S2K usage 253) secret tail.
pub fn make_aead_secret_tail(fill: u8, cipher_len: usize) -> Vec<u8> {
    let mut s = vec![
        253, // AEAD
        38,  // params_len = sym(1) + aead(1) + s2k_len(1) + argon2(20) + nonce(15)
        9,   // AES-256
        2,   // OCB
        20,  // s2k_len
        4,   // Argon2
    ];
    s.extend_from_slice(&[fill; 16]); // salt
    s.extend_from_slice(&[1, 4, 16]); // t, p, m
    s.extend_from_slice(&[fill.wrapping_add(1); 15]); // nonce
    s.extend_from_slice(&vec![fill.wrapping_add(2); cipher_len]); // ciphertext
    s.extend_from_slice(&[fill.wrapping_add(3); 16]); // tag
    s
}

/// Build a synthetic RFC 9580 v6 CFB+SHA1 (S2K usage 254) secret tail.
pub fn make_cfb_secret_tail(fill: u8, cipher_len: usize) -> Vec<u8> {
    let mut s = vec![
        254, // CFB + SHA-1
        28,  // params_len = sym(1) + s2k_len(1) + s2k(10) + iv(16)
        9,   // AES-256
        10,  // s2k_len (type 3 + hash + 8B salt + count = 11 -> adjust below)
    ];
    // Adjust exact lengths: sym(1) + s2k_len(1) + s2k(11) + iv(16) = 29
    s[1] = 29;
    s[3] = 11;
    s.push(3); // Iterated + Salted
    s.push(8); // SHA-256
    s.extend_from_slice(&[fill; 8]); // salt
    s.push(0x60); // count
    s.extend_from_slice(&[fill.wrapping_add(1); 16]); // IV
    s.extend_from_slice(&vec![fill.wrapping_add(2); cipher_len]);
    s
}

/// Build a synthetic GNU dummy S2K secret tail (offline key stub).
pub fn make_gnu_dummy_secret_tail() -> Vec<u8> {
    // S2K usage 254, params_len = 7 (sym 1 + s2k_len 1 + s2k 5)
    vec![254, 7, 9, 5, 101, b'G', b'N', b'U', 1]
}

/// Build a synthetic v6 Signature packet body with the requested RFC 9580 signature type.
pub fn make_v6_sig_body(sig_type: u8, len: usize) -> Vec<u8> {
    let mut sig = vec![0x5Au8; len.max(6)];
    sig[0] = 6; // v6 signature
    sig[1] = sig_type;
    sig
}

/// Build a matching pair `(tsk_binary, tpk_binary)` with 1 primary key and 2 subkeys.
pub fn make_synthetic_keypair() -> (Vec<u8>, Vec<u8>) {
    let p_pub = make_v6_pub_body(35, &[0x10u8; 64]);
    let p_sec = make_aead_secret_tail(0x11, 64);

    let s1_pub = make_v6_pub_body(35, &[0x20u8; 64]);
    let s1_sec = make_aead_secret_tail(0x22, 64);

    let s2_pub = make_v6_pub_body(36, &[0x30u8; 96]);
    let s2_sec = make_aead_secret_tail(0x33, 96);

    let uid_body = b"Synthetic Test <test@example.org>";
    let uid_sig = make_v6_sig_body(0x13, 64); // Positive certification
    let subkey_sig = make_v6_sig_body(0x18, 64); // Subkey binding signature

    let mut tsk = Vec::new();
    let mut p_full = p_pub.clone();
    p_full.extend_from_slice(&p_sec);
    encode_new_format_packet(TAG_SECRET_KEY, &p_full, &mut tsk).unwrap();
    encode_new_format_packet(13, uid_body, &mut tsk).unwrap();
    encode_new_format_packet(2, &uid_sig, &mut tsk).unwrap();

    let mut s1_full = s1_pub.clone();
    s1_full.extend_from_slice(&s1_sec);
    encode_new_format_packet(TAG_SECRET_SUBKEY, &s1_full, &mut tsk).unwrap();
    encode_new_format_packet(2, &subkey_sig, &mut tsk).unwrap();

    let mut s2_full = s2_pub.clone();
    s2_full.extend_from_slice(&s2_sec);
    encode_new_format_packet(TAG_SECRET_SUBKEY, &s2_full, &mut tsk).unwrap();
    encode_new_format_packet(2, &subkey_sig, &mut tsk).unwrap();

    let mut tpk = Vec::new();
    encode_new_format_packet(TAG_PUBLIC_KEY, &p_pub, &mut tpk).unwrap();
    encode_new_format_packet(13, uid_body, &mut tpk).unwrap();
    encode_new_format_packet(2, &uid_sig, &mut tpk).unwrap();
    encode_new_format_packet(TAG_PUBLIC_SUBKEY, &s1_pub, &mut tpk).unwrap();
    encode_new_format_packet(2, &subkey_sig, &mut tpk).unwrap();
    encode_new_format_packet(TAG_PUBLIC_SUBKEY, &s2_pub, &mut tpk).unwrap();
    encode_new_format_packet(2, &subkey_sig, &mut tpk).unwrap();

    (tsk, tpk)
}
