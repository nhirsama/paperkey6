use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use paperkey6::armor::decode_maybe_armored;
use paperkey6::format::{decode_auto, format_fpr_grouped};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("paperkey6-e2e-{prefix}-{pid}-{id}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn sq_available() -> bool {
    Command::new("sq")
        .arg("version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn run_sq(args: &[&str]) -> Output {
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

fn run_paperkey6(args: &[&str], stdin_data: Option<&[u8]>) -> Output {
    let bin = env!("CARGO_BIN_EXE_paperkey6");
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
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

/// Strip secret key packets from a standalone TSK file to produce the matching TPK file
/// by using an isolated `sq --home` store.
fn extract_pub_via_sq(dir: &Path, tsk_path: &Path, pub_path: &Path) {
    let home = dir.join("sq-pub-home");
    fs::create_dir_all(&home).unwrap();
    let home_s = home.to_str().unwrap();
    run_sq(&[
        "--home",
        home_s,
        "--batch",
        "cert",
        "import",
        tsk_path.to_str().unwrap(),
    ]);
    run_sq(&[
        "--home",
        home_s,
        "--batch",
        "cert",
        "export",
        "--all",
        "--output",
        pub_path.to_str().unwrap(),
    ]);
}

/// Full end-to-end check for a given cipher suite / algorithm combination.
fn verify_suite_roundtrip(
    label: &str,
    extra_gen_args: &[&str],
    use_password: bool,
    test_encrypt: bool,
) {
    if !sq_available() {
        eprintln!("skipping {label}: `sq` binary not found in PATH");
        return;
    }

    let tmp = TempDir::new(label);
    let pw_file = tmp.path().join("password.txt");
    let priv_file = tmp.path().join("secret.asc");
    let rev_file = tmp.path().join("rev.asc");
    let pub_file = tmp.path().join("pub.asc");
    let email = format!("{label}@example.org");

    let mut gen_args: Vec<&str> = vec![
        "--home",
        "none",
        "--batch",
        "key",
        "generate",
        "--own-key",
        "--name",
        "Paperkey6 Test",
        "--email",
        &email,
        "--profile",
        "rfc9580",
        "--output",
        priv_file.to_str().unwrap(),
        "--rev-cert",
        rev_file.to_str().unwrap(),
    ];
    gen_args.extend_from_slice(extra_gen_args);

    if use_password {
        fs::write(&pw_file, "correct-horse-battery-staple-v6").unwrap();
        gen_args.push("--new-password-file");
        gen_args.push(pw_file.to_str().unwrap());
    } else {
        gen_args.push("--without-password");
    }

    run_sq(&gen_args);
    extract_pub_via_sq(tmp.path(), &priv_file, &pub_file);

    let orig_tsk_asc = fs::read(&priv_file).unwrap();
    let orig_tsk_bin = decode_maybe_armored(&orig_tsk_asc).unwrap();

    // 1. Extract as base16 (via stdin pipe).
    let mut extract_args = vec!["extract"];
    if !use_password {
        // Without --allow-unencrypted it must fail!
        let fail_out = run_paperkey6(&extract_args, Some(&orig_tsk_asc));
        assert!(
            !fail_out.status.success(),
            "expected unencrypted extract to fail without --allow-unencrypted"
        );
        extract_args.push("--allow-unencrypted");
    }
    let b16_out = run_paperkey6(&extract_args, Some(&orig_tsk_asc));
    assert!(
        b16_out.status.success(),
        "extract base16 failed: {}",
        String::from_utf8_lossy(&b16_out.stderr)
    );
    let b16_text = String::from_utf8(b16_out.stdout.clone()).unwrap();

    // 2. Extract as raw (via file argument).
    let mut raw_args = vec!["extract", "-f", "raw", priv_file.to_str().unwrap()];
    if !use_password {
        raw_args.push("--allow-unencrypted");
    }
    let raw_out = run_paperkey6(&raw_args, None);
    assert!(
        raw_out.status.success(),
        "extract raw failed: {}",
        String::from_utf8_lossy(&raw_out.stderr)
    );
    let raw_bytes = raw_out.stdout;

    // Verify PQC / v6 payload is drastically smaller than the full TSK.
    eprintln!(
        "[{label}] original TSK: {} B (armored {} B) -> PK6 raw: {} B ({:.1}x smaller)",
        orig_tsk_bin.len(),
        orig_tsk_asc.len(),
        raw_bytes.len(),
        orig_tsk_bin.len() as f64 / raw_bytes.len() as f64
    );
    assert!(raw_bytes.len() < orig_tsk_bin.len());

    // 3. Verify primary fingerprint is visibly aligned on lines 02 and 03 of base16 output.
    let (parsed_backup, _) = decode_auto(&raw_bytes).unwrap();
    let grouped_fpr = format_fpr_grouped(&parsed_backup.primary_fpr);
    let (first_half, second_half) = grouped_fpr.split_at(39);
    assert!(
        b16_text.contains(&format!("02: {first_half}")),
        "primary fpr first half not aligned on line 02:\n{b16_text}"
    );
    assert!(
        b16_text.contains(&format!("03: {}", second_half.trim_start())),
        "primary fpr second half not aligned on line 03:\n{b16_text}"
    );

    // 4. Inspect both base16 and raw backups.
    let inspect_out = run_paperkey6(&["inspect"], Some(b16_text.as_bytes()));
    assert!(
        inspect_out.status.success(),
        "inspect failed: {}",
        String::from_utf8_lossy(&inspect_out.stderr)
    );
    let inspect_str = String::from_utf8(inspect_out.stdout).unwrap();
    assert!(inspect_str.contains("Integrity:   OK"));
    if use_password {
        assert!(inspect_str.contains("AEAD"));
    } else {
        assert!(inspect_str.contains("UNENCRYPTED"));
    }

    // 5. Restore from base16 -> file (check 0600 permissions) and verify bit-for-bit equality.
    let restored_asc = tmp.path().join("restored.asc");
    let restore_b16 = run_paperkey6(
        &[
            "restore",
            "--pubring",
            pub_file.to_str().unwrap(),
            "-o",
            restored_asc.to_str().unwrap(),
        ],
        Some(b16_text.as_bytes()),
    );
    assert!(
        restore_b16.status.success(),
        "restore from base16 failed: {}",
        String::from_utf8_lossy(&restore_b16.stderr)
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&restored_asc).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "restored secret file must have 0600 mode");
    }

    let restored_bytes = decode_maybe_armored(&fs::read(&restored_asc).unwrap()).unwrap();
    assert_eq!(
        restored_bytes, orig_tsk_bin,
        "restored binary TSK must match original TSK packets (same cert packets)"
    );

    // Also verify restore from raw -> --binary matches identically.
    let restore_raw = run_paperkey6(
        &[
            "restore",
            "--pubring",
            pub_file.to_str().unwrap(),
            "--binary",
        ],
        Some(&raw_bytes),
    );
    assert!(restore_raw.status.success());
    assert_eq!(restore_raw.stdout, orig_tsk_bin);

    // 6. Real cryptographic operations using the RESTORED secret key!
    let plaintext = tmp.path().join("msg.txt");
    let sig_file = tmp.path().join("msg.sig");
    fs::write(&plaintext, b"Post-quantum OpenPGP v6 paperkey6 test payload!\n").unwrap();

    let mut sign_args = vec!["--home", "none", "--batch"];
    if use_password {
        sign_args.push("--password-file");
        sign_args.push(pw_file.to_str().unwrap());
    }
    sign_args.extend_from_slice(&[
        "sign",
        "--signer-file",
        restored_asc.to_str().unwrap(),
        "--signature-file",
        sig_file.to_str().unwrap(),
        plaintext.to_str().unwrap(),
    ]);
    run_sq(&sign_args);

    run_sq(&[
        "--home",
        "none",
        "--batch",
        "verify",
        "--signer-file",
        pub_file.to_str().unwrap(),
        "--signature-file",
        sig_file.to_str().unwrap(),
        plaintext.to_str().unwrap(),
    ]);

    if test_encrypt {
        let ciphertext = tmp.path().join("msg.pgp");
        let decrypted = tmp.path().join("msg.dec");
        run_sq(&[
            "--home",
            "none",
            "--batch",
            "encrypt",
            "--for-file",
            pub_file.to_str().unwrap(),
            "--without-signature",
            "--output",
            ciphertext.to_str().unwrap(),
            plaintext.to_str().unwrap(),
        ]);

        let mut dec_args = vec!["--home", "none", "--batch"];
        if use_password {
            dec_args.push("--password-file");
            dec_args.push(pw_file.to_str().unwrap());
        }
        dec_args.extend_from_slice(&[
            "decrypt",
            "--recipient-file",
            restored_asc.to_str().unwrap(),
            "--output",
            decrypted.to_str().unwrap(),
            ciphertext.to_str().unwrap(),
        ]);
        run_sq(&dec_args);
        assert_eq!(fs::read(&decrypted).unwrap(), fs::read(&plaintext).unwrap());
    }
}

#[test]
fn test_e2e_mldsa65_ed25519_pqc_encrypted() {
    verify_suite_roundtrip(
        "mldsa65-ed25519",
        &["--cipher-suite", "mldsa65-ed25519"],
        true,
        true,
    );
}

#[test]
fn test_e2e_mldsa87_ed448_pqc_encrypted() {
    verify_suite_roundtrip(
        "mldsa87-ed448",
        &["--cipher-suite", "mldsa87-ed448"],
        true,
        true,
    );
}

#[test]
fn test_e2e_slhdsa128s_mlkem768_pqc_encrypted() {
    verify_suite_roundtrip(
        "slhdsa128s-mlkem768",
        &[
            "--signing-algorithm",
            "slhdsa128s",
            "--encryption-algorithm",
            "mlkem768-x25519",
        ],
        true,
        true,
    );
}

#[test]
fn test_e2e_cv25519_unencrypted_guard() {
    verify_suite_roundtrip("cv25519-unenc", &["--cipher-suite", "cv25519"], false, true);
}

#[test]
fn test_e2e_primary_only_and_updated_pubring() {
    if !sq_available() {
        return;
    }

    let tmp = TempDir::new("primary-only");
    let home = tmp.path().join("sq-home");
    fs::create_dir_all(&home).unwrap();
    let home_s = home.to_str().unwrap();
    let pw_file = tmp.path().join("pw.txt");
    fs::write(&pw_file, "pqc-root-passphrase").unwrap();

    run_sq(&[
        "--home",
        home_s,
        "--batch",
        "key",
        "generate",
        "--own-key",
        "--name",
        "Root Key",
        "--email",
        "root@example.org",
        "--profile",
        "rfc9580",
        "--cipher-suite",
        "mldsa65-ed25519",
        "--new-password-file",
        pw_file.to_str().unwrap(),
    ]);

    let tsk_file = tmp.path().join("tsk.asc");
    run_sq(&[
        "--home",
        home_s,
        "--batch",
        "--password-file",
        pw_file.to_str().unwrap(),
        "key",
        "export",
        "--cert-email",
        "root@example.org",
        "--output",
        tsk_file.to_str().unwrap(),
    ]);

    // Extract ONLY the primary key.
    let backup_file = tmp.path().join("root.pk6");
    let ext = run_paperkey6(
        &[
            "extract",
            "--primary-only",
            tsk_file.to_str().unwrap(),
            "-o",
            backup_file.to_str().unwrap(),
        ],
        None,
    );
    assert!(
        ext.status.success(),
        "extract --primary-only failed: {}",
        String::from_utf8_lossy(&ext.stderr)
    );

    // Later, add a new User ID to the certificate and export the updated pubring!
    run_sq(&[
        "--home",
        home_s,
        "--batch",
        "--password-file",
        pw_file.to_str().unwrap(),
        "key",
        "userid",
        "add",
        "--cert-email",
        "root@example.org",
        "--email",
        "root-new@example.org",
    ]);

    let updated_pub = tmp.path().join("pub-updated.asc");
    run_sq(&[
        "--home",
        home_s,
        "--batch",
        "cert",
        "export",
        "--cert-email",
        "root@example.org",
        "--output",
        updated_pub.to_str().unwrap(),
    ]);

    // Restore using the OLD primary-only backup + UPDATED public key!
    let restored = tmp.path().join("restored-root.asc");
    let res = run_paperkey6(
        &[
            "restore",
            "--pubring",
            updated_pub.to_str().unwrap(),
            "--secrets",
            backup_file.to_str().unwrap(),
            "-o",
            restored.to_str().unwrap(),
        ],
        None,
    );
    assert!(
        res.status.success(),
        "restore onto updated pubring failed: {}",
        String::from_utf8_lossy(&res.stderr)
    );

    // Verify restored key is valid in a fresh sq home and carries the new User ID!
    let fresh_home = tmp.path().join("fresh-home");
    fs::create_dir_all(&fresh_home).unwrap();
    run_sq(&[
        "--home",
        fresh_home.to_str().unwrap(),
        "--batch",
        "key",
        "import",
        restored.to_str().unwrap(),
    ]);
    let inspect = run_sq(&[
        "--home",
        fresh_home.to_str().unwrap(),
        "--batch",
        "inspect",
        restored.to_str().unwrap(),
    ]);
    let inspect_out = String::from_utf8_lossy(&inspect.stdout);
    assert!(inspect_out.contains("root-new@example.org"));
}

#[test]
fn test_e2e_v4_key_rejected() {
    if !sq_available() {
        return;
    }
    let tmp = TempDir::new("v4-reject");
    let priv_file = tmp.path().join("v4.asc");
    let rev_file = tmp.path().join("v4.rev");
    run_sq(&[
        "--home",
        "none",
        "--batch",
        "key",
        "generate",
        "--own-key",
        "--name",
        "Legacy V4",
        "--email",
        "v4@example.org",
        "--profile",
        "rfc4880",
        "--without-password",
        "--output",
        priv_file.to_str().unwrap(),
        "--rev-cert",
        rev_file.to_str().unwrap(),
    ]);

    let out = run_paperkey6(
        &["extract", "--allow-unencrypted", priv_file.to_str().unwrap()],
        None,
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unsupported OpenPGP v4"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn test_e2e_offline_primary_and_key_filter() {
    if !sq_available() {
        return;
    }

    let tmp = TempDir::new("offline-primary");
    let home = tmp.path().join("sq-home");
    fs::create_dir_all(&home).unwrap();
    let home_s = home.to_str().unwrap();
    let pw_file = tmp.path().join("pw.txt");
    fs::write(&pw_file, "offline-primary-passphrase").unwrap();

    run_sq(&[
        "--home",
        home_s,
        "--batch",
        "key",
        "generate",
        "--own-key",
        "--name",
        "Offline Primary",
        "--email",
        "offline@example.org",
        "--profile",
        "rfc9580",
        "--cipher-suite",
        "mldsa65-ed25519",
        "--new-password-file",
        pw_file.to_str().unwrap(),
    ]);

    let full_tsk = tmp.path().join("full-tsk.asc");
    run_sq(&[
        "--home",
        home_s,
        "--batch",
        "--password-file",
        pw_file.to_str().unwrap(),
        "key",
        "export",
        "--cert-email",
        "offline@example.org",
        "--output",
        full_tsk.to_str().unwrap(),
    ]);

    let pub_file = tmp.path().join("pub.asc");
    run_sq(&[
        "--home",
        home_s,
        "--batch",
        "cert",
        "export",
        "--cert-email",
        "offline@example.org",
        "--output",
        pub_file.to_str().unwrap(),
    ]);

    // Extract full backup first so we can grab the exact subkey fingerprints.
    let full_raw = run_paperkey6(&["extract", "-f", "raw", full_tsk.to_str().unwrap()], None);
    assert!(full_raw.status.success());
    let (full_backup, _) = decode_auto(&full_raw.stdout).unwrap();
    assert!(full_backup.primary_secret.is_some());
    assert!(full_backup.subkeys.len() >= 2);

    let sub0_fpr = paperkey6::format::format_fpr_compact(&full_backup.subkeys[0].fingerprint);
    let sub0_prefix = &sub0_fpr[..16];

    // 1. Test --key <16-char prefix> selecting ONLY subkey 0 (offline primary result!).
    let sub0_b16 = run_paperkey6(
        &["extract", "--key", sub0_prefix, full_tsk.to_str().unwrap()],
        None,
    );
    assert!(
        sub0_b16.status.success(),
        "extract --key failed: {}",
        String::from_utf8_lossy(&sub0_b16.stderr)
    );
    let (sub0_backup, _) = decode_auto(&sub0_b16.stdout).unwrap();
    assert!(sub0_backup.primary_secret.is_none());
    assert_eq!(sub0_backup.primary_fpr, full_backup.primary_fpr);
    assert_eq!(sub0_backup.subkeys.len(), 1);
    assert_eq!(
        sub0_backup.subkeys[0].fingerprint,
        full_backup.subkeys[0].fingerprint
    );

    // 2. Restore subkey-only backup -> produces a TSK with Tag 6 primary + Tag 7 subkey 0.
    let restored_sub0 = tmp.path().join("restored-sub0.asc");
    let res = run_paperkey6(
        &[
            "restore",
            "--pubring",
            pub_file.to_str().unwrap(),
            "-o",
            restored_sub0.to_str().unwrap(),
        ],
        Some(&sub0_b16.stdout),
    );
    assert!(
        res.status.success(),
        "restore offline-primary backup failed: {}",
        String::from_utf8_lossy(&res.stderr)
    );

    // 3. Re-extracting from that offline-primary TSK (Tag 6 + Tag 7) must also succeed!
    let re_ext = run_paperkey6(
        &["extract", "-f", "raw", restored_sub0.to_str().unwrap()],
        None,
    );
    assert!(
        re_ext.status.success(),
        "re-extract from offline-primary TSK failed: {}",
        String::from_utf8_lossy(&re_ext.stderr)
    );
    assert_eq!(
        re_ext.stdout,
        sub0_backup.encode_raw().unwrap().as_slice()
    );

    // 4. Inspect output should clearly report offline primary key.
    let insp = run_paperkey6(&["inspect"], Some(&sub0_b16.stdout));
    assert!(insp.status.success());
    let insp_str = String::from_utf8(insp.stdout).unwrap();
    assert!(insp_str.contains("offline primary key"));
}

