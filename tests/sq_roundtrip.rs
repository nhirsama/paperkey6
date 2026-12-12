mod common;

use std::fs;
use std::path::Path;

use common::{TempDir, run_paperkey6, run_sq, sq_available};
use paperkey6::armor::decode_maybe_armored;
use paperkey6::format::{decode_auto, format_fpr_compact, format_fpr_grouped};

/// Strip secret key packets from a standalone TSK file to produce the matching TPK file
/// using an isolated `sq --home` store.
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

/// Full end-to-end check for a given OpenPGP v6 cipher suite / algorithm combination.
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

    // 4. Inspect backup.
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

    // 5. Restore from base16 & raw and verify bit-for-bit equality with original TSK.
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

    let restored_bytes = decode_maybe_armored(&fs::read(&restored_asc).unwrap()).unwrap();
    assert_eq!(restored_bytes, orig_tsk_bin);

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

    // 6. Perform real cryptographic sign/verify and encrypt/decrypt with the RESTORED key.
    let plaintext = tmp.path().join("msg.txt");
    let sig_file = tmp.path().join("msg.sig");
    fs::write(
        &plaintext,
        b"Post-quantum OpenPGP v6 paperkey6 test payload!\n",
    )
    .unwrap();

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
fn roundtrip_mldsa65_ed25519_pqc() {
    verify_suite_roundtrip(
        "mldsa65-ed25519",
        &["--cipher-suite", "mldsa65-ed25519"],
        true,
        true,
    );
}

#[test]
fn roundtrip_mldsa87_ed448_pqc() {
    verify_suite_roundtrip(
        "mldsa87-ed448",
        &["--cipher-suite", "mldsa87-ed448"],
        true,
        true,
    );
}

#[test]
fn roundtrip_slhdsa128s_mlkem768_pqc() {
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
fn roundtrip_cv25519_unencrypted() {
    verify_suite_roundtrip("cv25519-unenc", &["--cipher-suite", "cv25519"], false, true);
}

#[test]
fn roundtrip_primary_only_onto_updated_pubring() {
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
    assert!(ext.status.success());

    // Update certificate with a new User ID after backup.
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
    assert!(res.status.success());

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
    assert!(String::from_utf8_lossy(&inspect.stdout).contains("root-new@example.org"));
}

#[test]
fn roundtrip_offline_primary_subkey_only() {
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

    let full_raw = run_paperkey6(&["extract", "-f", "raw", full_tsk.to_str().unwrap()], None);
    assert!(full_raw.status.success());
    let (full_backup, _) = decode_auto(&full_raw.stdout).unwrap();

    let sub0_fpr = format_fpr_compact(&full_backup.subkeys[0].fingerprint);
    let sub0_b16 = run_paperkey6(
        &[
            "extract",
            "--key",
            &sub0_fpr[..16],
            full_tsk.to_str().unwrap(),
        ],
        None,
    );
    assert!(sub0_b16.status.success());
    let (sub0_backup, _) = decode_auto(&sub0_b16.stdout).unwrap();
    assert!(sub0_backup.primary_secret.is_none());
    assert_eq!(sub0_backup.subkeys.len(), 1);

    let restored_sub0 = tmp.path().join("restored-sub0.asc");
    assert!(
        run_paperkey6(
            &[
                "restore",
                "--pubring",
                pub_file.to_str().unwrap(),
                "-o",
                restored_sub0.to_str().unwrap(),
            ],
            Some(&sub0_b16.stdout),
        )
        .status
        .success()
    );

    // Re-extracting from the offline-primary TSK (Tag 6 + Tag 7) yields the exact same raw bytes.
    let re_ext = run_paperkey6(
        &["extract", "-f", "raw", restored_sub0.to_str().unwrap()],
        None,
    );
    assert!(re_ext.status.success());
    assert_eq!(re_ext.stdout, sub0_backup.encode_raw().unwrap().as_slice());

    let insp = run_paperkey6(&["inspect"], Some(&sub0_b16.stdout));
    assert!(insp.status.success());
    assert!(String::from_utf8_lossy(&insp.stdout).contains("offline primary key"));
}

#[test]
fn rejects_sq_v4_key() {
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
        &[
            "extract",
            "--allow-unencrypted",
            priv_file.to_str().unwrap(),
        ],
        None,
    );
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("unsupported OpenPGP v4"));
}
