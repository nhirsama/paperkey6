mod common;

use std::fs;

use common::{
    TempDir, make_aead_secret_tail, make_cfb_secret_tail, make_synthetic_keypair, make_v6_pub_body,
    make_v6_sig_body, run_paperkey6,
};
use paperkey6::armor::{ARMOR_PRIVATE_KEY, ARMOR_PUBLIC_KEY, decode_maybe_armored, encode_armor};
use paperkey6::format::{Backup, SubkeyBackup, decode_auto, format_fpr_compact};
use paperkey6::openpgp::{
    TAG_PUBLIC_KEY, TAG_PUBLIC_SUBKEY, TAG_SECRET_KEY, TAG_SECRET_SUBKEY, encode_new_format_packet,
    v6_fingerprint,
};
use zeroize::Zeroizing;

#[test]
fn cli_dash_stdin_stdout_and_file_permissions() {
    let tmp = TempDir::new("cli-io");
    let (tsk, tpk) = make_synthetic_keypair();
    let tsk_asc = encode_armor(ARMOR_PRIVATE_KEY, &tsk);
    let tpk_asc = encode_armor(ARMOR_PUBLIC_KEY, &tpk);

    let pub_file = tmp.path().join("pub.asc");
    let backup_file = tmp.path().join("backup.txt");
    let restored_file = tmp.path().join("restored.asc");
    fs::write(&pub_file, &tpk_asc).unwrap();

    // Extract using explicit `-` for stdin and `-o` file output.
    let ext = run_paperkey6(
        &["extract", "-", "-o", backup_file.to_str().unwrap()],
        Some(tsk_asc.as_bytes()),
    );
    assert!(
        ext.status.success(),
        "extract failed: {}",
        String::from_utf8_lossy(&ext.stderr)
    );

    // Restore using explicit `--secrets -` and `-o` file output.
    let backup_bytes = fs::read(&backup_file).unwrap();
    let res = run_paperkey6(
        &[
            "restore",
            "--pubring",
            pub_file.to_str().unwrap(),
            "--secrets",
            "-",
            "-o",
            restored_file.to_str().unwrap(),
        ],
        Some(&backup_bytes),
    );
    assert!(
        res.status.success(),
        "restore failed: {}",
        String::from_utf8_lossy(&res.stderr)
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&backup_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&restored_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    let restored_bin = decode_maybe_armored(&fs::read(&restored_file).unwrap()).unwrap();
    assert_eq!(restored_bin, tsk);
}

#[test]
fn cli_input_format_overrides_reject_mismatched_formats() {
    let tmp = TempDir::new("cli-fmt");
    let (tsk, tpk) = make_synthetic_keypair();
    let pub_file = tmp.path().join("pub.pgp");
    fs::write(&pub_file, &tpk).unwrap();

    let b16 = run_paperkey6(&["extract"], Some(&tsk)).stdout;
    let raw = run_paperkey6(&["extract", "-f", "raw"], Some(&tsk)).stdout;

    // --input-format raw with base16 text must fail.
    let bad1 = run_paperkey6(
        &[
            "restore",
            "--pubring",
            pub_file.to_str().unwrap(),
            "--input-format",
            "raw",
        ],
        Some(&b16),
    );
    assert!(!bad1.status.success());

    // --input-format base16 with raw binary must fail.
    let bad2 = run_paperkey6(
        &[
            "restore",
            "--pubring",
            pub_file.to_str().unwrap(),
            "--input-format",
            "base16",
        ],
        Some(&raw),
    );
    assert!(!bad2.status.success());

    // Explicit matching --input-format succeeds on both inspect and restore.
    assert!(
        run_paperkey6(&["inspect", "--input-format", "raw"], Some(&raw))
            .status
            .success()
    );
    assert!(
        run_paperkey6(&["inspect", "--input-format", "base16"], Some(&b16))
            .status
            .success()
    );
}

#[test]
fn cli_restore_rejects_wrong_pubring_tsk_pubring_missing_and_duplicate_subkey() {
    let tmp = TempDir::new("cli-restore-err");
    let (tsk, tpk) = make_synthetic_keypair();
    let raw_backup = run_paperkey6(&["extract", "-f", "raw"], Some(&tsk)).stdout;

    // 1. Passing a secret key as --pubring must fail.
    let tsk_file = tmp.path().join("tsk.pgp");
    fs::write(&tsk_file, &tsk).unwrap();
    let err_tsk = run_paperkey6(
        &["restore", "--pubring", tsk_file.to_str().unwrap()],
        Some(&raw_backup),
    );
    assert!(!err_tsk.status.success());
    assert!(
        String::from_utf8_lossy(&err_tsk.stderr).contains("secret key packet"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&err_tsk.stderr)
    );

    // 2. Wrong primary fingerprint in pubring must fail.
    let other_pub_body = make_v6_pub_body(35, &[0xFFu8; 64]);
    let mut other_tpk = Vec::new();
    encode_new_format_packet(TAG_PUBLIC_KEY, &other_pub_body, &mut other_tpk).unwrap();
    let other_pub_file = tmp.path().join("other-pub.pgp");
    fs::write(&other_pub_file, &other_tpk).unwrap();
    let err_wrong = run_paperkey6(
        &["restore", "--pubring", other_pub_file.to_str().unwrap()],
        Some(&raw_backup),
    );
    assert!(!err_wrong.status.success());
    assert!(String::from_utf8_lossy(&err_wrong.stderr).contains("fingerprint mismatch"));

    // 3. Pubring missing one of the backed-up subkeys must fail.
    let p_pub = make_v6_pub_body(35, &[0x10u8; 64]);
    let mut partial_tpk = Vec::new();
    encode_new_format_packet(TAG_PUBLIC_KEY, &p_pub, &mut partial_tpk).unwrap();
    let partial_pub_file = tmp.path().join("partial-pub.pgp");
    fs::write(&partial_pub_file, &partial_tpk).unwrap();
    let err_missing = run_paperkey6(
        &["restore", "--pubring", partial_pub_file.to_str().unwrap()],
        Some(&raw_backup),
    );
    assert!(!err_missing.status.success());
    assert!(String::from_utf8_lossy(&err_missing.stderr).contains("not found"));

    // 4. Pubring with a duplicate subkey must fail.
    let s1_pub = make_v6_pub_body(35, &[0x20u8; 64]);
    let bind_sig = make_v6_sig_body(0x18, 32);
    let mut dup_tpk = tpk.clone();
    encode_new_format_packet(TAG_PUBLIC_SUBKEY, &s1_pub, &mut dup_tpk).unwrap();
    encode_new_format_packet(2, &bind_sig, &mut dup_tpk).unwrap();
    let dup_pub_file = tmp.path().join("dup-pub.pgp");
    fs::write(&dup_pub_file, &dup_tpk).unwrap();
    let err_dup = run_paperkey6(
        &["restore", "--pubring", dup_pub_file.to_str().unwrap()],
        Some(&raw_backup),
    );
    assert!(!err_dup.status.success());
    assert!(String::from_utf8_lossy(&err_dup.stderr).contains("duplicate key fingerprint"));
}

#[test]
fn cli_key_filter_validation_and_formatted_prefixes() {
    let (tsk, _) = make_synthetic_keypair();
    let full_raw = run_paperkey6(&["extract", "-f", "raw"], Some(&tsk)).stdout;
    let (backup, _) = decode_auto(&full_raw).unwrap();

    let pri_hex = format_fpr_compact(&backup.primary_fpr);
    let sub1_hex = format_fpr_compact(&backup.subkeys[0].fingerprint);

    // Formatted lowercase prefix with spaces and colons must work.
    let formatted_filter = format!(
        "{}:{}:{}",
        pri_hex[0..4].to_lowercase(),
        &pri_hex[4..8],
        pri_hex[8..12].to_lowercase()
    );
    let ok = run_paperkey6(
        &["extract", "--key", &formatted_filter, "-f", "raw"],
        Some(&tsk),
    );
    assert!(
        ok.status.success(),
        "formatted --key failed: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let (filtered, _) = decode_auto(&ok.stdout).unwrap();
    assert!(filtered.primary_secret.is_some());
    assert!(filtered.subkeys.is_empty());

    // Selecting primary + subkey 1 yields 1 primary + 1 subkey.
    let two = run_paperkey6(
        &[
            "extract",
            "--key",
            &pri_hex[..16],
            "--key",
            &sub1_hex[..16],
            "-f",
            "raw",
        ],
        Some(&tsk),
    );
    assert!(two.status.success());
    let (filtered2, _) = decode_auto(&two.stdout).unwrap();
    assert!(filtered2.primary_secret.is_some());
    assert_eq!(filtered2.subkeys.len(), 1);
    assert_eq!(
        filtered2.subkeys[0].fingerprint,
        backup.subkeys[0].fingerprint
    );

    // Invalid hex filter.
    let bad_hex = run_paperkey6(&["extract", "--key", "ZZZZ1234"], Some(&tsk));
    assert!(!bad_hex.status.success());
    assert!(String::from_utf8_lossy(&bad_hex.stderr).contains("invalid hex"));

    // Non-matching hex filter.
    let not_found = run_paperkey6(&["extract", "--key", "0000000000000000"], Some(&tsk));
    assert!(!not_found.status.success());
    assert!(String::from_utf8_lossy(&not_found.stderr).contains("did not match"));

    // --primary-only conflicts with --key (clap rejects).
    let conflict = run_paperkey6(
        &["extract", "--primary-only", "--key", &pri_hex[..16]],
        Some(&tsk),
    );
    assert!(!conflict.status.success());
}

#[test]
fn cli_inspect_reports_exact_errors_on_corrupted_backups() {
    let (tsk, _) = make_synthetic_keypair();
    let b16 = String::from_utf8(run_paperkey6(&["extract"], Some(&tsk)).stdout).unwrap();
    let mut raw = run_paperkey6(&["extract", "-f", "raw"], Some(&tsk)).stdout;

    // 1-byte typo on line 02 auto-corrects via per-line RS(L+3, L) and reports Recovery in inspect!
    let mut lines_1b: Vec<String> = b16.lines().map(ToString::to_string).collect();
    let line2_idx = lines_1b
        .iter()
        .position(|l| l.trim_start().starts_with("02:"))
        .unwrap();
    let mut l2_1b = lines_1b[line2_idx].trim_start().to_string();
    let repl1 = if &l2_1b[4..5] == "0" { "1" } else { "0" };
    l2_1b.replace_range(4..5, repl1);
    lines_1b[line2_idx] = l2_1b;
    let insp_repaired = run_paperkey6(&["inspect"], Some(lines_1b.join("\n").as_bytes()));
    assert!(insp_repaired.status.success());
    let stdout_rep = String::from_utf8_lossy(&insp_repaired.stdout);
    assert!(
        stdout_rep.contains("Integrity:   OK"),
        "stdout: {stdout_rep}"
    );
    assert!(stdout_rep.contains("Recovery:"), "stdout: {stdout_rep}");

    // 2-byte tamper on line 02 -> inspect must fail and mention line 2 + Reed-Solomon.
    let mut lines_2b: Vec<String> = b16.lines().map(ToString::to_string).collect();
    let mut l2_2b = lines_2b[line2_idx].trim_start().to_string();
    let r1 = if &l2_2b[4..5] == "0" { "1" } else { "0" };
    let r2 = if &l2_2b[6..7] == "0" { "1" } else { "0" };
    l2_2b.replace_range(4..5, r1);
    l2_2b.replace_range(6..7, r2);
    lines_2b[line2_idx] = l2_2b;
    let mutated_b16 = lines_2b.join("\n");

    let insp_b16 = run_paperkey6(&["inspect"], Some(mutated_b16.as_bytes()));
    assert!(!insp_b16.status.success());
    let stderr_b16 = String::from_utf8_lossy(&insp_b16.stderr);
    assert!(stderr_b16.contains("line 2"), "stderr: {stderr_b16}");
    assert!(stderr_b16.contains("Reed-Solomon"), "stderr: {stderr_b16}");

    // Tamper raw payload -> inspect must fail with SHA-256 checksum mismatch.
    raw[20] ^= 0xFF;
    let insp_raw = run_paperkey6(&["inspect"], Some(&raw));
    assert!(!insp_raw.status.success());
    let stderr_raw = String::from_utf8_lossy(&insp_raw.stderr);
    assert!(
        stderr_raw.contains("checksum mismatch"),
        "stderr: {stderr_raw}"
    );
}

#[test]
fn cli_unencrypted_warning_banner_in_base16() {
    let p_pub = make_v6_pub_body(27, &[0xAAu8; 32]);
    let mut p_sec = p_pub;
    p_sec.push(0); // S2K usage 0 = unencrypted
    p_sec.extend_from_slice(&[0xBBu8; 32]);

    let mut tsk = Vec::new();
    encode_new_format_packet(TAG_SECRET_KEY, &p_sec, &mut tsk).unwrap();

    // Must fail without --allow-unencrypted.
    assert!(!run_paperkey6(&["extract"], Some(&tsk)).status.success());

    // Must succeed with --allow-unencrypted and emit visible warning in both output & stderr,
    // without a passphrase hint line.
    let out = run_paperkey6(&["extract", "--allow-unencrypted"], Some(&tsk));
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stdout.contains("WARNING: CONTAINS UNENCRYPTED SECRET KEY MATERIAL"));
    assert!(!stdout.contains("Passphrase hint:"));
    assert!(stderr.contains("UNENCRYPTED"));

    // Encrypted key must NOT emit the unencrypted warning, and MUST emit the passphrase hint line.
    let p_pub2 = make_v6_pub_body(27, &[0xCCu8; 32]);
    let mut p_enc = p_pub2;
    p_enc.extend_from_slice(&make_aead_secret_tail(0xDD, 32));
    let mut enc_tsk = Vec::new();
    encode_new_format_packet(TAG_SECRET_KEY, &p_enc, &mut enc_tsk).unwrap();
    let enc_out = run_paperkey6(&["extract"], Some(&enc_tsk));
    assert!(enc_out.status.success());
    let enc_stdout = String::from_utf8_lossy(&enc_out.stdout);
    assert!(!enc_stdout.contains("UNENCRYPTED"));
    assert!(enc_stdout.contains("# Date: ____________ | Passphrase hint: "));
}

#[test]
fn cli_rejects_forbidden_v6_s2k_usage_255_across_extract_inspect_restore() {
    let tmp = TempDir::new("cli-s2k-255");
    let p_pub = make_v6_pub_body(35, &[0x41u8; 64]);
    let s_pub = make_v6_pub_body(36, &[0x42u8; 64]);
    let p_fpr = v6_fingerprint(&p_pub).unwrap();
    let s_fpr = v6_fingerprint(&s_pub).unwrap();

    let good_sec = make_aead_secret_tail(0x51, 64);
    let mut bad_sec_255 = make_cfb_secret_tail(0x52, 64);
    bad_sec_255[0] = 255;

    let mut tpk = Vec::new();
    let bind_sig = make_v6_sig_body(0x18, 32);
    encode_new_format_packet(TAG_PUBLIC_KEY, &p_pub, &mut tpk).unwrap();
    encode_new_format_packet(TAG_PUBLIC_SUBKEY, &s_pub, &mut tpk).unwrap();
    encode_new_format_packet(2, &bind_sig, &mut tpk).unwrap();
    let pub_file = tmp.path().join("pub.pgp");
    fs::write(&pub_file, &tpk).unwrap();

    // 1. CLI extract rejects primary key with S2K usage 255.
    let mut tsk_bad_pri = Vec::new();
    let mut p_bad = p_pub.clone();
    p_bad.extend_from_slice(&bad_sec_255);
    encode_new_format_packet(TAG_SECRET_KEY, &p_bad, &mut tsk_bad_pri).unwrap();
    let ext_pri = run_paperkey6(&["extract"], Some(&tsk_bad_pri));
    assert!(!ext_pri.status.success());
    let ext_pri_err = String::from_utf8_lossy(&ext_pri.stderr);
    assert!(
        ext_pri_err.contains("255") && ext_pri_err.contains("RFC 9580"),
        "unexpected stderr: {ext_pri_err}"
    );

    // 2. CLI extract rejects subkey with S2K usage 255.
    let mut tsk_bad_sub = Vec::new();
    let mut p_good = p_pub;
    p_good.extend_from_slice(&good_sec);
    let mut s_bad = s_pub;
    s_bad.extend_from_slice(&bad_sec_255);
    encode_new_format_packet(TAG_SECRET_KEY, &p_good, &mut tsk_bad_sub).unwrap();
    encode_new_format_packet(TAG_SECRET_SUBKEY, &s_bad, &mut tsk_bad_sub).unwrap();
    let ext_sub = run_paperkey6(&["extract"], Some(&tsk_bad_sub));
    assert!(!ext_sub.status.success());
    assert!(String::from_utf8_lossy(&ext_sub.stderr).contains("255"));

    // 3. CLI inspect & restore both reject forged PK6 backups containing S2K usage 255
    //    (in either primary or subkey, in both base16 and raw formats).
    let forged_cases = [
        Backup {
            primary_fpr: p_fpr,
            primary_secret: Some(Zeroizing::new(bad_sec_255.clone())),
            subkeys: vec![],
        },
        Backup {
            primary_fpr: p_fpr,
            primary_secret: Some(Zeroizing::new(good_sec)),
            subkeys: vec![SubkeyBackup {
                fingerprint: s_fpr,
                secret: Zeroizing::new(bad_sec_255),
            }],
        },
    ];

    for backup in &forged_cases {
        let raw = backup.encode_raw().unwrap();
        let b16 = backup.encode_base16(None).unwrap();

        for payload in [raw.as_slice(), b16.as_bytes()] {
            let insp = run_paperkey6(&["inspect"], Some(payload));
            assert!(!insp.status.success());
            let insp_err = String::from_utf8_lossy(&insp.stderr);
            assert!(
                insp_err.contains("255") && insp_err.contains("RFC 9580"),
                "inspect stderr: {insp_err}"
            );

            let res = run_paperkey6(
                &["restore", "--pubring", pub_file.to_str().unwrap()],
                Some(payload),
            );
            assert!(!res.status.success());
            let res_err = String::from_utf8_lossy(&res.stderr);
            assert!(
                res_err.contains("255") && res_err.contains("RFC 9580"),
                "restore stderr: {res_err}"
            );
        }
    }
}

#[test]
fn cli_refuses_to_overwrite_existing_output_files() {
    let tmp = TempDir::new("cli-no-clobber");
    let (tsk, tpk) = make_synthetic_keypair();
    let pub_file = tmp.path().join("pub.pgp");
    fs::write(&pub_file, &tpk).unwrap();

    let existing_backup = tmp.path().join("existing-backup.txt");
    let existing_secret = tmp.path().join("existing-secret.asc");
    fs::write(&existing_backup, b"sentinel-backup").unwrap();
    fs::write(&existing_secret, b"sentinel-secret").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&existing_backup, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&existing_secret, fs::Permissions::from_mode(0o644)).unwrap();
    }

    // extract -o must fail if target already exists and leave it untouched.
    let ext = run_paperkey6(
        &["extract", "-o", existing_backup.to_str().unwrap()],
        Some(&tsk),
    );
    assert!(!ext.status.success());
    assert_eq!(fs::read(&existing_backup).unwrap(), b"sentinel-backup");

    // restore -o must fail if target already exists and leave it untouched.
    let raw_backup = run_paperkey6(&["extract", "-f", "raw"], Some(&tsk)).stdout;
    let res = run_paperkey6(
        &[
            "restore",
            "--pubring",
            pub_file.to_str().unwrap(),
            "-o",
            existing_secret.to_str().unwrap(),
        ],
        Some(&raw_backup),
    );
    assert!(!res.status.success());
    assert_eq!(fs::read(&existing_secret).unwrap(), b"sentinel-secret");
}

#[test]
fn cli_restore_warns_on_stderr_for_unencrypted_secret_material() {
    let tmp = TempDir::new("cli-restore-unenc-warn");
    let p_pub = make_v6_pub_body(27, &[0xAAu8; 32]);
    let mut p_sec = p_pub.clone();
    p_sec.push(0); // S2K usage 0 = unencrypted
    p_sec.extend_from_slice(&[0xBBu8; 32]);

    let mut tsk = Vec::new();
    encode_new_format_packet(TAG_SECRET_KEY, &p_sec, &mut tsk).unwrap();
    let mut tpk = Vec::new();
    encode_new_format_packet(TAG_PUBLIC_KEY, &p_pub, &mut tpk).unwrap();

    let pub_file = tmp.path().join("pub.pgp");
    fs::write(&pub_file, &tpk).unwrap();

    // Extract raw unencrypted backup (simulating raw pipe or hand-crafted backup).
    let raw_out = run_paperkey6(&["extract", "--allow-unencrypted", "-f", "raw"], Some(&tsk));
    assert!(raw_out.status.success());

    // Restore to stdout: stderr MUST warn about UNENCRYPTED, while stdout remains clean OpenPGP.
    let res = run_paperkey6(
        &[
            "restore",
            "--pubring",
            pub_file.to_str().unwrap(),
            "--binary",
        ],
        Some(&raw_out.stdout),
    );
    assert!(res.status.success());
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(
        stderr.contains("UNENCRYPTED"),
        "expected UNENCRYPTED warning on stderr, got: {stderr}"
    );
    assert_eq!(res.stdout, tsk);

    // Encrypted backup restore MUST NOT emit the unencrypted warning.
    let (enc_tsk, enc_tpk) = make_synthetic_keypair();
    let enc_pub_file = tmp.path().join("enc-pub.pgp");
    fs::write(&enc_pub_file, &enc_tpk).unwrap();
    let enc_raw = run_paperkey6(&["extract", "-f", "raw"], Some(&enc_tsk)).stdout;
    let enc_res = run_paperkey6(
        &["restore", "--pubring", enc_pub_file.to_str().unwrap()],
        Some(&enc_raw),
    );
    assert!(enc_res.status.success());
    assert!(!String::from_utf8_lossy(&enc_res.stderr).contains("UNENCRYPTED"));
}

#[test]
fn cli_key_filter_allows_extracting_encrypted_key_from_mixed_protection_tsk() {
    // Primary is unencrypted (S2K usage 0), subkey is AEAD-encrypted.
    let p_pub = make_v6_pub_body(27, &[0x11u8; 32]);
    let s_pub = make_v6_pub_body(25, &[0x22u8; 32]);
    let p_fpr = format_fpr_compact(&v6_fingerprint(&p_pub).unwrap());
    let s_fpr = format_fpr_compact(&v6_fingerprint(&s_pub).unwrap());

    let mut p_sec = p_pub;
    p_sec.push(0); // unencrypted
    p_sec.extend_from_slice(&[0xAAu8; 32]);

    let mut s_sec = s_pub;
    s_sec.extend_from_slice(&make_aead_secret_tail(0xBB, 32));

    let bind_sig = make_v6_sig_body(0x18, 32);
    let mut tsk = Vec::new();
    encode_new_format_packet(TAG_SECRET_KEY, &p_sec, &mut tsk).unwrap();
    encode_new_format_packet(TAG_SECRET_SUBKEY, &s_sec, &mut tsk).unwrap();
    encode_new_format_packet(2, &bind_sig, &mut tsk).unwrap();

    // Selecting ONLY the encrypted subkey via --key must succeed without --allow-unencrypted
    // and emit no UNENCRYPTED warning.
    let ok = run_paperkey6(&["extract", "--key", &s_fpr[..16], "-f", "raw"], Some(&tsk));
    assert!(
        ok.status.success(),
        "expected encrypted --key extract to succeed: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(!String::from_utf8_lossy(&ok.stderr).contains("UNENCRYPTED"));
    let (backup, _) = decode_auto(&ok.stdout).unwrap();
    assert!(backup.primary_secret.is_none());
    assert_eq!(backup.subkeys.len(), 1);

    // Selecting the unencrypted primary via --key must still fail without --allow-unencrypted.
    let bad = run_paperkey6(&["extract", "--key", &p_fpr[..16], "-f", "raw"], Some(&tsk));
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("unencrypted"));
}

#[test]
fn cli_extract_parity_and_damaged_paper_restore() {
    let tmp = TempDir::new("cli-parity");
    let (tsk, tpk) = make_synthetic_keypair();
    let pub_file = tmp.path().join("pub.pgp");
    fs::write(&pub_file, &tpk).unwrap();

    // --parity with -f raw must be rejected cleanly.
    let bad_raw = run_paperkey6(&["extract", "-f", "raw", "--parity", "4"], Some(&tsk));
    assert!(!bad_raw.status.success());
    assert!(String::from_utf8_lossy(&bad_raw.stderr).contains("--parity"));

    // Extract base16 with 4 cross-line RS parity lines.
    let ext = run_paperkey6(&["extract", "--parity", "4"], Some(&tsk));
    assert!(
        ext.status.success(),
        "extract --parity 4 failed: {}",
        String::from_utf8_lossy(&ext.stderr)
    );
    let b16 = String::from_utf8(ext.stdout).unwrap();
    assert!(b16.contains("P01:") && b16.contains("P04:"));

    // Simulate severe physical damage:
    // - Drop line 01 (Header!) completely
    // - Drop line 03 completely
    // - Corrupt line 05 with an uncorrectable 2-byte error
    // - Introduce 3 unreadable bytes (`???? ?1`) on line 04 (healed per-line!)
    let damaged: String = b16
        .lines()
        .filter(|l| {
            let s = l.trim_start();
            !s.starts_with("01:") && !s.starts_with("03:")
        })
        .map(|l| {
            let s = l.trim_start();
            if s.starts_with("05:") {
                "05: DEAD BEEF DEAD BEEF DEAD BEEF DEAD BEEF  000000".to_string()
            } else if s.starts_with("04:") {
                let mut m = s.to_string();
                m.replace_range(4..8, "????");
                m
            } else {
                l.to_string()
            }
        })
        .map(|l| format!("{l}\n"))
        .collect();

    // Inspect & restore must both succeed and reconstruct the exact bit-for-bit TSK!
    let insp = run_paperkey6(&["inspect"], Some(damaged.as_bytes()));
    assert!(
        insp.status.success(),
        "inspect damaged parity backup failed: {}",
        String::from_utf8_lossy(&insp.stderr)
    );
    let insp_out = String::from_utf8_lossy(&insp.stdout);
    assert!(insp_out.contains("Integrity:   OK"));
    assert!(insp_out.contains("Recovery:"));

    let res = run_paperkey6(
        &[
            "restore",
            "--pubring",
            pub_file.to_str().unwrap(),
            "--binary",
        ],
        Some(damaged.as_bytes()),
    );
    assert!(
        res.status.success(),
        "restore damaged parity backup failed: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    assert_eq!(res.stdout, tsk);
    assert!(String::from_utf8_lossy(&res.stderr).contains("Reed-Solomon FEC repaired backup"));
}

#[test]
fn cli_inspect_displays_redundancy_and_parity_gap_diagnostics() {
    let (tsk, _) = make_synthetic_keypair();

    // 1. Raw binary backup -> no FEC redundancy.
    let raw = run_paperkey6(&["extract", "-f", "raw"], Some(&tsk)).stdout;
    let insp_raw = run_paperkey6(&["inspect"], Some(&raw));
    assert!(insp_raw.status.success());
    let out_raw = String::from_utf8_lossy(&insp_raw.stdout);
    assert!(
        out_raw.contains("Redundancy:  none (raw binary; 64-bit SHA-256 checksum only)"),
        "stdout: {out_raw}"
    );

    // 2. Pure hex (Mode 3) -> no FEC redundancy.
    let pure_hex: String = raw.iter().map(|b| format!("{b:02X}")).collect();
    let insp_hex = run_paperkey6(&["inspect"], Some(pure_hex.as_bytes()));
    assert!(insp_hex.status.success());
    let out_hex = String::from_utf8_lossy(&insp_hex.stdout);
    assert!(
        out_hex.contains("Redundancy:  none (pure hex; 64-bit SHA-256 checksum only)"),
        "stdout: {out_hex}"
    );

    // 3. Default base16 -> per-line RS only.
    let b16 = run_paperkey6(&["extract"], Some(&tsk)).stdout;
    let insp_b16 = run_paperkey6(&["inspect"], Some(&b16));
    assert!(insp_b16.status.success());
    let out_b16 = String::from_utf8_lossy(&insp_b16.stdout);
    assert!(
        out_b16.contains(
            "Redundancy:  per-line RS(L+3, L) (1B auto / 3B '?' per line); no cross-line parity"
        ),
        "stdout: {out_b16}"
    );

    // 4. Base16 with --parity 4 (clean) -> reports 4 cross-line parity lines (P01..P04).
    let b16_p4 =
        String::from_utf8(run_paperkey6(&["extract", "--parity", "4"], Some(&tsk)).stdout).unwrap();
    let insp_p4 = run_paperkey6(&["inspect"], Some(b16_p4.as_bytes()));
    assert!(insp_p4.status.success());
    let out_p4 = String::from_utf8_lossy(&insp_p4.stdout);
    assert!(
        out_p4.contains(
            "Redundancy:  per-line RS(L+3, L) + 4 cross-line parity lines (P01..P04; survives any 4 lost lines)"
        ),
        "stdout: {out_p4}"
    );

    // 5. Lose 2 data lines + damage P02 -> 3 usable parity lines (P01, P03, P04; 2 used, 1 spare remaining).
    let partial_damage: String = b16_p4
        .lines()
        .filter(|l| {
            let s = l.trim_start();
            !s.starts_with("01:") && !s.starts_with("03:")
        })
        .map(|l| {
            if l.trim_start().starts_with("P02:") {
                "P02: 0000 0000 0000 0000 0000 0000 0000 0000  123456"
            } else {
                l
            }
        })
        .map(|l| format!("{l}\n"))
        .collect();
    let insp_partial = run_paperkey6(&["inspect"], Some(partial_damage.as_bytes()));
    assert!(
        insp_partial.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&insp_partial.stderr)
    );
    let out_partial = String::from_utf8_lossy(&insp_partial.stdout);
    assert!(
        out_partial.contains(
            "Redundancy:  per-line RS(L+3, L) + 3 usable parity lines (P01, P03, P04; 1 damaged: P02; 2 used, 1 spare remaining)"
        ),
        "stdout: {out_partial}"
    );

    // 6. Lose 5 data lines with only 4 parity lines -> CLI inspect reports exact 1-line gap.
    let too_many_lost: String = b16_p4
        .lines()
        .filter(|l| {
            let s = l.trim_start();
            !s.starts_with("01:")
                && !s.starts_with("02:")
                && !s.starts_with("03:")
                && !s.starts_with("04:")
                && !s.starts_with("05:")
        })
        .map(|l| format!("{l}\n"))
        .collect();
    let insp_fail = run_paperkey6(&["inspect"], Some(too_many_lost.as_bytes()));
    assert!(!insp_fail.status.success());
    let stderr_fail = String::from_utf8_lossy(&insp_fail.stderr);
    assert!(
        stderr_fail.contains("5 data line(s) damaged/missing (01, 02, 03, 04, 05)"),
        "stderr: {stderr_fail}"
    );
    assert!(
        stderr_fail.contains("only 4 valid parity line(s) available (P01..P04)"),
        "stderr: {stderr_fail}"
    );
    assert!(
        stderr_fail.contains("fix or recover any 1 line(s) above"),
        "stderr: {stderr_fail}"
    );

    // 7. Swapped parity labels conflict even if all the data rows are intact.
    let b16_p2 =
        String::from_utf8(run_paperkey6(&["extract", "--parity", "2"], Some(&tsk)).stdout).unwrap();
    let p01_body = b16_p2
        .lines()
        .find_map(|l| l.trim_start().strip_prefix("P01:"))
        .unwrap();
    let p02_body = b16_p2
        .lines()
        .find_map(|l| l.trim_start().strip_prefix("P02:"))
        .unwrap();
    let swapped_p2: String = b16_p2
        .lines()
        .map(|l| {
            let s = l.trim_start();
            if s.starts_with("P01:") {
                format!("P01:{p02_body}\n")
            } else if s.starts_with("P02:") {
                format!("P02:{p01_body}\n")
            } else {
                format!("{l}\n")
            }
        })
        .collect();
    let insp_swapped = run_paperkey6(&["inspect"], Some(swapped_p2.as_bytes()));
    assert!(!insp_swapped.status.success());
    assert!(insp_swapped.stdout.is_empty());
    let conflict = String::from_utf8_lossy(&insp_swapped.stderr);
    assert!(conflict.contains("P01, P02"), "{conflict}");

    let swapped_and_lost: String = swapped_p2
        .lines()
        .filter(|l| !l.trim_start().starts_with("02:"))
        .map(|l| format!("{l}\n"))
        .collect();
    let insp_swapped_lost = run_paperkey6(&["inspect"], Some(swapped_and_lost.as_bytes()));
    assert!(!insp_swapped_lost.status.success());

    // 8. Intact data + 1-byte '??' erasure on P01 -> inspect must still report P01's repair!
    let p01_erased: String = b16_p2
        .lines()
        .map(|l| {
            let s = l.trim_start();
            if s.starts_with("P01:") {
                let mut m = s.to_string();
                m.replace_range(5..7, "??");
                format!("{m}\n")
            } else {
                format!("{l}\n")
            }
        })
        .collect();
    let insp_p01_rep = run_paperkey6(&["inspect"], Some(p01_erased.as_bytes()));
    assert!(
        insp_p01_rep.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&insp_p01_rep.stderr)
    );
    let out_p01_rep = String::from_utf8_lossy(&insp_p01_rep.stdout);
    assert!(
        out_p01_rep.contains("Recovery:    recovered '?' erasures on line(s) P01 (1 B)"),
        "stdout: {out_p01_rep}"
    );
    assert!(
        out_p01_rep.contains("2 cross-line parity lines (P01, P02; survives any 2 lost lines)"),
        "stdout: {out_p01_rep}"
    );

    // 9. Single 3-digit parity line P001 with 1-byte erasure -> both Recovery and Redundancy use P001.
    let p001_only: String = b16_p2
        .lines()
        .filter(|l| !l.trim_start().starts_with("P02:"))
        .map(|l| {
            if let Some(rest) = l.trim_start().strip_prefix("P01:") {
                let mut s = format!("P001:{rest}");
                s.replace_range(6..8, "??");
                format!("{s}\n")
            } else {
                format!("{l}\n")
            }
        })
        .collect();
    let insp_p001 = run_paperkey6(&["inspect"], Some(p001_only.as_bytes()));
    assert!(
        insp_p001.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&insp_p001.stderr)
    );
    let out_p001 = String::from_utf8_lossy(&insp_p001.stdout);
    assert!(
        out_p001.contains("Recovery:    recovered '?' erasures on line(s) P001 (1 B)"),
        "stdout: {out_p001}"
    );
    assert!(
        out_p001.contains("1 cross-line parity line (P001; survives any 1 lost line)"),
        "stdout: {out_p001}"
    );
}
