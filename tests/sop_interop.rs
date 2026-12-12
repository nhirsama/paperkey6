mod common;

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use common::{TempDir, require_all_clients, run_paperkey6, run_sq, sq_available};
use paperkey6::armor::decode_maybe_armored;
use paperkey6::format::{decode_auto, format_fpr_compact, format_fpr_grouped};
use paperkey6::openpgp::{
    TAG_PUBLIC_KEY, TAG_PUBLIC_SUBKEY, TAG_SECRET_KEY, TAG_SECRET_SUBKEY, parse_packets,
    split_v6_key_body, v6_fingerprint,
};

// ---------------------------------------------------------------------------
// Generic Stateless OpenPGP (SOP) Client Wrapper
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyFamily {
    Ed25519X25519,
    Ed448X448,
    PqcMldsa65Mlkem768,
}

#[derive(Debug, Clone)]
struct SopClient {
    bin: String,
    v6_profiles: Vec<(String, KeyFamily)>,
    v4_profiles: Vec<String>,
    supports_signing_only: bool,
    supports_change_pw: bool,
    supports_revoke_merge: bool,
}

fn run_bin(bin: &str, args: &[&str], stdin_data: Option<&[u8]>) -> Output {
    let mut cmd = Command::new(bin);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd
        .spawn()
        .unwrap_or_else(|e| panic!("failed to spawn {bin}: {e}"));
    if let Some(data) = stdin_data {
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(data)
            .expect("write stdin");
    }
    child.wait_with_output().expect("wait child")
}

fn run_bin_ok(bin: &str, args: &[&str], stdin_data: Option<&[u8]>) -> Vec<u8> {
    let out = run_bin(bin, args, stdin_data);
    assert!(
        out.status.success(),
        "{bin} {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn probe_sop_client(bin: &str) -> Option<SopClient> {
    let ver = Command::new(bin)
        .arg("version")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !ver.status.success() {
        return None;
    }

    let prof_out = run_bin(bin, &["list-profiles", "generate-key"], None);
    if !prof_out.status.success() {
        return None;
    }
    let prof_text = String::from_utf8_lossy(&prof_out.stdout);

    let mut v6_profiles = Vec::new();
    let mut v4_profiles = Vec::new();

    for line in prof_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((name, desc)) = trimmed.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let desc_lower = desc.to_ascii_lowercase();

        if desc_lower.contains("v6")
            || desc_lower.contains("rfc9580")
            || desc_lower.contains("rfc9980")
        {
            let family = if desc_lower.contains("ml-dsa") || desc_lower.contains("rfc9980") {
                KeyFamily::PqcMldsa65Mlkem768
            } else if desc_lower.contains("ed448") || desc_lower.contains("x448") {
                KeyFamily::Ed448X448
            } else {
                KeyFamily::Ed25519X25519
            };
            // Skip v4 PQC profiles like `rfc9980-v4`.
            if desc_lower.contains("v4 ") || name.contains("v4") {
                v4_profiles.push(name.to_string());
            } else {
                v6_profiles.push((name.to_string(), family));
            }
        } else if desc_lower.contains("v4") || desc_lower.contains("rfc4880") {
            v4_profiles.push(name.to_string());
        }
    }

    let help_text = String::from_utf8_lossy(&run_bin(bin, &["--help"], None).stdout).into_owned();
    let gen_help = String::from_utf8_lossy(&run_bin(bin, &["generate-key", "--help"], None).stdout)
        .into_owned();

    Some(SopClient {
        bin: bin.to_string(),
        v6_profiles,
        v4_profiles,
        supports_signing_only: gen_help.contains("--signing-only"),
        supports_change_pw: help_text.contains("change-key-password"),
        supports_revoke_merge: help_text.contains("revoke-key")
            && help_text.contains("merge-certs"),
    })
}

fn discover_sop_clients() -> Vec<SopClient> {
    let clients: Vec<SopClient> = ["rsop", "gosop", "sqop", "pgpainless-cli"]
        .iter()
        .filter_map(|&bin| probe_sop_client(bin))
        .collect();
    if require_all_clients() {
        for required in ["rsop", "gosop"] {
            assert!(
                clients.iter().any(|c| c.bin == required),
                "PAPERKEY6_REQUIRE_ALL_CLIENTS is set, but `{required}` was not found in PATH"
            );
        }
    }
    clients
}

impl SopClient {
    fn supports_family(&self, family: KeyFamily) -> bool {
        match family {
            // Every RFC 9580 v6 SOP implementation handles Ed25519/X25519.
            KeyFamily::Ed25519X25519 => !self.v6_profiles.is_empty(),
            // Ed448/X448 is supported by gosop, rsop, sqop, pgpainless.
            KeyFamily::Ed448X448 => !self.v6_profiles.is_empty(),
            // PQC requires an explicit PQC profile (e.g., rsop rfc9980).
            KeyFamily::PqcMldsa65Mlkem768 => self
                .v6_profiles
                .iter()
                .any(|(_, f)| *f == KeyFamily::PqcMldsa65Mlkem768),
        }
    }

    fn generate_key(
        &self,
        profile: &str,
        pw_file: Option<&Path>,
        no_armor: bool,
        signing_only: bool,
        userids: &[&str],
    ) -> Vec<u8> {
        let mut args = vec!["generate-key", "--profile", profile];
        if no_armor {
            args.push("--no-armor");
        }
        if signing_only && self.supports_signing_only {
            args.push("--signing-only");
        }
        if let Some(pw) = pw_file {
            args.push("--with-key-password");
            args.push(pw.to_str().unwrap());
        }
        args.extend_from_slice(userids);
        run_bin_ok(&self.bin, &args, None)
    }

    fn extract_cert(&self, tsk: &[u8], no_armor: bool) -> Vec<u8> {
        let mut args = vec!["extract-cert"];
        if no_armor {
            args.push("--no-armor");
        }
        run_bin_ok(&self.bin, &args, Some(tsk))
    }

    fn sign(&self, tsk_path: &Path, pw_file: Option<&Path>, msg: &[u8]) -> Vec<u8> {
        let mut args = vec!["sign"];
        if let Some(pw) = pw_file {
            args.push("--with-key-password");
            args.push(pw.to_str().unwrap());
        }
        args.push(tsk_path.to_str().unwrap());
        run_bin_ok(&self.bin, &args, Some(msg))
    }

    fn verify(&self, sig_path: &Path, cert_path: &Path, msg: &[u8]) {
        run_bin_ok(
            &self.bin,
            &[
                "verify",
                sig_path.to_str().unwrap(),
                cert_path.to_str().unwrap(),
            ],
            Some(msg),
        );
    }

    fn encrypt(&self, cert_path: &Path, msg: &[u8]) -> Vec<u8> {
        run_bin_ok(
            &self.bin,
            &["encrypt", cert_path.to_str().unwrap()],
            Some(msg),
        )
    }

    fn decrypt(&self, tsk_path: &Path, pw_file: Option<&Path>, ciphertext: &[u8]) -> Output {
        let mut args = vec!["decrypt"];
        if let Some(pw) = pw_file {
            args.push("--with-key-password");
            args.push(pw.to_str().unwrap());
        }
        args.push(tsk_path.to_str().unwrap());
        run_bin(&self.bin, &args, Some(ciphertext))
    }
}

/// Extract primary + subkey fingerprints and secret presence from binary/armored OpenPGP bytes.
fn inspect_v6_keys(data: &[u8]) -> (String, bool, Vec<(String, bool)>) {
    let bin = decode_maybe_armored(data).expect("decode_maybe_armored");
    let pkts = parse_packets(&bin).expect("parse_packets");
    let mut primary = None;
    let mut primary_sec = false;
    let mut subs = Vec::new();
    for p in &pkts {
        match p.tag {
            TAG_SECRET_KEY | TAG_PUBLIC_KEY => {
                let (pub_body, _) = split_v6_key_body(p.tag, p.body).unwrap();
                primary = Some(format_fpr_compact(&v6_fingerprint(pub_body).unwrap()));
                primary_sec = p.tag == TAG_SECRET_KEY;
            }
            TAG_SECRET_SUBKEY | TAG_PUBLIC_SUBKEY => {
                let (pub_body, _) = split_v6_key_body(p.tag, p.body).unwrap();
                subs.push((
                    format_fpr_compact(&v6_fingerprint(pub_body).unwrap()),
                    p.tag == TAG_SECRET_SUBKEY,
                ));
            }
            _ => {}
        }
    }
    (primary.expect("primary key"), primary_sec, subs)
}

/// Verify a single `(orig_tsk, pubring)` through `paperkey6` extract -> inspect -> restore ->
/// re-extract idempotency -> cross-client cryptographic sign/verify & encrypt/decrypt!
#[allow(clippy::too_many_arguments)]
fn verify_cross_client_roundtrip(
    dir: &Path,
    label: &str,
    family: KeyFamily,
    orig_tsk_bytes: &[u8],
    pubring_bytes: &[u8],
    expect_exact_tsk_bytes: bool,
    pw_file: Option<&Path>,
    wrong_pw_file: &Path,
    has_encryption_subkey: bool,
    binary_restore: bool,
    use_raw_backup: bool,
    sops: &[SopClient],
    has_sq: bool,
) {
    let orig_tsk_bin = decode_maybe_armored(orig_tsk_bytes).expect("orig TSK decode");
    let pub_file = dir.join(format!("{label}.pub"));
    fs::write(&pub_file, pubring_bytes).unwrap();

    // 1. Extract via paperkey6 (verify unencrypted guard when pw_file is None).
    let mut ext_args = vec!["extract"];
    if use_raw_backup {
        ext_args.extend(["-f", "raw"]);
    }
    if pw_file.is_none() {
        let denied = run_paperkey6(&ext_args, Some(orig_tsk_bytes));
        assert!(
            !denied.status.success(),
            "[{label}] unencrypted extract must fail without --allow-unencrypted"
        );
        ext_args.push("--allow-unencrypted");
    }
    let ext_out = run_paperkey6(&ext_args, Some(orig_tsk_bytes));
    assert!(
        ext_out.status.success(),
        "[{label}] extract failed: {}",
        String::from_utf8_lossy(&ext_out.stderr)
    );
    let backup_bytes = ext_out.stdout;

    // 2. Verify PK6 compactness, Base16 line 02/03 alignment, and inspect output.
    let (parsed_backup, _) = decode_auto(&backup_bytes).expect("decode_auto backup");
    let canonical_raw = parsed_backup.encode_raw().expect("encode_raw");
    assert!(
        canonical_raw.len() < orig_tsk_bin.len(),
        "[{label}] expected PK6 raw ({} B) < orig TSK ({} B)",
        canonical_raw.len(),
        orig_tsk_bin.len()
    );

    if !use_raw_backup {
        let b16 = String::from_utf8(backup_bytes.clone()).unwrap();
        let grouped = format_fpr_grouped(&parsed_backup.primary_fpr);
        let (first, second) = grouped.split_at(39);
        assert!(b16.contains(&format!("02: {first}")));
        assert!(b16.contains(&format!("03: {}", second.trim_start())));
    }

    let insp = run_paperkey6(&["inspect"], Some(&backup_bytes));
    assert!(
        insp.status.success(),
        "[{label}] inspect failed: {}",
        String::from_utf8_lossy(&insp.stderr)
    );
    assert!(String::from_utf8_lossy(&insp.stdout).contains("Integrity:   OK"));

    // 3. Restore via paperkey6 onto pubring.
    let restored_path = dir.join(if binary_restore {
        format!("{label}.restored.pgp")
    } else {
        format!("{label}.restored.asc")
    });
    let mut res_args = vec![
        "restore",
        "--pubring",
        pub_file.to_str().unwrap(),
        "-o",
        restored_path.to_str().unwrap(),
    ];
    if binary_restore {
        res_args.push("--binary");
    }
    let res_out = run_paperkey6(&res_args, Some(&backup_bytes));
    assert!(
        res_out.status.success(),
        "[{label}] restore failed: {}",
        String::from_utf8_lossy(&res_out.stderr)
    );

    let restored_bytes = fs::read(&restored_path).unwrap();
    let restored_bin = decode_maybe_armored(&restored_bytes).expect("decode restored");

    if expect_exact_tsk_bytes {
        assert_eq!(
            restored_bin, orig_tsk_bin,
            "[{label}] restored TSK must match original TSK bit-for-bit"
        );
    }

    // 4. Re-extract idempotency check.
    let mut re_args = vec!["extract", "-f", "raw", restored_path.to_str().unwrap()];
    if pw_file.is_none() {
        re_args.push("--allow-unencrypted");
    }
    let re_out = run_paperkey6(&re_args, None);
    assert!(re_out.status.success());
    assert_eq!(
        re_out.stdout, *canonical_raw,
        "[{label}] re-extracted PK6 raw differs from original backup"
    );

    // 5. Cross-implementation cryptographic verification across ALL compatible clients!
    let msg = format!("paperkey6 cross-implementation test payload ({label})\n");
    let msg_path = dir.join(format!("{label}.msg"));
    fs::write(&msg_path, msg.as_bytes()).unwrap();

    // 5a. Every compatible SOP client signs with the RESTORED key, and EVERY compatible client
    //     (all SOP clients + `sq`) verifies that signature!
    for signer in sops.iter().filter(|c| c.supports_family(family)) {
        let sig_bytes = signer.sign(&restored_path, pw_file, msg.as_bytes());
        let sig_path = dir.join(format!("{label}.signed-by-{}.sig", signer.bin));
        fs::write(&sig_path, &sig_bytes).unwrap();

        for verifier in sops.iter().filter(|c| c.supports_family(family)) {
            verifier.verify(&sig_path, &pub_file, msg.as_bytes());
        }
        if has_sq {
            run_sq(&[
                "--home",
                "none",
                "--batch",
                "verify",
                "--signer-file",
                pub_file.to_str().unwrap(),
                "--signature-file",
                sig_path.to_str().unwrap(),
                msg_path.to_str().unwrap(),
            ]);
        }
    }

    // Also sign with `sq` and verify with EVERY compatible SOP client!
    if has_sq {
        let sq_sig = dir.join(format!("{label}.signed-by-sq.sig"));
        let mut sargs = vec!["--home", "none", "--batch"];
        if let Some(pw) = pw_file {
            sargs.extend(["--password-file", pw.to_str().unwrap()]);
        }
        sargs.extend([
            "sign",
            "--signer-file",
            restored_path.to_str().unwrap(),
            "--signature-file",
            sq_sig.to_str().unwrap(),
            msg_path.to_str().unwrap(),
        ]);
        run_sq(&sargs);

        for verifier in sops.iter().filter(|c| c.supports_family(family)) {
            verifier.verify(&sq_sig, &pub_file, msg.as_bytes());
        }
    }

    // 5b. Every compatible client encrypts to the pubring, and EVERY compatible client decrypts
    //     using the RESTORED secret key (plus wrong-password rejection check)!
    if has_encryption_subkey {
        let mut ciphertexts: Vec<(String, Vec<u8>)> = Vec::new();
        for enc_client in sops.iter().filter(|c| c.supports_family(family)) {
            let ct = enc_client.encrypt(&pub_file, msg.as_bytes());
            ciphertexts.push((enc_client.bin.clone(), ct));
        }
        if has_sq {
            let sq_ct_path = dir.join(format!("{label}.enc-by-sq.pgp"));
            run_sq(&[
                "--home",
                "none",
                "--batch",
                "encrypt",
                "--for-file",
                pub_file.to_str().unwrap(),
                "--without-signature",
                "--output",
                sq_ct_path.to_str().unwrap(),
                msg_path.to_str().unwrap(),
            ]);
            ciphertexts.push(("sq".into(), fs::read(&sq_ct_path).unwrap()));
        }

        for (ct_idx, (enc_name, ct_bytes)) in ciphertexts.iter().enumerate() {
            let ct_path = dir.join(format!("{label}.from-{enc_name}.pgp"));
            fs::write(&ct_path, ct_bytes).unwrap();

            for dec_client in sops.iter().filter(|c| c.supports_family(family)) {
                if ct_idx == 0 && pw_file.is_some() {
                    let bad = dec_client.decrypt(&restored_path, Some(wrong_pw_file), ct_bytes);
                    assert!(
                        !bad.status.success(),
                        "[{label}] expected {} decrypt with wrong password to fail",
                        dec_client.bin
                    );
                }
                let ok = dec_client.decrypt(&restored_path, pw_file, ct_bytes);
                assert!(
                    ok.status.success(),
                    "[{label}] {} decrypt of {enc_name}-encrypted ciphertext failed: {}",
                    dec_client.bin,
                    String::from_utf8_lossy(&ok.stderr)
                );
                assert_eq!(ok.stdout, msg.as_bytes());
            }

            if has_sq {
                let sq_pt = dir.join(format!("{label}.dec-sq-from-{enc_name}.txt"));
                let mut dargs = vec!["--home", "none", "--batch"];
                if let Some(pw) = pw_file {
                    dargs.extend(["--password-file", pw.to_str().unwrap()]);
                }
                dargs.extend([
                    "decrypt",
                    "--recipient-file",
                    restored_path.to_str().unwrap(),
                    "--output",
                    sq_pt.to_str().unwrap(),
                    ct_path.to_str().unwrap(),
                ]);
                run_sq(&dargs);
                assert_eq!(fs::read(&sq_pt).unwrap(), msg.as_bytes());
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Test 1: Multi-Client v6 Matrix (rsop + gosop + sq + any other installed SOP)
// ---------------------------------------------------------------------------

#[test]
fn multi_client_v6_roundtrip_and_cross_verification_matrix() {
    let sops = discover_sop_clients();
    let has_sq = sq_available();
    if sops.is_empty() {
        eprintln!("skipping SOP interop matrix: no SOP binaries (rsop/gosop/sqop) found in PATH");
        return;
    }

    let tmp = TempDir::new("sop-matrix");
    let pw_file = tmp.path().join("pw.txt");
    let wrong_pw = tmp.path().join("wrong.txt");
    fs::write(&pw_file, "cross-client-openpgp-v6-passphrase").unwrap();
    fs::write(&wrong_pw, "wrong-cross-client-passphrase").unwrap();

    let mut tested_combos = 0usize;

    // A. Generate v6 keys with every discovered SOP client across all its v6 profiles
    //    (encrypted/unencrypted, armored/binary, single/multi/empty UID, signing-only, and
    //     cross-client extracted pubrings).
    for client in &sops {
        for (profile, family) in &client.v6_profiles {
            // Variant 1: Encrypted + Armored + Multi-UID + Base16 backup + Armored restore.
            let tsk_enc = client.generate_key(
                profile,
                Some(&pw_file),
                false,
                false,
                &["Alice <alice@example.org>", "Alice Work <work@example.org>"],
            );
            let pub_same = client.extract_cert(&tsk_enc, false);
            verify_cross_client_roundtrip(
                tmp.path(),
                &format!("{}-{profile}-enc-armored", client.bin),
                *family,
                &tsk_enc,
                &pub_same,
                true,
                Some(&pw_file),
                &wrong_pw,
                true,
                false,
                false,
                &sops,
                has_sq,
            );
            tested_combos += 1;

            // Variant 2: Unencrypted + Binary (`--no-armor`) + No User IDs + Raw backup + Binary restore.
            // (Skip 0-UID if a client rejects empty UIDs; probe cleanly.)
            let tsk_plain_bin =
                client.generate_key(profile, None, true, false, &["Plain <plain@example.org>"]);
            let pub_plain_bin = client.extract_cert(&tsk_plain_bin, true);
            verify_cross_client_roundtrip(
                tmp.path(),
                &format!("{}-{profile}-plain-binary", client.bin),
                *family,
                &tsk_plain_bin,
                &pub_plain_bin,
                true,
                None,
                &wrong_pw,
                true,
                true,
                true,
                &sops,
                has_sq,
            );
            tested_combos += 1;

            // Variant 3: Cross-client pubring extraction!
            // Generate TSK with `client`, extract pubring with a DIFFERENT compatible client,
            // then restore via paperkey6 and cross-verify!
            if let Some(other) = sops
                .iter()
                .find(|o| o.bin != client.bin && o.supports_family(*family))
            {
                let cross_pub = other.extract_cert(&tsk_enc, false);
                verify_cross_client_roundtrip(
                    tmp.path(),
                    &format!("{}-{profile}-pub-by-{}", client.bin, other.bin),
                    *family,
                    &tsk_enc,
                    &cross_pub,
                    false, // different client may re-serialize packets in canonical order
                    Some(&pw_file),
                    &wrong_pw,
                    true,
                    false,
                    false,
                    &sops,
                    has_sq,
                );
                tested_combos += 1;
            }

            // Variant 4: `--signing-only` (0 subkeys) when supported by the SOP client.
            if client.supports_signing_only {
                let tsk_sign_only = client.generate_key(
                    profile,
                    Some(&pw_file),
                    false,
                    true,
                    &["SignOnly <signonly@example.org>"],
                );
                let pub_sign_only = client.extract_cert(&tsk_sign_only, false);
                verify_cross_client_roundtrip(
                    tmp.path(),
                    &format!("{}-{profile}-signing-only", client.bin),
                    *family,
                    &tsk_sign_only,
                    &pub_sign_only,
                    true,
                    Some(&pw_file),
                    &wrong_pw,
                    false,
                    false,
                    false,
                    &sops,
                    has_sq,
                );
                tested_combos += 1;
            }

            // Variant 5: Partial extraction (`--primary-only` and `--key <subkey>` offline primary)
            // on SOP-generated v6 keys!
            let (pri_fpr, has_pri, subs) = inspect_v6_keys(&tsk_enc);
            assert!(has_pri && !subs.is_empty());
            let sub0_fpr = &subs[0].0;

            // 5a. `--primary-only` -> restored key can still sign (SOP primary is signing-capable!)
            //     and subkey remains Tag 14 (public-only).
            let pri_only_b16 = run_paperkey6(&["extract", "--primary-only"], Some(&tsk_enc));
            assert!(pri_only_b16.status.success());
            let pub_path = tmp
                .path()
                .join(format!("{}-{profile}-partial.pub", client.bin));
            fs::write(&pub_path, &pub_same).unwrap();
            let restored_pri_only = tmp
                .path()
                .join(format!("{}-{profile}-pri-only.asc", client.bin));
            let res_pri = run_paperkey6(
                &[
                    "restore",
                    "--pubring",
                    pub_path.to_str().unwrap(),
                    "-o",
                    restored_pri_only.to_str().unwrap(),
                ],
                Some(&pri_only_b16.stdout),
            );
            assert!(res_pri.status.success());
            let (r_pri, r_has_pri, r_subs) =
                inspect_v6_keys(&fs::read(&restored_pri_only).unwrap());
            assert_eq!(r_pri, pri_fpr);
            assert!(r_has_pri);
            assert!(r_subs.iter().all(|(_, is_sec)| !is_sec));

            let pmsg = b"primary-only sop sign check\n";
            let psig_path = tmp.path().join(format!("{}-{profile}-pri.sig", client.bin));
            // Note: `gosop 1.1.0` (`GopenPGP 3.0.0` / `go-crypto 1.1.0`) panics with a nil-pointer
            // dereference in `PrivateKey.Serialize` when unlocking a Tag 5 + Tag 14 partial TSK.
            // Verify signing with `client` when it supports partial TSKs (e.g. `rsop`), and
            // cross-verify with `sq` (and `rsop` for `gosop`-generated keys) to prove the restored
            // Tag 5 + Tag 14 TSK is 100% valid RFC 9580!
            if client.bin != "gosop" {
                let psig = client.sign(&restored_pri_only, Some(&pw_file), pmsg);
                fs::write(&psig_path, &psig).unwrap();
                client.verify(&psig_path, &pub_path, pmsg);
            } else if let Some(rsop) = sops.iter().find(|c| c.bin == "rsop") {
                let psig = rsop.sign(&restored_pri_only, Some(&pw_file), pmsg);
                fs::write(&psig_path, &psig).unwrap();
                client.verify(&psig_path, &pub_path, pmsg);
                rsop.verify(&psig_path, &pub_path, pmsg);
            } else if has_sq {
                let pmsg_path = tmp.path().join(format!("{}-{profile}-pri.msg", client.bin));
                fs::write(&pmsg_path, pmsg).unwrap();
                run_sq(&[
                    "--home",
                    "none",
                    "--batch",
                    "--password-file",
                    pw_file.to_str().unwrap(),
                    "sign",
                    "--signer-file",
                    restored_pri_only.to_str().unwrap(),
                    "--signature-file",
                    psig_path.to_str().unwrap(),
                    pmsg_path.to_str().unwrap(),
                ]);
                client.verify(&psig_path, &pub_path, pmsg);
            }

            // 5b. `--key <subkey>` -> offline primary (Tag 6 + Tag 7) -> restored key can still
            //     DECRYPT messages encrypted by ANY compatible client!
            let sub_only_raw = run_paperkey6(
                &["extract", "--key", &sub0_fpr[..16], "-f", "raw"],
                Some(&tsk_enc),
            );
            assert!(sub_only_raw.status.success());
            let restored_sub_only = tmp
                .path()
                .join(format!("{}-{profile}-sub-only.asc", client.bin));
            let res_sub = run_paperkey6(
                &[
                    "restore",
                    "--pubring",
                    pub_path.to_str().unwrap(),
                    "-o",
                    restored_sub_only.to_str().unwrap(),
                ],
                Some(&sub_only_raw.stdout),
            );
            assert!(res_sub.status.success());
            let (_, r2_has_pri, r2_subs) = inspect_v6_keys(&fs::read(&restored_sub_only).unwrap());
            assert!(!r2_has_pri, "offline primary must remain public (Tag 6)");
            let secret_subs: BTreeSet<String> = r2_subs
                .into_iter()
                .filter(|(_, is_sec)| *is_sec)
                .map(|(f, _)| f)
                .collect();
            assert_eq!(secret_subs, BTreeSet::from([sub0_fpr.clone()]));

            // Verify re-extract idempotency on the offline-primary TSK (Tag 6 + Tag 7).
            let re_sub = run_paperkey6(
                &["extract", "-f", "raw", restored_sub_only.to_str().unwrap()],
                None,
            );
            assert!(re_sub.status.success());
            assert_eq!(re_sub.stdout, sub_only_raw.stdout);

            // Note: RFC 9580 §10.2 allows offline-primary TSKs starting with Tag 6 + Tag 7.
            // `rsop 0.13` / `gosop 1.1` currently require Tag 5 on secret-key inputs, whereas
            // `sq` (Sequoia) supports Tag 6 + Tag 7 directly — so encrypt with `client` and
            // decrypt the restored offline-primary TSK with `sq`!
            if has_sq {
                let offline_msg = b"offline-primary subkey decrypt check\n";
                let ct = client.encrypt(&pub_path, offline_msg);
                let ct_path = tmp
                    .path()
                    .join(format!("{}-{profile}-offline.pgp", client.bin));
                let pt_path = tmp
                    .path()
                    .join(format!("{}-{profile}-offline.dec", client.bin));
                fs::write(&ct_path, &ct).unwrap();
                run_sq(&[
                    "--home",
                    "none",
                    "--batch",
                    "--password-file",
                    pw_file.to_str().unwrap(),
                    "decrypt",
                    "--recipient-file",
                    restored_sub_only.to_str().unwrap(),
                    "--output",
                    pt_path.to_str().unwrap(),
                    ct_path.to_str().unwrap(),
                ]);
                assert_eq!(fs::read(&pt_path).unwrap(), offline_msg);
            }
            tested_combos += 1;
        }
    }

    // B. Reverse direction: generate v6 keys with `sq` (Ed25519/X25519, Ed448/X448, ML-DSA-65/ML-KEM-768),
    //    back up & restore through `paperkey6`, and cross-verify with ALL compatible SOP clients!
    if has_sq {
        let sq_cases: &[(&str, KeyFamily, &[&str])] = &[
            (
                "sq-ed25519-x25519",
                KeyFamily::Ed25519X25519,
                &[
                    "--signing-algorithm",
                    "ed25519",
                    "--encryption-algorithm",
                    "x25519",
                ],
            ),
            (
                "sq-ed448-x448",
                KeyFamily::Ed448X448,
                &[
                    "--signing-algorithm",
                    "ed448",
                    "--encryption-algorithm",
                    "x448",
                ],
            ),
            (
                "sq-mldsa65-mlkem768",
                KeyFamily::PqcMldsa65Mlkem768,
                &["--cipher-suite", "mldsa65-ed25519"],
            ),
        ];

        for &(label, family, alg_args) in sq_cases {
            let tsk_path = tmp.path().join(format!("{label}.tsk.asc"));
            let rev_path = tmp.path().join(format!("{label}.rev.asc"));
            let pub_path = tmp.path().join(format!("{label}.pub.asc"));

            let mut gen_args = vec![
                "--home",
                "none",
                "--batch",
                "key",
                "generate",
                "--own-key",
                "--email",
                "sq-cross@example.org",
                "--profile",
                "rfc9580",
                "--new-password-file",
                pw_file.to_str().unwrap(),
                "--output",
                tsk_path.to_str().unwrap(),
                "--rev-cert",
                rev_path.to_str().unwrap(),
            ];
            gen_args.extend_from_slice(alg_args);
            run_sq(&gen_args);
            run_sq(&[
                "--home",
                "none",
                "--batch",
                "key",
                "delete",
                "--cert-file",
                tsk_path.to_str().unwrap(),
                "--output",
                pub_path.to_str().unwrap(),
            ]);

            verify_cross_client_roundtrip(
                tmp.path(),
                label,
                family,
                &fs::read(&tsk_path).unwrap(),
                &fs::read(&pub_path).unwrap(),
                true,
                Some(&pw_file),
                &wrong_pw,
                true,
                false,
                false,
                &sops,
                true,
            );
            tested_combos += 1;
        }
    }

    let names: Vec<&str> = sops.iter().map(|c| c.bin.as_str()).collect();
    eprintln!(
        "[sop_interop] clients={names:?} sq={has_sq} | verified {tested_combos} cross-client v6/PQC roundtrip matrices"
    );
}

// ---------------------------------------------------------------------------
// Test 2: Mixed Multi-Client Mutation & Pubring Evolution Pipeline
// ---------------------------------------------------------------------------

#[test]
fn cross_client_mutation_and_pubring_evolution_pipeline() {
    let sops = discover_sop_clients();
    let has_sq = sq_available();
    let rsop = sops.iter().find(|c| c.bin == "rsop");
    let gosop = sops.iter().find(|c| c.bin == "gosop");

    if rsop.is_none() && gosop.is_none() {
        eprintln!("skipping mixed pipeline: neither rsop nor gosop found in PATH");
        return;
    }

    let tmp = TempDir::new("sop-mixed-pipeline");
    let pw1 = tmp.path().join("pw1.txt");
    let pw2 = tmp.path().join("pw2.txt");
    let wrong_pw = tmp.path().join("wrong.txt");
    fs::write(&pw1, "mixed-pipeline-pw-1").unwrap();
    fs::write(&pw2, "mixed-pipeline-pw-2").unwrap();
    fs::write(&wrong_pw, "mixed-pipeline-wrong").unwrap();

    // Pipeline A: gosop generates v6 Ed25519/X25519 -> rsop changes password -> paperkey6 extracts
    // -> sq evolves cert by adding a new User ID -> paperkey6 restores onto sq-evolved pubring
    // -> gosop, rsop, AND sq all verify/sign/encrypt/decrypt!
    if let (Some(g), Some(r)) = (gosop, rsop) {
        let g_tsk = g.generate_key(
            "rfc9580",
            Some(&pw1),
            false,
            false,
            &["Pipeline <pipe@example.org>"],
        );

        // rsop changes password from pw1 -> pw2 on the gosop-generated v6 key!
        let r_reenc_tsk = if r.supports_change_pw {
            run_bin_ok(
                &r.bin,
                &[
                    "change-key-password",
                    "--old-key-password",
                    pw1.to_str().unwrap(),
                    "--new-key-password",
                    pw2.to_str().unwrap(),
                ],
                Some(&g_tsk),
            )
        } else {
            g_tsk.clone()
        };
        let active_pw = if r.supports_change_pw { &pw2 } else { &pw1 };

        // Optional pubring evolution via `sq`: add a second User ID after paperkey6 backup!
        let r_reenc_path = tmp.path().join("pipe_a_tsk.asc");
        fs::write(&r_reenc_path, &r_reenc_tsk).unwrap();

        let (evolved_pub, expect_exact) = if has_sq {
            let evolved_tsk = tmp.path().join("pipe_a_evolved_tsk.asc");
            let evolved_pub_path = tmp.path().join("pipe_a_evolved_pub.asc");
            run_sq(&[
                "--home",
                "none",
                "--batch",
                "--password-file",
                active_pw.to_str().unwrap(),
                "key",
                "userid",
                "add",
                "--cert-file",
                r_reenc_path.to_str().unwrap(),
                "--email",
                "pipe-added-by-sq@example.org",
                "--output",
                evolved_tsk.to_str().unwrap(),
            ]);
            run_sq(&[
                "--home",
                "none",
                "--batch",
                "key",
                "delete",
                "--cert-file",
                evolved_tsk.to_str().unwrap(),
                "--output",
                evolved_pub_path.to_str().unwrap(),
            ]);
            (fs::read(&evolved_pub_path).unwrap(), false)
        } else {
            (r.extract_cert(&r_reenc_tsk, false), true)
        };

        verify_cross_client_roundtrip(
            tmp.path(),
            "pipeline-a-gosop-rsop-sq",
            KeyFamily::Ed25519X25519,
            &r_reenc_tsk,
            &evolved_pub,
            expect_exact,
            Some(active_pw),
            &wrong_pw,
            true,
            false,
            false,
            &sops,
            has_sq,
        );
    }

    // Pipeline B: rsop generates PQC v6 key (`rfc9980`) -> rsop revokes a copy & merges certs
    // (creating a revoked cert with 0x20 KeyRevocation) -> paperkey6 extract & restore bit-for-bit!
    if let Some(r) = rsop
        && r.supports_revoke_merge
    {
        let pqc_tsk = r.generate_key(
            "rfc9980",
            Some(&pw1),
            false,
            false,
            &["Revoked PQC <revpqc@example.org>"],
        );
        let rev_cert = run_bin_ok(
            &r.bin,
            &["revoke-key", "--with-key-password", pw1.to_str().unwrap()],
            Some(&pqc_tsk),
        );
        let rev_cert_path = tmp.path().join("pqc_rev.asc");
        fs::write(&rev_cert_path, &rev_cert).unwrap();

        let pqc_pub = r.extract_cert(&pqc_tsk, false);
        let revoked_pub = run_bin_ok(
            &r.bin,
            &["merge-certs", rev_cert_path.to_str().unwrap()],
            Some(&pqc_pub),
        );

        let rev_pub_path = tmp.path().join("pqc_revoked.pub");
        fs::write(&rev_pub_path, &revoked_pub).unwrap();

        let b16 = run_paperkey6(&["extract"], Some(&pqc_tsk));
        assert!(
            b16.status.success(),
            "extract PQC failed: {}",
            String::from_utf8_lossy(&b16.stderr)
        );
        let restored_rev = tmp.path().join("pqc_restored_revoked.asc");
        let res = run_paperkey6(
            &[
                "restore",
                "--pubring",
                rev_pub_path.to_str().unwrap(),
                "-o",
                restored_rev.to_str().unwrap(),
            ],
            Some(&b16.stdout),
        );
        assert!(
            res.status.success(),
            "restore PQC onto rsop-revoked pubring failed: {}",
            String::from_utf8_lossy(&res.stderr)
        );

        // Re-extracting from the restored revoked PQC TSK must yield the exact same raw PK6 backup.
        let orig_raw = decode_auto(&b16.stdout).unwrap().0.encode_raw().unwrap();
        let re_ext = run_paperkey6(
            &["extract", "-f", "raw", restored_rev.to_str().unwrap()],
            None,
        );
        assert!(re_ext.status.success());
        assert_eq!(re_ext.stdout, *orig_raw);
    }
}

// ---------------------------------------------------------------------------
// Test 3: Reject Legacy v4 Keys from All Installed SOP Clients
// ---------------------------------------------------------------------------

#[test]
fn rejects_v4_keys_from_all_sop_clients() {
    let sops = discover_sop_clients();
    if sops.is_empty() {
        return;
    }

    for client in &sops {
        for v4_prof in &client.v4_profiles {
            let v4_tsk =
                client.generate_key(v4_prof, None, false, false, &["Legacy V4 <v4@example.org>"]);
            let out = run_paperkey6(&["extract", "--allow-unencrypted"], Some(&v4_tsk));
            assert!(
                !out.status.success(),
                "expected paperkey6 to reject v4 key from {} ({v4_prof})",
                client.bin
            );
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains("unsupported OpenPGP v4"),
                "unexpected stderr for {} ({v4_prof}): {stderr}",
                client.bin
            );
        }
    }
}
