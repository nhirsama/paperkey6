use zeroize::Zeroizing;

use paperkey6::error::Error;
use paperkey6::format::{
    Backup, BackupFormat, Base16Meta, MAGIC_V1, SubkeyBackup, decode_auto, decode_base16_to_raw,
    decode_base16_to_raw_with_report,
};
use paperkey6::rs::rs3_parity;

fn sample_backup() -> Backup {
    Backup {
        primary_fpr: [0x4Au8; 32],
        primary_secret: Some(Zeroizing::new(vec![0xFD, 0x10, 0x09, 0x02, 0xAA, 0xBB])),
        subkeys: vec![
            SubkeyBackup {
                fingerprint: [0xE1u8; 32],
                secret: Zeroizing::new(vec![0xFD, 0x12, 0x09, 0x02, 0xCC, 0xDD, 0xEE]),
            },
            SubkeyBackup {
                fingerprint: [0x9Bu8; 32],
                secret: Zeroizing::new(vec![0xFD, 0x14, 0x09, 0x02, 0x11, 0x22, 0x33, 0x44]),
            },
        ],
    }
}

/// Recompute the 8-byte header checksum in place for crafting valid-checksum malformed raw payloads.
fn resign_raw_checksum(raw: &mut [u8]) {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(&raw[0..8]);
    h.update(&raw[16..]);
    let digest = h.finalize();
    raw[8..16].copy_from_slice(&digest[..8]);
}

// ---------------------------------------------------------------------------
// Malformed PK6 v1 raw binary inputs
// ---------------------------------------------------------------------------

#[test]
fn raw_rejects_short_and_bad_magic() {
    assert!(matches!(
        Backup::decode_raw(&[]),
        Err(Error::InvalidFormat(_))
    ));
    assert!(matches!(
        Backup::decode_raw(&[0u8; 50]),
        Err(Error::InvalidFormat(_))
    ));

    let mut raw = sample_backup().encode_raw().unwrap();
    raw[3] = 0x02; // unsupported version 2
    assert!(matches!(
        Backup::decode_raw(&raw),
        Err(Error::InvalidFormat(_))
    ));
}

#[test]
fn raw_detects_single_bit_flip_anywhere() {
    let raw = sample_backup().encode_raw().unwrap();
    // Flip a bit in header flags, header checksum, primary fpr, subkey fpr, secret len, and secret body.
    for &idx in &[4usize, 8, 15, 16, 47, 50, raw.len() - 1] {
        let mut mutated = raw.clone();
        mutated[idx] ^= 0x01;
        let err = Backup::decode_raw(&mutated).unwrap_err();
        assert!(
            matches!(err, Error::ChecksumMismatch { .. }),
            "bit flip at offset {idx} produced unexpected error: {err}"
        );
    }
}

#[test]
fn raw_rejects_reserved_bits_and_reserved_header_bytes() {
    // Reserved flag bit set (0x02).
    let mut bad_flags = sample_backup().encode_raw().unwrap();
    bad_flags[4] |= 0x02;
    resign_raw_checksum(&mut bad_flags);
    assert!(matches!(
        Backup::decode_raw(&bad_flags),
        Err(Error::InvalidFormat(_))
    ));

    // Non-zero reserved bytes raw[6..8].
    let mut bad_res = sample_backup().encode_raw().unwrap();
    bad_res[7] = 0x01;
    resign_raw_checksum(&mut bad_res);
    assert!(matches!(
        Backup::decode_raw(&bad_res),
        Err(Error::InvalidFormat(_))
    ));
}

#[test]
fn raw_rejects_empty_duplicate_truncated_and_trailing_payloads() {
    // flags = 0, subkey_count = 0 (no secrets at all).
    let mut empty = vec![0u8; 51];
    empty[0..4].copy_from_slice(&MAGIC_V1);
    empty[4] = 0;
    empty[5] = 0;
    resign_raw_checksum(&mut empty);
    assert!(matches!(
        Backup::decode_raw(&empty),
        Err(Error::NoSecretKeys)
    ));

    // Duplicate subkey fingerprint (subkey 2 == subkey 1).
    let mut dup_sub = sample_backup().encode_raw().unwrap();
    let sub1_start = 16 + 32;
    let sub2_start = 16 + 64;
    let sub1_fpr = dup_sub[sub1_start..sub1_start + 32].to_vec();
    dup_sub[sub2_start..sub2_start + 32].copy_from_slice(&sub1_fpr);
    resign_raw_checksum(&mut dup_sub);
    assert!(matches!(
        Backup::decode_raw(&dup_sub),
        Err(Error::DuplicateFingerprint(_))
    ));

    // Subkey fingerprint equal to primary fingerprint.
    let mut dup_pri = sample_backup().encode_raw().unwrap();
    let pri_fpr = dup_pri[16..48].to_vec();
    dup_pri[sub1_start..sub1_start + 32].copy_from_slice(&pri_fpr);
    resign_raw_checksum(&mut dup_pri);
    assert!(matches!(
        Backup::decode_raw(&dup_pri),
        Err(Error::DuplicateFingerprint(_))
    ));

    // Zero-length secret blob.
    let mut zero_len = sample_backup().encode_raw().unwrap();
    let secrets_start = 16 + 32 * 3;
    zero_len[secrets_start] = 0;
    zero_len[secrets_start + 1] = 0;
    resign_raw_checksum(&mut zero_len);
    assert!(matches!(
        Backup::decode_raw(&zero_len),
        Err(Error::InvalidFormat(_))
    ));

    // Truncated secret blob (valid checksum over truncated bytes).
    let mut truncated = sample_backup().encode_raw().unwrap();
    truncated.pop();
    resign_raw_checksum(&mut truncated);
    assert!(matches!(
        Backup::decode_raw(&truncated),
        Err(Error::InvalidFormat(_))
    ));

    // Extra trailing byte after last secret blob (valid checksum).
    let mut trailing = sample_backup().encode_raw().unwrap();
    trailing.push(0x00);
    resign_raw_checksum(&mut trailing);
    assert!(matches!(
        Backup::decode_raw(&trailing),
        Err(Error::InvalidFormat(_))
    ));
}

// ---------------------------------------------------------------------------
// Malformed PK6 v1 base16 text inputs
// ---------------------------------------------------------------------------

#[test]
fn base16_rejects_empty_and_comment_only() {
    assert!(matches!(
        decode_base16_to_raw(""),
        Err(Error::InvalidFormat(_))
    ));
    assert!(matches!(
        decode_base16_to_raw("# just comments\n\n   # more comments\n"),
        Err(Error::InvalidFormat(_))
    ));
}

#[test]
fn base16_rejects_line_syntax_and_sequence_errors() {
    let valid = sample_backup().encode_base16(None).unwrap();

    // Missing colon on line before a numbered line -> rejected at physical line 1.
    assert!(matches!(
        decode_base16_to_raw("504B 3601 AABBCC\n01: 504B 3601 AABBCC\n"),
        Err(Error::Base16LineError { line_number: 1, .. })
    ));

    // Non-numeric line number.
    assert!(matches!(
        decode_base16_to_raw("XX: 504B 3601 AABBCC\n"),
        Err(Error::Base16LineError { line_number: 1, .. })
    ));

    // Line numbers starting at 0 or 2 instead of 1.
    let start_zero = valid.replacen("01:", "00:", 1);
    assert!(matches!(
        decode_base16_to_raw(&start_zero),
        Err(Error::Base16LineError { line_number: 1, .. })
    ));
    let start_two = valid.replacen("01:", "02:", 1);
    assert!(matches!(
        decode_base16_to_raw(&start_two),
        Err(Error::Base16LineError { line_number: 1, .. })
    ));

    // Duplicated line 02.
    let mut dup_lines = String::new();
    for line in valid.lines() {
        dup_lines.push_str(line);
        dup_lines.push('\n');
        if line.starts_with("02:") {
            dup_lines.push_str(line);
            dup_lines.push('\n');
        }
    }
    assert!(matches!(
        decode_base16_to_raw(&dup_lines),
        Err(Error::Base16LineError { line_number: 3, .. })
    ));

    // Swapped lines 02 and 03 (even if their CRC-24s are individually valid!).
    let mut lines: Vec<&str> = valid.lines().collect();
    let idx2 = lines.iter().position(|l| l.starts_with("02:")).unwrap();
    let idx3 = lines.iter().position(|l| l.starts_with("03:")).unwrap();
    lines.swap(idx2, idx3);
    let swapped = lines.join("\n");
    assert!(matches!(
        decode_base16_to_raw(&swapped),
        Err(Error::Base16LineError { line_number: 2, .. })
    ));

    // Swapped lines 02 and 03 WITH renumbered labels -> line CRCs pass, but 64-bit SHA-256 catches it!
    let mut renumbered = String::new();
    let l2_body = valid
        .lines()
        .find(|l| l.starts_with("02:"))
        .unwrap()
        .strip_prefix("02:")
        .unwrap();
    let l3_body = valid
        .lines()
        .find(|l| l.starts_with("03:"))
        .unwrap()
        .strip_prefix("03:")
        .unwrap();
    for line in valid.lines() {
        if line.starts_with("02:") {
            renumbered.push_str(&format!("02:{l3_body}\n"));
        } else if line.starts_with("03:") {
            renumbered.push_str(&format!("03:{l2_body}\n"));
        } else {
            renumbered.push_str(line);
            renumbered.push('\n');
        }
    }
    // Change primary fpr bytes so line 02 != line 03 before testing reordered SHA-256 detection.
    let mut distinct_backup = sample_backup();
    distinct_backup.primary_fpr[0] = 0x01;
    distinct_backup.primary_fpr[16] = 0xFF;
    let d_valid = distinct_backup.encode_base16(None).unwrap();
    let d_l2 = d_valid
        .lines()
        .find(|l| l.starts_with("02:"))
        .unwrap()
        .strip_prefix("02:")
        .unwrap();
    let d_l3 = d_valid
        .lines()
        .find(|l| l.starts_with("03:"))
        .unwrap()
        .strip_prefix("03:")
        .unwrap();
    let mut d_swapped = String::new();
    for line in d_valid.lines() {
        if line.starts_with("02:") {
            d_swapped.push_str(&format!("02:{d_l3}\n"));
        } else if line.starts_with("03:") {
            d_swapped.push_str(&format!("03:{d_l2}\n"));
        } else {
            d_swapped.push_str(line);
            d_swapped.push('\n');
        }
    }
    let raw_swapped = decode_base16_to_raw(&d_swapped).unwrap();
    assert!(matches!(
        Backup::decode_raw(&raw_swapped),
        Err(Error::ChecksumMismatch { .. })
    ));
}

#[test]
fn base16_rejects_bad_hex_unicode_and_short_lines_without_panicking() {
    // Odd number of hex digits.
    assert!(matches!(
        decode_base16_to_raw("01: 504 AABBCC\n"),
        Err(Error::Base16LineError { line_number: 1, .. })
    ));

    // Invalid ASCII hex character ('G').
    let err_g = decode_base16_to_raw("01: 504G AABBCC\n").unwrap_err();
    assert!(matches!(
        err_g,
        Error::Base16LineError {
            line_number: 1,
            ref reason
        } if reason.contains("'G'")
    ));

    // Non-ASCII UTF-8 character (Chinese character or full-width colon) must report cleanly, never panic.
    let err_utf8 = decode_base16_to_raw("01: 50中 AABBCC\n").unwrap_err();
    assert!(matches!(
        err_utf8,
        Error::Base16LineError {
            line_number: 1,
            ref reason
        } if reason.contains("'中'")
    ));
    assert!(matches!(
        decode_base16_to_raw("01：504B AABBCC\n"),
        Err(Error::Base16LineError { line_number: 1, .. })
    ));

    // Line too short (< 1 data byte + 3-byte CRC-24 = 8 hex chars).
    assert!(matches!(
        decode_base16_to_raw("01: AABBCC\n"),
        Err(Error::Base16LineError { line_number: 1, .. })
    ));
}

#[test]
fn base16_auto_heals_single_byte_and_pinpoints_two_byte_rs_errors() {
    let backup = sample_backup();
    let raw = backup.encode_raw().unwrap();
    let valid = backup.encode_base16(None).unwrap();

    // 1-byte tamper in the Header (line 01) auto-heals via per-line RS(19, 16)!
    let healed_header = valid.replacen("01: 504B", "01: 504A", 1);
    let (decoded_raw, report) = decode_base16_to_raw_with_report(&healed_header).unwrap();
    assert_eq!(decoded_raw.as_slice(), raw.as_slice());
    assert_eq!(report.byte_corrected_lines, vec!["01"]);

    // 2-byte tamper in the Header (line 01) is guaranteed uncorrectable and pinpoints line 1.
    let bad_header = valid.replacen("01: 504B", "01: 514A", 1);
    assert!(matches!(
        decode_base16_to_raw(&bad_header),
        Err(Error::Base16LineError { line_number: 1, .. })
    ));

    // 2-byte tamper in the RS parity suffix itself on the final line pinpoints the final line.
    let mut lines: Vec<String> = valid.lines().map(ToString::to_string).collect();
    let last_idx = lines
        .iter()
        .rposition(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .unwrap();
    let last_line = lines[last_idx].clone();
    let n = last_line.len();
    let b1 = if &last_line[n - 1..n] == "0" {
        "1"
    } else {
        "0"
    };
    let b2 = if &last_line[n - 3..n - 2] == "0" {
        "1"
    } else {
        "0"
    };
    let mut mutated_last = last_line.clone();
    mutated_last.replace_range(n - 1..n, b1);
    mutated_last.replace_range(n - 3..n - 2, b2);
    lines[last_idx] = mutated_last;
    let bad_rs_text = lines.join("\n");

    let last_seq: usize = last_line.split(':').next().unwrap().trim().parse().unwrap();
    assert!(matches!(
        decode_base16_to_raw(&bad_rs_text),
        Err(Error::Base16LineError { line_number, .. }) if line_number == last_seq
    ));
}

#[test]
fn base16_accepts_lowercase_crlf_bom_and_arbitrary_spacing() {
    let backup = sample_backup();
    let raw = backup.encode_raw().unwrap();
    let b16 = backup.encode_base16(None).unwrap();

    // Lowercase + CRLF + BOM + single-byte spacing (like classic paperkey) + no-space lines.
    let mut custom = String::from("\u{FEFF}# hand-typed backup\r\n");
    for (idx, chunk) in raw.chunks(16).enumerate() {
        let seq = idx + 1;
        let hex: String = if seq % 2 == 0 {
            chunk
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ")
        } else {
            chunk.iter().map(|b| format!("{b:02x}")).collect::<String>()
        };
        let [p0, p1, p2] = rs3_parity(chunk);
        custom.push_str(&format!("{seq}: {hex} {p0:02x}{p1:02x}{p2:02x}\r\n"));
    }

    let (decoded, fmt) = decode_auto(custom.as_bytes()).unwrap();
    assert_eq!(fmt, BackupFormat::Base16);
    assert_eq!(decoded.encode_raw().unwrap().as_slice(), raw.as_slice());

    // Original base16 must also satisfy exact 16-byte alignment on every non-final line.
    let data_lines: Vec<&str> = b16
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .collect();
    for (i, line) in data_lines.iter().enumerate() {
        let hex_only: String = line
            .split_once(':')
            .unwrap()
            .1
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let data_bytes = (hex_only.len() - 6) / 2;
        if i + 1 < data_lines.len() {
            assert_eq!(data_bytes, 16, "non-final line {} must be 16 bytes", i + 1);
        } else {
            assert!((1..=16).contains(&data_bytes));
        }
    }
}

// ---------------------------------------------------------------------------
// Unnumbered per-line RS(L+3, L) (Mode 2), transparent chars, wrapped lines,
// cross-line parity recovery, and raw-hex arbitrary line breaks (Mode 3)
// ---------------------------------------------------------------------------

#[test]
fn base16_mode2_unnumbered_with_rs_and_physical_line_errors() {
    let backup = sample_backup();
    let raw = backup.encode_raw().unwrap();

    // Build an unnumbered backup (Mode 2) with 3 comment lines + 2 blank lines at the top
    // so physical line numbers differ from data line indices.
    let mut lines: Vec<String> = vec![
        "# comment 1".into(),
        "# comment 2".into(),
        "".into(),
        "# comment 3".into(),
        "".into(),
    ];
    for chunk in raw.chunks(16) {
        let hex: String = chunk.iter().map(|b| format!("{b:02X}")).collect();
        let [p0, p1, p2] = rs3_parity(chunk);
        lines.push(format!("{hex}  {p0:02X}{p1:02X}{p2:02X}"));
    }
    let valid_text = lines.join("\n");

    let (decoded, fmt) = decode_auto(valid_text.as_bytes()).unwrap();
    assert_eq!(fmt, BackupFormat::Base16);
    assert_eq!(decoded.encode_raw().unwrap().as_slice(), raw.as_slice());

    // 1-byte typo on physical line 8 auto-heals!
    let mut healed = lines.clone();
    let target_idx = 5 + 2; // 0-based index 7 => physical line 8
    let orig = healed[target_idx].clone();
    let f1 = if orig.starts_with('0') { '1' } else { '0' };
    healed[target_idx] = format!("{f1}{}", &orig[1..]);
    let (healed_raw, rep) = decode_base16_to_raw_with_report(&healed.join("\n")).unwrap();
    assert_eq!(healed_raw.as_slice(), raw.as_slice());
    assert_eq!(rep.byte_corrected_lines, vec!["8"]);

    // 2-byte tamper on physical line 8 -> must fail and pinpoint physical line 8!
    let mut tampered = lines.clone();
    let f2 = if orig.as_bytes()[2] == b'0' { '1' } else { '0' };
    tampered[target_idx] = format!("{f1}{}{f2}{}", &orig[1..2], &orig[3..]);
    let err = decode_base16_to_raw(&tampered.join("\n")).unwrap_err();
    match err {
        Error::Base16LineError {
            line_number,
            reason,
        } => {
            assert_eq!(
                line_number, 8,
                "must report 1-based physical line number 8, got {line_number}"
            );
            assert!(reason.contains("Reed-Solomon"), "reason: {reason}");
        }
        other => panic!("unexpected error: {other}"),
    }

    // Invalid hex character on physical line 7 (after 5 comment/blank lines + 1 data line).
    let mut bad_char = lines.clone();
    bad_char[6] = format!("{}Z", bad_char[6]);
    let err_char = decode_base16_to_raw(&bad_char.join("\n")).unwrap_err();
    assert!(matches!(
        err_char,
        Error::Base16LineError { line_number: 7, .. }
    ));
}

#[test]
fn base16_ignores_all_transparent_characters() {
    let backup = sample_backup();
    let raw = backup.encode_raw().unwrap();

    // Sprinkle BOM, NBSP (\u{00A0}), full-width space (\u{3000}), ZWSP (\u{200B}),
    // ZWNJ (\u{200C}), ZWJ (\u{200D}), word joiner (\u{2060}), soft hyphen (\u{00AD}),
    // tabs, and CRLF everywhere — even inside individual hex byte pairs and before '#'.
    let mut text = String::from("\u{FEFF}\u{200B}\u{3000}# comment after transparent chars\r\n");
    text.push_str("\u{00A0}\t\u{200B}\r\n"); // transparent-only blank line

    for chunk in raw.chunks(16) {
        let mut hex = String::new();
        for (i, &b) in chunk.iter().enumerate() {
            let s = format!("{b:02X}");
            hex.push_str(&s[0..1]);
            hex.push('\u{200B}'); // ZWSP inside a byte pair
            hex.push_str(&s[1..2]);
            match i % 4 {
                0 => hex.push('\u{00A0}'), // NBSP
                1 => hex.push('\u{3000}'), // full-width space
                2 => hex.push('\u{00AD}'), // soft hyphen
                _ => hex.push_str("\t\u{200C}\u{200D}\u{2060}"),
            }
        }
        let [p0, p1, p2] = rs3_parity(chunk);
        text.push_str(&format!(
            "\u{FEFF}{hex}\u{200B}{p0:02X}{p1:02X}{p2:02X}\u{3000}\r\n"
        ));
    }

    let (decoded, fmt) = decode_auto(text.as_bytes()).unwrap();
    assert_eq!(fmt, BackupFormat::Base16);
    assert_eq!(decoded.encode_raw().unwrap().as_slice(), raw.as_slice());
}

#[test]
fn base16_parity_rejects_too_many_missing_lines_and_handles_stage2_fallback() {
    let backup = sample_backup();
    let raw = backup.encode_raw().unwrap();
    let meta = Base16Meta {
        has_unencrypted: false,
        parity_lines: 2,
    };
    let b16 = backup.encode_base16(Some(&meta)).unwrap();

    // Dropping 3 data lines with only 2 parity lines must fail cleanly.
    let dropped3: String = b16
        .lines()
        .filter(|l| !l.starts_with("01:") && !l.starts_with("02:") && !l.starts_with("03:"))
        .map(|l| format!("{l}\n"))
        .collect();
    assert!(matches!(
        decode_base16_to_raw(&dropped3),
        Err(Error::Base16LineError { .. })
    ));

    // Construct a deliberate Stage-2 anti-miscorrection fallback test:
    // Replace line 04 with a DIFFERENT valid RS(19, 16) codeword (zero syndrome? No, flip 1 byte
    // of a different valid codeword so per-line RS "auto-corrects" line 04 to the WRONG bytes!),
    // while keeping parity lines P01 and P02 intact -> Stage 1 fails SHA-256, Stage 2 downgrades
    // line 04 to an erasure and recovers the exact original line 04 from P01!
    let fake_data = [0xAAu8; 16];
    let [fp0, fp1, fp2] = rs3_parity(&fake_data);
    let mut wrong_1byte_err = fake_data;
    wrong_1byte_err[0] ^= 0x01; // 1 byte away from fake_data's codeword -> RS repairs to fake_data!
    let fake_hex: String = wrong_1byte_err.iter().map(|b| format!("{b:02X}")).collect();
    let fake_line04 = format!("04: {fake_hex}  {fp0:02X}{fp1:02X}{fp2:02X}");

    let miscorrected_input: String = b16
        .lines()
        .map(|l| {
            if l.starts_with("04:") {
                fake_line04.as_str()
            } else {
                l
            }
        })
        .map(|l| format!("{l}\n"))
        .collect();

    let (recovered, report) = decode_base16_to_raw_with_report(&miscorrected_input).unwrap();
    assert_eq!(recovered.as_slice(), raw.as_slice());
    assert!(
        report.used_fallback,
        "expected Stage-2 anti-miscorrection fallback to trigger"
    );
    assert_eq!(report.parity_recovered_lines, vec![4]);
}

#[test]
fn base16_mode1_supports_wrapped_continuation_lines() {
    let backup = sample_backup();
    let raw = backup.encode_raw().unwrap();
    let b16 = backup.encode_base16(None).unwrap();

    // Wrap numbered line 02 across three physical lines (splitting data and CRC-24).
    let mut wrapped = String::new();
    for line in b16.lines() {
        if let Some(rest) = line.strip_prefix("02:") {
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            let mid = tokens.len() / 2;
            wrapped.push_str(&format!("02: {}\n", tokens[..mid].join(" ")));
            wrapped.push_str(&format!(
                "    {}\n",
                tokens[mid..tokens.len() - 1].join(" ")
            ));
            wrapped.push_str(&format!("    {}\n", tokens[tokens.len() - 1]));
        } else {
            wrapped.push_str(line);
            wrapped.push('\n');
        }
    }

    let decoded_raw = decode_base16_to_raw(&wrapped).unwrap();
    assert_eq!(decoded_raw.as_slice(), raw.as_slice());
}

#[test]
fn base16_mode3_pure_hex_arbitrary_line_breaks_compatibility() {
    let backup = sample_backup();
    let raw = backup.encode_raw().unwrap();
    let full_hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();

    // 1. All hex on a single line (no line numbers, no per-line CRC-24).
    let (decoded1, fmt1) = decode_auto(full_hex.as_bytes()).unwrap();
    assert_eq!(fmt1, BackupFormat::Base16);
    assert_eq!(decoded1.encode_raw().unwrap().as_slice(), raw.as_slice());

    // 2. Jagged arbitrary line breaks (1, 3, 7, 11, 5 chars per line) + comments + transparent chars.
    let widths = [1usize, 3, 7, 11, 5, 13, 2, 9];
    let mut jagged = String::from("# pure hex dump with arbitrary line breaks\n\n");
    let mut pos = 0usize;
    let mut w_idx = 0usize;
    while pos < full_hex.len() {
        let take = widths[w_idx % widths.len()].min(full_hex.len() - pos);
        jagged.push('\u{200B}');
        jagged.push_str(&full_hex[pos..pos + take]);
        jagged.push('\n');
        if w_idx % 4 == 2 {
            jagged.push_str("# mid-stream comment\n");
        }
        pos += take;
        w_idx += 1;
    }

    let (decoded2, fmt2) = decode_auto(jagged.as_bytes()).unwrap();
    assert_eq!(fmt2, BackupFormat::Base16);
    assert_eq!(decoded2.encode_raw().unwrap().as_slice(), raw.as_slice());

    // 3. Single-bit flip in Mode 3 must still be rejected by 64-bit SHA-256 header checksum.
    let flipped_hex = format!(
        "{}{}",
        &full_hex[..full_hex.len() - 1],
        if full_hex.ends_with('0') { '1' } else { '0' }
    );
    assert!(matches!(
        decode_auto(flipped_hex.as_bytes()),
        Err(Error::ChecksumMismatch { .. })
    ));
}

#[test]
fn base16_full_scan_reports_all_errors_and_actionable_hints_without_parity() {
    let backup = sample_backup();
    let b16 = backup.encode_base16(None).unwrap();

    // Introduce 4 simultaneous errors across lines 02, 04, 05 (missing), and 06:
    // - line 02: 2-byte RS error (must hint about '?')
    // - line 04: invalid hex 'O' (must hint "did you mean '0'?")
    // - line 05: missing line
    // - line 06: dropped 1 hex digit -> 37 hex digits (must mention 38 hex digits for a full line)
    let damaged: String = b16
        .lines()
        .filter(|l| !l.starts_with("05:"))
        .map(|l| {
            if l.starts_with("02:") {
                let mut s = l.to_string();
                s.replace_range(4..8, "FFFF");
                s
            } else if l.starts_with("04:") {
                let mut s = l.to_string();
                s.replace_range(4..5, "O");
                s
            } else if l.starts_with("06:") {
                l[..l.len() - 1].to_string()
            } else {
                l.to_string()
            }
        })
        .map(|l| format!("{l}\n"))
        .collect();

    let err = decode_base16_to_raw(&damaged).unwrap_err();
    match &err {
        Error::Base16LineError {
            line_number,
            reason,
        } => {
            assert_eq!(*line_number, 2);
            assert!(
                reason.contains("replace uncertain hex digits with '?'"),
                "missing '?' hint: {reason}"
            );
            assert!(
                reason.contains("3 additional line error(s) found"),
                "expected 3 additional errors: {reason}"
            );
            assert!(
                reason.contains("line 4:") && reason.contains("did you mean '0'?"),
                "missing line 4 'O'->'0' hint: {reason}"
            );
            assert!(
                reason.contains("line 5:") && reason.contains("missing line 5"),
                "missing line 5 report: {reason}"
            );
            assert!(
                reason.contains("line 6:") && reason.contains("37") && reason.contains("38"),
                "missing line 6 length hint: {reason}"
            );
        }
        other => panic!("unexpected error: {other}"),
    }
}

#[test]
fn base16_mode2_full_scan_reports_multiple_errors_and_typo_hints() {
    let backup = sample_backup();
    let raw = backup.encode_raw().unwrap();

    let mut lines: Vec<String> = Vec::new();
    for chunk in raw.chunks(16) {
        let hex: String = chunk.iter().map(|b| format!("{b:02X}")).collect();
        let [p0, p1, p2] = rs3_parity(chunk);
        lines.push(format!("{hex}  {p0:02X}{p1:02X}{p2:02X}"));
    }

    // Two invalid-char lines ('O' and 'l') reported together.
    let mut bad_chars = lines.clone();
    bad_chars[1].replace_range(0..1, "O");
    bad_chars[3].replace_range(0..1, "l");
    let err_chars = decode_base16_to_raw(&bad_chars.join("\n")).unwrap_err();
    let msg_chars = err_chars.to_string();
    assert!(msg_chars.contains("line 2") && msg_chars.contains("did you mean '0'?"));
    assert!(msg_chars.contains("line 4") && msg_chars.contains("did you mean '1'?"));

    // Two 2-byte RS errors on physical lines 2 and 5 reported together.
    let mut bad_rs = lines;
    bad_rs[1].replace_range(0..4, "0000");
    bad_rs[4].replace_range(0..4, "0000");
    let err_rs = decode_base16_to_raw(&bad_rs.join("\n")).unwrap_err();
    let msg_rs = err_rs.to_string();
    assert!(msg_rs.contains("line 2") && msg_rs.contains("line 5"));
    assert!(msg_rs.contains("1 additional line error(s) found"));
}

#[test]
fn base16_parity_failure_reports_exact_recovery_gap_and_damaged_parity() {
    let backup = sample_backup();
    let meta = Base16Meta {
        has_unencrypted: false,
        parity_lines: 3,
    };
    let b16 = backup.encode_base16(Some(&meta)).unwrap();

    // 3 bad/missing data lines (01 missing, 04 2-byte RS error, 06 invalid 'O')
    // + 1 damaged parity line (P03) leaving 2 usable parity lines (P01, P02) -> gap = 1!
    let damaged: String = b16
        .lines()
        .filter(|l| !l.starts_with("01:"))
        .map(|l| {
            if l.starts_with("04:") {
                "04: 0000 0000 0000 0000 0000 0000 0000 0000  123456".to_string()
            } else if l.starts_with("06:") {
                let mut s = l.to_string();
                s.replace_range(4..5, "O");
                s
            } else if l.starts_with("P03:") {
                "P03: 0000 0000 0000 0000 0000 0000 0000 0000  123456".to_string()
            } else {
                l.to_string()
            }
        })
        .map(|l| format!("{l}\n"))
        .collect();

    let err = decode_base16_to_raw(&damaged).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("3 data line(s) damaged/missing (01, 04, 06)"),
        "msg: {msg}"
    );
    assert!(
        msg.contains("only 2 valid parity line(s) available (P01, P02)"),
        "msg: {msg}"
    );
    assert!(msg.contains("line 01: missing"), "msg: {msg}");
    assert!(
        msg.contains("line 04:") && msg.contains("replace uncertain hex digits with '?'"),
        "msg: {msg}"
    );
    assert!(
        msg.contains("line 06:") && msg.contains("did you mean '0'?"),
        "msg: {msg}"
    );
    assert!(msg.contains("line P03:"), "msg: {msg}");
    assert!(
        msg.contains("fix or recover any 1 line(s) above (including damaged parity lines)"),
        "msg: {msg}"
    );

    // When ALL parity lines are damaged (0 valid parity lines), report 0 valid parity + hint.
    let zero_valid_parity: String = b16
        .lines()
        .filter(|l| !l.starts_with("02:"))
        .map(|l| {
            if l.starts_with("P0") {
                let prefix = &l[..4];
                format!("{prefix} 0000 0000 0000 0000 0000 0000 0000 0000  123456")
            } else {
                l.to_string()
            }
        })
        .map(|l| format!("{l}\n"))
        .collect();

    let err0 = decode_base16_to_raw(&zero_valid_parity).unwrap_err();
    let msg0 = err0.to_string();
    assert!(
        msg0.contains("0 valid parity line(s) available"),
        "msg0: {msg0}"
    );
    assert!(
        msg0.contains("restores +1 line of recovery capacity"),
        "msg0: {msg0}"
    );
}

#[test]
fn base16_parity_trailing_line_loss_and_swapped_parity_verification() {
    // 16 (header) + 32 (primary fpr) + 2 (len) + 422 (secret) = 472 bytes -> 30 lines (line 30 = 8 B).
    let backup = Backup {
        primary_fpr: [0x22u8; 32],
        primary_secret: Some(Zeroizing::new(
            std::iter::once(0xFD).chain(vec![0x5Au8; 421]).collect(),
        )),
        subkeys: vec![],
    };
    let raw = backup.encode_raw().unwrap();
    assert_eq!(raw.len(), 472);
    let meta = Base16Meta {
        has_unencrypted: false,
        parity_lines: 4,
    };
    let b16 = backup.encode_base16(Some(&meta)).unwrap();

    // Case 1: Delete 01, 02, 03, 04, 05, AND 30 (6 lines lost; header 01 is missing and max seen
    // line 29 is full 16 bytes -> cannot prove whether trailing lines after 29 are missing).
    let drop_1_to_5_and_30: String = b16
        .lines()
        .filter(|l| {
            !l.starts_with("01:")
                && !l.starts_with("02:")
                && !l.starts_with("03:")
                && !l.starts_with("04:")
                && !l.starts_with("05:")
                && !l.starts_with("30:")
        })
        .map(|l| format!("{l}\n"))
        .collect();
    let err1 = decode_base16_to_raw(&drop_1_to_5_and_30).unwrap_err();
    let msg1 = err1.to_string();
    assert!(
        msg1.contains("at least 5 data line(s) damaged/missing (01, 02, 03, 04, 05; trailing lines after 29 may also be missing)"),
        "msg1: {msg1}"
    );
    assert!(
        msg1.contains(
            "fix or recover at least 1 line(s) above (plus any missing trailing lines after 29)"
        ),
        "msg1: {msg1}"
    );

    // Case 2: Delete 02, 03, 05, 06, 07, AND 30 (line 01 header + line 04 length field intact ->
    // exact total 30 lines is inferred, explicitly reporting missing line 30 and exact gap = 2).
    let drop_with_header_intact: String = b16
        .lines()
        .filter(|l| {
            !l.starts_with("02:")
                && !l.starts_with("03:")
                && !l.starts_with("05:")
                && !l.starts_with("06:")
                && !l.starts_with("07:")
                && !l.starts_with("30:")
        })
        .map(|l| format!("{l}\n"))
        .collect();
    let err2 = decode_base16_to_raw(&drop_with_header_intact).unwrap_err();
    let msg2 = err2.to_string();
    assert!(
        msg2.contains("6 data line(s) damaged/missing (02, 03, 05, 06, 07, 30)"),
        "msg2: {msg2}"
    );
    assert!(msg2.contains("line 30: missing"), "msg2: {msg2}");
    assert!(
        msg2.contains("fix or recover any 2 line(s) above"),
        "msg2: {msg2}"
    );

    // Case 3: Swap P01 and P02 payloads while keeping original labels -> both pass per-line RS
    // but fail cross-line parity recomputation against recovered data!
    let p01_body = b16
        .lines()
        .find(|l| l.starts_with("P01:"))
        .unwrap()
        .strip_prefix("P01:")
        .unwrap();
    let p02_body = b16
        .lines()
        .find(|l| l.starts_with("P02:"))
        .unwrap()
        .strip_prefix("P02:")
        .unwrap();
    let swapped_p1_p2: String = b16
        .lines()
        .map(|l| {
            if l.starts_with("P01:") {
                format!("P01:{p02_body}\n")
            } else if l.starts_with("P02:") {
                format!("P02:{p01_body}\n")
            } else {
                format!("{l}\n")
            }
        })
        .collect();
    let (decoded_raw, report) = decode_base16_to_raw_with_report(&swapped_p1_p2).unwrap();
    assert_eq!(decoded_raw.as_slice(), raw.as_slice());
    assert_eq!(report.usable_parity_lines, vec![3, 4]);
    assert_eq!(report.mismatched_parity_lines, vec![1, 2]);
    assert!(report.damaged_parity_lines.is_empty());

    // Case 4: Swapped P01/P02 (both mismatched, valid per-line RS) + intact P03/P04 + 2 missing
    // data lines (01 and 04) -> bounded subset search skips bad P01/P02 and recovers via P03/P04!
    let swapped_and_missing2: String = swapped_p1_p2
        .lines()
        .filter(|l| !l.starts_with("01:") && !l.starts_with("04:"))
        .map(|l| format!("{l}\n"))
        .collect();
    let (rec2, rep2) = decode_base16_to_raw_with_report(&swapped_and_missing2).unwrap();
    assert_eq!(rec2.as_slice(), raw.as_slice());
    assert_eq!(rep2.parity_recovered_lines, vec![1, 4]);
    assert_eq!(rep2.usable_parity_lines, vec![3, 4]);
    assert_eq!(rep2.mismatched_parity_lines, vec![1, 2]);
}

#[test]
fn base16_spec_vector_mismatched_p01_recovers_via_p02_and_reports_parity_repairs() {
    // Official 60-byte SPEC test vector with P01 mistakenly copied from P02 (passing per-line RS),
    // while P02 is intact and data line 01 is missing -> must recover via P02 regardless of order!
    let mislabeled_p01_missing_01 = "\
02: 0001 0203 0405 0607 0809 0A0B 0C0D 0E0F  B16DDC
03: 1011 1213 1415 1617 1819 1A1B 1C1D 1E1F  5E055B
04: 000A 00A1 A2A3 A4A5 A6A7 A8A9            8AB293
P01: E6CA 6B4D F8FB A7DA 5D26 C714 FCF1 702F  BEBF8F
P02: E6CA 6B4D F8FB A7DA 5D26 C714 FCF1 702F  BEBF8F
";
    let (raw, rep) = decode_base16_to_raw_with_report(mislabeled_p01_missing_01).unwrap();
    assert_eq!(raw.len(), 60);
    assert_eq!(rep.parity_recovered_lines, vec![1]);
    assert_eq!(rep.usable_parity_lines, vec![2]);
    assert_eq!(rep.mismatched_parity_lines, vec![1]);

    // Intact data + P01 has '??' erasure -> RecoveryReport must report P01's erasure repair!
    let intact_with_p01_erasure = "\
01: 504B 3601 0100 0000 142A 4F86 5DDC C58F  78046D
02: 0001 0203 0405 0607 0809 0A0B 0C0D 0E0F  B16DDC
03: 1011 1213 1415 1617 1819 1A1B 1C1D 1E1F  5E055B
04: 000A 00A1 A2A3 A4A5 A6A7 A8A9            8AB293
P01: ??FB DD7D 5C5F A15F BA76 1E68 4645 F69A  6CE769
P02: E6CA 6B4D F8FB A7DA 5D26 C714 FCF1 702F  BEBF8F
";
    let (raw2, rep2) = decode_base16_to_raw_with_report(intact_with_p01_erasure).unwrap();
    assert_eq!(raw2.as_slice(), raw.as_slice());
    assert!(!rep2.is_clean());
    assert_eq!(rep2.erasure_recovered_lines, vec![("P01".to_string(), 1)]);
    assert_eq!(rep2.usable_parity_lines, vec![1, 2]);
}

#[test]
fn base16_without_parity_detects_missing_trailing_lines_even_with_line_repair() {
    // 30-line backup without cross-line parity (`--parity 0`).
    let backup = Backup {
        primary_fpr: [0x22u8; 32],
        primary_secret: Some(Zeroizing::new(
            std::iter::once(0xFD).chain(vec![0x5Au8; 421]).collect(),
        )),
        subkeys: vec![],
    };
    let b16 = backup.encode_base16(None).unwrap();

    // 1. Delete line 30 only -> must report missing line 30 instead of generic SHA-256 mismatch.
    let drop_30: String = b16
        .lines()
        .filter(|l| !l.starts_with("30:"))
        .map(|l| format!("{l}\n"))
        .collect();
    let err1 = decode_base16_to_raw(&drop_30).unwrap_err();
    match &err1 {
        Error::Base16LineError {
            line_number,
            reason,
        } => {
            assert_eq!(*line_number, 30);
            assert!(
                reason.contains("incomplete backup: expected 30 data lines, found 29"),
                "reason: {reason}"
            );
            assert!(reason.contains("line 30: missing"), "reason: {reason}");
        }
        other => panic!("unexpected error: {other}"),
    }

    // 2. Replace 1 byte on line 02 with '??' AND delete line 30 -> must report missing line 30,
    //    NOT falsely blame line 02 for 3+ corrupted bytes!
    let erasure_02_drop_30: String = b16
        .lines()
        .filter(|l| !l.starts_with("30:"))
        .map(|l| {
            if l.starts_with("02:") {
                let mut s = l.to_string();
                s.replace_range(4..6, "??");
                s
            } else {
                l.to_string()
            }
        })
        .map(|l| format!("{l}\n"))
        .collect();
    let err2 = decode_base16_to_raw(&erasure_02_drop_30).unwrap_err();
    match &err2 {
        Error::Base16LineError {
            line_number,
            reason,
        } => {
            assert_eq!(*line_number, 30);
            assert!(
                reason.contains("incomplete backup: expected 30 data lines, found 29"),
                "reason: {reason}"
            );
            assert!(reason.contains("line 30: missing"), "reason: {reason}");
            assert!(
                !reason.contains("3+ corrupted bytes"),
                "must not blame line 02: {reason}"
            );
        }
        other => panic!("unexpected error: {other}"),
    }

    // 3. Delete lines 29 and 30 with a 1-byte typo on line 02 -> reports lines 29 and 30 missing.
    let typo_02_drop_29_30: String = b16
        .lines()
        .filter(|l| !l.starts_with("29:") && !l.starts_with("30:"))
        .map(|l| {
            if l.starts_with("02:") {
                let mut s = l.to_string();
                s.replace_range(4..6, "FF");
                s
            } else {
                l.to_string()
            }
        })
        .map(|l| format!("{l}\n"))
        .collect();
    let err3 = decode_base16_to_raw(&typo_02_drop_29_30).unwrap_err();
    let msg3 = err3.to_string();
    assert!(
        msg3.contains("incomplete backup: expected 30 data lines, found 28"),
        "msg3: {msg3}"
    );
    assert!(msg3.contains("line 29: missing") && msg3.contains("line 30: missing"));

    // 4. Truncated inside fingerprint table (only lines 01..02) -> reports expected at least ...
    let only_01_02: String = b16
        .lines()
        .filter(|l| l.starts_with("01:") || l.starts_with("02:"))
        .map(|l| format!("{l}\n"))
        .collect();
    let err4 = decode_base16_to_raw(&only_01_02).unwrap_err();
    let msg4 = err4.to_string();
    assert!(
        msg4.contains("incomplete backup: expected at least") && msg4.contains("found 2"),
        "msg4: {msg4}"
    );

    // 5. 1-byte typo in the RS suffix of line 01 AND line 04 (neither touches structural bytes)
    //    while line 30 is missing -> still reports missing line 30 instead of blaming line 01!
    let flip_last_hex = |line: &str| -> String {
        let mut s = line.to_string();
        let n = s.len();
        let repl = if &s[n - 1..n] == "0" { "1" } else { "0" };
        s.replace_range(n - 1..n, repl);
        s
    };
    let suffix_typo_01_04_drop_30: String = b16
        .lines()
        .filter(|l| !l.starts_with("30:"))
        .map(|l| {
            if l.starts_with("01:") || l.starts_with("04:") {
                format!("{}\n", flip_last_hex(l))
            } else {
                format!("{l}\n")
            }
        })
        .collect();
    let err5 = decode_base16_to_raw(&suffix_typo_01_04_drop_30).unwrap_err();
    match &err5 {
        Error::Base16LineError {
            line_number,
            reason,
        } => {
            assert_eq!(*line_number, 30);
            assert!(
                reason.contains("incomplete backup: expected 30 data lines, found 29"),
                "reason: {reason}"
            );
            assert!(reason.contains("line 30: missing"), "reason: {reason}");
            assert!(
                !reason.contains("3+ corrupted bytes"),
                "must not blame line 01/04 suffix repair: {reason}"
            );
        }
        other => panic!("unexpected error: {other}"),
    }
}

#[test]
fn base16_high_parity_stratified_search_recovers_with_mismatched_leading_parity() {
    // 30 data lines + 12 parity lines (P01..P12), missing 5 data lines (01..05).
    // Lexicographic enumeration would burn all 256 attempts inside the C(11, 4) = 330 combinations
    // containing a bad P01; stratified search must resolve it immediately.
    let backup = Backup {
        primary_fpr: [0x33u8; 32],
        primary_secret: Some(Zeroizing::new(
            std::iter::once(0xFD).chain(vec![0x7Cu8; 421]).collect(),
        )),
        subkeys: vec![],
    };
    let raw = backup.encode_raw().unwrap();
    let meta = Base16Meta {
        has_unencrypted: false,
        parity_lines: 12,
    };
    let b16 = backup.encode_base16(Some(&meta)).unwrap();

    let p02_body = b16
        .lines()
        .find(|l| l.starts_with("P02:"))
        .unwrap()
        .strip_prefix("P02:")
        .unwrap();
    let p06_body = b16
        .lines()
        .find(|l| l.starts_with("P06:"))
        .unwrap()
        .strip_prefix("P06:")
        .unwrap();

    let drop_five = |text: &str| -> String {
        text.lines()
            .filter(|l| {
                !l.starts_with("01:")
                    && !l.starts_with("02:")
                    && !l.starts_with("03:")
                    && !l.starts_with("04:")
                    && !l.starts_with("05:")
            })
            .map(|l| format!("{l}\n"))
            .collect()
    };

    // 1. P01 mistakenly copied from P02 + missing 5 data lines -> recovers immediately via d=1!
    let bad_p01: String = b16
        .lines()
        .map(|l| {
            if l.starts_with("P01:") {
                format!("P01:{p02_body}\n")
            } else {
                format!("{l}\n")
            }
        })
        .collect();
    let (rec1, rep1) = decode_base16_to_raw_with_report(&drop_five(&bad_p01)).unwrap();
    assert_eq!(rec1.as_slice(), raw.as_slice());
    assert_eq!(rep1.parity_recovered_lines, vec![1, 2, 3, 4, 5]);
    assert_eq!(rep1.mismatched_parity_lines, vec![1]);
    assert_eq!(rep1.usable_parity_lines, (2..=12).collect::<Vec<_>>());

    // 2. Two bad parity rows inside P01..P05 (P01, P03) AND bad P12 (so tail window also fails)
    //    + missing 5 data lines -> recovers via d=2 stratified swap!
    let bad_p01_p03_p12: String = b16
        .lines()
        .map(|l| {
            if l.starts_with("P01:") {
                format!("P01:{p02_body}\n")
            } else if l.starts_with("P03:") {
                format!("P03:{p02_body}\n")
            } else if l.starts_with("P12:") {
                format!("P12:{p06_body}\n")
            } else {
                format!("{l}\n")
            }
        })
        .collect();
    let (rec2, rep2) = decode_base16_to_raw_with_report(&drop_five(&bad_p01_p03_p12)).unwrap();
    assert_eq!(rec2.as_slice(), raw.as_slice());
    assert_eq!(rep2.parity_recovered_lines, vec![1, 2, 3, 4, 5]);
    assert_eq!(rep2.mismatched_parity_lines, vec![1, 3, 12]);
    assert_eq!(rep2.usable_parity_lines, vec![2, 4, 5, 6, 7, 8, 9, 10, 11]);

    // 3. All five leading parity rows P01..P05 stale/mismatched + missing 5 data lines ->
    //    tail-window probe recovers cleanly via P08..P12!
    let bad_p01_to_p05: String = b16
        .lines()
        .map(|l| {
            if l.starts_with("P01:")
                || l.starts_with("P02:")
                || l.starts_with("P03:")
                || l.starts_with("P04:")
                || l.starts_with("P05:")
            {
                let prefix = &l[..4];
                format!("{prefix}{p06_body}\n")
            } else {
                format!("{l}\n")
            }
        })
        .collect();
    let (rec3, rep3) = decode_base16_to_raw_with_report(&drop_five(&bad_p01_to_p05)).unwrap();
    assert_eq!(rec3.as_slice(), raw.as_slice());
    assert_eq!(rep3.parity_recovered_lines, vec![1, 2, 3, 4, 5]);
    assert_eq!(rep3.mismatched_parity_lines, vec![1, 2, 3, 4, 5]);
    assert_eq!(rep3.usable_parity_lines, vec![6, 7, 8, 9, 10, 11, 12]);
}
