use zeroize::Zeroizing;

use paperkey6::crc24::crc24;
use paperkey6::error::Error;
use paperkey6::format::{
    Backup, BackupFormat, MAGIC_V1, SubkeyBackup, decode_auto, decode_base16_to_raw,
};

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
fn base16_pinpoints_crc_error_on_header_and_crc_digits() {
    let valid = sample_backup().encode_base16(None).unwrap();

    // Tamper 1 hex char in the Header (line 01).
    let bad_header = valid.replacen("01: 504B", "01: 504A", 1);
    assert!(matches!(
        decode_base16_to_raw(&bad_header),
        Err(Error::Base16LineError { line_number: 1, .. })
    ));

    // Tamper 1 hex char in the CRC-24 itself on the final line.
    let mut lines: Vec<String> = valid.lines().map(ToString::to_string).collect();
    let last_idx = lines.iter().rposition(|l| !l.trim().is_empty()).unwrap();
    let last_line = lines[last_idx].clone();
    let last_char = last_line.chars().last().unwrap();
    let flipped = if last_char == '0' { '1' } else { '0' };
    let mut mutated_last = last_line[..last_line.len() - 1].to_string();
    mutated_last.push(flipped);
    lines[last_idx] = mutated_last;
    let bad_crc_text = lines.join("\n");

    let last_seq: usize = last_line.split(':').next().unwrap().trim().parse().unwrap();
    assert!(matches!(
        decode_base16_to_raw(&bad_crc_text),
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
        let c = crc24(chunk);
        custom.push_str(&format!("{seq}: {hex} {c:06x}\r\n"));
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
// Unnumbered per-line CRC-24 (Mode 2), transparent chars, wrapped lines,
// and raw-hex arbitrary line breaks (Mode 3)
// ---------------------------------------------------------------------------

#[test]
fn base16_mode2_unnumbered_with_crc_and_physical_line_errors() {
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
        let c = crc24(chunk);
        lines.push(format!("{hex}  {c:06X}"));
    }
    let valid_text = lines.join("\n");

    let (decoded, fmt) = decode_auto(valid_text.as_bytes()).unwrap();
    assert_eq!(fmt, BackupFormat::Base16);
    assert_eq!(decoded.encode_raw().unwrap().as_slice(), raw.as_slice());

    // Tamper the 3rd data line -> it sits on physical line 8 (5 header/blank lines + 3).
    let mut tampered = lines.clone();
    let target_idx = 5 + 2; // 0-based index 7 => physical line 8
    let orig = tampered[target_idx].clone();
    let flipped = if orig.starts_with('0') { '1' } else { '0' };
    tampered[target_idx] = format!("{flipped}{}", &orig[1..]);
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
            assert!(reason.contains("CRC-24 mismatch"), "reason: {reason}");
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
        let c = crc24(chunk);
        text.push_str(&format!("\u{FEFF}{hex}\u{200B}{c:06X}\u{3000}\r\n"));
    }

    let (decoded, fmt) = decode_auto(text.as_bytes()).unwrap();
    assert_eq!(fmt, BackupFormat::Base16);
    assert_eq!(decoded.encode_raw().unwrap().as_slice(), raw.as_slice());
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
