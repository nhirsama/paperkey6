mod common;

use common::{
    make_aead_secret_tail, make_cfb_secret_tail, make_gnu_dummy_secret_tail,
    make_synthetic_keypair, make_v6_pub_body,
};
use paperkey6::armor::{
    ARMOR_PRIVATE_KEY, ARMOR_PUBLIC_KEY, base64_decode, base64_encode, decode_armor,
    decode_maybe_armored, encode_armor,
};
use paperkey6::crc24::crc24;
use paperkey6::error::Error;
use paperkey6::format::{Backup, SubkeyBackup};
use paperkey6::openpgp::{
    ExtractOptions, TAG_PUBLIC_KEY, TAG_PUBLIC_SUBKEY, TAG_SECRET_KEY, TAG_SECRET_SUBKEY,
    encode_new_format_packet, extract_from_tsk, inspect_v6_secret_protection, parse_packets,
    restore_to_tsk, v6_fingerprint,
};
use zeroize::Zeroizing;

// ---------------------------------------------------------------------------
// Malformed OpenPGP binary packets
// ---------------------------------------------------------------------------

#[test]
fn reject_empty_and_non_packet_binary() {
    assert!(matches!(
        decode_maybe_armored(&[]),
        Err(Error::InvalidPacket(_))
    ));
    assert!(matches!(parse_packets(&[]), Err(Error::InvalidPacket(_))));
    // Bit 7 clear is not a valid OpenPGP binary packet header.
    assert!(matches!(
        parse_packets(&[0x40, 0x01, 0x00]),
        Err(Error::InvalidPacket(_))
    ));
}

#[test]
fn reject_reserved_tag_zero() {
    // New-format tag 0 (0xC0) and legacy tag 0 (0x80).
    assert!(matches!(
        parse_packets(&[0xC0, 0x01, 0xAA]),
        Err(Error::InvalidPacket(_))
    ));
    assert!(matches!(
        parse_packets(&[0x80, 0x01, 0xAA]),
        Err(Error::InvalidPacket(_))
    ));
}

#[test]
fn reject_truncated_packet_headers_and_bodies() {
    // Truncated new-format length byte.
    assert!(parse_packets(&[0xC5]).is_err());
    // Truncated 2-octet length (first byte 192..=223 without second byte).
    assert!(parse_packets(&[0xC5, 192]).is_err());
    // Truncated 5-octet length (255 followed by fewer than 4 bytes).
    assert!(parse_packets(&[0xC5, 255, 0x00, 0x01]).is_err());
    // Huge 5-octet length (0xFFFF_FFFF) must fail cleanly without panicking or OOMing.
    assert!(parse_packets(&[0xC5, 255, 0xFF, 0xFF, 0xFF, 0xFF, 0x00]).is_err());
    // Declared body length larger than remaining bytes.
    assert!(parse_packets(&[0xC5, 0x10, 0x06, 0x00, 0x00]).is_err());
    // Legacy header truncated lengths (1, 2, 4 bytes) and forbidden indeterminate length (len_type 3).
    assert!(parse_packets(&[0x88]).is_err());
    assert!(parse_packets(&[0x89, 0x01]).is_err());
    assert!(parse_packets(&[0x8A, 0x00, 0x01, 0x02]).is_err());
    // Tag 2 (Signature) with legacy indeterminate length: 10_0010_11 = 0x8B.
    assert!(matches!(
        parse_packets(&[0x8B, 0x04, 0x00, 0x00]),
        Err(Error::InvalidPacket(ref msg)) if msg.contains("indeterminate")
    ));
}

#[test]
fn reject_partial_body_length_on_key_packets() {
    // RFC 9580 §4.2.1.4 forbids partial body length (224..=254) on key/cert packets.
    for partial_byte in [224u8, 233, 254] {
        let data = [0xC5, partial_byte, 0x06, 0x00];
        let err = parse_packets(&data).unwrap_err();
        assert!(
            matches!(err, Error::InvalidPacket(ref msg) if msg.contains("partial body length")),
            "unexpected error for partial byte {partial_byte}: {err}"
        );
    }
}

#[test]
fn reject_legacy_header_on_v6_key_packets() {
    let pub_body = make_v6_pub_body(27, &[0x11u8; 32]);
    let mut sec_body = pub_body.clone();
    sec_body.extend_from_slice(&make_aead_secret_tail(0x22, 32));

    // Legacy header for Tag 5: 10_0101_00 = 0x94 (1-byte length).
    let mut legacy_tsk = vec![0x94, sec_body.len() as u8];
    legacy_tsk.extend_from_slice(&sec_body);

    let err = extract_from_tsk(&legacy_tsk, &ExtractOptions::default()).unwrap_err();
    assert!(matches!(err, Error::InvalidPacket(_)));

    // Legacy header on Tag 14 (Public-Subkey) after a valid v6 primary key.
    let mut valid_primary = Vec::new();
    encode_new_format_packet(TAG_SECRET_KEY, &sec_body, &mut valid_primary).unwrap();
    // Legacy header for Tag 14: 10_1110_00 = 0xB8 (1-byte length).
    valid_primary.push(0xB8);
    valid_primary.push(pub_body.len() as u8);
    valid_primary.extend_from_slice(&pub_body);

    assert!(matches!(
        extract_from_tsk(&valid_primary, &ExtractOptions::default()),
        Err(Error::InvalidPacket(_))
    ));
}

#[test]
fn reject_unsupported_key_versions() {
    for bad_ver in [0u8, 3, 4, 5, 7, 255] {
        let mut body = vec![bad_ver; 32];
        body[0] = bad_ver;
        let mut pkt = Vec::new();
        encode_new_format_packet(TAG_SECRET_KEY, &body, &mut pkt).unwrap();
        let err = extract_from_tsk(&pkt, &ExtractOptions::default()).unwrap_err();
        assert!(
            matches!(err, Error::UnsupportedKeyVersion { tag: 5, version } if version == bad_ver),
            "version {bad_ver} produced unexpected error: {err}"
        );
    }
}

#[test]
fn reject_truncated_or_overflowing_v6_public_key_length() {
    // v6 header shorter than 10 bytes.
    let mut short = Vec::new();
    encode_new_format_packet(TAG_SECRET_KEY, &[6, 0, 0, 0, 0, 27], &mut short).unwrap();
    assert!(matches!(
        extract_from_tsk(&short, &ExtractOptions::default()),
        Err(Error::InvalidPacket(_))
    ));

    // pub_len = 0xFFFF_FFFF (overflows 10 + pub_len on 32-bit, exceeds body on 64-bit).
    let mut overflow = Vec::new();
    encode_new_format_packet(
        TAG_SECRET_KEY,
        &[6, 0, 0, 0, 0, 27, 0xFF, 0xFF, 0xFF, 0xFF, 0xAA],
        &mut overflow,
    )
    .unwrap();
    assert!(matches!(
        extract_from_tsk(&overflow, &ExtractOptions::default()),
        Err(Error::InvalidPacket(_))
    ));

    // Zero-length public key material (pub_len == 0) is invalid in v6.
    let mut zero_pub = Vec::new();
    let mut zero_body = make_v6_pub_body(27, &[]);
    zero_body.extend_from_slice(&make_aead_secret_tail(0x11, 32));
    encode_new_format_packet(TAG_SECRET_KEY, &zero_body, &mut zero_pub).unwrap();
    assert!(matches!(
        extract_from_tsk(&zero_pub, &ExtractOptions::default()),
        Err(Error::InvalidPacket(ref msg)) if msg.contains("zero-length")
    ));

    // Public-Key (Tag 6) with extra trailing bytes after 10 + N.
    let mut pub_body = make_v6_pub_body(27, &[0x11u8; 32]);
    pub_body.push(0x99); // illegal trailing byte in Tag 6
    let mut pkt = Vec::new();
    encode_new_format_packet(TAG_PUBLIC_KEY, &pub_body, &mut pkt).unwrap();
    assert!(matches!(
        extract_from_tsk(&pkt, &ExtractOptions::default()),
        Err(Error::InvalidPacket(_))
    ));
}

#[test]
fn reject_malformed_s2k_and_empty_secret_tails() {
    // Empty secret_tail (no S2K usage byte at all).
    assert!(inspect_v6_secret_protection(&[]).is_err());

    // Unencrypted (usage 0) with zero secret bytes after usage byte.
    assert!(inspect_v6_secret_protection(&[0]).is_err());

    // AEAD (usage 253) truncated headers / zero s2k_len / wrong nonce len / short ciphertext+tag.
    assert!(inspect_v6_secret_protection(&[253]).is_err());
    assert!(inspect_v6_secret_protection(&[253, 2, 9, 2]).is_err()); // params_len < 3
    assert!(inspect_v6_secret_protection(&[253, 50, 9, 2, 1, 4]).is_err()); // truncated params
    assert!(inspect_v6_secret_protection(&[253, 4, 9, 2, 10, 4]).is_err()); // s2k_len > params_len
    assert!(inspect_v6_secret_protection(&[253, 4, 9, 2, 1, 4]).is_err()); // zero nonce & ciphertext
    assert!(inspect_v6_secret_protection(&[253, 18, 9, 2, 0, 1, 2, 3]).is_err()); // s2k_len == 0
    // Wrong OCB nonce length (12 bytes instead of 15 bytes).
    let mut bad_ocb_nonce = vec![253, 3 + 1 + 12, 9, 2, 1, 4];
    bad_ocb_nonce.extend_from_slice(&[0u8; 12 + 32]);
    assert!(inspect_v6_secret_protection(&bad_ocb_nonce).is_err());
    // AEAD ciphertext+tag <= 16 bytes (must exceed 16-byte authentication tag).
    let mut short_aead_ct = vec![253, 3 + 1 + 15, 9, 2, 1, 4];
    short_aead_ct.extend_from_slice(&[0u8; 15 + 16]); // exactly 16 bytes -> 0 bytes ciphertext
    assert!(inspect_v6_secret_protection(&short_aead_ct).is_err());

    // CFB (usage 254) truncated headers / zero s2k_len / wrong IV len / short ciphertext+SHA1.
    assert!(inspect_v6_secret_protection(&[254]).is_err());
    assert!(inspect_v6_secret_protection(&[254, 1, 9]).is_err()); // params_len < 2
    assert!(inspect_v6_secret_protection(&[254, 40, 9, 1, 3]).is_err()); // truncated params
    assert!(inspect_v6_secret_protection(&[254, 3, 9, 5, 3]).is_err()); // s2k_len > params_len
    assert!(inspect_v6_secret_protection(&[254, 3, 9, 1, 3]).is_err()); // zero IV & ciphertext
    assert!(inspect_v6_secret_protection(&[254, 18, 9, 0]).is_err()); // s2k_len == 0
    // Wrong AES-256 IV length (8 bytes instead of 16 bytes).
    let mut bad_cfb_iv = vec![254, 2 + 1 + 8, 9, 1, 3];
    bad_cfb_iv.extend_from_slice(&[0u8; 8 + 32]);
    assert!(inspect_v6_secret_protection(&bad_cfb_iv).is_err());
    // CFB ciphertext+SHA1 <= 20 bytes (must exceed 20-byte SHA-1 digest).
    let mut short_cfb_ct = vec![254, 2 + 1 + 16, 9, 1, 3];
    short_cfb_ct.extend_from_slice(&[0u8; 16 + 20]);
    assert!(inspect_v6_secret_protection(&short_cfb_ct).is_err());

    // Valid CFB+SHA1 secret tail must parse cleanly.
    let cfb = make_cfb_secret_tail(0x44, 64);
    assert!(inspect_v6_secret_protection(&cfb).is_ok());

    // RFC 9580 Section 5.5.3 forbids S2K usage 255 (malleable CFB) AND legacy 1..=252 for v6.
    let mut s2k_255 = cfb.clone();
    s2k_255[0] = 255;
    let err = inspect_v6_secret_protection(&s2k_255).unwrap_err();
    assert!(
        matches!(err, Error::InvalidPacket(ref msg) if msg.contains("255") && msg.contains("RFC 9580")),
        "unexpected error for S2K usage 255: {err}"
    );

    for legacy_usage in [1u8, 7, 9, 252] {
        let mut legacy = cfb.clone();
        legacy[0] = legacy_usage;
        let err = inspect_v6_secret_protection(&legacy).unwrap_err();
        assert!(
            matches!(err, Error::InvalidPacket(ref msg) if msg.contains("RFC 9580")),
            "legacy S2K usage {legacy_usage} should be rejected, got: {err}"
        );
    }
}

#[test]
fn reject_v6_s2k_usage_255_on_extract_and_restore() {
    let p_pub = make_v6_pub_body(35, &[0x11u8; 64]);
    let s_pub = make_v6_pub_body(36, &[0x22u8; 64]);
    let p_fpr = v6_fingerprint(&p_pub).unwrap();
    let s_fpr = v6_fingerprint(&s_pub).unwrap();

    let good_sec = make_aead_secret_tail(0x33, 64);
    let mut bad_sec_255 = make_cfb_secret_tail(0x44, 64);
    bad_sec_255[0] = 255;

    // 1. Primary key with S2K usage 255 rejected on extract.
    let mut tsk_bad_primary = Vec::new();
    let mut p_bad = p_pub.clone();
    p_bad.extend_from_slice(&bad_sec_255);
    encode_new_format_packet(TAG_SECRET_KEY, &p_bad, &mut tsk_bad_primary).unwrap();
    assert!(matches!(
        extract_from_tsk(&tsk_bad_primary, &ExtractOptions::default()),
        Err(Error::InvalidPacket(ref msg)) if msg.contains("255")
    ));

    // 2. Subkey with S2K usage 255 rejected on extract.
    let mut tsk_bad_subkey = Vec::new();
    let mut p_good = p_pub.clone();
    p_good.extend_from_slice(&good_sec);
    let mut s_bad = s_pub.clone();
    s_bad.extend_from_slice(&bad_sec_255);
    encode_new_format_packet(TAG_SECRET_KEY, &p_good, &mut tsk_bad_subkey).unwrap();
    encode_new_format_packet(TAG_SECRET_SUBKEY, &s_bad, &mut tsk_bad_subkey).unwrap();
    assert!(matches!(
        extract_from_tsk(&tsk_bad_subkey, &ExtractOptions::default()),
        Err(Error::InvalidPacket(ref msg)) if msg.contains("255")
    ));

    // 3. Matching pubring + forged PK6 backup containing S2K usage 255 rejected on restore
    //    (both for primary secret and for subkey secret).
    let mut tpk = Vec::new();
    encode_new_format_packet(TAG_PUBLIC_KEY, &p_pub, &mut tpk).unwrap();
    encode_new_format_packet(TAG_PUBLIC_SUBKEY, &s_pub, &mut tpk).unwrap();

    let forged_primary = Backup {
        primary_fpr: p_fpr,
        primary_secret: Some(Zeroizing::new(bad_sec_255.clone())),
        subkeys: vec![],
    };
    assert!(matches!(
        restore_to_tsk(&tpk, &forged_primary),
        Err(Error::InvalidPacket(ref msg)) if msg.contains("255")
    ));

    let forged_subkey = Backup {
        primary_fpr: p_fpr,
        primary_secret: Some(Zeroizing::new(good_sec)),
        subkeys: vec![SubkeyBackup {
            fingerprint: s_fpr,
            secret: Zeroizing::new(bad_sec_255),
        }],
    };
    assert!(matches!(
        restore_to_tsk(&tpk, &forged_subkey),
        Err(Error::InvalidPacket(ref msg)) if msg.contains("255")
    ));
}

#[test]
fn reject_structural_certificate_anomalies() {
    let (tsk, _) = make_synthetic_keypair();

    // Multiple certificates in one binary stream.
    let mut doubled = tsk.clone();
    doubled.extend_from_slice(&tsk);
    assert!(matches!(
        extract_from_tsk(&doubled, &ExtractOptions::default()),
        Err(Error::MultipleCertificates)
    ));

    // Secret-Subkey appearing before any primary key.
    let sub_pub = make_v6_pub_body(35, &[0x77u8; 32]);
    let mut sub_full = sub_pub.clone();
    sub_full.extend_from_slice(&make_aead_secret_tail(0x77, 64));
    let mut orphan = Vec::new();
    encode_new_format_packet(TAG_SECRET_SUBKEY, &sub_full, &mut orphan).unwrap();
    assert!(matches!(
        extract_from_tsk(&orphan, &ExtractOptions::default()),
        Err(Error::InvalidPacket(_))
    ));

    // Certificate with only non-key packets (e.g., User ID + Signature).
    let mut no_keys = Vec::new();
    encode_new_format_packet(13, b"Alice", &mut no_keys).unwrap();
    encode_new_format_packet(2, &[0x00u8; 32], &mut no_keys).unwrap();
    assert!(matches!(
        extract_from_tsk(&no_keys, &ExtractOptions::default()),
        Err(Error::InvalidPacket(_))
    ));

    // Duplicate subkey inside the same TSK.
    let p_pub = make_v6_pub_body(35, &[0x11u8; 32]);
    let mut p_full = p_pub;
    p_full.extend_from_slice(&make_aead_secret_tail(0x11, 64));
    let mut dup_tsk = Vec::new();
    encode_new_format_packet(TAG_SECRET_KEY, &p_full, &mut dup_tsk).unwrap();
    encode_new_format_packet(TAG_SECRET_SUBKEY, &sub_full, &mut dup_tsk).unwrap();
    encode_new_format_packet(TAG_SECRET_SUBKEY, &sub_full, &mut dup_tsk).unwrap();
    assert!(matches!(
        extract_from_tsk(&dup_tsk, &ExtractOptions::default()),
        Err(Error::DuplicateFingerprint(_))
    ));

    // Leading non-primary packet before primary key (violates RFC 9580 §10.1 / §10.2).
    let (valid_tsk, valid_tpk) = make_synthetic_keypair();
    let (valid_backup, _) = extract_from_tsk(&valid_tsk, &ExtractOptions::default()).unwrap();

    let mut prefixed_tsk = Vec::new();
    encode_new_format_packet(13, b"Leading UID", &mut prefixed_tsk).unwrap();
    prefixed_tsk.extend_from_slice(&valid_tsk);
    assert!(matches!(
        extract_from_tsk(&prefixed_tsk, &ExtractOptions::default()),
        Err(Error::InvalidPacket(ref msg)) if msg.contains("must begin with")
    ));

    let mut prefixed_tpk = Vec::new();
    encode_new_format_packet(13, b"Leading UID", &mut prefixed_tpk).unwrap();
    prefixed_tpk.extend_from_slice(&valid_tpk);
    assert!(matches!(
        restore_to_tsk(&prefixed_tpk, &valid_backup),
        Err(Error::InvalidPacket(ref msg)) if msg.contains("must begin with")
    ));

    // Non-certificate message packet (Tag 11 Literal Data) embedded inside TSK or TPK.
    let mut msg_in_tsk = valid_tsk.clone();
    encode_new_format_packet(11, b"b\x00\x00\x00\x00\x00hello", &mut msg_in_tsk).unwrap();
    assert!(matches!(
        extract_from_tsk(&msg_in_tsk, &ExtractOptions::default()),
        Err(Error::InvalidPacket(ref msg)) if msg.contains("non-certificate")
    ));

    let mut msg_in_tpk = valid_tpk.clone();
    encode_new_format_packet(18, &[2u8; 32], &mut msg_in_tpk).unwrap();
    assert!(matches!(
        restore_to_tsk(&msg_in_tpk, &valid_backup),
        Err(Error::InvalidPacket(ref msg)) if msg.contains("non-certificate")
    ));
}

#[test]
fn gnu_dummy_stub_handling_on_primary_and_subkey() {
    let p_pub = make_v6_pub_body(35, &[0x01u8; 32]);
    let mut p_dummy = p_pub;
    p_dummy.extend_from_slice(&make_gnu_dummy_secret_tail());

    let s1_pub = make_v6_pub_body(35, &[0x02u8; 32]);
    let mut s1_dummy = s1_pub;
    s1_dummy.extend_from_slice(&make_gnu_dummy_secret_tail());

    let s2_pub = make_v6_pub_body(36, &[0x03u8; 32]);
    let mut s2_real = s2_pub;
    s2_real.extend_from_slice(&make_aead_secret_tail(0x55, 64));

    // Primary dummy + subkey 1 dummy + subkey 2 real -> keeps primary_fpr, extracts only subkey 2.
    let mut tsk = Vec::new();
    encode_new_format_packet(TAG_SECRET_KEY, &p_dummy, &mut tsk).unwrap();
    encode_new_format_packet(TAG_SECRET_SUBKEY, &s1_dummy, &mut tsk).unwrap();
    encode_new_format_packet(TAG_SECRET_SUBKEY, &s2_real, &mut tsk).unwrap();

    let (backup, report) = extract_from_tsk(&tsk, &ExtractOptions::default()).unwrap();
    assert!(backup.primary_secret.is_none());
    assert_eq!(backup.subkeys.len(), 1);
    assert_eq!(report.warnings.len(), 2);

    // If ALL keys are GNU dummy stubs, extraction must fail with NoSecretKeys.
    let mut all_dummy = Vec::new();
    encode_new_format_packet(TAG_SECRET_KEY, &p_dummy, &mut all_dummy).unwrap();
    encode_new_format_packet(TAG_SECRET_SUBKEY, &s1_dummy, &mut all_dummy).unwrap();
    assert!(matches!(
        extract_from_tsk(&all_dummy, &ExtractOptions::default()),
        Err(Error::NoSecretKeys)
    ));
}

// ---------------------------------------------------------------------------
// Malformed ASCII Armor & Base64
// ---------------------------------------------------------------------------

#[test]
fn reject_malformed_ascii_armor() {
    let payload = [0xC6u8, 0x0A, 0x06, 0, 0, 0, 0, 27, 0, 0, 0, 0];
    let b64 = base64_encode(&payload);

    // Missing BEGIN header.
    assert!(decode_armor(b"just random text\n").is_err());

    // Missing END footer.
    let no_end = format!("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n{b64}\n");
    assert!(decode_armor(no_end.as_bytes()).is_err());

    // Mismatched BEGIN / END label.
    let mismatch = format!(
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n{b64}\n-----END PGP PRIVATE KEY BLOCK-----\n"
    );
    assert!(decode_armor(mismatch.as_bytes()).is_err());

    // Missing blank line between BEGIN and Base64 body.
    let no_blank = format!(
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\n{b64}\n-----END PGP PUBLIC KEY BLOCK-----\n"
    );
    assert!(decode_armor(no_blank.as_bytes()).is_err());

    // RFC 9580 Section 6.1: MUST NOT reject present, mismatched, or malformed CRC-24 footers.
    let c = crc24(&payload);
    let crc_b64 = base64_encode(&[(c >> 16) as u8, (c >> 8) as u8, c as u8]);
    let short_crc = format!(
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n{b64}\n=AA==\n-----END PGP PUBLIC KEY BLOCK-----\n"
    );
    assert_eq!(decode_armor(short_crc.as_bytes()).unwrap(), payload);

    let wrong_crc = format!(
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n{b64}\n=AAAA\n-----END PGP PUBLIC KEY BLOCK-----\n"
    );
    assert_eq!(decode_armor(wrong_crc.as_bytes()).unwrap(), payload);

    // Unexpected Base64 data after CRC-24 line is still a structural armor error.
    let after_crc = format!(
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n{b64}\n={crc_b64}\nAAAA\n-----END PGP PUBLIC KEY BLOCK-----\n"
    );
    assert!(decode_armor(after_crc.as_bytes()).is_err());

    // Multiple concatenated ASCII Armor blocks must be rejected.
    let one_block = encode_armor(ARMOR_PRIVATE_KEY, &payload);
    let two_blocks = format!("{one_block}\n{one_block}");
    assert!(matches!(
        decode_armor(two_blocks.as_bytes()),
        Err(Error::MultipleCertificates)
    ));
}

#[test]
fn reject_malformed_base64_and_accept_crlf_bom_armor() {
    // Non-multiple-of-4 length.
    assert!(base64_decode("ABC").is_err());
    // Illegal character.
    assert!(base64_decode("AB$D").is_err());
    // Padding in the middle.
    assert!(base64_decode("AA==AAAA").is_err());
    // Non-zero trailing padding bits ('AB==' has low 4 bits of 'B'=1 non-zero; 'AAB=' has low 2 bits non-zero).
    assert!(base64_decode("AB==").is_err());
    assert!(base64_decode("AAB=").is_err());

    // Valid armor with UTF-8 BOM + CRLF line endings + armor header comments + no CRC-24.
    let payload = [0xC6u8, 0x0A, 0x06, 0, 0, 0, 0, 27, 0, 0, 0, 0];
    let armored = encode_armor(ARMOR_PUBLIC_KEY, &payload);
    let crlf_bom = format!("\u{FEFF}{}", armored.replace('\n', "\r\n"));
    assert_eq!(decode_maybe_armored(crlf_bom.as_bytes()).unwrap(), payload);
}
