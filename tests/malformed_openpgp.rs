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
use paperkey6::openpgp::{
    ExtractOptions, TAG_PUBLIC_KEY, TAG_SECRET_KEY, TAG_SECRET_SUBKEY, encode_new_format_packet,
    extract_from_tsk, inspect_v6_secret_protection, parse_packets,
};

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
    // Legacy header truncated lengths (1, 2, 4 bytes).
    assert!(parse_packets(&[0x88]).is_err());
    assert!(parse_packets(&[0x89, 0x01]).is_err());
    assert!(parse_packets(&[0x8A, 0x00, 0x01, 0x02]).is_err());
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

    // AEAD (usage 253) truncated headers / bad params_len / bad s2k_len / missing ciphertext.
    assert!(inspect_v6_secret_protection(&[253]).is_err());
    assert!(inspect_v6_secret_protection(&[253, 2, 9, 2]).is_err()); // params_len < 3
    assert!(inspect_v6_secret_protection(&[253, 50, 9, 2, 1, 4]).is_err()); // truncated params
    assert!(inspect_v6_secret_protection(&[253, 4, 9, 2, 10, 4]).is_err()); // s2k_len > params_len
    assert!(inspect_v6_secret_protection(&[253, 4, 9, 2, 1, 4]).is_err()); // zero ciphertext bytes

    // CFB (usage 254/255) truncated headers / bad params_len / bad s2k_len / missing ciphertext.
    assert!(inspect_v6_secret_protection(&[254]).is_err());
    assert!(inspect_v6_secret_protection(&[254, 1, 9]).is_err()); // params_len < 2
    assert!(inspect_v6_secret_protection(&[254, 40, 9, 1, 3]).is_err()); // truncated params
    assert!(inspect_v6_secret_protection(&[254, 3, 9, 5, 3]).is_err()); // s2k_len > params_len
    assert!(inspect_v6_secret_protection(&[254, 3, 9, 1, 3]).is_err()); // zero ciphertext bytes

    // Valid CFB+SHA1 secret tail must parse cleanly.
    let cfb = make_cfb_secret_tail(0x44, 64);
    assert!(inspect_v6_secret_protection(&cfb).is_ok());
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

    // Duplicate CRC-24 lines.
    let c = crc24(&payload);
    let crc_b64 = base64_encode(&[(c >> 16) as u8, (c >> 8) as u8, c as u8]);
    let dup_crc = format!(
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n{b64}\n={crc_b64}\n={crc_b64}\n-----END PGP PUBLIC KEY BLOCK-----\n"
    );
    assert!(decode_armor(dup_crc.as_bytes()).is_err());

    // Unexpected Base64 data after CRC-24 line.
    let after_crc = format!(
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n{b64}\n={crc_b64}\nAAAA\n-----END PGP PUBLIC KEY BLOCK-----\n"
    );
    assert!(decode_armor(after_crc.as_bytes()).is_err());

    // Invalid CRC-24 length (not 3 bytes).
    let short_crc = format!(
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n{b64}\n=AA==\n-----END PGP PUBLIC KEY BLOCK-----\n"
    );
    assert!(decode_armor(short_crc.as_bytes()).is_err());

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
