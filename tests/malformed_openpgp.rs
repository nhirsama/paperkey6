mod common;

use common::{
    make_aead_secret_tail, make_cfb_secret_tail, make_gnu_dummy_secret_tail,
    make_synthetic_keypair, make_v6_pub_body, make_v6_sig_body,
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
fn accept_legacy_definite_header_on_v6_key_packets_and_emit_new_format() {
    let p_pub = make_v6_pub_body(27, &[0x11u8; 32]);
    let s_pub = make_v6_pub_body(25, &[0x22u8; 32]);
    let p_sec = make_aead_secret_tail(0x33, 32);
    let s_sec = make_aead_secret_tail(0x44, 32);

    let mut p_full = p_pub.clone();
    p_full.extend_from_slice(&p_sec);
    let mut s_full = s_pub.clone();
    s_full.extend_from_slice(&s_sec);

    // Legacy definite-length headers: Tag 5 = 0x94 (1B len), Tag 7 = 0x9C (1B len), plus binding sig.
    let bind_sig = make_v6_sig_body(0x18, 32);
    let mut legacy_tsk = Vec::new();
    legacy_tsk.push(0x94);
    legacy_tsk.push(p_full.len() as u8);
    legacy_tsk.extend_from_slice(&p_full);
    legacy_tsk.push(0x9C);
    legacy_tsk.push(s_full.len() as u8);
    legacy_tsk.extend_from_slice(&s_full);
    encode_new_format_packet(2, &bind_sig, &mut legacy_tsk).unwrap();

    let (backup, _) = extract_from_tsk(&legacy_tsk, &ExtractOptions::default()).unwrap();
    assert!(backup.primary_secret.is_some());
    assert_eq!(backup.subkeys.len(), 1);

    // Legacy definite-length pubring: Tag 6 = 0x98 (1B len), Tag 14 = 0xB8 (1B len), plus binding sig.
    let mut legacy_tpk = Vec::new();
    legacy_tpk.push(0x98);
    legacy_tpk.push(p_pub.len() as u8);
    legacy_tpk.extend_from_slice(&p_pub);
    legacy_tpk.push(0xB8);
    legacy_tpk.push(s_pub.len() as u8);
    legacy_tpk.extend_from_slice(&s_pub);
    encode_new_format_packet(2, &bind_sig, &mut legacy_tpk).unwrap();

    let (restored, _) = restore_to_tsk(&legacy_tpk, &backup).unwrap();
    let restored_pkts = parse_packets(&restored).unwrap();
    assert_eq!(restored_pkts.len(), 3);
    assert_eq!(restored_pkts[0].tag, TAG_SECRET_KEY);
    assert!(restored_pkts[0].is_new_format);
    assert_eq!(restored_pkts[1].tag, TAG_SECRET_SUBKEY);
    assert!(restored_pkts[1].is_new_format);
    assert_eq!(restored_pkts[2].tag, 2);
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
fn validate_argon2_and_known_s2k_constraints_per_rfc9580() {
    // Helper to build a v6 AEAD (usage 253, AES-256 + OCB 15B nonce) secret tail with custom s2k_spec.
    let make_aead_with_s2k = |s2k: &[u8]| {
        let params_len = (3 + s2k.len() + 15) as u8;
        let mut out = vec![253, params_len, 9, 2, s2k.len() as u8];
        out.extend_from_slice(s2k);
        out.extend_from_slice(&[0x22u8; 15]); // OCB nonce
        out.extend_from_slice(&[0xAAu8; 32 + 16]); // ciphertext + 16B tag
        out
    };

    // Helper to build a v6 CFB (usage 254, AES-256 16B IV) secret tail with custom s2k_spec.
    let make_cfb_with_s2k = |s2k: &[u8]| {
        let params_len = (2 + s2k.len() + 16) as u8;
        let mut out = vec![254, params_len, 9, s2k.len() as u8];
        out.extend_from_slice(s2k);
        out.extend_from_slice(&[0x33u8; 16]); // AES IV
        out.extend_from_slice(&[0xBBu8; 32 + 20]); // ciphertext + 20B SHA-1
        out
    };

    // Valid Argon2 S2K specifier (20 bytes): [4, salt(16), t=1, p=4, encoded_m=5].
    let valid_argon2 = |t: u8, p: u8, m: u8| {
        let mut s = vec![4u8];
        s.extend_from_slice(&[0x11u8; 16]);
        s.extend_from_slice(&[t, p, m]);
        s
    };

    // 1. Valid boundary cases for Argon2 with AEAD (usage 253).
    assert!(inspect_v6_secret_protection(&make_aead_with_s2k(&valid_argon2(1, 1, 3))).is_ok());
    assert!(inspect_v6_secret_protection(&make_aead_with_s2k(&valid_argon2(3, 4, 5))).is_ok());
    assert!(inspect_v6_secret_protection(&make_aead_with_s2k(&valid_argon2(2, 4, 31))).is_ok());

    // 2. Argon2 with non-AEAD usage 254 MUST be rejected (RFC 9580 §3.7.1.4).
    let err_254 =
        inspect_v6_secret_protection(&make_cfb_with_s2k(&valid_argon2(1, 4, 16))).unwrap_err();
    assert!(
        matches!(err_254, Error::InvalidPacket(ref msg) if msg.contains("Argon2") && msg.contains("254")),
        "unexpected error for usage 254 + Argon2: {err_254}"
    );

    // 3. Truncated (19 B) or oversized (21 B) Argon2 specifier MUST be rejected.
    let mut trunc_argon2 = valid_argon2(1, 4, 16);
    trunc_argon2.pop();
    assert!(inspect_v6_secret_protection(&make_aead_with_s2k(&trunc_argon2)).is_err());

    let mut long_argon2 = valid_argon2(1, 4, 16);
    long_argon2.push(0);
    assert!(inspect_v6_secret_protection(&make_aead_with_s2k(&long_argon2)).is_err());

    // 4. Invalid Argon2 parameters: t == 0, p == 0, encoded_m < 3 + ceil(log2(p)), encoded_m > 31.
    for &(t, p, m) in &[
        (0, 1, 16), // t == 0
        (1, 0, 16), // p == 0
        (1, 1, 2),  // p=1 requires m >= 3
        (1, 2, 3),  // p=2 requires m >= 4
        (1, 3, 4),  // p=3 requires m >= 5
        (1, 4, 4),  // p=4 requires m >= 5
        (1, 5, 5),  // p=5 requires m >= 6
        (1, 4, 32), // m > 31
        (1, 4, 255),
    ] {
        let err =
            inspect_v6_secret_protection(&make_aead_with_s2k(&valid_argon2(t, p, m))).unwrap_err();
        assert!(
            matches!(err, Error::InvalidPacket(ref msg) if msg.contains("Argon2")),
            "expected Argon2 error for (t={t}, p={p}, m={m}), got: {err}"
        );
    }

    // 5. Wrong lengths for Simple (0 -> 2B), Salted (1 -> 10B), and Iterated+Salted (3 -> 11B).
    assert!(inspect_v6_secret_protection(&make_aead_with_s2k(&[0])).is_err());
    assert!(inspect_v6_secret_protection(&make_aead_with_s2k(&[0, 8, 0])).is_err());
    assert!(inspect_v6_secret_protection(&make_aead_with_s2k(&[1, 8, 0, 0])).is_err());
    assert!(inspect_v6_secret_protection(&make_aead_with_s2k(&[3, 8, 0, 0, 0])).is_err());
}

#[test]
fn validate_symmetric_cipher_block_lengths_and_aead_16b_requirement() {
    // Valid Iterated+Salted S2K (11 bytes): [3, SHA256(8), salt(8), count(0x60)].
    let mut s2k3 = vec![3u8, 8];
    s2k3.extend_from_slice(&[0x11u8; 8]);
    s2k3.push(0x60);

    // 1. CFB (usage 254) with 8-byte block ciphers (IDEA=1, 3DES=2, CAST5=3, Blowfish=4):
    //    8-byte IV MUST succeed; 16-byte IV MUST fail.
    for cipher in [1u8, 2, 3, 4] {
        let mut ok_8b = vec![254, (2 + s2k3.len() + 8) as u8, cipher, s2k3.len() as u8];
        ok_8b.extend_from_slice(&s2k3);
        ok_8b.extend_from_slice(&[0x22u8; 8]); // 8-byte IV
        ok_8b.extend_from_slice(&[0xAAu8; 32 + 20]); // ciphertext + SHA-1
        assert!(
            inspect_v6_secret_protection(&ok_8b).is_ok(),
            "CFB with 8-byte cipher {cipher} and 8B IV should succeed"
        );

        let mut bad_16b = vec![254, (2 + s2k3.len() + 16) as u8, cipher, s2k3.len() as u8];
        bad_16b.extend_from_slice(&s2k3);
        bad_16b.extend_from_slice(&[0x22u8; 16]); // wrong 16-byte IV for 8-byte cipher!
        bad_16b.extend_from_slice(&[0xAAu8; 32 + 20]);
        assert!(
            inspect_v6_secret_protection(&bad_16b).is_err(),
            "CFB with 8-byte cipher {cipher} and 16B IV must fail"
        );
    }

    // 2. AEAD (usage 253) with EAX(1)/OCB(2)/GCM(3) MUST reject 8-byte ciphers (1..=4),
    //    Plaintext (0), and reserved IDs (5, 6).
    for (aead_alg, nonce_len) in [(1u8, 16usize), (2, 15), (3, 12)] {
        for bad_cipher in [0u8, 1, 2, 3, 4, 5, 6] {
            let mut pkt = vec![
                253,
                (3 + s2k3.len() + nonce_len) as u8,
                bad_cipher,
                aead_alg,
                s2k3.len() as u8,
            ];
            pkt.extend_from_slice(&s2k3);
            pkt.extend_from_slice(&vec![0x22u8; nonce_len]);
            pkt.extend_from_slice(&[0xAAu8; 32 + 16]);
            assert!(
                inspect_v6_secret_protection(&pkt).is_err(),
                "AEAD alg {aead_alg} with cipher {bad_cipher} must fail"
            );
        }
    }

    // 3. CFB (usage 254) MUST reject Plaintext (0) and reserved IDs (5, 6).
    for bad_cipher in [0u8, 5, 6] {
        let mut pkt = vec![
            254,
            (2 + s2k3.len() + 16) as u8,
            bad_cipher,
            s2k3.len() as u8,
        ];
        pkt.extend_from_slice(&s2k3);
        pkt.extend_from_slice(&[0x22u8; 16]);
        pkt.extend_from_slice(&[0xAAu8; 32 + 20]);
        assert!(inspect_v6_secret_protection(&pkt).is_err());
    }
}

#[test]
fn certificate_packet_criticality_marker_trust_and_non_critical_tags() {
    let (valid_tsk, valid_tpk) = make_synthetic_keypair();

    // 1. Marker (10, even before primary key!), Trust (12), Padding (21), and unknown non-critical
    //    packets (40, 63) MUST be accepted on extract & restore, and stripped from restored output.
    let mut decorated_tsk = Vec::new();
    encode_new_format_packet(10, b"PGP", &mut decorated_tsk).unwrap(); // leading Marker
    decorated_tsk.extend_from_slice(&valid_tsk);
    encode_new_format_packet(12, &[0x01, 0x02], &mut decorated_tsk).unwrap(); // Trust
    encode_new_format_packet(21, &[0x00; 8], &mut decorated_tsk).unwrap(); // Padding
    encode_new_format_packet(40, b"non-critical-40", &mut decorated_tsk).unwrap();
    encode_new_format_packet(63, b"non-critical-63", &mut decorated_tsk).unwrap();

    let (backup, _) = extract_from_tsk(&decorated_tsk, &ExtractOptions::default()).unwrap();

    let mut decorated_tpk = Vec::new();
    encode_new_format_packet(10, b"PGP", &mut decorated_tpk).unwrap();
    decorated_tpk.extend_from_slice(&valid_tpk);
    encode_new_format_packet(12, &[0x01, 0x02], &mut decorated_tpk).unwrap();
    encode_new_format_packet(21, &[0x00; 8], &mut decorated_tpk).unwrap();
    encode_new_format_packet(40, b"non-critical-40", &mut decorated_tpk).unwrap();
    encode_new_format_packet(63, b"non-critical-63", &mut decorated_tpk).unwrap();

    let (restored, _) = restore_to_tsk(&decorated_tpk, &backup).unwrap();
    // Marker, Trust, Padding, and unknown non-critical tags must NOT leak into restored output.
    assert_eq!(restored.as_slice(), valid_tsk.as_slice());

    // 2. Unknown critical packet tags (e.g. 22, 39) MUST be rejected on extract & restore.
    for unknown_critical in [22u8, 39] {
        let mut bad_tsk = valid_tsk.clone();
        encode_new_format_packet(unknown_critical, b"critical", &mut bad_tsk).unwrap();
        assert!(matches!(
            extract_from_tsk(&bad_tsk, &ExtractOptions::default()),
            Err(Error::InvalidPacket(_))
        ));

        let mut bad_tpk = valid_tpk.clone();
        encode_new_format_packet(unknown_critical, b"critical", &mut bad_tpk).unwrap();
        assert!(matches!(
            restore_to_tsk(&bad_tpk, &backup),
            Err(Error::InvalidPacket(_))
        ));
    }

    // 3. Malformed Marker packet (tag 10 body != "PGP") MUST be rejected on extract & restore.
    for bad_marker in [&b""[..], &b"BAD"[..], &b"PGP!"[..]] {
        let mut bad_tsk = Vec::new();
        encode_new_format_packet(10, bad_marker, &mut bad_tsk).unwrap();
        bad_tsk.extend_from_slice(&valid_tsk);
        assert!(matches!(
            extract_from_tsk(&bad_tsk, &ExtractOptions::default()),
            Err(Error::InvalidPacket(ref msg)) if msg.contains("Marker")
        ));

        let mut bad_tpk = valid_tpk.clone();
        encode_new_format_packet(10, bad_marker, &mut bad_tpk).unwrap();
        assert!(matches!(
            restore_to_tsk(&bad_tpk, &backup),
            Err(Error::InvalidPacket(ref msg)) if msg.contains("Marker")
        ));
    }
}

#[test]
fn enforce_certificate_packet_sequence_and_signature_types() {
    let p_pub = make_v6_pub_body(35, &[0x11u8; 64]);
    let s1_pub = make_v6_pub_body(36, &[0x22u8; 64]);
    let s2_pub = make_v6_pub_body(36, &[0x33u8; 64]);
    let p_sec = make_aead_secret_tail(0x41, 64);
    let s1_sec = make_aead_secret_tail(0x42, 64);

    let mut p_full = p_pub.clone();
    p_full.extend_from_slice(&p_sec);
    let mut s1_full = s1_pub.clone();
    s1_full.extend_from_slice(&s1_sec);

    let direct_sig = make_v6_sig_body(0x1F, 32);
    let key_rev_sig = make_v6_sig_body(0x20, 32);
    let uid_sig = make_v6_sig_body(0x13, 32);
    let uid_rev_sig = make_v6_sig_body(0x30, 32);
    let sub_bind_sig = make_v6_sig_body(0x18, 32);
    let sub_rev_sig = make_v6_sig_body(0x28, 32);

    // 1. Complete valid RFC 9580 sequence (direct-key, key rev, UID + cert + cert rev, subkey + binding + rev).
    let mut valid_tsk = Vec::new();
    encode_new_format_packet(TAG_SECRET_KEY, &p_full, &mut valid_tsk).unwrap();
    encode_new_format_packet(2, &direct_sig, &mut valid_tsk).unwrap();
    encode_new_format_packet(2, &key_rev_sig, &mut valid_tsk).unwrap();
    encode_new_format_packet(13, b"Alice <a@example.org>", &mut valid_tsk).unwrap();
    encode_new_format_packet(2, &uid_sig, &mut valid_tsk).unwrap();
    encode_new_format_packet(2, &uid_rev_sig, &mut valid_tsk).unwrap();
    encode_new_format_packet(TAG_SECRET_SUBKEY, &s1_full, &mut valid_tsk).unwrap();
    encode_new_format_packet(2, &sub_bind_sig, &mut valid_tsk).unwrap();
    encode_new_format_packet(2, &sub_rev_sig, &mut valid_tsk).unwrap();

    let (backup, _) = extract_from_tsk(&valid_tsk, &ExtractOptions::default()).unwrap();

    // 2. Subkey missing required binding signature (0x18) at EOF -> rejected on extract & restore.
    let mut no_bind_tsk = Vec::new();
    encode_new_format_packet(TAG_SECRET_KEY, &p_full, &mut no_bind_tsk).unwrap();
    encode_new_format_packet(TAG_SECRET_SUBKEY, &s1_full, &mut no_bind_tsk).unwrap();
    assert!(matches!(
        extract_from_tsk(&no_bind_tsk, &ExtractOptions::default()),
        Err(Error::InvalidPacket(ref msg)) if msg.contains("binding signature")
    ));

    let mut no_bind_tpk = Vec::new();
    encode_new_format_packet(TAG_PUBLIC_KEY, &p_pub, &mut no_bind_tpk).unwrap();
    encode_new_format_packet(TAG_PUBLIC_SUBKEY, &s1_pub, &mut no_bind_tpk).unwrap();
    assert!(matches!(
        restore_to_tsk(&no_bind_tpk, &backup),
        Err(Error::InvalidPacket(ref msg)) if msg.contains("binding signature")
    ));

    // 3. Subkey followed only by subkey revocation (0x28) without 0x18 binding -> rejected.
    let mut rev_only_tpk = no_bind_tpk.clone();
    encode_new_format_packet(2, &sub_rev_sig, &mut rev_only_tpk).unwrap();
    assert!(matches!(
        restore_to_tsk(&rev_only_tpk, &backup),
        Err(Error::InvalidPacket(ref msg)) if msg.contains("binding signature")
    ));

    // 4. First subkey missing binding sig before second subkey -> rejected.
    let mut gap_tpk = no_bind_tpk.clone();
    encode_new_format_packet(TAG_PUBLIC_SUBKEY, &s2_pub, &mut gap_tpk).unwrap();
    encode_new_format_packet(2, &sub_bind_sig, &mut gap_tpk).unwrap();
    assert!(matches!(
        restore_to_tsk(&gap_tpk, &backup),
        Err(Error::InvalidPacket(ref msg)) if msg.contains("binding signature")
    ));

    // 5. User ID appearing AFTER a subkey -> rejected on both extract and restore.
    let mut uid_after_sub_tpk = Vec::new();
    encode_new_format_packet(TAG_PUBLIC_KEY, &p_pub, &mut uid_after_sub_tpk).unwrap();
    encode_new_format_packet(TAG_PUBLIC_SUBKEY, &s1_pub, &mut uid_after_sub_tpk).unwrap();
    encode_new_format_packet(2, &sub_bind_sig, &mut uid_after_sub_tpk).unwrap();
    encode_new_format_packet(13, b"Late UID", &mut uid_after_sub_tpk).unwrap();
    assert!(matches!(
        restore_to_tsk(&uid_after_sub_tpk, &backup),
        Err(Error::InvalidPacket(ref msg)) if msg.contains("cannot appear after a subkey")
    ));

    // 6. Wrong signature type for position (e.g. 0x18 after primary, 0x1F after UID, 0x13 after subkey).
    let mut bad_pri_sig = Vec::new();
    encode_new_format_packet(TAG_PUBLIC_KEY, &p_pub, &mut bad_pri_sig).unwrap();
    encode_new_format_packet(2, &sub_bind_sig, &mut bad_pri_sig).unwrap();
    assert!(restore_to_tsk(&bad_pri_sig, &backup).is_err());

    let mut bad_uid_sig = Vec::new();
    encode_new_format_packet(TAG_PUBLIC_KEY, &p_pub, &mut bad_uid_sig).unwrap();
    encode_new_format_packet(13, b"Alice", &mut bad_uid_sig).unwrap();
    encode_new_format_packet(2, &direct_sig, &mut bad_uid_sig).unwrap();
    assert!(restore_to_tsk(&bad_uid_sig, &backup).is_err());

    let mut bad_sub_sig = Vec::new();
    encode_new_format_packet(TAG_PUBLIC_KEY, &p_pub, &mut bad_sub_sig).unwrap();
    encode_new_format_packet(TAG_PUBLIC_SUBKEY, &s1_pub, &mut bad_sub_sig).unwrap();
    encode_new_format_packet(2, &uid_sig, &mut bad_sub_sig).unwrap();
    assert!(restore_to_tsk(&bad_sub_sig, &backup).is_err());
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
    let bind_sig = make_v6_sig_body(0x18, 32);
    let mut dup_tsk = Vec::new();
    encode_new_format_packet(TAG_SECRET_KEY, &p_full, &mut dup_tsk).unwrap();
    encode_new_format_packet(TAG_SECRET_SUBKEY, &sub_full, &mut dup_tsk).unwrap();
    encode_new_format_packet(2, &bind_sig, &mut dup_tsk).unwrap();
    encode_new_format_packet(TAG_SECRET_SUBKEY, &sub_full, &mut dup_tsk).unwrap();
    encode_new_format_packet(2, &bind_sig, &mut dup_tsk).unwrap();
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
    let bind_sig = make_v6_sig_body(0x18, 32);
    let mut tsk = Vec::new();
    encode_new_format_packet(TAG_SECRET_KEY, &p_dummy, &mut tsk).unwrap();
    encode_new_format_packet(TAG_SECRET_SUBKEY, &s1_dummy, &mut tsk).unwrap();
    encode_new_format_packet(2, &bind_sig, &mut tsk).unwrap();
    encode_new_format_packet(TAG_SECRET_SUBKEY, &s2_real, &mut tsk).unwrap();
    encode_new_format_packet(2, &bind_sig, &mut tsk).unwrap();

    let (backup, report) = extract_from_tsk(&tsk, &ExtractOptions::default()).unwrap();
    assert!(backup.primary_secret.is_none());
    assert_eq!(backup.subkeys.len(), 1);
    assert_eq!(report.warnings.len(), 2);

    // If ALL keys are GNU dummy stubs, extraction must fail with NoSecretKeys.
    let mut all_dummy = Vec::new();
    encode_new_format_packet(TAG_SECRET_KEY, &p_dummy, &mut all_dummy).unwrap();
    encode_new_format_packet(TAG_SECRET_SUBKEY, &s1_dummy, &mut all_dummy).unwrap();
    encode_new_format_packet(2, &bind_sig, &mut all_dummy).unwrap();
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
