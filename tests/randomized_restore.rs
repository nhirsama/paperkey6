mod common;

use std::fs;

use common::{
    TempDir, make_aead_secret_tail, make_cfb_secret_tail, make_v6_pub_body, run_paperkey6, run_sq,
    sq_available,
};
use paperkey6::armor::decode_maybe_armored;
use paperkey6::crc24::crc24;
use paperkey6::error::Error;
use paperkey6::format::{Backup, BackupFormat, decode_auto, decode_base16_to_raw};
use paperkey6::openpgp::{
    ExtractOptions, TAG_PUBLIC_KEY, TAG_PUBLIC_SUBKEY, TAG_SECRET_KEY, TAG_SECRET_SUBKEY,
    encode_new_format_packet, extract_from_tsk, restore_to_tsk,
};

const DEFAULT_SEED: u64 = 0x504B_3601_2026_1212;

const TRANSPARENT_CHARS: &[char] = &[
    ' ', '\t', '\u{00A0}', // NBSP
    '\u{3000}', // ideographic full-width space
    '\u{200B}', // ZWSP
    '\u{200C}', // ZWNJ
    '\u{200D}', // ZWJ
    '\u{2060}', // word joiner
    '\u{00AD}', // soft hyphen
    '\u{FEFF}', // BOM / ZWNBSP
];

/// Deterministic SplitMix64 PRNG so randomized tests are 100% reproducible across platforms
/// without adding any external dependency.
#[derive(Clone)]
struct Rng {
    state: u64,
}

impl Rng {
    fn from_env_or_default(salt: u64) -> (Self, u64) {
        let base_seed = std::env::var("PAPERKEY6_TEST_SEED")
            .ok()
            .and_then(|s| {
                let s = s.trim();
                if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                    u64::from_str_radix(hex, 16).ok()
                } else {
                    s.parse::<u64>().ok()
                }
            })
            .unwrap_or(DEFAULT_SEED);
        (
            Self {
                state: base_seed ^ salt,
            },
            base_seed,
        )
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        assert!(upper > 0);
        (self.next_u64() as usize) % upper
    }

    fn gen_bool(&mut self, numerator: usize, denominator: usize) -> bool {
        self.gen_range(denominator) < numerator
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.gen_range(items.len())]
    }

    fn line_ending(&mut self) -> &'static str {
        if self.gen_bool(1, 2) { "\n" } else { "\r\n" }
    }

    fn random_transparent_noise(&mut self, max_len: usize) -> String {
        let n = self.gen_range(max_len + 1);
        let mut s = String::new();
        for _ in 0..n {
            s.push(*self.pick(TRANSPARENT_CHARS));
        }
        s
    }

    /// Render raw hex digits with randomized casing and randomly injected transparent characters.
    fn mess_up_hex(&mut self, hex_digits: &str) -> String {
        let mut out = self.random_transparent_noise(2);
        for ch in hex_digits.chars() {
            let c = if self.gen_bool(1, 2) {
                ch.to_ascii_lowercase()
            } else {
                ch.to_ascii_uppercase()
            };
            out.push(c);
            if self.gen_bool(1, 3) {
                out.push_str(&self.random_transparent_noise(2));
            }
        }
        out.push_str(&self.random_transparent_noise(2));
        out
    }

    fn push_random_comments_and_blanks(&mut self, lines: &mut Vec<String>, max_lines: usize) {
        let count = self.gen_range(max_lines + 1);
        for i in 0..count {
            if self.gen_bool(1, 2) {
                lines.push(self.random_transparent_noise(3));
            } else {
                let prefix = self.random_transparent_noise(2);
                lines.push(format!("{prefix}# random note {i}: 01: DE AD BE EF"));
            }
        }
    }
}

/// Build a random valid v6 `(tsk, tpk, allow_unencrypted)` triple.
/// Occasionally includes a large >8383-byte PQC-like public key (5-octet packet header) and
/// extra public-only subkeys in `tpk` to simulate later certificate updates.
fn random_v6_keypair(rng: &mut Rng) -> (Vec<u8>, Vec<u8>, bool) {
    let has_primary_secret = rng.gen_bool(4, 5);
    let subkey_count = if has_primary_secret {
        rng.gen_range(5) // 0..=4 subkeys
    } else {
        1 + rng.gen_range(4) // offline primary -> at least 1 subkey
    };
    let use_unencrypted = rng.gen_bool(1, 5);

    let p_pub_len = if rng.gen_bool(1, 6) {
        8400 + rng.gen_range(200) // forces 5-octet OpenPGP packet length
    } else {
        32 + rng.gen_range(256)
    };
    let mut p_pub_mat = vec![0u8; p_pub_len];
    rng.fill_bytes(&mut p_pub_mat);
    let p_pub = make_v6_pub_body(35, &p_pub_mat);

    let mut tsk = Vec::new();
    let mut tpk = Vec::new();

    if has_primary_secret {
        let p_sec = random_secret_tail(rng, use_unencrypted);
        let mut full = p_pub.clone();
        full.extend_from_slice(&p_sec);
        encode_new_format_packet(TAG_SECRET_KEY, &full, &mut tsk).unwrap();
    } else {
        encode_new_format_packet(TAG_PUBLIC_KEY, &p_pub, &mut tsk).unwrap();
    }
    encode_new_format_packet(TAG_PUBLIC_KEY, &p_pub, &mut tpk).unwrap();

    // Random User ID + v6 certification & subkey binding signature packets.
    let mut uid_sig = vec![0u8; 64 + rng.gen_range(256)];
    rng.fill_bytes(&mut uid_sig);
    uid_sig[0] = 6;
    uid_sig[1] = 0x13;
    let mut sub_sig = vec![0u8; 64 + rng.gen_range(256)];
    rng.fill_bytes(&mut sub_sig);
    sub_sig[0] = 6;
    sub_sig[1] = 0x18;

    encode_new_format_packet(13, b"Random User <rand@example.org>", &mut tsk).unwrap();
    encode_new_format_packet(2, &uid_sig, &mut tsk).unwrap();
    encode_new_format_packet(13, b"Random User <rand@example.org>", &mut tpk).unwrap();
    encode_new_format_packet(2, &uid_sig, &mut tpk).unwrap();

    for _ in 0..subkey_count {
        let mut s_pub_mat = vec![0u8; 32 + rng.gen_range(256)];
        rng.fill_bytes(&mut s_pub_mat);
        let s_pub = make_v6_pub_body(36, &s_pub_mat);
        let s_sec = random_secret_tail(rng, use_unencrypted);

        let mut s_full = s_pub.clone();
        s_full.extend_from_slice(&s_sec);
        encode_new_format_packet(TAG_SECRET_SUBKEY, &s_full, &mut tsk).unwrap();
        encode_new_format_packet(2, &sub_sig, &mut tsk).unwrap();

        encode_new_format_packet(TAG_PUBLIC_SUBKEY, &s_pub, &mut tpk).unwrap();
        encode_new_format_packet(2, &sub_sig, &mut tpk).unwrap();
    }

    (tsk, tpk, use_unencrypted)
}

fn random_secret_tail(rng: &mut Rng, unencrypted: bool) -> Vec<u8> {
    let cipher_len = 32 + rng.gen_range(128);
    let fill = (rng.next_u64() & 0xFF) as u8;
    if unencrypted {
        let mut s = vec![0u8; 1 + cipher_len];
        rng.fill_bytes(&mut s[1..]);
        s
    } else if rng.gen_bool(3, 4) {
        make_aead_secret_tail(fill, cipher_len)
    } else {
        make_cfb_secret_tail(fill, cipher_len)
    }
}

fn join_with_random_endings(rng: &mut Rng, lines: &[String]) -> String {
    let mut out = if rng.gen_bool(1, 2) {
        String::from("\u{FEFF}")
    } else {
        String::new()
    };
    for line in lines {
        out.push_str(line);
        out.push_str(rng.line_ending());
    }
    out
}

fn flip_one_hex_char(rng: &mut Rng, s: &str) -> String {
    let hex_positions: Vec<usize> = s
        .char_indices()
        .filter(|(_, c)| c.is_ascii_hexdigit())
        .map(|(i, _)| i)
        .collect();
    assert!(!hex_positions.is_empty());
    let byte_idx = *rng.pick(&hex_positions);
    let orig = s[byte_idx..].chars().next().unwrap();
    let replacement = if orig.eq_ignore_ascii_case(&'F') {
        '0'
    } else if orig.eq_ignore_ascii_case(&'9') {
        'A'
    } else {
        ((orig as u8) + 1) as char
    };
    let mut mutated = s.to_string();
    mutated.replace_range(byte_idx..byte_idx + 1, &replacement.to_string());
    mutated
}

// ---------------------------------------------------------------------------
// Reproducible randomized tests across all 3 base16 input modes
// ---------------------------------------------------------------------------

#[test]
fn randomized_mode2_unnumbered_restore_and_physical_line_error_localization() {
    let (mut rng, seed) = Rng::from_env_or_default(0xA202);

    for trial in 0..100usize {
        let (tsk, tpk, allow_unencrypted) = random_v6_keypair(&mut rng);
        let opts = ExtractOptions {
            allow_unencrypted,
            ..Default::default()
        };
        let (backup, _) = extract_from_tsk(&tsk, &opts).unwrap();
        let raw = backup.encode_raw().unwrap();

        // Partition raw into random chunk widths (1..=32 bytes) and emit Mode 2 lines with
        // random comments, blank lines, transparent noise, mixed case, and mixed CRLF/LF.
        let mut lines: Vec<String> = Vec::new();
        let mut data_line_indices: Vec<usize> = Vec::new();
        rng.push_random_comments_and_blanks(&mut lines, 4);

        let mut pos = 0usize;
        while pos < raw.len() {
            let width = (1 + rng.gen_range(32)).min(raw.len() - pos);
            let chunk = &raw[pos..pos + width];
            pos += width;

            let mut hex_with_crc: String = chunk.iter().map(|b| format!("{b:02X}")).collect();
            let c = crc24(chunk);
            hex_with_crc.push_str(&format!("{c:06X}"));

            data_line_indices.push(lines.len());
            lines.push(rng.mess_up_hex(&hex_with_crc));

            if rng.gen_bool(1, 3) {
                rng.push_random_comments_and_blanks(&mut lines, 2);
            }
        }
        rng.push_random_comments_and_blanks(&mut lines, 2);

        let messy_text = join_with_random_endings(&mut rng, &lines);
        let (decoded, fmt) = decode_auto(messy_text.as_bytes()).unwrap_or_else(|e| {
            panic!("seed=0x{seed:016X} trial={trial}: Mode 2 decode failed: {e}")
        });
        assert_eq!(fmt, BackupFormat::Base16);
        let (restored, _) = restore_to_tsk(&tpk, &decoded).unwrap();
        assert_eq!(
            restored.as_slice(),
            tsk.as_slice(),
            "seed=0x{seed:016X} trial={trial}: restored TSK mismatch"
        );

        // Now inject a single randomized typo into a random data line and verify the error
        // pinpoints the EXACT 1-based physical input line number.
        if data_line_indices.len() >= 2 {
            let target_line_idx = *rng.pick(&data_line_indices);
            let expected_phys_line = target_line_idx + 1;
            let mut tampered_lines = lines.clone();
            match rng.gen_range(3) {
                0 => {
                    // Flip 1 hex digit (in data or CRC-24).
                    tampered_lines[target_line_idx] =
                        flip_one_hex_char(&mut rng, &tampered_lines[target_line_idx]);
                }
                1 => {
                    // Drop 1 hex digit (odd length).
                    let line = &tampered_lines[target_line_idx];
                    let pos_hex = line
                        .char_indices()
                        .find(|(_, c)| c.is_ascii_hexdigit())
                        .unwrap()
                        .0;
                    let mut s = line.clone();
                    s.remove(pos_hex);
                    tampered_lines[target_line_idx] = s;
                }
                _ => {
                    // Insert an invalid character (ASCII or non-ASCII).
                    let bad_ch = *rng.pick(&['G', 'Z', '!', '中', '：']);
                    tampered_lines[target_line_idx].push(bad_ch);
                }
            }

            let tampered_text = join_with_random_endings(&mut rng, &tampered_lines);
            let err = decode_base16_to_raw(&tampered_text).unwrap_err();
            assert!(
                matches!(err, Error::Base16LineError { line_number, .. } if line_number == expected_phys_line),
                "seed=0x{seed:016X} trial={trial}: expected physical line {expected_phys_line}, got: {err}"
            );
        }
    }
}

#[test]
fn randomized_mode1_numbered_wrapped_restore_and_labeled_error() {
    let (mut rng, seed) = Rng::from_env_or_default(0xB101);

    for trial in 0..80usize {
        let (tsk, tpk, allow_unencrypted) = random_v6_keypair(&mut rng);
        let opts = ExtractOptions {
            allow_unencrypted,
            ..Default::default()
        };
        let (backup, _) = extract_from_tsk(&tsk, &opts).unwrap();
        let canonical_b16 = backup.encode_base16(None).unwrap();

        // Transform canonical numbered base16 into messy wrapped OCR/copy-paste text:
        // random transparent chars around seq/colon/hex, random wrapping into 1..=3 physical lines,
        // mixed case, extra comments/blank lines, mixed CRLF/LF.
        let mut lines: Vec<String> = Vec::new();
        let mut numbered_records: Vec<(usize, String)> = Vec::new();
        for line in canonical_b16.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let (seq_s, rest) = trimmed.split_once(':').unwrap();
            let seq: usize = seq_s.trim().parse().unwrap();
            let hex_only: String = rest.chars().filter(|c| !c.is_whitespace()).collect();
            numbered_records.push((seq, hex_only));
        }

        rng.push_random_comments_and_blanks(&mut lines, 3);
        let mut record_first_phys_idx: Vec<(usize, usize)> = Vec::new();
        for (seq, hex_only) in &numbered_records {
            record_first_phys_idx.push((*seq, lines.len()));
            let parts = 1 + rng.gen_range(3); // split into 1..=3 physical lines
            let pre_seq = rng.random_transparent_noise(2);
            let pre_colon = rng.random_transparent_noise(1);
            if parts == 1 || hex_only.len() < 6 {
                lines.push(format!(
                    "{pre_seq}{seq}{pre_colon}:{}",
                    rng.mess_up_hex(hex_only)
                ));
            } else {
                let mut pos = 0usize;
                for p in 0..parts {
                    let remaining_parts = parts - p;
                    let take = if remaining_parts == 1 {
                        hex_only.len() - pos
                    } else {
                        let max_take = (hex_only.len() - pos).saturating_sub(remaining_parts - 1);
                        if max_take <= 1 {
                            1
                        } else {
                            1 + rng.gen_range(max_take)
                        }
                    };
                    let slice = &hex_only[pos..pos + take];
                    pos += take;
                    if p == 0 {
                        lines.push(format!(
                            "{pre_seq}{seq}{pre_colon}:{}",
                            rng.mess_up_hex(slice)
                        ));
                    } else {
                        lines.push(rng.mess_up_hex(slice));
                    }
                    if pos >= hex_only.len() {
                        break;
                    }
                }
            }
            if rng.gen_bool(1, 3) {
                rng.push_random_comments_and_blanks(&mut lines, 2);
            }
        }

        let messy_text = join_with_random_endings(&mut rng, &lines);
        let (decoded, fmt) = decode_auto(messy_text.as_bytes()).unwrap_or_else(|e| {
            panic!("seed=0x{seed:016X} trial={trial}: Mode 1 decode failed: {e}")
        });
        assert_eq!(fmt, BackupFormat::Base16);
        let (restored, _) = restore_to_tsk(&tpk, &decoded).unwrap();
        assert_eq!(
            restored.as_slice(),
            tsk.as_slice(),
            "seed=0x{seed:016X} trial={trial}: Mode 1 restored TSK mismatch"
        );

        // Tamper one hex char inside a random numbered record -> error must report its LABELED seq.
        let (target_seq, first_idx) = *rng.pick(&record_first_phys_idx);
        let mut tampered_lines = lines.clone();
        let (prefix, body) = tampered_lines[first_idx].split_once(':').unwrap();
        tampered_lines[first_idx] = format!("{prefix}:{}", flip_one_hex_char(&mut rng, body));
        let tampered_text = join_with_random_endings(&mut rng, &tampered_lines);
        let err = decode_base16_to_raw(&tampered_text).unwrap_err();
        assert!(
            matches!(err, Error::Base16LineError { line_number, .. } if line_number == target_seq),
            "seed=0x{seed:016X} trial={trial}: expected labeled line {target_seq}, got: {err}"
        );
    }
}

#[test]
fn randomized_mode3_pure_hex_arbitrary_wraps_and_sha256_integrity() {
    let (mut rng, seed) = Rng::from_env_or_default(0xC303);

    for trial in 0..80usize {
        let (tsk, tpk, allow_unencrypted) = random_v6_keypair(&mut rng);
        let opts = ExtractOptions {
            allow_unencrypted,
            ..Default::default()
        };
        let (backup, _) = extract_from_tsk(&tsk, &opts).unwrap();
        let raw = backup.encode_raw().unwrap();
        let full_hex: String = raw.iter().map(|b| format!("{b:02X}")).collect();

        // Slice pure hex at completely arbitrary widths (1..=45 chars, splitting byte pairs freely).
        let mut lines: Vec<String> = Vec::new();
        rng.push_random_comments_and_blanks(&mut lines, 3);
        let mut pos = 0usize;
        while pos < full_hex.len() {
            let take = (1 + rng.gen_range(45)).min(full_hex.len() - pos);
            lines.push(rng.mess_up_hex(&full_hex[pos..pos + take]));
            pos += take;
            if rng.gen_bool(1, 4) {
                rng.push_random_comments_and_blanks(&mut lines, 2);
            }
        }

        let messy_text = join_with_random_endings(&mut rng, &lines);
        let (decoded, fmt) = decode_auto(messy_text.as_bytes()).unwrap_or_else(|e| {
            panic!("seed=0x{seed:016X} trial={trial}: Mode 3 decode failed: {e}")
        });
        assert_eq!(fmt, BackupFormat::Base16);
        let (restored, _) = restore_to_tsk(&tpk, &decoded).unwrap();
        assert_eq!(
            restored.as_slice(),
            tsk.as_slice(),
            "seed=0x{seed:016X} trial={trial}: Mode 3 restored TSK mismatch"
        );

        // Flip 1 hex char in the raw stream -> must fail via ChecksumMismatch or InvalidFormat (if magic hit).
        let tampered_hex = flip_one_hex_char(&mut rng, &full_hex);
        let raw_bad = decode_base16_to_raw(&tampered_hex).unwrap();
        let err = Backup::decode_raw(&raw_bad).unwrap_err();
        assert!(
            matches!(
                err,
                Error::ChecksumMismatch { .. } | Error::InvalidFormat(_)
            ),
            "seed=0x{seed:016X} trial={trial}: unexpected Mode 3 tamper error: {err}"
        );
    }
}

#[test]
fn randomized_real_sq_pqc_messy_transcriptions() {
    if !sq_available() {
        return;
    }

    let (mut rng, seed) = Rng::from_env_or_default(0xD404);
    let tmp = TempDir::new("rand-sq-pqc");
    let pw_file = tmp.path().join("pw.txt");
    let priv_file = tmp.path().join("priv.asc");
    let rev_file = tmp.path().join("rev.asc");
    let pub_file = tmp.path().join("pub.asc");
    fs::write(&pw_file, "reproducible-pqc-passphrase").unwrap();

    run_sq(&[
        "--home",
        "none",
        "--batch",
        "key",
        "generate",
        "--own-key",
        "--name",
        "Randomized PQC",
        "--email",
        "rand-pqc@example.org",
        "--profile",
        "rfc9580",
        "--cipher-suite",
        "mldsa65-ed25519",
        "--new-password-file",
        pw_file.to_str().unwrap(),
        "--output",
        priv_file.to_str().unwrap(),
        "--rev-cert",
        rev_file.to_str().unwrap(),
    ]);

    let pub_home = tmp.path().join("pub-home");
    fs::create_dir_all(&pub_home).unwrap();
    run_sq(&[
        "--home",
        pub_home.to_str().unwrap(),
        "--batch",
        "cert",
        "import",
        priv_file.to_str().unwrap(),
    ]);
    run_sq(&[
        "--home",
        pub_home.to_str().unwrap(),
        "--batch",
        "cert",
        "export",
        "--all",
        "--output",
        pub_file.to_str().unwrap(),
    ]);

    let orig_bin = decode_maybe_armored(&fs::read(&priv_file).unwrap()).unwrap();
    let raw_out = run_paperkey6(&["extract", "-f", "raw", priv_file.to_str().unwrap()], None);
    assert!(raw_out.status.success());
    let raw = raw_out.stdout;

    // Run 15 randomized messy transcriptions across Mode 1, Mode 2, and Mode 3 through the CLI.
    let mut last_restored = tmp.path().join("restored.asc");
    for trial in 0..15usize {
        let mode = trial % 3;
        let messy_input = match mode {
            0 => {
                // Mode 2: unnumbered + per-line CRC-24 + random chunk sizes & transparent noise.
                let mut lines = Vec::new();
                rng.push_random_comments_and_blanks(&mut lines, 3);
                let mut pos = 0;
                while pos < raw.len() {
                    let w = (1 + rng.gen_range(24)).min(raw.len() - pos);
                    let chunk = &raw[pos..pos + w];
                    pos += w;
                    let mut hex: String = chunk.iter().map(|b| format!("{b:02X}")).collect();
                    hex.push_str(&format!("{:06X}", crc24(chunk)));
                    lines.push(rng.mess_up_hex(&hex));
                }
                join_with_random_endings(&mut rng, &lines)
            }
            1 => {
                // Mode 1: numbered + randomly wrapped continuation lines.
                let b16_out = run_paperkey6(&["extract", priv_file.to_str().unwrap()], None);
                assert!(b16_out.status.success());
                let b16_str = String::from_utf8(b16_out.stdout).unwrap();
                let mut lines = Vec::new();
                for line in b16_str.lines() {
                    let trimmed = line.trim();
                    if !trimmed.starts_with('#')
                        && let Some((seq_s, rest)) = trimmed.split_once(':')
                    {
                        let hex_only: String =
                            rest.chars().filter(|c| !c.is_whitespace()).collect();
                        if hex_only.len() >= 10 && rng.gen_bool(1, 2) {
                            let split = 2 + rng.gen_range(hex_only.len() - 4);
                            lines.push(format!(
                                "{}: {}",
                                seq_s.trim(),
                                rng.mess_up_hex(&hex_only[..split])
                            ));
                            lines.push(rng.mess_up_hex(&hex_only[split..]));
                        } else {
                            lines.push(format!("{}: {}", seq_s.trim(), rng.mess_up_hex(&hex_only)));
                        }
                    } else {
                        lines.push(line.to_string());
                    }
                }
                join_with_random_endings(&mut rng, &lines)
            }
            _ => {
                // Mode 3: pure hex with arbitrary jagged line breaks.
                let full_hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
                let mut lines = Vec::new();
                rng.push_random_comments_and_blanks(&mut lines, 2);
                let mut pos = 0;
                while pos < full_hex.len() {
                    let w = (1 + rng.gen_range(37)).min(full_hex.len() - pos);
                    lines.push(rng.mess_up_hex(&full_hex[pos..pos + w]));
                    pos += w;
                }
                join_with_random_endings(&mut rng, &lines)
            }
        };

        last_restored = tmp.path().join(format!("restored-{trial}.asc"));
        let res = run_paperkey6(
            &[
                "restore",
                "--pubring",
                pub_file.to_str().unwrap(),
                "-o",
                last_restored.to_str().unwrap(),
            ],
            Some(messy_input.as_bytes()),
        );
        assert!(
            res.status.success(),
            "seed=0x{seed:016X} trial={trial} (mode={mode}) CLI restore failed: {}",
            String::from_utf8_lossy(&res.stderr)
        );
        let restored_bin = decode_maybe_armored(&fs::read(&last_restored).unwrap()).unwrap();
        assert_eq!(
            restored_bin, orig_bin,
            "seed=0x{seed:016X} trial={trial}: restored PQC TSK bytes differ"
        );
    }

    // Perform a real encrypt -> decrypt round-trip on the final restored PQC key.
    let msg = tmp.path().join("msg.txt");
    let ct = tmp.path().join("msg.pgp");
    let pt = tmp.path().join("msg.dec");
    fs::write(&msg, b"reproducible randomized PQC restore check\n").unwrap();
    run_sq(&[
        "--home",
        "none",
        "--batch",
        "encrypt",
        "--for-file",
        pub_file.to_str().unwrap(),
        "--without-signature",
        "--output",
        ct.to_str().unwrap(),
        msg.to_str().unwrap(),
    ]);
    run_sq(&[
        "--home",
        "none",
        "--batch",
        "--password-file",
        pw_file.to_str().unwrap(),
        "decrypt",
        "--recipient-file",
        last_restored.to_str().unwrap(),
        "--output",
        pt.to_str().unwrap(),
        ct.to_str().unwrap(),
    ]);
    assert_eq!(fs::read(&pt).unwrap(), fs::read(&msg).unwrap());
}
