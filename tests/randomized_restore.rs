mod common;

use common::{make_aead_secret_tail, make_cfb_secret_tail, make_v6_pub_body};
use paperkey6::error::Error;
use paperkey6::format::{
    BackupFormat, Base16Meta, decode_auto, decode_base16_to_raw, decode_base16_to_raw_with_report,
};
use paperkey6::openpgp::{
    ExtractOptions, TAG_PUBLIC_KEY, TAG_PUBLIC_SUBKEY, TAG_SECRET_KEY, TAG_SECRET_SUBKEY,
    encode_new_format_packet, extract_from_tsk, restore_to_tsk,
};
use paperkey6::rs::rs3_parity;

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

fn flip_hex_char_at(s: &str, byte_idx: usize) -> String {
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

fn flip_one_hex_char(rng: &mut Rng, s: &str) -> String {
    let hex_positions: Vec<usize> = s
        .char_indices()
        .filter(|(_, c)| c.is_ascii_hexdigit())
        .map(|(i, _)| i)
        .collect();
    assert!(!hex_positions.is_empty());
    let byte_idx = *rng.pick(&hex_positions);
    flip_hex_char_at(s, byte_idx)
}

/// Flip one hex digit in two *distinct* byte slots (even hex-digit indices 0 and 2) so the line
/// has a guaranteed 2-byte error (uncorrectable by per-line RS(L+3, L)).
fn flip_two_distinct_bytes(s: &str) -> String {
    let hex_positions: Vec<usize> = s
        .char_indices()
        .filter(|(_, c)| c.is_ascii_hexdigit())
        .map(|(i, _)| i)
        .collect();
    assert!(hex_positions.len() >= 4);
    let s1 = flip_hex_char_at(s, hex_positions[0]);
    flip_hex_char_at(&s1, hex_positions[2])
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

        // Keep the 16-byte codeword boundaries and emit unnumbered lines with
        // random comments, blank lines, transparent noise, mixed case, and mixed CRLF/LF.
        let mut lines: Vec<String> = Vec::new();
        let mut data_line_indices: Vec<usize> = Vec::new();
        rng.push_random_comments_and_blanks(&mut lines, 4);

        for chunk in raw.chunks(16) {
            let mut hex_with_rs: String = chunk.iter().map(|b| format!("{b:02X}")).collect();
            let [p0, p1, p2] = rs3_parity(chunk);
            hex_with_rs.push_str(&format!("{p0:02X}{p1:02X}{p2:02X}"));

            data_line_indices.push(lines.len());
            lines.push(rng.mess_up_hex(&hex_with_rs));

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

        if data_line_indices.len() >= 2 {
            let target_line_idx = *rng.pick(&data_line_indices);
            let expected_phys_line = target_line_idx + 1;

            // 1. Single-byte typo on a random data line MUST auto-heal via per-line RS(L+3, L)!
            let mut single_typo_lines = lines.clone();
            single_typo_lines[target_line_idx] =
                flip_one_hex_char(&mut rng, &single_typo_lines[target_line_idx]);
            let healed_text = join_with_random_endings(&mut rng, &single_typo_lines);
            let (healed_raw, rep) =
                decode_base16_to_raw_with_report(&healed_text).unwrap_or_else(|e| {
                    panic!("seed=0x{seed:016X} trial={trial}: Mode 2 1-byte heal failed: {e}")
                });
            assert_eq!(healed_raw.as_slice(), raw.as_slice());
            assert_eq!(
                rep.byte_corrected_lines,
                vec![expected_phys_line.to_string()]
            );

            // 2. Uncorrectable tamper (2-byte error, odd length, or invalid char) MUST pinpoint
            //    the EXACT 1-based physical input line number.
            let mut tampered_lines = lines.clone();
            match rng.gen_range(3) {
                0 => {
                    // Flip 2 distinct bytes (guaranteed uncorrectable by per-line RS(L+3, L)).
                    tampered_lines[target_line_idx] =
                        flip_two_distinct_bytes(&tampered_lines[target_line_idx]);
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
        let width = numbered_records.len().to_string().len().max(2);
        for (seq, hex_only) in &numbered_records {
            record_first_phys_idx.push((*seq, lines.len()));
            let parts = 1 + rng.gen_range(3); // split into 1..=3 physical lines
            let pre_seq = rng.random_transparent_noise(2);
            let pre_colon = rng.random_transparent_noise(1);
            if parts == 1 || hex_only.len() < 6 {
                lines.push(format!(
                    "{pre_seq}{seq:0width$}{pre_colon}:{}",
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
                            "{pre_seq}{seq:0width$}{pre_colon}:{}",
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

        // 1. Single-byte typo inside a random numbered record MUST auto-heal via per-line RS!
        let (target_seq, first_idx) = *rng.pick(&record_first_phys_idx);
        let mut healed_lines = lines.clone();
        let (prefix, body) = healed_lines[first_idx].split_once(':').unwrap();
        healed_lines[first_idx] = format!("{prefix}:{}", flip_one_hex_char(&mut rng, body));
        let healed_text = join_with_random_endings(&mut rng, &healed_lines);
        let (healed_raw, rep) =
            decode_base16_to_raw_with_report(&healed_text).unwrap_or_else(|e| {
                panic!("seed=0x{seed:016X} trial={trial}: Mode 1 1-byte heal failed: {e}")
            });
        assert_eq!(
            healed_raw.as_slice(),
            backup.encode_raw().unwrap().as_slice()
        );
        assert_eq!(
            rep.byte_corrected_lines,
            vec![format!("{target_seq:0width$}")]
        );

        // 2. Tamper 2 distinct bytes in a random numbered record -> error must report LABELED seq.
        // A wrap can split one byte. Pick digits 0 and 2 across the entire
        // logical record, never two random digits on adjacent physical lines.
        let mut tampered_lines = lines;
        let end = (first_idx + 3).min(tampered_lines.len());
        let joined = tampered_lines[first_idx..end].join("\n");
        let (label, body) = joined.split_once(':').unwrap();
        let changed = format!("{label}:{}", flip_two_distinct_bytes(body));
        tampered_lines.splice(first_idx..end, [changed]);
        let tampered_text = join_with_random_endings(&mut rng, &tampered_lines);
        let err = decode_base16_to_raw(&tampered_text).unwrap_err();
        assert!(
            matches!(err, Error::Base16LineError { line_number, .. } if line_number == target_seq),
            "seed=0x{seed:016X} trial={trial}: expected labeled line {target_seq}, got: {err}"
        );
    }
}

#[test]
fn randomized_2d_rs_parity_erasure_and_typo_recovery() {
    let (mut rng, seed) = Rng::from_env_or_default(0xE2D0);

    for trial in 0..80usize {
        let (tsk, tpk, allow_unencrypted) = random_v6_keypair(&mut rng);
        let opts = ExtractOptions {
            allow_unencrypted,
            ..Default::default()
        };
        let (backup, _) = extract_from_tsk(&tsk, &opts).unwrap();
        let raw = backup.encode_raw().unwrap();
        let data_lines = raw.len().div_ceil(16);
        let parity_count = (1 + rng.gen_range(8)).min(255 - data_lines);
        let meta = Base16Meta {
            has_unencrypted: allow_unencrypted,
            parity_lines: parity_count,
        };
        let canonical = backup.encode_base16(Some(&meta)).unwrap();

        let mut data_recs: Vec<(usize, String)> = Vec::new();
        let mut parity_recs: Vec<(usize, String)> = Vec::new();
        for line in canonical.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            let (lbl, rest) = t.split_once(':').unwrap();
            let hex: String = rest.chars().filter(|c| !c.is_whitespace()).collect();
            if let Some(p) = lbl.strip_prefix('P') {
                parity_recs.push((p.parse().unwrap(), hex));
            } else {
                data_recs.push((lbl.parse().unwrap(), hex));
            }
        }

        // Choose total_lost_rows <= parity_count to destroy across data AND parity rows!
        let total_lost = 1 + rng.gen_range(parity_count);
        let mut lost_data: Vec<usize> = Vec::new();
        let mut lost_parity: Vec<usize> = Vec::new();
        for _ in 0..total_lost {
            if rng.gen_bool(4, 5) || parity_recs.len() <= lost_parity.len() {
                let seq = 1 + rng.gen_range(data_recs.len());
                if !lost_data.contains(&seq) {
                    lost_data.push(seq);
                }
            } else {
                let pseq = 1 + rng.gen_range(parity_recs.len());
                if !lost_parity.contains(&pseq) {
                    lost_parity.push(pseq);
                }
            }
        }

        // Build damaged document:
        // - Lost rows are either completely omitted OR mangled with 2-byte errors
        // - Surviving rows randomly get 1-byte typos OR 1..=3 `??` byte erasures!
        let mut out_lines: Vec<String> = Vec::new();
        out_lines.push(
            canonical
                .lines()
                .find(|l| l.starts_with("# Keys:"))
                .unwrap()
                .to_owned(),
        );
        let width = data_lines.to_string().len().max(2);
        for &(seq, ref hex) in &data_recs {
            if lost_data.contains(&seq) {
                if rng.gen_bool(1, 2) {
                    // Completely omitted (e.g. burned off the page).
                    continue;
                } else {
                    // Present on page, but severely mangled (2-byte error).
                    out_lines.push(format!("{seq:0width$}: {}", flip_two_distinct_bytes(hex)));
                }
            } else {
                let mut mutated = hex.clone();
                if rng.gen_bool(1, 5) {
                    // 1-byte typo -> healed per-line!
                    mutated = flip_one_hex_char(&mut rng, &mutated);
                } else if rng.gen_bool(1, 5) && mutated.len() >= 10 {
                    // 1..=3 byte erasures (`??` or single `?`) -> healed per-line!
                    let num_bytes = mutated.len() / 2;
                    let e = (1 + rng.gen_range(3)).min(num_bytes);
                    let mut used = Vec::new();
                    for _ in 0..e {
                        let b = rng.gen_range(num_bytes);
                        if !used.contains(&b) {
                            used.push(b);
                            let idx = b * 2;
                            if rng.gen_bool(1, 3) {
                                mutated.replace_range(idx..idx + 1, "?");
                            } else {
                                mutated.replace_range(idx..idx + 2, "??");
                            }
                        }
                    }
                }
                out_lines.push(format!("{seq:0width$}: {}", rng.mess_up_hex(&mutated)));
            }
        }
        for &(pseq, ref hex) in &parity_recs {
            if lost_parity.contains(&pseq) {
                continue;
            }
            let mut mutated = hex.clone();
            if rng.gen_bool(1, 4) {
                // Even a 1-byte typo on a parity line itself auto-heals!
                mutated = flip_one_hex_char(&mut rng, &mutated);
            }
            out_lines.push(format!("P{pseq:02}: {}", rng.mess_up_hex(&mutated)));
        }

        let damaged_text = join_with_random_endings(&mut rng, &out_lines);
        let (decoded, fmt) = decode_auto(damaged_text.as_bytes()).unwrap_or_else(|e| {
            panic!(
                "seed=0x{seed:016X} trial={trial} (data={data_lines} parity={parity_count} lost_data={lost_data:?} lost_parity={lost_parity:?}): 2D RS recovery failed: {e}"
            )
        });
        assert_eq!(fmt, BackupFormat::Base16);
        let (restored, _) = restore_to_tsk(&tpk, &decoded).unwrap();
        assert_eq!(
            restored.as_slice(),
            tsk.as_slice(),
            "seed=0x{seed:016X} trial={trial}: 2D RS restored TSK mismatch"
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

        // A changed length can be rejected before the raw checksum is checked.
        let tampered_hex = flip_one_hex_char(&mut rng, &full_hex);
        let err = decode_auto(tampered_hex.as_bytes()).unwrap_err();
        assert!(
            matches!(
                err,
                Error::ChecksumMismatch { .. } | Error::InvalidFormat(_)
            ) || (tampered_hex[12..16] != full_hex[12..16]
                && matches!(err, Error::Base16LineError { .. })),
            "seed=0x{seed:016X} trial={trial}: unexpected Mode 3 tamper error: {err}"
        );
    }
}
