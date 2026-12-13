use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::rs::{
    MAX_RS_ROWS, RsLineError, RsLineStatus, rs_encode_parity_row, rs_recover_data_rows,
    rs3_decode_in_place, rs3_parity,
};

/// PK6 v1 binary magic and format version (`b"PK6\x01"`).
pub const MAGIC_V1: [u8; 4] = *b"PK6\x01";
pub const FLAG_HAS_PRIMARY: u8 = 0x01;
pub const HEADER_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupFormat {
    Base16,
    Raw,
}

#[derive(Debug, Clone)]
pub struct SubkeyBackup {
    pub fingerprint: [u8; 32],
    pub secret: Zeroizing<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct Backup {
    pub primary_fpr: [u8; 32],
    pub primary_secret: Option<Zeroizing<Vec<u8>>>,
    pub subkeys: Vec<SubkeyBackup>,
}

#[derive(Debug, Clone, Default)]
pub struct Base16Meta {
    pub has_unencrypted: bool,
    /// Optional number of cross-line Cauchy RS parity lines (`P01:`..`PK:`) to append (`0` = none).
    pub parity_lines: usize,
}

/// Summary of automatic Reed-Solomon error corrections, erasure recoveries, and redundancy
/// metadata observed while decoding a Base16 backup.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    /// Line labels (e.g. `"04"`, `"P01"`, or physical line number in Mode 2) where 1 byte was
    /// auto-corrected in place by per-line `RS(L+3, L)`.
    pub byte_corrected_lines: Vec<String>,
    /// `(line_label, erased_bytes)` where `1..=3` `?`/`??` byte erasures were recovered per-line.
    pub erasure_recovered_lines: Vec<(String, usize)>,
    /// 1-based data line numbers completely reconstructed from cross-line `P01..PK` RS parity rows.
    pub parity_recovered_lines: Vec<usize>,
    /// True if Stage-2 fallback downgraded single-line RS repairs to full-line erasures after a
    /// global SHA-256 mismatch (preventing any 3+ byte single-line miscorrection).
    pub used_fallback: bool,
    /// True when the decoded base16 input carried per-line `RS(L+3, L)` protection (Modes 1 & 2).
    pub has_per_line_rs: bool,
    /// Sorted 1-based indices of verified usable cross-line Cauchy RS parity lines (`P01..PK`)
    /// whose content matches the recovered data rows.
    pub usable_parity_lines: Vec<usize>,
    /// Sorted 1-based indices of cross-line parity lines that failed per-line RS decoding (or were
    /// downgraded in Stage-2 fallback).
    pub damaged_parity_lines: Vec<usize>,
    /// Sorted 1-based indices of cross-line parity lines that passed per-line RS decoding but did
    /// not match the recomputed Cauchy parity for the recovered data (e.g. swapped labels or rows
    /// from a different backup).
    pub mismatched_parity_lines: Vec<usize>,
}

impl RecoveryReport {
    pub fn is_clean(&self) -> bool {
        self.byte_corrected_lines.is_empty()
            && self.erasure_recovered_lines.is_empty()
            && self.parity_recovered_lines.is_empty()
    }
}

impl Backup {
    /// Encode into the canonical PK6 v1 binary (`raw`) payload.
    ///
    /// Layout (big-endian, globally 16-byte aligned through the fingerprint table):
    /// - `[0..4]`   Magic + version: `b"PK6\x01"`
    /// - `[4]`      Flags (`bit 0 = has_primary_secret`, `bits 1..7 = 0`)
    /// - `[5]`      Subkey count (`K`, 0..=255)
    /// - `[6..8]`   Reserved (`0x0000`)
    /// - `[8..16]`  Checksum: `SHA-256(header[0..8] || fingerprints || secrets)[0..8]`
    /// - `[16..48]` Primary key 32-byte v6 SHA-256 fingerprint
    /// - `K * 32`   Subkey 32-byte v6 SHA-256 fingerprints
    /// - If `has_primary`: `u16_be(len) || primary_secret`
    /// - For each subkey: `u16_be(len) || subkey_secret`
    pub fn encode_raw(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.validate()?;

        let mut out = Zeroizing::new(Vec::with_capacity(self.estimated_raw_len()));
        out.extend_from_slice(&MAGIC_V1);
        let flags = if self.primary_secret.is_some() {
            FLAG_HAS_PRIMARY
        } else {
            0
        };
        out.push(flags);
        out.push(self.subkeys.len() as u8);
        out.extend_from_slice(&[0u8; 2]); // reserved (v1 = 0x0000)
        out.extend_from_slice(&[0u8; 8]); // placeholder for 8-byte SHA-256 checksum

        out.extend_from_slice(&self.primary_fpr);
        for sk in &self.subkeys {
            out.extend_from_slice(&sk.fingerprint);
        }

        if let Some(sec) = &self.primary_secret {
            let len_u16 = u16::try_from(sec.len()).map_err(|_| Error::SecretTooLarge {
                fingerprint: format_fpr_compact(&self.primary_fpr),
                len: sec.len(),
            })?;
            out.extend_from_slice(&len_u16.to_be_bytes());
            out.extend_from_slice(sec);
        }
        for sk in &self.subkeys {
            let len_u16 = u16::try_from(sk.secret.len()).map_err(|_| Error::SecretTooLarge {
                fingerprint: format_fpr_compact(&sk.fingerprint),
                len: sk.secret.len(),
            })?;
            out.extend_from_slice(&len_u16.to_be_bytes());
            out.extend_from_slice(&sk.secret);
        }

        let checksum = compute_header_checksum(&out[0..8], &out[HEADER_LEN..]);
        out[8..16].copy_from_slice(&checksum);
        Ok(out)
    }

    /// Decode and verify a PK6 v1 binary (`raw`) payload.
    pub fn decode_raw(data: &[u8]) -> Result<Self> {
        // Minimum size: 16 (header) + 32 (primary fpr) + 3 (at least 1 blob: 2B len + 1B data)
        if data.len() < 51 {
            return Err(Error::InvalidFormat(format!(
                "data too short ({} bytes) for PK6 v1",
                data.len()
            )));
        }
        if data[0..4] != MAGIC_V1 {
            return Err(Error::InvalidFormat(format!(
                "invalid magic/version: expected {:02X?}, got {:02X?}",
                MAGIC_V1,
                &data[0..4]
            )));
        }

        // Verify overall 8-byte SHA-256 checksum stored in header bytes [8..16] first.
        let mut expected_ck = [0u8; 8];
        expected_ck.copy_from_slice(&data[8..16]);
        let actual_ck = compute_header_checksum(&data[0..8], &data[HEADER_LEN..]);
        if expected_ck != actual_ck {
            return Err(Error::ChecksumMismatch {
                expected: expected_ck,
                actual: actual_ck,
            });
        }

        let flags = data[4];
        if (flags & !FLAG_HAS_PRIMARY) != 0 {
            return Err(Error::InvalidFormat(format!(
                "unsupported reserved flag bits set: 0x{flags:02X}"
            )));
        }
        if data[6..8] != [0, 0] {
            return Err(Error::InvalidFormat(format!(
                "non-zero reserved header bytes: {:02X}{:02X}",
                data[6], data[7]
            )));
        }
        let has_primary = (flags & FLAG_HAS_PRIMARY) != 0;
        let subkey_count = data[5] as usize;
        if !has_primary && subkey_count == 0 {
            return Err(Error::NoSecretKeys);
        }

        let payload_end = data.len();
        let mut pos = HEADER_LEN;
        let fpr_section_bytes = 32usize * (1 + subkey_count);
        if pos + fpr_section_bytes > payload_end {
            return Err(Error::InvalidFormat(
                "truncated fingerprint table in PK6 v1 payload".into(),
            ));
        }

        let mut primary_fpr = [0u8; 32];
        primary_fpr.copy_from_slice(&data[pos..pos + 32]);
        pos += 32;

        let mut subkey_fprs = Vec::with_capacity(subkey_count);
        let mut seen = HashSet::new();
        seen.insert(primary_fpr);
        for _ in 0..subkey_count {
            let mut fpr = [0u8; 32];
            fpr.copy_from_slice(&data[pos..pos + 32]);
            pos += 32;
            if !seen.insert(fpr) {
                return Err(Error::DuplicateFingerprint(format_fpr_compact(&fpr)));
            }
            subkey_fprs.push(fpr);
        }

        let primary_secret = if has_primary {
            let sec = read_secret_blob(data, &mut pos, payload_end, "primary key")?;
            Some(sec)
        } else {
            None
        };

        let mut subkeys = Vec::with_capacity(subkey_count);
        for (idx, fpr) in subkey_fprs.into_iter().enumerate() {
            let sec =
                read_secret_blob(data, &mut pos, payload_end, &format!("subkey {}", idx + 1))?;
            subkeys.push(SubkeyBackup {
                fingerprint: fpr,
                secret: sec,
            });
        }

        if pos != payload_end {
            return Err(Error::InvalidFormat(format!(
                "unexpected {} trailing bytes at end of payload",
                payload_end - pos
            )));
        }

        Ok(Backup {
            primary_fpr,
            primary_secret,
            subkeys,
        })
    }

    /// Encode into the human-readable PK6 v1 `base16` format with strict 16-byte line alignment,
    /// per-line `RS(L+3, L)` forward error correction, and optional cross-line Cauchy RS parity
    /// lines (`P01:`..`PK:` when `meta.parity_lines > 0`).
    ///
    /// Concatenating the raw bytes from every numbered data line (`01:`..`N:`) yields the exact
    /// byte-for-byte output of `encode_raw()`. Every data line except possibly the final line is
    /// exactly 16 bytes.
    pub fn encode_base16(&self, meta: Option<&Base16Meta>) -> Result<Zeroizing<String>> {
        let raw = self.encode_raw()?;
        let subkey_count = self.subkeys.len();
        let has_primary = self.primary_secret.is_some();
        let parity_lines = meta.map_or(0, |m| m.parity_lines);

        // Global 16-byte alignment:
        // [0..16]                     Header (16 B -> line 01)
        // [16..48]                    Primary Fingerprint (32 B -> lines 02..03)
        // [48..48 + 32*subkey_count]  Subkey Fingerprints (32 B each -> 2 lines each)
        // [48 + 32*subkey_count..]    Secret Blobs (16 B per line until EOF)
        let header_slice = &raw[0..HEADER_LEN];
        let primary_fpr_slice = &raw[HEADER_LEN..HEADER_LEN + 32];
        let subkeys_fpr_start = HEADER_LEN + 32;
        let subkeys_fpr_end = subkeys_fpr_start + 32 * subkey_count;
        let secrets_slice = &raw[subkeys_fpr_end..];

        let total_data_lines = 1 + 2 + 2 * subkey_count + secrets_slice.len().div_ceil(16);
        if parity_lines > 0 && total_data_lines + parity_lines > MAX_RS_ROWS {
            return Err(Error::InvalidFormat(format!(
                "cannot encode {parity_lines} RS parity lines for {total_data_lines} data lines: \
                 GF(2^8) single-block limit is {MAX_RS_ROWS} total lines (max {} parity lines for this backup)",
                MAX_RS_ROWS.saturating_sub(total_data_lines)
            )));
        }

        let seq_width = if total_data_lines >= 100 { 3 } else { 2 };

        let mut out = Zeroizing::new(String::with_capacity(
            (raw.len() + parity_lines * 16) * 4 + 512,
        ));

        let primary_desc = if has_primary {
            "1 primary"
        } else {
            "0 primary (offline)"
        };
        let subkey_word = if subkey_count == 1 {
            "subkey"
        } else {
            "subkeys"
        };

        let last_data_label = format!("{total_data_lines:0seq_width$}");
        let p_width = if parity_lines >= 100 { 3 } else { 2 };

        let _ = writeln!(
            out,
            "# OpenPGP v6 (RFC 9580) secret key backup -- paperkey6 v{} (PK6 v1)",
            env!("CARGO_PKG_VERSION")
        );
        if parity_lines > 0 {
            let last_p_label = format!("P{parity_lines:0p_width$}");
            let first_p_label = format!("P{:0p_width$}", 1);
            let _ = writeln!(
                out,
                "# Keys: {primary_desc}, {subkey_count} {subkey_word} | {} octets | {:0seq_width$}..{last_data_label} (+{first_p_label}..{last_p_label})",
                raw.len(),
                1
            );
        } else {
            let _ = writeln!(
                out,
                "# Keys: {primary_desc}, {subkey_count} {subkey_word} | {} octets | Data: {:0seq_width$}..{last_data_label}",
                raw.len(),
                1
            );
        }
        let has_unencrypted = meta.is_some_and(|m| m.has_unencrypted)
            || self
                .primary_secret
                .as_deref()
                .is_some_and(|s| s.first() == Some(&0))
            || self.subkeys.iter().any(|sk| sk.secret.first() == Some(&0));
        let has_encrypted = self
            .primary_secret
            .as_deref()
            .is_some_and(|s| s.first() != Some(&0))
            || self.subkeys.iter().any(|sk| sk.secret.first() != Some(&0));

        if has_unencrypted {
            let _ = writeln!(
                out,
                "# WARNING: CONTAINS UNENCRYPTED SECRET KEY MATERIAL -- PROTECT PHYSICALLY!"
            );
        }
        if has_encrypted {
            let _ = writeln!(
                out,
                "# Date: ____________ | Passphrase hint: ______________________________"
            );
        }
        let _ = writeln!(
            out,
            "# Restore: paperkey6 restore --pubring <PUB.asc> --secrets <FILE> -o sec.asc"
        );
        if parity_lines > 0 {
            let _ = writeln!(
                out,
                "# Damaged? Use '?' for illegible hex (up to 3 octets/line) or omit lost lines."
            );
        } else {
            let _ = writeln!(
                out,
                "# Damaged? Use '?' for illegible hex digits (up to 3 octets/line)."
            );
        }
        let _ = writeln!(out);

        let mut line_no = 1usize;

        let _ = writeln!(out, "# Header (16 octets)");
        write_base16_line(&mut out, &format!("{line_no:0seq_width$}"), header_slice);
        line_no += 1;

        let _ = writeln!(out);
        let _ = writeln!(out, "# Primary Fingerprint (32 octets)");
        for chunk in primary_fpr_slice.chunks(16) {
            write_base16_line(&mut out, &format!("{line_no:0seq_width$}"), chunk);
            line_no += 1;
        }

        for idx in 0..subkey_count {
            let start = subkeys_fpr_start + idx * 32;
            let _ = writeln!(out);
            let _ = writeln!(out, "# Subkey {} Fingerprint (32 octets)", idx + 1);
            for chunk in raw[start..start + 32].chunks(16) {
                write_base16_line(&mut out, &format!("{line_no:0seq_width$}"), chunk);
                line_no += 1;
            }
        }

        let _ = writeln!(out);
        let _ = writeln!(out, "# Secret Key Data ({} octets)", secrets_slice.len());
        for (idx, chunk) in secrets_slice.chunks(16).enumerate() {
            if idx > 0 && idx % 4 == 0 {
                let _ = writeln!(out);
            }
            write_base16_line(&mut out, &format!("{line_no:0seq_width$}"), chunk);
            line_no += 1;
        }

        if parity_lines > 0 {
            let mut data_rows: Vec<[u8; 16]> = Vec::with_capacity(total_data_lines);
            for chunk in raw.chunks(16) {
                let mut row = [0u8; 16];
                row[..chunk.len()].copy_from_slice(chunk);
                data_rows.push(row);
            }
            debug_assert_eq!(data_rows.len(), total_data_lines);

            let lost_word = if parity_lines == 1 { "line" } else { "lines" };
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "# Cross-line RS Parity (recovers any {parity_lines} lost {lost_word})"
            );
            for j in 0..parity_lines {
                if j > 0 && j % 4 == 0 {
                    let _ = writeln!(out);
                }
                let p_row = rs_encode_parity_row(&data_rows, j);
                let label = format!("P{:0p_width$}", j + 1);
                write_base16_line(&mut out, &label, &p_row);
            }
        }

        let _ = writeln!(out);
        let _ = writeln!(out, "# --- Format & Manual Recovery Specification ---");
        let _ = writeln!(
            out,
            "# File format (big-endian; \"||\" = octet concatenation):"
        );
        let _ = writeln!(
            out,
            "# a)  4 octets: Magic and version (0x504B3601 = \"PK6\" || 0x01)"
        );
        let _ = writeln!(
            out,
            "# b)  1 octet:  Flags (bit 0 = 1 iff primary secret present; bits 1..7 = 0)"
        );
        let _ = writeln!(out, "# c)  1 octet:  Subkey count K (0..255)");
        let _ = writeln!(out, "# d)  2 octets: Reserved (0x0000)");
        let _ = writeln!(
            out,
            "# e)  8 octets: MSB_64(SHA-256(a || b || c || d || f || g))"
        );
        let _ = writeln!(
            out,
            "# f) 32*(1+K) octets: v6 SHA-256 fingerprints (primary, then K subkeys)"
        );
        let _ = writeln!(
            out,
            "# g)  Variable: (BE16(|sec|) || sec) repeated bit_0(Flags)+K times, where sec"
        );
        let _ = writeln!(
            out,
            "#     is the RFC 9580 Tag 5/7 secret tail starting at the S2K usage octet."
        );
        let _ = writeln!(out, "#");
        let _ = writeln!(
            out,
            "# Recovery without paperkey6: strip the last 3 octets of each numbered data line"
        );
        let _ = writeln!(
            out,
            "# (ignoring P01..PK) to get raw bytes (a..g). Match each fingerprint in (f) via"
        );
        let _ = writeln!(
            out,
            "# v6 FPR = SHA-256(0x9B || BE32(|pub|) || pub) to Tag 6/14 in the public key,"
        );
        let _ = writeln!(
            out,
            "# append its sec to pub, change Tag 6->5 (14->7), and update the packet length."
        );
        let _ = writeln!(out, "#");
        let _ = writeln!(
            out,
            "# Line suffix (3 octets): systematic RS(L+3, L) over GF(2^8),"
        );
        let _ = writeln!(out, "#   p(x) = x^8+x^4+x^3+x^2+1 (0x11D), alpha = 2,");
        let _ = writeln!(
            out,
            "#   g(x) = (x-1)(x-2)(x-4) = x^3 + 0x07*x^2 + 0x0E*x + 0x08."
        );
        if parity_lines > 0 {
            let p_range = if parity_lines == 1 {
                format!("P{:0p_width$}", 1)
            } else {
                format!("P{:0p_width$}..P{parity_lines:0p_width$}", 1)
            };
            let _ = writeln!(out, "#");
            let _ = writeln!(
                out,
                "# Cross-line Cauchy RS parity ({p_range}, GF(2^8), 0x11D):"
            );
            let _ = writeln!(
                out,
                "#   D_r (r = 0..{}): 16-octet data rows (last row 0x00-padded); c = 0..15:",
                total_data_lines - 1
            );
            let _ = writeln!(
                out,
                "#   P_{{j,c}} = SUM_{{r=0..{}}} ((255 - j) XOR r)^(-1) * D_{{r,c}}  (j = 0..{})",
                total_data_lines - 1,
                parity_lines - 1
            );
        }

        Ok(out)
    }

    fn validate(&self) -> Result<()> {
        if self.primary_secret.is_none() && self.subkeys.is_empty() {
            return Err(Error::NoSecretKeys);
        }
        if self.subkeys.len() > u8::MAX as usize {
            return Err(Error::TooManySubkeys(self.subkeys.len()));
        }
        let mut seen = HashSet::new();
        seen.insert(self.primary_fpr);
        for sk in &self.subkeys {
            if !seen.insert(sk.fingerprint) {
                return Err(Error::DuplicateFingerprint(format_fpr_compact(
                    &sk.fingerprint,
                )));
            }
            if sk.secret.is_empty() {
                return Err(Error::InvalidFormat(format!(
                    "subkey {} has empty secret data",
                    format_fpr_compact(&sk.fingerprint)
                )));
            }
        }
        if let Some(sec) = &self.primary_secret
            && sec.is_empty()
        {
            return Err(Error::InvalidFormat(
                "primary key has empty secret data".into(),
            ));
        }
        Ok(())
    }

    fn estimated_raw_len(&self) -> usize {
        let mut n = HEADER_LEN + 32 * (1 + self.subkeys.len());
        if let Some(sec) = &self.primary_secret {
            n += 2 + sec.len();
        }
        for sk in &self.subkeys {
            n += 2 + sk.secret.len();
        }
        n
    }
}

/// Returns true if `c` is whitespace or an invisible/transparent formatting character
/// (spaces, tabs, CR, NBSP, full-width space, zero-width spaces/joiners, BOM, soft hyphen, bidi marks).
fn is_transparent(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{FEFF}'
        )
}

fn trim_transparent(s: &str) -> &str {
    s.trim_matches(is_transparent)
}

/// Decode a `base16` PK6 text document into the underlying `raw` binary payload.
///
/// Supports three input styles seamlessly, ignoring all transparent/whitespace characters,
/// blank lines, and `#` comment lines:
/// 1. Numbered lines (`01: <hex> <rs24>`, with optional `P01:`..`PK:` cross-line Cauchy RS parity
///    lines): joins wrapped continuation lines, auto-corrects up to 1 byte error or 1..=3 `?`/`??`
///    byte erasures per line via `RS(L+3, L)`, and reconstructs missing/damaged lines using `P`
///    parity rows when present (with two-stage global SHA-256 anti-miscorrection fallback).
/// 2. Unnumbered lines with per-line `RS(L+3, L)` (`<hex> <rs24>`): auto-corrects 1 byte error or
///    1..=3 `?`/`??` byte erasures per line and reports uncorrectable errors by 1-based physical
///    input line number.
/// 3. Unnumbered pure hex with arbitrary line breaks (no per-line RS suffix): concatenates all hex
///    bytes for verification by the PK6 v1 64-bit SHA-256 header checksum.
pub fn decode_base16_to_raw(text: &str) -> Result<Zeroizing<Vec<u8>>> {
    let (raw, _) = decode_base16_to_raw_with_report(text)?;
    Ok(raw)
}

/// Decode a `base16` PK6 text document and also return a `RecoveryReport` detailing any
/// automatic Reed-Solomon error corrections or erasure recoveries performed.
pub fn decode_base16_to_raw_with_report(
    text: &str,
) -> Result<(Zeroizing<Vec<u8>>, RecoveryReport)> {
    let mut active_lines: Vec<(usize, &str)> = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let phys_line = idx + 1;
        let trimmed = trim_transparent(raw_line);
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        active_lines.push((phys_line, trimmed));
    }

    if active_lines.is_empty() {
        return Err(Error::InvalidFormat(
            "no base16 data lines found in input".into(),
        ));
    }

    // Mode 1: Numbered records (any active line contains ':').
    if active_lines.iter().any(|(_, line)| line.contains(':')) {
        return decode_numbered_base16(&active_lines);
    }

    // Modes 2 & 3: Unnumbered lines (no ':' anywhere).
    let mut hex_lines: Vec<(usize, String)> = Vec::with_capacity(active_lines.len());
    let mut char_errors: Vec<(usize, String)> = Vec::new();
    let mut any_question_mark = false;
    for &(phys_line, line) in &active_lines {
        let hex_only: String = line.chars().filter(|c| !is_transparent(*c)).collect();
        if let Some(bad) = hex_only
            .chars()
            .find(|c| !c.is_ascii_hexdigit() && *c != '?')
        {
            char_errors.push((phys_line, format_invalid_hex_char(bad)));
            continue;
        }
        if hex_only.contains('?') {
            any_question_mark = true;
        }
        hex_lines.push((phys_line, hex_only));
    }
    if !char_errors.is_empty() {
        return Err(build_multi_line_error(char_errors));
    }

    // Probe Mode 2 (unnumbered lines with per-line 3-byte RS(L+3, L)).
    type Mode2Entry = (usize, std::result::Result<(Vec<u8>, RsLineStatus), String>);
    let mut clean_rs_count = 0usize;
    let mut parsed_mode2: Vec<Mode2Entry> = Vec::with_capacity(hex_lines.len());

    for (phys_line, hex_only) in &hex_lines {
        let res = decode_hex_line_with_rs3(hex_only);
        if matches!(res, Ok((_, RsLineStatus::Clean))) {
            clean_rs_count += 1;
        }
        parsed_mode2.push((*phys_line, res));
    }

    // Try Mode 2 first if at least one line had an exact zero-syndrome RS match or '?' erasure.
    // If Mode 2 fails (e.g. a Mode 3 pure-hex input happened to contain an all-zero slice that
    // trivially has zero RS syndrome), fall back to Mode 3 if the concatenated hex stream passes
    // the 64-bit PK6 SHA-256 header checksum!
    let mode2_err: Option<Error> = if clean_rs_count > 0 || any_question_mark {
        let mut mode2_raw = Zeroizing::new(Vec::new());
        let mut report = RecoveryReport {
            has_per_line_rs: true,
            ..RecoveryReport::default()
        };
        let mut repaired_phys: Vec<usize> = Vec::new();
        let mut mode2_byte_corrected_positions: HashMap<usize, usize> = HashMap::new();
        let mut mode2_errors: Vec<(usize, String)> = Vec::new();

        for (data_idx, (phys_line, res)) in parsed_mode2.into_iter().enumerate() {
            match res {
                Ok((line_data, status)) => {
                    match status {
                        RsLineStatus::Clean => {}
                        RsLineStatus::ByteCorrected { pos } => {
                            report.byte_corrected_lines.push(phys_line.to_string());
                            repaired_phys.push(phys_line);
                            mode2_byte_corrected_positions.insert(data_idx + 1, pos);
                        }
                        RsLineStatus::ErasuresRecovered { count } => {
                            report
                                .erasure_recovered_lines
                                .push((phys_line.to_string(), count));
                            repaired_phys.push(phys_line);
                        }
                    }
                    if mode2_errors.is_empty() {
                        mode2_raw.extend_from_slice(&line_data);
                    }
                }
                Err(reason) => {
                    mode2_errors.push((phys_line, reason));
                }
            }
        }

        if mode2_errors.is_empty() {
            let all_lines_full_16 =
                !hex_lines.is_empty() && mode2_raw.len() == hex_lines.len() * 16;
            if let Some(trunc_err) = check_truncated_pk6_v1(
                &mode2_raw,
                hex_lines.len(),
                all_lines_full_16,
                &mode2_byte_corrected_positions,
            ) {
                Some(trunc_err)
            } else if let Some(&first_repaired) = repaired_phys.first()
                && mode2_raw.len() >= 51
                && mode2_raw[0..4] == MAGIC_V1
                && Backup::decode_raw(&mode2_raw).is_err()
            {
                Some(Error::Base16LineError {
                    line_number: first_repaired,
                    reason: format_miscorrection_error(&repaired_phys),
                })
            } else {
                return Ok((mode2_raw, report));
            }
        } else {
            Some(build_multi_line_error(mode2_errors))
        }
    } else {
        None
    };

    // Mode 3 compatibility: pure hex stream with arbitrary line breaks (no per-line RS suffix).
    if !any_question_mark {
        let total_hex_len: usize = hex_lines.iter().map(|(_, h)| h.len()).sum();
        if total_hex_len % 2 == 0 {
            let mut all_hex = String::with_capacity(total_hex_len);
            for (_, h) in &hex_lines {
                all_hex.push_str(h);
            }
            let raw = Zeroizing::new(decode_hex_pairs(&all_hex));
            // If Mode 2 saw a partial match, only prefer Mode 3 when it passes 64-bit SHA-256!
            if mode2_err.is_none() || Backup::decode_raw(&raw).is_ok() {
                return Ok((raw, RecoveryReport::default()));
            }
        } else if mode2_err.is_none() {
            let last_phys = hex_lines.last().map_or(1, |(ln, _)| *ln);
            return Err(Error::Base16LineError {
                line_number: last_phys,
                reason: format!("odd total number of hex digits ({total_hex_len})"),
            });
        }
    }

    Err(mode2_err.expect("either Mode 2 error or Mode 3 return"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecordKind {
    Data(usize),   // 1-based data line number
    Parity(usize), // 1-based parity line number (P1 -> 1)
}

#[derive(Debug)]
enum ParsedLine {
    Clean(Vec<u8>),
    Repaired(Vec<u8>, RsLineStatus),
    Damaged(String),
}

fn decode_numbered_base16(
    active_lines: &[(usize, &str)],
) -> Result<(Zeroizing<Vec<u8>>, RecoveryReport)> {
    let mut raw_records: Vec<(RecordKind, usize, String)> = Vec::new();
    let mut data_count = 0usize;
    let mut seen_parity: HashSet<usize> = HashSet::new();

    for &(phys_line, line) in active_lines {
        if let Some((label_raw, rest)) = line.split_once(':') {
            let label = trim_transparent(label_raw);
            let kind = if let Some(p_num_str) =
                label.strip_prefix('P').or_else(|| label.strip_prefix('p'))
            {
                let p_clean = trim_transparent(p_num_str);
                let p_seq: usize = p_clean.parse().map_err(|_| Error::Base16LineError {
                    line_number: phys_line,
                    reason: format!(
                        "invalid parity line label '{label}' (at input line {phys_line})"
                    ),
                })?;
                if p_seq == 0 || p_seq > MAX_RS_ROWS {
                    return Err(Error::Base16LineError {
                        line_number: phys_line,
                        reason: format!(
                            "parity line index P{p_seq} out of range 1..={MAX_RS_ROWS}"
                        ),
                    });
                }
                if !seen_parity.insert(p_seq) {
                    return Err(Error::Base16LineError {
                        line_number: phys_line,
                        reason: format!("duplicate parity line P{p_seq}"),
                    });
                }
                RecordKind::Parity(p_seq)
            } else {
                data_count += 1;
                let seq: usize = label.parse().map_err(|_| Error::Base16LineError {
                    line_number: data_count,
                    reason: format!("invalid line number '{label}' (at input line {phys_line})"),
                })?;
                if seq == 0 {
                    return Err(Error::Base16LineError {
                        line_number: data_count,
                        reason: format!(
                            "expected line number {data_count}, found 0 (line numbers start at 1)"
                        ),
                    });
                }
                RecordKind::Data(seq)
            };
            raw_records.push((kind, phys_line, rest.to_string()));
        } else if let Some((_, _, prev_rest)) = raw_records.last_mut() {
            // Wrapped continuation line belonging to the previous numbered record.
            prev_rest.push(' ');
            prev_rest.push_str(line);
        } else {
            return Err(Error::Base16LineError {
                line_number: phys_line,
                reason: "missing ':' after line number".into(),
            });
        }
    }

    let has_parity = !seen_parity.is_empty();

    // Case A: No cross-line parity lines -> enforce strict sequential 1..=N ordering and
    // per-line RS(L+3, L) decoding (auto-corrects 1 byte error or 1..=3 '?' erasures per line).
    // Scan ALL lines before failing so the user receives a complete diagnostic in one pass.
    if !has_parity {
        let present_seqs: HashSet<usize> = raw_records
            .iter()
            .filter_map(|(kind, _, _)| match kind {
                RecordKind::Data(seq) => Some(*seq),
                RecordKind::Parity(_) => None,
            })
            .collect();
        let mut expected_seq = 1usize;
        let mut seen_seqs: HashSet<usize> = HashSet::new();
        let mut raw = Zeroizing::new(Vec::new());
        let mut report = RecoveryReport {
            has_per_line_rs: true,
            ..RecoveryReport::default()
        };
        let mut repaired_seqs: Vec<usize> = Vec::new();
        let mut byte_corrected_positions: HashMap<usize, usize> = HashMap::new();
        let mut found_lines = 0usize;
        let mut all_lines_full_16 = true;
        let mut errors: Vec<(usize, String)> = Vec::new();

        for (kind, _, rest) in raw_records {
            let RecordKind::Data(seq) = kind else {
                unreachable!()
            };
            found_lines += 1;

            if seq == expected_seq {
                seen_seqs.insert(seq);
                expected_seq += 1;
                while seen_seqs.contains(&expected_seq) {
                    expected_seq += 1;
                }
            } else if seq > expected_seq {
                // Report any genuinely missing lines before `seq`, or an out-of-order jump if
                // `expected_seq` appears later in the input.
                while expected_seq < seq && !present_seqs.contains(&expected_seq) {
                    errors.push((
                        expected_seq,
                        format!(
                            "missing line {expected_seq} (found {seq}; no cross-line parity lines P01..PK to recover)"
                        ),
                    ));
                    expected_seq += 1;
                    while seen_seqs.contains(&expected_seq) {
                        expected_seq += 1;
                    }
                }
                if seq == expected_seq {
                    seen_seqs.insert(seq);
                    expected_seq += 1;
                    while seen_seqs.contains(&expected_seq) {
                        expected_seq += 1;
                    }
                } else {
                    errors.push((
                        expected_seq,
                        format!(
                            "expected line number {expected_seq}, found {seq} (out-of-order line)"
                        ),
                    ));
                    seen_seqs.insert(seq);
                }
            } else if seen_seqs.contains(&seq) {
                errors.push((
                    expected_seq,
                    format!("expected line number {expected_seq}, found duplicate line {seq}"),
                ));
            } else {
                seen_seqs.insert(seq);
            }

            let hex_only: String = rest.chars().filter(|c| !is_transparent(*c)).collect();
            if let Some(bad) = hex_only
                .chars()
                .find(|c| !c.is_ascii_hexdigit() && *c != '?')
            {
                errors.push((seq, format_invalid_hex_char(bad)));
                continue;
            }

            match decode_hex_line_with_rs3(&hex_only) {
                Ok((line_data, status)) => {
                    match status {
                        RsLineStatus::Clean => {}
                        RsLineStatus::ByteCorrected { pos } => {
                            report.byte_corrected_lines.push(format!("{seq:02}"));
                            repaired_seqs.push(seq);
                            byte_corrected_positions.insert(seq, pos);
                        }
                        RsLineStatus::ErasuresRecovered { count } => {
                            report
                                .erasure_recovered_lines
                                .push((format!("{seq:02}"), count));
                            repaired_seqs.push(seq);
                        }
                    }
                    if line_data.len() != 16 {
                        all_lines_full_16 = false;
                    }
                    if errors.is_empty() {
                        raw.extend_from_slice(&line_data);
                    }
                }
                Err(reason) => {
                    errors.push((seq, reason));
                }
            }
        }

        if !errors.is_empty() {
            return Err(build_multi_line_error(errors));
        }

        // Before blaming an auto-corrected line or failing later with a generic SHA-256 mismatch,
        // check whether trailing data lines were structurally omitted.
        if let Some(trunc_err) = check_truncated_pk6_v1(
            &raw,
            found_lines,
            all_lines_full_16,
            &byte_corrected_positions,
        ) {
            return Err(trunc_err);
        }

        // Guard against single-line RS miscorrection on a 3+ byte corrupted line.
        if let Some(&first_repaired) = repaired_seqs.first()
            && raw.len() >= 51
            && raw[0..4] == MAGIC_V1
            && Backup::decode_raw(&raw).is_err()
        {
            return Err(Error::Base16LineError {
                line_number: first_repaired,
                reason: format_miscorrection_error(&repaired_seqs),
            });
        }

        return Ok((raw, report));
    }

    // Case B: Cross-line Cauchy RS parity lines (`P01:`..`PK:`) are present!
    // Data and parity lines may have gaps or damaged lines; reconstruct missing/damaged rows
    // with two-stage global SHA-256 anti-miscorrection fallback.
    let mut data_map: BTreeMap<usize, ParsedLine> = BTreeMap::new();
    let mut parity_map: BTreeMap<usize, ParsedLine> = BTreeMap::new();
    let mut any_repaired = false;

    for (kind, _, rest) in raw_records {
        let hex_only: String = rest.chars().filter(|c| !is_transparent(*c)).collect();
        let parsed = if let Some(bad) = hex_only
            .chars()
            .find(|c| !c.is_ascii_hexdigit() && *c != '?')
        {
            ParsedLine::Damaged(format_invalid_hex_char(bad))
        } else {
            match decode_hex_line_with_rs3(&hex_only) {
                Ok((bytes, RsLineStatus::Clean)) => ParsedLine::Clean(bytes),
                Ok((bytes, status)) => {
                    any_repaired = true;
                    ParsedLine::Repaired(bytes, status)
                }
                Err(reason) => ParsedLine::Damaged(reason),
            }
        };

        match kind {
            RecordKind::Data(seq) => {
                if data_map.contains_key(&seq) {
                    return Err(Error::Base16LineError {
                        line_number: seq,
                        reason: format!("duplicate line number {seq}"),
                    });
                }
                // In 16-byte aligned parity mode, valid data lines have 1..=16 bytes.
                let checked = match parsed {
                    ParsedLine::Clean(b) if b.len() <= 16 => ParsedLine::Clean(b),
                    ParsedLine::Repaired(b, st) if b.len() <= 16 => ParsedLine::Repaired(b, st),
                    ParsedLine::Clean(b) | ParsedLine::Repaired(b, _) => ParsedLine::Damaged(
                        format!("data line exceeds 16-byte parity width ({} bytes)", b.len()),
                    ),
                    damaged => damaged,
                };
                data_map.insert(seq, checked);
            }
            RecordKind::Parity(p_seq) => {
                // Parity rows are always 16 bytes.
                let checked = match parsed {
                    ParsedLine::Clean(b) if b.len() == 16 => ParsedLine::Clean(b),
                    ParsedLine::Repaired(b, st) if b.len() == 16 => ParsedLine::Repaired(b, st),
                    ParsedLine::Clean(b) | ParsedLine::Repaired(b, _) => ParsedLine::Damaged(
                        format!("parity line must be 16 bytes, got {} bytes", b.len()),
                    ),
                    damaged => damaged,
                };
                parity_map.insert(p_seq, checked);
            }
        }
    }

    // Stage 1: Use both Clean and single-line Repaired rows.
    if let Some((raw, report)) = try_reconstruct_with_parity(&data_map, &parity_map, true) {
        return Ok((raw, report));
    }

    // Stage 2: If any row was single-line Repaired (possibly a 3+ byte corrupted line that hit the
    // 1/3462 single-line RS miscorrection), downgrade all Repaired rows to erasures and re-solve!
    if any_repaired
        && let Some((raw, mut report)) = try_reconstruct_with_parity(&data_map, &parity_map, false)
    {
        report.used_fallback = true;
        return Ok((raw, report));
    }

    // Recovery failed: report full multi-line diagnostic and exact parity recovery gap.
    Err(build_parity_recovery_error(&data_map, &parity_map))
}

fn try_reconstruct_with_parity(
    data_map: &BTreeMap<usize, ParsedLine>,
    parity_map: &BTreeMap<usize, ParsedLine>,
    accept_repaired: bool,
) -> Option<(Zeroizing<Vec<u8>>, RecoveryReport)> {
    let mut usable_data: Vec<(usize, [u8; 16], usize, Option<RsLineStatus>)> = Vec::new();
    let mut short_final_seq: Option<usize> = None;

    for (&seq, line) in data_map {
        let extracted = match line {
            ParsedLine::Clean(b) => Some((b.as_slice(), None)),
            ParsedLine::Repaired(b, st) if accept_repaired => Some((b.as_slice(), Some(*st))),
            _ => None,
        };
        if let Some((bytes, opt_st)) = extracted {
            if bytes.len() < 16 {
                // Only the final data line may be shorter than 16 bytes.
                if short_final_seq.is_some() {
                    return None;
                }
                short_final_seq = Some(seq);
            }
            let mut row = [0u8; 16];
            row[..bytes.len()].copy_from_slice(bytes);
            usable_data.push((seq - 1, row, bytes.len(), opt_st));
        }
    }

    let mut usable_parity: Vec<(usize, [u8; 16], Option<RsLineStatus>)> = Vec::new();
    for (&p_seq, line) in parity_map {
        let extracted = match line {
            ParsedLine::Clean(b) => Some((b.as_slice(), None)),
            ParsedLine::Repaired(b, st) if accept_repaired => Some((b.as_slice(), Some(*st))),
            _ => None,
        };
        if let Some((bytes, opt_st)) = extracted {
            let mut row = [0u8; 16];
            row.copy_from_slice(bytes);
            usable_parity.push((p_seq - 1, row, opt_st));
        }
    }

    let max_present_seq = usable_data
        .iter()
        .map(|(r, _, _, _)| r + 1)
        .max()
        .unwrap_or(0);
    let max_seen_data_seq = data_map.keys().copied().max().unwrap_or(0);

    // Minimum PK6 v1 raw payload is 51 bytes = 4 lines.
    let min_n = max_present_seq.max(max_seen_data_seq).max(4);
    let max_n = if let Some(sf) = short_final_seq {
        if sf < min_n {
            return None;
        }
        sf
    } else {
        (min_n + usable_parity.len()).min(MAX_RS_ROWS)
    };

    let present_data_rows: Vec<(usize, [u8; 16])> =
        usable_data.iter().map(|&(r, row, _, _)| (r, row)).collect();
    let present_parity_rows: Vec<(usize, [u8; 16])> =
        usable_parity.iter().map(|&(j, row, _)| (j, row)).collect();

    const MAX_PARITY_SUBSET_ATTEMPTS: usize = 256;

    for n in min_n..=max_n {
        // Every non-final present data line must be full 16 bytes.
        if usable_data
            .iter()
            .any(|&(r, _, len, _)| r + 1 < n && len < 16)
        {
            continue;
        }
        let missing_count = n.saturating_sub(present_data_rows.len());
        let eligible_parity: Vec<(usize, [u8; 16])> = present_parity_rows
            .iter()
            .copied()
            .filter(|&(j, _)| j < MAX_RS_ROWS && (MAX_RS_ROWS - j) >= n)
            .collect();
        if missing_count > eligible_parity.len() {
            continue;
        }

        if missing_count == 0 {
            if let Ok(recovered_rows) = rs_recover_data_rows(n, &present_data_rows, &[])
                && let Some(res) = finalize_parity_recovery(
                    n,
                    recovered_rows,
                    &usable_data,
                    &usable_parity,
                    parity_map,
                )
            {
                return Some(res);
            }
            continue;
        }

        // Search m-element parity subsets in stratified distance order from the default `0..m`:
        //   1. `d = 0`: default first `m` parity rows (`0..m`)
        //   2. `d = 1`: single-row exclusions from `0..m` replaced by `m..p` (first `m` tries drop
        //      each selected row once, resolving any single miswritten parity row immediately)
        //   3. tail window `p-m..p` (rescues a stale/corrupted prefix of parity rows in 1 attempt)
        //   4. `d = 2..=min(m, p-m)`: higher-order swaps, strictly capped by
        //      `MAX_PARITY_SUBSET_ATTEMPTS`.
        let mut attempts = 0usize;
        let try_subset = |subset: &[(usize, [u8; 16])],
                          attempts: &mut usize|
         -> Option<(Zeroizing<Vec<u8>>, RecoveryReport)> {
            *attempts += 1;
            let recovered_rows = rs_recover_data_rows(n, &present_data_rows, subset).ok()?;
            finalize_parity_recovery(n, recovered_rows, &usable_data, &usable_parity, parity_map)
        };

        // d = 0: default selection `0..m`.
        if let Some(res) = try_subset(&eligible_parity[..missing_count], &mut attempts) {
            return Some(res);
        }

        let p = eligible_parity.len();
        let spare = p - missing_count;
        if spare == 0 {
            continue;
        }

        // d = 1: replace 1 row in `0..m` with 1 row in `m..p`.
        // Outer loop over `pick` ensures the first `m` attempts test excluding every row in `0..m`.
        'd1: for pick_off in 0..spare {
            for drop_idx in 0..missing_count {
                if attempts >= MAX_PARITY_SUBSET_ATTEMPTS {
                    break 'd1;
                }
                let subset =
                    build_swapped_subset(&eligible_parity, missing_count, &[drop_idx], &[pick_off]);
                if let Some(res) = try_subset(&subset, &mut attempts) {
                    return Some(res);
                }
            }
        }

        // Quick tail-window probe (`p-m..p`) when disjoint/distinct from `d <= 1`.
        let tail_dist = missing_count.min(spare);
        let mut tried_tail = false;
        if tail_dist >= 2 && attempts < MAX_PARITY_SUBSET_ATTEMPTS {
            tried_tail = true;
            if let Some(res) = try_subset(&eligible_parity[p - missing_count..p], &mut attempts) {
                return Some(res);
            }
        }

        // d = 2..=min(m, spare): full Vandermonde-stratified search (zero duplicates).
        'stratified: for d in 2..=tail_dist {
            let mut pick: Vec<usize> = (0..d).collect();
            loop {
                let mut drop: Vec<usize> = (0..d).collect();
                loop {
                    if attempts >= MAX_PARITY_SUBSET_ATTEMPTS {
                        break 'stratified;
                    }
                    let is_tail_combo = tried_tail
                        && d == tail_dist
                        && drop.iter().enumerate().all(|(i, &v)| v == i)
                        && pick
                            .iter()
                            .enumerate()
                            .all(|(i, &v)| v == spare - tail_dist + i);
                    if !is_tail_combo {
                        let subset =
                            build_swapped_subset(&eligible_parity, missing_count, &drop, &pick);
                        if let Some(res) = try_subset(&subset, &mut attempts) {
                            return Some(res);
                        }
                    }
                    if !next_combination(&mut drop, missing_count) {
                        break;
                    }
                }
                if !next_combination(&mut pick, spare) {
                    break;
                }
            }
        }
    }

    None
}

fn finalize_parity_recovery(
    n: usize,
    recovered_rows: Vec<[u8; 16]>,
    usable_data: &[(usize, [u8; 16], usize, Option<RsLineStatus>)],
    usable_parity: &[(usize, [u8; 16], Option<RsLineStatus>)],
    parity_map: &BTreeMap<usize, ParsedLine>,
) -> Option<(Zeroizing<Vec<u8>>, RecoveryReport)> {
    let mut padded_raw = Zeroizing::new(Vec::with_capacity(n * 16));
    for row in &recovered_rows {
        padded_raw.extend_from_slice(row);
    }

    // Determine exact unpadded raw byte length:
    // - If final line `n` was present and usable, use its observed byte length directly.
    // - Otherwise (final line `n` itself was missing/damaged and recovered via RS), infer
    //   exact length from PK6 v1 header & secret blob length fields and verify zero padding.
    let exact_len =
        if let Some(&(_, _, last_len, _)) = usable_data.iter().find(|&&(r, _, _, _)| r + 1 == n) {
            (n - 1) * 16 + last_len
        } else {
            infer_pk6_v1_exact_len(&padded_raw)?
        };

    if Backup::decode_raw(&padded_raw[..exact_len]).is_err() {
        return None;
    }

    // Recompute every present parity row from the verified recovered data so `usable_parity_lines`
    // only counts parity rows that genuinely match this backup (catching swapped labels or rows
    // copied from a different backup).
    let mut verified_parity_lines: Vec<usize> = Vec::new();
    let mut mismatched_parity_lines: Vec<usize> = Vec::new();
    let usable_parity_set: HashSet<usize> = usable_parity.iter().map(|&(j, _, _)| j + 1).collect();
    for &(j, row, _) in usable_parity {
        let p_seq = j + 1;
        if j < MAX_RS_ROWS
            && (MAX_RS_ROWS - j) >= n
            && rs_encode_parity_row(&recovered_rows, j) == row
        {
            verified_parity_lines.push(p_seq);
        } else {
            mismatched_parity_lines.push(p_seq);
        }
    }
    let verified_set: HashSet<usize> = verified_parity_lines.iter().copied().collect();

    let mut report = RecoveryReport {
        has_per_line_rs: true,
        usable_parity_lines: verified_parity_lines,
        damaged_parity_lines: parity_map
            .keys()
            .copied()
            .filter(|p_seq| !usable_parity_set.contains(p_seq))
            .collect(),
        mismatched_parity_lines,
        ..RecoveryReport::default()
    };
    let present_set: HashSet<usize> = usable_data.iter().map(|&(r, _, _, _)| r).collect();
    for r in 0..n {
        if !present_set.contains(&r) {
            report.parity_recovered_lines.push(r + 1);
        }
    }
    for &(r, _, _, opt_st) in usable_data {
        if let Some(st) = opt_st {
            record_line_status(&mut report, &format!("{:02}", r + 1), st);
        }
    }
    // Always report per-line repairs performed on verified parity lines so `inspect` surfaces
    // transcription errors even when all data lines were intact.
    for &(j, _, opt_st) in usable_parity {
        if verified_set.contains(&(j + 1))
            && let Some(st) = opt_st
        {
            record_line_status(&mut report, &format!("P{:02}", j + 1), st);
        }
    }
    padded_raw.truncate(exact_len);
    Some((padded_raw, report))
}

fn build_swapped_subset(
    eligible_parity: &[(usize, [u8; 16])],
    m: usize,
    drop: &[usize],
    pick: &[usize],
) -> Vec<(usize, [u8; 16])> {
    let mut subset = Vec::with_capacity(m);
    for (idx, &row) in eligible_parity[..m].iter().enumerate() {
        if !drop.contains(&idx) {
            subset.push(row);
        }
    }
    for &p_off in pick {
        subset.push(eligible_parity[m + p_off]);
    }
    subset
}

fn next_combination(indices: &mut [usize], n: usize) -> bool {
    let k = indices.len();
    if k == 0 || k > n {
        return false;
    }
    for i in (0..k).rev() {
        if indices[i] < n - k + i {
            indices[i] += 1;
            for j in i + 1..k {
                indices[j] = indices[j - 1] + 1;
            }
            return true;
        }
    }
    false
}

/// Detect structurally missing trailing data lines in a no-parity 16-byte-aligned PK6 v1 backup
/// (Case A and Mode 2) so truncated backups report the missing trailing line(s) instead of a
/// generic SHA-256 mismatch or falsely blaming an auto-repaired earlier line.
fn check_truncated_pk6_v1(
    raw: &[u8],
    found_lines: usize,
    all_lines_full_16: bool,
    byte_corrected_positions: &HashMap<usize, usize>,
) -> Option<Error> {
    let touched_byte = |offset: usize| -> bool {
        let seq = offset / 16 + 1;
        let col = offset % 16;
        byte_corrected_positions
            .get(&seq)
            .is_some_and(|&pos| pos == col)
    };

    if !all_lines_full_16
        || found_lines == 0
        || raw.len() != found_lines * 16
        || raw.len() < HEADER_LEN
        || raw[0..4] != MAGIC_V1
        || (0..8).any(touched_byte)
    {
        return None;
    }

    let flags = raw[4];
    if (flags & !FLAG_HAS_PRIMARY) != 0 || raw[6..8] != [0, 0] {
        return None;
    }
    let has_primary = (flags & FLAG_HAS_PRIMARY) != 0;
    let subkey_count = raw[5] as usize;
    let blob_count = usize::from(has_primary) + subkey_count;
    if blob_count == 0 {
        return None;
    }

    let mut pos = HEADER_LEN.checked_add(32usize.checked_mul(1 + subkey_count)?)?;
    if pos > raw.len() {
        let min_bytes = pos.checked_add(3usize.checked_mul(blob_count)?)?;
        return Some(build_incomplete_backup_error(
            found_lines,
            min_bytes.div_ceil(16),
            false,
        ));
    }

    for idx in 0..blob_count {
        if pos + 2 > raw.len() {
            let remaining = blob_count - idx;
            let min_bytes = pos.checked_add(3usize.checked_mul(remaining)?)?;
            return Some(build_incomplete_backup_error(
                found_lines,
                min_bytes.div_ceil(16),
                false,
            ));
        }
        if touched_byte(pos) || touched_byte(pos + 1) {
            return None;
        }
        let len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
        if len == 0 {
            return None;
        }
        pos = pos.checked_add(2 + len)?;
    }

    if pos > raw.len() {
        let expected_lines = pos.div_ceil(16);
        if expected_lines > found_lines {
            return Some(build_incomplete_backup_error(
                found_lines,
                expected_lines,
                true,
            ));
        }
    }
    None
}

fn build_incomplete_backup_error(found_lines: usize, expected_lines: usize, exact: bool) -> Error {
    let first_missing = found_lines + 1;
    let mut reason = if exact {
        format!("incomplete backup: expected {expected_lines} data lines, found {found_lines}")
    } else {
        format!(
            "incomplete backup: expected at least {expected_lines} data lines, found {found_lines}"
        )
    };
    if exact {
        let missing = expected_lines - found_lines;
        if missing <= 8 {
            for seq in first_missing..=expected_lines {
                let _ = write!(reason, "\n  line {seq:02}: missing");
            }
        } else {
            let _ = write!(
                reason,
                "\n  lines {first_missing:02}..{expected_lines:02}: missing ({missing} lines)"
            );
        }
    } else {
        let _ = write!(reason, "\n  lines {first_missing:02}..: missing");
    }
    Error::Base16LineError {
        line_number: first_missing,
        reason,
    }
}

fn record_line_status(report: &mut RecoveryReport, label: &str, status: RsLineStatus) {
    match status {
        RsLineStatus::Clean => {}
        RsLineStatus::ByteCorrected { .. } => {
            report.byte_corrected_lines.push(label.to_string());
        }
        RsLineStatus::ErasuresRecovered { count } => {
            report
                .erasure_recovered_lines
                .push((label.to_string(), count));
        }
    }
}

/// Infer the exact unpadded byte length of a recovered 16-byte-padded PK6 v1 raw payload by
/// walking its header and `u16_be` secret blob length fields, and verifying that trailing padding
/// bytes are all `0x00`.
fn infer_pk6_v1_exact_len(padded: &[u8]) -> Option<usize> {
    if padded.len() < 51 || padded[0..4] != MAGIC_V1 {
        return None;
    }
    let flags = padded[4];
    if (flags & !FLAG_HAS_PRIMARY) != 0 || padded[6..8] != [0, 0] {
        return None;
    }
    let has_primary = (flags & FLAG_HAS_PRIMARY) != 0;
    let subkey_count = padded[5] as usize;
    let blob_count = usize::from(has_primary) + subkey_count;
    if blob_count == 0 {
        return None;
    }

    let mut pos = HEADER_LEN + 32usize.checked_mul(1 + subkey_count)?;
    for _ in 0..blob_count {
        if pos + 2 > padded.len() {
            return None;
        }
        let len = u16::from_be_bytes([padded[pos], padded[pos + 1]]) as usize;
        if len == 0 {
            return None;
        }
        pos = pos.checked_add(2 + len)?;
        if pos > padded.len() {
            return None;
        }
    }

    // Padding on the final 16-byte row must be strictly < 16 zero bytes.
    if padded.len() - pos >= 16 || !padded[pos..].iter().all(|&b| b == 0) {
        return None;
    }
    Some(pos)
}

fn decode_hex_line_with_rs3(
    hex_only: &str,
) -> std::result::Result<(Vec<u8>, RsLineStatus), String> {
    if hex_only.len() % 2 != 0 {
        let len = hex_only.len();
        return if matches!(len, 37 | 39) {
            Err(format!(
                "odd number of hex digits ({len}; a full 16-byte line has 38 hex digits including the 6-char RS suffix)"
            ))
        } else {
            Err(format!(
                "odd number of hex digits ({len}; each byte is 2 hex digits plus 6 hex digits for the RS suffix)"
            ))
        };
    }
    if hex_only.len() < 8 {
        return Err(
            "line too short (must contain at least 1 data byte and 6-char RS parity; a full 16-byte line has 38 hex digits)".into(),
        );
    }
    let byte_len = hex_only.len() / 2;
    if byte_len > MAX_RS_ROWS {
        return Err(format!(
            "line too long ({byte_len} bytes; GF(2^8) RS limit is {MAX_RS_ROWS} bytes)"
        ));
    }

    let mut cw = Vec::with_capacity(byte_len);
    let mut erasures: Vec<usize> = Vec::new();
    // Optional half-byte constraints: `(byte_pos, mask, expected_value)` when user wrote `?A` or `A?`.
    let mut nibble_constraints: Vec<(usize, u8, u8)> = Vec::new();

    for (idx, pair) in hex_only.as_bytes().chunks_exact(2).enumerate() {
        match (pair[0], pair[1]) {
            (b'?', b'?') => {
                erasures.push(idx);
                cw.push(0);
            }
            (b'?', lo) => {
                let lo_val = hex_nibble(lo).ok_or_else(|| format_invalid_hex_char(lo as char))?;
                erasures.push(idx);
                nibble_constraints.push((idx, 0x0F, lo_val));
                cw.push(0);
            }
            (hi, b'?') => {
                let hi_val = hex_nibble(hi).ok_or_else(|| format_invalid_hex_char(hi as char))?;
                erasures.push(idx);
                nibble_constraints.push((idx, 0xF0, hi_val << 4));
                cw.push(0);
            }
            (hi, lo) => {
                let hi_val = hex_nibble(hi).ok_or_else(|| format_invalid_hex_char(hi as char))?;
                let lo_val = hex_nibble(lo).ok_or_else(|| format_invalid_hex_char(lo as char))?;
                cw.push((hi_val << 4) | lo_val);
            }
        }
    }

    let status = rs3_decode_in_place(&mut cw, &erasures).map_err(|e| match e {
        RsLineError::InvalidLength(n) => format!("invalid Reed-Solomon line length ({n} bytes)"),
        RsLineError::TooManyErasures(c) => format!(
            "Reed-Solomon line has {c} erased bytes (per-line RS(L+3, L) can recover at most 3)"
        ),
        RsLineError::Uncorrectable => {
            "Reed-Solomon checksum error (2+ corrupted bytes; hint: replace uncertain hex digits with '?' to recover up to 3 bytes/line)".into()
        }
    })?;

    for (pos, mask, expected) in nibble_constraints {
        if (cw[pos] & mask) != expected {
            return Err(
                "Reed-Solomon erasure recovery did not match known hex digit on this line (check other digits on this line, or mark uncertain digits with '?')".into(),
            );
        }
    }

    let data_len = byte_len - 3;
    Ok((cw[..data_len].to_vec(), status))
}

fn format_invalid_hex_char(bad: char) -> String {
    let hint = match bad {
        'O' | 'o' => Some("did you mean '0'?"),
        'I' | 'i' | 'l' | 'L' => Some("did you mean '1'?"),
        'S' | 's' => Some("did you mean '5'?"),
        'G' | 'g' => Some("did you mean '6'?"),
        'Z' | 'z' => Some("did you mean '2'?"),
        '\u{FF1A}' => Some("full-width colon; replace with ASCII ':'"),
        '\u{FF1F}' => Some("full-width question mark; replace with ASCII '?'"),
        _ => None,
    };
    match hint {
        Some(h) => format!("invalid hex character '{bad}' ({h})"),
        None => format!("invalid hex character '{bad}'"),
    }
}

fn format_miscorrection_error(repaired_lines: &[usize]) -> String {
    if repaired_lines.len() <= 1 {
        "Reed-Solomon line auto-correction failed global SHA-256 verification (line likely has 3+ corrupted bytes; check it against the paper or mark uncertain digits with '?')".into()
    } else {
        let list: Vec<String> = repaired_lines.iter().map(|n| n.to_string()).collect();
        format!(
            "Reed-Solomon line auto-correction failed global SHA-256 verification (one of auto-corrected lines {} likely has 3+ corrupted bytes; check them against the paper)",
            list.join(", ")
        )
    }
}

fn build_multi_line_error(errors: Vec<(usize, String)>) -> Error {
    let mut iter = errors.into_iter();
    let (first_line, first_reason) = iter.next().expect("non-empty error list");
    let rest: Vec<(usize, String)> = iter.collect();
    if rest.is_empty() {
        return Error::Base16LineError {
            line_number: first_line,
            reason: first_reason,
        };
    }
    let mut reason = first_reason;
    let _ = write!(reason, "\n{} additional line error(s) found:", rest.len());
    for (ln, msg) in rest {
        let _ = write!(reason, "\n  line {ln}: {msg}");
    }
    Error::Base16LineError {
        line_number: first_line,
        reason,
    }
}

/// Attempt to infer the exact expected total data line count of a partially present PK6 v1
/// backup by walking its header (line 01) and `BE16(|sec_j|)` blob length fields across any
/// intact/repaired data lines. Returns `None` if any required structural byte is unavailable.
fn infer_expected_lines_from_partial_data(data_map: &BTreeMap<usize, ParsedLine>) -> Option<usize> {
    let get_byte = |offset: usize| -> Option<u8> {
        let seq = offset / 16 + 1;
        let col = offset % 16;
        match data_map.get(&seq) {
            Some(ParsedLine::Clean(b) | ParsedLine::Repaired(b, _)) if col < b.len() => {
                Some(b[col])
            }
            _ => None,
        }
    };

    for (i, &expected) in MAGIC_V1.iter().enumerate() {
        if get_byte(i)? != expected {
            return None;
        }
    }
    let flags = get_byte(4)?;
    if (flags & !FLAG_HAS_PRIMARY) != 0 || get_byte(6)? != 0 || get_byte(7)? != 0 {
        return None;
    }
    let has_primary = (flags & FLAG_HAS_PRIMARY) != 0;
    let subkey_count = get_byte(5)? as usize;
    let blob_count = usize::from(has_primary) + subkey_count;
    if blob_count == 0 {
        return None;
    }

    let mut pos = HEADER_LEN.checked_add(32usize.checked_mul(1 + subkey_count)?)?;
    for _ in 0..blob_count {
        let hi = get_byte(pos)?;
        let lo = get_byte(pos + 1)?;
        let len = u16::from_be_bytes([hi, lo]) as usize;
        if len == 0 {
            return None;
        }
        pos = pos.checked_add(2 + len)?;
    }

    let expected_lines = pos.div_ceil(16);
    let max_seen_data = data_map.keys().copied().max().unwrap_or(0);
    if !(4..=MAX_RS_ROWS).contains(&expected_lines) || expected_lines < max_seen_data {
        return None;
    }
    Some(expected_lines)
}

fn build_parity_recovery_error(
    data_map: &BTreeMap<usize, ParsedLine>,
    parity_map: &BTreeMap<usize, ParsedLine>,
) -> Error {
    let mut usable_parity: Vec<usize> = Vec::new();
    let mut damaged_parity: Vec<(usize, String)> = Vec::new();
    for (&p_seq, line) in parity_map {
        match line {
            ParsedLine::Clean(_) | ParsedLine::Repaired(_, _) => usable_parity.push(p_seq),
            ParsedLine::Damaged(reason) => damaged_parity.push((p_seq, reason.clone())),
        }
    }

    let max_seen_data = data_map.keys().copied().max().unwrap_or(0);
    let observed_short_final = max_seen_data >= 4
        && matches!(
            data_map.get(&max_seen_data),
            Some(ParsedLine::Clean(b) | ParsedLine::Repaired(b, _)) if b.len() < 16
        );
    let inferred_total_lines = infer_expected_lines_from_partial_data(data_map);
    let (scan_end, trailing_unknown) = if let Some(expected_n) = inferred_total_lines {
        (expected_n, false)
    } else if observed_short_final {
        (max_seen_data, false)
    } else {
        (max_seen_data.max(4), true)
    };

    let mut data_issues: Vec<(usize, String)> = Vec::new();
    for seq in 1..=scan_end {
        match data_map.get(&seq) {
            None => data_issues.push((seq, "missing".into())),
            Some(ParsedLine::Damaged(reason)) => data_issues.push((seq, reason.clone())),
            Some(ParsedLine::Clean(b) | ParsedLine::Repaired(b, _))
                if b.len() < 16 && seq < scan_end =>
            {
                data_issues.push((
                    seq,
                    format!(
                        "short non-final data line ({} bytes; expected 16 bytes in parity mode)",
                        b.len()
                    ),
                ));
            }
            Some(ParsedLine::Clean(_) | ParsedLine::Repaired(_, _)) => {}
        }
    }

    let first_line_number = data_issues.first().map_or(1, |(seq, _)| *seq);
    let usable_count = usable_parity.len();
    let bad_count = data_issues.len();

    let mut msg = String::new();
    if bad_count > usable_count {
        let gap = bad_count - usable_count;
        let bad_labels: Vec<String> = data_issues
            .iter()
            .map(|(seq, _)| format!("{seq:02}"))
            .collect();
        let count_prefix = if trailing_unknown { "at least " } else { "" };
        let list_suffix = if trailing_unknown {
            format!("; trailing lines after {scan_end:02} may also be missing")
        } else {
            String::new()
        };
        if usable_count > 0 {
            let _ = write!(
                msg,
                "cannot recover backup: {count_prefix}{bad_count} data line(s) damaged/missing ({}{list_suffix}), but only {usable_count} valid parity line(s) available ({})",
                bad_labels.join(", "),
                format_parity_index_list(&usable_parity)
            );
        } else {
            let _ = write!(
                msg,
                "cannot recover backup: {count_prefix}{bad_count} data line(s) damaged/missing ({}{list_suffix}), and 0 valid parity line(s) available",
                bad_labels.join(", ")
            );
        }
        for (seq, reason) in &data_issues {
            let _ = write!(msg, "\n  line {seq:02}: {reason}");
        }
        for (p_seq, reason) in &damaged_parity {
            let _ = write!(msg, "\n  line P{p_seq:02}: {reason}");
        }
        let trailing_note = if trailing_unknown {
            format!(" (plus any missing trailing lines after {scan_end:02})")
        } else {
            String::new()
        };
        if damaged_parity.is_empty() {
            let gap_phrase = if trailing_unknown {
                format!("at least {gap}")
            } else {
                format!("any {gap}")
            };
            let _ = write!(
                msg,
                "\nhint: fix or recover {gap_phrase} line(s) above{trailing_note} so cross-line parity can reconstruct the remaining {usable_count}"
            );
        } else if usable_count > 0 {
            let gap_phrase = if trailing_unknown {
                format!("at least {gap}")
            } else {
                format!("any {gap}")
            };
            let _ = write!(
                msg,
                "\nhint: fix or recover {gap_phrase} line(s) above (including damaged parity lines){trailing_note} so cross-line parity can reconstruct the rest"
            );
        } else {
            let gap_phrase = if trailing_unknown {
                format!("at least {gap}")
            } else {
                format!("{gap}")
            };
            let _ = write!(
                msg,
                "\nhint: fix {gap_phrase} data line(s) above{trailing_note} (each damaged parity line you fix restores +1 line of recovery capacity)"
            );
        }
    } else {
        let spare = usable_count - bad_count;
        let _ = write!(
            msg,
            "cannot recover backup with {usable_count} valid parity line(s) ({}): global SHA-256 verification failed across candidate reconstructions",
            format_parity_index_list(&usable_parity)
        );
        for (seq, reason) in &data_issues {
            let _ = write!(msg, "\n  line {seq:02}: {reason}");
        }
        for (p_seq, reason) in &damaged_parity {
            let _ = write!(msg, "\n  line P{p_seq:02}: {reason}");
        }
        let _ = write!(
            msg,
            "\nhint: check for more than {spare} missing trailing line(s), swapped line numbers, or tampered/mismatched data/parity lines"
        );
    }

    Error::Base16LineError {
        line_number: first_line_number,
        reason: msg,
    }
}

/// Format a sorted slice of 1-based parity line indices concisely (`P01..P04` if contiguous,
/// otherwise `P01, P03, P04`).
pub fn format_parity_index_list(indices: &[usize]) -> String {
    if indices.is_empty() {
        return String::new();
    }
    if indices.len() == 1 {
        return format!("P{:02}", indices[0]);
    }
    let is_contiguous = indices.windows(2).all(|w| w[1] == w[0] + 1);
    if is_contiguous && indices.len() >= 3 {
        format!("P{:02}..P{:02}", indices[0], indices[indices.len() - 1])
    } else {
        indices
            .iter()
            .map(|n| format!("P{n:02}"))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn decode_hex_pairs(hex_only: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(hex_only.len() / 2);
    for pair in hex_only.as_bytes().chunks_exact(2) {
        let hi = hex_nibble(pair[0]).expect("validated ASCII hex");
        let lo = hex_nibble(pair[1]).expect("validated ASCII hex");
        bytes.push((hi << 4) | lo);
    }
    bytes
}

/// Automatically detect whether `input` is `raw` PK6 binary or `base16` PK6 text and decode it.
pub fn decode_auto(input: &[u8]) -> Result<(Backup, BackupFormat)> {
    let (backup, fmt, _) = decode_auto_with_report(input)?;
    Ok((backup, fmt))
}

/// Automatically detect `raw` vs `base16` PK6 input, decode it, and return any RS recovery report.
pub fn decode_auto_with_report(input: &[u8]) -> Result<(Backup, BackupFormat, RecoveryReport)> {
    if input.starts_with(&MAGIC_V1) {
        let backup = Backup::decode_raw(input)?;
        return Ok((backup, BackupFormat::Raw, RecoveryReport::default()));
    }
    let text = std::str::from_utf8(input).map_err(|_| {
        Error::InvalidFormat("input is neither PK6 raw binary nor valid UTF-8 base16".into())
    })?;
    let (raw, report) = decode_base16_to_raw_with_report(text)?;
    let backup = Backup::decode_raw(&raw)?;
    Ok((backup, BackupFormat::Base16, report))
}

/// Format a 32-byte fingerprint as 64 uppercase hex characters without spaces.
pub fn format_fpr_compact(fpr: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for &b in fpr {
        let _ = write!(s, "{b:02X}");
    }
    s
}

/// Format a 32-byte fingerprint in 4-hex-char groups (matching `sq` display style).
pub fn format_fpr_grouped(fpr: &[u8; 32]) -> String {
    let mut s = String::with_capacity(79);
    for (i, pair) in fpr.chunks_exact(2).enumerate() {
        if i > 0 {
            s.push(' ');
        }
        let _ = write!(s, "{:02X}{:02X}", pair[0], pair[1]);
    }
    s
}

fn write_base16_line(out: &mut String, label: &str, bytes: &[u8]) {
    // 16 bytes formatted in 2-byte groups = 8 groups * 4 chars + 7 spaces = 39 chars.
    const DATA_COL_WIDTH: usize = 39;

    let mut hex_col = String::with_capacity(DATA_COL_WIDTH);
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 && i % 2 == 0 {
            hex_col.push(' ');
        }
        let _ = write!(hex_col, "{b:02X}");
    }

    let [p0, p1, p2] = rs3_parity(bytes);
    let _ = writeln!(
        out,
        "{label}: {hex_col:<DATA_COL_WIDTH$}  {p0:02X}{p1:02X}{p2:02X}"
    );
}

fn read_secret_blob(
    data: &[u8],
    pos: &mut usize,
    payload_end: usize,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    if *pos + 2 > payload_end {
        return Err(Error::InvalidFormat(format!(
            "truncated secret length for {label}"
        )));
    }
    let len = u16::from_be_bytes([data[*pos], data[*pos + 1]]) as usize;
    *pos += 2;
    if len == 0 {
        return Err(Error::InvalidFormat(format!(
            "zero-length secret blob for {label}"
        )));
    }
    if *pos + len > payload_end {
        return Err(Error::InvalidFormat(format!(
            "truncated secret data for {label}: need {len} bytes, only {} remain",
            payload_end - *pos
        )));
    }
    let sec = Zeroizing::new(data[*pos..*pos + len].to_vec());
    *pos += len;
    Ok(sec)
}

fn compute_header_checksum(header_prefix: &[u8], body: &[u8]) -> [u8; 8] {
    let mut hasher = Sha256::new();
    hasher.update(header_prefix);
    hasher.update(body);
    let digest = hasher.finalize();
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn test_base16_and_raw_exact_bijection() {
        let backup = sample_backup();
        let raw = backup.encode_raw().unwrap();
        let b16 = backup.encode_base16(None).unwrap();

        // Check that primary fingerprint appears cleanly on lines 02 and 03.
        assert!(b16.contains("02: 4A4A 4A4A 4A4A 4A4A 4A4A 4A4A 4A4A 4A4A"));
        assert!(b16.contains("03: 4A4A 4A4A 4A4A 4A4A 4A4A 4A4A 4A4A 4A4A"));
        // Check self-contained manual recovery appendix appears after all data lines.
        let data_pos = b16.find("# Secret Key Data").unwrap();
        let spec_pos = b16
            .find("# --- Format & Manual Recovery Specification ---")
            .unwrap();
        assert!(spec_pos > data_pos);
        assert!(b16.contains("# Damaged? Use '?' for illegible hex digits (up to 3 octets/line)."));
        assert!(b16.contains("strip the last 3 octets of each numbered data line"));
        assert!(b16.contains("v6 FPR = SHA-256(0x9B || BE32(|pub|) || pub)"));

        let (raw_from_b16, report) = decode_base16_to_raw_with_report(&b16).unwrap();
        assert!(report.is_clean());
        assert_eq!(&*raw_from_b16, &*raw);

        let (decoded_raw, fmt_raw) = decode_auto(&raw).unwrap();
        assert_eq!(fmt_raw, BackupFormat::Raw);
        assert_eq!(decoded_raw.primary_fpr, backup.primary_fpr);
        assert_eq!(decoded_raw.subkeys.len(), 2);

        let (decoded_b16, fmt_b16) = decode_auto(b16.as_bytes()).unwrap();
        assert_eq!(fmt_b16, BackupFormat::Base16);
        assert_eq!(decoded_b16.primary_fpr, backup.primary_fpr);
        assert_eq!(
            decoded_b16.primary_secret.as_deref(),
            backup.primary_secret.as_deref()
        );
    }

    #[test]
    fn test_base16_auto_corrects_single_byte_and_pinpoints_two_byte_tamper() {
        let backup = sample_backup();
        let raw = backup.encode_raw().unwrap();
        let b16 = backup.encode_base16(None).unwrap();

        // 1-byte typo on line 04 auto-corrects seamlessly!
        let typo1 = b16.replacen("04: E1E1", "04: E1E0", 1);
        let (repaired_raw, report) = decode_base16_to_raw_with_report(&typo1).unwrap();
        assert_eq!(&*repaired_raw, &*raw);
        assert_eq!(report.byte_corrected_lines, vec!["04"]);

        // 2-byte error on line 04 is guaranteed uncorrectable and pinpoints line 4!
        let typo2 = b16.replacen("04: E1E1", "04: E0E0", 1);
        let err = decode_base16_to_raw(&typo2).unwrap_err();
        match err {
            Error::Base16LineError {
                line_number,
                reason,
            } => {
                assert_eq!(line_number, 4);
                assert!(reason.contains("Reed-Solomon"));
            }
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn test_base16_recovers_question_mark_erasures_per_line() {
        let backup = sample_backup();
        let raw = backup.encode_raw().unwrap();
        let b16 = backup.encode_base16(None).unwrap();

        // Mark 3 unreadable bytes (including a half-byte `?`!) on line 04.
        let erased = b16.replacen("04: E1E1 E1E1", "04: ???? ?1E1", 1);
        let (repaired_raw, report) = decode_base16_to_raw_with_report(&erased).unwrap();
        assert_eq!(&*repaired_raw, &*raw);
        assert_eq!(report.erasure_recovered_lines, vec![("04".to_string(), 3)]);
    }

    #[test]
    fn test_base16_catches_missing_line_without_parity() {
        let backup = sample_backup();
        let b16 = backup.encode_base16(None).unwrap();
        let dropped: String = b16
            .lines()
            .filter(|l| !l.starts_with("03:"))
            .map(|l| format!("{l}\n"))
            .collect();
        let err = decode_base16_to_raw(&dropped).unwrap_err();
        assert!(matches!(err, Error::Base16LineError { line_number: 3, .. }));
    }

    #[test]
    fn test_base16_cross_line_parity_recovers_header_middle_and_final_short_line() {
        let backup = sample_backup();
        let raw = backup.encode_raw().unwrap();
        let meta = Base16Meta {
            has_unencrypted: false,
            parity_lines: 3,
        };
        let b16 = backup.encode_base16(Some(&meta)).unwrap();

        let last_data_seq = raw.len().div_ceil(16);
        let last_prefix = format!("{last_data_seq:02}:");

        // Drop line 01 (Header!), line 04 (middle), AND the final short line simultaneously!
        let damaged: String = b16
            .lines()
            .filter(|l| {
                !l.starts_with("01:") && !l.starts_with("04:") && !l.starts_with(&last_prefix)
            })
            .map(|l| format!("{l}\n"))
            .collect();

        let (recovered_raw, report) = decode_base16_to_raw_with_report(&damaged).unwrap();
        assert_eq!(&*recovered_raw, &*raw);
        assert_eq!(report.parity_recovered_lines, vec![1, 4, last_data_seq]);
    }

    #[test]
    fn test_base16_chunks_secret_and_parity_lines_every_four_rows() {
        // 80 bytes secret tail -> 2 + 80 = 82 bytes -> 6 data lines in Secret Key Data
        // (lines 04..07, blank line, lines 08..09) + 5 parity lines (P01..P04, blank line, P05).
        let backup = Backup {
            primary_fpr: [0x11u8; 32],
            primary_secret: Some(Zeroizing::new(
                std::iter::once(0xFD).chain(vec![0xAB; 79]).collect(),
            )),
            subkeys: vec![],
        };
        let meta = Base16Meta {
            has_unencrypted: false,
            parity_lines: 5,
        };
        let b16 = backup.encode_base16(Some(&meta)).unwrap();

        assert!(b16.contains("# Date: ____________ | Passphrase hint:"));
        assert!(b16.contains(
            "# Damaged? Use '?' for illegible hex (up to 3 octets/line) or omit lost lines."
        ));
        assert!(!b16.contains("UNENCRYPTED"));

        let lines: Vec<&str> = b16.lines().collect();
        let l07_idx = lines.iter().position(|l| l.starts_with("07:")).unwrap();
        assert_eq!(lines[l07_idx + 1], "");
        assert!(lines[l07_idx + 2].starts_with("08:"));

        let p04_idx = lines.iter().position(|l| l.starts_with("P04:")).unwrap();
        assert_eq!(lines[p04_idx + 1], "");
        assert!(lines[p04_idx + 2].starts_with("P05:"));

        // Ensure chunked output round-trips cleanly.
        let (decoded_raw, report) = decode_base16_to_raw_with_report(&b16).unwrap();
        assert!(report.is_clean());
        assert_eq!(&*decoded_raw, &*backup.encode_raw().unwrap());
    }

    #[test]
    fn test_raw_catches_checksum_mismatch() {
        let backup = sample_backup();
        let mut raw = backup.encode_raw().unwrap();
        raw[10] ^= 0x01;
        let err = Backup::decode_raw(&raw).unwrap_err();
        assert!(matches!(err, Error::ChecksumMismatch { .. }));
    }
}
