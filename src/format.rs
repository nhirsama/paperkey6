use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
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
    /// Line labels (e.g. `"04"`, `"P01"`, or physical line number for unnumbered input) where 1 byte was
    /// auto-corrected in place by per-line `RS(L+3, L)`.
    pub byte_corrected_lines: Vec<String>,
    /// `(line_label, erased_bytes)` where `1..=3` `?`/`??` byte erasures were recovered per-line.
    pub erasure_recovered_lines: Vec<(String, usize)>,
    /// 1-based data line numbers completely reconstructed from cross-line `P01..PK` RS parity rows.
    pub parity_recovered_lines: Vec<usize>,
    /// A failed digest triggered a single retry without automatically corrected rows.
    pub used_fallback: bool,
    /// At least one supplied data row carried a per-line RS suffix.
    pub has_per_line_rs: bool,
    /// Sorted 1-based indices of verified usable cross-line Cauchy RS parity lines (`P01..PK`)
    /// whose content matches the recovered data rows.
    pub usable_parity_lines: Vec<usize>,
    /// Sorted 1-based indices of cross-line parity lines that failed per-line RS decoding (or were
    /// excluded on the anti-miscorrection retry).
    pub damaged_parity_lines: Vec<usize>,
    /// Only some supplied data rows carried an RS suffix.
    pub partial_per_line_rs: bool,
    /// Printed zero-padded width of data line labels (`0` for unnumbered physical line numbers).
    pub data_label_width: usize,
    /// Printed zero-padded width of parity line labels (e.g. `2` for `P01`, `3` for `P001`).
    pub parity_label_width: usize,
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
    /// - `[6..8]`   Total raw length in octets (`0x0000` = undeclared)
    /// - `[8..16]`  Checksum: `SHA-256(header[0..8] || fingerprints || secrets)[0..8]`
    /// - `[16..48]` Primary key 32-byte v6 SHA-256 fingerprint
    /// - `K * 32`   Subkey 32-byte v6 SHA-256 fingerprints
    /// - If `has_primary`: `u16_be(len) || primary_secret`
    /// - For each subkey: `u16_be(len) || subkey_secret`
    pub fn encode_raw(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.validate()?;

        let raw_len = self.raw_len();
        let mut out = Zeroizing::new(Vec::with_capacity(raw_len));
        out.extend_from_slice(&MAGIC_V1);
        let flags = if self.primary_secret.is_some() {
            FLAG_HAS_PRIMARY
        } else {
            0
        };
        out.push(flags);
        out.push(self.subkeys.len() as u8);
        out.extend_from_slice(&u16::try_from(raw_len).unwrap_or(0).to_be_bytes());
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
        if let Some(len) = declared_length(data)
            && len != data.len()
        {
            return Err(Error::InvalidFormat(format!(
                "total length mismatch: header declares {len} bytes, found {}",
                data.len()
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
        if parity_lines > 0 && parity_lines > MAX_RS_ROWS.saturating_sub(total_data_lines) {
            return Err(Error::InvalidFormat(format!(
                "cannot encode {parity_lines} RS parity lines for {total_data_lines} data lines: \
                 GF(2^8) single-block limit is {MAX_RS_ROWS} total lines (max {} parity lines for this backup)",
                MAX_RS_ROWS.saturating_sub(total_data_lines)
            )));
        }

        const PAPER_WIDTH: usize = 80;
        const DATA_COL_WIDTH: usize = 39;

        let seq_width = label_width(total_data_lines);
        let p_width = label_width(parity_lines);
        let label_col_width = if parity_lines > 0 {
            seq_width.max(1 + p_width)
        } else {
            seq_width
        };
        // Center the key block within PAPER_WIDTH columns ("<label>: <39 hex>  <6 RS>").
        let key_line_width = label_col_width + 2 + DATA_COL_WIDTH + 2 + 6;
        let indent = " ".repeat(PAPER_WIDTH.saturating_sub(key_line_width) / 2);

        let mut out = Zeroizing::new(String::with_capacity(
            (raw.len() + parity_lines * 16) * 4
                + (total_data_lines + parity_lines + 8) * indent.len()
                + 512,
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

        let _ = writeln!(out, "{indent}# Header (16 octets)");
        write_base16_line(
            &mut out,
            &indent,
            label_col_width,
            &format!("{line_no:0seq_width$}"),
            header_slice,
        );
        line_no += 1;

        let _ = writeln!(out);
        let _ = writeln!(out, "{indent}# Primary Fingerprint (32 octets)");
        for chunk in primary_fpr_slice.chunks(16) {
            write_base16_line(
                &mut out,
                &indent,
                label_col_width,
                &format!("{line_no:0seq_width$}"),
                chunk,
            );
            line_no += 1;
        }

        for idx in 0..subkey_count {
            let start = subkeys_fpr_start + idx * 32;
            let _ = writeln!(out);
            let _ = writeln!(out, "{indent}# Subkey {} Fingerprint (32 octets)", idx + 1);
            for chunk in raw[start..start + 32].chunks(16) {
                write_base16_line(
                    &mut out,
                    &indent,
                    label_col_width,
                    &format!("{line_no:0seq_width$}"),
                    chunk,
                );
                line_no += 1;
            }
        }

        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "{indent}# Secret Key Data ({} octets)",
            secrets_slice.len()
        );
        for (idx, chunk) in secrets_slice.chunks(16).enumerate() {
            if idx > 0 && idx % 4 == 0 {
                let _ = writeln!(out);
            }
            write_base16_line(
                &mut out,
                &indent,
                label_col_width,
                &format!("{line_no:0seq_width$}"),
                chunk,
            );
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
                "{indent}# Cross-line RS Parity (recovers any {parity_lines} lost {lost_word})"
            );
            for j in 0..parity_lines {
                if j > 0 && j % 4 == 0 {
                    let _ = writeln!(out);
                }
                let p_row = rs_encode_parity_row(&data_rows, j);
                let label = format!("P{:0p_width$}", j + 1);
                write_base16_line(&mut out, &indent, label_col_width, &label, &p_row);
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
        let _ = writeln!(
            out,
            "# d)  2 octets: Total raw length in octets (0x0000 = undeclared)"
        );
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

    fn raw_len(&self) -> usize {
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

fn declared_length(header: &[u8]) -> Option<usize> {
    let len = u16::from_be_bytes(header.get(6..8)?.try_into().ok()?);
    (len != 0).then_some(usize::from(len))
}

fn label_width(count: usize) -> usize {
    (count.max(1).ilog10() as usize + 1).max(2)
}

fn line_error(line_number: usize, reason: impl Into<String>) -> Error {
    Error::Base16LineError {
        line_number,
        reason: reason.into(),
    }
}

/// Decode standard printed rows or a manual transcription (DESIGN §2).
pub fn decode_base16_to_raw(text: &str) -> Result<Zeroizing<Vec<u8>>> {
    decode_base16_to_raw_with_report(text).map(|(raw, _)| raw)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Suffixes {
    None,
    All,
    Marked,
}

struct Record<'a> {
    seq: usize,
    // Physical line for unnumbered input; printed number otherwise.
    location: usize,
    text: &'a str,
}

// Only the printed range is needed when neither end of the backup survives.
// Never use a comment to override a length recovered from the data.
fn printed_row_count(line: &str) -> Option<usize> {
    let mut fields = line.strip_prefix("# Keys:")?.split('|');
    let bytes: usize = fields
        .nth(1)?
        .trim()
        .strip_suffix(" octets")?
        .parse()
        .ok()?;
    let range_field = fields.next()?.trim();
    let range_field = range_field
        .strip_prefix("Data:")
        .unwrap_or(range_field)
        .trim();
    let range = range_field.split_whitespace().next()?;
    let (start, end) = range.split_once("..")?;
    let n: usize = end.parse().ok()?;
    (start.parse::<usize>().ok()? == 1 && n == bytes.div_ceil(16) && (4..MAX_RS_ROWS).contains(&n))
        .then_some(n)
}

fn is_parity_colon(bytes: &[u8], colon: usize) -> bool {
    let mut k = colon;
    while k > 0 && bytes[k - 1].is_ascii_digit() {
        k -= 1;
    }
    k < colon && k > 0 && matches!(bytes[k - 1], b'P' | b'p')
}

fn find_parity_start(stream: &str) -> usize {
    let bytes = stream.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if !matches!(b, b'P' | b'p') {
            continue;
        }
        let mut j = i + 1;
        while j < bytes.len() && bytes[j].is_ascii_digit() {
            j += 1;
        }
        if j == i + 1 || bytes.get(j) != Some(&b':') {
            continue;
        }
        // Only treat `[Pp]<digits>:` as the parity section start if no bare data
        // label follows it; otherwise `'P'` was a typo inside a data row.
        let later_colons_are_parity = bytes[j + 1..]
            .iter()
            .enumerate()
            .filter(|&(_, &c)| c == b':')
            .all(|(off, _)| is_parity_colon(bytes, j + 1 + off));
        if later_colons_are_parity {
            return i;
        }
    }
    stream.len()
}

/// Decode a Base16 document and report the local repairs and parity rows used.
pub fn decode_base16_to_raw_with_report(
    text: &str,
) -> Result<(Zeroizing<Vec<u8>>, RecoveryReport)> {
    let mut stream = Zeroizing::new(String::with_capacity(text.len()));
    let mut ends = Vec::new();
    let mut printed_n = None;
    for (i, line) in text.lines().enumerate() {
        let line = trim_transparent(line);
        if line.starts_with('#') {
            printed_n = printed_n.or_else(|| printed_row_count(line));
        } else if !line.is_empty() {
            stream.extend(line.chars().filter(|&c| !is_transparent(c)));
            ends.push((stream.len(), i + 1));
        }
    }
    if stream.is_empty() {
        return Err(Error::InvalidFormat(
            "no base16 data lines found in input".into(),
        ));
    }
    let (data, parity) = stream.split_at(find_parity_start(&stream));
    let (parity_records, p_width) = parity_records(parity)?;
    let marked = stream.contains('*');
    let numbered = data.contains(':');
    let (records, mode) = if numbered || data.is_empty() {
        let records = numbered_records(data, !parity_records.is_empty())?;
        // Infer suffix presence by majority across all full 16-byte rows (non-final data rows,
        // row 01, and parity rows) so a length typo in row 01 is attributed to row 01.
        let last_seq = records.last().map_or(0, |r| r.seq);
        let (mut n32, mut n38) = (0usize, 0usize);
        for r in records
            .iter()
            .filter(|r| r.seq == 1 || r.seq < last_seq)
            .chain(parity_records.iter())
        {
            match r.text.len() {
                32 => n32 += 1,
                38 => n38 += 1,
                _ => {}
            }
        }
        let mode = if marked {
            Suffixes::Marked
        } else if n32 > n38 {
            Suffixes::None
        } else {
            Suffixes::All
        };
        (records, mode)
    } else {
        unnumbered_records(data, marked, &ends)?
    };

    decode_records(
        &records,
        &parity_records,
        mode,
        data.find(':').unwrap_or(0),
        p_width,
        printed_n,
    )
}

fn decode_records(
    records: &[Record<'_>],
    parity_records: &[Record<'_>],
    mode: Suffixes,
    width: usize,
    p_width: usize,
    printed_n: Option<usize>,
) -> Result<(Zeroizing<Vec<u8>>, RecoveryReport)> {
    let numbered = width > 0;
    let last = records.last().map_or(0, |row| row.seq);
    let mut report = RecoveryReport::default();
    let mut data_map = BTreeMap::new();
    let mut locations = BTreeMap::new();
    let mut errors = Vec::new();
    let mut raw = Zeroizing::new(Vec::new());
    let mut repaired = Vec::new();
    let mut expected = 1;
    let mut protected = 0;
    let mut declared = None;
    for row in records {
        let seq = row.seq;
        // The final row may itself contain 32 digits *including* its suffix.
        let data_digits = declared
            .map(|len: usize| 2 * len.saturating_sub((seq - 1) * 16).min(16))
            .or_else(|| (seq < last).then_some(32));
        if mode == Suffixes::All && data_digits == Some(row.text.len()) && !row.text.is_empty() {
            return Err(line_error(
                row.location,
                "missing RS suffix; if supplying only some suffixes, prefix each with '*'",
            ));
        }
        let (parsed, has_rs) = parse_record(row, mode, false)?;
        // Never use an unverified single-byte auto-correction of row 01 to abort parsing of
        // later rows before global verification and anti-miscorrection retry can run.
        if seq == 1
            && !matches!(
                parsed,
                ParsedLine::Repaired(_, RsLineStatus::ByteCorrected { .. })
            )
        {
            declared = parsed
                .bytes()
                .filter(|h| h.starts_with(&MAGIC_V1))
                .and_then(declared_length);
        }
        protected += usize::from(has_rs);
        if !parity_records.is_empty() {
            locations.insert(seq, row.location);
            data_map.insert(seq, parsed);
            continue;
        }
        for missing in expected..seq {
            errors.push((
                missing,
                format!(
                    "missing line {missing} (found {seq}; no cross-line parity lines P01..PK to recover)"
                ),
            ));
        }
        expected = seq + 1;
        let (bytes, status) = match parsed {
            ParsedLine::Damaged(reason) => {
                errors.push((row.location, reason));
                continue;
            }
            ParsedLine::Clean(bytes) => (bytes, RsLineStatus::Clean),
            ParsedLine::Repaired(bytes, status) => (bytes, status),
        };
        if bytes.len() != 16 && (seq == 1 || seq < last) {
            errors.push((
                row.location,
                "expected 16 data bytes; check row labels and mark partial RS suffixes with '*'"
                    .into(),
            ));
        }
        if status != RsLineStatus::Clean {
            repaired.push(row.location);
            record_line_status(&mut report, &format!("{:0width$}", row.location), status);
        }
        raw.extend_from_slice(&bytes);
    }
    report.has_per_line_rs = protected != 0;
    report.partial_per_line_rs = protected > 0 && protected < records.len();
    if !parity_records.is_empty() {
        let mut parity_rows = Vec::new();
        for row in parity_records {
            let (parsed, _) = parse_record(row, mode, true)?;
            parity_rows.push((row.seq, parsed));
        }
        return recover_with_parity(
            data_map,
            &locations,
            parity_rows,
            printed_n,
            width,
            p_width,
            report,
        );
    }
    if !errors.is_empty() {
        return Err(build_multi_line_error(errors));
    }
    if raw.starts_with(&MAGIC_V1)
        && let Some(len) = expected_raw_length(|i| raw.get(i).copied())
    {
        let n = len.div_ceil(16);
        if raw.len() != len {
            if !numbered {
                return Err(line_error(
                    1,
                    format!(
                        "expected {len} data bytes, found {}; retain the original line numbers to locate missing rows or mark partial RS suffixes with '*'",
                        raw.len()
                    ),
                ));
            }
            if records.len() < n {
                return Err(build_incomplete_backup_error(records.len(), n));
            }
            return Err(line_error(
                n,
                format!(
                    "total length mismatch: expected {len} bytes, found {}",
                    raw.len()
                ),
            ));
        }
        if numbered && width != label_width(n) {
            return Err(line_error(
                1,
                format!("expected {} digits per data label", label_width(n)),
            ));
        }
    }
    if let Some(&first) = repaired.first()
        && matches!(
            Backup::decode_raw(&raw),
            Err(Error::ChecksumMismatch { .. })
        )
    {
        return Err(line_error(first, format_miscorrection_error(&repaired)));
    }
    Ok((raw, report))
}

fn parse_label(label: &str, location: usize) -> Result<usize> {
    if label.len() >= 2
        && label.bytes().all(|b| b.is_ascii_digit())
        && let Ok(n) = label.parse::<usize>()
        && n > 0
    {
        return Ok(n);
    }
    Err(line_error(
        location,
        "expected a positive, zero-padded line number and ':'",
    ))
}

fn parity_records(parity: &str) -> Result<(Vec<Record<'_>>, usize)> {
    let bytes = parity.as_bytes();
    let mut starts = Vec::new();
    for (i, &b) in bytes.iter().enumerate() {
        if matches!(b, b'P' | b'p') {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j > i + 1 && bytes.get(j) == Some(&b':') {
                starts.push((i, j));
            }
        }
    }
    if !parity.is_empty() && (starts.is_empty() || starts[0].0 != 0) {
        return Err(line_error(1, "missing ':' after parity label"));
    }
    let mut parity_records = Vec::new();
    let mut seen = HashSet::new();
    let mut p_width = None;
    for idx in 0..starts.len() {
        let (start, colon) = starts[idx];
        let end = starts.get(idx + 1).map_or(parity.len(), |&(next, _)| next);
        let label = &parity[start + 1..colon];
        let body = &parity[colon + 1..end];
        let seq = parse_label(label, 1)?;
        if seq >= MAX_RS_ROWS
            || label.len() > 3
            || body.contains(':')
            || *p_width.get_or_insert(label.len()) != label.len()
        {
            return Err(line_error(1, format!("invalid parity label P{label}")));
        }
        if !seen.insert(seq) {
            return Err(line_error(1, format!("duplicate parity line P{label}")));
        }
        parity_records.push(Record {
            seq,
            location: seq,
            text: body,
        });
    }

    Ok((parity_records, p_width.unwrap_or(2)))
}

// Fixed-width labels let a colon delimit the next row even after all whitespace is removed.
fn numbered_records(mut data: &str, has_parity: bool) -> Result<Vec<Record<'_>>> {
    let mut records = Vec::new();
    let width = data.find(':').unwrap_or(0);
    let mut previous = 0;
    while !data.is_empty() {
        let (label, rest) = data
            .split_once(':')
            .ok_or_else(|| line_error(previous + 1, "missing ':' after line number"))?;
        let seq = parse_label(label, previous + 1)?;
        if previous == 0 && seq != 1 && !has_parity {
            return Err(line_error(1, "missing line 1; check the first data label"));
        }
        if seq <= previous {
            let line = if previous == seq {
                records.len() + 1
            } else {
                seq
            };
            return Err(line_error(
                line,
                format!("duplicate or out-of-order data line {seq} after {previous}"),
            ));
        }
        // At most 256 length-prefixed secrets, each containing at most 65535 bytes.
        if seq > (HEADER_LEN + 256 * (32 + 2 + u16::MAX as usize)).div_ceil(16) {
            return Err(line_error(previous + 1, "data label out of range"));
        }
        let end = match rest.find(':') {
            Some(i) => i
                .checked_sub(width)
                .filter(|&p| rest.is_char_boundary(p))
                .ok_or_else(|| line_error(seq, "inconsistent data label width"))?,
            None => rest.len(),
        };
        let (body, next) = rest.split_at(end);
        records.push(Record {
            seq,
            location: seq,
            text: body,
        });
        previous = seq;
        data = next;
    }
    Ok(records)
}

fn unnumbered_records<'a>(
    data: &'a str,
    marked: bool,
    ends: &[(usize, usize)],
) -> Result<(Vec<Record<'a>>, Suffixes)> {
    let physical = |offset: usize| ends[ends.partition_point(|&(end, _)| end <= offset)].1;
    let mut errors = Vec::new();
    for (offset, ch) in data.char_indices() {
        if !ch.is_ascii_hexdigit() && !matches!(ch, '?' | '*') {
            errors.push((physical(offset), format_invalid_hex_char(ch)));
        }
    }
    if !errors.is_empty() {
        return Err(build_multi_line_error(errors));
    }
    if !marked && data.len() % 2 != 0 {
        // An odd digit count is invalid regardless of layout. Attribute it to
        // a physical row only when that row is the only odd-length one.
        let mut start = 0;
        let mut odd = ends
            .iter()
            .take_while(|(end, _)| *end <= data.len())
            .filter_map(|&(end, line)| {
                let count = end - start;
                start = end;
                (count % 2 != 0).then_some(line)
            });
        let line = match (odd.next(), odd.next()) {
            (Some(line), None) => line,
            _ => physical(0),
        };
        return Err(line_error(
            line,
            format!("odd total number of hex digits ({})", data.len()),
        ));
    }
    let mode = if marked {
        Suffixes::Marked
    } else {
        // Count digits and consult the first row's RS codeword together so a 1-byte typo
        // in total_length that collides with the protected stream length is still recognized.
        let length = expected_raw_length(|i| {
            let pair = data.as_bytes().get(2 * i..2 * i + 2)?;
            Some((hex_nibble(pair[0])? << 4) | hex_nibble(pair[1])?)
        });
        let protected_digits = |l: usize| 2 * l + 6 * l.div_ceil(16);
        let rs_header = data
            .get(..38)
            .and_then(|s| decode_hex_line_with_rs3(s).ok())
            .filter(|(h, _)| h.starts_with(&MAGIC_V1));
        let rs_protected_match = rs_header.as_ref().is_some_and(|(h, _)| {
            declared_length(h).is_some_and(|l| protected_digits(l) == data.len())
        });
        if rs_protected_match || length.map(protected_digits) == Some(data.len()) {
            Suffixes::All
        } else if length.is_some_and(|l| data.len() == 2 * l) {
            Suffixes::None
        } else if let Some((header, _)) = rs_header {
            if let Some(len) = declared_length(&header)
                && protected_digits(len) != data.len()
            {
                return Err(line_error(
                    physical(0),
                    format!(
                        "expected {} data digits or {} with RS suffixes, found {}; mark partial suffixes with '*' or retain the original line numbers for missing rows",
                        2 * len,
                        protected_digits(len),
                        data.len()
                    ),
                ));
            }
            Suffixes::All
        } else {
            Suffixes::None
        }
    };
    let mut records = Vec::new();
    let mut start = 0;
    while start < data.len() {
        let tail = &data[start..];
        let mut take = if mode == Suffixes::All { 38 } else { 32 };
        if mode == Suffixes::Marked
            && let Some(i) = tail[..tail.len().min(33)].find('*')
        {
            take = i + 7;
        }
        let len = take.min(tail.len());
        records.push(Record {
            seq: records.len() + 1,
            location: physical(start),
            text: &tail[..len],
        });
        start += len;
    }
    Ok((records, mode))
}

#[derive(Debug)]
enum ParsedLine {
    Clean(Vec<u8>),
    Repaired(Vec<u8>, RsLineStatus),
    Damaged(String),
}

fn parse_record(row: &Record<'_>, mode: Suffixes, parity: bool) -> Result<(ParsedLine, bool)> {
    let text = row.text;
    let marked = text.split_once('*');
    let has_rs = mode == Suffixes::All || marked.is_some();
    if let Some(bad) = text
        .chars()
        .find(|c| !c.is_ascii_hexdigit() && !matches!(c, '?' | '*'))
    {
        return Ok((ParsedLine::Damaged(format_invalid_hex_char(bad)), has_rs));
    }
    if marked.is_none() && text.len() > 38 {
        return Err(line_error(
            row.location,
            "too many digits; check for a missing or inconsistent line label",
        ));
    }
    if parity && mode == Suffixes::All && text.len() == 32 {
        return Err(line_error(
            row.location,
            "missing parity row suffix; mark partial suffixes with '*'",
        ));
    }
    let result = if let Some((data, suffix)) = marked {
        if suffix.len() != 6 || suffix.contains('*') || data.len() > 32 {
            return Err(line_error(
                row.location,
                "expected '*' followed by exactly six RS digits",
            ));
        }
        decode_hex_line_with_rs3(&format!("{data}{suffix}"))
    } else if has_rs {
        decode_hex_line_with_rs3(text)
    } else if text.len() > 32 {
        return Err(line_error(
            row.location,
            "expected at most 32 data digits; prefix each partial RS suffix with '*'",
        ));
    } else if text.contains('?') {
        Err("add this row's six RS digits after '*' to repair '?'".into())
    } else if text.is_empty() || text.len() % 2 != 0 {
        Err(format!(
            "expected pairs of hex digits, found {}",
            text.len()
        ))
    } else {
        Ok((decode_hex_pairs(text), RsLineStatus::Clean))
    };
    let parsed = match result {
        Ok((bytes, _)) if bytes.len() > 16 || (parity && bytes.len() != 16) => {
            ParsedLine::Damaged(format!("expected 16 data bytes, found {}", bytes.len()))
        }
        Ok((bytes, RsLineStatus::Clean)) => ParsedLine::Clean(bytes),
        Ok((bytes, status)) => ParsedLine::Repaired(bytes, status),
        Err(reason) => ParsedLine::Damaged(reason),
    };
    Ok((parsed, has_rs))
}

impl ParsedLine {
    fn bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Clean(b) | Self::Repaired(b, _) => Some(b),
            Self::Damaged(_) => None,
        }
    }

    fn discard_correction(&mut self) {
        if matches!(self, Self::Repaired(_, RsLineStatus::ByteCorrected { .. })) {
            *self = Self::Damaged("single-byte correction failed global verification".into());
        }
    }
}

// Shared by complete, sparse and parity-padded input. A missing byte is not a zero.
fn expected_raw_length(get: impl Fn(usize) -> Option<u8>) -> Option<usize> {
    // Even if other header digits are damaged, the count can identify the
    // layout so we can apply the header's own RS check and report its errors.
    let len = u16::from_be_bytes([get(6)?, get(7)?]);
    if len != 0 {
        return Some(usize::from(len));
    }
    let mut h = [0; 6];
    for (i, b) in h.iter_mut().enumerate() {
        *b = get(i)?;
    }
    if !h.starts_with(&MAGIC_V1) || h[4] & !FLAG_HAS_PRIMARY != 0 {
        return None;
    }
    // Undeclared length: the last secret ends exactly at EOF.
    let count = usize::from(h[4]) + usize::from(h[5]);
    let mut pos = HEADER_LEN + 32 * (1 + usize::from(h[5]));
    for _ in 0..count {
        let len = u16::from_be_bytes([get(pos)?, get(pos + 1)?]);
        if len == 0 {
            return None;
        }
        pos += 2 + usize::from(len);
    }
    (count > 0).then_some(pos)
}

fn wrap_parity_error(err: Error, header_width: Option<usize>) -> Error {
    let mut err = match err {
        Error::ChecksumMismatch { .. } | Error::InvalidFormat(_) => Error::InvalidFormat(format!(
            "reconstruction failed: {err}\nhint: check the row labels and that all pages belong to the same backup"
        )),
        other => other,
    };
    if let Some(width) = header_width
        && let Error::InvalidFormat(reason) | Error::Base16LineError { reason, .. } = &mut err
    {
        let _ = write!(
            reason,
            "\nhint: if you suspect the header, omit line {:0width$} and retry with the original row numbers, the printed '# Keys:' line and one usable parity line per missing row",
            1
        );
    }
    err
}

enum ParityAttemptError {
    BeforeSolve(Error),
    AfterSolve(Error),
}

impl ParityAttemptError {
    fn into_error(self) -> Error {
        match self {
            Self::BeforeSolve(e) | Self::AfterSolve(e) => e,
        }
    }
}

type RecoveredRows = (Zeroizing<Vec<u8>>, Vec<[u8; 16]>);
type ParityAttemptResult = std::result::Result<(usize, RecoveredRows), ParityAttemptError>;

#[derive(Clone, Copy)]
struct ParityContext<'a> {
    locations: &'a BTreeMap<usize, usize>,
    printed_n: Option<usize>,
    width: usize,
    p_width: usize,
    max_seen: usize,
    max_p: usize,
}

fn resolve_and_solve(
    data: &BTreeMap<usize, ParsedLine>,
    parity: &[(usize, ParsedLine)],
    ctx: ParityContext<'_>,
) -> ParityAttemptResult {
    let row1_autocorrected = matches!(
        data.get(&1),
        Some(ParsedLine::Repaired(_, RsLineStatus::ByteCorrected { .. }))
    );
    let length = expected_raw_length(|i| data.get(&(i / 16 + 1))?.bytes()?.get(i % 16).copied())
        .filter(|&l| {
            let valid_magic = data
                .get(&1)
                .and_then(ParsedLine::bytes)
                .is_some_and(|h| h.starts_with(&MAGIC_V1));
            if !valid_magic {
                return false;
            }
            if !row1_autocorrected {
                return true;
            }
            let n = l.div_ceil(16);
            (4..=MAX_RS_ROWS - ctx.max_p).contains(&n) && n >= ctx.max_seen
        });
    let short_final = data
        .get(&ctx.max_seen)
        .and_then(ParsedLine::bytes)
        .is_some_and(|b| b.len() < 16);
    let extent = length
        .map(|l| l.div_ceil(16))
        .or_else(|| short_final.then_some(ctx.max_seen))
        .or(ctx.printed_n);
    let Some(n) = extent else {
        return Err(ParityAttemptError::BeforeSolve(
            build_parity_recovery_error(data, parity, None, ctx),
        ));
    };
    if n < 4 || n + ctx.max_p > MAX_RS_ROWS || n < ctx.max_seen {
        return Err(ParityAttemptError::BeforeSolve(line_error(
            1,
            format!("expected {n} data lines; check data and parity labels"),
        )));
    }
    if ctx.width != 0 && ctx.width != label_width(n) {
        return Err(ParityAttemptError::BeforeSolve(line_error(
            1,
            format!("expected {} digits per data label", label_width(n)),
        )));
    }
    if ctx.width == 0 && !data.is_empty() && data.len() != n {
        return Err(ParityAttemptError::BeforeSolve(line_error(
            1,
            "retain the original data line numbers to locate missing rows",
        )));
    }

    let present_usable = data
        .iter()
        .filter(|&(&seq, row)| row.bytes().is_some_and(|b| seq == n || b.len() == 16))
        .count();
    let missing = n - present_usable;
    let usable_parity_count = parity.iter().filter(|(_, r)| r.bytes().is_some()).count();
    if usable_parity_count < missing {
        return Err(ParityAttemptError::BeforeSolve(
            build_parity_recovery_error(data, parity, Some(n), ctx),
        ));
    }

    let recovered = solve_rows(n, data, parity, ctx).map_err(|err| {
        // Only suggest omitting a header that was actually used, and only
        // when a spare equation can replace it in this attempt.
        let can_omit_header = usable_parity_count > missing
            && data
                .get(&1)
                .and_then(ParsedLine::bytes)
                .is_some_and(|h| h.len() == HEADER_LEN);
        ParityAttemptError::AfterSolve(wrap_parity_error(
            err,
            can_omit_header.then(|| label_width(n)),
        ))
    })?;
    Ok((n, recovered))
}

fn recover_with_parity(
    mut data: BTreeMap<usize, ParsedLine>,
    locations: &BTreeMap<usize, usize>,
    mut parity: Vec<(usize, ParsedLine)>,
    printed_n: Option<usize>,
    width: usize,
    p_width: usize,
    mut report: RecoveryReport,
) -> Result<(Zeroizing<Vec<u8>>, RecoveryReport)> {
    let max_seen = data.keys().next_back().copied().unwrap_or(0);
    let max_p = parity.iter().map(|(p, _)| *p).max().unwrap();
    if max_seen > MAX_RS_ROWS - max_p {
        return Err(line_error(
            1,
            "data and parity labels exceed the 255-row limit",
        ));
    }
    let ctx = ParityContext {
        locations,
        printed_n,
        width,
        p_width,
        max_seen,
        max_p,
    };

    let has_byte_corrected = data.values().chain(parity.iter().map(|(_, r)| r)).any(|r| {
        matches!(
            r,
            ParsedLine::Repaired(_, RsLineStatus::ByteCorrected { .. })
        )
    });
    let row1_autocorrected = matches!(
        data.get(&1),
        Some(ParsedLine::Repaired(_, RsLineStatus::ByteCorrected { .. }))
    );

    let first = resolve_and_solve(&data, &parity, ctx);
    let (n, (raw, rows)) = match first {
        Ok(ok) => ok,
        Err(first_err)
            if has_byte_corrected
                && (matches!(first_err, ParityAttemptError::AfterSolve(_))
                    || row1_autocorrected) =>
        {
            // Retry once without automatically corrected rows (known `?` erasures are not guesses),
            // repeating the full extent determination and reconstruction procedure.
            for row in data.values_mut().chain(parity.iter_mut().map(|(_, r)| r)) {
                row.discard_correction();
            }
            match resolve_and_solve(&data, &parity, ctx) {
                Ok(ok) => {
                    report.used_fallback = true;
                    ok
                }
                Err(retry_err) => {
                    let err = match first_err {
                        ParityAttemptError::AfterSolve(_) => retry_err.into_error(),
                        ParityAttemptError::BeforeSolve(orig) => {
                            if matches!(retry_err, ParityAttemptError::AfterSolve(_)) {
                                retry_err.into_error()
                            } else {
                                orig
                            }
                        }
                    };
                    return Err(err);
                }
            }
        }
        Err(err) => return Err(err.into_error()),
    };

    let rep_p_width = p_width.max(label_width(max_p));
    let mut mismatched = Vec::new();
    for (seq, row) in &parity {
        if let Some(b) = row.bytes() {
            if rs_encode_parity_row(&rows, seq - 1) != b {
                mismatched.push(*seq);
            }
            report.usable_parity_lines.push(*seq);
        } else {
            report.damaged_parity_lines.push(*seq);
        }
    }
    if !mismatched.is_empty() {
        mismatched.sort_unstable();
        return Err(Error::InvalidFormat(format!(
            "mismatched parity lines: {}; check the labels and that all pages belong to the same backup",
            format_parity_index_list_with_width(&mismatched, rep_p_width)
        )));
    }
    report.usable_parity_lines.sort_unstable();
    report.damaged_parity_lines.sort_unstable();
    let d_width = label_width(n);
    report.data_label_width = if width == 0 { 0 } else { d_width };
    report.parity_label_width = rep_p_width;
    for seq in 1..=n {
        let report_seq = if width == 0 {
            locations.get(&seq).copied().unwrap_or(seq)
        } else {
            seq
        };
        match data.get(&seq) {
            None | Some(ParsedLine::Damaged(_)) => report.parity_recovered_lines.push(report_seq),
            Some(ParsedLine::Clean(b) | ParsedLine::Repaired(b, _)) if seq < n && b.len() != 16 => {
                report.parity_recovered_lines.push(report_seq);
            }
            Some(ParsedLine::Repaired(_, status)) => {
                let label = if width == 0 {
                    format!("{report_seq}")
                } else {
                    format!("{seq:0d_width$}")
                };
                record_line_status(&mut report, &label, *status);
            }
            _ => {}
        }
    }
    for (p, row) in parity {
        if let ParsedLine::Repaired(_, status) = row {
            record_line_status(&mut report, &format!("P{p:0rep_p_width$}"), status);
        }
    }
    Ok((raw, report))
}

fn solve_rows(
    n: usize,
    data: &BTreeMap<usize, ParsedLine>,
    parity: &[(usize, ParsedLine)],
    ctx: ParityContext<'_>,
) -> Result<RecoveredRows> {
    let mut present = Vec::new();
    for (&seq, row) in data {
        if let Some(bytes) = row.bytes() {
            if seq < n && bytes.len() != 16 {
                continue;
            }
            let mut padded = [0; 16];
            padded[..bytes.len()].copy_from_slice(bytes);
            present.push((seq - 1, padded));
        }
    }
    let missing = n - present.len();
    let equations: Vec<_> = parity
        .iter()
        .filter_map(|(p, row)| Some((p - 1, <[u8; 16]>::try_from(row.bytes()?).ok()?)))
        .take(missing)
        .collect();
    if equations.len() != missing {
        return Err(build_parity_recovery_error(data, parity, Some(n), ctx));
    }
    let rows = rs_recover_data_rows(n, &present, &equations).map_err(|s| line_error(1, s))?;
    let mut raw = Zeroizing::new(rows.as_flattened().to_vec());
    if let Some(last) = data.get(&n).and_then(ParsedLine::bytes) {
        // A supplied final row has a known length. Never trim user data to fit.
        raw.truncate((n - 1) * 16 + last.len());
    } else {
        let len = expected_raw_length(|i| raw.get(i).copied()).ok_or_else(|| {
            line_error(
                1,
                "cannot determine reconstructed length; check data and parity labels",
            )
        })?;
        if len.div_ceil(16) != n || raw[len..].iter().any(|&b| b != 0) {
            return Err(line_error(
                n,
                "invalid reconstructed length or nonzero padding",
            ));
        }
        raw.truncate(len);
    }
    Backup::decode_raw(&raw)?;
    Ok((raw, rows))
}

fn build_incomplete_backup_error(found_lines: usize, expected_lines: usize) -> Error {
    let first_missing = found_lines + 1;
    let w = label_width(expected_lines);
    let mut reason =
        format!("incomplete backup: expected {expected_lines} data lines, found {found_lines}");
    let missing = expected_lines - found_lines;
    if missing <= 8 {
        for seq in first_missing..=expected_lines {
            let _ = write!(reason, "\n  line {seq:0w$}: missing");
        }
    } else {
        let _ = write!(
            reason,
            "\n  lines {first_missing:0w$}..{expected_lines:0w$}: missing ({missing} lines)"
        );
    }
    line_error(first_missing, reason)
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

fn build_parity_recovery_error(
    data_map: &BTreeMap<usize, ParsedLine>,
    parity_map: &[(usize, ParsedLine)],
    extent: Option<usize>,
    ctx: ParityContext<'_>,
) -> Error {
    let mut usable_parity: Vec<usize> = Vec::new();
    let mut damaged_parity: Vec<(usize, String)> = Vec::new();
    for &(p_seq, ref line) in parity_map {
        match line {
            ParsedLine::Clean(_) | ParsedLine::Repaired(_, _) => usable_parity.push(p_seq),
            ParsedLine::Damaged(reason) => damaged_parity.push((p_seq, reason.clone())),
        }
    }

    usable_parity.sort_unstable();
    let max_seen_data = data_map.keys().next_back().copied().unwrap_or(0);
    let scan_end = extent.unwrap_or(max_seen_data.max(4));
    let trailing_unknown = extent.is_none();
    let d_w = label_width(scan_end);
    let max_p = parity_map.iter().map(|(p, _)| *p).max().unwrap_or(1);
    let p_w = ctx.p_width.max(label_width(max_p));
    let fmt_data = |seq: usize| {
        if ctx.width == 0 {
            format!("{}", ctx.locations.get(&seq).copied().unwrap_or(seq))
        } else {
            format!("{seq:0d_w$}")
        }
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

    let first_line_number = data_issues.first().map_or(1, |(seq, _)| {
        if ctx.width == 0 {
            ctx.locations.get(seq).copied().unwrap_or(*seq)
        } else {
            *seq
        }
    });
    let usable_count = usable_parity.len();
    let bad_count = data_issues.len();

    let mut msg = String::new();
    if bad_count > usable_count {
        let gap = bad_count - usable_count;
        let bad_labels: Vec<String> = data_issues.iter().map(|(seq, _)| fmt_data(*seq)).collect();
        let count_prefix = if trailing_unknown { "at least " } else { "" };
        let list_suffix = if trailing_unknown {
            format!("; trailing lines after {scan_end:0d_w$} may also be missing")
        } else {
            String::new()
        };
        if usable_count > 0 {
            let _ = write!(
                msg,
                "cannot recover backup: {count_prefix}{bad_count} data line(s) damaged/missing ({}{list_suffix}), but only {usable_count} valid parity line(s) available ({})",
                bad_labels.join(", "),
                format_parity_index_list_with_width(&usable_parity, p_w)
            );
        } else {
            let _ = write!(
                msg,
                "cannot recover backup: {count_prefix}{bad_count} data line(s) damaged/missing ({}{list_suffix}), and 0 valid parity line(s) available",
                bad_labels.join(", ")
            );
        }
        for (seq, reason) in &data_issues {
            let _ = write!(msg, "\n  line {}: {reason}", fmt_data(*seq));
        }
        for (p_seq, reason) in &damaged_parity {
            let _ = write!(msg, "\n  line P{p_seq:0p_w$}: {reason}");
        }
        let trailing_note = if trailing_unknown {
            format!(" (plus any missing trailing lines after {scan_end:0d_w$})")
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
        msg.push_str("cannot determine total data line count; include the printed '# Keys:' range or the original header and data labels");
    }

    Error::Base16LineError {
        line_number: first_line_number,
        reason: msg,
    }
}

/// Format a sorted slice of 1-based parity line indices concisely (`P01..P04` if contiguous,
/// otherwise `P01, P03, P04`).
pub fn format_parity_index_list(indices: &[usize]) -> String {
    format_parity_index_list_with_width(indices, 2)
}

/// Format a sorted slice of 1-based parity line indices with at least `min_width` digits.
pub fn format_parity_index_list_with_width(indices: &[usize], min_width: usize) -> String {
    if indices.is_empty() {
        return String::new();
    }
    let w = indices
        .iter()
        .copied()
        .max()
        .map_or(2, label_width)
        .max(min_width);
    if indices.len() == 1 {
        return format!("P{:0w$}", indices[0]);
    }
    let is_contiguous = indices.windows(2).all(|w| w[1] == w[0] + 1);
    if is_contiguous && indices.len() >= 3 {
        format!("P{:0w$}..P{:0w$}", indices[0], indices[indices.len() - 1])
    } else {
        indices
            .iter()
            .map(|n| format!("P{n:0w$}"))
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

fn write_base16_line(
    out: &mut String,
    indent: &str,
    label_col_width: usize,
    label: &str,
    bytes: &[u8],
) {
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
        "{indent}{label:>label_col_width$}: {hex_col:<DATA_COL_WIDTH$}  {p0:02X}{p1:02X}{p2:02X}"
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
            .filter(|l| !l.trim_start().starts_with("03:"))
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
                let s = l.trim_start();
                !s.starts_with("01:") && !s.starts_with("04:") && !s.starts_with(&last_prefix)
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
        let l07_idx = lines
            .iter()
            .position(|l| l.trim_start().starts_with("07:"))
            .unwrap();
        assert_eq!(lines[l07_idx + 1], "");
        assert!(lines[l07_idx + 2].trim_start().starts_with("08:"));

        let p04_idx = lines
            .iter()
            .position(|l| l.trim_start().starts_with("P04:"))
            .unwrap();
        assert_eq!(lines[p04_idx + 1], "");
        assert!(lines[p04_idx + 2].trim_start().starts_with("P05:"));

        // Ensure chunked output round-trips cleanly.
        let (decoded_raw, report) = decode_base16_to_raw_with_report(&b16).unwrap();
        assert!(report.is_clean());
        assert_eq!(&*decoded_raw, &*backup.encode_raw().unwrap());
    }

    #[test]
    fn test_base16_centers_key_block_and_aligns_colons() {
        let backup = sample_backup();

        // Without parity: 51-col data lines centered within 80 cols -> 14 leading spaces.
        let plain = backup.encode_base16(None).unwrap();
        let hdr_comment = plain
            .lines()
            .find(|l| l.trim_start() == "# Header (16 octets)")
            .unwrap();
        let row01 = plain
            .lines()
            .find(|l| l.trim_start().starts_with("01:"))
            .unwrap();
        assert_eq!(hdr_comment.len() - hdr_comment.trim_start().len(), 14);
        assert_eq!(row01.len() - row01.trim_start().len(), 14);
        assert_eq!(row01.len(), 14 + 51);
        assert!(plain.lines().all(|l| l.len() <= 80));

        // With parity: 52-col key block centered within 80 cols -> 14 leading spaces,
        // and data labels right-aligned so ':' lines up vertically with 'P01:'.
        let meta = Base16Meta {
            has_unencrypted: false,
            parity_lines: 4,
        };
        let with_p = backup.encode_base16(Some(&meta)).unwrap();
        let p_hdr_comment = with_p
            .lines()
            .find(|l| l.trim_start() == "# Header (16 octets)")
            .unwrap();
        let p_row01 = with_p
            .lines()
            .find(|l| l.trim_start().starts_with("01:"))
            .unwrap();
        let p_row_p01 = with_p
            .lines()
            .find(|l| l.trim_start().starts_with("P01:"))
            .unwrap();
        assert_eq!(p_hdr_comment.len() - p_hdr_comment.trim_start().len(), 14);
        assert_eq!(p_row_p01.len() - p_row_p01.trim_start().len(), 14);
        assert_eq!(p_row01.find(':'), p_row_p01.find(':'));
        assert_eq!(p_row01.len(), 14 + 52);
        assert_eq!(p_row_p01.len(), 14 + 52);
        assert!(with_p.lines().all(|l| l.len() <= 80));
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
