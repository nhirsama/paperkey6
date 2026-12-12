use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fmt::Write as _;
use zeroize::Zeroizing;

use crate::crc24::crc24;
use crate::error::{Error, Result};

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
            let sec = read_secret_blob(data, &mut pos, payload_end, &format!("subkey {}", idx + 1))?;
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

    /// Encode into the human-readable PK6 v1 `base16` format with strict 16-byte line alignment
    /// and per-line CRC-24 checksums.
    ///
    /// Concatenating the raw bytes from every data line yields the exact byte-for-byte output of
    /// `encode_raw()`. Every line except possibly the final line is exactly 16 bytes.
    pub fn encode_base16(&self, meta: Option<&Base16Meta>) -> Result<Zeroizing<String>> {
        let raw = self.encode_raw()?;
        let subkey_count = self.subkeys.len();
        let has_primary = self.primary_secret.is_some();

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

        let total_lines = 1 + 2 + 2 * subkey_count + secrets_slice.len().div_ceil(16);
        let seq_width = if total_lines >= 100 { 3 } else { 2 };

        let mut out = Zeroizing::new(String::with_capacity(raw.len() * 4 + 512));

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

        let _ = writeln!(
            out,
            "# paperkey6 v{} -- OpenPGP v6 (RFC 9580) secret key backup",
            env!("CARGO_PKG_VERSION")
        );
        let _ = writeln!(
            out,
            "# Format: PK6 v1 | Keys: {primary_desc}, {subkey_count} {subkey_word} | Payload: {} bytes",
            raw.len()
        );
        if meta.is_some_and(|m| m.has_unencrypted) {
            let _ = writeln!(
                out,
                "# WARNING: CONTAINS UNENCRYPTED SECRET KEY MATERIAL -- PROTECT PHYSICALLY!"
            );
        }
        let _ = writeln!(
            out,
            "# Restore: paperkey6 restore --pubring <PUB.asc> --secrets <THIS_FILE>"
        );
        let _ = writeln!(out);

        let mut line_no = 1usize;

        let _ = writeln!(
            out,
            "# Header (16 B: magic \"PK6\\x01\" + flags + subkey_count + reserved + sha256[0..8])"
        );
        write_base16_line(&mut out, line_no, seq_width, header_slice);
        line_no += 1;

        let _ = writeln!(out);
        let _ = writeln!(out, "# Primary Fingerprint (32 B, SHA-256)");
        for chunk in primary_fpr_slice.chunks(16) {
            write_base16_line(&mut out, line_no, seq_width, chunk);
            line_no += 1;
        }

        for idx in 0..subkey_count {
            let start = subkeys_fpr_start + idx * 32;
            let _ = writeln!(out);
            let _ = writeln!(out, "# Subkey {} Fingerprint (32 B, SHA-256)", idx + 1);
            for chunk in raw[start..start + 32].chunks(16) {
                write_base16_line(&mut out, line_no, seq_width, chunk);
                line_no += 1;
            }
        }

        let _ = writeln!(out);
        let _ = writeln!(out, "# Secret Key Data ({} B)", secrets_slice.len());
        for chunk in secrets_slice.chunks(16) {
            write_base16_line(&mut out, line_no, seq_width, chunk);
            line_no += 1;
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

/// Decode a `base16` PK6 text document into the underlying `raw` binary payload, verifying
/// sequential line numbers and every line's CRC-24 checksum.
pub fn decode_base16_to_raw(text: &str) -> Result<Zeroizing<Vec<u8>>> {
    let text = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    let mut raw = Zeroizing::new(Vec::new());
    let mut expected_seq = 1usize;

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let (seq_str, rest) = trimmed.split_once(':').ok_or_else(|| Error::Base16LineError {
            line_number: expected_seq,
            reason: "missing ':' after line number".into(),
        })?;

        let seq: usize = seq_str
            .trim()
            .parse()
            .map_err(|_| Error::Base16LineError {
                line_number: expected_seq,
                reason: format!("invalid line number '{}'", seq_str.trim()),
            })?;

        if seq != expected_seq {
            return Err(Error::Base16LineError {
                line_number: expected_seq,
                reason: format!(
                    "expected line number {expected_seq}, found {seq} (missing, duplicate, or out-of-order line)"
                ),
            });
        }

        // Strip all whitespace from the hex body + trailing 6-hex-char CRC-24.
        let hex_only: String = rest.chars().filter(|c| !c.is_whitespace()).collect();
        if hex_only.len() % 2 != 0 {
            return Err(Error::Base16LineError {
                line_number: seq,
                reason: format!("odd number of hex digits ({})", hex_only.len()),
            });
        }
        if hex_only.len() < 8 {
            return Err(Error::Base16LineError {
                line_number: seq,
                reason: "line too short (must contain at least 1 data byte and 6-char CRC-24)"
                    .into(),
            });
        }

        let mut bytes = Vec::with_capacity(hex_only.len() / 2);
        let hex_bytes = hex_only.as_bytes();
        for pair in hex_bytes.chunks_exact(2) {
            let hi = hex_nibble(pair[0]).ok_or_else(|| Error::Base16LineError {
                line_number: seq,
                reason: format!("invalid hex character '{}'", pair[0] as char),
            })?;
            let lo = hex_nibble(pair[1]).ok_or_else(|| Error::Base16LineError {
                line_number: seq,
                reason: format!("invalid hex character '{}'", pair[1] as char),
            })?;
            bytes.push((hi << 4) | lo);
        }

        let data_len = bytes.len() - 3;
        let line_data = &bytes[..data_len];
        let expected_crc = ((bytes[data_len] as u32) << 16)
            | ((bytes[data_len + 1] as u32) << 8)
            | (bytes[data_len + 2] as u32);
        let actual_crc = crc24(line_data);
        if expected_crc != actual_crc {
            return Err(Error::Base16LineError {
                line_number: seq,
                reason: format!(
                    "CRC-24 mismatch (expected {expected_crc:06X}, computed {actual_crc:06X})"
                ),
            });
        }

        raw.extend_from_slice(line_data);
        expected_seq += 1;
    }

    if raw.is_empty() {
        return Err(Error::InvalidFormat(
            "no base16 data lines found in input".into(),
        ));
    }

    Ok(raw)
}

/// Automatically detect whether `input` is `raw` PK6 binary or `base16` PK6 text and decode it.
pub fn decode_auto(input: &[u8]) -> Result<(Backup, BackupFormat)> {
    if input.starts_with(&MAGIC_V1) {
        let backup = Backup::decode_raw(input)?;
        return Ok((backup, BackupFormat::Raw));
    }
    let text = std::str::from_utf8(input)
        .map_err(|_| Error::InvalidFormat("input is neither PK6 raw binary nor valid UTF-8 base16".into()))?;
    let raw = decode_base16_to_raw(text)?;
    let backup = Backup::decode_raw(&raw)?;
    Ok((backup, BackupFormat::Base16))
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

fn write_base16_line(out: &mut String, line_no: usize, seq_width: usize, bytes: &[u8]) {
    // 16 bytes formatted in 2-byte groups = 8 groups * 4 chars + 7 spaces = 39 chars.
    const DATA_COL_WIDTH: usize = 39;

    let mut hex_col = String::with_capacity(DATA_COL_WIDTH);
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 && i % 2 == 0 {
            hex_col.push(' ');
        }
        let _ = write!(hex_col, "{b:02X}");
    }

    let c = crc24(bytes);
    let _ = writeln!(
        out,
        "{line_no:0seq_width$}: {hex_col:<DATA_COL_WIDTH$}  {c:06X}"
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

        let raw_from_b16 = decode_base16_to_raw(&b16).unwrap();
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
    fn test_base16_pinpoints_tampered_line() {
        let backup = sample_backup();
        let b16 = backup.encode_base16(None).unwrap();
        // Flip one hex character on line 04 (Subkey 1 fingerprint).
        let tampered = b16.replacen("04: E1E1", "04: E1E0", 1);
        let err = decode_base16_to_raw(&tampered).unwrap_err();
        match err {
            Error::Base16LineError {
                line_number,
                reason,
            } => {
                assert_eq!(line_number, 4);
                assert!(reason.contains("CRC-24 mismatch"));
            }
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn test_base16_catches_missing_line() {
        let backup = sample_backup();
        let b16 = backup.encode_base16(None).unwrap();
        let dropped: String = b16
            .lines()
            .filter(|l| !l.starts_with("03:"))
            .map(|l| format!("{l}\n"))
            .collect();
        let err = decode_base16_to_raw(&dropped).unwrap_err();
        assert!(matches!(
            err,
            Error::Base16LineError { line_number: 3, .. }
        ));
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
