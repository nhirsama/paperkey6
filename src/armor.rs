use crate::crc24::crc24;
use crate::error::{Error, Result};

pub const ARMOR_PRIVATE_KEY: &str = "PGP PRIVATE KEY BLOCK";
pub const ARMOR_PUBLIC_KEY: &str = "PGP PUBLIC KEY BLOCK";

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Decode input that may be either raw binary OpenPGP packets or ASCII Armor.
///
/// Per RFC 9580 Section 4.2, every OpenPGP binary packet header starts with bit 7 set (`>= 0x80`).
/// If the first byte has bit 7 set, the input is returned as raw binary; otherwise it is parsed
/// as RFC 9580 ASCII Armor (accepting both v6 armor without CRC-24 and legacy armor with CRC-24).
pub fn decode_maybe_armored(input: &[u8]) -> Result<Vec<u8>> {
    if input.is_empty() {
        return Err(Error::InvalidPacket("input is empty".into()));
    }
    // Handle UTF-8 BOM (EF BB BF) followed by ASCII text (e.g. Windows-saved armor files).
    if let Some(after_bom) = input.strip_prefix(&[0xEF, 0xBB, 0xBF])
        && !after_bom.is_empty()
        && (after_bom[0] & 0x80) == 0
    {
        return decode_armor(after_bom);
    }
    if (input[0] & 0x80) != 0 {
        return Ok(input.to_vec());
    }
    decode_armor(input)
}

/// Decode an RFC 9580 ASCII-armored OpenPGP block into raw binary packets.
pub fn decode_armor(input: &[u8]) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(input).map_err(|_| {
        Error::InvalidArmor("input is neither binary OpenPGP nor valid UTF-8".into())
    })?;
    let text = text.strip_prefix('\u{FEFF}').unwrap_or(text);

    let mut lines = text.lines();

    // Locate the BEGIN header line.
    let label = loop {
        let line = lines
            .next()
            .ok_or_else(|| Error::InvalidArmor("missing -----BEGIN PGP ...----- header".into()))?;
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("-----BEGIN ")
            && let Some(lbl) = rest.strip_suffix("-----")
            && lbl.starts_with("PGP ")
        {
            break lbl.to_string();
        }
    };

    // Skip optional Armor Header lines until the blank separator line.
    // Some non-standard inputs may omit headers and start with an empty line immediately.
    loop {
        let line = lines.next().ok_or_else(|| {
            Error::InvalidArmor("unexpected EOF while reading armor headers".into())
        })?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        // RFC 9580 Section 6: Armor Header lines contain ": " (key: value).
        if !trimmed.contains(':') {
            return Err(Error::InvalidArmor(format!(
                "malformed armor header line (missing blank line before body?): {trimmed}"
            )));
        }
    }

    let end_marker = format!("-----END {label}-----");
    let mut b64_body = String::new();
    let mut crc_line: Option<String> = None;
    let mut found_end = false;

    for line in &mut lines {
        let trimmed = line.trim();
        if trimmed == end_marker {
            found_end = true;
            break;
        }
        if trimmed.starts_with("-----END ") {
            return Err(Error::InvalidArmor(format!(
                "mismatched armor footer: expected '{end_marker}', got '{trimmed}'"
            )));
        }
        if let Some(crc_b64) = trimmed.strip_prefix('=') {
            if crc_line.is_some() {
                return Err(Error::InvalidArmor("duplicate CRC-24 checksum line".into()));
            }
            crc_line = Some(crc_b64.to_string());
            continue;
        }
        if trimmed.is_empty() {
            continue;
        }
        if crc_line.is_some() {
            return Err(Error::InvalidArmor(
                "unexpected data after armor CRC-24 checksum line".into(),
            ));
        }
        b64_body.push_str(trimmed);
    }

    if !found_end {
        return Err(Error::InvalidArmor(format!(
            "missing '{end_marker}' footer"
        )));
    }

    // Reject multiple concatenated ASCII Armor blocks so a second certificate is never silently dropped.
    for remaining in lines {
        if remaining.trim().starts_with("-----BEGIN PGP ") {
            return Err(Error::MultipleCertificates);
        }
    }

    let decoded = base64_decode(&b64_body)?;

    // Verify CRC-24 if present (optional in RFC 9580).
    if let Some(crc_b64) = crc_line {
        let crc_bytes = base64_decode(&crc_b64)?;
        if crc_bytes.len() != 3 {
            return Err(Error::InvalidArmor(format!(
                "invalid armor CRC-24 length: expected 3 bytes, got {}",
                crc_bytes.len()
            )));
        }
        let expected =
            ((crc_bytes[0] as u32) << 16) | ((crc_bytes[1] as u32) << 8) | (crc_bytes[2] as u32);
        let actual = crc24(&decoded);
        if expected != actual {
            return Err(Error::InvalidArmor(format!(
                "armor CRC-24 mismatch: expected {expected:06X}, got {actual:06X}"
            )));
        }
    }

    Ok(decoded)
}

/// Encode raw binary OpenPGP packets into RFC 9580 ASCII Armor (without the deprecated CRC-24 line).
pub fn encode_armor(label: &str, data: &[u8]) -> String {
    let b64 = base64_encode(data);
    let mut out = String::with_capacity(b64.len() + b64.len() / 64 + 128);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is valid ASCII"));
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(B64_TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(B64_TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn base64_decode(s: &str) -> Result<Vec<u8>> {
    let bytes: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.len() % 4 != 0 {
        return Err(Error::InvalidArmor(format!(
            "base64 length ({}) is not a multiple of 4",
            bytes.len()
        )));
    }

    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let total_chunks = bytes.len() / 4;

    for (chunk_idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let is_last = chunk_idx + 1 == total_chunks;
        let v0 = b64_val(chunk[0])?;
        let v1 = b64_val(chunk[1])?;

        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return Err(Error::InvalidArmor("invalid base64 padding".into()));
            }
            if (v1 & 0x0F) != 0 {
                return Err(Error::InvalidArmor(
                    "non-zero trailing bits in base64 padding".into(),
                ));
            }
            out.push((v0 << 2) | (v1 >> 4));
        } else if chunk[3] == b'=' {
            if !is_last {
                return Err(Error::InvalidArmor("invalid base64 padding".into()));
            }
            let v2 = b64_val(chunk[2])?;
            if (v2 & 0x03) != 0 {
                return Err(Error::InvalidArmor(
                    "non-zero trailing bits in base64 padding".into(),
                ));
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        } else {
            let v2 = b64_val(chunk[2])?;
            let v3 = b64_val(chunk[3])?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
            out.push((v2 << 6) | v3);
        }
    }

    Ok(out)
}

fn b64_val(b: u8) -> Result<u8> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(Error::InvalidArmor(format!(
            "invalid base64 character: 0x{b:02X}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_base64_roundtrip() {
        for input in [
            &b""[..],
            &b"f"[..],
            &b"fo"[..],
            &b"foo"[..],
            &b"foob"[..],
            &b"fooba"[..],
            &b"foobar"[..],
            &[0x00, 0xFF, 0x80, 0x7F, 0x55, 0xAA],
        ] {
            let encoded = base64_encode(input);
            let decoded = base64_decode(&encoded).unwrap();
            assert_eq!(decoded, input);
        }
    }

    #[test]
    fn test_armor_v6_without_crc() {
        let payload = vec![0xC6, 0x0A, 0x06, 0, 0, 0, 0, 27, 0, 0, 0, 0];
        let armored = encode_armor(ARMOR_PUBLIC_KEY, &payload);
        assert!(!armored.contains("\n="));
        let decoded = decode_maybe_armored(armored.as_bytes()).unwrap();
        assert_eq!(decoded, payload);
    }

    #[test]
    fn test_armor_with_valid_and_invalid_crc() {
        let payload = b"hello openpgp";
        let b64 = base64_encode(payload);
        let c = crc24(payload);
        let crc_bytes = [(c >> 16) as u8, (c >> 8) as u8, c as u8];
        let crc_b64 = base64_encode(&crc_bytes);

        let valid = format!(
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\nComment: test\n\n{b64}\n={crc_b64}\n-----END PGP PUBLIC KEY BLOCK-----\n"
        );
        assert_eq!(decode_armor(valid.as_bytes()).unwrap(), payload);

        let bad = format!(
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n{b64}\n=AAAA\n-----END PGP PUBLIC KEY BLOCK-----\n"
        );
        assert!(decode_armor(bad.as_bytes()).is_err());
    }
}
