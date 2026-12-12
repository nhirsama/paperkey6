use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fmt;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::format::{Backup, SubkeyBackup, format_fpr_compact};

pub const TAG_SECRET_KEY: u8 = 5;
pub const TAG_PUBLIC_KEY: u8 = 6;
pub const TAG_SECRET_SUBKEY: u8 = 7;
pub const TAG_PUBLIC_SUBKEY: u8 = 14;

/// A single parsed OpenPGP packet referencing slices of the input stream.
#[derive(Debug, Clone, Copy)]
pub struct Packet<'a> {
    pub tag: u8,
    pub is_new_format: bool,
    pub body: &'a [u8],
    pub raw: &'a [u8],
}

/// Summary of the S2K protection header at the beginning of a v6 `secret_tail`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretProtection {
    Unencrypted,
    Aead {
        sym_alg: u8,
        aead_alg: u8,
        s2k_type: Option<u8>,
    },
    CfbSha1 {
        sym_alg: u8,
        s2k_type: Option<u8>,
    },
    GnuDummy,
}

impl SecretProtection {
    pub fn is_unencrypted(&self) -> bool {
        matches!(self, SecretProtection::Unencrypted)
    }

    pub fn is_gnu_dummy(&self) -> bool {
        matches!(self, SecretProtection::GnuDummy)
    }
}

impl fmt::Display for SecretProtection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SecretProtection::Unencrypted => write!(f, "UNENCRYPTED (S2K usage 0)"),
            SecretProtection::Aead {
                sym_alg,
                aead_alg,
                s2k_type,
            } => write!(
                f,
                "AEAD (cipher {}, aead {}, s2k {})",
                sym_alg_name(*sym_alg),
                aead_alg_name(*aead_alg),
                s2k_type_name(*s2k_type)
            ),
            SecretProtection::CfbSha1 { sym_alg, s2k_type } => write!(
                f,
                "CFB+SHA1 (cipher {}, s2k {})",
                sym_alg_name(*sym_alg),
                s2k_type_name(*s2k_type)
            ),
            SecretProtection::GnuDummy => write!(f, "GNU dummy stub (offline key)"),
        }
    }
}

fn sym_alg_name(id: u8) -> String {
    match id {
        7 => "AES-128".into(),
        8 => "AES-192".into(),
        9 => "AES-256".into(),
        10 => "Twofish".into(),
        11 => "Camellia-128".into(),
        12 => "Camellia-192".into(),
        13 => "Camellia-256".into(),
        other => format!("id:{other}"),
    }
}

fn aead_alg_name(id: u8) -> String {
    match id {
        1 => "EAX".into(),
        2 => "OCB".into(),
        3 => "GCM".into(),
        other => format!("id:{other}"),
    }
}

fn s2k_type_name(s2k: Option<u8>) -> String {
    match s2k {
        Some(0) => "Simple".into(),
        Some(1) => "Salted".into(),
        Some(3) => "Iterated+Salted".into(),
        Some(4) => "Argon2".into(),
        Some(other) => format!("id:{other}"),
        None => "unknown".into(),
    }
}

/// Inspect the S2K protection header of an OpenPGP v6 `secret_tail` (RFC 9580 Section 5.5.3).
pub fn inspect_v6_secret_protection(secret_tail: &[u8]) -> Result<SecretProtection> {
    if secret_tail.is_empty() {
        return Err(Error::InvalidPacket(
            "secret key packet has empty secret key material".into(),
        ));
    }

    match secret_tail[0] {
        0 => {
            if secret_tail.len() < 2 {
                return Err(Error::InvalidPacket(
                    "unencrypted v6 secret key packet has no secret key material".into(),
                ));
            }
            Ok(SecretProtection::Unencrypted)
        }
        253 => {
            // RFC 9580 Section 5.5.3 (v6 AEAD):
            // [0]=253, [1]=params_len, [2]=sym_alg, [3]=aead_alg, [4]=s2k_len, [5..5+s2k_len]=s2k,
            // followed by nonce (params_len - 3 - s2k_len bytes), ciphertext, and 16-byte AEAD tag.
            if secret_tail.len() < 5 {
                return Err(Error::InvalidPacket(
                    "truncated v6 AEAD secret key S2K parameters".into(),
                ));
            }
            let params_len = secret_tail[1] as usize;
            if params_len < 3 || secret_tail.len() < 2 + params_len {
                return Err(Error::InvalidPacket(
                    "truncated v6 AEAD secret key parameters block".into(),
                ));
            }
            let sym_alg = secret_tail[2];
            let aead_alg = secret_tail[3];
            let s2k_len = secret_tail[4] as usize;
            if s2k_len == 0 {
                return Err(Error::InvalidPacket(
                    "v6 AEAD secret key has zero-length S2K specifier".into(),
                ));
            }
            if 3 + s2k_len > params_len {
                return Err(Error::InvalidPacket(
                    "v6 AEAD S2K length exceeds parameter block".into(),
                ));
            }
            let s2k_spec = &secret_tail[5..5 + s2k_len];
            if is_gnu_dummy_s2k(s2k_spec) {
                return Ok(SecretProtection::GnuDummy);
            }
            let nonce_len = params_len - (3 + s2k_len);
            if let Some(expected_nonce) = known_aead_nonce_len(aead_alg) {
                if nonce_len != expected_nonce {
                    return Err(Error::InvalidPacket(format!(
                        "invalid v6 AEAD nonce length for {}: expected {expected_nonce} bytes, got {nonce_len}",
                        aead_alg_name(aead_alg)
                    )));
                }
            } else if nonce_len == 0 {
                return Err(Error::InvalidPacket(
                    "v6 AEAD secret key parameter block is missing nonce".into(),
                ));
            }
            let ct_and_tag_len = secret_tail.len() - (2 + params_len);
            if ct_and_tag_len <= 16 {
                return Err(Error::InvalidPacket(format!(
                    "v6 AEAD secret key ciphertext+tag too short ({ct_and_tag_len} bytes; must exceed 16-byte tag)"
                )));
            }
            Ok(SecretProtection::Aead {
                sym_alg,
                aead_alg,
                s2k_type: s2k_spec.first().copied(),
            })
        }
        254 => {
            // RFC 9580 Section 5.5.3 (v6 CFB with SHA-1):
            // [0]=254, [1]=params_len, [2]=sym_alg, [3]=s2k_len, [4..4+s2k_len]=s2k,
            // followed by IV (params_len - 2 - s2k_len bytes), ciphertext, and 20-byte SHA-1 digest.
            if secret_tail.len() < 4 {
                return Err(Error::InvalidPacket(
                    "truncated v6 CFB secret key S2K parameters".into(),
                ));
            }
            let params_len = secret_tail[1] as usize;
            if params_len < 2 || secret_tail.len() < 2 + params_len {
                return Err(Error::InvalidPacket(
                    "truncated v6 CFB secret key parameters block".into(),
                ));
            }
            let sym_alg = secret_tail[2];
            let s2k_len = secret_tail[3] as usize;
            if s2k_len == 0 {
                return Err(Error::InvalidPacket(
                    "v6 CFB secret key has zero-length S2K specifier".into(),
                ));
            }
            if 2 + s2k_len > params_len {
                return Err(Error::InvalidPacket(
                    "v6 CFB S2K length exceeds parameter block".into(),
                ));
            }
            let s2k_spec = &secret_tail[4..4 + s2k_len];
            if is_gnu_dummy_s2k(s2k_spec) {
                return Ok(SecretProtection::GnuDummy);
            }
            let iv_len = params_len - (2 + s2k_len);
            if let Some(expected_iv) = known_cipher_block_len(sym_alg) {
                if iv_len != expected_iv {
                    return Err(Error::InvalidPacket(format!(
                        "invalid v6 CFB IV length for {}: expected {expected_iv} bytes, got {iv_len}",
                        sym_alg_name(sym_alg)
                    )));
                }
            } else if iv_len == 0 {
                return Err(Error::InvalidPacket(
                    "v6 CFB secret key parameter block is missing IV".into(),
                ));
            }
            let ct_and_hash_len = secret_tail.len() - (2 + params_len);
            if ct_and_hash_len <= 20 {
                return Err(Error::InvalidPacket(format!(
                    "v6 CFB secret key ciphertext+SHA1 too short ({ct_and_hash_len} bytes; must exceed 20-byte digest)"
                )));
            }
            Ok(SecretProtection::CfbSha1 {
                sym_alg,
                s2k_type: s2k_spec.first().copied(),
            })
        }
        255 => Err(Error::InvalidPacket(
            "S2K usage 255 (malleable CFB) is forbidden for OpenPGP v6 secret key packets per RFC 9580 Section 5.5.3"
                .into(),
        )),
        other => Err(Error::InvalidPacket(format!(
            "legacy S2K usage {other} is forbidden for OpenPGP v6 secret key packets per RFC 9580 Section 5.5.3; expected 0, 253, or 254"
        ))),
    }
}

fn known_aead_nonce_len(aead_alg: u8) -> Option<usize> {
    match aead_alg {
        1 => Some(16), // EAX
        2 => Some(15), // OCB
        3 => Some(12), // GCM
        _ => None,
    }
}

fn known_cipher_block_len(sym_alg: u8) -> Option<usize> {
    match sym_alg {
        7..=13 => Some(16), // AES-128/192/256, Twofish, Camellia-128/192/256
        _ => None,
    }
}

/// Allowed non-key packet tags inside an OpenPGP Transferable Public/Secret Key (RFC 9580 §10.1–10.2).
fn is_valid_cert_aux_tag(tag: u8) -> bool {
    matches!(tag, 2 | 12 | 13 | 17 | 21)
}

fn is_gnu_dummy_s2k(s2k_spec: &[u8]) -> bool {
    // Private S2K type 101 (0x65) + "GNU" + mode (e.g. 0x01 = gnu-dummy, 0x02 = divert-to-card).
    // Note: in OpenPGP S2K specifiers, type 101 starts with [101, hash_alg, b'G', b'N', b'U', mode]
    // or in some encodings [101, b'G', b'N', b'U', mode]. Check both defensively.
    if s2k_spec.first() != Some(&101) {
        return false;
    }
    s2k_spec.windows(3).any(|w| w == b"GNU")
}

/// Parse an OpenPGP binary packet stream into individual packets (RFC 9580 Section 4.2).
pub fn parse_packets(data: &[u8]) -> Result<Vec<Packet<'_>>> {
    let mut packets = Vec::new();
    let mut pos = 0usize;

    while pos < data.len() {
        let start = pos;
        let first = data[pos];
        if (first & 0x80) == 0 {
            return Err(Error::InvalidPacket(format!(
                "byte 0x{first:02X} at offset {pos} does not have OpenPGP packet header bit 7 set"
            )));
        }
        pos += 1;

        let (tag, is_new_format, body_len) = if (first & 0x40) != 0 {
            // OpenPGP (new) format packet header.
            let tag = first & 0x3F;
            if pos >= data.len() {
                return Err(Error::InvalidPacket(
                    "truncated new-format packet length".into(),
                ));
            }
            let b0 = data[pos];
            pos += 1;
            let len = match b0 {
                0..=191 => b0 as usize,
                192..=223 => {
                    if pos >= data.len() {
                        return Err(Error::InvalidPacket(
                            "truncated 2-octet packet length".into(),
                        ));
                    }
                    let b1 = data[pos];
                    pos += 1;
                    (((b0 as usize) - 192) << 8) + (b1 as usize) + 192
                }
                255 => {
                    if pos + 4 > data.len() {
                        return Err(Error::InvalidPacket(
                            "truncated 5-octet packet length".into(),
                        ));
                    }
                    let len = u32::from_be_bytes([
                        data[pos],
                        data[pos + 1],
                        data[pos + 2],
                        data[pos + 3],
                    ]) as usize;
                    pos += 4;
                    len
                }
                224..=254 => {
                    return Err(Error::InvalidPacket(format!(
                        "partial body length (0x{b0:02X}) is forbidden for key/certificate packets (tag {tag}) per RFC 9580 Section 4.2.1.4"
                    )));
                }
            };
            (tag, true, len)
        } else {
            // Legacy format packet header (permitted only when skipping non-v6 packets).
            let tag = (first >> 2) & 0x0F;
            let len_type = first & 0x03;
            let len = match len_type {
                0 => {
                    if pos >= data.len() {
                        return Err(Error::InvalidPacket(
                            "truncated 1-octet legacy packet length".into(),
                        ));
                    }
                    let l = data[pos] as usize;
                    pos += 1;
                    l
                }
                1 => {
                    if pos + 2 > data.len() {
                        return Err(Error::InvalidPacket(
                            "truncated 2-octet legacy packet length".into(),
                        ));
                    }
                    let l = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
                    pos += 2;
                    l
                }
                2 => {
                    if pos + 4 > data.len() {
                        return Err(Error::InvalidPacket(
                            "truncated 4-octet legacy packet length".into(),
                        ));
                    }
                    let l = u32::from_be_bytes([
                        data[pos],
                        data[pos + 1],
                        data[pos + 2],
                        data[pos + 3],
                    ]) as usize;
                    pos += 4;
                    l
                }
                3 => {
                    return Err(Error::InvalidPacket(format!(
                        "legacy indeterminate-length packet header (tag {tag}) is not allowed per RFC 9580 Section 4.2.2"
                    )));
                }
                _ => unreachable!(),
            };
            (tag, false, len)
        };

        if tag == 0 {
            return Err(Error::InvalidPacket(format!(
                "reserved packet tag 0 at offset {start}"
            )));
        }

        let end = pos.checked_add(body_len).ok_or_else(|| {
            Error::InvalidPacket(format!("packet length overflow at offset {start}"))
        })?;
        if end > data.len() {
            return Err(Error::InvalidPacket(format!(
                "truncated packet body for tag {tag}: need {body_len} bytes, only {} remain",
                data.len() - pos
            )));
        }

        packets.push(Packet {
            tag,
            is_new_format,
            body: &data[pos..end],
            raw: &data[start..end],
        });
        pos = end;
    }

    if packets.is_empty() {
        return Err(Error::InvalidPacket("no OpenPGP packets found".into()));
    }
    Ok(packets)
}

/// Encode a single OpenPGP packet using the OpenPGP (new) format header (RFC 9580 Section 4.2).
pub fn encode_new_format_packet(tag: u8, body: &[u8], out: &mut Vec<u8>) -> Result<()> {
    if tag > 63 {
        return Err(Error::InvalidPacket(format!(
            "packet tag {tag} out of range"
        )));
    }
    out.push(0xC0 | tag);
    let len = body.len();
    if len < 192 {
        out.push(len as u8);
    } else if len <= 8383 {
        let adj = len - 192;
        out.push(((adj >> 8) as u8) + 192);
        out.push((adj & 0xFF) as u8);
    } else {
        let len_u32 = u32::try_from(len)
            .map_err(|_| Error::InvalidPacket("packet body exceeds 4 GiB".into()))?;
        out.push(255);
        out.extend_from_slice(&len_u32.to_be_bytes());
    }
    out.extend_from_slice(body);
    Ok(())
}

/// Split a v6 Public/Secret Key packet body into `(public_body, secret_tail)`.
///
/// RFC 9580 Section 5.5.2.3:
/// - `[0]`     : version (`6`)
/// - `[1..5]`  : creation time (u32 BE)
/// - `[5]`     : public-key algorithm ID
/// - `[6..10]` : public key octet count `N` (u32 BE)
/// - `[10..10+N]`: algorithm-specific public key material
pub fn split_v6_key_body(tag: u8, body: &[u8]) -> Result<(&[u8], &[u8])> {
    if body.is_empty() {
        return Err(Error::InvalidPacket(format!(
            "empty key packet body (tag {tag})"
        )));
    }
    let version = body[0];
    if version != 6 {
        return Err(Error::UnsupportedKeyVersion { tag, version });
    }
    if body.len() < 10 {
        return Err(Error::InvalidPacket(format!(
            "truncated v6 key packet header (tag {tag}): {} bytes",
            body.len()
        )));
    }
    let pub_len = u32::from_be_bytes([body[6], body[7], body[8], body[9]]) as usize;
    if pub_len == 0 {
        return Err(Error::InvalidPacket(format!(
            "v6 key packet (tag {tag}) has zero-length public key material"
        )));
    }
    let prefix_len = 10usize
        .checked_add(pub_len)
        .ok_or_else(|| Error::InvalidPacket("v6 public key length overflow".into()))?;
    if prefix_len > body.len() {
        return Err(Error::InvalidPacket(format!(
            "v6 public key length ({pub_len}) exceeds packet body ({} bytes) for tag {tag}",
            body.len()
        )));
    }
    Ok((&body[..prefix_len], &body[prefix_len..]))
}

/// Compute the 32-byte OpenPGP v6 SHA-256 fingerprint (RFC 9580 Section 5.5.4).
///
/// `SHA-256( 0x9B || u32_be(public_body.len()) || public_body )`
pub fn v6_fingerprint(public_body: &[u8]) -> Result<[u8; 32]> {
    let len_u32 = u32::try_from(public_body.len())
        .map_err(|_| Error::InvalidPacket("v6 public key body exceeds 4 GiB".into()))?;
    let mut hasher = Sha256::new();
    hasher.update([0x9B]);
    hasher.update(len_u32.to_be_bytes());
    hasher.update(public_body);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

#[derive(Debug, Default, Clone)]
pub struct ExtractOptions {
    pub primary_only: bool,
    /// Optional hex fingerprint prefixes (case-insensitive, spaces ignored) to select specific keys.
    pub key_filters: Vec<String>,
    pub allow_unencrypted: bool,
}

#[derive(Debug, Clone)]
pub struct ExtractReport {
    pub input_bytes: usize,
    pub warnings: Vec<String>,
    pub has_unencrypted: bool,
}

/// Extract secret key material from an OpenPGP v6 Transferable Secret Key (binary packets).
pub fn extract_from_tsk(
    tsk_bytes: &[u8],
    opts: &ExtractOptions,
) -> Result<(Backup, ExtractReport)> {
    let packets = parse_packets(tsk_bytes)?;

    // RFC 9580 Section 10.2: a Transferable Secret Key MUST begin with a primary key packet.
    if !matches!(packets[0].tag, TAG_SECRET_KEY | TAG_PUBLIC_KEY) {
        return Err(Error::InvalidPacket(format!(
            "transferable secret key must begin with a primary key packet (tag 5 or 6), found tag {}",
            packets[0].tag
        )));
    }

    let mut primary_fpr: Option<[u8; 32]> = None;
    let mut primary_secret: Option<Zeroizing<Vec<u8>>> = None;
    let mut subkeys: Vec<SubkeyBackup> = Vec::new();
    let mut warnings = Vec::new();
    let mut has_unencrypted = false;

    for pkt in &packets {
        match pkt.tag {
            TAG_SECRET_KEY | TAG_PUBLIC_KEY => {
                if primary_fpr.is_some() {
                    return Err(Error::MultipleCertificates);
                }
                if !pkt.is_new_format {
                    return Err(Error::InvalidPacket(
                        "v6 primary key packet must use OpenPGP (new) packet header format".into(),
                    ));
                }
                let (pub_body, secret_tail) = split_v6_key_body(pkt.tag, pkt.body)?;
                let fpr = v6_fingerprint(pub_body)?;
                primary_fpr = Some(fpr);

                if pkt.tag == TAG_PUBLIC_KEY {
                    if !secret_tail.is_empty() {
                        return Err(Error::InvalidPacket(
                            "v6 Public-Key packet contains trailing bytes".into(),
                        ));
                    }
                    warnings.push(format!(
                        "primary key {} has no secret material (offline primary key); backing up subkeys only",
                        format_fpr_compact(&fpr)
                    ));
                } else {
                    let prot = inspect_v6_secret_protection(secret_tail)?;
                    if prot.is_gnu_dummy() {
                        warnings.push(format!(
                            "primary key {} is a GNU dummy stub (offline key); skipping its secret material",
                            format_fpr_compact(&fpr)
                        ));
                    } else {
                        if prot.is_unencrypted() {
                            if !opts.allow_unencrypted {
                                return Err(Error::UnencryptedSecretKey {
                                    fingerprint: format_fpr_compact(&fpr),
                                });
                            }
                            has_unencrypted = true;
                        }
                        if secret_tail.len() > u16::MAX as usize {
                            return Err(Error::SecretTooLarge {
                                fingerprint: format_fpr_compact(&fpr),
                                len: secret_tail.len(),
                            });
                        }
                        primary_secret = Some(Zeroizing::new(secret_tail.to_vec()));
                    }
                }
            }
            TAG_SECRET_SUBKEY => {
                if primary_fpr.is_none() {
                    return Err(Error::InvalidPacket(
                        "encountered Secret-Subkey before primary key packet".into(),
                    ));
                }
                if opts.primary_only {
                    continue;
                }
                if !pkt.is_new_format {
                    return Err(Error::InvalidPacket(
                        "v6 subkey packet must use OpenPGP (new) packet header format".into(),
                    ));
                }
                let (pub_body, secret_tail) = split_v6_key_body(pkt.tag, pkt.body)?;
                let fpr = v6_fingerprint(pub_body)?;
                let prot = inspect_v6_secret_protection(secret_tail)?;
                if prot.is_gnu_dummy() {
                    warnings.push(format!(
                        "subkey {} is a GNU dummy stub; skipping",
                        format_fpr_compact(&fpr)
                    ));
                    continue;
                }
                if prot.is_unencrypted() {
                    if !opts.allow_unencrypted {
                        return Err(Error::UnencryptedSecretKey {
                            fingerprint: format_fpr_compact(&fpr),
                        });
                    }
                    has_unencrypted = true;
                }
                if secret_tail.len() > u16::MAX as usize {
                    return Err(Error::SecretTooLarge {
                        fingerprint: format_fpr_compact(&fpr),
                        len: secret_tail.len(),
                    });
                }
                subkeys.push(SubkeyBackup {
                    fingerprint: fpr,
                    secret: Zeroizing::new(secret_tail.to_vec()),
                });
            }
            TAG_PUBLIC_SUBKEY => {
                if !pkt.is_new_format {
                    return Err(Error::InvalidPacket(
                        "v6 Public-Subkey packet must use OpenPGP (new) packet header format"
                            .into(),
                    ));
                }
                // Validate version even for public-only subkeys so mixed v4/v6 anomalies surface.
                let (pub_body, tail) = split_v6_key_body(pkt.tag, pkt.body)?;
                if !tail.is_empty() {
                    return Err(Error::InvalidPacket(
                        "v6 Public-Subkey packet contains trailing bytes".into(),
                    ));
                }
                let _ = v6_fingerprint(pub_body)?;
            }
            tag if is_valid_cert_aux_tag(tag) => {
                // Signatures, User IDs, User Attributes, Trust, and Padding are ignored on extract.
            }
            other => {
                return Err(Error::InvalidPacket(format!(
                    "unexpected non-certificate packet tag {other} in transferable secret key (RFC 9580 Section 10.2)"
                )));
            }
        }
    }

    let primary_fpr = primary_fpr.ok_or_else(|| {
        Error::InvalidPacket("no primary key packet (tag 5 or 6) found in input".into())
    })?;

    // Apply --key <FPR> filter if specified.
    if !opts.key_filters.is_empty() {
        let normalized_filters = normalize_filters(&opts.key_filters)?;
        let mut selected_primary = false;
        let mut selected_subkeys: HashSet<[u8; 32]> = HashSet::new();

        for raw_filter in &normalized_filters {
            let mut matches: Vec<([u8; 32], bool)> = Vec::new();
            if primary_secret.is_some() && format_fpr_compact(&primary_fpr).starts_with(raw_filter)
            {
                matches.push((primary_fpr, true));
            }
            for sk in &subkeys {
                if format_fpr_compact(&sk.fingerprint).starts_with(raw_filter) {
                    matches.push((sk.fingerprint, false));
                }
            }
            match matches.len() {
                0 => return Err(Error::KeyNotFound(raw_filter.clone())),
                1 => {
                    let (fpr, is_primary) = matches[0];
                    if is_primary {
                        selected_primary = true;
                    } else {
                        selected_subkeys.insert(fpr);
                    }
                }
                _ => return Err(Error::AmbiguousKeyFilter(raw_filter.clone())),
            }
        }

        if !selected_primary {
            primary_secret = None;
        }
        subkeys.retain(|sk| selected_subkeys.contains(&sk.fingerprint));
    }

    if primary_secret.is_none() && subkeys.is_empty() {
        return Err(Error::NoSecretKeys);
    }
    if subkeys.len() > u8::MAX as usize {
        return Err(Error::TooManySubkeys(subkeys.len()));
    }

    // Re-evaluate whether any retained key is unencrypted (in case --key filtered out an unencrypted key).
    if has_unencrypted {
        let primary_unenc = primary_secret
            .as_ref()
            .and_then(|s| inspect_v6_secret_protection(s).ok())
            .is_some_and(|p| p.is_unencrypted());
        let subkey_unenc = subkeys.iter().any(|sk| {
            inspect_v6_secret_protection(&sk.secret)
                .ok()
                .is_some_and(|p| p.is_unencrypted())
        });
        has_unencrypted = primary_unenc || subkey_unenc;
    }

    // Validate uniqueness of fingerprints.
    let mut seen = HashSet::new();
    seen.insert(primary_fpr);
    for sk in &subkeys {
        if !seen.insert(sk.fingerprint) {
            return Err(Error::DuplicateFingerprint(format_fpr_compact(
                &sk.fingerprint,
            )));
        }
    }

    let backup = Backup {
        primary_fpr,
        primary_secret,
        subkeys,
    };

    let report = ExtractReport {
        input_bytes: tsk_bytes.len(),
        warnings,
        has_unencrypted,
    };

    Ok((backup, report))
}

fn normalize_filters(filters: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::with_capacity(filters.len());
    for f in filters {
        let cleaned: String = f
            .chars()
            .filter(|c| !c.is_whitespace() && *c != ':')
            .map(|c| c.to_ascii_uppercase())
            .collect();
        if cleaned.is_empty()
            || cleaned.len() > 64
            || !cleaned.chars().all(|c| c.is_ascii_hexdigit())
        {
            return Err(Error::InvalidKeyFilter(f.clone()));
        }
        out.push(cleaned);
    }
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct RestoreReport {
    pub primary_restored: bool,
    pub subkeys_restored: usize,
    pub unmatched_pubring_subkeys: Vec<[u8; 32]>,
}

/// Reconstruct an OpenPGP v6 Transferable Secret Key (binary packets) by combining a public key
/// certificate (`pubring_bytes`) with a parsed PK6 `backup`.
pub fn restore_to_tsk(
    pubring_bytes: &[u8],
    backup: &Backup,
) -> Result<(Zeroizing<Vec<u8>>, RestoreReport)> {
    // Validate every backed-up v6 secret_tail before restoring (e.g., reject RFC 9580-forbidden
    // S2K usage 255 or truncated/malformed S2K headers).
    if let Some(sec) = &backup.primary_secret {
        let prot = inspect_v6_secret_protection(sec)?;
        if prot.is_gnu_dummy() {
            return Err(Error::InvalidPacket(
                "primary secret in backup is a GNU dummy stub, not real secret key material".into(),
            ));
        }
    }
    for sk in &backup.subkeys {
        let prot = inspect_v6_secret_protection(&sk.secret)?;
        if prot.is_gnu_dummy() {
            return Err(Error::InvalidPacket(
                "subkey secret in backup is a GNU dummy stub, not real secret key material".into(),
            ));
        }
    }

    let packets = parse_packets(pubring_bytes)?;

    // RFC 9580 Section 10.1: a Transferable Public Key MUST begin with a Public-Key packet (tag 6).
    if matches!(packets[0].tag, TAG_SECRET_KEY | TAG_SECRET_SUBKEY) {
        return Err(Error::InvalidPacket(
            "pubring input contains a secret key packet; pass the public certificate to --pubring"
                .into(),
        ));
    }
    if packets[0].tag != TAG_PUBLIC_KEY {
        return Err(Error::InvalidPacket(format!(
            "pubring must begin with a Public-Key packet (tag 6), found tag {}",
            packets[0].tag
        )));
    }

    let mut out = Zeroizing::new(Vec::with_capacity(pubring_bytes.len() + 1024));
    let mut seen_primary = false;
    let mut primary_restored = false;
    let mut seen_pubring_keys: HashSet<[u8; 32]> = HashSet::new();
    let mut matched_subkeys: HashSet<[u8; 32]> = HashSet::new();
    let mut unmatched_pubring_subkeys: Vec<[u8; 32]> = Vec::new();

    for pkt in &packets {
        match pkt.tag {
            TAG_PUBLIC_KEY => {
                if seen_primary {
                    return Err(Error::MultipleCertificates);
                }
                seen_primary = true;
                if !pkt.is_new_format {
                    return Err(Error::InvalidPacket(
                        "v6 Public-Key packet must use OpenPGP (new) packet header format".into(),
                    ));
                }
                let (pub_body, tail) = split_v6_key_body(pkt.tag, pkt.body)?;
                if !tail.is_empty() {
                    return Err(Error::InvalidPacket(
                        "v6 Public-Key packet contains trailing bytes".into(),
                    ));
                }
                let fpr = v6_fingerprint(pub_body)?;
                if fpr != backup.primary_fpr {
                    return Err(Error::PrimaryFingerprintMismatch {
                        backup: format_fpr_compact(&backup.primary_fpr),
                        pubring: format_fpr_compact(&fpr),
                    });
                }
                seen_pubring_keys.insert(fpr);

                if let Some(sec) = &backup.primary_secret {
                    let mut body = Zeroizing::new(Vec::with_capacity(pub_body.len() + sec.len()));
                    body.extend_from_slice(pub_body);
                    body.extend_from_slice(sec);
                    encode_new_format_packet(TAG_SECRET_KEY, &body, &mut out)?;
                    primary_restored = true;
                } else {
                    // Offline primary key: preserve the Public-Key packet as-is.
                    out.extend_from_slice(pkt.raw);
                }
            }
            TAG_SECRET_KEY | TAG_SECRET_SUBKEY => {
                return Err(Error::InvalidPacket(
                    "pubring input contains a secret key packet; pass the public certificate to --pubring"
                        .into(),
                ));
            }
            TAG_PUBLIC_SUBKEY => {
                if !seen_primary {
                    return Err(Error::InvalidPacket(
                        "encountered Public-Subkey before primary Public-Key packet".into(),
                    ));
                }
                if !pkt.is_new_format {
                    return Err(Error::InvalidPacket(
                        "v6 Public-Subkey packet must use OpenPGP (new) packet header format"
                            .into(),
                    ));
                }
                let (pub_body, tail) = split_v6_key_body(pkt.tag, pkt.body)?;
                if !tail.is_empty() {
                    return Err(Error::InvalidPacket(
                        "v6 Public-Subkey packet contains trailing bytes".into(),
                    ));
                }
                let fpr = v6_fingerprint(pub_body)?;
                if !seen_pubring_keys.insert(fpr) {
                    return Err(Error::DuplicateFingerprint(format_fpr_compact(&fpr)));
                }

                if let Some(sk) = backup.subkeys.iter().find(|s| s.fingerprint == fpr) {
                    let mut body =
                        Zeroizing::new(Vec::with_capacity(pub_body.len() + sk.secret.len()));
                    body.extend_from_slice(pub_body);
                    body.extend_from_slice(&sk.secret);
                    encode_new_format_packet(TAG_SECRET_SUBKEY, &body, &mut out)?;
                    matched_subkeys.insert(fpr);
                } else {
                    // Subkey not present in backup (e.g., added later or excluded via --primary-only).
                    out.extend_from_slice(pkt.raw);
                    unmatched_pubring_subkeys.push(fpr);
                }
            }
            tag if is_valid_cert_aux_tag(tag) => {
                // Preserve User IDs, signatures, binding signatures, revocations, etc. verbatim.
                out.extend_from_slice(pkt.raw);
            }
            other => {
                return Err(Error::InvalidPacket(format!(
                    "unexpected non-certificate packet tag {other} in public key certificate (RFC 9580 Section 10.1)"
                )));
            }
        }
    }

    if !seen_primary {
        return Err(Error::InvalidPacket(
            "no primary Public-Key packet (tag 6) found in pubring".into(),
        ));
    }

    // Ensure every backed-up subkey was matched and restored.
    for sk in &backup.subkeys {
        if !matched_subkeys.contains(&sk.fingerprint) {
            return Err(Error::MissingSubkeyInPubring {
                fingerprint: format_fpr_compact(&sk.fingerprint),
            });
        }
    }

    let report = RestoreReport {
        primary_restored,
        subkeys_restored: matched_subkeys.len(),
        unmatched_pubring_subkeys,
    };

    Ok((out, report))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_fake_v6_pub_body(alg: u8, pub_material: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.push(6); // version 6
        body.extend_from_slice(&1_700_000_000u32.to_be_bytes());
        body.push(alg);
        body.extend_from_slice(&(pub_material.len() as u32).to_be_bytes());
        body.extend_from_slice(pub_material);
        body
    }

    fn make_fake_aead_secret_tail(cipher_len: usize) -> Vec<u8> {
        let mut s = vec![
            253, // AEAD
            38,  // params_len: sym(1)+aead(1)+s2k_len(1)+argon2(20)+nonce(15)
            9,   // AES-256
            2,   // OCB
            20,  // s2k_len
            4,   // Argon2
        ];
        s.extend_from_slice(&[0x11u8; 16]); // salt
        s.extend_from_slice(&[1, 4, 16]); // t, p, m
        s.extend_from_slice(&[0x22u8; 15]); // nonce
        s.extend_from_slice(&vec![0xABu8; cipher_len]); // ciphertext
        s.extend_from_slice(&[0xCCu8; 16]); // tag
        s
    }

    #[test]
    fn test_packet_length_encoding_1_2_5_bytes() {
        for &size in &[0usize, 1, 191, 192, 500, 8383, 8384, 20_000] {
            let body = vec![0x42u8; size];
            let mut buf = Vec::new();
            encode_new_format_packet(TAG_PUBLIC_KEY, &body, &mut buf).unwrap();
            let pkts = parse_packets(&buf).unwrap();
            assert_eq!(pkts.len(), 1);
            assert_eq!(pkts[0].tag, TAG_PUBLIC_KEY);
            assert_eq!(pkts[0].body.len(), size);
        }
    }

    #[test]
    fn test_synthetic_v6_large_pqc_roundtrip() {
        // Simulate a large (>8383 B) PQC primary key + subkey + signature packet.
        let primary_pub = make_fake_v6_pub_body(35, &vec![0xAAu8; 9000]);
        let primary_sec = make_fake_aead_secret_tail(64);
        let sub_pub = make_fake_v6_pub_body(36, &vec![0xBBu8; 1216]);
        let sub_sec = make_fake_aead_secret_tail(96);
        let sig_body = vec![0x55u8; 3350];

        let mut tsk = Vec::new();
        let mut sec_primary_body = primary_pub.clone();
        sec_primary_body.extend_from_slice(&primary_sec);
        encode_new_format_packet(TAG_SECRET_KEY, &sec_primary_body, &mut tsk).unwrap();
        encode_new_format_packet(2, &sig_body, &mut tsk).unwrap();
        let mut sec_sub_body = sub_pub.clone();
        sec_sub_body.extend_from_slice(&sub_sec);
        encode_new_format_packet(TAG_SECRET_SUBKEY, &sec_sub_body, &mut tsk).unwrap();
        encode_new_format_packet(2, &sig_body, &mut tsk).unwrap();

        let mut tpk = Vec::new();
        encode_new_format_packet(TAG_PUBLIC_KEY, &primary_pub, &mut tpk).unwrap();
        encode_new_format_packet(2, &sig_body, &mut tpk).unwrap();
        encode_new_format_packet(TAG_PUBLIC_SUBKEY, &sub_pub, &mut tpk).unwrap();
        encode_new_format_packet(2, &sig_body, &mut tpk).unwrap();

        let (backup, report) = extract_from_tsk(&tsk, &ExtractOptions::default()).unwrap();
        assert!(!report.has_unencrypted);
        assert!(backup.primary_secret.is_some());
        assert_eq!(backup.subkeys.len(), 1);

        let (restored, rreport) = restore_to_tsk(&tpk, &backup).unwrap();
        assert!(rreport.primary_restored);
        assert_eq!(rreport.subkeys_restored, 1);
        assert!(rreport.unmatched_pubring_subkeys.is_empty());
        assert_eq!(&*restored, &tsk);
    }

    #[test]
    fn test_v4_key_is_rejected() {
        let mut v4_body = vec![4u8; 30];
        v4_body[0] = 4;
        let mut buf = Vec::new();
        encode_new_format_packet(TAG_SECRET_KEY, &v4_body, &mut buf).unwrap();
        let err = extract_from_tsk(&buf, &ExtractOptions::default()).unwrap_err();
        assert!(matches!(
            err,
            Error::UnsupportedKeyVersion { tag: 5, version: 4 }
        ));
    }

    #[test]
    fn test_unencrypted_rejected_by_default() {
        let primary_pub = make_fake_v6_pub_body(27, &[0x11u8; 32]);
        let mut sec_body = primary_pub.clone();
        sec_body.push(0); // S2K usage = 0 (unencrypted)
        sec_body.extend_from_slice(&[0x99u8; 32]);

        let mut tsk = Vec::new();
        encode_new_format_packet(TAG_SECRET_KEY, &sec_body, &mut tsk).unwrap();

        let err = extract_from_tsk(&tsk, &ExtractOptions::default()).unwrap_err();
        assert!(matches!(err, Error::UnencryptedSecretKey { .. }));

        let opts = ExtractOptions {
            allow_unencrypted: true,
            ..Default::default()
        };
        let (_, report) = extract_from_tsk(&tsk, &opts).unwrap();
        assert!(report.has_unencrypted);
    }
}
