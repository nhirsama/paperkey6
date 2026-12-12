use std::fmt;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    InvalidArmor(String),
    InvalidPacket(String),
    UnsupportedKeyVersion {
        tag: u8,
        version: u8,
    },
    MultipleCertificates,
    NoSecretKeys,
    UnencryptedSecretKey {
        fingerprint: String,
    },
    SecretTooLarge {
        fingerprint: String,
        len: usize,
    },
    TooManySubkeys(usize),
    DuplicateFingerprint(String),
    KeyNotFound(String),
    AmbiguousKeyFilter(String),
    InvalidKeyFilter(String),
    InvalidFormat(String),
    Base16LineError {
        line_number: usize,
        reason: String,
    },
    ChecksumMismatch {
        expected: [u8; 8],
        actual: [u8; 8],
    },
    PrimaryFingerprintMismatch {
        backup: String,
        pubring: String,
    },
    MissingSubkeyInPubring {
        fingerprint: String,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "I/O error: {e}"),
            Error::InvalidArmor(msg) => write!(f, "invalid ASCII Armor: {msg}"),
            Error::InvalidPacket(msg) => write!(f, "invalid OpenPGP packet: {msg}"),
            Error::UnsupportedKeyVersion { tag, version } => {
                if *version == 4 || *version == 3 {
                    write!(
                        f,
                        "unsupported OpenPGP v{version} key packet (tag {tag}); paperkey6 only supports OpenPGP v6 (RFC 9580) keys (use classic paperkey for v4 keys)"
                    )
                } else {
                    write!(
                        f,
                        "unsupported OpenPGP key version {version} in packet tag {tag}; expected version 6 (RFC 9580)"
                    )
                }
            }
            Error::MultipleCertificates => write!(
                f,
                "input contains multiple certificates; export and back up one certificate at a time"
            ),
            Error::NoSecretKeys => write!(f, "no extractable secret key material found in input"),
            Error::UnencryptedSecretKey { fingerprint } => write!(
                f,
                "refusing to extract unencrypted secret key ({fingerprint}); protect the key with a passphrase first or pass --allow-unencrypted"
            ),
            Error::SecretTooLarge { fingerprint, len } => write!(
                f,
                "secret key material for {fingerprint} is {len} bytes, exceeding PK6 v1 limit of 65535 bytes"
            ),
            Error::TooManySubkeys(count) => write!(
                f,
                "too many subkeys ({count}); PK6 v1 supports at most 255 subkeys"
            ),
            Error::DuplicateFingerprint(fpr) => {
                write!(f, "duplicate key fingerprint in backup: {fpr}")
            }
            Error::KeyNotFound(filter) => {
                write!(f, "requested key filter did not match any key: {filter}")
            }
            Error::AmbiguousKeyFilter(filter) => {
                write!(f, "key filter matched multiple keys: {filter}")
            }
            Error::InvalidKeyFilter(filter) => {
                write!(f, "invalid hex key fingerprint filter: {filter}")
            }
            Error::InvalidFormat(msg) => write!(f, "invalid PK6 backup format: {msg}"),
            Error::Base16LineError {
                line_number,
                reason,
            } => write!(f, "base16 error on line {line_number}: {reason}"),
            Error::ChecksumMismatch { expected, actual } => write!(
                f,
                "PK6 SHA-256 checksum mismatch: expected {:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}, got {:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
                expected[0],
                expected[1],
                expected[2],
                expected[3],
                expected[4],
                expected[5],
                expected[6],
                expected[7],
                actual[0],
                actual[1],
                actual[2],
                actual[3],
                actual[4],
                actual[5],
                actual[6],
                actual[7]
            ),
            Error::PrimaryFingerprintMismatch { backup, pubring } => write!(
                f,
                "primary key fingerprint mismatch:\n  backup:  {backup}\n  pubring: {pubring}"
            ),
            Error::MissingSubkeyInPubring { fingerprint } => write!(
                f,
                "backed-up subkey {fingerprint} was not found in the provided public key"
            ),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(err: std::io::Error) -> Self {
        Error::Io(err)
    }
}
