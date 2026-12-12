/// OpenPGP standard CRC-24 (RFC 9580 Section 6.1).
pub const CRC24_INIT: u32 = 0x00B7_04CE;
pub const CRC24_POLY: u32 = 0x0186_4CFB;

/// Compute the 24-bit OpenPGP CRC-24 checksum over `data`.
pub fn crc24(data: &[u8]) -> u32 {
    let mut crc = CRC24_INIT;
    for &byte in data {
        crc ^= (byte as u32) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if (crc & 0x0100_0000) != 0 {
                crc ^= CRC24_POLY;
            }
        }
    }
    crc & 0x00FF_FFFF
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_crc24_empty_and_known_vectors() {
        assert_eq!(crc24(b""), CRC24_INIT);
        // Well-known OpenPGP CRC-24 test vector for "123456789" is 0x21CF02.
        assert_eq!(crc24(b"123456789"), 0x21CF02);
        // Single-bit change must change the checksum.
        assert_ne!(crc24(b"123456788"), 0x21CF02);
    }
}
