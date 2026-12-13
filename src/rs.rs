//! Reed-Solomon forward error correction over GF(2^8) for PK6 v1 Base16 paper backups.
//!
//! Field parameters (identical to ISO/IEC 18004 QR codes and RAID-6):
//! - Field: GF(2^8) with primitive polynomial `x^8 + x^4 + x^3 + x^2 + 1` (`0x11D`).
//! - Generator element: `alpha = 0x02`.
//!
//! Two orthogonal codes form a 2D product code:
//! 1. **Per-line systematic `RS(L + 3, L)`** (`1 <= L <= 252`):
//!    Generator polynomial `g(x) = (x - 1)(x - alpha)(x - alpha^2) = x^3 + 0x07*x^2 + 0x0E*x + 0x08`.
//!    - Auto-corrects any 1 unknown byte error per line (zero miscorrection on 2-byte errors).
//!    - Recovers up to 3 marked byte erasures (`??`) per line.
//! 2. **Optional cross-line systematic Cauchy RS** (`P01..PK`, 16 bytes per row):
//!    Cauchy matrix `M[j, r] = inv((255 - j) ^ r)` for data row `r in 0..N` and parity row `j in 0..K`
//!    (`N + K <= 255`). Every square submatrix is invertible (strictly MDS), recovering any `K`
//!    missing or damaged data lines.

/// Primitive polynomial `x^8 + x^4 + x^3 + x^2 + 1`.
pub const GF256_POLY: u16 = 0x11D;

/// Generator polynomial coefficients for `g(x) = (x - 1)(x - 2)(x - 4) = x^3 + 0x07*x^2 + 0x0E*x + 0x08`.
const RS3_G2: u8 = 0x07;
const RS3_G1: u8 = 0x0E;
const RS3_G0: u8 = 0x08;

/// Maximum data + parity rows supported by single-block GF(2^8) Cauchy RS (`N + K <= 255`).
pub const MAX_RS_ROWS: usize = 255;

struct GfTables {
    exp: [u8; 512],
    log: [u8; 256],
}

const GF: GfTables = build_gf_tables();

const fn build_gf_tables() -> GfTables {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0usize;
    while i < 255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if (x & 0x100) != 0 {
            x ^= GF256_POLY;
        }
        i += 1;
    }
    exp[510] = exp[0];
    exp[511] = exp[1];
    GfTables { exp, log }
}

#[inline]
pub fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        GF.exp[GF.log[a as usize] as usize + GF.log[b as usize] as usize]
    }
}

#[inline]
pub fn gf_div(a: u8, b: u8) -> u8 {
    debug_assert!(b != 0, "division by zero in GF(256)");
    if a == 0 {
        0
    } else {
        GF.exp[GF.log[a as usize] as usize + 255 - GF.log[b as usize] as usize]
    }
}

#[inline]
pub fn gf_inv(a: u8) -> u8 {
    debug_assert!(a != 0, "inverse of zero in GF(256)");
    GF.exp[255 - GF.log[a as usize] as usize]
}

#[inline]
fn gf_pow_alpha(power: usize) -> u8 {
    GF.exp[power % 255]
}

/// Compute the 3 systematic Reed-Solomon parity bytes `[p0, p1, p2]` for a data slice (`1 <= len <= 252`).
///
/// The resulting codeword `data || [p0, p1, p2]` evaluates to `0` at `x = 1, 2, 4` over GF(2^8).
pub fn rs3_parity(data: &[u8]) -> [u8; 3] {
    let (mut p0, mut p1, mut p2) = (0u8, 0u8, 0u8);
    for &b in data {
        let fb = b ^ p0;
        p0 = p1 ^ gf_mul(fb, RS3_G2);
        p1 = p2 ^ gf_mul(fb, RS3_G1);
        p2 = gf_mul(fb, RS3_G0);
    }
    [p0, p1, p2]
}

/// Evaluate syndromes `[C(1), C(2), C(4)]` of a codeword `data || parity[0..3]`.
pub fn rs3_syndromes(cw: &[u8]) -> [u8; 3] {
    let (mut s0, mut s1, mut s2) = (0u8, 0u8, 0u8);
    for &b in cw {
        s0 ^= b;
        s1 = gf_mul(s1, 2) ^ b;
        s2 = gf_mul(s2, 4) ^ b;
    }
    [s0, s1, s2]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsLineStatus {
    /// Zero syndromes, no corrections needed.
    Clean,
    /// Automatically corrected 1 unknown byte error at byte offset `pos` in the codeword.
    ByteCorrected { pos: usize },
    /// Recovered `count` (1..=3) explicitly marked `??` byte erasures.
    ErasuresRecovered { count: usize },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RsLineError {
    InvalidLength(usize),
    TooManyErasures(usize),
    Uncorrectable,
}

/// Decode and repair a per-line `RS(L + 3, L)` codeword in place.
///
/// - If `erasures` is empty: verifies zero syndromes, or auto-corrects a unique 1-byte error.
///   Any 2-byte error is guaranteed to return `Err(RsLineError::Uncorrectable)`.
/// - If `erasures` has `1..=3` distinct byte indices: solves the exact erased byte values and
///   verifies all 3 syndromes become zero (catching any unmarked error on the same line when
///   `erasures.len() < 3`).
pub fn rs3_decode_in_place(
    cw: &mut [u8],
    erasures: &[usize],
) -> std::result::Result<RsLineStatus, RsLineError> {
    let n = cw.len();
    if !(4..=255).contains(&n) {
        return Err(RsLineError::InvalidLength(n));
    }
    if erasures.len() > 3 {
        return Err(RsLineError::TooManyErasures(erasures.len()));
    }

    if !erasures.is_empty() {
        for (i, &pos) in erasures.iter().enumerate() {
            if pos >= n || erasures[..i].contains(&pos) {
                return Err(RsLineError::Uncorrectable);
            }
            cw[pos] = 0;
        }

        let [s0, s1, s2] = rs3_syndromes(cw);
        match erasures.len() {
            1 => {
                cw[erasures[0]] = s0;
            }
            2 => {
                let x0 = gf_pow_alpha(n - 1 - erasures[0]);
                let x1 = gf_pow_alpha(n - 1 - erasures[1]);
                let e1 = gf_div(s1 ^ gf_mul(s0, x0), x1 ^ x0);
                let e0 = s0 ^ e1;
                cw[erasures[0]] = e0;
                cw[erasures[1]] = e1;
            }
            3 => {
                let x0 = gf_pow_alpha(n - 1 - erasures[0]);
                let x1 = gf_pow_alpha(n - 1 - erasures[1]);
                let x2 = gf_pow_alpha(n - 1 - erasures[2]);
                let mut mat = [
                    [1u8, 1u8, 1u8, s0],
                    [x0, x1, x2, s1],
                    [gf_mul(x0, x0), gf_mul(x1, x1), gf_mul(x2, x2), s2],
                ];
                solve_3x3(&mut mat)?;
                cw[erasures[0]] = mat[0][3];
                cw[erasures[1]] = mat[1][3];
                cw[erasures[2]] = mat[2][3];
            }
            _ => unreachable!(),
        }

        if rs3_syndromes(cw) != [0, 0, 0] {
            return Err(RsLineError::Uncorrectable);
        }
        return Ok(RsLineStatus::ErasuresRecovered {
            count: erasures.len(),
        });
    }

    let [s0, s1, s2] = rs3_syndromes(cw);
    if s0 == 0 && s1 == 0 && s2 == 0 {
        return Ok(RsLineStatus::Clean);
    }

    // Unique 1-byte error requires S0 != 0, S1 != 0, S2 != 0, X = S1/S0, S1*X == S2,
    // and log_alpha(X) < n.
    if s0 == 0 || s1 == 0 || s2 == 0 {
        return Err(RsLineError::Uncorrectable);
    }
    let x = gf_div(s1, s0);
    if gf_mul(s1, x) != s2 {
        return Err(RsLineError::Uncorrectable);
    }
    let power = GF.log[x as usize] as usize;
    if power >= n {
        return Err(RsLineError::Uncorrectable);
    }
    let pos = n - 1 - power;
    cw[pos] ^= s0;
    debug_assert_eq!(rs3_syndromes(cw), [0, 0, 0]);
    Ok(RsLineStatus::ByteCorrected { pos })
}

fn solve_3x3(m: &mut [[u8; 4]; 3]) -> std::result::Result<(), RsLineError> {
    for col in 0..3 {
        let pivot = (col..3)
            .find(|&r| m[r][col] != 0)
            .ok_or(RsLineError::Uncorrectable)?;
        if pivot != col {
            m.swap(col, pivot);
        }
        let inv = gf_inv(m[col][col]);
        for cell in &mut m[col][col..4] {
            *cell = gf_mul(*cell, inv);
        }
        let pivot_row = m[col];
        for (r, row) in m.iter_mut().enumerate() {
            if r != col && row[col] != 0 {
                let factor = row[col];
                for (dst, &src) in row[col..4].iter_mut().zip(&pivot_row[col..4]) {
                    *dst ^= gf_mul(factor, src);
                }
            }
        }
    }
    Ok(())
}

/// Cauchy matrix entry `M[j, r] = inv((255 - j) ^ r)` in GF(2^8).
///
/// For any `num_data_rows + num_parity_rows <= 255`, `r < num_data_rows` and `j < num_parity_rows`
/// satisfy `r != 255 - j`, so `(255 - j) ^ r` is always non-zero and every square submatrix is
/// strictly invertible.
#[inline]
pub fn cauchy_coeff(parity_idx: usize, data_idx: usize) -> u8 {
    debug_assert!(parity_idx < 255 && data_idx < 255);
    let x = (255 - parity_idx) as u8;
    let y = data_idx as u8;
    debug_assert!(x != y, "Cauchy x and y sets overlapped: {x} == {y}");
    gf_inv(x ^ y)
}

/// Compute a single 16-byte cross-line Cauchy RS parity row (`parity_idx = 0` for `P01`, etc.).
pub fn rs_encode_parity_row(data_rows: &[[u8; 16]], parity_idx: usize) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (r, row) in data_rows.iter().enumerate() {
        let coeff = cauchy_coeff(parity_idx, r);
        for c in 0..16 {
            out[c] ^= gf_mul(coeff, row[c]);
        }
    }
    out
}

/// Recover all `num_data_rows` 16-byte data rows from any subset of `present_data` and
/// `present_parity` rows such that `present_data.len() + present_parity.len() >= num_data_rows`.
///
/// Indices in `present_data` are 0-based (`0..num_data_rows`), and indices in `present_parity`
/// are 0-based (`0` = `P01`, `1` = `P02`, ...).
pub fn rs_recover_data_rows(
    num_data_rows: usize,
    present_data: &[(usize, [u8; 16])],
    present_parity: &[(usize, [u8; 16])],
) -> std::result::Result<Vec<[u8; 16]>, String> {
    if num_data_rows == 0 || num_data_rows > MAX_RS_ROWS {
        return Err(format!(
            "invalid data row count {num_data_rows} (must be 1..={MAX_RS_ROWS})"
        ));
    }

    let mut rows: Vec<Option<[u8; 16]>> = vec![None; num_data_rows];
    for &(r, data) in present_data {
        if r >= num_data_rows {
            return Err(format!(
                "data row index {} exceeds total rows {num_data_rows}",
                r + 1
            ));
        }
        rows[r] = Some(data);
    }

    let missing: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter_map(|(r, slot)| slot.is_none().then_some(r))
        .collect();

    if missing.is_empty() {
        return Ok(rows.into_iter().map(Option::unwrap).collect());
    }

    // Filter parity rows whose x_j = 255 - j does not collide with data indices 0..num_data_rows.
    let usable_parity: Vec<(usize, [u8; 16])> = present_parity
        .iter()
        .copied()
        .filter(|&(j, _)| j < 255 && (255 - j) >= num_data_rows)
        .collect();

    let m = missing.len();
    if usable_parity.len() < m {
        return Err(format!(
            "insufficient RS parity rows: need {m} to recover missing/damaged lines, only {} valid parity row(s) available",
            usable_parity.len()
        ));
    }

    // Build m x m Cauchy system: mat * X = rhs (solving all 16 byte columns simultaneously).
    let mut mat = vec![vec![0u8; m]; m];
    let mut rhs = vec![[0u8; 16]; m];

    for (eq, &(j, parity_bytes)) in usable_parity.iter().take(m).enumerate() {
        let mut acc = parity_bytes;
        for (r, slot) in rows.iter().enumerate() {
            if let Some(known) = slot {
                let coeff = cauchy_coeff(j, r);
                for c in 0..16 {
                    acc[c] ^= gf_mul(coeff, known[c]);
                }
            }
        }
        rhs[eq] = acc;
        for (col, &miss_r) in missing.iter().enumerate() {
            mat[eq][col] = cauchy_coeff(j, miss_r);
        }
    }

    // Gauss-Jordan elimination over GF(2^8).
    for col in 0..m {
        let pivot = (col..m)
            .find(|&r| mat[r][col] != 0)
            .ok_or_else(|| "singular RS Cauchy matrix".to_string())?;
        if pivot != col {
            mat.swap(col, pivot);
            rhs.swap(col, pivot);
        }
        let inv = gf_inv(mat[col][col]);
        for cell in &mut mat[col][col..m] {
            *cell = gf_mul(*cell, inv);
        }
        for byte in &mut rhs[col] {
            *byte = gf_mul(*byte, inv);
        }
        let pivot_mat = mat[col].clone();
        let pivot_rhs = rhs[col];
        for r in 0..m {
            if r != col && mat[r][col] != 0 {
                let factor = mat[r][col];
                for (dst, &src) in mat[r][col..m].iter_mut().zip(&pivot_mat[col..m]) {
                    *dst ^= gf_mul(factor, src);
                }
                for (dst, &src) in rhs[r].iter_mut().zip(&pivot_rhs) {
                    *dst ^= gf_mul(factor, src);
                }
            }
        }
    }

    for (col, &miss_r) in missing.iter().enumerate() {
        rows[miss_r] = Some(rhs[col]);
    }
    Ok(rows.into_iter().map(Option::unwrap).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gf256_field_laws() {
        for a in 1u8..=255 {
            let inv = gf_inv(a);
            assert_eq!(gf_mul(a, inv), 1);
            assert_eq!(gf_div(a, a), 1);
            assert_eq!(gf_div(0, a), 0);
        }
        // Verify generator polynomial roots: (x-1)(x-2)(x-4) = x^3 + 0x07 x^2 + 0x0E x + 0x08.
        for root in [1u8, 2u8, 4u8] {
            let r2 = gf_mul(root, root);
            let r3 = gf_mul(r2, root);
            let val = r3 ^ gf_mul(RS3_G2, r2) ^ gf_mul(RS3_G1, root) ^ RS3_G0;
            assert_eq!(val, 0);
        }
    }

    #[test]
    fn test_rs3_single_byte_correction_and_two_byte_detection() {
        for len in [1usize, 5, 16, 32] {
            let data: Vec<u8> = (0..len)
                .map(|i| (i as u8).wrapping_mul(37) ^ 0xA5)
                .collect();
            let parity = rs3_parity(&data);
            let mut orig = data.clone();
            orig.extend_from_slice(&parity);

            assert_eq!(rs3_syndromes(&orig), [0, 0, 0]);

            // Every single-byte error anywhere (data or parity) must auto-correct exactly.
            for pos in 0..orig.len() {
                for delta in [0x01u8, 0x80, 0xFF] {
                    let mut cw = orig.clone();
                    cw[pos] ^= delta;
                    let status = rs3_decode_in_place(&mut cw, &[]).unwrap();
                    assert_eq!(status, RsLineStatus::ByteCorrected { pos });
                    assert_eq!(cw, orig);
                }
            }

            // Every 2-byte error must be detected as Uncorrectable (zero miscorrection!).
            for p1 in 0..orig.len() {
                for p2 in (p1 + 1)..orig.len() {
                    let mut cw = orig.clone();
                    cw[p1] ^= 0x5A;
                    cw[p2] ^= 0xC3;
                    assert_eq!(
                        rs3_decode_in_place(&mut cw, &[]),
                        Err(RsLineError::Uncorrectable),
                        "2-byte error at ({p1}, {p2}) miscorrected!"
                    );
                }
            }
        }
    }

    #[test]
    fn test_rs3_erasure_recovery_1_to_3_bytes() {
        let data = [
            0x50, 0x4B, 0x36, 0x01, 0x01, 0x02, 0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22,
            0x33, 0x44,
        ];
        let parity = rs3_parity(&data);
        let mut orig = data.to_vec();
        orig.extend_from_slice(&parity);

        // 1, 2, and 3 erasures anywhere in codeword.
        for erasures in [
            vec![0usize],
            vec![18],
            vec![0, 15],
            vec![3, 17],
            vec![0, 7, 15],
            vec![2, 16, 18],
            vec![16, 17, 18],
        ] {
            let mut cw = orig.clone();
            for &pos in &erasures {
                cw[pos] = 0xFF; // overwrite with garbage before erasure solve
            }
            let st = rs3_decode_in_place(&mut cw, &erasures).unwrap();
            assert_eq!(
                st,
                RsLineStatus::ErasuresRecovered {
                    count: erasures.len()
                }
            );
            assert_eq!(cw, orig);
        }

        // 1 erasure + 1 unmarked error must be rejected by extra syndrome verification.
        let mut bad = orig.clone();
        bad[0] = 0;
        bad[5] ^= 0x01;
        assert_eq!(
            rs3_decode_in_place(&mut bad, &[0]),
            Err(RsLineError::Uncorrectable)
        );
    }

    #[test]
    fn test_cauchy_cross_line_recovery() {
        let n = 40usize;
        let k = 6usize;
        let data_rows: Vec<[u8; 16]> = (0..n)
            .map(|r| {
                let mut row = [0u8; 16];
                for (c, b) in row.iter_mut().enumerate() {
                    *b = ((r * 31 + c * 17) & 0xFF) as u8;
                }
                row
            })
            .collect();
        let parity_rows: Vec<(usize, [u8; 16])> = (0..k)
            .map(|j| (j, rs_encode_parity_row(&data_rows, j)))
            .collect();

        // Drop 6 data rows (including row 0, middle rows, and the last row n-1!).
        let dropped = [0usize, 1, 13, 27, 38, 39];
        let present_data: Vec<(usize, [u8; 16])> = data_rows
            .iter()
            .enumerate()
            .filter(|(r, _)| !dropped.contains(r))
            .map(|(r, &d)| (r, d))
            .collect();

        let recovered = rs_recover_data_rows(n, &present_data, &parity_rows).unwrap();
        assert_eq!(recovered, data_rows);

        // Also drop 2 parity rows and 4 data rows (subset of parity rows with gaps!).
        let dropped4 = [0usize, 10, 20, 39];
        let present_data4: Vec<(usize, [u8; 16])> = data_rows
            .iter()
            .enumerate()
            .filter(|(r, _)| !dropped4.contains(r))
            .map(|(r, &d)| (r, d))
            .collect();
        let present_parity4 = vec![
            parity_rows[0],
            parity_rows[2],
            parity_rows[4],
            parity_rows[5],
        ];
        let recovered4 = rs_recover_data_rows(n, &present_data4, &present_parity4).unwrap();
        assert_eq!(recovered4, data_rows);
    }
}
