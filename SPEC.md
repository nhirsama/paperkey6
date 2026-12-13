# PK6 v1 Format Specification

English | [简体中文](SPEC.zh-CN.md)

This document specifies the **PK6 v1** backup format used by `paperkey6` to archive OpenPGP v6 (RFC 9580 / RFC 9980) secret key material on paper or other analog media.

A core design goal of PK6 v1 is **long-term independence**: even decades from now without the `paperkey6` binary, any developer reading this single document can write a recovery script in ~30 lines of code and reconstruct a byte-for-byte valid OpenPGP v6 Transferable Secret Key (TSK) from a paper backup and the corresponding public key certificate (TPK).

---

## 1. OpenPGP v6 Background (RFC 9580)

In RFC 9580, an OpenPGP v6 `Secret-Key` (Packet Tag `5`) or `Secret-Subkey` (Packet Tag `7`) packet body consists of two contiguous byte slices:

```text
+--------------------------------------------------+----------------------------------------+
| Public Key Prefix (10 + N bytes)                 | Secret Tail (M bytes)                  |
|                                                  |                                        |
| [0]     version = 0x06 (1 B)                     | S2K usage octet (1 B)                  |
| [1..5]  creation time (u32 BE)                   | + optional v6 S2K / AEAD / CFB params  |
| [5]     public-key algorithm ID (1 B)            | + encrypted (or cleartext) secret key  |
| [6..10] public key octet count N (u32 BE)        | + authentication tag / checksum        |
| [10..10+N] algorithm-specific public material    |                                        |
+--------------------------------------------------+----------------------------------------+
```

- The first `10 + N` bytes are **byte-for-byte identical** to the corresponding `Public-Key` (Tag `6`) or `Public-Subkey` (Tag `14`) packet body.
- Because `N` is explicitly encoded as a 4-byte big-endian unsigned integer at offset `6..10`, separating the public prefix from the `secret_tail` is **completely algorithm-agnostic** (covering Ed25519, X25519, ML-DSA-65+Ed25519, ML-DSA-87+Ed448, ML-KEM-768+X25519, ML-KEM-1024+X448, SLH-DSA, and any future v6 algorithm).
- The 32-byte OpenPGP v6 fingerprint (RFC 9580 §5.5.4) of a primary key or subkey is:

```text
fingerprint = SHA-256( 0x9B || u32_be(len(public_body)) || public_body )
```

- When protected with AEAD (`S2K usage = 253`), OpenPGP authenticates the packet tag byte (`0xC5` for Tag 5, `0xC7` for Tag 7) and the full `public_body` as Associated Data (AAD). Re-attaching the verbatim `secret_tail` to the matching `public_body` with the original secret tag preserves AEAD authentication without requiring decryption during backup or recovery.

---

## 2. Binary Layout (`raw` format)

All multi-byte integers are **unsigned big-endian**. There is no compression, no padding, and no extra encryption layer beyond the OpenPGP key's own S2K/AEAD protection.

```text
Section 1: Header (16 bytes)
  magic_ver     [4 bytes]   ASCII "PK6" followed by version byte 0x01 (50 4B 36 01)
  flags         [1 byte]    bit 0 (0x01): 1 if primary secret is included, 0 if offline/omitted
                            bits 1..7: MUST be 0 in v1
  subkey_count  [1 byte]    K = number of backed-up subkeys (0..=255)
  reserved      [2 bytes]   MUST be 0x0000 in v1 (reserved for future extensions)
  checksum      [8 bytes]   First 8 bytes of SHA-256(header[0..8] || Section 2 || Section 3)

Section 2: Fingerprints (32 * (1 + K) bytes, starts at byte offset 16)
  primary_fpr   [32 bytes]  Full 32-byte v6 SHA-256 fingerprint of the primary key (always present)
  subkey_fpr[0] [32 bytes]  Full 32-byte v6 SHA-256 fingerprint of subkey 1
  ...
  subkey_fpr[K-1][32 bytes] Full 32-byte v6 SHA-256 fingerprint of subkey K

Section 3: Secret Key Blobs (variable length, starts at byte offset 48 + 32 * K)
  (Only if flags & 0x01 != 0)
    primary_len [2 bytes]   u16_be byte length of primary_sec (1..=65535)
    primary_sec [primary_len bytes] Verbatim secret_tail of primary Secret-Key packet

  (Repeated K times, in the exact order of subkey_fpr[0..K])
    subkey_len  [2 bytes]   u16_be byte length of subkey_sec (1..=65535)
    subkey_sec  [subkey_len bytes]  Verbatim secret_tail of that Secret-Subkey packet
```

### Validation Rules

1. `magic_ver` MUST equal `50 4B 36 01`.
2. `checksum` (`raw[8..16]`) MUST equal `SHA-256(raw[0..8] || raw[16..])[0..8]`.
3. Reserved flag bits (`flags & 0xFE`) and `reserved` (`raw[6..8]`) MUST be `0`.
4. At least one secret MUST be present (`(flags & 0x01) != 0 || subkey_count > 0`).
5. All fingerprints in Section 2 (`primary_fpr` and `subkey_fpr[0..K]`) MUST be pairwise distinct.
6. Every `*_len` MUST be `>= 1`, and the end of the last secret blob MUST align exactly with EOF (no trailing bytes).

---

## 3. Human-Readable Text Layout (`base16` format)

The `base16` representation encodes the exact `raw` byte sequence as numbered uppercase hexadecimal lines, designed for paper printing, manual transcription, and OCR.

### Key Property: Exact Bijection with `raw`

Concatenating the data bytes from every data line in order produces the **exact byte-for-byte `raw` payload**, with zero padding or metadata mismatch.

### Line Syntax

- Blank lines and lines whose first non-transparent character is `#` are comments and MUST be ignored by decoders.
- All Unicode whitespace and invisible/transparent formatting characters (spaces, tabs, CR, NBSP, full-width spaces, zero-width spaces/joiners, BOM, soft hyphens) MUST be ignored by decoders.
- When emitted, every data line has the form:

```text
<line_number>: <hex_bytes>  <rs24>
```

- `<line_number>` is a 1-based sequential decimal integer (`1, 2, 3, ...`, zero-padded to at least 2 digits when emitted, e.g., `01:`).
- `<hex_bytes>` is `L` bytes (`1 <= L <= 16` when emitted) encoded in hexadecimal (`0-9`, `A-F`), grouped into 2-byte (`XXXX`) clusters separated by spaces. During recovery, unreadable characters may be replaced with `?` (or `??` for a whole byte).
- `<rs24>` is 3 systematic Reed-Solomon parity bytes (6 hex characters) forming a shortened **`RS(L + 3, L)`** codeword over **$\text{GF}(2^8)$** with primitive polynomial `0x11D` ($x^8 + x^4 + x^3 + x^2 + 1$) and generator $\alpha = 2$:
  - Generator polynomial: $g(x) = (x - 1)(x - 2)(x - 4) = x^3 + \text{0x07}\,x^2 + \text{0x0E}\,x + \text{0x08}$.
  - Codeword polynomial $C(x) = D(x) \cdot x^3 + P(x)$ satisfies $C(1) = C(2) = C(4) = 0$.
  - Because `RS(L + 3, L)` is a systematic MDS code with minimum byte distance $d_{\min} = 4$:
    - Any **1 unknown byte error** per line is auto-corrected in place.
    - Any **2 unknown byte errors** per line are guaranteed to be detected as uncorrectable (zero miscorrection).
    - Up to **3 marked byte erasures** (`??` or `?`) per line are recovered exactly.
    - When the paper is undamaged, minimal recovery scripts may simply discard the trailing 3 bytes of each line and rely on the 64-bit SHA-256 checksum in `raw[8..16]`.

### Optional Cross-Line Reed-Solomon Erasure Parity (`P01:`..`PK:`)

To survive permanent loss of entire lines (water damage, creases, torn/burned paper), encoders MAY append $K$ systematic cross-line parity lines (`P01:`..`PK:`, case-insensitive `P`/`p` prefix), provided `N + K <= 255` where $N = \lceil \text{len}(\text{raw}) / 16 \rceil$:

- Let $D_0, \dots, D_{N-1}$ be the 16-byte data rows (with the final row $D_{N-1}$ right-padded with `0x00` to 16 bytes for parity computation).
- Using the Cauchy matrix over $\text{GF}(2^8)$ (`0x11D`) with $x_j = 255 - j$ and $y_r = r$:
  $$P_j[c] = \bigoplus_{r=0}^{N-1} \text{gf\_mul}\big(\text{gf\_inv}((255 - j) \oplus r),\; D_r[c]\big), \quad 0 \le j < K,\; 0 \le c < 16$$
- Each 16-byte parity row $P_j$ is emitted with its own per-line `RS(19, 16)` 3-byte suffix:
  ```text
  P01: <16 hex bytes>  <rs24>
  ```
- Every square submatrix of this Cauchy matrix is invertible (strictly MDS), allowing exact reconstruction of **any $K$ missing or damaged data lines** (including line `01` header and the final short line `N`, whose unpadded length is inferred from the PK6 v1 structure and verified by trailing zero-padding and the 64-bit SHA-256 checksum).
- Decoders perform two-stage verification: if per-line auto-corrections fail global SHA-256 verification (e.g. a 3+ byte corrupted line hitting a rare 1/3462 single-line miscorrection), all single-line-repaired rows are downgraded to full-line erasures and reconstructed cleanly from `P01..PK`.

### Decoder Input Tolerance

To make manual transcription and OCR recovery ergonomic without sacrificing integrity, decoders SHOULD accept three input styles automatically:

1. **Numbered lines** (`<line_number>: <hex_bytes> <rs24>`, with optional `P01:`..`PK:` parity lines): joins wrapped continuation lines lacking `:`, applies per-line `RS(L+3, L)` correction/erasure recovery and (when `P` lines are present) cross-line Cauchy RS reconstruction, and reports uncorrectable errors by the **labeled line number**.
2. **Unnumbered lines with per-line `RS(L+3, L)`** (`<hex_bytes> <rs24>`, no `<line_number>:`): applies per-line RS verification/correction/erasure recovery and reports uncorrectable errors using the **1-based physical line number** in the input text.
3. **Unnumbered pure hex** (no `<line_number>:` and no per-line RS suffix, arbitrary line breaks): concatenates all hex digits across non-comment lines and verifies integrity via the 64-bit SHA-256 checksum in `raw[8..16]`.

### Global 16-Byte Alignment (Emitter Convention)

Because Section 1 is 16 bytes and every fingerprint in Section 2 is 32 bytes, slicing `raw` uniformly into **16-byte lines** aligns every section automatically (`byte_offset = (line_number - 1) * 16`). Every line except possibly the final line is exactly 16 bytes:

- **Line 1** (`0..16`): Section 1 Header (16 bytes)
- **Lines 2–3** (`16..48`): `primary_fpr` (16 bytes + 16 bytes = 32 bytes)
- **Next `2 * K` lines**: each `subkey_fpr[i]` (16 bytes + 16 bytes = 32 bytes)
- **Remaining lines**: Section 3 Secret Key Blobs (16 bytes per line until EOF)

Example:

```text
# Header (16 B: magic "PK6\x01" + flags + subkey_count + reserved + sha256[0..8])
01: 504B 3601 0101 0000 5E68 8CE5 A1B2 C3D4  ...

# Primary Fingerprint (32 B, SHA-256)
02: 4A8F 91C2 7E03 19D4 5B2A 88E1 0C77 3F60  ...
03: B812 449A F063 217C 89E5 103D 6A4B 9901  ...

# Subkey 1 Fingerprint (32 B, SHA-256)
04: E190 22AB 7C41 88F0 1122 3344 5566 7788  ...
05: 99AA BBCC DDEE FF00 1234 5678 9ABC DEF0  ...

# Secret Key Data (...)
06: 0078 FD28 0902 1404 A1B2 C3D4 E5F6 0708  ...
...
```

---

## 4. Restoration Algorithm (Independent of `paperkey6`)

To reconstruct an OpenPGP v6 Transferable Secret Key from a decoded PK6 v1 `raw` payload and the binary packets of the public key certificate (`TPK`):

1. Parse `raw` according to Section 2 and verify the 8-byte SHA-256 checksum in `raw[8..16]`.
2. Parse the binary `TPK` packet stream (RFC 9580 §4.2 OpenPGP format headers: 1-octet `< 192`, 2-octet `192..223`, 5-octet `255 + u32_be`).
3. For each packet in `TPK`:
   - **Tag `6` (Public-Key)**:
     - Verify `body[0] == 6` and `10 + u32_be(body[6..10]) == len(body)`.
     - Compute `fpr = SHA-256(0x9B || u32_be(len(body)) || body)`.
     - Verify `fpr == primary_fpr`.
     - If `primary_secret` is present: emit a new-format Tag `5` (`0xC5`) packet with body `body || primary_secret`.
     - Otherwise (offline primary): emit the original Tag `6` packet unchanged.
   - **Tag `14` (Public-Subkey)**:
     - Verify `body[0] == 6` and compute `fpr = SHA-256(0x9B || u32_be(len(body)) || body)`.
     - If `fpr` matches `subkey_fpr[i]`: emit a new-format Tag `7` (`0xC7`) packet with body `body || subkey_sec[i]`.
     - Otherwise: emit the original Tag `14` packet unchanged.
   - **Certificate auxiliary packets** (Tag `2` Signature, Tag `13` User ID, Tag `17` User Attribute): emit unchanged.
   - **Ignorable packets** (Tag `10` Marker, Tag `12` local Trust, Tag `21` Padding, and unknown non-critical tags `40..=63`): ignore and omit from output.
   - **Unknown critical / non-certificate packets** (remaining tags `0..=39`): reject.
4. Verify that every `subkey_fpr[i]` in the backup was matched. Because PK6 restoration operates at the packet level without verifying cryptographic signatures, always validate the reconstructed key with a full OpenPGP implementation (such as `sq`).

### Minimal Recovery Reference (Python 3 Pseudocode)

```python
import hashlib, struct

def v6_fpr(pub_body: bytes) -> bytes:
    return hashlib.sha256(b"\x9b" + struct.pack(">I", len(pub_body)) + pub_body).digest()

def encode_pkt(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 192:
        hdr = bytes([0xC0 | tag, n])
    elif n <= 8383:
        adj = n - 192
        hdr = bytes([0xC0 | tag, (adj >> 8) + 192, adj & 0xFF])
    else:
        hdr = bytes([0xC0 | tag, 255]) + struct.pack(">I", n)
    return hdr + body
```
