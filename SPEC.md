# PK6 v1 Format Specification

English | [简体中文](SPEC.zh-CN.md)

This document specifies the **PK6 v1** paper backup format for OpenPGP v6 secret keys (RFC 9580 / RFC 9980). With the printed backup and the matching public certificate, you can reconstruct the secret key without `paperkey6`.

Choose only the part(s) matching the condition of your paper backup:

- **Paper intact** → use **Part 1 only**. Copy the rows as printed and run the Python 3 script in **Section 1.4**.
- **Localized typos or illegible characters** (at most 1 erroneous octet or 3 illegible octets per line) → use **Part 2** to repair the affected line(s), then run **Part 1**.
- **Entire lines missing or destroyed** (known positions, one usable parity row per lost data row) → use **Part 3** to reconstruct the missing line(s), then run **Part 1**.

**Notation**: `||` = octet concatenation; `|X|` = octet length of `X`; `BE16(x)`, `BE32(x)` = 2- and 4-octet big-endian unsigned integers; `MSB_64(X)` = leftmost 8 octets of `X`; `XOR` = bitwise exclusive-OR.

---

## Part 1: Core Format & Minimal Recovery

### 1.1 OpenPGP v6 Packet Model (RFC 9580)

An OpenPGP v6 `Secret-Key` (Tag `5`, header `0xC5`) or `Secret-Subkey` (Tag `7`, header `0xC7`) packet body consists of two contiguous slices:

```text
+-----------------------------------------------+--------------------------------------+
| Public Key Prefix (10 + N octets)             | Secret Tail (sec)                    |
|  [0]        version = 0x06 (1)                |  S2K usage octet (1)                 |
|  [1..5]     creation time (BE32)              |  + optional v6 S2K / AEAD / CFB hdr  |
|  [5]        public-key algorithm ID (1)       |  + encrypted (or cleartext) secret   |
|  [6..10]    public key octet count N (BE32)   |  + authentication tag / checksum     |
|  [10..10+N] algorithm-specific public key     |                                      |
+-----------------------------------------------+--------------------------------------+
```

- The first `10 + N` octets are byte-for-byte identical to the matching `Public-Key` (Tag `6`) or `Public-Subkey` (Tag `14`) packet body `pub`.
- The 32-octet v6 fingerprint (RFC 9580 §5.5.4) is `FPR = SHA-256(0x9B || BE32(|pub|) || pub)`.

### 1.2 Binary Layout (`raw`)

All multi-octet integers are unsigned big-endian. There is no compression, padding, or extra encryption layer.

```text
R = H || T || FPR_0 || FPR_1 || ... || FPR_K || S_1 || ... || S_M

Header (16 octets):
  H (8 octets) = 0x504B3601 ("PK6" || 0x01) || Flags (1) || K (1) || BE16(total_length)
                 bit_0(Flags) = 1 iff primary secret is included; bits 1..7 MUST be 0
                 K = backed-up subkey count (0..255); M = bit_0(Flags) + K
  T (8 octets) = MSB_64(SHA-256(H || FPR_0 || ... || FPR_K || S_1 || ... || S_M))

Fingerprints (32 * (1 + K) octets):
  FPR_0        = 32-octet v6 SHA-256 fingerprint of primary key (always present)
  FPR_1..FPR_K = 32-octet v6 SHA-256 fingerprints of each backed-up subkey

Secret Key Blobs (variable):
  S_j          = BE16(|sec_j|) || sec_j   (1 <= |sec_j| <= 65535)
                 Primary secret first iff bit_0(Flags) = 1, then subkeys in FPR_1..FPR_K order.
```

**Total length** (`R[6:8]`, zero-based): count the entire decoded binary backup, including the 16-octet header, fingerprints and each secret's length prefix. Line numbers, whitespace, RS suffixes, parity rows and padding used by Part 3 are excluded.

```text
|R| = 16 + 32 * (1 + K) + sum(2 + |sec_j| for j = 1..M)
```

Encoders MUST write `total_length = |R|` for backups of up to 65,535 octets and `0x0000` for larger backups. **`0x0000` means undeclared**: decoders MUST accept it for any otherwise valid length.

**Validation rules**:
1. Magic/version MUST equal `0x504B3601`; reserved flag bits (`bits 1..7`) MUST be `0`.
2. A nonzero `total_length` MUST equal the actual `|R|`. Reject a mismatch; never truncate the input to fit.
3. `T` MUST equal `MSB_64(SHA-256(H || FPR_0 || ... || S_M))`. Hash `H` exactly as stored, including an undeclared length of `0x0000`.
4. At least one secret MUST be present (`M >= 1`).
5. `FPR_0, ..., FPR_K` MUST be pairwise distinct.
6. Every `|sec_j| >= 1`, and the end of `S_M` MUST align exactly with EOF.

### 1.3 Base16 Text Layout

`base16` encodes `R` as 1-based numbered uppercase hex lines (`16` octets per line, last line `1..16` octets), each followed by a 3-octet (6-hex) trailing suffix:

```text
<line_number>: <hex_octets>  <3-octet_suffix>
```

- For an intact backup, copy the data rows in numerical order, **including the six hex digits of each suffix**. Skip blank lines, comments starting with `#` and trailing `P` parity rows.
- Decode the hex after each colon, ignoring whitespace and invisible formatting characters within the row. **Discard the last 3 octets of each row**, concatenate the remaining octets in order and validate `R` per Section 1.2.

### 1.4 Restoration Steps & Minimal Reference Script

Given decoded `R` and the single-certificate public key (`TPK`; if ASCII-armored, base64-decode the body while ignoring any optional `=CRC24` footer line):
1. Parse `R` and verify all Section 1.2 validation rules.
2. Parse RFC 9580 OpenPGP-format packets (length `n`: `< 192` -> 1 octet; `192..8383` -> `((n-192) div 256 + 192) || ((n-192) mod 256)`; `> 8383` -> `0xFF || BE32(n)`):
   - **Tag `6`** (`Public-Key`): verify v6 (`body[0] = 6`), `10 + BE32(body[6..10]) = |body|`, and `FPR = FPR_0`. Emit Tag `5` (`0xC5`) with `body || sec` if primary secret is present; else copy Tag `6` verbatim.
   - **Tag `14`** (`Public-Subkey`): verify v6 and compute `FPR`. If `FPR` matches `FPR_i`, emit Tag `7` (`0xC7`) with `body || sec_j`; else copy Tag `14` verbatim.
   - **Tag `2` / `13` / `17`** (Signature, User ID, User Attribute): copy verbatim; omit other packets.
3. Confirm every `sec_j` was matched. Validate the resulting TSK with a full OpenPGP implementation (e.g., `sq`) because PK6 does not verify cryptographic signatures.

**Complete Part 1 recovery script (Python 3, zero dependencies; `base16` + `.asc` or binary `TPK` -> binary `TSK`)**:

```python
import base64, hashlib, re, struct, sys

def decode_openpgp(blob: bytes) -> bytes:
    if not blob.lstrip(b"\xef\xbb\xbf \t\r\n").startswith(b"-----BEGIN PGP "):
        return blob
    lines = blob.decode("utf-8-sig").splitlines()
    start = next(i for i, l in enumerate(lines) if l.startswith("-----BEGIN PGP "))
    body = next(i for i in range(start + 1, len(lines)) if not lines[i].strip()) + 1
    b64 = []
    for l in lines[body:]:
        s = l.strip()
        if s.startswith("-----END PGP "):
            break
        if s and not s.startswith("="):
            b64.append(s)
    return base64.b64decode("".join(b64))

def parse_pk6_base16(text: str) -> bytes:
    chunks = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or re.match(r"^[Pp]\d+:", s):
            continue
        hex_part = s.split(":", 1)[1] if ":" in s else s
        chunks.append(bytes.fromhex(re.sub(r"\s+", "", hex_part))[:-3])
    return b"".join(chunks)

def v6_fpr(pub: bytes) -> bytes:
    return hashlib.sha256(b"\x9b" + struct.pack(">I", len(pub)) + pub).digest()

def iter_packets(data: bytes):
    i = 0
    while i < len(data):
        hdr0 = data[i]; assert (hdr0 & 0xC0) == 0xC0
        tag, l0 = hdr0 & 0x3F, data[i + 1]
        if l0 < 192:    n, off = l0, i + 2
        elif l0 < 224:  n, off = ((l0 - 192) << 8) + data[i + 2] + 192, i + 3
        elif l0 == 255: n, off = struct.unpack(">I", data[i + 2:i + 6])[0], i + 6
        else:           raise ValueError("partial body length unsupported")
        yield tag, data[off:off + n], data[i:off + n]
        i = off + n

def encode_pkt(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 192:     hdr = bytes([0xC0 | tag, n])
    elif n <= 8383: hdr = bytes([0xC0 | tag, ((n - 192) >> 8) + 192, (n - 192) & 0xFF])
    else:           hdr = bytes([0xC0 | tag, 255]) + struct.pack(">I", n)
    return hdr + body

raw = parse_pk6_base16(open(sys.argv[1]).read())
assert len(raw) >= 16 and raw[:4] == b"PK6\x01" and raw[4] in (0, 1)
total_length = struct.unpack(">H", raw[6:8])[0]
assert total_length == 0 or total_length == len(raw), "PK6 length mismatch"
assert hashlib.sha256(raw[:8] + raw[16:]).digest()[:8] == raw[8:16]
has_pri, k = raw[4], raw[5]
assert has_pri + k >= 1
fprs = [raw[16 + 32 * i:48 + 32 * i] for i in range(1 + k)]
assert len(set(fprs)) == 1 + k
off, secs = 48 + 32 * k, {}
for fpr in ([fprs[0]] if has_pri else []) + fprs[1:]:
    n = struct.unpack(">H", raw[off:off + 2])[0]
    assert n >= 1
    secs[fpr] = raw[off + 2:off + 2 + n]; off += 2 + n
assert off == len(raw)

out = bytearray()
for tag, body, pkt in iter_packets(decode_openpgp(open(sys.argv[2], "rb").read())):
    if tag == 6:
        assert v6_fpr(body) == fprs[0]
    if tag in (6, 14) and v6_fpr(body) in secs:
        out += encode_pkt(5 if tag == 6 else 7, body + secs.pop(v6_fpr(body)))
    elif tag in (2, 6, 13, 14, 17):
        out += pkt
assert not secs, "unmatched secrets"
open(sys.argv[3], "wb").write(out)
```

Usage (the output binary TSK can be imported directly without re-armoring):

```sh
python3 recover.py backup.txt pub.asc secret.pgp
sq key import secret.pgp
```

---

## Part 2: Per-Line Error & Erasure Recovery (`RS(L+3, L)`)

The 3-octet suffix $(p_0, p_1, p_2)$ on every line of $L$ payload octets ($1 \le L \le 252$, emitted as $1 \le L \le 16$) is a systematic Reed-Solomon code over **$\text{GF}(2^8)$** with primitive polynomial $p(x) = x^8 + x^4 + x^3 + x^2 + 1$ (`0x11D`) and generator $\alpha = 2$:

- **Polynomial order (highest degree first)**: for codeword octets $c_0, \dots, c_{n-1}$ ($n = L + 3$, data $c_0 \dots c_{L-1}$ followed by $p_0, p_1, p_2$),
  $$C(x) = \sum_{i=0}^{n-1} c_i x^{n - 1 - i} = D(x) \cdot x^3 + P(x)$$
- **Generator polynomial**: $g(x) = (x - 1)(x - 2)(x - 4) = x^3 + \text{0x07}\,x^2 + \text{0x0E}\,x + \text{0x08}$.
- **Encoding**: $P(x) = (D(x) \cdot x^3) \bmod g(x)$, so $C(1) = C(2) = C(4) = 0$.
- **Syndromes** (Horner's method): $S_k = C(\alpha^k)$ for $k \in \{0, 1, 2\}$ ($\alpha^0 = 1, \alpha^1 = 2, \alpha^2 = 4$). If $S_0 = S_1 = S_2 = 0$, the row is a valid codeword: the per-row check detected no error. Still verify the whole backup per Section 1.2.
- **1-octet unknown error** (no `?` marks):
  - Require $S_0, S_1, S_2$ all non-zero. Let $X = S_1 / S_0$ in $\text{GF}(2^8)$.
  - Verify $S_1 \cdot X = S_2$ and $e = \log_\alpha(X) < n$; otherwise the line is uncorrectable.
  - Correct index $i = n - 1 - e$ via $c_i \leftarrow c_i \oplus S_0$.
- **1 to 3 marked erasures** (`??` for a missing octet, `?H` or `H?` for a missing nibble):
  - Set each erased octet $c_{i_m} = 0$, compute $(S_0, S_1, S_2)$, and let $X_m = \alpha^{n - 1 - i_m}$.
  - Solve the $t \times t$ Vandermonde system $\sum_{m=0}^{t-1} X_m^k \cdot e_m = S_k$ ($0 \le k < t$) over $\text{GF}(2^8)$, set $c_{i_m} = e_m$, and verify all three syndromes become zero.
  - For a half-octet erasure (`?H` or `H?`), also verify that the solved octet's known nibble equals `H`.

Once all damaged lines are repaired, proceed with Part 1.

---

## Part 3: Cross-Line Erasure Recovery (`P01..PK`)

In this part, $K$ counts parity rows, independently of the subkey count in Section 1.2. For $N = \lceil |R| / 16 \rceil$ data rows and $K$ optional parity rows labeled `P01:`..`PK:` (case-insensitive `P`/`p`), $N + K \le 255$.

- Let $D_0, \dots, D_{N-1}$ be the 16-octet data rows ($D_{N-1}$ right-padded with `0x00` to 16 octets).
- Over $\text{GF}(2^8)$ (`0x11D`), each 16-octet parity row $P_j$ ($0 \le j < K$, labeled `P(j+1)`) is computed column-wise ($0 \le c < 16$) via the Cauchy matrix $M_{j,r} = ((255 - j) \oplus r)^{-1}$:
  $$P_{j,c} = \bigoplus_{r=0}^{N-1} \big((255 - j) \oplus r\big)^{-1} \cdot D_{r,c} \quad \text{in } \text{GF}(2^8)$$
- Each $P_j$ carries its own Part 2 `RS(19, 16)` 3-octet suffix (`P01: <16 hex octets>  <3-octet_suffix>`).
- Both indices are zero-based: printed rows `01` and `P01` correspond to $D_0$ and $P_0$. Each parity row's original label determines its coefficients, regardless of the number or order of surviving parity rows.

**Reconstruction**:

1. **Determine the extent.** If the header is available and `total_length` is nonzero, use `N = ceil(total_length / 16)`. The last row contains `total_length - 16 * (N - 1)` octets. Otherwise use the available Section 1.2 length prefixes or the printed row range to establish `N`. The highest surviving label alone cannot rule out a missing final row.
2. **Locate erasures.** Identify printed data rows in `1..N` that are missing or cannot be repaired by Part 2. Let $\mathcal{E}$ be the set of their $t$ zero-based indices.
3. **Solve.** Choose any $t$ valid parity rows with distinct labels and let $\mathcal{P}$ be their index set. For each column $c$, XOR out known data contributions from $P_{j,c}$ ($j \in \mathcal{P}$) and solve with the Cauchy submatrix $(M_{j,r})_{j \in \mathcal{P}, r \in \mathcal{E}}$ over $\text{GF}(2^8)$.
4. **Recover the exact length.** Read the recovered header. Use its nonzero length, or for `0x0000` walk the secret length prefixes per Section 1.2 to find the end of `S_M`. Check that the length agrees with `N`. Only for a reconstructed final row, verify that all padding octets are zero and remove exactly that padding.

Continue with Section 1.4. If using the reference script, replace `raw = parse_pk6_base16(...)` with `raw = R` using the reconstructed bytes. Keep all validation checks, including `T`.

---

## Reference Test Vector

60-octet PK6 v1 backup: primary only (`Flags = 0x01`, `K = 0`), `FPR_0 = 00 01 ... 1F`, 10-octet secret tail `00 A1 A2 A3 A4 A5 A6 A7 A8 A9` (12-octet final line `04`):

```text
01: 504B 3601 0100 003C 9963 C388 0614 7439  08C532
02: 0001 0203 0405 0607 0809 0A0B 0C0D 0E0F  B16DDC
03: 1011 1213 1415 1617 1819 1A1B 1C1D 1E1F  5E055B
04: 000A 00A1 A2A3 A4A5 A6A7 A8A9            8AB293
P01: 91FB DD7D 5C5F A18A 5081 09E7 3D30 C96C  60D4C1
P02: E6CA 6B4D F8FB A720 E079 04DA EC21 370F  80C67A
```

- **Part 1 check**: strip the last 3 octets of `01..04` (ignore `P01`/`P02`) → 60-octet `R` with `T = 9963C38806147439`.
- **Part 2 check**: flip `00 -> FF` on `02` and replace `1011 12` with `???? ??` on `03` → both lines recover cleanly.
- **Part 3 check**: given the original range `01..04`, delete `01` and `04` (in addition to the Part 2 corruptions above) → `P01`/`P02` reconstruct the exact 60-octet `R`.

**Intermediate debugging checkpoints** (for verifying custom Part 2 / Part 3 implementations step by step):

- **$\text{GF}(2^8)$ (`0x11D`, $\alpha = 2$)**: $\alpha^8 = \text{0x1D}$, $\text{0x53} \cdot \text{0xCA} = \text{0x8F}$, $\text{0x53}^{-1} = \text{0x8C}$.
- **Part 2 (`02` with `00 -> FF`)**: $(S_0, S_1, S_2) = (\text{0xFF}, \text{0x19}, \text{0xB2})$, $X = S_1 / S_0 = \text{0x2D} = \alpha^{18} \Rightarrow i = 19 - 1 - 18 = 0$.
- **Part 2 (`03` with `1011 12 -> ???? ??`)**: $(S_0, S_1, S_2) = (\text{0x13}, \text{0x2B}, \text{0xB2})$ with $(X_0, X_1, X_2) = (\text{0x2D}, \text{0x98}, \text{0x4C})$.
- **Part 3 ($\mathcal{E} = \{0, 3\}$, $\mathcal{P} = \{0, 1\}$)**: Cauchy $2 \times 2$ submatrix $M_{0,0} = \text{0xFD}$, $M_{0,3} = \text{0x7F}$, $M_{1,0} = \text{0x7E}$, $M_{1,3} = \text{0xFF}$ ($\det = \text{0x8F}$); for column $c = 0$, eliminating `02`/`03` yields $(y_0, y_1) = (\text{0xDA}, \text{0x45}) \Rightarrow (D_{0,0}, D_{3,0}) = (\text{0x50}, \text{0x00})$.

If only `04` is missing from the original vector, the header gives `N = 4` and 12 final octets. Reconstruct `04` with `P01`, verify and remove four padding zeros, then check `T = 9963C38806147439` and `P02`.
