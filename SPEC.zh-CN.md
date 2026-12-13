# PK6 v1 格式规范

[English](SPEC.md) | 简体中文

本文档定义 `paperkey6` 用于归档 OpenPGP v6（RFC 9580 / RFC 9980）私钥的 **PK6 v1** 纸质备份格式。

独立恢复时，只需按纸张受损程度实现对应部分即可：

- **纸张完好** → 仅实现 **第 1 部分**，直接跳过第 2、3 部分。
- **局部错录或字迹模糊**（单行最多 1 字节错录或 3 字节 `?` 擦除）→ 先按 **第 2 部分** 修好受损行，再执行 **第 1 部分**。
- **整行缺失或严重损毁**（缺失不超过 $K$ 行）→ 先按 **第 3 部分** 重建缺失行，再执行 **第 1 部分**。

**记号约定**：`||` = 字节拼接；`|X|` = `X` 的字节长度；`BE16(x)`、`BE32(x)` = 2 字节和 4 字节大端无符号整数；`MSB_64(X)` = `X` 左起前 8 字节；`XOR` = 按位异或。

**兼容性**：`PK6 v1` 规范保持稳定，`paperkey6` 后续大版本始终保持对历史已发布格式备份的向后兼容。

---

## 第 1 部分：核心格式与极简恢复

### 1.1 OpenPGP v6 数据包模型（RFC 9580）

OpenPGP v6 的 `Secret-Key`（Tag `5`，包头 `0xC5`）或 `Secret-Subkey`（Tag `7`，包头 `0xC7`）包体由两段连续字节构成：

```text
+-----------------------------------------------+--------------------------------------+
| 公钥前缀段 (10 + N 字节)                       | 私钥尾段 (sec)                        |
|  [0]        版本号 = 0x06 (1)                  |  S2K usage 字节 (1)                   |
|  [1..5]     创建时间 (BE32)                    |  + 可选 v6 S2K / AEAD / CFB 参数头    |
|  [5]        公钥算法 ID (1)                    |  + 加密后（或明文）私钥核心材料        |
|  [6..10]    公钥材料字节数 N (BE32)            |  + 认证标签 / 校验和                  |
|  [10..10+N] 算法特定公钥材料                   |                                      |
+-----------------------------------------------+--------------------------------------+
```

- 前 `10 + N` 字节与对应 `Public-Key`（Tag `6`）或 `Public-Subkey`（Tag `14`）的包体 `pub` 逐字节完全一致，因此提取与还原完全与算法无关（天然兼容 Ed25519、X25519、ML-DSA、ML-KEM、SLH-DSA 及未来任意 v6 算法）。
- 32 字节 v6 指纹（RFC 9580 §5.5.4）为 `FPR = SHA-256(0x9B || BE32(|pub|) || pub)`。
- 采用 AEAD 保护（`S2K usage = 253`）时，OpenPGP 会将包标签字节（`0xC5`/`0xC7`）与 `pub` 作为关联数据（AAD）纳入认证；恢复时原样拼回 `sec` 并写回私钥标签即可通过认证，全程无需解密。
- 离线密钥的 GNU dummy S2K 占位包（`S2K usage = 254`、`S2K type = 101`、`"GNU" || 0x01`）在提取时跳过（离线主密钥对应 `bit_0(Flags) = 0`）。
- RFC 9580 v6 ASCII Armor 不再输出传统 `=CRC24` 校验尾行；解码器兼容可选的 `=CRC24` 行。

### 1.2 二进制布局（`raw`）

所有多字节整数均为大端无符号整数，不含额外压缩、填充或加密层。

```text
R = H || T || FPR_0 || FPR_1 || ... || FPR_K || S_1 || ... || S_M

头部 Header（16 字节）：
  H (8 字节) = 0x504B3601 ("PK6" || 0x01) || Flags (1) || K (1) || 0x0000
               bit_0(Flags) = 1 当且仅当包含主密钥私钥；第 1..7 位必须为 0
               K = 备份的子密钥数量（0..255）；M = bit_0(Flags) + K
  T (8 字节) = MSB_64(SHA-256(H || FPR_0 || ... || FPR_K || S_1 || ... || S_M))

指纹表 Fingerprints（32 * (1 + K) 字节）：
  FPR_0        = 主密钥 32 字节 v6 SHA-256 指纹（始终存在）
  FPR_1..FPR_K = 各备份子密钥的 32 字节 v6 SHA-256 指纹

私钥数据段 Secret Key Blobs（变长）：
  S_j          = BE16(|sec_j|) || sec_j   (1 <= |sec_j| <= 65535)
                 若 bit_0(Flags) = 1 则主私钥排第一，随后按 FPR_1..FPR_K 顺序排列各子私钥。
```

**校验规则**：
1. 魔数与版本必须为 `0x504B3601`；保留标志位（第 `1..7` 位）与保留字节必须为 `0`。
2. `T` 必须等于 `MSB_64(SHA-256(H || FPR_0 || ... || S_M))`。
3. 至少包含 1 把私钥（`M >= 1`）。
4. `FPR_0, ..., FPR_K` 必须两两互不相同。
5. 每个 `|sec_j| >= 1`，且 `S_M` 末尾必须恰好对齐文件尾（EOF）。

### 1.3 Base16 文本布局

`base16` 将 `R` 编码为从 1 开始编号的大写十六进制行（每行 `16` 字节，末行 `1..16` 字节，自动与 16 字节 Header 及 32 字节指纹对齐），每行末尾附有 3 字节（6 位十六进制）尾缀：

```text
<行号>: <十六进制字节>  <3 字节尾缀>
```

- 忽略空行、以 `#` 开头的注释行、末尾以 `P` 开头的非数字编号行，以及所有空白与不可见格式字符。
- 对每条数字编号数据行 `01..N`，解码十六进制字节后**直接丢弃末尾 3 字节**，按顺序拼接得到 `R`，并用 SHA-256 验证 `T` 即可。

### 1.4 恢复步骤与极简参考脚本

拿到解码后的 `R` 与单证书二进制公钥（`TPK`）后：
1. 按 1.2 节解析 `R` 并通过全部校验规则。
2. 解析 RFC 9580 OpenPGP 格式数据包（长度 `n`：`< 192` 为 1 字节；`192..8383` 为 `((n-192) div 256 + 192) || ((n-192) mod 256)`；`> 8383` 为 `0xFF || BE32(n)`）：
   - **Tag `6`**（`Public-Key`）：校验 v6（`body[0] = 6`）、`10 + BE32(body[6..10]) = |body|` 且 `FPR = FPR_0`。若含主私钥则输出 Tag `5`（`0xC5`，包体 `body || sec`），否则原样保留 Tag `6`。
   - **Tag `14`**（`Public-Subkey`）：校验 v6 并计算 `FPR`。若命中 `FPR_i` 则输出 Tag `7`（`0xC7`，包体 `body || sec_j`），否则原样保留 Tag `14`。
   - **Tag `2` / `13` / `17`**（签名、User ID、User Attribute）：原样透传。
   - **可忽略包**（Tag `10`、`12`、`21` 及非关键包 `40..63`）：丢弃；其余关键包/非证书包或多证书 keyring 一律拒绝。
3. 确认所有 `sec_j` 均已匹配。因 PK6 不验证密码学签名，还原后务必导入完整 OpenPGP 实现（如 `sq`）校验。

**完整第 1 部分恢复脚本（Python 3，零第三方依赖；`base16` + `.asc` 或二进制 `TPK` -> 二进制 `TSK`）**：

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
assert raw[:4] == b"PK6\x01" and raw[4] in (0, 1) and raw[6:8] == b"\x00\x00"
assert hashlib.sha256(raw[:8] + raw[16:]).digest()[:8] == raw[8:16]
has_pri, k = raw[4], raw[5]
fprs = [raw[16 + 32 * i:48 + 32 * i] for i in range(1 + k)]
off, secs = 48 + 32 * k, {}
for fpr in ([fprs[0]] if has_pri else []) + fprs[1:]:
    n = struct.unpack(">H", raw[off:off + 2])[0]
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

用法（生成的二进制 `TSK` 可直接导入，无需手动重新 Armor）：

```sh
python3 recover.py backup.txt pub.asc secret.pgp
sq key import secret.pgp
```

---

## 第 2 部分：行内纠错与擦除恢复（`RS(L+3, L)`）

每条含 $L$ 字节数据（$1 \le L \le 252$，默认输出 $1 \le L \le 16$）的文本行，其末尾 3 字节尾缀 $(p_0, p_1, p_2)$ 是 **$\text{GF}(2^8)$**（本原多项式 $p(x) = x^8 + x^4 + x^3 + x^2 + 1$，即 `0x11D`，生成元 $\alpha = 2$）上的系统 Reed-Solomon 码：

- **多项式字节序（最高次项在前）**：对码字字节 $c_0, \dots, c_{n-1}$（$n = L + 3$，前 $L$ 字节为数据，后 3 字节为 $p_0, p_1, p_2$），
  $$C(x) = \sum_{i=0}^{n-1} c_i x^{n - 1 - i} = D(x) \cdot x^3 + P(x)$$
- **生成多项式**：$g(x) = (x - 1)(x - 2)(x - 4) = x^3 + \text{0x07}\,x^2 + \text{0x0E}\,x + \text{0x08}$。
- **编码**：$P(x) = (D(x) \cdot x^3) \bmod g(x)$，满足 $C(1) = C(2) = C(4) = 0$。
- **伴随式**（Horner 求值）：$S_k = C(\alpha^k)$，$k \in \{0, 1, 2\}$（$\alpha^0 = 1, \alpha^1 = 2, \alpha^2 = 4$）。当且仅当 $S_0 = S_1 = S_2 = 0$ 时该行无误。
- **单字节未知错误纠正**（行内无 `?` 标记；$d_{\min} = 4$ 保证对任意 **2 字节错误零误纠**）：
  - 要求 $S_0, S_1, S_2$ 均非零；在 $\text{GF}(2^8)$ 中计算 $X = S_1 / S_0$。
  - 验证 $S_1 \cdot X = S_2$ 且 $e = \log_\alpha(X) < n$，否则判定为不可纠。
  - 修正位置 $i = n - 1 - e$：$c_i \leftarrow c_i \oplus S_0$。
- **1 至 3 字节已知擦除还原**（整字节缺失记为 `??`，半字节缺失记为 `?H` 或 `H?`）：
  - 将各擦除字节 $c_{i_m}$ 置 `0`，求 $(S_0, S_1, S_2)$，记 $X_m = \alpha^{n - 1 - i_m}$。
  - 在 $\text{GF}(2^8)$ 上求解 $t \times t$ 范德蒙线性方程组 $\sum_{m=0}^{t-1} X_m^k \cdot e_m = S_k$（$0 \le k < t$），回填 $c_{i_m} = e_m$ 并验证三个伴随式归零。
  - 若为半字节擦除（`?H` 或 `H?`），还需校验解出字节的已知半字节等于 `H`。

所有受损行修复完毕后，直接进入第 1 部分即可恢复。

---

## 第 3 部分：跨行整行擦除恢复（`P01..PK`）

当备份附带可选的跨行校验行 `P01:`..`PK:`（前缀 `P`/`p` 大小写不敏感，且 $N + K \le 255$，其中 $N = \lceil |R| / 16 \rceil$）时，可无损重建任意不超过 $K$ 条永久丢失或不可纠的整行：

- 记 $D_0, \dots, D_{N-1}$ 为 16 字节数据行（末行 $D_{N-1}$ 不足 16 字节时右侧补 `0x00`）。
- 在 $\text{GF}(2^8)$（`0x11D`）上，第 $j$ 条 16 字节校验行 $P_j$（$0 \le j < K$，编号 `P(j+1)`）按列 $0 \le c < 16$ 由 Cauchy 矩阵 $M_{j,r} = ((255 - j) \oplus r)^{-1}$ 计算：
  $$P_{j,c} = \bigoplus_{r=0}^{N-1} \big((255 - j) \oplus r\big)^{-1} \cdot D_{r,c} \quad \text{in } \text{GF}(2^8)$$
- 每条 $P_j$ 自身也附带第 2 部分的 `RS(19, 16)` 3 字节尾缀（`P01: <16 字节十六进制>  <3 字节尾缀>`）。
- **校验行可任意删减**：因为 $M_{j,r}$ 仅与当前校验行序号 $j$ 有关而与总行数 $K$ 无关，只要保留各自标签 `P01..PK`，可任意保留子集或乱序提供。
- **整行重建**：设缺失/损坏的数据行集合为 $\mathcal{E}$（$|\mathcal{E}| = t \le K$），任选 $t$ 条有效校验行 $\mathcal{P}$。对每一列 $c$，从 $P_{j,c}$（$j \in \mathcal{P}$）中异或消去已知数据行贡献，再对 $\text{GF}(2^8)$ 上的 $t \times t$ Cauchy 子阵 $(M_{j,r})_{j \in \mathcal{P}, r \in \mathcal{E}}$ 求逆即可还原（$N + K \le 255$ 时必然可逆）。
- **末行缺失时的长度反推**：若末行 $D_{N-1}$ 由校验行重建，按 PK6 v1 结构（头部 + `32*(1+K_sub)` 指纹 + 各段 `2 + |sec_j|`）反推精确长度 $|R|$，校验 $D_{N-1}$ 尾部填充全为 `0x00`，再验证 SHA-256 校验值 `T`。
- **防误纠回退**：若某些行触发了第 2 部分单字节自动纠错，但整体 SHA-256 校验 `T` 失败（某行 $\ge 3$ 字节乱码撞中 1/3462 单行误纠概率），将所有第 2 部分修复行视作整行擦除，改由第 3 部分重建并重验 `T`。

缺失行全部重建完毕后，直接进入第 1 部分即可恢复。

---

## 参考测试向量

60 字节确定性 PK6 v1 备份：仅含主私钥（`Flags = 0x01`、`K = 0`），`FPR_0 = 00 01 ... 1F`，10 字节私钥尾 `00 A1 A2 A3 A4 A5 A6 A7 A8 A9`（末行 `04` 共 12 字节）：

```text
01: 504B 3601 0100 0000 142A 4F86 5DDC C58F  78046D
02: 0001 0203 0405 0607 0809 0A0B 0C0D 0E0F  B16DDC
03: 1011 1213 1415 1617 1819 1A1B 1C1D 1E1F  5E055B
04: 000A 00A1 A2A3 A4A5 A6A7 A8A9            8AB293
P01: 91FB DD7D 5C5F A15F BA76 1E68 4645 F69A  6CE769
P02: E6CA 6B4D F8FB A7DA 5D26 C714 FCF1 702F  BEBF8F
```

- **第 1 部分自检**：忽略 `P01`/`P02`，去掉 `01..04` 每行末尾 3 字节 → 得 60 字节 `R` 且 `T = 142A4F865DDCC58F`。
- **第 2 部分自检**：将 `02` 行首字节 `00` 改为 `FF`、将 `03` 行 `1011 12` 改为 `???? ??` → 两行均可精确还原。
- **第 3 部分自检**：在上述基础上再删去 `01` 与 `04` 行 → 由 `P01`/`P02` 完整重建出上述 60 字节 `R`。

**调试中间检查点**（用于独立实现第 2、3 部分时逐步对齐验证）：

- **$\text{GF}(2^8)$（`0x11D`，$\alpha = 2$）**：$\alpha^8 = \text{0x1D}$，$\text{0x53} \cdot \text{0xCA} = \text{0x8F}$，$\text{0x53}^{-1} = \text{0x8C}$。
- **第 2 部分（`02` 行 `00 -> FF`）**：$(S_0, S_1, S_2) = (\text{0xFF}, \text{0x19}, \text{0xB2})$，$X = S_1 / S_0 = \text{0x2D} = \alpha^{18} \Rightarrow i = 19 - 1 - 18 = 0$。
- **第 2 部分（`03` 行 `1011 12 -> ???? ??`）**：$(S_0, S_1, S_2) = (\text{0x13}, \text{0x2B}, \text{0xB2})$，对应位置 $(X_0, X_1, X_2) = (\text{0x2D}, \text{0x98}, \text{0x4C})$。
- **第 3 部分（$\mathcal{E} = \{0, 3\}$，$\mathcal{P} = \{0, 1\}$）**：Cauchy $2 \times 2$ 子阵 $M_{0,0} = \text{0xFD}$、$M_{0,3} = \text{0x7F}$、$M_{1,0} = \text{0x7E}$、$M_{1,3} = \text{0xFF}$（$\det = \text{0x8F}$）；对第 $c = 0$ 列消去 `02`/`03` 贡献后得 $(y_0, y_1) = (\text{0xDA}, \text{0x45}) \Rightarrow (D_{0,0}, D_{3,0}) = (\text{0x50}, \text{0x00})$。
