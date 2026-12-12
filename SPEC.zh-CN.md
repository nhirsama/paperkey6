# PK6 v1 格式规范

[English](SPEC.md) | 简体中文

本文档定义 `paperkey6` 用于归档 OpenPGP v6（RFC 9580 / RFC 9980）私钥材料的 **PK6 v1** 纸质备份格式。

PK6 v1 的核心设计目标是**长期独立可恢复性**：即使几十年后不再有 `paperkey6` 可执行文件，任何开发者只要阅读这一页规范，就能在约 30 行代码内写出恢复脚本，结合纸质备份和对应的公钥证书（TPK），逐字节无损还原出合法的 OpenPGP v6 私钥证书（TSK）。

---

## 1. OpenPGP v6 背景知识（RFC 9580）

在 RFC 9580 中，一个 OpenPGP v6 的 `Secret-Key`（Tag `5`）或 `Secret-Subkey`（Tag `7`）包体由两段连续字节组成：

```text
+--------------------------------------------------+----------------------------------------+
| 公钥前缀段 (10 + N 字节)                          | 私钥尾段 secret_tail (M 字节)           |
|                                                  |                                        |
| [0]     version = 0x06 (1 B)                     | S2K 用法字节 (1 B)                      |
| [1..5]  创建时间 (u32 大端)                       | + 可选的 v6 S2K / AEAD / CFB 参数       |
| [5]     公钥算法 ID (1 B)                         | + 加密后（或明文）的私钥核心材料         |
| [6..10] 公钥材料字节数 N (u32 大端)               | + AEAD 认证标签 / 校验和                |
| [10..10+N] 算法特定的公钥材料                     |                                        |
+--------------------------------------------------+----------------------------------------+
```

- 前 `10 + N` 字节与对应的 `Public-Key`（Tag `6`）或 `Public-Subkey`（Tag `14`）包体**逐字节完全一致**。
- 由于偏移 `6..10` 处显式给出了 4 字节大端无符号整数 `N`，切分公钥前缀与 `secret_tail` **完全与具体密码算法无关**——天然兼容 Ed25519、X25519、ML-DSA-65+Ed25519、ML-DSA-87+Ed448、ML-KEM-768+X25519、ML-KEM-1024+X448、SLH-DSA 以及未来新增的任意 v6 算法。
- 主密钥和子密钥的 32 字节 OpenPGP v6 指纹计算公式（RFC 9580 §5.5.4）为：

```text
fingerprint = SHA-256( 0x9B || u32_be(len(public_body)) || public_body )
```

- 当私钥采用 AEAD 保护（`S2K usage = 253`）时，OpenPGP 会把包头 Tag 字节（主私钥 `0xC5` / 子私钥 `0xC7`）以及完整的 `public_body` 作为关联数据（AAD）纳入认证。因此备份与恢复全程**无需解密私钥**，恢复时只需把原始 `secret_tail` 拼回对应的 `public_body` 并写回正确的 Tag，AEAD 认证校验即可原样通过。

---

## 2. 二进制布局（`raw` 格式）

所有多字节整数均为**无符号大端字节序（Big-Endian）**。不包含额外压缩、无填充字节、不叠加额外加密层（完全沿用 OpenPGP 私钥自身的 S2K/AEAD 保护）。

```text
第 1 节：Header（16 字节）
  magic_ver     [4 B]   ASCII "PK6" + 版本字节 0x01（十六进制：50 4B 36 01）
  flags         [1 B]   bit 0 (0x01)：1=包含主私钥，0=不含主私钥（离线主密钥场景）
                        bits 1..7：v1 中必须为 0
  subkey_count  [1 B]   K = 包含的子私钥数量（0..=255）
  reserved      [2 B]   保留字段，v1 中必须为 00 00
  checksum      [8 B]   SHA-256(header[0..8] || 第 2 节 || 第 3 节) 的前 8 字节

第 2 节：Fingerprints 指纹表（32 * (1 + K) 字节，起始偏移 16）
  primary_fpr   [32 B]  证书主密钥完整 32 字节 v6 SHA-256 指纹（永远存在）
  subkey_fpr[0] [32 B]  第 1 把子密钥完整 32 字节 v6 SHA-256 指纹
  ...
  subkey_fpr[K-1][32 B] 第 K 把子密钥完整 32 字节 v6 SHA-256 指纹

第 3 节：Secret Key Blobs 私钥数据段（变长，起始偏移 48 + 32 * K）
  （仅当 flags & 0x01 != 0 时存在）
    primary_len [2 B]   primary_sec 的字节长度（u16_be，范围 1..=65535）
    primary_sec [primary_len B]  主私钥包的原始 secret_tail

  （按 subkey_fpr[0..K] 顺序重复 K 次）
    subkey_len  [2 B]   subkey_sec 的字节长度（u16_be，范围 1..=65535）
    subkey_sec  [subkey_len B]   该子私钥包的原始 secret_tail
```

### 校验规则

1. `magic_ver` 必须等于 `50 4B 36 01`。
2. `checksum`（`raw[8..16]`）必须等于 `SHA-256(raw[0..8] || raw[16..])[0..8]`。
3. 保留标志位（`flags & 0xFE`）及 `reserved`（`raw[6..8]`）必须为 `0`。
4. 至少包含 1 把私钥（`(flags & 0x01) != 0 || subkey_count > 0`）。
5. 第 2 节中所有指纹（`primary_fpr` 与 `subkey_fpr[0..K]`）必须两两互不相同。
6. 每个 `*_len` 必须 `>= 1`，且最后一段私钥数据结束位置必须恰好对齐文件末尾（不允许存在多余尾字节）。

---

## 3. 人类可读文本布局（`base16` 格式）

`base16` 文本格式将 `raw` 载荷编码为带行号的大写十六进制文本，专为纸质打印、人工抄录和 OCR 设计。

### 核心性质：与 `raw` 逐字节完全等价

按顺序取出所有数据行中的原始字节并拼接，结果与 `raw` 格式**逐字节 100% 相同**，没有任何冗余填充。

### 行语法

- 空行和首个非空白字符为 `#` 的行为注释，解析器必须忽略。
- 每条数据行格式为：

```text
<行号>: <十六进制字节>  <crc24>
```

- `<行号>` 为从 1 开始连续递增的十进制整数（输出时至少补零至 2 位，如 `01:`）。
- `<十六进制字节>` 为 1 个或多个字节的十六进制表示（`0-9`、`A-F`），默认按 2 字节（`XXXX`）分组、每行最多 16 字节。解析器必须忽略大小写和任意空格分组。
- `<crc24>` 为 6 位十六进制的 OpenPGP 标准 CRC-24 校验和（RFC 9580 §6.1：多项式 `0x1864CFB`，初值 `0xB704CE`），仅针对**当前行的原始数据字节**计算。

### 全局 16 字节行对齐（输出约定）

由于第 1 节固定为 16 字节、第 2 节每把指纹固定为 32 字节，将 `raw` 均匀按 **每行 16 字节** 切分即可自动对齐每个区块（`字节偏移 = (行号 - 1) * 16`）；除最后一行外，每一行都严格是 16 字节：

- **第 1 行**（`0..16`）：第 1 节 Header（16 字节）
- **第 2～3 行**（`16..48`）：`primary_fpr`（16 字节 + 16 字节 = 32 字节）
- **后续 `2 * K` 行**：每把子密钥 `subkey_fpr[i]`（各占 16 + 16 = 32 字节）
- **剩余各行**：第 3 节私钥数据段（每行 16 字节直至末尾）

---

## 4. 脱离工具的独立恢复算法

拿到解码后的 PK6 v1 `raw` 字节流以及公钥证书二进制流（`TPK`）后，恢复步骤如下：

1. 按第 2 节解析 `raw` 并验证 `raw[8..16]` 处的 8 字节 SHA-256 校验和。
2. 解析 `TPK` 的二进制 OpenPGP 包流（RFC 9580 §4.2 新版包头长度编码：1 字节 `< 192`、2 字节 `192..223`、5 字节 `255 + u32_be`）。
3. 遍历 `TPK` 中的每一个包：
   - **Tag `6`（Public-Key）**：
     - 校验 `body[0] == 6` 且 `10 + u32_be(body[6..10]) == len(body)`。
     - 计算 `fpr = SHA-256(0x9B || u32_be(len(body)) || body)`，校验 `fpr == primary_fpr`。
     - 若备份含 `primary_secret`：输出新版 Tag `5`（`0xC5`）包，包体为 `body || primary_secret`。
     - 否则（离线主密钥）：原样输出该 Tag `6` 包。
   - **Tag `14`（Public-Subkey）**：
     - 校验 `body[0] == 6`，计算 `fpr`。
     - 若 `fpr` 命中 `subkey_fpr[i]`：输出新版 Tag `7`（`0xC7`）包，包体为 `body || subkey_sec[i]`。
     - 否则：原样输出该 Tag `14` 包。
   - **其他所有包**（签名、User ID、User Attribute 等）：原样直通输出。
4. 确认备份中的每一个 `subkey_fpr[i]` 都已成功匹配还原。

### 极简恢复参考代码（Python 3 伪代码）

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
