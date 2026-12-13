# paperkey6

[English](README.md) | 简体中文

基于经典 `paperkey` 设计理念的 OpenPGP v6（RFC 9580 / RFC 9980）私钥纸质备份工具。

剥离公钥、User ID 和签名，仅保留指纹与原始私钥段。结合对应的公钥证书即可还原，全程无需解密私钥。

- **格式规范**：[SPEC.zh-CN.md](SPEC.zh-CN.md)（[English](SPEC.md)）—— 纸面自带完整恢复规则，规范内附零依赖 Python 3 恢复脚本与参考测试向量，即使未来没有 `paperkey6` 也可独立还原。
- **设计规范**：[DESIGN.zh-CN.md](DESIGN.zh-CN.md)（[English](DESIGN.md)）—— 手工录入简写、恢复诊断规则与设计取舍。

## 体积对比

均为口令加密的 OpenPGP v6 密钥（1 主密钥 + 3 子密钥，1 个 User ID）；数据行数对比 ASCII Armor（每行 64 位 Base64）与 `paperkey6`（每行 16 字节 Base16 + RS）：

| 密钥套件（v6） | 完整私钥（二进制） | `paperkey6`（`raw`） | 数据行（Armor → `paperkey6`） | 压缩比 |
|---|---:|---:|---:|---:|
| `cv25519` | 1,663 B | 468 B | 35 → 30 | 3.6x |
| `ed25519` + `mlkem768-x25519` | 2,912 B | 532 B | 61 → 34 | 5.5x |
| `mldsa65-ed25519` | 32,035 B | 628 B | 668 → 40 | 51.0x |
| `mldsa87-ed448` | 44,119 B | 727 B | 920 → 46 | 60.7x |
| `slhdsa128s` + `mlkem768-x25519` | 57,563 B | 628 B | 1,200 → 40 | 91.7x |

## 安装

```sh
cargo install --path .
```

## 用法

不依赖特定的 OpenPGP 实现，互操作测试覆盖 `sq`、`rsop` 和 `gosop`。下文管道示例以 `sq` 演示。

### 提取（`extract`）

从文件或 `stdin` 读取 OpenPGP v6 私钥（自动识别 Armor / 二进制）。

```sh
# 输出带每行 Reed-Solomon 前向纠错的 base16 文本（默认，每行自动纠 1 字节错或补最多 3 字节 '?' 缺失）
sq key export --cert <FPR> | paperkey6 extract

# 额外附加 K 条跨行 RS 校验行（P01..PK），可无损恢复任意 K 整行永久损毁/缺失
sq key export --cert <FPR> | paperkey6 extract --parity 4

# 仅提取主密钥，或按指纹前缀选择指定密钥
sq key export --cert <FPR> | paperkey6 extract --primary-only
sq key export --cert <FPR> | paperkey6 extract --key <FPR1> --key <FPR2>
```

### 还原（`restore`）

结合公钥证书（Armor / 二进制）与来自 `stdin` 或 `--secrets` 的 PK6 备份还原私钥。若纸张局部模糊，可用 `?`（整字节 `??`）占位触发行内还原；若附带了 `P01..PK` 跨行校验行，直接略去永久缺失的行即可自动重建。默认输出 RFC 9580 ASCII Armor（`--binary` 输出二进制）。

`paperkey6` 仅作数据包级提取与还原，不验证密码学签名；还原后请使用完整的 OpenPGP 实现（如 `sq inspect` 或 `sq key import`）进行校验。

```sh
# 经管道只读验证还原结果，不改动本地密钥库（手录文件可传 --secrets <FILE>）
sq key export --cert <FPR> | paperkey6 extract | paperkey6 restore --pubring pub.asc | sq inspect
```

### 校验（`inspect`）

无需公钥，直接校验逐行/跨行 Reed-Solomon 纠错码与整体 SHA-256 并查看包含的指纹：

```sh
sq key export --cert <FPR> | paperkey6 extract | paperkey6 inspect
```

## 许可协议

[MIT](LICENSE-MIT)
