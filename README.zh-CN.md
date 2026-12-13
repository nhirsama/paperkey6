# paperkey6

[English](README.md) | 简体中文

面向 OpenPGP v6（RFC 9580 / RFC 9980）私钥的纸质备份提取与还原工具。

剥离公钥、User ID 和签名，仅保留指纹与原始私钥段，全程不解密私钥。

## 体积对比

| 密钥套件（v6） | 完整私钥（二进制） | `paperkey6`（`raw`） | 压缩比 |
|---|---:|---:|---:|
| `cv25519` | 1,677 B | 284 B | 5.9x |
| `mldsa65-ed25519` | 35,545 B | 628 B | 56.6x |
| `mldsa87-ed448` | 48,995 B | 727 B | 67.4x |
| `slhdsa128s` + `mlkem768-x25519` | 65,560 B | 628 B | 104.4x |

## 安装

```sh
cargo install --path .
```

## 用法

### 提取（`extract`）

从文件或 `stdin` 读取 OpenPGP v6 私钥（自动识别 Armor / 二进制）。明文私钥默认拒绝，需传 `--allow-unencrypted`。

```sh
# 导出带每行 Reed-Solomon 前向纠错的 base16 文本（默认，每行自动纠 1 字节错或补最多 3 字节 '?' 缺失）
sq key export --cert <FPR> | paperkey6 extract -o backup.txt

# 额外附加 K 条跨行 RS 校验行（P01..PK），可无损恢复任意 K 整行永久损毁/缺失
sq key export --cert <FPR> | paperkey6 extract --parity 4 -o backup.txt

# 导出原始二进制（配合管道使用）
sq key export --cert <FPR> | paperkey6 extract -f raw | base64 -w0 | qrencode -t SVG -o backup.svg

# 仅提取主密钥，或按指纹前缀选择指定密钥
sq key export --cert <FPR> | paperkey6 extract --primary-only -o root.txt
sq key export --cert <FPR> | paperkey6 extract --key <FPR1> --key <FPR2> -o subset.txt
```

### 还原（`restore`）

结合公钥证书（Armor / 二进制）与 PK6 备份（自动识别 `base16` / `raw`）还原私钥。若纸张局部模糊，可用 `?`（整字节 `??`）占位触发行内还原；若附带了 `P01..PK` 跨行校验行（可保留任意子集与原编号），直接略去永久缺失的行即可自动重建。默认输出 RFC 9580 ASCII Armor（`--binary` 输出二进制）；`-o` 拒绝覆盖已有文件，Unix 下新建文件权限自动设为 `0600`。

`paperkey6` 仅作数据包级提取与还原，不验证密码学签名；还原后请使用完整的 OpenPGP 实现（如 `sq key import`）进行校验。

```sh
paperkey6 restore --pubring pub.asc --secrets backup.txt -o secret.asc
```

### 校验（`inspect`）

无需公钥，直接校验逐行/跨行 Reed-Solomon 纠错码与整体 SHA-256 并查看包含的指纹：

```sh
paperkey6 inspect backup.txt
```

## 规范与许可

- 格式规范：[SPEC.zh-CN.md](SPEC.zh-CN.md)（[English](SPEC.md)）
- 许可协议：[MIT](LICENSE-MIT)
