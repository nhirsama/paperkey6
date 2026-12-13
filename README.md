# paperkey6

English | [简体中文](README.zh-CN.md)

A `paperkey`-style utility for backing up OpenPGP v6 (RFC 9580 / RFC 9980) secret keys on paper.

Public keys, user IDs, and signatures are stripped, keeping only fingerprints and the original secret key material. Recombine with the matching public key certificate to restore—without ever decrypting the key.

- **Format specification**: [SPEC.md](SPEC.md) ([简体中文](SPEC.zh-CN.md)) — self-contained paper output, zero-dependency Python 3 recovery script, and reference test vectors so backups remain restorable even without `paperkey6`.
- **Design**: [DESIGN.md](DESIGN.md) ([简体中文](DESIGN.zh-CN.md)) — manual transcription shortcuts, recovery diagnostics, and design decisions.

## Size

Passphrase-encrypted OpenPGP v6 keys (1 primary + 3 subkeys, 1 User ID); data lines compare ASCII Armor (64-char Base64) vs `paperkey6` (16-byte Base16 + RS):

| Suite (v6) | Secret Key (Binary) | `paperkey6` (`raw`) | Data Lines (Armor → `paperkey6`) | Ratio |
|---|---:|---:|---:|---:|
| `cv25519` | 1,663 B | 468 B | 35 → 30 | 3.6x |
| `ed25519` + `mlkem768-x25519` | 2,912 B | 532 B | 61 → 34 | 5.5x |
| `mldsa65-ed25519` | 32,035 B | 628 B | 668 → 40 | 51.0x |
| `mldsa87-ed448` | 44,119 B | 727 B | 920 → 46 | 60.7x |
| `slhdsa128s` + `mlkem768-x25519` | 57,563 B | 628 B | 1,200 → 40 | 91.7x |

## Install

```sh
cargo install --path .
```

## Usage

Independent of any specific OpenPGP implementation; interoperability is tested with `sq`, `rsop`, and `gosop`. Piping examples below use `sq`.

### Extract

Reads ASCII Armor or binary OpenPGP v6 secret keys from a file or `stdin`.

```sh
# Human-readable base16 with per-line Reed-Solomon FEC (auto-corrects 1 byte or up to 3 '?' erasures/line)
sq key export --cert <FPR> | paperkey6 extract

# Append K cross-line RS parity lines (P01..PK) to survive permanent loss of any K entire lines
sq key export --cert <FPR> | paperkey6 extract --parity 4

# Primary key only, or specific keys by fingerprint prefix
sq key export --cert <FPR> | paperkey6 extract --primary-only
sq key export --cert <FPR> | paperkey6 extract --key <FPR1> --key <FPR2>
```

### Restore

Combines a public key certificate (Armor or binary) with a PK6 backup from `stdin` or `--secrets`. For damaged paper, replace illegible hex digits with `?` (or `??` per byte) for per-line recovery, or omit permanently lost lines when `P01..PK` parity rows are present. Outputs RFC 9580 ASCII Armor by default (`--binary` for raw packets).

`paperkey6` operates at the packet level without verifying cryptographic signatures; always validate the restored key with a full OpenPGP implementation (e.g., `sq inspect` or `sq key import`).

```sh
# Dry-run restore via stdin without modifying the keystore (pass --secrets <FILE> for a transcribed backup)
sq key export --cert <FPR> | paperkey6 extract | paperkey6 restore --pubring pub.asc | sq inspect
```

### Inspect

Verify Reed-Solomon FEC and SHA-256 checksums without the public key:

```sh
sq key export --cert <FPR> | paperkey6 extract | paperkey6 inspect
```

## License

[MIT](LICENSE-MIT)
