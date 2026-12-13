# paperkey6

English | [简体中文](README.zh-CN.md)

An OpenPGP v6 (RFC 9580 / RFC 9980) implementation of the `paperkey` approach for paper backups of secret keys.

Public keys, user IDs, and signatures are stripped; only fingerprints and raw secret packets are kept. Works without decrypting the key.

- **Format specification**: [SPEC.md](SPEC.md) ([简体中文](SPEC.zh-CN.md)) — self-contained paper output, zero-dependency Python 3 recovery script, and reference test vectors so backups remain restorable even without `paperkey6`.

## Size

| Suite (v6) | Secret Key (Binary) | `paperkey6` (`raw`) | Ratio |
|---|---:|---:|---:|
| `cv25519` | 1,677 B | 284 B | 5.9x |
| `mldsa65-ed25519` | 35,545 B | 628 B | 56.6x |
| `mldsa87-ed448` | 48,995 B | 727 B | 67.4x |
| `slhdsa128s` + `mlkem768-x25519` | 65,560 B | 628 B | 104.4x |

## Install

```sh
cargo install --path .
```

## Usage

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
