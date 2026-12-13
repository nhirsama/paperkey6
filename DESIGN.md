# paperkey6 Design

English | [简体中文](DESIGN.zh-CN.md)

This document defines how `paperkey6` should handle transcription, recovery and diagnostics. Use it when implementing or reviewing changes. [SPEC](SPEC.md) defines the PK6 v1 paper format and standalone recovery procedure. [README](README.md) covers command usage.

## 1. Principles

- **Focus on paper backup and recovery.** `paperkey6` extracts, checks and reattaches the original secret key material. Leave key management to OpenPGP tools and page layout to the printing pipeline.
- **Minimize typing and retyping.** Data alone suffices to verify an intact backup. Labels locate gaps, suffixes repair individual rows and parity rows reconstruct missing ones. A diagnostic should identify the smallest addition needed to proceed.
- **Respect the transcription.** Preserve the supplied labels, data order and known characters. Distinguish missing information from conflicting information.
- **Keep recovery independent.** SPEC must contain everything needed to implement recovery independently.

## 2. Manual transcription

Always print the standard format. The shortcuts below apply to `paperkey6` input only. The minimal script in SPEC reads complete printed rows.

| Input | Rule |
|---|---|
| Whitespace | Remove comment lines beginning with `#`, then ignore whitespace and invisible formatting characters. Line breaks do not delimit data rows. |
| Data labels | Omit all labels or keep all of them, including the original zero-padded width (at least two digits, e.g., `01..99`, `001..100`) and colon, in strictly increasing order. Preserve gaps rather than renumbering. |
| Parity rows | Accept any subset in any order. Keep each original label (zero-padded to its own width, e.g., `P03:`), which identifies the parity equation. |
| Per-row RS suffixes | Omit all suffixes or copy them all as printed, without needing `*`. If only some suffixes are supplied, prefix each supplied suffix with `*`, e.g., `… A8A9 *8AB293`. |
| Illegible digits | Use one `?` per unreadable hex digit. If the row lacks a suffix, request that row's `*suffix` before attempting local correction. |

### Detecting suffixes

When the header is readable, the declared length `L` is nonzero, all data rows are present and no `*` is used, let `N = ceil(L / 16)`. Count only data row characters, excluding labels and whitespace. Each `?` counts as one digit.

| Transcription | Digit count | Example: 468 octets, 30 rows |
|---|---:|---:|
| Data only | `2 * L` | 936 |
| Every row includes a suffix | `2 * L + 6 * N` | 1,116 |

If rows are missing or the length is unknown, use the original labels and explicit markers to establish boundaries. If the layout remains ambiguous, request labels or `*` markers instead of trying alternative splits.

## 3. Recovery and diagnostics

1. **Repair individual rows first.** Where suffixes are available, apply SPEC Part 2. Track the rows that received single-octet corrections. Treat uncorrectable data rows at known positions as erasures.
2. **Locate gaps.** Determine the row count per SPEC Part 3 and locate gaps using the original labels. Use the range printed in the `# Keys:` comment (e.g., `01..30`) only when the data cannot establish the count. Verify the length and digest after reconstruction. The total length cannot locate an omitted interior row in unnumbered input. Request original labels for unknown positions or the printed `# Keys:` line for an unknown count. Report duplicate, out-of-range or out-of-order data labels.
3. **Reconstruct in input order.** For `t` erased data rows, use the first `t` usable parity rows with distinct labels. If there are too few, report the missing data labels and how many more parity rows are needed.
4. **Check the whole backup.** Validate the structure, length and digest `T` per SPEC Section 1.2, then check the remaining usable parity rows. If extent determination, reconstruction or whole-backup verification fails after single-octet corrections, allow one retry: treat all data rows corrected this way as erased, exclude parity rows corrected this way and repeat the full extent determination and reconstruction procedure.
5. **Stop on unresolved conflicts.** For example, two backups with their second pages swapped can still pass every local check. Report the observed inconsistency and suggest checking which sheets belong together. Do not reorder data, guess missing positions or search parity subsets for a passing result.

If verification fails after reconstruction using the supplied header and a spare parity row is available, offer a manual retry. If the user suspects the header, they can omit it, keep the remaining rows' original labels and include the printed `# Keys:` line and one usable parity row per missing row. Leave the decision to discard a locally valid header to the user.

## 4. OpenPGP packet handling

- **Algorithm-agnostic extraction without decryption.** Because OpenPGP v6 prefixes every secret key packet with its exact public key body, `paperkey6` works identically across Ed25519, X25519, ML-DSA, ML-KEM, SLH-DSA and future v6 algorithms. For AEAD-protected keys (`S2K usage = 253`), reattaching the verbatim secret tail to `pub` with its secret tag (`0xC5`/`0xC7`) preserves Associated Data (AAD) authentication without decrypting the key.
- **Offline key stubs.** GNU private S2K stubs (`S2K usage` `253` or `254`, `S2K type = 101` with `"GNU"`, such as gnu-dummy or smartcard stubs) are skipped during extraction; an offline primary key sets `bit_0(Flags) = 0`.
- **Strict certificate boundaries.** On restore, ignorable packets (Tag `10`, `12`, `21` and unknown non-critical tags `40..63`) are dropped; any other critical/non-certificate packet or multi-certificate keyring is rejected.
- **RFC 9580 ASCII Armor.** Output omits the legacy `=CRC24` footer line per RFC 9580, while decoders accept an optional `=CRC24` line for compatibility.

## 5. Design decisions

- **Align rows to 16 octets.** The 16-octet header lands on row `01` and each 32-octet v6 fingerprint spans exactly two rows, keeping printed sections visually aligned.
- **Use 2D Reed-Solomon over GF(2^8).** A 3-octet per-line suffix (`d_min = 4`) corrects 1 unknown octet error with zero miscorrection on any 2-octet error and recovers up to 3 marked erasures; the Cauchy matrix guarantees every `t x t` submatrix is invertible for `N + K <= 255`.
- **Use two header octets for the total length.** The first row reveals the expected row count and final row size, so a missing last row is detectable without printing more rows. Using `0000` for “undeclared” lets backups exceed 65,535 octets without widening the header.
- **Introduce `*` only when needed.** Printing it suggests that every row requires another character. When one suffix is needed, show how to add it in the diagnostic for that row.
- **Number rows, not pages.** Paper size, font and page breaks belong to the printing pipeline. Reformatting the same backup preserves its row numbers and parity equations.
- **Leave space for the date and passphrase hint.** Years later, the relevant passphrase may be the one in use when the backup was made. Handwritten notes help distinguish passphrase versions and stay outside the encoded data and recovery procedure.
