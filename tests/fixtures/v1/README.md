# PK6 v1 compatibility corpus

These are public, disposable test keys. Keep the original papers and expected
digests fixed. Add new fixtures alongside them rather than refreshing them from
a newer encoder.

The papers are verbatim `paperkey6 0.1.0` (`ae66ef5`) output from
`extract --parity 4`. Each has a matching binary public certificate (`.pgp`).
The two partial papers use the same cv25519 certificate, also saved as Armor.
No keyring or OpenPGP client is needed at test time.

| Paper | sq suite or signing + encryption algorithms | Data rows |
|---|---|---:|
| cv25519 | cv25519 | 30 |
| primary | cv25519, primary only | 9 |
| subkeys | cv25519, all three subkeys only | 25 |
| mlkem768 | ed25519 + mlkem768-x25519 | 34 |
| mldsa65 | mldsa65-ed25519 | 40 |
| mldsa87 | mldsa87-ed448 | 46 |
| slhdsa | slhdsa128s + mlkem768-x25519 | 40 |
| rsa2k | rsa2k | 184 |
| clear | cv448, without a password | 24 |

## Independent expectations

- sq 1.4.1 (sequoia-openpgp 2.4.1), with `--home none --batch --time 2025-01-01`,
  created seven RFC 9580 keys for `alice@example.org`. The test passphrase is
  `paperkey6 test only` (no newline). Public certificates came from
  `sq keyring filter --experimental --to-cert`. Full TSK SHA-256 digests in
  `tests/frozen_v1/main.rs` came from the original `sq packet dearmor` output,
  before restoring anything with paperkey6.
- `selections.tsv`: decimal selection mask, SHA-256 of PK6 raw, SHA-256 of the
  binary TSK. Bit 0 selects the primary; bits 1–3 select subkeys in certificate
  order. For each mask an independent packet walk paired the sq TSK and TPK,
  retained the selected secret packets and used public packets elsewhere.
  The raw expectations were assembled from the public fingerprints and selected
  secret tails using SPEC §1.2. Masks 1 and 14 also anchor the two partial papers.
- The 255-row boundary digest covers the 246 parity codewords in label order
  (16 data + 3 suffix octets each), computed separately from the nine frozen
  primary rows using SPEC Parts 2 and 3.

## Running

```sh
cargo test --test frozen_v1 -- --nocapture
PAPERKEY6_TEST_SEED=0x1234 cargo test --test frozen_v1 search:: -- --nocapture
cargo test --test frozen_v1 -- --ignored
```

The default search covers every pair of parameter values. Changing the seed
changes the higher-order combinations. Failures print the seed, case and a
simplified transcription. The ignored test enumerates all 8,192 subsets of
the primary-only paper. The two SPEC scripts are compared verbatim and, when
`python3` is available, their shared code is run against all nine papers.
