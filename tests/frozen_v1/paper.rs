//! Fixed boundary cases and exhaustive small spaces, independent of the search seed.
use super::{CV, FIXTURES, PRIMARY, ok, raw, reject, rows, sha256};

pub(super) fn flip(hex: &mut String, byte: usize, mask: u8) {
    let i = 2 * byte;
    let value = u8::from_str_radix(&hex[i..i + 2], 16).unwrap();
    hex.replace_range(i..i + 2, &format!("{:02X}", value ^ mask));
}

fn render(lines: &[(&str, String)]) -> String {
    lines
        .iter()
        .map(|(label, body)| format!("{label}: {body}\n"))
        .collect()
}

fn omit(lines: &[(&str, String)], mask: u32) -> String {
    let mut kept = lines.to_vec();
    for i in (0..lines.len()).rev() {
        if mask & (1 << i) != 0 {
            kept.remove(i);
        }
    }
    render(&kept)
}

fn inspect(text: &str) -> String {
    String::from_utf8(ok(&["inspect"], text.as_bytes())).unwrap()
}

#[test]
fn spec_vector_every_subset_clean_and_with_the_documented_typos() {
    fn vector(spec: &str) -> &str {
        let start = spec.find("01: 504B 3601 0100 003C").unwrap();
        spec[start..].split_once("```").unwrap().0
    }
    let en = vector(include_str!("../../SPEC.md"));
    assert_eq!(rows(en), rows(vector(include_str!("../../SPEC.zh-CN.md"))));
    assert_eq!(
        sha256(&raw(en)),
        "540054b3db25920576bd1cf0fce8863cc006f5f67ab41655d440b2c5cdd79255"
    );
    let mut lines = rows(en);
    assert_eq!(lines.len(), 6);
    for typos in [false, true] {
        if typos {
            flip(&mut lines[1].1, 0, 0xff);
            lines[2].1.replace_range(..6, "??????");
        }
        for lost in 0u32..64 {
            let text = format!(
                "# Keys: 1 primary, 0 subkeys | 60 octets | 01..04 (+P01..P02)\n{}",
                omit(&lines, lost)
            );
            if lost.count_ones() <= 2 {
                let report = inspect(&text);
                let compact: String = report.split_whitespace().collect();
                assert!(compact.contains("Payload:60bytes"));
                assert!(
                    compact.contains(
                        "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F"
                    )
                );
                assert_eq!(
                    report.contains("Recovery:"),
                    lost & 15 != 0 || typos && lost & 6 != 6
                );
            } else {
                reject(&["inspect"], text.as_bytes());
            }
        }
    }
}

#[test]
fn hand_transcriptions_with_and_without_line_codes() {
    for &f in FIXTURES {
        let paper = f.paper();
        let bodies: Vec<_> = rows(&paper)
            .into_iter()
            .filter(|(label, _)| !label.starts_with('P'))
            .map(|(_, hex)| hex)
            .collect();
        let unnumbered = bodies
            .join("\r\n# note: 01: DE AD\r\n")
            .to_ascii_lowercase();
        f.restore(unnumbered.as_bytes());
        let pure: String = bodies.iter().map(|hex| &hex[..hex.len() - 6]).collect();
        let jagged = pure
            .as_bytes()
            .chunks(13)
            .map(|chunk| std::str::from_utf8(chunk).unwrap())
            .collect::<Vec<_>>()
            .join("\u{200b}\n# handwritten note\n");
        f.restore(jagged.as_bytes());
        let mut bad = pure;
        let last = bad.len() / 2 - 1;
        flip(&mut bad, last, 1);
        assert!(reject(&["restore", "-p", &f.cert()], bad.as_bytes()).contains("checksum"));
    }
}

#[test]
fn transcription_boundaries_do_not_depend_on_line_breaks() {
    for &f in FIXTURES {
        let paper = f.paper();
        let lines = rows(&paper);
        let n = lines.len() - 4;
        for numbered in [false, true] {
            for mode in ["none", "all", "some"] {
                let mut text = String::new();
                for (i, (label, body)) in lines[..n].iter().enumerate() {
                    if numbered {
                        text.push_str(label);
                        text.push(':');
                    }
                    let (data, suffix) = body.split_at(body.len() - 6);
                    if mode == "some" && (i == 1 || i == n - 1) {
                        text.push('?');
                        text.push_str(&data[1..]);
                        text.push('*');
                        text.push_str(suffix);
                    } else {
                        text.push_str(data);
                        if mode == "all" {
                            text.push_str(suffix);
                        }
                    }
                }
                let wrapped = text
                    .as_bytes()
                    .chunks(11)
                    .map(|chunk| std::str::from_utf8(chunk).unwrap())
                    .collect::<Vec<_>>()
                    .join("\u{200b}\r\n");
                f.restore(wrapped.as_bytes());
            }
        }
    }
}

#[test]
fn unnumbered_header_damage_and_partial_suffix_diagnostics() {
    let paper = PRIMARY.paper();
    let lines = rows(&paper);
    let protected: String = lines[..9].iter().map(|(_, body)| body.as_str()).collect();
    let mut damaged = protected.clone();
    damaged.replace_range(12..16, "????");
    PRIMARY.restore(damaged.as_bytes());

    let mut broken_magic = protected;
    flip(&mut broken_magic, 0, 1);
    flip(&mut broken_magic, 1, 1);
    let msg = reject(&["inspect"], format!("# note\n\n{broken_magic}").as_bytes());
    assert!(
        msg.contains("line 3") && msg.contains("Reed-Solomon"),
        "{msg}"
    );

    // Copy just the first suffix, initially without the required marker.
    let mut partial = lines[0].1.clone();
    for (_, body) in &lines[1..9] {
        partial.push_str(&body[..body.len() - 6]);
    }
    let msg = reject(&["inspect"], partial.as_bytes());
    assert!(msg.contains('*'), "{msg}");
    partial.insert(32, '*');
    assert!(inspect(&partial).contains("partial per-line RS"));
    PRIMARY.restore(partial.as_bytes());
}

#[test]
fn reject_ambiguous_transcriptions_and_accept_the_requested_additions() {
    let paper = PRIMARY.paper();
    let lines = rows(&paper);
    let mut data = lines[..9].to_vec();
    for (_, body) in &mut data {
        body.truncate(body.len() - 6);
    }
    data[1].1.replace_range(..1, "?");
    let msg = reject(&["inspect"], render(&data).as_bytes());
    assert!(msg.contains("line 2") && msg.contains('*'), "{msg}");
    data[1].1.push_str(&lines[1].1[32..]);
    let msg = reject(&["inspect"], render(&data).as_bytes());
    assert!(msg.contains('*'), "{msg}");
    data[1].1.insert(32, '*');
    PRIMARY.restore(render(&data).as_bytes());

    let text = render(&lines);
    for invalid in [
        text.replacen("02:", "2:", 1),
        text.replacen("02:", "002:", 1),
        text.replacen("02:", "", 1),
        text.replacen("02:", "01:", 1),
        text.replacen("02:", "04:", 1),
        text.replacen("09:", "10:", 1),
        text.replacen("P02:", "P01:", 1),
        text.replacen("P02:", "P2:", 1),
        text.replacen("P02:", "", 1),
    ] {
        reject(&["inspect"], invalid.as_bytes());
    }
    let unknown = omit(&lines, 1 | (1 << 8));
    let msg = reject(&["inspect"], unknown.as_bytes());
    assert!(msg.contains("# Keys:"), "{msg}");
    let range = paper.lines().find(|l| l.starts_with("# Keys:")).unwrap();
    PRIMARY.restore(format!("{range}\n{unknown}").as_bytes());
    // A comment cannot override the surviving header, even when the tail is missing.
    let stale = "# Keys: 1 primary, 0 subkeys | 60 octets | 01..04 (+P01..P02)";
    PRIMARY.restore(format!("{stale}\n{}", omit(&lines, 1 << 8)).as_bytes());
}

#[test]
fn parity_needs_known_positions_even_with_a_declared_length() {
    let paper = CV.paper();
    let mut lines = rows(&paper);
    for (_, body) in &mut lines {
        body.truncate(body.len() - 6);
    }
    let mut numbered = lines.clone();
    numbered.remove(10);
    let text = render(&numbered);
    assert!(inspect(&text).contains("no per-line RS + 4 usable parity"));
    CV.restore(text.as_bytes());
    let mut unnumbered: String = numbered[..29]
        .iter()
        .map(|(_, body)| body.as_str())
        .collect();
    unnumbered.push_str(&render(&numbered[29..]));
    let msg = reject(&["inspect"], unnumbered.as_bytes());
    assert!(msg.contains("line numbers"), "{msg}");
}

#[test]
fn all_one_two_and_three_erasure_positions_including_rs_suffix() {
    // Batch 29 independent full codewords per CLI invocation; no cross-line rescue.
    let paper = CV.paper();
    let lines = &rows(&paper)[..30];
    let mut positions = Vec::new();
    for i in 0..19 {
        positions.push(vec![i]);
        for j in i + 1..19 {
            positions.push(vec![i, j]);
            for k in j + 1..19 {
                positions.push(vec![i, j, k]);
            }
        }
    }
    assert_eq!(positions.len(), 1159);
    for batch in positions.chunks(29) {
        let mut edited = lines.to_vec();
        for ((_, hex), erased) in edited.iter_mut().zip(batch) {
            for (i, &pos) in erased.iter().enumerate() {
                match i {
                    0 => hex.replace_range(2 * pos..2 * pos + 2, "??"),
                    1 => hex.replace_range(2 * pos..2 * pos + 1, "?"),
                    _ => hex.replace_range(2 * pos + 1..2 * pos + 2, "?"),
                }
            }
        }
        CV.restore(render(&edited).as_bytes());
    }
}

#[test]
fn single_byte_errors_at_every_position_and_nonzero_magnitude() {
    let paper = CV.paper();
    let lines = &rows(&paper)[..30];
    // Cartesian product: 19 positions x 255 nonzero XOR masks on full rows.
    for base in (0..19 * 255).step_by(29) {
        let mut edited = lines.to_vec();
        for (i, (_, hex)) in edited[..29].iter_mut().enumerate() {
            let change = base + i;
            if change < 19 * 255 {
                flip(hex, change / 255, (1 + change % 255) as u8);
            }
        }
        flip(&mut edited[29].1, base % 7, 0xff);
        CV.restore(render(&edited).as_bytes());
    }
}

#[test]
fn two_unknown_byte_errors_never_pass_as_one() {
    let paper = PRIMARY.paper();
    let lines = &rows(&paper)[..9];
    for i in 0..19 {
        for j in i + 1..19 {
            let mut edited = lines.to_vec();
            flip(&mut edited[1].1, i, 0x80);
            flip(&mut edited[1].1, j, 0x01);
            let msg = reject(
                &["restore", "-p", &PRIMARY.cert()],
                render(&edited).as_bytes(),
            );
            assert!(
                msg.contains("line 2") && msg.contains("Reed-Solomon"),
                "{i}, {j}: {msg}"
            );
        }
    }
}

#[test]
fn mixing_two_printouts_fails_even_when_every_row_is_valid() {
    let paper = CV.paper();
    let mut lines = rows(&paper);
    let other = std::fs::read_to_string("tests/fixtures/v1/mlkem768.txt").unwrap();
    lines[15] = rows(&other)[15].clone();
    let mixed = render(&lines[..30]);
    assert!(reject(&["inspect"], mixed.as_bytes()).contains("checksum"));
    reject(&["restore", "-p", &CV.cert()], mixed.as_bytes());
    // The user can identify and omit the foreign row and supply just one parity row.
    CV.restore(omit(&lines[..31], 1 << 15).as_bytes());
}

#[test]
fn known_nibble_conflict_and_miscorrection_need_independent_parity() {
    let paper = CV.paper();
    let lines = rows(&paper);
    for miscorrect in [false, true] {
        let mut edited = lines[..30].to_vec();
        let hex = &mut edited[1].1;
        if miscorrect {
            // g(x) = [1,7,14,8]. Changing just the last three coefficients
            // puts the row one byte from a DIFFERENT valid codeword.
            for (i, mask) in [7, 14, 8].into_iter().enumerate() {
                flip(hex, 16 + i, mask);
            }
        } else {
            flip(hex, 0, 1);
            hex.replace_range(..1, "?");
        }
        let broken = render(&edited);
        let msg = reject(&["inspect"], broken.as_bytes());
        assert!(
            msg.contains(if miscorrect {
                "SHA-256"
            } else {
                "known hex digit"
            }),
            "{msg}"
        );
        reject(&["restore", "-B", "-p", &CV.cert()], broken.as_bytes());
        edited.push(lines.last().unwrap().clone());
        let recovered = render(&edited);
        CV.restore(recovered.as_bytes());
        assert_eq!(
            inspect(&recovered).contains("anti-miscorrection"),
            miscorrect
        );
    }
}

#[test]
fn locally_valid_wrong_header_needs_explicit_omission() {
    // Adding g(x) makes a different valid codeword, not a local repair.
    let change_codeword = |body: &mut String| {
        for (i, mask) in [1, 7, 14, 8].into_iter().enumerate() {
            flip(body, 15 + i, mask);
        }
    };
    let paper = PRIMARY.paper();
    let range = paper.lines().find(|l| l.starts_with("# Keys:")).unwrap();
    let mut lines = rows(&paper);
    change_codeword(&mut lines[0].1); // final digest byte and all three suffix bytes
    let cert = PRIMARY.cert();
    for (lost, reason) in [(0, "checksum mismatch"), (1 << 8, "padding")] {
        let text = omit(&lines[..11], lost);
        for args in [&["inspect"][..], &["restore", "-B", "-p", &cert]] {
            let msg = reject(args, text.as_bytes());
            assert!(msg.contains(reason), "{msg}");
            assert!(
                msg.contains("omit line 01") && msg.contains("# Keys:"),
                "{msg}"
            );
        }
        // Only the user can decide to discard a locally valid header.
        let retry = format!("{range}\n{}", omit(&lines[..11], lost | 1));
        PRIMARY.restore(retry.as_bytes());
    }

    // No parity, no spare equation, or the only supplied parity row is damaged.
    let mut damaged = lines[..10].to_vec();
    damaged[9].1.replace_range(..8, "????????");
    for text in [
        render(&lines[..9]),
        omit(&lines[..10], 1 << 8),
        render(&damaged),
    ] {
        let msg = reject(&["inspect"], text.as_bytes());
        assert!(!msg.contains("omit line"), "{msg}");
    }
    // A header already reconstructed from parity cannot be omitted again.
    change_codeword(&mut lines[1].1);
    let msg = reject(&["inspect"], render(&lines[1..]).as_bytes());
    assert!(
        msg.contains("checksum mismatch") && !msg.contains("omit line"),
        "{msg}"
    );

    let large = include_str!("../fixtures/v1/rsa2k.txt");
    let mut lines = rows(large);
    change_codeword(&mut lines[0].1);
    let msg = reject(&["inspect"], render(&lines).as_bytes());
    assert!(msg.contains("omit line 001"), "{msg}");
}

#[test]
fn conflicting_parity_is_rejected_in_either_order() {
    let paper = CV.paper();
    let mut lines = rows(&paper);
    // Copy P02 over P01 but leave the label. Try both orders, including a lost header.
    lines[30].1 = lines[31].1.clone();
    lines.truncate(32);
    for missing_header in [false, true] {
        for _ in 0..2 {
            lines[30..].reverse();
            let text = render(&lines[usize::from(missing_header)..]);
            let message = reject(&["inspect"], text.as_bytes());
            if !missing_header {
                assert!(message.contains("P01"), "{message}");
            }
            reject(&["restore", "-B", "-p", &CV.cert()], text.as_bytes());
        }
    }
}

#[test]
fn no_parity_reports_the_missing_tail_after_local_repairs() {
    let paper = CV.paper();
    let mut lines = rows(&paper);
    lines.truncate(28);
    flip(&mut lines[1].1, 2, 1);
    lines[2].1.replace_range(..2, "??");
    let msg = reject(&["inspect"], render(&lines).as_bytes());
    for hint in ["line 29: missing", "line 30: missing"] {
        assert!(msg.contains(hint), "{msg}");
    }
    assert!(!msg.contains("3+ corrupted bytes"));
}

#[test]
fn full_gf_block_can_restore_from_high_numbered_parity_alone() {
    let tsk = PRIMARY.restore(PRIMARY.paper().as_bytes());
    let paper = String::from_utf8(ok(&["extract", "--parity", "246"], &tsk)).unwrap();
    let lines = rows(&paper);
    assert_eq!(lines.len(), 255);
    let mut parity = Vec::new();
    for (i, (label, body)) in lines[9..].iter().enumerate() {
        assert_eq!(*label, format!("P{:03}", i + 1));
        parity.extend(super::unhex(body));
    }
    // Calculated independently from the frozen data and the SPEC Cauchy matrix.
    assert_eq!(
        sha256(&parity),
        "75b84f04e48faa9a923b97987e7f4ee647d46c87000853394a87db4560ea654c"
    );
    let range = paper.lines().find(|l| l.starts_with("# Keys:")).unwrap();
    PRIMARY.restore(format!("{range}\n{}", render(&lines[246..])).as_bytes());
    reject(&["extract", "--parity", "247"], &tsk);
}

#[test]
#[ignore = "all 8192 subsets of the frozen primary-only paper"]
fn every_data_and_parity_subset_of_a_real_backup() {
    let paper = PRIMARY.paper();
    let range = paper.lines().find(|l| l.starts_with("# Keys:")).unwrap();
    let lines = rows(&paper);
    assert_eq!(lines.len(), 13);
    for lost in 0u32..1 << 13 {
        let text = format!("{range}\n{}", omit(&lines, lost));
        let out = super::cli(&["restore", "-B", "-p", &PRIMARY.cert()], text.as_bytes());
        if lost.count_ones() <= 4 {
            assert!(
                out.status.success(),
                "lost={lost:013b}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(sha256(&out.stdout), PRIMARY.tsk_sha256, "lost={lost:013b}");
        } else {
            assert_eq!(out.status.code(), Some(1), "lost={lost:013b}");
            assert!(out.stdout.is_empty(), "lost={lost:013b}");
        }
    }
}
