//! Greedy pairwise coverage over reference papers. The outcome follows solely from
//! how many data rows were lost vs. how many independent parity rows survived.
use super::{FIXTURES, cli, paper::flip, rows, sha256};
use std::collections::BTreeSet;
use std::fmt::Write;

// Domains in the same order as the destructuring in transcribe(). Parity is a
// nonempty four-bit mask, so every non-contiguous subset is tested as well.
const LEVELS: [usize; 8] = [
    FIXTURES.len(), // reference paper
    15,             // usable parity mask minus one
    3,              // one spare, exactly enough, one short
    5,              // missing row placement
    4,              // kind of data loss
    5,              // locally repairable noise
    3,              // treatment of unusable parity
    4,              // transcription style
];
type Case = [usize; LEVELS.len()];

fn pairs() -> impl Iterator<Item = (usize, usize)> {
    (0..LEVELS.len()).flat_map(|i| (0..i).map(move |j| (i, j)))
}

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: usize) -> usize {
        // SplitMix64, including for seed 0.
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % n as u64) as usize
    }
}

fn transcribe(case: Case) -> (String, bool) {
    let [
        fixture,
        subset,
        budget,
        location,
        loss,
        noise,
        bad_parity,
        style,
    ] = case;
    let paper = FIXTURES[fixture].paper();
    let mut lines = rows(&paper);
    let n = lines.len() - 4;
    // Keep the original labels while changing the order of parity rows.
    lines[n..].reverse();
    let mask = subset + 1;
    let missing = mask.count_ones() as usize + budget - 1;
    let mut lost = Vec::new();
    for i in 0..missing {
        lost.push(match location {
            0 => i,                     // header first
            1 => n - 1 - i,             // short final row first
            2 => (n - missing) / 2 + i, // middle crease
            3 if i % 2 == 0 => i / 2,   // both ends
            3 => n - 1 - i / 2,
            _ => (i + 1) * n / (missing + 1), // scattered
        });
    }

    let mut out = String::new();
    if style == 2 {
        out.push_str("\u{feff}# Date: 2041 | Passphrase hint: 旧版\r\n\r\n");
    }
    // The printed range supplies N even if the header and final row are both lost.
    writeln!(
        out,
        "{}",
        paper.lines().find(|l| l.starts_with("# Keys:")).unwrap()
    )
    .unwrap();
    for (i, (label, mut hex)) in lines.into_iter().enumerate() {
        let len = hex.len() / 2;
        if let Some(j) = lost.iter().position(|&idx| idx == i) {
            match if loss == 3 { j % 3 } else { loss } {
                0 => continue,
                1 => {
                    flip(&mut hex, 0, 0x01);
                    flip(&mut hex, len - 1, 0x80);
                }
                _ => hex.replace_range(..8, "????????"),
            }
        } else if i >= n && mask & (1 << (n + 3 - i)) == 0 {
            match bad_parity {
                0 => continue,
                1 => hex.replace_range(..8, "????????"),
                _ => {
                    flip(&mut hex, 1, 0xff);
                    flip(&mut hex, 3, 0x55);
                }
            }
        } else {
            // Include the parity rows themselves in per-line recovery.
            match noise {
                0 => (),
                1 => flip(&mut hex, i % (len - 3), 0xa5),
                2 => hex.replace_range(..6, "??????"),
                3 => flip(&mut hex, len - 1, 0x5a),
                _ => {
                    hex.replace_range(..1, "?");
                    hex.replace_range(3..4, "?");
                    hex.replace_range(2 * len - 2.., "??");
                }
            }
        }
        match style {
            0 => writeln!(out, "{label}: {hex}"),
            1 => writeln!(
                out,
                "{}:{}\r",
                label.to_ascii_lowercase(),
                hex.to_ascii_lowercase()
            ),
            2 => writeln!(
                out,
                "# note: 01: ABCD\r\n {label}\t: {}\u{200b}{}\u{00a0}{}\r",
                &hex[..1],
                &hex[1..5],
                &hex[5..]
            ),
            _ => writeln!(
                out,
                "{label}: {}\n  {}\n\t{}",
                &hex[..3],
                &hex[3..7],
                &hex[7..]
            ),
        }
        .unwrap();
    }
    (out, budget != 2)
}

fn check(case: Case) -> Result<(), String> {
    let f = FIXTURES[case[0]];
    let (text, recoverable) = transcribe(case);
    let format = if case[7] % 2 == 0 { "auto" } else { "base16" };
    let cert = f.cert();
    for args in [
        &["inspect", "--input-format", format][..],
        &["restore", "-B", "-p", &cert, "--input-format", format],
    ] {
        let out = cli(args, text.as_bytes());
        if !recoverable {
            if out.status.code() != Some(1) || !out.stdout.is_empty() || out.stderr.is_empty() {
                return Err(format!(
                    "{}: expected clean rejection, got {} ({} bytes)",
                    args[0],
                    out.status,
                    out.stdout.len()
                ));
            }
        } else if !out.status.success() {
            return Err(format!(
                "{}: {}",
                args[0],
                String::from_utf8_lossy(&out.stderr)
            ));
        } else if args[0] == "restore" {
            let hash = sha256(&out.stdout);
            if hash != f.tsk_sha256 {
                return Err(format!("digest: {hash} != {}", f.tsk_sha256));
            }
        } else {
            let report = String::from_utf8_lossy(&out.stdout);
            if !report.contains("Integrity:") || !report.contains("OK") {
                return Err(format!("report: {report}"));
            }
        }
    }
    Ok(())
}

fn exercise(case: Case, seed: u64, index: usize) {
    if let Err(error) = check(case) {
        // Keep the same paper and budget. Simplify transcription, damage, then location.
        let mut small = case;
        for axis in (3..LEVELS.len()).rev() {
            if small[axis] == 0 {
                continue;
            }
            let mut trial = small;
            trial[axis] = 0;
            if check(trial).is_err_and(|e| e.split(':').next() == error.split(':').next()) {
                small = trial;
            }
        }
        panic!(
            "seed={seed:#x} case={index} {} {case:?}: {error}\nsimplified: {small:?}\n{}",
            FIXTURES[case[0]].name,
            transcribe(small).0
        );
    }
}

#[test]
fn mixed_paper_damage_covers_every_pair() {
    let seed = std::env::var("PAPERKEY6_TEST_SEED").map_or(0x504b_3601_ae66_ef50, |s| {
        match s
            .trim()
            .strip_prefix("0x")
            .or_else(|| s.trim().strip_prefix("0X"))
        {
            Some(hex) => u64::from_str_radix(hex, 16).unwrap(),
            None => s.trim().parse().unwrap(),
        }
    });
    let mut rng = Rng(seed);
    let mut unseen = BTreeSet::new();
    for (i, j) in pairs() {
        for a in 0..LEVELS[i] {
            for b in 0..LEVELS[j] {
                unseen.insert((i, j, a, b));
            }
        }
    }
    let total = unseen.len();
    let mut count = 0;
    while !unseen.is_empty() {
        // Anchor every candidate in an uncovered pair. Progress is guaranteed for any seed.
        let best = (0..48)
            .map(|_| {
                let mut candidate = LEVELS.map(|n| rng.below(n));
                let &(i, j, a, b) = unseen.iter().nth(rng.below(unseen.len())).unwrap();
                candidate[i] = a;
                candidate[j] = b;
                candidate
            })
            .max_by_key(|c| {
                pairs()
                    .filter(|&(i, j)| unseen.contains(&(i, j, c[i], c[j])))
                    .count()
            })
            .unwrap();
        exercise(best, seed, count);
        for (i, j) in pairs() {
            unseen.remove(&(i, j, best[i], best[j]));
        }
        count += 1;
    }
    eprintln!("[frozen_v1] seed={seed:#x} scenarios={count} covered_pairs={total}");
}
