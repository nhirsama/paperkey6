use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use zeroize::Zeroizing;

use paperkey6::armor::{ARMOR_PRIVATE_KEY, decode_maybe_armored, encode_armor};
use paperkey6::error::{Error, Result};
use paperkey6::format::{
    Backup, BackupFormat, Base16Meta, RecoveryReport, decode_auto_with_report,
    decode_base16_to_raw_with_report, format_fpr_grouped, format_parity_index_list,
};
use paperkey6::openpgp::{
    ExtractOptions, extract_from_tsk, inspect_v6_secret_protection, restore_to_tsk,
};

#[derive(Parser, Debug)]
#[command(
    name = "paperkey6",
    version,
    about = "Extract and restore OpenPGP v6 (RFC 9580 / RFC 9980 PQC) secret keys for paper backups"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Extract compact secret key material from an OpenPGP v6 secret key
    Extract {
        /// Input OpenPGP v6 secret key file (ASCII Armor or binary; defaults to stdin)
        input: Option<PathBuf>,

        /// Write output to FILE instead of stdout (refuses existing files; mode 0600 on Unix)
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,

        /// Output format: human-readable base16 (default) or raw binary for piping
        #[arg(short = 'f', long = "format", value_enum, default_value_t = OutputFormatArg::Base16)]
        format: OutputFormatArg,

        /// Extract only the primary secret key (skip all subkeys)
        #[arg(long = "primary-only", conflicts_with = "keys")]
        primary_only: bool,

        /// Extract only keys matching the given hex fingerprint or unambiguous prefix (repeatable)
        #[arg(long = "key", value_name = "FPR")]
        keys: Vec<String>,

        /// Allow extracting unencrypted secret keys (S2K usage 0)
        #[arg(long = "allow-unencrypted")]
        allow_unencrypted: bool,

        /// Append K cross-line Reed-Solomon erasure parity lines (P01..PK) to base16 output
        #[arg(long = "parity", value_name = "LINES", default_value_t = 0)]
        parity: usize,
    },

    /// Reconstruct an OpenPGP v6 secret key by combining a public key and a PK6 backup
    Restore {
        /// Public key certificate file (ASCII Armor or binary)
        #[arg(short = 'p', long = "pubring", value_name = "FILE")]
        pubring: PathBuf,

        /// PK6 secret backup file (base16 or raw; defaults to stdin)
        #[arg(short = 's', long = "secrets", value_name = "FILE")]
        secrets: Option<PathBuf>,

        /// Write restored secret key to FILE instead of stdout (refuses existing files; mode 0600 on Unix)
        #[arg(short = 'o', long = "output", value_name = "FILE")]
        output: Option<PathBuf>,

        /// Secret backup input format
        #[arg(long = "input-format", value_enum, default_value_t = InputFormatArg::Auto)]
        input_format: InputFormatArg,

        /// Output raw binary OpenPGP packets instead of RFC 9580 ASCII Armor
        #[arg(short = 'B', long = "binary")]
        binary: bool,
    },

    /// Verify checksums and display metadata of a PK6 backup without needing the public key
    Inspect {
        /// PK6 backup file (base16 or raw; defaults to stdin)
        input: Option<PathBuf>,

        /// Secret backup input format
        #[arg(long = "input-format", value_enum, default_value_t = InputFormatArg::Auto)]
        input_format: InputFormatArg,
    },
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
enum OutputFormatArg {
    Base16,
    Raw,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
enum InputFormatArg {
    Auto,
    Base16,
    Raw,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Extract {
            input,
            output,
            format,
            primary_only,
            keys,
            allow_unencrypted,
            parity,
        } => {
            if parity > 0 && matches!(format, OutputFormatArg::Raw) {
                return Err(Error::InvalidFormat(
                    "--parity is only supported with --format base16".into(),
                ));
            }
            let input_bytes = read_input(input.as_deref())?;
            let tsk_bytes = Zeroizing::new(decode_maybe_armored(&input_bytes)?);
            let opts = ExtractOptions {
                primary_only,
                key_filters: keys,
                allow_unencrypted,
            };
            let (backup, report) = extract_from_tsk(&tsk_bytes, &opts)?;

            for warning in &report.warnings {
                eprintln!("warning: {warning}");
            }
            if report.has_unencrypted {
                eprintln!(
                    "warning: output contains UNENCRYPTED secret key material; store physically with extreme care"
                );
            }

            match format {
                OutputFormatArg::Base16 => {
                    let meta = Base16Meta {
                        has_unencrypted: report.has_unencrypted,
                        parity_lines: parity,
                    };
                    let text = backup.encode_base16(Some(&meta))?;
                    write_secret_output(output.as_deref(), text.as_bytes())?;
                }
                OutputFormatArg::Raw => {
                    let raw = backup.encode_raw()?;
                    write_secret_output(output.as_deref(), &raw)?;
                }
            }
            Ok(())
        }

        Command::Restore {
            pubring,
            secrets,
            output,
            input_format,
            binary,
        } => {
            let pub_input = fs::read(&pubring)?;
            let pub_bytes = decode_maybe_armored(&pub_input)?;

            let secret_input = read_input(secrets.as_deref())?;
            let (backup, _detected_fmt, recovery) = decode_backup(&secret_input, input_format)?;
            emit_recovery_notes(&recovery);

            let (restored_bin, report) = restore_to_tsk(&pub_bytes, &backup)?;

            if report.has_unencrypted {
                eprintln!(
                    "warning: restored secret key contains UNENCRYPTED secret key material; protect it with a passphrase or store securely"
                );
            }
            for fpr in &report.unmatched_pubring_subkeys {
                eprintln!(
                    "note: public subkey {} was not in backup and remains public-only",
                    format_fpr_grouped(fpr)
                );
            }

            if binary {
                write_secret_output(output.as_deref(), &restored_bin)?;
            } else {
                let armored = Zeroizing::new(encode_armor(ARMOR_PRIVATE_KEY, &restored_bin));
                write_secret_output(output.as_deref(), armored.as_bytes())?;
            }
            Ok(())
        }

        Command::Inspect {
            input,
            input_format,
        } => {
            let data = read_input(input.as_deref())?;
            let (backup, detected_fmt, recovery) = decode_backup(&data, input_format)?;
            let raw = backup.encode_raw()?;

            let fmt_name = match detected_fmt {
                BackupFormat::Base16 => "base16",
                BackupFormat::Raw => "raw",
            };

            println!("Format:      PK6 v1 ({fmt_name})");
            println!("Integrity:   OK (SHA-256 checksum verified)");
            if !recovery.is_clean() {
                println!("Recovery:    {}", format_recovery_summary(&recovery));
            }
            println!(
                "Redundancy:  {}",
                format_redundancy_summary(detected_fmt, &recovery)
            );
            println!("Payload:     {} bytes (raw)", raw.len());
            println!("Primary:     {}", format_fpr_grouped(&backup.primary_fpr));
            if let Some(sec) = &backup.primary_secret {
                let prot = inspect_v6_secret_protection(sec)?;
                println!("  Secret:    {} bytes | {}", sec.len(), prot);
            } else {
                println!("  Secret:    not included (offline primary key)");
            }

            if backup.subkeys.is_empty() {
                println!("Subkeys:     0");
            } else {
                println!("Subkeys:     {}", backup.subkeys.len());
                for (idx, sk) in backup.subkeys.iter().enumerate() {
                    let prot = inspect_v6_secret_protection(&sk.secret)?;
                    println!(
                        "  Subkey {}:  {}",
                        idx + 1,
                        format_fpr_grouped(&sk.fingerprint)
                    );
                    println!("    Secret:  {} bytes | {}", sk.secret.len(), prot);
                }
            }
            Ok(())
        }
    }
}

fn decode_backup(
    input: &[u8],
    format: InputFormatArg,
) -> Result<(Backup, BackupFormat, RecoveryReport)> {
    match format {
        InputFormatArg::Auto => decode_auto_with_report(input),
        InputFormatArg::Raw => Ok((
            Backup::decode_raw(input)?,
            BackupFormat::Raw,
            RecoveryReport::default(),
        )),
        InputFormatArg::Base16 => {
            let text = std::str::from_utf8(input)
                .map_err(|_| Error::InvalidFormat("base16 input is not valid UTF-8".into()))?;
            let (raw, report) = decode_base16_to_raw_with_report(text)?;
            Ok((Backup::decode_raw(&raw)?, BackupFormat::Base16, report))
        }
    }
}

fn format_recovery_summary(report: &RecoveryReport) -> String {
    let mut parts: Vec<String> = Vec::new();
    if !report.byte_corrected_lines.is_empty() {
        parts.push(format!(
            "auto-corrected 1 byte on line(s) {}",
            report.byte_corrected_lines.join(", ")
        ));
    }
    if !report.erasure_recovered_lines.is_empty() {
        let items: Vec<String> = report
            .erasure_recovered_lines
            .iter()
            .map(|(l, c)| format!("{l} ({c} B)"))
            .collect();
        parts.push(format!(
            "recovered '?' erasures on line(s) {}",
            items.join(", ")
        ));
    }
    if !report.parity_recovered_lines.is_empty() {
        let items: Vec<String> = report
            .parity_recovered_lines
            .iter()
            .map(|n| format!("{n:02}"))
            .collect();
        parts.push(format!(
            "reconstructed missing/damaged line(s) {} via RS parity",
            items.join(", ")
        ));
    }
    if report.used_fallback {
        parts.push("anti-miscorrection fallback".into());
    }
    parts.join("; ")
}

fn format_redundancy_summary(format: BackupFormat, report: &RecoveryReport) -> String {
    match format {
        BackupFormat::Raw => "none (raw binary; 64-bit SHA-256 checksum only)".into(),
        BackupFormat::Base16 if !report.has_per_line_rs => {
            "none (pure hex; 64-bit SHA-256 checksum only)".into()
        }
        BackupFormat::Base16 => {
            let usable = report.usable_parity_lines.len();
            let damaged = report.damaged_parity_lines.len();
            let mismatched = report.mismatched_parity_lines.len();
            if usable == 0 && damaged == 0 && mismatched == 0 {
                return "per-line RS(L+3, L) (1B auto / 3B '?' per line); no cross-line parity"
                    .into();
            }

            let mut bad_notes: Vec<String> = Vec::new();
            if damaged > 0 {
                bad_notes.push(format!(
                    "{damaged} damaged: {}",
                    format_parity_index_list(&report.damaged_parity_lines)
                ));
            }
            if mismatched > 0 {
                bad_notes.push(format!(
                    "{mismatched} mismatched: {}",
                    format_parity_index_list(&report.mismatched_parity_lines)
                ));
            }

            if usable == 0 {
                return format!(
                    "per-line RS(L+3, L); 0 usable cross-line parity lines ({})",
                    bad_notes.join("; ")
                );
            }

            let usable_list = format_parity_index_list(&report.usable_parity_lines);
            let used = report.parity_recovered_lines.len();
            let spare = usable.saturating_sub(used);
            let line_word = if usable == 1 { "line" } else { "lines" };
            let bad_suffix = if bad_notes.is_empty() {
                String::new()
            } else {
                format!("; {}", bad_notes.join("; "))
            };

            if used == 0 {
                let kind = if bad_notes.is_empty() {
                    "cross-line parity"
                } else {
                    "usable parity"
                };
                format!(
                    "per-line RS(L+3, L) + {usable} {kind} {line_word} ({usable_list}{bad_suffix}; survives any {usable} lost {line_word})"
                )
            } else {
                format!(
                    "per-line RS(L+3, L) + {usable} usable parity {line_word} ({usable_list}{bad_suffix}; {used} used, {spare} spare remaining)"
                )
            }
        }
    }
}

fn emit_recovery_notes(report: &RecoveryReport) {
    if !report.is_clean() {
        eprintln!(
            "note: Reed-Solomon FEC repaired backup ({})",
            format_recovery_summary(report)
        );
    }
}

fn read_input(path: Option<&Path>) -> Result<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(Vec::new());
    match path {
        Some(p) if p != Path::new("-") => {
            let mut file = fs::File::open(p)?;
            file.read_to_end(&mut buf)?;
        }
        _ => {
            let mut stdin = io::stdin().lock();
            stdin.read_to_end(&mut buf)?;
        }
    }
    Ok(buf)
}

fn write_secret_output(path: Option<&Path>, data: &[u8]) -> Result<()> {
    match path {
        Some(p) if p != Path::new("-") => {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(p)?;
            file.write_all(data)?;
            file.flush()?;
        }
        _ => {
            let mut stdout = io::stdout().lock();
            stdout.write_all(data)?;
            stdout.flush()?;
        }
    }
    Ok(())
}
