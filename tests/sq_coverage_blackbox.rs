mod common;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use common::{TempDir, run_paperkey6, run_sq, sq_available};
use paperkey6::armor::{
    ARMOR_PRIVATE_KEY, ARMOR_PUBLIC_KEY, base64_encode, decode_maybe_armored, encode_armor,
};
use paperkey6::format::{decode_auto, format_fpr_compact, format_fpr_grouped};
use paperkey6::openpgp::{
    TAG_PUBLIC_KEY, TAG_PUBLIC_SUBKEY, TAG_SECRET_KEY, TAG_SECRET_SUBKEY, encode_new_format_packet,
    inspect_v6_secret_protection, parse_packets, split_v6_key_body, v6_fingerprint,
};
use paperkey6::rs::rs3_parity;

const DEFAULT_SEED: u64 = 0x51C0_DE60_2026_1212;
const DEFAULT_CASES: usize = 36;
const DEEP_CASES: usize = 160;
const CANDIDATE_POOL: usize = 48;

// ---------------------------------------------------------------------------
// Deterministic SplitMix64 PRNG (zero external dependencies)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Rng {
    state: u64,
}

impl Rng {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        assert!(upper > 0);
        (self.next_u64() as usize) % upper
    }

    fn gen_bool(&mut self, num: usize, den: usize) -> bool {
        self.gen_range(den) < num
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.gen_range(items.len())]
    }
}

// ---------------------------------------------------------------------------
// Unified Black-Box Test Scenario Model
// ---------------------------------------------------------------------------

/// All signing algorithms supported by `sq --profile rfc9580`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SignAlg {
    Ed25519,
    Ed448,
    NistP256,
    NistP384,
    NistP521,
    BrainpoolP256,
    BrainpoolP384,
    BrainpoolP512,
    Mldsa65Ed25519,
    Mldsa87Ed448,
    Rsa2k,
    Rsa3k,
    Rsa4k,
    Slhdsa128s,
    Slhdsa128f,
    Slhdsa256s,
}

impl SignAlg {
    const ALL: &'static [Self] = &[
        Self::Ed25519,
        Self::Ed448,
        Self::NistP256,
        Self::NistP384,
        Self::NistP521,
        Self::BrainpoolP256,
        Self::BrainpoolP384,
        Self::BrainpoolP512,
        Self::Mldsa65Ed25519,
        Self::Mldsa87Ed448,
        Self::Rsa2k,
        Self::Rsa3k,
        Self::Rsa4k,
        Self::Slhdsa128s,
        Self::Slhdsa128f,
        Self::Slhdsa256s,
    ];

    fn as_sq_arg(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::Ed448 => "ed448",
            Self::NistP256 => "nistp256",
            Self::NistP384 => "nistp384",
            Self::NistP521 => "nistp521",
            Self::BrainpoolP256 => "brainpoolp256",
            Self::BrainpoolP384 => "brainpoolp384",
            Self::BrainpoolP512 => "brainpoolp512",
            Self::Mldsa65Ed25519 => "mldsa65-ed25519",
            Self::Mldsa87Ed448 => "mldsa87-ed448",
            Self::Rsa2k => "rsa2k",
            Self::Rsa3k => "rsa3k",
            Self::Rsa4k => "rsa4k",
            Self::Slhdsa128s => "slhdsa128s",
            Self::Slhdsa128f => "slhdsa128f",
            Self::Slhdsa256s => "slhdsa256s",
        }
    }

    fn is_heavy(self) -> bool {
        matches!(
            self,
            Self::Rsa3k | Self::Rsa4k | Self::Slhdsa128s | Self::Slhdsa128f | Self::Slhdsa256s
        )
    }
}

/// All encryption algorithms supported by `sq --profile rfc9580`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum EncAlg {
    X25519,
    X448,
    NistP256,
    NistP384,
    NistP521,
    BrainpoolP256,
    BrainpoolP384,
    BrainpoolP512,
    Mlkem768X25519,
    Mlkem1024X448,
    Rsa2k,
    Rsa3k,
    Rsa4k,
}

impl EncAlg {
    const ALL: &'static [Self] = &[
        Self::X25519,
        Self::X448,
        Self::NistP256,
        Self::NistP384,
        Self::NistP521,
        Self::BrainpoolP256,
        Self::BrainpoolP384,
        Self::BrainpoolP512,
        Self::Mlkem768X25519,
        Self::Mlkem1024X448,
        Self::Rsa2k,
        Self::Rsa3k,
        Self::Rsa4k,
    ];

    fn as_sq_arg(self) -> &'static str {
        match self {
            Self::X25519 => "x25519",
            Self::X448 => "x448",
            Self::NistP256 => "nistp256",
            Self::NistP384 => "nistp384",
            Self::NistP521 => "nistp521",
            Self::BrainpoolP256 => "brainpoolp256",
            Self::BrainpoolP384 => "brainpoolp384",
            Self::BrainpoolP512 => "brainpoolp512",
            Self::Mlkem768X25519 => "mlkem768-x25519",
            Self::Mlkem1024X448 => "mlkem1024-x448",
            Self::Rsa2k => "rsa2k",
            Self::Rsa3k => "rsa3k",
            Self::Rsa4k => "rsa4k",
        }
    }

    fn is_heavy(self) -> bool {
        matches!(self, Self::Rsa3k | Self::Rsa4k)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum UidMode {
    NoUserIds,
    SingleEmail,
    NameAndEmail,
    NonCanonical,
}

impl UidMode {
    const ALL: &'static [Self] = &[
        Self::NoUserIds,
        Self::SingleEmail,
        Self::NameAndEmail,
        Self::NonCanonical,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SubkeyLayout {
    CertifyOnly,
    SignOnly,
    AuthOnly,
    EncryptTransportOnly,
    EncryptStorageOnly,
    FullUniversal,
}

impl SubkeyLayout {
    const ALL: &'static [Self] = &[
        Self::CertifyOnly,
        Self::SignOnly,
        Self::AuthOnly,
        Self::EncryptTransportOnly,
        Self::EncryptStorageOnly,
        Self::FullUniversal,
    ];

    fn uses_encryption_alg(self) -> bool {
        matches!(
            self,
            Self::EncryptTransportOnly | Self::EncryptStorageOnly | Self::FullUniversal
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum KeyProt {
    Pw1,
    Pw2,
    Unencrypted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ExpirationMode {
    Never,
    ThreeYears,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SubkeySuite {
    Cv25519,
    Cv448,
    Rsa2k,
    Mldsa65Ed25519,
    Mldsa87Ed448,
}

impl SubkeySuite {
    const ALL: &'static [Self] = &[
        Self::Cv25519,
        Self::Cv448,
        Self::Rsa2k,
        Self::Mldsa65Ed25519,
        Self::Mldsa87Ed448,
    ];

    fn as_sq_arg(self) -> &'static str {
        match self {
            Self::Cv25519 => "cv25519",
            Self::Cv448 => "cv448",
            Self::Rsa2k => "rsa2k",
            Self::Mldsa65Ed25519 => "mldsa65-ed25519",
            Self::Mldsa87Ed448 => "mldsa87-ed448",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SubkeyCap {
    Sign,
    Auth,
    EncryptTransport,
    EncryptStorage,
    EncryptUniversal,
}

impl SubkeyCap {
    const ALL: &'static [Self] = &[
        Self::Sign,
        Self::Auth,
        Self::EncryptTransport,
        Self::EncryptStorage,
        Self::EncryptUniversal,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum CertOwnership {
    OwnKey,
    SharedKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum CertOp {
    AddSubkey {
        suite: SubkeySuite,
        cap: SubkeyCap,
        prot: KeyProt,
    },
    AddUserId {
        non_canonical: bool,
    },
    RevokeOneUserId,
    ExpireCert,
    ExpireOneSubkey,
    RevokeOneSubkey,
    RevokePrimaryCert,
    ChangeSubkeyPassword {
        to: KeyProt,
    },
    ChangeAllPassword {
        to: KeyProt,
    },
    StripPrimarySecret,
    StripOneSubkeySecret,
    BindForeignSubkey {
        prot: KeyProt,
    },
    BindForeignPrimaryAsSubkey {
        prot: KeyProt,
    },
    AddThirdPartyVouchAndApprove {
        v4_certifier: bool,
    },
    InjectIgnorablePackets,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum OpKind {
    AddSubkey,
    AddUserId,
    RevokeOneUserId,
    ExpireCert,
    ExpireOneSubkey,
    RevokeOneSubkey,
    RevokePrimaryCert,
    ChangeSubkeyPassword,
    ChangeAllPassword,
    StripPrimarySecret,
    StripOneSubkeySecret,
    BindForeignSubkey,
    BindForeignPrimaryAsSubkey,
    AddThirdPartyVouchAndApprove,
    InjectIgnorablePackets,
}

impl OpKind {
    const ALL: &'static [Self] = &[
        Self::AddSubkey,
        Self::AddUserId,
        Self::RevokeOneUserId,
        Self::ExpireCert,
        Self::ExpireOneSubkey,
        Self::RevokeOneSubkey,
        Self::RevokePrimaryCert,
        Self::ChangeSubkeyPassword,
        Self::ChangeAllPassword,
        Self::StripPrimarySecret,
        Self::StripOneSubkeySecret,
        Self::BindForeignSubkey,
        Self::BindForeignPrimaryAsSubkey,
        Self::AddThirdPartyVouchAndApprove,
        Self::InjectIgnorablePackets,
    ];
}

impl CertOp {
    fn kind(self) -> OpKind {
        match self {
            Self::AddSubkey { .. } => OpKind::AddSubkey,
            Self::AddUserId { .. } => OpKind::AddUserId,
            Self::RevokeOneUserId => OpKind::RevokeOneUserId,
            Self::ExpireCert => OpKind::ExpireCert,
            Self::ExpireOneSubkey => OpKind::ExpireOneSubkey,
            Self::RevokeOneSubkey => OpKind::RevokeOneSubkey,
            Self::RevokePrimaryCert => OpKind::RevokePrimaryCert,
            Self::ChangeSubkeyPassword { .. } => OpKind::ChangeSubkeyPassword,
            Self::ChangeAllPassword { .. } => OpKind::ChangeAllPassword,
            Self::StripPrimarySecret => OpKind::StripPrimarySecret,
            Self::StripOneSubkeySecret => OpKind::StripOneSubkeySecret,
            Self::BindForeignSubkey { .. } => OpKind::BindForeignSubkey,
            Self::BindForeignPrimaryAsSubkey { .. } => OpKind::BindForeignPrimaryAsSubkey,
            Self::AddThirdPartyVouchAndApprove { .. } => OpKind::AddThirdPartyVouchAndApprove,
            Self::InjectIgnorablePackets => OpKind::InjectIgnorablePackets,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum InputWireEncoding {
    Armored,
    ArmoredCustomNoCrc,
    Binary,
}

impl InputWireEncoding {
    const ALL: &'static [Self] = &[Self::Armored, Self::ArmoredCustomNoCrc, Self::Binary];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum OutputWireEncoding {
    Armored,
    Binary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ExtractSelection {
    All,
    PrimaryOnly,
    SingleSubkey,
    MixedSubset,
}

impl ExtractSelection {
    const ALL: &'static [Self] = &[
        Self::All,
        Self::PrimaryOnly,
        Self::SingleSubkey,
        Self::MixedSubset,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum BackupTransport {
    Base16Canonical,
    Base16Mode1MessyWrapped,
    Base16Mode2Unnumbered,
    Base16Mode3PureHex,
    Base16WithParityDamaged,
    Raw,
}

impl BackupTransport {
    const ALL: &'static [Self] = &[
        Self::Base16Canonical,
        Self::Base16Mode1MessyWrapped,
        Self::Base16Mode2Unnumbered,
        Self::Base16Mode3PureHex,
        Self::Base16WithParityDamaged,
        Self::Raw,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum PubringEvolve {
    None,
    AddLaterUserId,
    AddLaterSubkey,
    ExtendExpiration,
}

impl PubringEvolve {
    const ALL: &'static [Self] = &[
        Self::None,
        Self::AddLaterUserId,
        Self::AddLaterSubkey,
        Self::ExtendExpiration,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum InputFormatMode {
    Auto,
    Explicit,
}

#[derive(Debug, Clone)]
struct InitSpec {
    sign_alg: SignAlg,
    enc_alg: EncAlg,
    ownership: CertOwnership,
    uid_mode: UidMode,
    subkey_layout: SubkeyLayout,
    expiration: ExpirationMode,
    prot: KeyProt,
}

#[derive(Debug, Clone)]
struct Scenario {
    init: InitSpec,
    pre_ops: Vec<CertOp>,
    tsk_encoding: InputWireEncoding,
    extract_via_stdin: bool,
    selection: ExtractSelection,
    backup_transport: BackupTransport,
    pubring_evolve: PubringEvolve,
    pubring_encoding: InputWireEncoding,
    input_format_mode: InputFormatMode,
    restore_out_encoding: OutputWireEncoding,
    restore_via_stdin: bool,
}

// ---------------------------------------------------------------------------
// Coverage Feature Space (drives unified greedy search)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Feature {
    SignAlg(SignAlg),
    EncAlg(EncAlg),
    Ownership(CertOwnership),
    UidMode(UidMode),
    SubkeyLayout(SubkeyLayout),
    Expiration(ExpirationMode),
    InitProt(KeyProt),
    SubkeySuite(SubkeySuite),
    SubkeyCap(SubkeyCap),
    Op(OpKind),
    V4ThirdPartyVouch,
    V6ThirdPartyVouch,
    ExtractSelection(ExtractSelection),
    BackupTransport(BackupTransport),
    PubringEvolve(PubringEvolve),
    TskEncoding(InputWireEncoding),
    PubringEncoding(InputWireEncoding),
    RestoreOutEncoding(OutputWireEncoding),
    InputFormatMode(InputFormatMode),
    // Key pairwise interactions
    PairProtSelection(KeyProt, ExtractSelection),
    PairSelectionTransport(ExtractSelection, BackupTransport),
    PairSelectionEvolve(ExtractSelection, PubringEvolve),
    PairWireEncodings(InputWireEncoding, OutputWireEncoding),
    PairTransportInputFmt(BackupTransport, InputFormatMode),
    PairOpSelection(OpKind, ExtractSelection),
    // Dynamically discovered runtime structural traits from actual `sq` output
    RuntimeMixedEncryption,
    RuntimeOfflinePrimary,
    RuntimePartialSubkeyTsk,
    RuntimeBoundForeignKey,
    RuntimeThirdPartyApproval,
    RuntimePacketSkeleton(Vec<u16>),
}

impl Scenario {
    fn static_features(&self) -> Vec<Feature> {
        let mut f = vec![
            Feature::SignAlg(self.init.sign_alg),
            Feature::Ownership(self.init.ownership),
            Feature::UidMode(self.init.uid_mode),
            Feature::SubkeyLayout(self.init.subkey_layout),
            Feature::Expiration(self.init.expiration),
            Feature::InitProt(self.init.prot),
            Feature::ExtractSelection(self.selection),
            Feature::BackupTransport(self.backup_transport),
            Feature::PubringEvolve(self.pubring_evolve),
            Feature::TskEncoding(self.tsk_encoding),
            Feature::PubringEncoding(self.pubring_encoding),
            Feature::RestoreOutEncoding(self.restore_out_encoding),
            Feature::InputFormatMode(self.input_format_mode),
            Feature::PairProtSelection(self.init.prot, self.selection),
            Feature::PairSelectionTransport(self.selection, self.backup_transport),
            Feature::PairSelectionEvolve(self.selection, self.pubring_evolve),
            Feature::PairWireEncodings(self.tsk_encoding, self.restore_out_encoding),
            Feature::PairTransportInputFmt(self.backup_transport, self.input_format_mode),
        ];
        if self.init.subkey_layout.uses_encryption_alg() {
            f.push(Feature::EncAlg(self.init.enc_alg));
        }
        for op in &self.pre_ops {
            let k = op.kind();
            f.push(Feature::Op(k));
            f.push(Feature::PairOpSelection(k, self.selection));
            match *op {
                CertOp::AddSubkey { suite, cap, .. } => {
                    f.push(Feature::SubkeySuite(suite));
                    f.push(Feature::SubkeyCap(cap));
                }
                CertOp::AddThirdPartyVouchAndApprove { v4_certifier } => {
                    if v4_certifier {
                        f.push(Feature::V4ThirdPartyVouch);
                    } else {
                        f.push(Feature::V6ThirdPartyVouch);
                    }
                }
                _ => {}
            }
        }
        f
    }

    fn random_candidate(rng: &mut Rng, iteration: usize) -> Self {
        let sign_alg = *rng.pick(SignAlg::ALL);
        let enc_alg = *rng.pick(EncAlg::ALL);
        let ownership = if rng.gen_bool(3, 4) {
            CertOwnership::OwnKey
        } else {
            CertOwnership::SharedKey
        };
        let uid_mode = *rng.pick(UidMode::ALL);
        let subkey_layout = *rng.pick(SubkeyLayout::ALL);
        let expiration = if rng.gen_bool(1, 2) {
            ExpirationMode::Never
        } else {
            ExpirationMode::ThreeYears
        };
        let prot = if rng.gen_bool(2, 3) {
            KeyProt::Pw1
        } else {
            KeyProt::Unencrypted
        };

        // Adaptive chain length: shorter early on, deeper later to explore rich topologies.
        let max_ops = if iteration < 16 { 2 } else { 4 };
        let op_count = if sign_alg.is_heavy() || enc_alg.is_heavy() {
            rng.gen_range(2) // keep heavy PQC/RSA4k scenarios brisk
        } else {
            rng.gen_range(max_ops + 1)
        };

        let mut pre_ops = Vec::with_capacity(op_count);
        for _ in 0..op_count {
            let op = match rng.gen_range(15) {
                0 => CertOp::AddSubkey {
                    suite: *rng.pick(SubkeySuite::ALL),
                    cap: *rng.pick(SubkeyCap::ALL),
                    prot: *rng.pick(&[KeyProt::Pw1, KeyProt::Pw2, KeyProt::Unencrypted]),
                },
                1 => CertOp::AddUserId {
                    non_canonical: rng.gen_bool(1, 3),
                },
                2 => CertOp::RevokeOneUserId,
                3 => CertOp::ExpireCert,
                4 => CertOp::ExpireOneSubkey,
                5 => CertOp::RevokeOneSubkey,
                6 => CertOp::RevokePrimaryCert,
                7 => CertOp::ChangeSubkeyPassword {
                    to: *rng.pick(&[KeyProt::Pw1, KeyProt::Pw2, KeyProt::Unencrypted]),
                },
                8 => CertOp::ChangeAllPassword {
                    to: *rng.pick(&[KeyProt::Pw1, KeyProt::Pw2, KeyProt::Unencrypted]),
                },
                9 => CertOp::StripPrimarySecret,
                10 => CertOp::StripOneSubkeySecret,
                11 => CertOp::BindForeignSubkey {
                    prot: *rng.pick(&[KeyProt::Pw2, KeyProt::Unencrypted]),
                },
                12 => CertOp::BindForeignPrimaryAsSubkey {
                    prot: *rng.pick(&[KeyProt::Pw2, KeyProt::Unencrypted]),
                },
                13 => CertOp::AddThirdPartyVouchAndApprove {
                    v4_certifier: rng.gen_bool(1, 2),
                },
                _ => CertOp::InjectIgnorablePackets,
            };
            pre_ops.push(op);
        }

        let tsk_encoding = *rng.pick(InputWireEncoding::ALL);
        let pubring_encoding = *rng.pick(InputWireEncoding::ALL);
        let restore_out_encoding = if rng.gen_bool(1, 2) {
            OutputWireEncoding::Armored
        } else {
            OutputWireEncoding::Binary
        };
        let selection = *rng.pick(ExtractSelection::ALL);
        let backup_transport = *rng.pick(BackupTransport::ALL);
        let pubring_evolve = *rng.pick(PubringEvolve::ALL);
        let input_format_mode = if rng.gen_bool(1, 2) {
            InputFormatMode::Auto
        } else {
            InputFormatMode::Explicit
        };

        Self {
            init: InitSpec {
                sign_alg,
                enc_alg,
                ownership,
                uid_mode,
                subkey_layout,
                expiration,
                prot,
            },
            pre_ops,
            tsk_encoding,
            extract_via_stdin: rng.gen_bool(1, 2),
            selection,
            backup_transport,
            pubring_evolve,
            pubring_encoding,
            input_format_mode,
            restore_out_encoding,
            restore_via_stdin: rng.gen_bool(1, 2),
        }
    }

    fn score(&self, covered: &HashSet<Feature>) -> i64 {
        let mut unseen_single = 0i64;
        let mut unseen_pair = 0i64;
        let mut dedup = HashSet::new();
        for feat in self.static_features() {
            if !dedup.insert(feat.clone()) {
                continue;
            }
            if !covered.contains(&feat) {
                match feat {
                    Feature::PairProtSelection(_, _)
                    | Feature::PairSelectionTransport(_, _)
                    | Feature::PairSelectionEvolve(_, _)
                    | Feature::PairWireEncodings(_, _)
                    | Feature::PairTransportInputFmt(_, _)
                    | Feature::PairOpSelection(_, _) => unseen_pair += 1,
                    _ => unseen_single += 1,
                }
            }
        }

        // Strongly prioritize unseen single features (especially algorithms & ops),
        // then pairwise interactions, while penalizing already-covered heavy algorithms.
        let mut score = unseen_single * 12 + unseen_pair * 5;
        if self.init.sign_alg.is_heavy() && covered.contains(&Feature::SignAlg(self.init.sign_alg))
        {
            score -= 25;
        }
        if self.init.subkey_layout.uses_encryption_alg()
            && self.init.enc_alg.is_heavy()
            && covered.contains(&Feature::EncAlg(self.init.enc_alg))
        {
            score -= 20;
        }
        score
    }
}

// ---------------------------------------------------------------------------
// Live Certificate Inspection & Tracking
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct KeySnapshot {
    primary_fpr: String,
    primary_has_secret: bool,
    primary_unencrypted: bool,
    subkeys: Vec<SubkeySnapshot>,
    skeleton: Vec<u16>,
}

#[derive(Debug, Clone)]
struct SubkeySnapshot {
    fpr: String,
    has_secret: bool,
    unencrypted: bool,
}

fn inspect_openpgp_bytes(data: &[u8]) -> Result<KeySnapshot, String> {
    let bin = decode_maybe_armored(data).map_err(|e| format!("decode_maybe_armored: {e}"))?;
    let packets = parse_packets(&bin).map_err(|e| format!("parse_packets: {e}"))?;

    let mut primary_fpr = None;
    let mut primary_has_secret = false;
    let mut primary_unencrypted = false;
    let mut subkeys = Vec::new();
    let mut skeleton = Vec::with_capacity(packets.len());

    for pkt in &packets {
        match pkt.tag {
            TAG_SECRET_KEY => {
                let (pub_body, sec_tail) =
                    split_v6_key_body(pkt.tag, pkt.body).map_err(|e| e.to_string())?;
                let fpr = format_fpr_compact(&v6_fingerprint(pub_body).map_err(|e| e.to_string())?);
                let prot = inspect_v6_secret_protection(sec_tail).map_err(|e| e.to_string())?;
                primary_fpr = Some(fpr);
                primary_has_secret = !prot.is_gnu_dummy();
                primary_unencrypted = prot.is_unencrypted();
                skeleton.push(((pkt.tag as u16) << 8) | (sec_tail[0] as u16));
            }
            TAG_PUBLIC_KEY => {
                let (pub_body, _) =
                    split_v6_key_body(pkt.tag, pkt.body).map_err(|e| e.to_string())?;
                let fpr = format_fpr_compact(&v6_fingerprint(pub_body).map_err(|e| e.to_string())?);
                primary_fpr = Some(fpr);
                primary_has_secret = false;
                primary_unencrypted = false;
                skeleton.push((pkt.tag as u16) << 8);
            }
            TAG_SECRET_SUBKEY => {
                let (pub_body, sec_tail) =
                    split_v6_key_body(pkt.tag, pkt.body).map_err(|e| e.to_string())?;
                let fpr = format_fpr_compact(&v6_fingerprint(pub_body).map_err(|e| e.to_string())?);
                let prot = inspect_v6_secret_protection(sec_tail).map_err(|e| e.to_string())?;
                subkeys.push(SubkeySnapshot {
                    fpr,
                    has_secret: !prot.is_gnu_dummy(),
                    unencrypted: prot.is_unencrypted(),
                });
                skeleton.push(((pkt.tag as u16) << 8) | (sec_tail[0] as u16));
            }
            TAG_PUBLIC_SUBKEY => {
                let (pub_body, _) =
                    split_v6_key_body(pkt.tag, pkt.body).map_err(|e| e.to_string())?;
                let fpr = format_fpr_compact(&v6_fingerprint(pub_body).map_err(|e| e.to_string())?);
                subkeys.push(SubkeySnapshot {
                    fpr,
                    has_secret: false,
                    unencrypted: false,
                });
                skeleton.push((pkt.tag as u16) << 8);
            }
            2 => {
                let subtype = if pkt.body.len() >= 2 { pkt.body[1] } else { 0 };
                skeleton.push(((pkt.tag as u16) << 8) | (subtype as u16));
            }
            other => {
                skeleton.push((other as u16) << 8);
            }
        }
    }

    Ok(KeySnapshot {
        primary_fpr: primary_fpr.ok_or_else(|| "no primary key found".to_string())?,
        primary_has_secret,
        primary_unencrypted,
        subkeys,
        skeleton,
    })
}

/// Capabilities parsed from `sq inspect` for each subkey fingerprint.
#[derive(Debug, Default, Clone)]
struct SqCertInfo {
    primary_revoked: bool,
    subkey_caps: BTreeMap<String, SubkeyInfo>,
}

#[derive(Debug, Default, Clone)]
struct SubkeyInfo {
    can_sign: bool,
    can_encrypt: bool,
    revoked: bool,
    has_secret: bool,
}

fn sq_inspect_info(path: &Path, time_iso: &str) -> Result<SqCertInfo, String> {
    let out = Command::new("sq")
        .args([
            "--home",
            "none",
            "--batch",
            "--time",
            time_iso,
            "inspect",
            path.to_str().unwrap(),
        ])
        .output()
        .map_err(|e| format!("exec sq inspect: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "sq inspect failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut info = SqCertInfo::default();
    let mut cur_sub: Option<String> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("Subkey:") {
            let fpr = rest.trim().to_ascii_uppercase();
            info.subkey_caps.entry(fpr.clone()).or_default();
            cur_sub = Some(fpr);
        } else if line.starts_with("UserID:") {
            cur_sub = None;
        } else if let Some(ref fpr) = cur_sub {
            let entry = info.subkey_caps.get_mut(fpr).unwrap();
            if line.starts_with("Key flags:") {
                if line.contains("signing") {
                    entry.can_sign = true;
                }
                if line.contains("encryption") {
                    entry.can_encrypt = true;
                }
            } else if line.starts_with("Secret key:") {
                entry.has_secret = true;
            } else if line.starts_with("Revocation:") || line.contains("Revoked") {
                entry.revoked = true;
            }
        } else if line.starts_with("Revocation:") || line.contains("Revoked") {
            info.primary_revoked = true;
        }
    }
    Ok(info)
}

fn iso_day(day_offset: u32) -> String {
    // 2026-01-01 + day_offset days (day_offset stays well under 300).
    let days_in_month = [31u32, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let mut rem = day_offset;
    let mut month = 1u32;
    for &dim in &days_in_month {
        if rem < dim {
            break;
        }
        rem -= dim;
        month += 1;
    }
    let day = rem + 1;
    format!("2026-{month:02}-{day:02}T00:00:00Z")
}

fn run_sq_checked(args: &[String]) -> Result<std::process::Output, String> {
    let out = Command::new("sq")
        .args(args)
        .output()
        .map_err(|e| format!("failed to spawn sq: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "sq {:?} failed:\nstdout: {}\nstderr: {}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(out)
}

fn dearmor_via_sq(src: &Path, dst: &Path) -> Result<(), String> {
    let args = vec![
        "--home".into(),
        "none".into(),
        "--batch".into(),
        "packet".into(),
        "dearmor".into(),
        src.to_str().unwrap().into(),
        "--output".into(),
        dst.to_str().unwrap().into(),
    ];
    run_sq_checked(&args)?;
    Ok(())
}

fn mess_up_base16_mode1(canonical: &str, seed: u64) -> String {
    let mut rng = Rng::new(seed ^ 0xBEEF_CAFE);
    let mut out = String::from("\u{FEFF}# messy Mode 1 OCR/copy-paste wrapper\r\n\n");
    for line in canonical.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            out.push_str(line);
            out.push_str("\r\n");
            continue;
        }
        if let Some((seq_s, rest)) = trimmed.split_once(':') {
            let hex: String = rest
                .chars()
                .filter(|c| !c.is_whitespace())
                .map(|c| {
                    if rng.gen_bool(1, 2) {
                        c.to_ascii_lowercase()
                    } else {
                        c.to_ascii_uppercase()
                    }
                })
                .collect();
            if hex.len() >= 12 && rng.gen_bool(1, 2) {
                let split = 4 + rng.gen_range(hex.len() - 8);
                out.push_str(&format!("  {} : {}\r\n", seq_s.trim(), &hex[..split]));
                out.push_str(&format!("\t\u{00A0}{}\n", &hex[split..]));
            } else {
                out.push_str(&format!("{}: {}\n", seq_s.trim(), hex));
            }
        }
    }
    out
}

fn encode_messy_base16_mode2(raw: &[u8], seed: u64) -> String {
    let mut rng = Rng::new(seed ^ 0x2222_CAFE);
    let mut out = String::from("\u{FEFF}# messy Mode 2 unnumbered + per-line RS(L+3, L)\r\n");
    let mut pos = 0usize;
    let mut line_idx = 0usize;
    while pos < raw.len() {
        let width = (1 + rng.gen_range(24)).min(raw.len() - pos);
        let chunk = &raw[pos..pos + width];
        pos += width;
        let mut hex: String = chunk.iter().map(|b| format!("{b:02X}")).collect();
        let [p0, p1, p2] = rs3_parity(chunk);
        hex.push_str(&format!("{p0:02X}{p1:02X}{p2:02X}"));
        // Inject a 1-byte typo on line 1 (healed per-line!) when >= 2 lines exist.
        if line_idx == 1 && hex.len() >= 8 {
            let repl = if hex.starts_with('0') { "1" } else { "0" };
            hex.replace_range(0..1, repl);
        }
        let mixed: String = hex
            .chars()
            .map(|c| {
                if rng.gen_bool(1, 2) {
                    c.to_ascii_lowercase()
                } else {
                    c.to_ascii_uppercase()
                }
            })
            .collect();
        out.push_str(&format!("  \u{00A0}{mixed}\r\n"));
        if rng.gen_bool(1, 4) {
            out.push_str("# interleaved comment\n");
        }
        line_idx += 1;
    }
    out
}

/// Simulate physical paper damage on a `--parity 4` Base16 backup:
/// - Delete line 01 (Header) and the final data line completely
/// - Corrupt a middle data line with a 2-byte error (uncorrectable per-line -> recovered by RS parity)
/// - Inject a 1-byte typo and `??` erasures on surviving lines (healed per-line!)
fn damage_parity_base16(canonical_with_parity: &str) -> String {
    let data_seqs: Vec<usize> = canonical_with_parity
        .lines()
        .filter_map(|l| {
            let t = l.trim();
            if t.is_empty() || t.starts_with('#') || t.starts_with('P') {
                return None;
            }
            t.split_once(':')?.0.trim().parse::<usize>().ok()
        })
        .collect();
    let last_seq = *data_seqs.last().unwrap_or(&4);
    let mid_seq = (last_seq / 2).max(2);

    let mut out = String::new();
    for line in canonical_with_parity.lines() {
        let t = line.trim();
        if let Some((lbl, rest)) = t.split_once(':') {
            let lbl_t = lbl.trim();
            if let Ok(seq) = lbl_t.parse::<usize>() {
                if seq == 1 || seq == last_seq {
                    // Completely burned off the page!
                    continue;
                }
                if seq == mid_seq {
                    // Severely mangled (2+ byte error -> must be reconstructed by P01..P04).
                    out.push_str(&format!(
                        "{lbl_t}: DEAD BEEF DEAD BEEF DEAD BEEF DEAD BEEF  000000\n"
                    ));
                    continue;
                }
                if seq == 2 && rest.len() >= 10 {
                    // Mark 2 bytes unreadable (`????`) on line 02 -> healed per-line!
                    let mut s = line.to_string();
                    let colon = s.find(':').unwrap();
                    let start = colon + 2;
                    if start + 4 <= s.len() {
                        s.replace_range(start..start + 4, "????");
                    }
                    out.push_str(&s);
                    out.push('\n');
                    continue;
                }
                if seq == 3 && rest.len() >= 6 {
                    // 1-byte typo on line 03 -> auto-corrected per-line!
                    let mut s = line.to_string();
                    let colon = s.find(':').unwrap();
                    let idx = colon + 2;
                    if idx < s.len() {
                        let repl = if &s[idx..idx + 1] == "0" { "1" } else { "0" };
                        s.replace_range(idx..idx + 1, repl);
                    }
                    out.push_str(&s);
                    out.push('\n');
                    continue;
                }
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn encode_messy_base16_mode3(raw: &[u8], seed: u64) -> String {
    let mut rng = Rng::new(seed ^ 0x3333_CAFE);
    let full_hex: String = raw.iter().map(|b| format!("{b:02X}")).collect();
    let mut out = String::from("# messy Mode 3 pure hex arbitrary wraps\n");
    let mut pos = 0usize;
    while pos < full_hex.len() {
        let width = (1 + rng.gen_range(37)).min(full_hex.len() - pos);
        let slice = &full_hex[pos..pos + width];
        pos += width;
        let mixed: String = slice
            .chars()
            .map(|c| {
                if rng.gen_bool(1, 2) {
                    c.to_ascii_lowercase()
                } else {
                    c.to_ascii_uppercase()
                }
            })
            .collect();
        out.push_str(&format!("\t{mixed}\r\n"));
    }
    out
}

/// Build an RFC 9580 §6.2 ASCII Armor block with custom headers and NO optional CRC-24 footer.
fn armor_with_custom_headers_no_crc(label: &str, data: &[u8]) -> Vec<u8> {
    let b64 = base64_encode(data);
    let mut out = format!(
        "-----BEGIN {label}-----\r\n\
         Version: paperkey6-blackbox\r\n\
         Comment: RFC 9580 v6 armor with custom headers and omitted CRC-24\r\n\
         \r\n"
    );
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push_str("\r\n");
    }
    out.push_str(&format!("-----END {label}-----\r\n"));
    out.into_bytes()
}

/// Interleave RFC 9580 ignorable packets (Tag 10 Marker "PGP", Tag 12 Trust, Tag 21 Padding,
/// Tag 48 unknown non-critical) into a valid binary OpenPGP packet stream.
fn inject_rfc9580_ignorable_packets(clean_bin: &[u8]) -> Result<Vec<u8>, String> {
    let packets = parse_packets(clean_bin).map_err(|e| format!("parse for inject: {e}"))?;
    let mut out = Vec::with_capacity(clean_bin.len() + 64);
    encode_new_format_packet(10, b"PGP", &mut out).map_err(|e| e.to_string())?;
    for (idx, pkt) in packets.iter().enumerate() {
        out.extend_from_slice(pkt.raw);
        if idx == 0 {
            encode_new_format_packet(12, &[0x00, 0x00], &mut out).map_err(|e| e.to_string())?;
        }
    }
    encode_new_format_packet(21, &[0xAAu8; 24], &mut out).map_err(|e| e.to_string())?;
    encode_new_format_packet(48, &[0xDE, 0xAD, 0xBE, 0xEF], &mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// Scenario Execution + 4-Layer Black-Box Oracle
// ---------------------------------------------------------------------------

struct RunOutcome {
    runtime_features: Vec<Feature>,
}

fn execute_and_verify(scenario: &Scenario, case_id: usize) -> Result<RunOutcome, String> {
    let tmp = TempDir::new(&format!("cov-bb-{case_id}"));
    let pw1 = tmp.path().join("pw1.txt");
    let pw2 = tmp.path().join("pw2.txt");
    let wrong_pw = tmp.path().join("wrong.txt");
    fs::write(&pw1, "paperkey6-primary-pass-v6").unwrap();
    fs::write(&pw2, "paperkey6-secondary-pass-v6").unwrap();
    fs::write(&wrong_pw, "definitely-wrong-passphrase").unwrap();

    let pw1_s = pw1.to_str().unwrap().to_string();
    let pw2_s = pw2.to_str().unwrap().to_string();
    let wrong_pw_s = wrong_pw.to_str().unwrap().to_string();

    let mut day = 0u32;
    let mut cur_tsk = tmp.path().join("step_0.asc");
    let rev_file = tmp.path().join("emergency.rev");

    let ownership_flag = match scenario.init.ownership {
        CertOwnership::OwnKey => "--own-key",
        CertOwnership::SharedKey => "--shared-key",
    };

    // 1. Initial `sq key generate --profile rfc9580`.
    let mut gen_args: Vec<String> = vec![
        "--home".into(),
        "none".into(),
        "--batch".into(),
        "--time".into(),
        iso_day(day),
        "key".into(),
        "generate".into(),
        ownership_flag.into(),
        "--profile".into(),
        "rfc9580".into(),
        "--signing-algorithm".into(),
        scenario.init.sign_alg.as_sq_arg().into(),
        "--output".into(),
        cur_tsk.to_str().unwrap().into(),
        "--rev-cert".into(),
        rev_file.to_str().unwrap().into(),
    ];

    if scenario.init.subkey_layout.uses_encryption_alg() {
        gen_args.push("--encryption-algorithm".into());
        gen_args.push(scenario.init.enc_alg.as_sq_arg().into());
    }

    let mut active_emails: Vec<String> = Vec::new();
    match scenario.init.uid_mode {
        UidMode::NoUserIds => gen_args.push("--no-userids".into()),
        UidMode::SingleEmail => {
            let e = format!("u{case_id}@example.org");
            gen_args.extend(["--email".into(), e.clone()]);
            active_emails.push(e);
        }
        UidMode::NameAndEmail => {
            let e = format!("alice{case_id}@example.org");
            gen_args.extend([
                "--name".into(),
                format!("Alice {case_id}"),
                "--email".into(),
                e.clone(),
            ]);
            active_emails.push(e);
        }
        UidMode::NonCanonical => {
            gen_args.extend([
                "--userid".into(),
                format!("Freeform Non-Canonical Cert #{case_id}"),
                "--allow-non-canonical-userids".into(),
            ]);
        }
    }

    match scenario.init.subkey_layout {
        SubkeyLayout::CertifyOnly => gen_args.extend([
            "--cannot-sign".into(),
            "--cannot-authenticate".into(),
            "--cannot-encrypt".into(),
        ]),
        SubkeyLayout::SignOnly => gen_args.extend([
            "--can-sign".into(),
            "--cannot-authenticate".into(),
            "--cannot-encrypt".into(),
        ]),
        SubkeyLayout::AuthOnly => gen_args.extend([
            "--cannot-sign".into(),
            "--can-authenticate".into(),
            "--cannot-encrypt".into(),
        ]),
        SubkeyLayout::EncryptTransportOnly => gen_args.extend([
            "--cannot-sign".into(),
            "--cannot-authenticate".into(),
            "--can-encrypt".into(),
            "transport".into(),
        ]),
        SubkeyLayout::EncryptStorageOnly => gen_args.extend([
            "--cannot-sign".into(),
            "--cannot-authenticate".into(),
            "--can-encrypt".into(),
            "storage".into(),
        ]),
        SubkeyLayout::FullUniversal => gen_args.extend([
            "--can-sign".into(),
            "--can-authenticate".into(),
            "--can-encrypt".into(),
            "universal".into(),
        ]),
    }

    match scenario.init.expiration {
        ExpirationMode::Never => gen_args.extend(["--expiration".into(), "never".into()]),
        ExpirationMode::ThreeYears => gen_args.extend(["--expiration".into(), "3y".into()]),
    }

    match scenario.init.prot {
        KeyProt::Pw1 => gen_args.extend(["--new-password-file".into(), pw1_s.clone()]),
        KeyProt::Pw2 => gen_args.extend(["--new-password-file".into(), pw2_s.clone()]),
        KeyProt::Unencrypted => gen_args.push("--without-password".into()),
    }

    run_sq_checked(&gen_args)?;

    let mut primary_revoked = false;
    let mut step_idx = 0usize;
    let mut uid_seq = 0usize;
    let mut inject_ignorable = false;
    let mut bound_foreign_key = false;
    let mut added_third_party_approval = false;

    // 2. Apply stateful `sq` lifecycle mutations (preconditions checked dynamically for sound shrinking).
    for &op in &scenario.pre_ops {
        let snap = inspect_openpgp_bytes(&fs::read(&cur_tsk).unwrap())?;
        let next_tsk = tmp.path().join(format!("step_{}.asc", step_idx + 1));

        match op {
            CertOp::AddSubkey { suite, cap, prot } => {
                if !snap.primary_has_secret || primary_revoked {
                    continue;
                }
                day += 1;
                let mut args = vec![
                    "--home".into(),
                    "none".into(),
                    "--batch".into(),
                    "--time".into(),
                    iso_day(day),
                    "--password-file".into(),
                    pw1_s.clone(),
                    "--password-file".into(),
                    pw2_s.clone(),
                    "key".into(),
                    "subkey".into(),
                    "add".into(),
                    "--cert-file".into(),
                    cur_tsk.to_str().unwrap().into(),
                    "--cipher-suite".into(),
                    suite.as_sq_arg().into(),
                    "--output".into(),
                    next_tsk.to_str().unwrap().into(),
                ];
                match cap {
                    SubkeyCap::Sign => args.push("--can-sign".into()),
                    SubkeyCap::Auth => args.push("--can-authenticate".into()),
                    SubkeyCap::EncryptTransport => {
                        args.extend(["--can-encrypt".into(), "transport".into()])
                    }
                    SubkeyCap::EncryptStorage => {
                        args.extend(["--can-encrypt".into(), "storage".into()])
                    }
                    SubkeyCap::EncryptUniversal => {
                        args.extend(["--can-encrypt".into(), "universal".into()])
                    }
                }
                match prot {
                    KeyProt::Pw1 => args.extend(["--new-password-file".into(), pw1_s.clone()]),
                    KeyProt::Pw2 => args.extend(["--new-password-file".into(), pw2_s.clone()]),
                    KeyProt::Unencrypted => args.push("--without-password".into()),
                }
                run_sq_checked(&args)?;
                cur_tsk = next_tsk;
                step_idx += 1;
            }
            CertOp::AddUserId { non_canonical } => {
                if !snap.primary_has_secret || primary_revoked {
                    continue;
                }
                day += 1;
                uid_seq += 1;
                let mut args = vec![
                    "--home".into(),
                    "none".into(),
                    "--batch".into(),
                    "--time".into(),
                    iso_day(day),
                    "--password-file".into(),
                    pw1_s.clone(),
                    "--password-file".into(),
                    pw2_s.clone(),
                    "key".into(),
                    "userid".into(),
                    "add".into(),
                    "--cert-file".into(),
                    cur_tsk.to_str().unwrap().into(),
                    "--output".into(),
                    next_tsk.to_str().unwrap().into(),
                ];
                if non_canonical {
                    args.extend([
                        "--userid".into(),
                        format!("Extra Non-Canonical UID #{uid_seq}"),
                        "--allow-non-canonical-userids".into(),
                    ]);
                } else {
                    let e = format!("extra{case_id}_{uid_seq}@example.org");
                    args.extend(["--email".into(), e.clone()]);
                    active_emails.push(e);
                }
                run_sq_checked(&args)?;
                cur_tsk = next_tsk;
                step_idx += 1;
            }
            CertOp::RevokeOneUserId => {
                if !snap.primary_has_secret || primary_revoked || active_emails.is_empty() {
                    continue;
                }
                let email = active_emails.remove(0);
                day += 1;
                let rev_out = tmp.path().join(format!("uid_rev_{step_idx}.asc"));
                let args = vec![
                    "--home".into(),
                    "none".into(),
                    "--batch".into(),
                    "--time".into(),
                    iso_day(day),
                    "--password-file".into(),
                    pw1_s.clone(),
                    "--password-file".into(),
                    pw2_s.clone(),
                    "key".into(),
                    "userid".into(),
                    "revoke".into(),
                    "--cert-file".into(),
                    cur_tsk.to_str().unwrap().into(),
                    "--email".into(),
                    email,
                    "--reason".into(),
                    "retired".into(),
                    "--message".into(),
                    "retired address".into(),
                    "--output".into(),
                    rev_out.to_str().unwrap().into(),
                ];
                run_sq_checked(&args)?;
                run_sq_checked(&[
                    "--home".into(),
                    "none".into(),
                    "--batch".into(),
                    "keyring".into(),
                    "merge".into(),
                    cur_tsk.to_str().unwrap().into(),
                    rev_out.to_str().unwrap().into(),
                    "--output".into(),
                    next_tsk.to_str().unwrap().into(),
                ])?;
                cur_tsk = next_tsk;
                step_idx += 1;
            }
            CertOp::ExpireCert => {
                if !snap.primary_has_secret || primary_revoked {
                    continue;
                }
                day += 1;
                run_sq_checked(&[
                    "--home".into(),
                    "none".into(),
                    "--batch".into(),
                    "--time".into(),
                    iso_day(day),
                    "--password-file".into(),
                    pw1_s.clone(),
                    "--password-file".into(),
                    pw2_s.clone(),
                    "key".into(),
                    "expire".into(),
                    "--cert-file".into(),
                    cur_tsk.to_str().unwrap().into(),
                    "--expiration".into(),
                    "5y".into(),
                    "--output".into(),
                    next_tsk.to_str().unwrap().into(),
                ])?;
                cur_tsk = next_tsk;
                step_idx += 1;
            }
            CertOp::ExpireOneSubkey => {
                if !snap.primary_has_secret || primary_revoked || snap.subkeys.is_empty() {
                    continue;
                }
                day += 1;
                let target_sub = snap.subkeys[0].fpr.clone();
                run_sq_checked(&[
                    "--home".into(),
                    "none".into(),
                    "--batch".into(),
                    "--time".into(),
                    iso_day(day),
                    "--password-file".into(),
                    pw1_s.clone(),
                    "--password-file".into(),
                    pw2_s.clone(),
                    "key".into(),
                    "subkey".into(),
                    "expire".into(),
                    "--cert-file".into(),
                    cur_tsk.to_str().unwrap().into(),
                    "--key".into(),
                    target_sub,
                    "--expiration".into(),
                    "2y".into(),
                    "--output".into(),
                    next_tsk.to_str().unwrap().into(),
                ])?;
                cur_tsk = next_tsk;
                step_idx += 1;
            }
            CertOp::RevokeOneSubkey => {
                if !snap.primary_has_secret || primary_revoked || snap.subkeys.is_empty() {
                    continue;
                }
                day += 1;
                let target_sub = snap.subkeys[0].fpr.clone();
                let rev_out = tmp.path().join(format!("sub_rev_{step_idx}.asc"));
                run_sq_checked(&[
                    "--home".into(),
                    "none".into(),
                    "--batch".into(),
                    "--time".into(),
                    iso_day(day),
                    "--password-file".into(),
                    pw1_s.clone(),
                    "--password-file".into(),
                    pw2_s.clone(),
                    "key".into(),
                    "subkey".into(),
                    "revoke".into(),
                    "--cert-file".into(),
                    cur_tsk.to_str().unwrap().into(),
                    "--key".into(),
                    target_sub,
                    "--reason".into(),
                    "retired".into(),
                    "--message".into(),
                    "rotated subkey".into(),
                    "--output".into(),
                    rev_out.to_str().unwrap().into(),
                ])?;
                run_sq_checked(&[
                    "--home".into(),
                    "none".into(),
                    "--batch".into(),
                    "keyring".into(),
                    "merge".into(),
                    cur_tsk.to_str().unwrap().into(),
                    rev_out.to_str().unwrap().into(),
                    "--output".into(),
                    next_tsk.to_str().unwrap().into(),
                ])?;
                cur_tsk = next_tsk;
                step_idx += 1;
            }
            CertOp::RevokePrimaryCert => {
                if !snap.primary_has_secret || primary_revoked {
                    continue;
                }
                day += 1;
                let rev_out = tmp.path().join(format!("cert_rev_{step_idx}.asc"));
                run_sq_checked(&[
                    "--home".into(),
                    "none".into(),
                    "--batch".into(),
                    "--time".into(),
                    iso_day(day),
                    "--password-file".into(),
                    pw1_s.clone(),
                    "--password-file".into(),
                    pw2_s.clone(),
                    "key".into(),
                    "revoke".into(),
                    "--cert-file".into(),
                    cur_tsk.to_str().unwrap().into(),
                    "--reason".into(),
                    "retired".into(),
                    "--message".into(),
                    "cert retired".into(),
                    "--output".into(),
                    rev_out.to_str().unwrap().into(),
                ])?;
                run_sq_checked(&[
                    "--home".into(),
                    "none".into(),
                    "--batch".into(),
                    "keyring".into(),
                    "merge".into(),
                    cur_tsk.to_str().unwrap().into(),
                    rev_out.to_str().unwrap().into(),
                    "--output".into(),
                    next_tsk.to_str().unwrap().into(),
                ])?;
                primary_revoked = true;
                cur_tsk = next_tsk;
                step_idx += 1;
            }
            CertOp::ChangeSubkeyPassword { to } => {
                let Some(sub) = snap.subkeys.iter().find(|s| s.has_secret) else {
                    continue;
                };
                let mut args = vec![
                    "--home".into(),
                    "none".into(),
                    "--batch".into(),
                    "--password-file".into(),
                    pw1_s.clone(),
                    "--password-file".into(),
                    pw2_s.clone(),
                    "key".into(),
                    "subkey".into(),
                    "password".into(),
                    "--cert-file".into(),
                    cur_tsk.to_str().unwrap().into(),
                    "--key".into(),
                    sub.fpr.clone(),
                    "--output".into(),
                    next_tsk.to_str().unwrap().into(),
                ];
                match to {
                    KeyProt::Pw1 => args.extend(["--new-password-file".into(), pw1_s.clone()]),
                    KeyProt::Pw2 => args.extend(["--new-password-file".into(), pw2_s.clone()]),
                    KeyProt::Unencrypted => args.push("--clear-password".into()),
                }
                run_sq_checked(&args)?;
                cur_tsk = next_tsk;
                step_idx += 1;
            }
            CertOp::ChangeAllPassword { to } => {
                let mut args = vec![
                    "--home".into(),
                    "none".into(),
                    "--batch".into(),
                    "--password-file".into(),
                    pw1_s.clone(),
                    "--password-file".into(),
                    pw2_s.clone(),
                    "key".into(),
                    "password".into(),
                    "--cert-file".into(),
                    cur_tsk.to_str().unwrap().into(),
                    "--output".into(),
                    next_tsk.to_str().unwrap().into(),
                ];
                match to {
                    KeyProt::Pw1 => args.extend(["--new-password-file".into(), pw1_s.clone()]),
                    KeyProt::Pw2 => args.extend(["--new-password-file".into(), pw2_s.clone()]),
                    KeyProt::Unencrypted => args.push("--clear-password".into()),
                }
                run_sq_checked(&args)?;
                cur_tsk = next_tsk;
                step_idx += 1;
            }
            CertOp::StripPrimarySecret => {
                // Only strip primary secret if at least one secret subkey remains (valid offline-primary TSK).
                let sec_sub_count = snap.subkeys.iter().filter(|s| s.has_secret).count();
                if !snap.primary_has_secret || sec_sub_count == 0 {
                    continue;
                }
                run_sq_checked(&[
                    "--home".into(),
                    "none".into(),
                    "--batch".into(),
                    "key".into(),
                    "subkey".into(),
                    "delete".into(),
                    "--cert-file".into(),
                    cur_tsk.to_str().unwrap().into(),
                    "--key".into(),
                    snap.primary_fpr.clone(),
                    "--output".into(),
                    next_tsk.to_str().unwrap().into(),
                ])?;
                cur_tsk = next_tsk;
                step_idx += 1;
            }
            CertOp::StripOneSubkeySecret => {
                // Keep at least one secret key overall so the TSK remains extractable.
                let sec_subs: Vec<_> = snap.subkeys.iter().filter(|s| s.has_secret).collect();
                let total_secrets = usize::from(snap.primary_has_secret) + sec_subs.len();
                if sec_subs.is_empty() || total_secrets < 2 {
                    continue;
                }
                let victim = sec_subs[0].fpr.clone();
                run_sq_checked(&[
                    "--home".into(),
                    "none".into(),
                    "--batch".into(),
                    "key".into(),
                    "subkey".into(),
                    "delete".into(),
                    "--cert-file".into(),
                    cur_tsk.to_str().unwrap().into(),
                    "--key".into(),
                    victim,
                    "--output".into(),
                    next_tsk.to_str().unwrap().into(),
                ])?;
                cur_tsk = next_tsk;
                step_idx += 1;
            }
            CertOp::BindForeignSubkey { prot } | CertOp::BindForeignPrimaryAsSubkey { prot } => {
                if !snap.primary_has_secret || primary_revoked {
                    continue;
                }
                let is_primary_bind = matches!(op, CertOp::BindForeignPrimaryAsSubkey { .. });
                let bind_home = tmp.path().join(format!("bind-home-{step_idx}"));
                fs::create_dir_all(&bind_home).unwrap();
                let bind_home_s = bind_home.to_str().unwrap().to_string();

                let foreign_tsk = tmp.path().join(format!("foreign_{step_idx}.asc"));
                let foreign_rev = tmp.path().join(format!("foreign_{step_idx}.rev"));
                // Give foreign key an EARLIER creation time (2025-06-01) than current cert (2026-01-01)
                // to exercise real cross-certificate subkey migration!
                let mut fgen: Vec<String> = vec![
                    "--home".into(),
                    bind_home_s.clone(),
                    "--batch".into(),
                    "--time".into(),
                    "2025-06-01T00:00:00Z".into(),
                    "key".into(),
                    "generate".into(),
                    "--own-key".into(),
                    "--email".into(),
                    format!("foreign{case_id}_{step_idx}@example.org"),
                    "--profile".into(),
                    "rfc9580".into(),
                    "--signing-algorithm".into(),
                    "ed25519".into(),
                    "--encryption-algorithm".into(),
                    "x25519".into(),
                    "--cannot-sign".into(),
                    "--cannot-authenticate".into(),
                    "--can-encrypt".into(),
                    "universal".into(),
                    "--output".into(),
                    foreign_tsk.to_str().unwrap().into(),
                    "--rev-cert".into(),
                    foreign_rev.to_str().unwrap().into(),
                ];
                // Note: in `sq 1.4.1`, `sq key subkey bind` on an AEAD-encrypted v6 primary key
                // copies the Tag 5 (AAD 0xC5) ciphertext into Tag 7 (AAD 0xC7) without re-encrypting,
                // making the resulting subkey undecryptable by `sq` itself. To construct a valid
                // RFC 9580 Tag-7-encrypted bound primary key, bind it unencrypted first and then
                // encrypt the bound Tag 7 subkey with `sq key subkey password`.
                if is_primary_bind || prot == KeyProt::Unencrypted {
                    fgen.push("--without-password".into());
                } else {
                    match prot {
                        KeyProt::Pw1 => fgen.extend(["--new-password-file".into(), pw1_s.clone()]),
                        KeyProt::Pw2 => fgen.extend(["--new-password-file".into(), pw2_s.clone()]),
                        KeyProt::Unencrypted => unreachable!(),
                    }
                }
                run_sq_checked(&fgen)?;

                let f_snap = inspect_openpgp_bytes(&fs::read(&foreign_tsk).unwrap())?;
                let foreign_key_fpr = if is_primary_bind {
                    f_snap.primary_fpr.clone()
                } else {
                    f_snap.subkeys[0].fpr.clone()
                };

                // Import both foreign key and current cert into isolated keystore for `sq key subkey bind`.
                run_sq_checked(&[
                    "--home".into(),
                    bind_home_s.clone(),
                    "--batch".into(),
                    "key".into(),
                    "import".into(),
                    foreign_tsk.to_str().unwrap().into(),
                ])?;
                run_sq_checked(&[
                    "--home".into(),
                    bind_home_s.clone(),
                    "--batch".into(),
                    "key".into(),
                    "import".into(),
                    cur_tsk.to_str().unwrap().into(),
                ])?;

                day += 1;
                let bound_out = if is_primary_bind && prot != KeyProt::Unencrypted {
                    tmp.path()
                        .join(format!("step_{}_bound_plain.asc", step_idx + 1))
                } else {
                    next_tsk.clone()
                };
                let mut bind_args: Vec<String> = vec![
                    "--home".into(),
                    bind_home_s,
                    "--batch".into(),
                    "--time".into(),
                    iso_day(day),
                    "--password-file".into(),
                    pw1_s.clone(),
                    "--password-file".into(),
                    pw2_s.clone(),
                    "key".into(),
                    "subkey".into(),
                    "bind".into(),
                    "--cert-file".into(),
                    cur_tsk.to_str().unwrap().into(),
                    "--key".into(),
                    foreign_key_fpr.clone(),
                    "--output".into(),
                    bound_out.to_str().unwrap().into(),
                ];
                if is_primary_bind {
                    bind_args.push("--can-sign".into());
                }
                run_sq_checked(&bind_args)?;
                if is_primary_bind && prot != KeyProt::Unencrypted {
                    let target_pw = match prot {
                        KeyProt::Pw1 => pw1_s.clone(),
                        KeyProt::Pw2 => pw2_s.clone(),
                        KeyProt::Unencrypted => unreachable!(),
                    };
                    run_sq_checked(&[
                        "--home".into(),
                        "none".into(),
                        "--batch".into(),
                        "key".into(),
                        "subkey".into(),
                        "password".into(),
                        "--cert-file".into(),
                        bound_out.to_str().unwrap().into(),
                        "--key".into(),
                        foreign_key_fpr,
                        "--new-password-file".into(),
                        target_pw,
                        "--output".into(),
                        next_tsk.to_str().unwrap().into(),
                    ])?;
                }
                bound_foreign_key = true;
                cur_tsk = next_tsk;
                step_idx += 1;
            }
            CertOp::AddThirdPartyVouchAndApprove { v4_certifier } => {
                if !snap.primary_has_secret || primary_revoked || active_emails.is_empty() {
                    continue;
                }
                let target_email = active_emails[0].clone();
                let friend_tsk = tmp.path().join(format!("friend_{step_idx}.asc"));
                let friend_rev = tmp.path().join(format!("friend_{step_idx}.rev"));
                run_sq_checked(&[
                    "--home".into(),
                    "none".into(),
                    "--batch".into(),
                    "--time".into(),
                    "2025-07-01T00:00:00Z".into(),
                    "key".into(),
                    "generate".into(),
                    "--own-key".into(),
                    "--email".into(),
                    format!("certifier{case_id}_{step_idx}@example.org"),
                    "--profile".into(),
                    if v4_certifier { "rfc4880" } else { "rfc9580" }.into(),
                    "--without-password".into(),
                    "--output".into(),
                    friend_tsk.to_str().unwrap().into(),
                    "--rev-cert".into(),
                    friend_rev.to_str().unwrap().into(),
                ])?;

                day += 1;
                let vouched_pub = tmp.path().join(format!("vouched_pub_{step_idx}.asc"));
                run_sq_checked(&[
                    "--home".into(),
                    "none".into(),
                    "--batch".into(),
                    "--time".into(),
                    iso_day(day),
                    "pki".into(),
                    "vouch".into(),
                    "add".into(),
                    "--certifier-file".into(),
                    friend_tsk.to_str().unwrap().into(),
                    "--cert-file".into(),
                    cur_tsk.to_str().unwrap().into(),
                    "--email".into(),
                    target_email,
                    "--output".into(),
                    vouched_pub.to_str().unwrap().into(),
                ])?;

                let vouched_tsk = tmp.path().join(format!("vouched_tsk_{step_idx}.asc"));
                run_sq_checked(&[
                    "--home".into(),
                    "none".into(),
                    "--batch".into(),
                    "keyring".into(),
                    "merge".into(),
                    cur_tsk.to_str().unwrap().into(),
                    vouched_pub.to_str().unwrap().into(),
                    "--output".into(),
                    vouched_tsk.to_str().unwrap().into(),
                ])?;

                // Approve the third-party certification (emits 0x16 CertificationApproval signature!).
                day += 1;
                let approve_home = tmp.path().join(format!("approve-home-{step_idx}"));
                fs::create_dir_all(&approve_home).unwrap();
                run_sq_checked(&[
                    "--home".into(),
                    approve_home.to_str().unwrap().into(),
                    "--batch".into(),
                    "--time".into(),
                    iso_day(day),
                    "--password-file".into(),
                    pw1_s.clone(),
                    "--password-file".into(),
                    pw2_s.clone(),
                    "key".into(),
                    "approvals".into(),
                    "update".into(),
                    "--cert-file".into(),
                    vouched_tsk.to_str().unwrap().into(),
                    "--add-all".into(),
                    "--output".into(),
                    next_tsk.to_str().unwrap().into(),
                ])?;
                added_third_party_approval = true;
                cur_tsk = next_tsk;
                step_idx += 1;
            }
            CertOp::InjectIgnorablePackets => {
                inject_ignorable = true;
            }
        }
    }

    // Snapshot final TSK before extraction.
    let orig_tsk_asc_bytes = fs::read(&cur_tsk).unwrap();
    let orig_tsk_bin = decode_maybe_armored(&orig_tsk_asc_bytes)
        .map_err(|e| format!("decode orig TSK failed: {e}"))?;
    let pre_snap = inspect_openpgp_bytes(&orig_tsk_bin)?;

    // Record dynamically discovered runtime structural features.
    let mut runtime_features = vec![Feature::RuntimePacketSkeleton(pre_snap.skeleton.clone())];
    if !pre_snap.primary_has_secret {
        runtime_features.push(Feature::RuntimeOfflinePrimary);
    }
    if pre_snap.subkeys.iter().any(|s| !s.has_secret)
        && pre_snap.subkeys.iter().any(|s| s.has_secret)
    {
        runtime_features.push(Feature::RuntimePartialSubkeyTsk);
    }
    if bound_foreign_key {
        runtime_features.push(Feature::RuntimeBoundForeignKey);
    }
    if added_third_party_approval {
        runtime_features.push(Feature::RuntimeThirdPartyApproval);
    }
    let any_sec_unenc = (pre_snap.primary_has_secret && pre_snap.primary_unencrypted)
        || pre_snap
            .subkeys
            .iter()
            .any(|s| s.has_secret && s.unencrypted);
    let any_sec_enc = (pre_snap.primary_has_secret && !pre_snap.primary_unencrypted)
        || pre_snap
            .subkeys
            .iter()
            .any(|s| s.has_secret && !s.unencrypted);
    if any_sec_unenc && any_sec_enc {
        runtime_features.push(Feature::RuntimeMixedEncryption);
    }

    // Prepare TSK input file (optionally interleaved with RFC 9580 ignorable packets and encoded
    // in Armored, Custom-Header No-CRC Armor, or Binary).
    let tsk_payload_bin = if inject_ignorable {
        inject_rfc9580_ignorable_packets(&orig_tsk_bin)?
    } else {
        orig_tsk_bin.clone()
    };
    let tsk_input_path = match scenario.tsk_encoding {
        InputWireEncoding::Armored => {
            if inject_ignorable {
                let p = tmp.path().join("input_tsk_ign.asc");
                fs::write(&p, encode_armor(ARMOR_PRIVATE_KEY, &tsk_payload_bin)).unwrap();
                p
            } else {
                cur_tsk.clone()
            }
        }
        InputWireEncoding::ArmoredCustomNoCrc => {
            let p = tmp.path().join("input_tsk_nocrc.asc");
            fs::write(
                &p,
                armor_with_custom_headers_no_crc(ARMOR_PRIVATE_KEY, &tsk_payload_bin),
            )
            .unwrap();
            p
        }
        InputWireEncoding::Binary => {
            let p = tmp.path().join("input_tsk.pgp");
            if inject_ignorable {
                fs::write(&p, &tsk_payload_bin).unwrap();
            } else {
                dearmor_via_sq(&cur_tsk, &p)?;
            }
            p
        }
    };
    let tsk_input_bytes = fs::read(&tsk_input_path).unwrap();

    // Determine effective extraction selection (degrading gracefully if preconditions absent).
    let secret_subkeys: Vec<&SubkeySnapshot> =
        pre_snap.subkeys.iter().filter(|s| s.has_secret).collect();
    let effective_selection = match scenario.selection {
        ExtractSelection::All => ExtractSelection::All,
        ExtractSelection::PrimaryOnly if pre_snap.primary_has_secret => {
            ExtractSelection::PrimaryOnly
        }
        ExtractSelection::SingleSubkey if !secret_subkeys.is_empty() => {
            ExtractSelection::SingleSubkey
        }
        ExtractSelection::MixedSubset
            if pre_snap.primary_has_secret && secret_subkeys.len() >= 2 =>
        {
            ExtractSelection::MixedSubset
        }
        _ => ExtractSelection::All,
    };

    let mut expected_primary_restored = false;
    let mut expected_subkey_fprs: BTreeSet<String> = BTreeSet::new();
    let mut extract_filter_args: Vec<String> = Vec::new();
    let mut selected_has_unencrypted = false;

    match effective_selection {
        ExtractSelection::All => {
            expected_primary_restored = pre_snap.primary_has_secret;
            if pre_snap.primary_has_secret && pre_snap.primary_unencrypted {
                selected_has_unencrypted = true;
            }
            for s in &secret_subkeys {
                expected_subkey_fprs.insert(s.fpr.clone());
                if s.unencrypted {
                    selected_has_unencrypted = true;
                }
            }
        }
        ExtractSelection::PrimaryOnly => {
            expected_primary_restored = true;
            selected_has_unencrypted = pre_snap.primary_unencrypted;
            extract_filter_args.push("--primary-only".into());
        }
        ExtractSelection::SingleSubkey => {
            let sub = secret_subkeys[0];
            expected_subkey_fprs.insert(sub.fpr.clone());
            selected_has_unencrypted = sub.unencrypted;
            // Format prefix with lowercase & colons to exercise filter normalization too.
            let prefix = format!("{}:{}", &sub.fpr[0..8].to_lowercase(), &sub.fpr[8..16]);
            extract_filter_args.extend(["--key".into(), prefix]);
        }
        ExtractSelection::MixedSubset => {
            expected_primary_restored = true;
            selected_has_unencrypted |= pre_snap.primary_unencrypted;
            let sub = secret_subkeys[secret_subkeys.len() - 1];
            expected_subkey_fprs.insert(sub.fpr.clone());
            selected_has_unencrypted |= sub.unencrypted;
            extract_filter_args.extend([
                "--key".into(),
                pre_snap.primary_fpr[..16].to_string(),
                "--key".into(),
                sub.fpr[..16].to_string(),
            ]);
        }
    }

    // 3. Extract via `paperkey6` CLI + Oracle Layer 1 (unencrypted policy check).
    let mut effective_transport = scenario.backup_transport;
    let mut base_ext_args: Vec<String> = vec!["extract".into()];
    if matches!(effective_transport, BackupTransport::Raw) {
        base_ext_args.extend(["-f".into(), "raw".into()]);
    } else if matches!(
        effective_transport,
        BackupTransport::Base16WithParityDamaged
    ) {
        base_ext_args.extend(["--parity".into(), "4".into()]);
    }
    base_ext_args.extend(extract_filter_args.clone());

    if selected_has_unencrypted {
        // Must FAIL without --allow-unencrypted.
        let mut fail_args = base_ext_args.clone();
        if !scenario.extract_via_stdin {
            fail_args.push(tsk_input_path.to_str().unwrap().into());
        }
        let fail_refs: Vec<&str> = fail_args.iter().map(String::as_str).collect();
        let fail_out = run_paperkey6(
            &fail_refs,
            scenario
                .extract_via_stdin
                .then_some(tsk_input_bytes.as_slice()),
        );
        if fail_out.status.success() {
            return Err("expected unencrypted extract to fail without --allow-unencrypted".into());
        }
        base_ext_args.push("--allow-unencrypted".into());
    }

    let backup_file = tmp.path().join("backup.pk6");
    let mut ext_args = base_ext_args.clone();
    if !scenario.extract_via_stdin {
        ext_args.push(tsk_input_path.to_str().unwrap().into());
        ext_args.extend(["-o".into(), backup_file.to_str().unwrap().into()]);
    }
    let ext_refs: Vec<&str> = ext_args.iter().map(String::as_str).collect();
    let mut ext_out = run_paperkey6(
        &ext_refs,
        scenario
            .extract_via_stdin
            .then_some(tsk_input_bytes.as_slice()),
    );
    // If an extraordinarily large multi-RSA4k backup exceeds GF(2^8) 255-line single-block parity,
    // fall back cleanly to canonical base16 without --parity.
    if !ext_out.status.success()
        && matches!(
            effective_transport,
            BackupTransport::Base16WithParityDamaged
        )
        && String::from_utf8_lossy(&ext_out.stderr).contains("single-block limit")
    {
        effective_transport = BackupTransport::Base16Canonical;
        let _ = fs::remove_file(&backup_file);
        let fallback_args: Vec<String> = ext_args
            .into_iter()
            .filter(|a| a != "--parity" && a != "4")
            .collect();
        let fb_refs: Vec<&str> = fallback_args.iter().map(String::as_str).collect();
        ext_out = run_paperkey6(
            &fb_refs,
            scenario
                .extract_via_stdin
                .then_some(tsk_input_bytes.as_slice()),
        );
    }
    if !ext_out.status.success() {
        return Err(format!(
            "paperkey6 extract failed (selection={effective_selection:?}, selected_unenc={selected_has_unencrypted}): {}",
            String::from_utf8_lossy(&ext_out.stderr)
        ));
    }

    let ext_stderr = String::from_utf8_lossy(&ext_out.stderr);
    if selected_has_unencrypted && !ext_stderr.contains("UNENCRYPTED") {
        return Err(format!(
            "expected UNENCRYPTED warning on stderr, got: {ext_stderr}"
        ));
    }
    if !selected_has_unencrypted && ext_stderr.contains("UNENCRYPTED") {
        return Err(format!(
            "unexpected UNENCRYPTED warning when all retained keys are encrypted: {ext_stderr}"
        ));
    }

    let extracted_bytes = if scenario.extract_via_stdin {
        ext_out.stdout
    } else {
        fs::read(&backup_file).unwrap()
    };

    let (parsed_backup, _) =
        decode_auto(&extracted_bytes).map_err(|e| format!("decode_auto extracted failed: {e}"))?;
    let canonical_raw = parsed_backup
        .encode_raw()
        .map_err(|e| format!("encode_raw failed: {e}"))?;

    // Verify PK6 backup is strictly smaller than the original OpenPGP TSK binary.
    if canonical_raw.len() >= orig_tsk_bin.len() {
        return Err(format!(
            "expected PK6 raw ({} B) to be smaller than original TSK ({} B)",
            canonical_raw.len(),
            orig_tsk_bin.len()
        ));
    }

    // For Base16 emission, verify primary fingerprint visual alignment on lines 02 and 03.
    if !matches!(scenario.backup_transport, BackupTransport::Raw) {
        let b16_text = String::from_utf8(extracted_bytes.clone())
            .map_err(|e| format!("base16 output not valid UTF-8: {e}"))?;
        let grouped_fpr = format_fpr_grouped(&parsed_backup.primary_fpr);
        let (first_half, second_half) = grouped_fpr.split_at(39);
        if !b16_text.contains(&format!("02: {first_half}"))
            || !b16_text.contains(&format!("03: {}", second_half.trim_start()))
        {
            return Err(format!(
                "primary fingerprint not aligned on lines 02/03 of base16 output:\n{b16_text}"
            ));
        }
    }

    // Transform into requested transport form (Canonical, Mode 1 wrapped, Mode 2, Mode 3, Parity Damaged, or Raw).
    let transport_seed = (case_id as u64).wrapping_mul(0x9E37_79B9);
    let transport_bytes = match effective_transport {
        BackupTransport::Base16Canonical | BackupTransport::Raw => extracted_bytes,
        BackupTransport::Base16Mode1MessyWrapped => {
            let text =
                String::from_utf8(extracted_bytes).map_err(|e| format!("base16 not utf8: {e}"))?;
            mess_up_base16_mode1(&text, transport_seed).into_bytes()
        }
        BackupTransport::Base16Mode2Unnumbered => {
            encode_messy_base16_mode2(&canonical_raw, transport_seed).into_bytes()
        }
        BackupTransport::Base16Mode3PureHex => {
            encode_messy_base16_mode3(&canonical_raw, transport_seed).into_bytes()
        }
        BackupTransport::Base16WithParityDamaged => {
            let text =
                String::from_utf8(extracted_bytes).map_err(|e| format!("base16 not utf8: {e}"))?;
            damage_parity_base16(&text).into_bytes()
        }
    };
    let transport_file = tmp.path().join("transport.pk6");
    fs::write(&transport_file, &transport_bytes).unwrap();

    // 4. Inspect check via CLI.
    let inspect_fmt_args: Vec<&str> = match scenario.input_format_mode {
        InputFormatMode::Auto => vec!["inspect"],
        InputFormatMode::Explicit => match effective_transport {
            BackupTransport::Raw => vec!["inspect", "--input-format", "raw"],
            BackupTransport::Base16Canonical
            | BackupTransport::Base16Mode1MessyWrapped
            | BackupTransport::Base16Mode2Unnumbered
            | BackupTransport::Base16Mode3PureHex
            | BackupTransport::Base16WithParityDamaged => {
                vec!["inspect", "--input-format", "base16"]
            }
        },
    };
    let insp_out = run_paperkey6(&inspect_fmt_args, Some(&transport_bytes));
    if !insp_out.status.success() {
        return Err(format!(
            "paperkey6 inspect failed: {}",
            String::from_utf8_lossy(&insp_out.stderr)
        ));
    }
    let insp_stdout = String::from_utf8_lossy(&insp_out.stdout);
    if !insp_stdout.contains("Integrity:   OK") {
        return Err(format!("inspect missing Integrity OK:\n{insp_stdout}"));
    }
    if !expected_primary_restored && !insp_stdout.contains("offline primary key") {
        return Err(format!(
            "inspect missing offline primary key notice:\n{insp_stdout}"
        ));
    }

    // 5. Build target pubring (either exact matching TPK or evolved TPK after backup).
    let mut pub_source_tsk = cur_tsk.clone();
    let mut pubring_did_evolve = false;
    if pre_snap.primary_has_secret && !primary_revoked {
        match scenario.pubring_evolve {
            PubringEvolve::None => {}
            PubringEvolve::AddLaterUserId => {
                day += 1;
                let evolved = tmp.path().join("evolved_tsk.asc");
                run_sq_checked(&[
                    "--home".into(),
                    "none".into(),
                    "--batch".into(),
                    "--time".into(),
                    iso_day(day),
                    "--password-file".into(),
                    pw1_s.clone(),
                    "--password-file".into(),
                    pw2_s.clone(),
                    "key".into(),
                    "userid".into(),
                    "add".into(),
                    "--cert-file".into(),
                    cur_tsk.to_str().unwrap().into(),
                    "--email".into(),
                    format!("post-backup-{case_id}@example.org"),
                    "--output".into(),
                    evolved.to_str().unwrap().into(),
                ])?;
                pub_source_tsk = evolved;
                pubring_did_evolve = true;
            }
            PubringEvolve::AddLaterSubkey => {
                day += 1;
                let evolved = tmp.path().join("evolved_tsk.asc");
                run_sq_checked(&[
                    "--home".into(),
                    "none".into(),
                    "--batch".into(),
                    "--time".into(),
                    iso_day(day),
                    "--password-file".into(),
                    pw1_s.clone(),
                    "--password-file".into(),
                    pw2_s.clone(),
                    "key".into(),
                    "subkey".into(),
                    "add".into(),
                    "--cert-file".into(),
                    cur_tsk.to_str().unwrap().into(),
                    "--cipher-suite".into(),
                    "cv25519".into(),
                    "--can-authenticate".into(),
                    "--without-password".into(),
                    "--output".into(),
                    evolved.to_str().unwrap().into(),
                ])?;
                pub_source_tsk = evolved;
                pubring_did_evolve = true;
            }
            PubringEvolve::ExtendExpiration => {
                day += 1;
                let evolved = tmp.path().join("evolved_tsk.asc");
                run_sq_checked(&[
                    "--home".into(),
                    "none".into(),
                    "--batch".into(),
                    "--time".into(),
                    iso_day(day),
                    "--password-file".into(),
                    pw1_s.clone(),
                    "--password-file".into(),
                    pw2_s.clone(),
                    "key".into(),
                    "expire".into(),
                    "--cert-file".into(),
                    cur_tsk.to_str().unwrap().into(),
                    "--expiration".into(),
                    "10y".into(),
                    "--output".into(),
                    evolved.to_str().unwrap().into(),
                ])?;
                pub_source_tsk = evolved;
                pubring_did_evolve = true;
            }
        }
    }

    let target_pub_asc = tmp.path().join("target_pub.asc");
    run_sq_checked(&[
        "--home".into(),
        "none".into(),
        "--batch".into(),
        "key".into(),
        "delete".into(),
        "--cert-file".into(),
        pub_source_tsk.to_str().unwrap().into(),
        "--output".into(),
        target_pub_asc.to_str().unwrap().into(),
    ])?;

    let clean_pub_bin = decode_maybe_armored(&fs::read(&target_pub_asc).unwrap())
        .map_err(|e| format!("decode clean target pub: {e}"))?;
    let pub_payload_bin = if inject_ignorable {
        inject_rfc9580_ignorable_packets(&clean_pub_bin)?
    } else {
        clean_pub_bin
    };

    let restore_pubring_path = match scenario.pubring_encoding {
        InputWireEncoding::Armored => {
            if inject_ignorable {
                let p = tmp.path().join("target_pub_ign.asc");
                fs::write(&p, encode_armor(ARMOR_PUBLIC_KEY, &pub_payload_bin)).unwrap();
                p
            } else {
                target_pub_asc.clone()
            }
        }
        InputWireEncoding::ArmoredCustomNoCrc => {
            let p = tmp.path().join("target_pub_nocrc.asc");
            fs::write(
                &p,
                armor_with_custom_headers_no_crc(ARMOR_PUBLIC_KEY, &pub_payload_bin),
            )
            .unwrap();
            p
        }
        InputWireEncoding::Binary => {
            let p = tmp.path().join("target_pub.pgp");
            if inject_ignorable {
                fs::write(&p, &pub_payload_bin).unwrap();
            } else {
                dearmor_via_sq(&target_pub_asc, &p)?;
            }
            p
        }
    };
    // Clean pubring path used by `sq verify` / `sq encrypt` / `sq inspect`.
    let target_pub_path = target_pub_asc.clone();

    // 6. Restore via `paperkey6` CLI.
    let restored_file = tmp.path().join(match scenario.restore_out_encoding {
        OutputWireEncoding::Armored => "restored.asc",
        OutputWireEncoding::Binary => "restored.pgp",
    });
    let mut res_args: Vec<String> = vec![
        "restore".into(),
        "--pubring".into(),
        restore_pubring_path.to_str().unwrap().into(),
    ];
    if matches!(scenario.input_format_mode, InputFormatMode::Explicit) {
        res_args.push("--input-format".into());
        res_args.push(match effective_transport {
            BackupTransport::Raw => "raw".into(),
            BackupTransport::Base16Canonical
            | BackupTransport::Base16Mode1MessyWrapped
            | BackupTransport::Base16Mode2Unnumbered
            | BackupTransport::Base16Mode3PureHex
            | BackupTransport::Base16WithParityDamaged => "base16".into(),
        });
    }
    if matches!(scenario.restore_out_encoding, OutputWireEncoding::Binary) {
        res_args.push("--binary".into());
    }
    if scenario.restore_via_stdin {
        res_args.extend(["-o".into(), restored_file.to_str().unwrap().into()]);
    } else {
        res_args.extend(["--secrets".into(), transport_file.to_str().unwrap().into()]);
    }

    let res_refs: Vec<&str> = res_args.iter().map(String::as_str).collect();
    let res_out = run_paperkey6(
        &res_refs,
        scenario
            .restore_via_stdin
            .then_some(transport_bytes.as_slice()),
    );
    if !res_out.status.success() {
        return Err(format!(
            "paperkey6 restore failed: {}",
            String::from_utf8_lossy(&res_out.stderr)
        ));
    }
    let res_stderr = String::from_utf8_lossy(&res_out.stderr);
    if selected_has_unencrypted && !res_stderr.contains("UNENCRYPTED") {
        return Err(format!(
            "restore missing UNENCRYPTED warning on stderr: {res_stderr}"
        ));
    }
    if !selected_has_unencrypted && res_stderr.contains("UNENCRYPTED") {
        return Err(format!(
            "restore emitted unexpected UNENCRYPTED warning: {res_stderr}"
        ));
    }

    let restored_raw_output = if scenario.restore_via_stdin {
        fs::read(&restored_file).unwrap()
    } else {
        fs::write(&restored_file, &res_out.stdout).unwrap();
        res_out.stdout
    };

    // Verify output format matches --binary vs armored.
    let starts_with_armor =
        restored_raw_output.starts_with(b"-----BEGIN PGP PRIVATE KEY BLOCK-----");
    match scenario.restore_out_encoding {
        OutputWireEncoding::Armored if !starts_with_armor => {
            return Err("expected ASCII-armored restore output".into());
        }
        OutputWireEncoding::Binary if starts_with_armor => {
            return Err("expected binary restore output, got ASCII armor".into());
        }
        _ => {}
    }

    let restored_bin = decode_maybe_armored(&restored_raw_output)
        .map_err(|e| format!("decode restored TSK failed: {e}"))?;

    // 7. Oracle Layer 2: Byte-for-byte & Structural Packet Equivalence.
    if effective_selection == ExtractSelection::All
        && !pubring_did_evolve
        && restored_bin != orig_tsk_bin
    {
        return Err(format!(
            "bit-for-bit mismatch on full restore (orig {} B vs restored {} B)",
            orig_tsk_bin.len(),
            restored_bin.len()
        ));
    }

    let restored_snap = inspect_openpgp_bytes(&restored_bin)?;
    if restored_snap.primary_fpr != pre_snap.primary_fpr {
        return Err("restored primary fingerprint mismatch".into());
    }
    if restored_snap.primary_has_secret != expected_primary_restored {
        return Err(format!(
            "primary secret presence mismatch: expected {expected_primary_restored}, got {}",
            restored_snap.primary_has_secret
        ));
    }
    let actual_secret_subkeys: BTreeSet<String> = restored_snap
        .subkeys
        .iter()
        .filter(|s| s.has_secret)
        .map(|s| s.fpr.clone())
        .collect();
    if actual_secret_subkeys != expected_subkey_fprs {
        return Err(format!(
            "restored subkey set mismatch: expected {expected_subkey_fprs:?}, got {actual_secret_subkeys:?}"
        ));
    }

    // Verify all auxiliary non-key packets in restored TSK match target pubring verbatim.
    let pub_bin = decode_maybe_armored(&fs::read(&target_pub_path).unwrap())
        .map_err(|e| format!("decode target pubring: {e}"))?;
    let pub_aux: Vec<(u8, &[u8])> = parse_packets(&pub_bin)
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter(|p| !matches!(p.tag, TAG_PUBLIC_KEY | TAG_PUBLIC_SUBKEY))
        .map(|p| (p.tag, p.raw))
        .collect();
    let res_aux: Vec<(u8, &[u8])> = parse_packets(&restored_bin)
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter(|p| {
            !matches!(
                p.tag,
                TAG_PUBLIC_KEY | TAG_SECRET_KEY | TAG_PUBLIC_SUBKEY | TAG_SECRET_SUBKEY
            )
        })
        .map(|p| (p.tag, p.raw))
        .collect();
    if pub_aux != res_aux {
        return Err("auxiliary non-key packets differ between pubring and restored TSK".into());
    }

    // 8. Oracle Layer 3: Round-trip Idempotency (re-extracting from restored TSK == original raw PK6).
    let mut re_ext_args = vec!["extract", "-f", "raw", restored_file.to_str().unwrap()];
    if selected_has_unencrypted {
        re_ext_args.push("--allow-unencrypted");
    }
    let re_ext_out = run_paperkey6(&re_ext_args, None);
    if !re_ext_out.status.success() {
        return Err(format!(
            "re-extract from restored TSK failed: {}",
            String::from_utf8_lossy(&re_ext_out.stderr)
        ));
    }
    if re_ext_out.stdout != *canonical_raw {
        return Err("re-extracted PK6 raw bytes differ from original backup".into());
    }

    // 9. Oracle Layer 4: Real Cryptographic Verification via `sq`.
    day += 1;
    let verify_time = iso_day(day);

    // 9a. Import into a fresh isolated `sq` key store & inspect.
    let fresh_home = tmp.path().join("fresh-sq-home");
    fs::create_dir_all(&fresh_home).unwrap();
    run_sq_checked(&[
        "--home".into(),
        fresh_home.to_str().unwrap().into(),
        "--batch".into(),
        "--time".into(),
        verify_time.clone(),
        "key".into(),
        "import".into(),
        restored_file.to_str().unwrap().into(),
    ])?;

    let sq_info = sq_inspect_info(&restored_file, &verify_time)?;
    let pub_sq_info = sq_inspect_info(&target_pub_path, &verify_time)?;

    // 9b. Cryptographically unlock & verify EVERY restored secret key (primary + every restored subkey)
    //     by stripping/re-protecting its password on a throwaway copy — this proves AEAD/S2K/AAD integrity
    //     even for auth-only, older, or revoked keys!
    let mut all_restored_keys: Vec<(String, bool)> = Vec::new();
    if restored_snap.primary_has_secret {
        all_restored_keys.push((
            restored_snap.primary_fpr.clone(),
            restored_snap.primary_unencrypted,
        ));
    }
    for s in &restored_snap.subkeys {
        if s.has_secret {
            all_restored_keys.push((s.fpr.clone(), s.unencrypted));
        }
    }
    for (idx, (fpr, is_unenc)) in all_restored_keys.iter().enumerate() {
        let probe_out = tmp.path().join(format!("unlock_probe_{idx}.asc"));
        if !is_unenc {
            // Wrong password MUST fail to unlock an encrypted restored key.
            let bad = Command::new("sq")
                .args([
                    "--home",
                    "none",
                    "--batch",
                    "--password-file",
                    &wrong_pw_s,
                    "key",
                    "subkey",
                    "password",
                    "--cert-file",
                    restored_file.to_str().unwrap(),
                    "--key",
                    fpr,
                    "--clear-password",
                    "--output",
                    probe_out.to_str().unwrap(),
                ])
                .output()
                .map_err(|e| format!("spawn sq wrong-pw probe: {e}"))?;
            if bad.status.success() {
                return Err(format!(
                    "expected wrong password to fail unlocking restored key {fpr}"
                ));
            }
            // Correct password MUST succeed!
            run_sq_checked(&[
                "--home".into(),
                "none".into(),
                "--batch".into(),
                "--password-file".into(),
                pw1_s.clone(),
                "--password-file".into(),
                pw2_s.clone(),
                "key".into(),
                "subkey".into(),
                "password".into(),
                "--cert-file".into(),
                restored_file.to_str().unwrap().into(),
                "--key".into(),
                fpr.clone(),
                "--clear-password".into(),
                "--output".into(),
                probe_out.to_str().unwrap().into(),
            ])?;
        } else {
            // Unencrypted key: setting a new password without --password-file must succeed.
            run_sq_checked(&[
                "--home".into(),
                "none".into(),
                "--batch".into(),
                "key".into(),
                "subkey".into(),
                "password".into(),
                "--cert-file".into(),
                restored_file.to_str().unwrap().into(),
                "--key".into(),
                fpr.clone(),
                "--new-password-file".into(),
                pw1_s.clone(),
                "--output".into(),
                probe_out.to_str().unwrap().into(),
            ])?;
        }
    }

    // 9c. Primary certification test: add a new User ID using the restored primary key.
    if expected_primary_restored && !sq_info.primary_revoked {
        let cert_test_out = tmp.path().join("certified_after_restore.asc");
        run_sq_checked(&[
            "--home".into(),
            "none".into(),
            "--batch".into(),
            "--time".into(),
            verify_time.clone(),
            "--password-file".into(),
            pw1_s.clone(),
            "--password-file".into(),
            pw2_s.clone(),
            "key".into(),
            "userid".into(),
            "add".into(),
            "--cert-file".into(),
            restored_file.to_str().unwrap().into(),
            "--email".into(),
            format!("verified-primary-{case_id}@example.org"),
            "--output".into(),
            cert_test_out.to_str().unwrap().into(),
        ])?;
    }

    // 9d. Active signing subkey test: sign & verify.
    let has_active_restored_signer = !sq_info.primary_revoked
        && sq_info
            .subkey_caps
            .values()
            .any(|s| s.has_secret && s.can_sign && !s.revoked);
    if has_active_restored_signer {
        let msg = tmp.path().join("sign_msg.txt");
        let sig = tmp.path().join("sign_msg.sig");
        fs::write(&msg, format!("paperkey6 blackbox sign test #{case_id}\n")).unwrap();
        run_sq_checked(&[
            "--home".into(),
            "none".into(),
            "--batch".into(),
            "--time".into(),
            verify_time.clone(),
            "--password-file".into(),
            pw1_s.clone(),
            "--password-file".into(),
            pw2_s.clone(),
            "sign".into(),
            "--signer-file".into(),
            restored_file.to_str().unwrap().into(),
            "--signature-file".into(),
            sig.to_str().unwrap().into(),
            msg.to_str().unwrap().into(),
        ])?;
        run_sq_checked(&[
            "--home".into(),
            "none".into(),
            "--batch".into(),
            "--time".into(),
            verify_time.clone(),
            "verify".into(),
            "--signer-file".into(),
            target_pub_path.to_str().unwrap().into(),
            "--signature-file".into(),
            sig.to_str().unwrap().into(),
            msg.to_str().unwrap().into(),
        ])?;
    }

    // 9e. Active encryption subkey test: encrypt to target pubring & decrypt with restored key
    //     whenever every active encryption subkey on target_pubring has its secret restored.
    let active_pub_enc_fprs: BTreeSet<String> = pub_sq_info
        .subkey_caps
        .iter()
        .filter(|(_, s)| s.can_encrypt && !s.revoked)
        .map(|(fpr, _)| fpr.clone())
        .collect();
    if !sq_info.primary_revoked
        && !active_pub_enc_fprs.is_empty()
        && active_pub_enc_fprs
            .iter()
            .all(|fpr| actual_secret_subkeys.contains(fpr))
    {
        let msg = tmp.path().join("enc_msg.txt");
        let ct = tmp.path().join("enc_msg.pgp");
        let pt = tmp.path().join("enc_msg.dec");
        let payload = format!("paperkey6 blackbox encrypt test #{case_id}\n");
        fs::write(&msg, &payload).unwrap();
        run_sq_checked(&[
            "--home".into(),
            "none".into(),
            "--batch".into(),
            "--time".into(),
            verify_time.clone(),
            "encrypt".into(),
            "--for-file".into(),
            target_pub_path.to_str().unwrap().into(),
            "--without-signature".into(),
            "--output".into(),
            ct.to_str().unwrap().into(),
            msg.to_str().unwrap().into(),
        ])?;
        run_sq_checked(&[
            "--home".into(),
            "none".into(),
            "--batch".into(),
            "--time".into(),
            verify_time,
            "--password-file".into(),
            pw1_s,
            "--password-file".into(),
            pw2_s,
            "decrypt".into(),
            "--recipient-file".into(),
            restored_file.to_str().unwrap().into(),
            "--output".into(),
            pt.to_str().unwrap().into(),
            ct.to_str().unwrap().into(),
        ])?;
        let decrypted = fs::read_to_string(&pt).unwrap();
        if decrypted != payload {
            return Err("decrypted plaintext mismatch".into());
        }
    }

    // 9f. Negative sanity: passing restored TSK as --pubring must be rejected.
    let bad_pub = run_paperkey6(
        &["restore", "--pubring", restored_file.to_str().unwrap()],
        Some(&canonical_raw),
    );
    if bad_pub.status.success() {
        return Err("expected restore to reject TSK passed as --pubring".into());
    }

    Ok(RunOutcome { runtime_features })
}

// ---------------------------------------------------------------------------
// Automatic Failure Shrinking
// ---------------------------------------------------------------------------

fn shrink_failing_scenario(failing: &Scenario, orig_err: &str) -> (Scenario, String) {
    let mut best = failing.clone();
    let mut best_err = orig_err.to_string();
    let mut shrink_id = 90_000usize;

    // 1. Try dropping pubring evolution.
    if best.pubring_evolve != PubringEvolve::None {
        let mut cand = best.clone();
        cand.pubring_evolve = PubringEvolve::None;
        shrink_id += 1;
        if let Err(e) = execute_and_verify(&cand, shrink_id) {
            best = cand;
            best_err = e;
        }
    }

    // 2. Greedily remove unnecessary pre_ops from the end backwards.
    let mut i = best.pre_ops.len();
    while i > 0 {
        i -= 1;
        let mut cand = best.clone();
        cand.pre_ops.remove(i);
        shrink_id += 1;
        if let Err(e) = execute_and_verify(&cand, shrink_id) {
            best = cand;
            best_err = e;
        }
    }

    // 3. Simplify algorithms to fastest v6 pair if failure is algorithm-independent.
    if best.init.sign_alg != SignAlg::Ed25519 || best.init.enc_alg != EncAlg::X25519 {
        let mut cand = best.clone();
        cand.init.sign_alg = SignAlg::Ed25519;
        cand.init.enc_alg = EncAlg::X25519;
        shrink_id += 1;
        if let Err(e) = execute_and_verify(&cand, shrink_id) {
            best = cand;
            best_err = e;
        }
    }

    // 4. Simplify transport / wire encodings.
    if best.backup_transport != BackupTransport::Raw {
        let mut cand = best.clone();
        cand.backup_transport = BackupTransport::Raw;
        cand.tsk_encoding = InputWireEncoding::Armored;
        cand.pubring_encoding = InputWireEncoding::Armored;
        cand.restore_out_encoding = OutputWireEncoding::Armored;
        shrink_id += 1;
        if let Err(e) = execute_and_verify(&cand, shrink_id) {
            best = cand;
            best_err = e;
        }
    }

    (best, best_err)
}

// ---------------------------------------------------------------------------
// Unified Coverage-Guided Runner
// ---------------------------------------------------------------------------

fn run_coverage_guided_blackbox(default_cases: usize) {
    if !sq_available() {
        eprintln!("skipping coverage-guided blackbox test: `sq` binary not found in PATH");
        return;
    }

    let seed = std::env::var("PAPERKEY6_BB_SEED")
        .ok()
        .and_then(|s| {
            let s = s.trim();
            if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                u64::from_str_radix(hex, 16).ok()
            } else {
                s.parse::<u64>().ok()
            }
        })
        .unwrap_or(DEFAULT_SEED);

    let max_cases = std::env::var("PAPERKEY6_BB_CASES")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(default_cases);

    let mut rng = Rng::new(seed);
    let mut covered: HashSet<Feature> = HashSet::new();

    // Pre-select all scenarios deterministically using greedy unseen-feature scoring
    // (independent of execution order, enabling bounded parallel execution).
    let mut plan: Vec<(usize, Scenario)> = Vec::with_capacity(max_cases);
    for case_idx in 0..max_cases {
        let mut best_cand = Scenario::random_candidate(&mut rng, case_idx);
        let mut best_score = best_cand.score(&covered);
        for _ in 1..CANDIDATE_POOL {
            let cand = Scenario::random_candidate(&mut rng, case_idx);
            let sc = cand.score(&covered);
            if sc > best_score {
                best_score = sc;
                best_cand = cand;
            }
        }
        for f in best_cand.static_features() {
            covered.insert(f);
        }
        plan.push((case_idx, best_cand));
    }

    // Execute scenarios in parallel across bounded workers (cap at 6 to keep Argon2 RAM modest).
    let default_workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 6);
    let workers = std::env::var("PAPERKEY6_BB_JOBS")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .map(|n| n.max(1))
        .unwrap_or(default_workers)
        .min(max_cases.max(1));

    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    let results: std::sync::Mutex<Vec<(usize, Result<RunOutcome, String>)>> =
        std::sync::Mutex::new(Vec::with_capacity(max_cases));

    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                loop {
                    let i = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if i >= plan.len() {
                        break;
                    }
                    let (case_idx, ref scenario) = plan[i];
                    let res = execute_and_verify(scenario, case_idx);
                    results.lock().unwrap().push((case_idx, res));
                }
            });
        }
    });

    let mut outcomes = results.into_inner().unwrap();
    outcomes.sort_by_key(|(idx, _)| *idx);

    let mut unique_skeletons = 0usize;
    for (case_idx, res) in outcomes {
        match res {
            Ok(outcome) => {
                for rf in outcome.runtime_features {
                    if matches!(rf, Feature::RuntimePacketSkeleton(_)) && !covered.contains(&rf) {
                        unique_skeletons += 1;
                    }
                    covered.insert(rf);
                }
            }
            Err(err) => {
                let (_, ref failed_scenario) = plan[case_idx];
                eprintln!(
                    "Case #{case_idx} failed (seed=0x{seed:016X}); running automatic shrinking..."
                );
                let (minimal, min_err) = shrink_failing_scenario(failed_scenario, &err);
                panic!(
                    "Coverage-guided black-box failure!\n\
                     seed: 0x{seed:016X}, case: #{case_idx}\n\
                     --- Minimal Reproducer Scenario ---\n\
                     {minimal:#?}\n\
                     --- Failure ---\n\
                     {min_err}\n\
                     --- Original Scenario ---\n\
                     {failed_scenario:#?}\n\
                     --- Original Failure ---\n\
                     {err}"
                );
            }
        }
    }

    let covered_sign_algs = SignAlg::ALL
        .iter()
        .filter(|&&a| covered.contains(&Feature::SignAlg(a)))
        .count();
    let covered_enc_algs = EncAlg::ALL
        .iter()
        .filter(|&&a| covered.contains(&Feature::EncAlg(a)))
        .count();
    let covered_ops = OpKind::ALL
        .iter()
        .filter(|&&k| covered.contains(&Feature::Op(k)))
        .count();

    let hit_mixed_enc = covered.contains(&Feature::RuntimeMixedEncryption);
    let hit_offline_pri = covered.contains(&Feature::RuntimeOfflinePrimary);
    let hit_partial_sub = covered.contains(&Feature::RuntimePartialSubkeyTsk);
    let hit_bound_foreign = covered.contains(&Feature::RuntimeBoundForeignKey);
    let hit_3p_approval = covered.contains(&Feature::RuntimeThirdPartyApproval);

    eprintln!(
        "[sq_coverage_blackbox] seed=0x{seed:016X} cases={max_cases} jobs={workers} | \
         sign_algs={covered_sign_algs}/{} enc_algs={covered_enc_algs}/{} ops={covered_ops}/{} \
         mixed_enc={hit_mixed_enc} offline_pri={hit_offline_pri} partial_sub={hit_partial_sub} \
         bound_foreign={hit_bound_foreign} 3p_approval={hit_3p_approval} \
         unique_packet_skeletons={unique_skeletons} total_features={}",
        SignAlg::ALL.len(),
        EncAlg::ALL.len(),
        OpKind::ALL.len(),
        covered.len()
    );

    // Ensure the default suite covers all 16 v6 signing algorithms, all 13 v6 encryption algorithms,
    // all 15 lifecycle mutation kinds, all 5 backup transport modes, and all 3 input wire encodings.
    let covered_transports = BackupTransport::ALL
        .iter()
        .filter(|&&t| covered.contains(&Feature::BackupTransport(t)))
        .count();
    let covered_input_wires = InputWireEncoding::ALL
        .iter()
        .filter(|&&w| covered.contains(&Feature::TskEncoding(w)))
        .count();
    if max_cases >= DEFAULT_CASES {
        assert_eq!(
            covered_sign_algs,
            SignAlg::ALL.len(),
            "expected all v6 signing algorithms to be covered"
        );
        assert_eq!(
            covered_enc_algs,
            EncAlg::ALL.len(),
            "expected all v6 encryption algorithms to be covered"
        );
        assert_eq!(
            covered_ops,
            OpKind::ALL.len(),
            "expected all 15 sq/RFC9580 lifecycle operations to be covered"
        );
        assert_eq!(
            covered_transports,
            BackupTransport::ALL.len(),
            "expected all 5 backup transport modes (Mode 1/2/3 + raw) to be covered"
        );
        assert_eq!(
            covered_input_wires,
            InputWireEncoding::ALL.len(),
            "expected all 3 input wire encodings (Armored, CustomNoCrc, Binary) to be covered"
        );
        assert!(
            hit_bound_foreign,
            "expected cross-certificate subkey binding to execute at least once"
        );
        assert!(
            hit_3p_approval,
            "expected third-party vouch + 0x16 approval to execute at least once"
        );
    }
}

/// Verify that a real `sq`-created mixed v6 primary + v4 bound subkey certificate is cleanly rejected
/// on extract (both full and --primary-only) and restore --pubring (RFC 9580 §5.5.2.3 forbids mixed v6/v4).
#[test]
fn rejects_sq_v6_primary_with_bound_v4_subkey() {
    if !sq_available() {
        return;
    }
    let tmp = TempDir::new("v6-with-v4-sub");
    let home = tmp.path().join("sq-home");
    fs::create_dir_all(&home).unwrap();
    let home_s = home.to_str().unwrap();

    let v6_tsk = tmp.path().join("v6.asc");
    let v6_rev = tmp.path().join("v6.rev");
    let v4_tsk = tmp.path().join("v4.asc");
    let v4_rev = tmp.path().join("v4.rev");

    run_sq(&[
        "--home",
        home_s,
        "--batch",
        "--time",
        "2026-01-10T00:00:00Z",
        "key",
        "generate",
        "--own-key",
        "--email",
        "v6@example.org",
        "--profile",
        "rfc9580",
        "--without-password",
        "--output",
        v6_tsk.to_str().unwrap(),
        "--rev-cert",
        v6_rev.to_str().unwrap(),
    ]);
    run_sq(&[
        "--home",
        home_s,
        "--batch",
        "--time",
        "2026-01-01T00:00:00Z",
        "key",
        "generate",
        "--own-key",
        "--email",
        "v4@example.org",
        "--profile",
        "rfc4880",
        "--without-password",
        "--output",
        v4_tsk.to_str().unwrap(),
        "--rev-cert",
        v4_rev.to_str().unwrap(),
    ]);
    run_sq(&[
        "--home",
        home_s,
        "--batch",
        "key",
        "import",
        v4_tsk.to_str().unwrap(),
    ]);
    run_sq(&[
        "--home",
        home_s,
        "--batch",
        "key",
        "import",
        v6_tsk.to_str().unwrap(),
    ]);

    let v4_info = sq_inspect_info(&v4_tsk, "2026-01-15T00:00:00Z").unwrap();
    let v4_sub_fpr = v4_info.subkey_caps.keys().next().unwrap().clone();

    let mixed_tsk = tmp.path().join("mixed_v6_v4.asc");
    run_sq(&[
        "--home",
        home_s,
        "--batch",
        "--time",
        "2026-01-15T00:00:00Z",
        "key",
        "subkey",
        "bind",
        "--cert-file",
        v6_tsk.to_str().unwrap(),
        "--key",
        &v4_sub_fpr,
        "--output",
        mixed_tsk.to_str().unwrap(),
    ]);

    // Extract must reject the mixed v6+v4 cert both normally and with --primary-only.
    for extra in [&[][..], &["--primary-only"][..]] {
        let mut args = vec!["extract", "--allow-unencrypted"];
        args.extend_from_slice(extra);
        args.push(mixed_tsk.to_str().unwrap());
        let out = run_paperkey6(&args, None);
        assert!(
            !out.status.success(),
            "expected mixed v6+v4 extract to fail"
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("unsupported OpenPGP v4"),
            "unexpected stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Restore onto a mixed v6+v4 pubring must also reject it.
    let v6_backup = run_paperkey6(
        &[
            "extract",
            "--primary-only",
            "--allow-unencrypted",
            "-f",
            "raw",
            v6_tsk.to_str().unwrap(),
        ],
        None,
    );
    assert!(v6_backup.status.success());

    let mixed_pub = tmp.path().join("mixed_pub.asc");
    run_sq(&[
        "--home",
        "none",
        "--batch",
        "key",
        "delete",
        "--cert-file",
        mixed_tsk.to_str().unwrap(),
        "--output",
        mixed_pub.to_str().unwrap(),
    ]);
    let res = run_paperkey6(
        &["restore", "--pubring", mixed_pub.to_str().unwrap()],
        Some(&v6_backup.stdout),
    );
    assert!(!res.status.success());
    assert!(String::from_utf8_lossy(&res.stderr).contains("unsupported OpenPGP v4"));
}

/// Verify that a multi-certificate `sq keyring merge` bundle is rejected by both extract and restore.
#[test]
fn rejects_sq_multi_cert_keyring_on_extract_and_restore() {
    if !sq_available() {
        return;
    }
    let tmp = TempDir::new("multi-cert-reject");
    let k1 = tmp.path().join("k1.asc");
    let r1 = tmp.path().join("k1.rev");
    let k2 = tmp.path().join("k2.asc");
    let r2 = tmp.path().join("k2.rev");

    for (k, r, email) in [(&k1, &r1, "c1@example.org"), (&k2, &r2, "c2@example.org")] {
        run_sq(&[
            "--home",
            "none",
            "--batch",
            "key",
            "generate",
            "--own-key",
            "--email",
            email,
            "--profile",
            "rfc9580",
            "--without-password",
            "--output",
            k.to_str().unwrap(),
            "--rev-cert",
            r.to_str().unwrap(),
        ]);
    }

    let multi_tsk = tmp.path().join("multi_tsk.asc");
    run_sq(&[
        "--home",
        "none",
        "--batch",
        "keyring",
        "merge",
        k1.to_str().unwrap(),
        k2.to_str().unwrap(),
        "--output",
        multi_tsk.to_str().unwrap(),
    ]);

    let ext = run_paperkey6(
        &[
            "extract",
            "--allow-unencrypted",
            multi_tsk.to_str().unwrap(),
        ],
        None,
    );
    assert!(!ext.status.success());
    assert!(
        String::from_utf8_lossy(&ext.stderr).contains("multiple"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&ext.stderr)
    );

    let b1 = run_paperkey6(
        &[
            "extract",
            "--allow-unencrypted",
            "-f",
            "raw",
            k1.to_str().unwrap(),
        ],
        None,
    );
    assert!(b1.status.success());

    let p1 = tmp.path().join("p1.asc");
    let p2 = tmp.path().join("p2.asc");
    let multi_pub = tmp.path().join("multi_pub.asc");
    run_sq(&[
        "--home",
        "none",
        "--batch",
        "key",
        "delete",
        "--cert-file",
        k1.to_str().unwrap(),
        "--output",
        p1.to_str().unwrap(),
    ]);
    run_sq(&[
        "--home",
        "none",
        "--batch",
        "key",
        "delete",
        "--cert-file",
        k2.to_str().unwrap(),
        "--output",
        p2.to_str().unwrap(),
    ]);
    // Concatenate p1 || p2 in deterministic order (p1 first) so restore matches p1's primary
    // fingerprint and then MUST fail specifically with `MultipleCertificates` upon reaching p2!
    let mut multi_pub_bin = decode_maybe_armored(&fs::read(&p1).unwrap()).unwrap();
    multi_pub_bin.extend_from_slice(&decode_maybe_armored(&fs::read(&p2).unwrap()).unwrap());
    fs::write(&multi_pub, &multi_pub_bin).unwrap();

    let res = run_paperkey6(
        &["restore", "--pubring", multi_pub.to_str().unwrap()],
        Some(&b1.stdout),
    );
    assert!(!res.status.success());
    assert!(
        String::from_utf8_lossy(&res.stderr).contains("multiple"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );
}

/// Verify cross-certificate subkey migration safety:
/// 1. Backing up subkey S under Cert A and attempting to restore directly onto Cert B's pubring
///    (even after S is bound to Cert B) MUST fail with primary fingerprint mismatch.
/// 2. Taking a fresh backup of Cert B (with S bound and detached from A) restores cleanly and passes
///    real cryptographic encrypt/decrypt using the migrated subkey S.
#[test]
fn cross_primary_subkey_migration_rejection_and_valid_rebackup() {
    if !sq_available() {
        return;
    }
    let tmp = TempDir::new("subkey-migration");
    let home = tmp.path().join("sq-home");
    fs::create_dir_all(&home).unwrap();
    let home_s = home.to_str().unwrap();

    let pw_a = tmp.path().join("pw_a.txt");
    let pw_b = tmp.path().join("pw_b.txt");
    fs::write(&pw_a, "old-cert-a-passphrase").unwrap();
    fs::write(&pw_b, "new-pqc-cert-b-passphrase").unwrap();

    let cert_a = tmp.path().join("a.asc");
    let rev_a = tmp.path().join("a.rev");
    let cert_b = tmp.path().join("b.asc");
    let rev_b = tmp.path().join("b.rev");

    run_sq(&[
        "--home",
        home_s,
        "--batch",
        "--time",
        "2025-06-01T00:00:00Z",
        "key",
        "generate",
        "--own-key",
        "--email",
        "old-a@example.org",
        "--profile",
        "rfc9580",
        "--signing-algorithm",
        "ed25519",
        "--encryption-algorithm",
        "x25519",
        "--cannot-sign",
        "--cannot-authenticate",
        "--can-encrypt",
        "universal",
        "--new-password-file",
        pw_a.to_str().unwrap(),
        "--output",
        cert_a.to_str().unwrap(),
        "--rev-cert",
        rev_a.to_str().unwrap(),
    ]);
    run_sq(&[
        "--home",
        home_s,
        "--batch",
        "--time",
        "2026-01-10T00:00:00Z",
        "key",
        "generate",
        "--own-key",
        "--email",
        "new-b@example.org",
        "--profile",
        "rfc9580",
        "--signing-algorithm",
        "mldsa65-ed25519",
        "--cannot-sign",
        "--cannot-authenticate",
        "--cannot-encrypt",
        "--new-password-file",
        pw_b.to_str().unwrap(),
        "--output",
        cert_b.to_str().unwrap(),
        "--rev-cert",
        rev_b.to_str().unwrap(),
    ]);

    let snap_a = inspect_openpgp_bytes(&fs::read(&cert_a).unwrap()).unwrap();
    let sub_s_fpr = snap_a.subkeys[0].fpr.clone();

    // Backup subkey S under Cert A.
    let backup_a_sub_s = run_paperkey6(
        &[
            "extract",
            "--key",
            &sub_s_fpr[..16],
            "-f",
            "raw",
            cert_a.to_str().unwrap(),
        ],
        None,
    );
    assert!(backup_a_sub_s.status.success());

    // Bind subkey S from Cert A onto new PQC Cert B.
    run_sq(&[
        "--home",
        home_s,
        "--batch",
        "key",
        "import",
        cert_a.to_str().unwrap(),
    ]);
    run_sq(&[
        "--home",
        home_s,
        "--batch",
        "key",
        "import",
        cert_b.to_str().unwrap(),
    ]);
    let cert_b_bound = tmp.path().join("b_bound.asc");
    run_sq(&[
        "--home",
        home_s,
        "--batch",
        "--time",
        "2026-01-11T00:00:00Z",
        "--password-file",
        pw_a.to_str().unwrap(),
        "--password-file",
        pw_b.to_str().unwrap(),
        "key",
        "subkey",
        "bind",
        "--cert-file",
        cert_b.to_str().unwrap(),
        "--key",
        &sub_s_fpr,
        "--output",
        cert_b_bound.to_str().unwrap(),
    ]);

    let pub_b_bound = tmp.path().join("pub_b_bound.asc");
    run_sq(&[
        "--home",
        "none",
        "--batch",
        "key",
        "delete",
        "--cert-file",
        cert_b_bound.to_str().unwrap(),
        "--output",
        pub_b_bound.to_str().unwrap(),
    ]);

    // 1. Attempting to restore Cert A's backup directly onto Cert B's pubring MUST fail.
    let cross_res = run_paperkey6(
        &["restore", "--pubring", pub_b_bound.to_str().unwrap()],
        Some(&backup_a_sub_s.stdout),
    );
    assert!(!cross_res.status.success());
    assert!(
        String::from_utf8_lossy(&cross_res.stderr).contains("fingerprint mismatch"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&cross_res.stderr)
    );

    // 2. Fresh backup of Cert B (containing migrated subkey S) restores bit-for-bit and decrypts!
    let backup_b = run_paperkey6(&["extract", cert_b_bound.to_str().unwrap()], None);
    assert!(backup_b.status.success());
    let restored_b = tmp.path().join("restored_b.asc");
    let ok_res = run_paperkey6(
        &[
            "restore",
            "--pubring",
            pub_b_bound.to_str().unwrap(),
            "-o",
            restored_b.to_str().unwrap(),
        ],
        Some(&backup_b.stdout),
    );
    assert!(
        ok_res.status.success(),
        "restore of migrated cert B failed: {}",
        String::from_utf8_lossy(&ok_res.stderr)
    );
    assert_eq!(
        decode_maybe_armored(&fs::read(&restored_b).unwrap()).unwrap(),
        decode_maybe_armored(&fs::read(&cert_b_bound).unwrap()).unwrap()
    );

    let msg = tmp.path().join("msg.txt");
    let ct = tmp.path().join("msg.pgp");
    let pt = tmp.path().join("msg.dec");
    fs::write(&msg, b"migrated subkey decryption check\n").unwrap();
    run_sq(&[
        "--home",
        "none",
        "--batch",
        "--time",
        "2026-01-12T00:00:00Z",
        "encrypt",
        "--for-file",
        pub_b_bound.to_str().unwrap(),
        "--without-signature",
        "--output",
        ct.to_str().unwrap(),
        msg.to_str().unwrap(),
    ]);
    run_sq(&[
        "--home",
        "none",
        "--batch",
        "--time",
        "2026-01-12T00:00:00Z",
        "--password-file",
        pw_a.to_str().unwrap(),
        "--password-file",
        pw_b.to_str().unwrap(),
        "decrypt",
        "--recipient-file",
        restored_b.to_str().unwrap(),
        "--output",
        pt.to_str().unwrap(),
        ct.to_str().unwrap(),
    ]);
    assert_eq!(
        fs::read(&pt).unwrap(),
        b"migrated subkey decryption check\n"
    );
}

/// Verify that legacy OpenPGP v4 keys generated by real `sq --profile rfc4880` are rejected.
#[test]
fn rejects_sq_v4_key() {
    if !sq_available() {
        return;
    }
    let tmp = TempDir::new("v4-reject");
    let priv_file = tmp.path().join("v4.asc");
    let rev_file = tmp.path().join("v4.rev");
    run_sq(&[
        "--home",
        "none",
        "--batch",
        "key",
        "generate",
        "--own-key",
        "--name",
        "Legacy V4",
        "--email",
        "v4@example.org",
        "--profile",
        "rfc4880",
        "--without-password",
        "--output",
        priv_file.to_str().unwrap(),
        "--rev-cert",
        rev_file.to_str().unwrap(),
    ]);

    let out = run_paperkey6(
        &[
            "extract",
            "--allow-unencrypted",
            priv_file.to_str().unwrap(),
        ],
        None,
    );
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("unsupported OpenPGP v4"));
}

/// Default CI black-box pass: covers all 16 RFC 9580 signing algorithms, all 13 encryption algorithms,
/// all 11 lifecycle mutations, wire encodings, extract subsets, pubring evolutions, and real sq crypto.
#[test]
fn sq_coverage_guided_blackbox_default() {
    run_coverage_guided_blackbox(DEFAULT_CASES);
}

/// Extended deep exploration pass (run via:
/// `cargo test --test sq_coverage_blackbox -- --ignored --nocapture`).
/// Override budget/seed with `PAPERKEY6_BB_CASES` and `PAPERKEY6_BB_SEED`.
#[test]
#[ignore]
fn sq_coverage_guided_blackbox_deep() {
    run_coverage_guided_blackbox(DEEP_CASES);
}
