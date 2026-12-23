//! What the library promises. This is the file to review.
//!
//! Everything here is specification: it is never executed. `lib.rs` proves that
//! the running code does exactly what `step` below says, and `theorems.rs`
//! proves the security properties of `step`.

use vstd::prelude::*;

verus! {

pub const MAX_SIGNERS: usize = 16;
pub const CLASSICAL_KEY_LEN: usize = 32;     // Ed25519
pub const PQ_KEY_LEN: usize = 1952;          // ML-DSA-65
pub const DOMAIN_LEN: usize = 32;
pub const DIGEST_LEN: usize = 32;

pub const MODE_CLASSICAL: u8 = 1;
pub const MODE_PQ: u8 = 2;
pub const MODE_HYBRID: u8 = 3;

pub const SCHEME_ED25519: u8 = 1;
pub const SCHEME_ML_DSA_65: u8 = 2;

/// What the host found when it checked one signer's signatures.
/// A field is ignored if the mode does not require that class.
#[derive(Clone, Copy)]
pub struct Verdict {
    pub classical: bool,
    pub pq: bool,
}

// ---------------------------------------------------------------- State

/// A key that the mode does not require is the empty sequence.
pub struct SignerS {
    pub id: u16,
    pub classical: Seq<u8>,
    pub pq: Seq<u8>,
}

pub struct AuthorityS {
    pub mode: u8,
    pub threshold: u8,
    pub signers: Seq<SignerS>,
}

pub struct StateS {
    pub domain: Seq<u8>,
    pub version: u64,
    pub last_number: u64,
    pub authority: AuthorityS,
}

pub enum CommandS {
    Authorise { number: u64, digest: Seq<u8> },
    Rotate { new: AuthorityS },
}

pub open spec fn needs_classical(mode: u8) -> bool {
    mode == MODE_CLASSICAL || mode == MODE_HYBRID
}

pub open spec fn needs_pq(mode: u8) -> bool {
    mode == MODE_PQ || mode == MODE_HYBRID
}

/// The signer has exactly the keys its mode requires.
pub open spec fn wf_signer(mode: u8, s: SignerS) -> bool {
    &&& s.classical.len() == if needs_classical(mode) { CLASSICAL_KEY_LEN as int } else { 0 }
    &&& s.pq.len() == if needs_pq(mode) { PQ_KEY_LEN as int } else { 0 }
}

/// Two signers never share an ID or a key.
pub open spec fn distinct_signers(mode: u8, a: SignerS, b: SignerS) -> bool {
    &&& a.id != b.id
    &&& needs_classical(mode) ==> a.classical != b.classical
    &&& needs_pq(mode) ==> a.pq != b.pq
}

pub open spec fn wf_authority(a: AuthorityS) -> bool {
    &&& 1 <= a.mode <= 3
    &&& 1 <= a.signers.len() <= MAX_SIGNERS
    &&& 1 <= a.threshold <= a.signers.len()
    &&& forall|i: int| 0 <= i < a.signers.len() ==> wf_signer(a.mode, #[trigger] a.signers[i])
    &&& forall|i: int, j: int| 0 <= i < j < a.signers.len() ==>
        (#[trigger] a.signers[i]).id < (#[trigger] a.signers[j]).id
        && distinct_signers(a.mode, a.signers[i], a.signers[j])
}

pub open spec fn wf_state(s: StateS) -> bool {
    s.domain.len() == DOMAIN_LEN && wf_authority(s.authority)
}

pub open spec fn wf_command(c: CommandS) -> bool {
    match c {
        CommandS::Authorise { number, digest } => digest.len() == DIGEST_LEN,
        CommandS::Rotate { new } => wf_authority(new),
    }
}

// ---------------------------------------------------------------- Approval

/// A signer approves only if every class the mode requires was valid.
pub open spec fn approves(mode: u8, v: Verdict) -> bool {
    &&& needs_classical(mode) ==> v.classical
    &&& needs_pq(mode) ==> v.pq
}

/// How many signers approve. Counts signers, not signatures.
pub open spec fn count_approvals(mode: u8, vs: Seq<Verdict>) -> nat
    decreases vs.len(),
{
    if vs.len() == 0 {
        0
    } else {
        count_approvals(mode, vs.drop_last()) + if approves(mode, vs.last()) { 1nat } else { 0nat }
    }
}

pub open spec fn has_quorum(a: AuthorityS, vs: Seq<Verdict>) -> bool {
    count_approvals(a.mode, vs) >= a.threshold
}

/// Verdicts are listed for the current signers first, then for the new signers.
pub open spec fn verdicts_needed(s: StateS, c: CommandS) -> nat {
    match c {
        CommandS::Authorise { .. } => s.authority.signers.len(),
        CommandS::Rotate { new } => s.authority.signers.len() + new.signers.len(),
    }
}

pub open spec fn current_verdicts(s: StateS, vs: Seq<Verdict>) -> Seq<Verdict> {
    vs.subrange(0, s.authority.signers.len() as int)
}

pub open spec fn new_verdicts(s: StateS, vs: Seq<Verdict>) -> Seq<Verdict> {
    vs.subrange(s.authority.signers.len() as int, vs.len() as int)
}

// ---------------------------------------------------------------- The rules

/// The whole behaviour of the library. `None` means rejected.
pub open spec fn step(s: StateS, c: CommandS, vs: Seq<Verdict>) -> Option<StateS> {
    if vs.len() != verdicts_needed(s, c) || !has_quorum(s.authority, current_verdicts(s, vs)) {
        None
    } else {
        match c {
            CommandS::Authorise { number, digest } => if number > s.last_number {
                Some(StateS { last_number: number, ..s })
            } else {
                None
            },
            CommandS::Rotate { new } => if s.version < u64::MAX
                && (needs_pq(s.authority.mode) ==> needs_pq(new.mode))
                && has_quorum(new, new_verdicts(s, vs)) {
                Some(
                    StateS {
                        domain: s.domain,
                        version: (s.version + 1) as u64,
                        last_number: 0,
                        authority: new,
                    },
                )
            } else {
                None
            },
        }
    }
}

// ---------------------------------------------------------------- Byte format

pub open spec fn be16(x: u16) -> Seq<u8> {
    seq![(x >> 8) as u8, (x & 0xff) as u8]
}

pub open spec fn be64(x: u64) -> Seq<u8> {
    seq![
        (x >> 56) as u8,
        ((x >> 48) & 0xff) as u8,
        ((x >> 40) & 0xff) as u8,
        ((x >> 32) & 0xff) as u8,
        ((x >> 24) & 0xff) as u8,
        ((x >> 16) & 0xff) as u8,
        ((x >> 8) & 0xff) as u8,
        (x & 0xff) as u8,
    ]
}

/// "VAv0GENE"
pub open spec fn tag_genesis() -> Seq<u8> {
    seq![0x56u8, 0x41, 0x76, 0x30, 0x47, 0x45, 0x4e, 0x45]
}

/// "VAv0AUTH"
pub open spec fn tag_authorise() -> Seq<u8> {
    seq![0x56u8, 0x41, 0x76, 0x30, 0x41, 0x55, 0x54, 0x48]
}

/// "VAv0ROTA"
pub open spec fn tag_rotate() -> Seq<u8> {
    seq![0x56u8, 0x41, 0x76, 0x30, 0x52, 0x4f, 0x54, 0x41]
}

pub open spec fn encode_signer(mode: u8, s: SignerS) -> Seq<u8> {
    be16(s.id)
        + (if needs_classical(mode) { seq![SCHEME_ED25519] + s.classical } else { seq![] })
        + (if needs_pq(mode) { seq![SCHEME_ML_DSA_65] + s.pq } else { seq![] })
}

pub open spec fn encode_signers(mode: u8, ss: Seq<SignerS>) -> Seq<u8>
    decreases ss.len(),
{
    if ss.len() == 0 {
        seq![]
    } else {
        encode_signers(mode, ss.drop_last()) + encode_signer(mode, ss.last())
    }
}

pub open spec fn encode_authority(a: AuthorityS) -> Seq<u8> {
    seq![a.mode, a.threshold, a.signers.len() as u8] + encode_signers(a.mode, a.signers)
}

pub open spec fn encode_genesis(domain: Seq<u8>, a: AuthorityS) -> Seq<u8> {
    tag_genesis() + domain + encode_authority(a)
}

/// The exact bytes that signers sign.
pub open spec fn encode_command(domain: Seq<u8>, version: u64, c: CommandS) -> Seq<u8> {
    match c {
        CommandS::Authorise { number, digest } =>
            tag_authorise() + domain + be64(version) + be64(number) + digest,
        CommandS::Rotate { new } =>
            tag_rotate() + domain + be64(version) + encode_authority(new),
    }
}

/// `bytes` is the command `c`, addressed to state `s`.
pub open spec fn is_command(s: StateS, c: CommandS, bytes: Seq<u8>) -> bool {
    wf_command(c) && encode_command(s.domain, s.version, c) == bytes
}

} // verus!
