//! Verified group approval that survives key rotation and algorithm failure.
//!
//! The library decides whether enough of the right people approved something.
//! It does no I/O and no cryptography: the host checks signatures and reports
//! which were valid.
//!
//! ```text
//! State::init(genesis)              -> the first state
//! state.checks(command)             -> whose signatures the host must check
//! state.step(command, verdicts)     -> the next state and what was approved, or a rejection
//! ```
//!
//! What is proved is stated in `spec.rs` and `theorems.rs`.

#![no_std]
extern crate alloc;

use alloc::vec::Vec;
use vstd::prelude::*;
use vstd::slice::{slice_subrange, slice_to_vec};

pub mod codec;
pub mod spec;
pub mod theorems;

pub use spec::Verdict;
#[cfg(verus_keep_ghost)]
use codec::*;
use spec::*;

verus! {

// ---------------------------------------------------------------- Types

/// One participant. A key that the mode does not require is empty.
pub struct Signer {
    pub id: u16,
    pub classical: Vec<u8>,
    pub pq: Vec<u8>,
}

/// Who may approve, and how many of them must.
pub struct Authority {
    pub mode: u8,
    pub threshold: u8,
    pub signers: Vec<Signer>,
}

/// What the host must remember. It can only be made by `init` and `step`.
pub struct State {
    domain: Vec<u8>,
    version: u64,
    last_number: u64,
    authority: Authority,
}

pub enum Command {
    Authorise { number: u64, digest: Vec<u8> },
    Rotate { new: Authority },
}

/// Signatures the host must check, all over the exact command bytes.
/// An empty key means that class is not required.
pub struct SignerCheck {
    /// False for a current signer, true for a signer of the proposed authority.
    pub incoming: bool,
    pub id: u16,
    pub classical: Vec<u8>,
    pub pq: Vec<u8>,
}

/// What an accepted command approved. The host must compare `digest`
/// with the hash of the thing it is about to use.
pub enum Approved {
    /// The payload with this digest was approved.
    Payload { number: u64, digest: Vec<u8> },
    /// The group changed. No payload was approved.
    NewAuthority,
}

/// Why a command was rejected. This is a hint for people and logs. Only the
/// rejection itself is proved, not that the reason is the best one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reject {
    /// Wrong length or unknown tag.
    Malformed,
    WrongDomain,
    WrongVersion,
    /// The authority breaks a rule in section 3 of the specification.
    BadAuthority,
    /// The number was already used or passed.
    OldNumber,
    /// The new mode drops post-quantum signatures.
    Downgrade,
    /// The version can't go any higher.
    VersionsExhausted,
    /// The host supplied the wrong number of verdicts.
    WrongVerdictCount,
    NoQuorum,
    NoNewQuorum,
}

impl View for Signer {
    type V = SignerS;

    open spec fn view(&self) -> SignerS {
        SignerS { id: self.id, classical: self.classical@, pq: self.pq@ }
    }
}

pub open spec fn view_signers(ss: Seq<Signer>) -> Seq<SignerS> {
    Seq::new(ss.len(), |i: int| ss[i]@)
}

impl View for Authority {
    type V = AuthorityS;

    open spec fn view(&self) -> AuthorityS {
        AuthorityS { mode: self.mode, threshold: self.threshold, signers: view_signers(self.signers@) }
    }
}

impl View for State {
    type V = StateS;

    closed spec fn view(&self) -> StateS {
        StateS {
            domain: self.domain@,
            version: self.version,
            last_number: self.last_number,
            authority: self.authority@,
        }
    }
}

impl View for Command {
    type V = CommandS;

    open spec fn view(&self) -> CommandS {
        match self {
            Command::Authorise { number, digest } => CommandS::Authorise { number: *number, digest: digest@ },
            Command::Rotate { new } => CommandS::Rotate { new: new@ },
        }
    }
}

/// `a` describes the command `c`.
pub open spec fn describes(a: Approved, c: CommandS) -> bool {
    match a {
        Approved::Payload { number, digest } => c == (CommandS::Authorise { number, digest: digest@ }),
        Approved::NewAuthority => c is Rotate,
    }
}

// ---------------------------------------------------------------- Byte helpers

fn copy(b: &[u8], from: usize, to: usize) -> (r: Vec<u8>)
    requires
        from <= to <= b@.len(),
    ensures
        r@ == b@.subrange(from as int, to as int),
{
    slice_to_vec(slice_subrange(b, from, to))
}

fn same(a: &Vec<u8>, b: &Vec<u8>) -> (r: bool)
    ensures
        r == (a@ == b@),
{
    if a.len() != b.len() {
        return false;
    }
    let mut i: usize = 0;
    while i < a.len()
        invariant
            i <= a@.len(),
            a@.len() == b@.len(),
            forall|k: int| 0 <= k < i ==> a@[k] == b@[k],
        decreases a@.len() - i,
    {
        if a[i] != b[i] {
            assert(a@[i as int] != b@[i as int]);
            return false;
        }
        i += 1;
    }
    assert(a@ =~= b@);
    true
}

fn starts_with(b: &[u8], tag: &[u8; 8]) -> (r: bool)
    requires
        b@.len() >= 8,
    ensures
        r == (b@.subrange(0, 8) == tag@),
{
    let mut i: usize = 0;
    while i < 8
        invariant
            i <= 8,
            b@.len() >= 8,
            forall|k: int| 0 <= k < i ==> b@[k] == tag@[k],
        decreases 8 - i,
    {
        if b[i] != tag[i] {
            assert(b@.subrange(0, 8)[i as int] != tag@[i as int]);
            return false;
        }
        i += 1;
    }
    assert(b@.subrange(0, 8) =~= tag@);
    true
}

fn read_u16(b: &[u8], at: usize) -> (r: u16)
    requires
        at + 2 <= b@.len(),
    ensures
        be16(r) == b@.subrange(at as int, at + 2),
{
    let (h, l) = (b[at], b[at + 1]);
    let r = ((h as u16) << 8) | (l as u16);
    assert(((((h as u16) << 8) | (l as u16)) >> 8) as u8 == h && ((((h as u16) << 8) | (l as u16)) & 0xff) as u8 == l)
        by (bit_vector);
    assert(be16(r) =~= b@.subrange(at as int, at + 2));
    r
}

fn read_u64(b: &[u8], at: usize) -> (r: u64)
    requires
        at + 8 <= b@.len(),
    ensures
        be64(r) == b@.subrange(at as int, at + 8),
{
    let (b0, b1, b2, b3) = (b[at], b[at + 1], b[at + 2], b[at + 3]);
    let (b4, b5, b6, b7) = (b[at + 4], b[at + 5], b[at + 6], b[at + 7]);
    let r = ((b0 as u64) << 56) | ((b1 as u64) << 48) | ((b2 as u64) << 40) | ((b3 as u64) << 32)
        | ((b4 as u64) << 24) | ((b5 as u64) << 16) | ((b6 as u64) << 8) | (b7 as u64);
    assert((r >> 56) as u8 == b0 && ((r >> 48) & 0xff) as u8 == b1 && ((r >> 40) & 0xff) as u8 == b2
        && ((r >> 32) & 0xff) as u8 == b3 && ((r >> 24) & 0xff) as u8 == b4 && ((r >> 16) & 0xff) as u8 == b5
        && ((r >> 8) & 0xff) as u8 == b6 && (r & 0xff) as u8 == b7) by (bit_vector)
        requires r == ((b0 as u64) << 56) | ((b1 as u64) << 48) | ((b2 as u64) << 40) | ((b3 as u64) << 32)
            | ((b4 as u64) << 24) | ((b5 as u64) << 16) | ((b6 as u64) << 8) | (b7 as u64);
    assert(be64(r) =~= b@.subrange(at as int, at + 8));
    r
}

// ---------------------------------------------------------------- Parsing

fn classical_required(mode: u8) -> (r: bool)
    ensures
        r == needs_classical(mode),
{
    mode == MODE_CLASSICAL || mode == MODE_HYBRID
}

fn pq_required(mode: u8) -> (r: bool)
    ensures
        r == needs_pq(mode),
{
    mode == MODE_PQ || mode == MODE_HYBRID
}

/// Reads one signer. Fails only if the bytes are not a well-formed signer.
fn parse_signer(b: &[u8], at: usize, mode: u8, Ghost(chunk): Ghost<Seq<u8>>) -> (r: Option<Signer>)
    requires
        at + signer_len(mode) <= b@.len(),
        chunk == b@.subrange(at as int, at + signer_len(mode)),
    ensures
        match r {
            Some(s) => wf_signer(mode, s@) && encode_signer(mode, s@) == chunk,
            None => forall|s: SignerS| wf_signer(mode, s) ==> #[trigger] encode_signer(mode, s) != chunk,
        },
{
    assert(b@.len() == b.len());  // so positions fit in usize
    let id = read_u16(b, at);
    let mut p = at + 2;
    let mut classical: Vec<u8> = Vec::new();
    let mut pq: Vec<u8> = Vec::new();
    if classical_required(mode) {
        if b[p] != SCHEME_ED25519 {
            proof {
                assert(chunk[2] == b@[p as int]);
                assert forall|s: SignerS| wf_signer(mode, s) implies #[trigger] encode_signer(mode, s) != chunk by {
                    assert(encode_signer(mode, s)[2] == SCHEME_ED25519);
                }
            }
            return None;
        }
        classical = copy(b, p + 1, p + 1 + CLASSICAL_KEY_LEN);
        p = p + 1 + CLASSICAL_KEY_LEN;
    }
    if pq_required(mode) {
        if b[p] != SCHEME_ML_DSA_65 {
            proof {
                let k = p - at;
                assert(chunk[k] == b@[p as int]);
                assert forall|s: SignerS| wf_signer(mode, s) implies #[trigger] encode_signer(mode, s) != chunk by {
                    assert(encode_signer(mode, s)[k] == SCHEME_ML_DSA_65);
                }
            }
            return None;
        }
        pq = copy(b, p + 1, p + 1 + PQ_KEY_LEN);
    }
    let s = Signer { id, classical, pq };
    assert(encode_signer(mode, s@) =~= chunk);
    Some(s)
}

/// Is `s` allowed to follow the signers already read?
fn fits_after(prev: &Vec<Signer>, mode: u8, s: &Signer) -> (r: bool)
    ensures
        r == forall|k: int| 0 <= k < prev@.len() ==>
            (#[trigger] prev@[k]).id < s.id && distinct_signers(mode, prev@[k]@, s@),
{
    let mut i: usize = 0;
    while i < prev.len()
        invariant
            i <= prev@.len(),
            forall|k: int| 0 <= k < i ==>
                (#[trigger] prev@[k]).id < s.id && distinct_signers(mode, prev@[k]@, s@),
        decreases prev@.len() - i,
    {
        let q = &prev[i];
        if q.id >= s.id || (classical_required(mode) && same(&q.classical, &s.classical))
            || (pq_required(mode) && same(&q.pq, &s.pq)) {
            assert(!(prev@[i as int].id < s.id && distinct_signers(mode, prev@[i as int]@, s@)));
            return false;
        }
        i += 1;
    }
    true
}

/// `parsed` agrees with every well-formed authority that has these bytes.
spec fn agrees(t: Seq<u8>, mode: u8, threshold: u8, n: int, parsed: Seq<Signer>) -> bool {
    forall|a: AuthorityS| wf_authority(a) && #[trigger] encode_authority(a) == t ==> {
        &&& a.mode == mode
        &&& a.threshold == threshold
        &&& a.signers.len() == n
        &&& forall|k: int| 0 <= k < parsed.len() ==> a.signers[k] == (#[trigger] parsed[k])@
    }
}

/// Reads an authority from `start` to the end of `b`. Accepts exactly the
/// encodings of well-formed authorities.
fn parse_authority(b: &[u8], start: usize) -> (r: Result<Authority, Reject>)
    requires
        start <= b@.len(),
    ensures
        match r {
            Ok(a) => wf_authority(a@) && encode_authority(a@) == b@.subrange(start as int, b@.len() as int),
            Err(_) => forall|a: AuthorityS| wf_authority(a) ==>
                #[trigger] encode_authority(a) != b@.subrange(start as int, b@.len() as int),
        },
{
    let ghost t = b@.subrange(start as int, b@.len() as int);
    proof {
        assert forall|a: AuthorityS| wf_authority(a) && #[trigger] encode_authority(a) == t implies
            t.len() == 3 + signer_at(a.mode, a.signers.len() as int) && t[0] == a.mode && t[1] == a.threshold
            && t[2] == a.signers.len() by {
            lemma_authority_layout(a);
        }
    }
    let total = b.len() - start;
    if total < 3 {
        proof {
            assert forall|a: AuthorityS| wf_authority(a) implies #[trigger] encode_authority(a) != t by {
                lemma_authority_layout(a);
                lemma_signer_at_order(a.mode, 0, a.signers.len() as int);
            }
        }
        return Err(Reject::Malformed);
    }
    let (mode, threshold, n) = (b[start], b[start + 1], b[start + 2]);
    assert(t[0] == mode && t[1] == threshold && t[2] == n);
    if mode < 1 || mode > 3 || n < 1 || n as usize > MAX_SIGNERS || threshold < 1 || threshold > n {
        return Err(Reject::BadAuthority);
    }
    let width: usize = 2 + (if classical_required(mode) { 1 + CLASSICAL_KEY_LEN } else { 0 })
        + (if pq_required(mode) { 1 + PQ_KEY_LEN } else { 0 });
    assert(width == signer_len(mode));
    assert(n as int * width as int <= 16 * 1988) by (nonlinear_arith)
        requires 1 <= n <= 16, 2 <= width <= 1988;
    if total != 3 + n as usize * width {
        return Err(Reject::Malformed);
    }
    let mut signers: Vec<Signer> = Vec::new();
    let mut i: usize = 0;
    let mut p: usize = start + 3;
    proof {
        lemma_signer_at(mode, 0);
        assert(view_signers(signers@) =~= Seq::<SignerS>::empty());
        assert(t.subrange(3, 3 + signer_at(mode, 0)) =~= Seq::<u8>::empty());
    }
    while i < n as usize
        invariant
            start <= b@.len(),
            t == b@.subrange(start as int, b@.len() as int),
            1 <= mode <= 3,
            1 <= n <= MAX_SIGNERS,
            width == signer_len(mode),
            t.len() == 3 + signer_at(mode, n as int),
            i <= n,
            p == start + 3 + signer_at(mode, i as int),
            signers@.len() == i,
            all_wf(mode, view_signers(signers@)),
            forall|j: int, k: int| 0 <= j < k < signers@.len() ==>
                (#[trigger] signers@[j]).id < (#[trigger] signers@[k]).id
                && distinct_signers(mode, signers@[j]@, signers@[k]@),
            encode_signers(mode, view_signers(signers@)) == t.subrange(3, 3 + signer_at(mode, i as int)),
            agrees(t, mode, threshold, n as int, signers@),
        decreases n - i,
    {
        proof {
            lemma_signer_at(mode, i as int);
            lemma_signer_at_order(mode, 0, i as int);
            lemma_signer_at_order(mode, i + 1, n as int);
        }
        let ghost chunk = b@.subrange(p as int, p + signer_len(mode));
        proof {
            assert(chunk =~= t.subrange(3 + signer_at(mode, i as int), 3 + signer_at(mode, i + 1)));
            assert forall|a: AuthorityS| wf_authority(a) && #[trigger] encode_authority(a) == t implies
                encode_signer(mode, a.signers[i as int]) == chunk && wf_signer(mode, a.signers[i as int]) by {
                lemma_authority_signer(a, i as int);
            }
        }
        let s = match parse_signer(b, p, mode, Ghost(chunk)) {
            Some(s) => s,
            None => return Err(Reject::BadAuthority),
        };
        proof {
            assert forall|a: AuthorityS| wf_authority(a) && #[trigger] encode_authority(a) == t implies
                a.signers[i as int] == s@ by {
                lemma_signer_unique(mode, a.signers[i as int], s@);
            }
        }
        if !fits_after(&signers, mode, &s) {
            proof {
                assert forall|a: AuthorityS| wf_authority(a) implies #[trigger] encode_authority(a) != t by {
                    if encode_authority(a) == t {
                        let k = choose|k: int| 0 <= k < signers@.len() && !((#[trigger] signers@[k]).id < s.id
                            && distinct_signers(mode, signers@[k]@, s@));
                        assert(a.signers[k] == signers@[k]@);
                        assert(a.signers[k].id < a.signers[i as int].id);
                    }
                }
            }
            return Err(Reject::BadAuthority);
        }
        let ghost before = signers@;
        signers.push(s);
        proof {
            let vs = view_signers(signers@);
            assert(vs.drop_last() =~= view_signers(before));
            assert(vs.last() == s@);
            assert(encode_signers(mode, vs) =~= t.subrange(3, 3 + signer_at(mode, i + 1)));
            assert(all_wf(mode, vs)) by {
                assert forall|k: int| 0 <= k < vs.len() implies wf_signer(mode, #[trigger] vs[k]) by {
                    if k < i {
                        assert(vs[k] == view_signers(before)[k]);
                    }
                }
            }
        }
        assert(p + width <= b@.len() && b@.len() == b.len());
        p = p + width;
        i += 1;
    }
    let a = Authority { mode, threshold, signers };
    proof {
        assert(encode_authority(a@) =~= t);
        assert forall|i: int| 0 <= i < a@.signers.len() implies wf_signer(a@.mode, #[trigger] a@.signers[i]) by {
            assert(all_wf(mode, view_signers(signers@)));
        }
        assert forall|j: int, k: int| 0 <= j < k < a@.signers.len() implies
            (#[trigger] a@.signers[j]).id < (#[trigger] a@.signers[k]).id
            && distinct_signers(a@.mode, a@.signers[j], a@.signers[k]) by {
            assert(signers@[j].id < signers@[k].id);
        }
    }
    Ok(a)
}

// ---------------------------------------------------------------- Counting

/// Counts the signers who approve, among `verdicts[from..to]`.
fn count(mode: u8, verdicts: &[Verdict], from: usize, to: usize) -> (r: usize)
    requires
        from <= to <= verdicts@.len(),
    ensures
        r == count_approvals(mode, verdicts@.subrange(from as int, to as int)),
{
    let (c, q) = (classical_required(mode), pq_required(mode));
    let mut i = from;
    let mut n: usize = 0;
    assert(verdicts@.subrange(from as int, from as int) =~= Seq::<Verdict>::empty());
    while i < to
        invariant
            from <= i <= to <= verdicts@.len(),
            c == needs_classical(mode),
            q == needs_pq(mode),
            n <= i - from,
            n == count_approvals(mode, verdicts@.subrange(from as int, i as int)),
        decreases to - i,
    {
        let v = verdicts[i];
        proof {
            let next = verdicts@.subrange(from as int, i + 1);
            assert(next.drop_last() =~= verdicts@.subrange(from as int, i as int));
            assert(next.last() == v);
        }
        if (!c || v.classical) && (!q || v.pq) {
            n += 1;
        }
        i += 1;
    }
    n
}

// ---------------------------------------------------------------- The library

impl State {
    /// True for every state that `init` and `step` return.
    pub closed spec fn wf(&self) -> bool {
        wf_state(self@)
    }

    pub proof fn lemma_wf(&self)
        ensures
            self.wf() == wf_state(self@),
    {
    }

    /// Starts from trusted genesis bytes.
    pub fn init(genesis: &[u8]) -> (r: Result<State, Reject>)
        ensures
            match r {
                Ok(s) => s.wf() && s@.version == 1 && s@.last_number == 0
                    && encode_genesis(s@.domain, s@.authority) == genesis@,
                Err(_) => forall|d: Seq<u8>, a: AuthorityS| d.len() == DOMAIN_LEN && wf_authority(a) ==>
                    #[trigger] encode_genesis(d, a) != genesis@,
            },
    {
        broadcast use lemma_genesis_layout;
        if genesis.len() < 40 {
            return Err(Reject::Malformed);
        }
        let tag: [u8; 8] = [0x56, 0x41, 0x76, 0x30, 0x47, 0x45, 0x4e, 0x45];
        assert(tag@ =~= tag_genesis());
        if !starts_with(genesis, &tag) {
            return Err(Reject::Malformed);
        }
        let domain = copy(genesis, 8, 40);
        match parse_authority(genesis, 40) {
            Err(e) => Err(e),
            Ok(authority) => {
                let s = State { domain, version: 1, last_number: 0, authority };
                assert(encode_genesis(s@.domain, s@.authority) =~= genesis@);
                Ok(s)
            },
        }
    }

    /// Reads a command addressed to this state. Accepts exactly its encodings.
    fn parse(&self, b: &[u8]) -> (r: Result<Command, Reject>)
        requires
            self.wf(),
        ensures
            match r {
                Ok(c) => is_command(self@, c@, b@),
                Err(_) => forall|c: CommandS| !#[trigger] is_command(self@, c, b@),
            },
    {
        proof {
            assert forall|c: CommandS| #[trigger] is_command(self@, c, b@) implies b@.len() >= 48
                && b@.subrange(0, 8) == (if c is Authorise { tag_authorise() } else { tag_rotate() })
                && b@.subrange(8, 40) == self@.domain && b@.subrange(40, 48) == be64(self@.version)
                && (c matches CommandS::Authorise { number, digest } ==> b@.len() == 88)
                && (c matches CommandS::Rotate { new } ==>
                    b@.subrange(48, b@.len() as int) == encode_authority(new)) by {
                lemma_command_layout(self@.domain, self@.version, c);
            }
        }
        if b.len() < 48 {
            return Err(Reject::Malformed);
        }
        if !same(&copy(b, 8, 40), &self.domain) {
            return Err(Reject::WrongDomain);
        }
        let version = read_u64(b, 40);
        if version != self.version {
            proof {
                lemma_be64(version, self.version);
            }
            return Err(Reject::WrongVersion);
        }
        let auth: [u8; 8] = [0x56, 0x41, 0x76, 0x30, 0x41, 0x55, 0x54, 0x48];
        let rota: [u8; 8] = [0x56, 0x41, 0x76, 0x30, 0x52, 0x4f, 0x54, 0x41];
        assert(auth@ =~= tag_authorise());
        assert(rota@ =~= tag_rotate());
        assert(tag_authorise()[4] != tag_rotate()[4]);
        if starts_with(b, &auth) {
            if b.len() != 88 {
                return Err(Reject::Malformed);
            }
            let c = Command::Authorise { number: read_u64(b, 48), digest: copy(b, 56, 88) };
            assert(encode_command(self@.domain, self@.version, c@) =~= b@);
            Ok(c)
        } else if starts_with(b, &rota) {
            match parse_authority(b, 48) {
                Err(e) => Err(e),
                Ok(new) => {
                    let c = Command::Rotate { new };
                    assert(encode_command(self@.domain, self@.version, c@) =~= b@);
                    Ok(c)
                },
            }
        } else {
            Err(Reject::Malformed)
        }
    }

    /// Lists the signatures to check: current signers first, then the signers of
    /// a proposed authority. Give `step` one verdict per entry, in this order.
    pub fn checks(&self, command: &[u8]) -> (r: Result<Vec<SignerCheck>, Reject>)
        requires
            self.wf(),
        ensures
            match r {
                Ok(list) => exists|c: CommandS| {
                    &&& #[trigger] is_command(self@, c, command@)
                    &&& list@.len() == verdicts_needed(self@, c)
                    &&& forall|i: int| 0 <= i < list@.len() ==> is_check(self@, c, i, #[trigger] list@[i])
                },
                Err(_) => forall|c: CommandS| !#[trigger] is_command(self@, c, command@),
            },
    {
        let c = self.parse(command)?;
        let mut list: Vec<SignerCheck> = Vec::new();
        push_checks(&mut list, &self.authority, false);
        if let Command::Rotate { new } = &c {
            push_checks(&mut list, new, true);
        }
        proof {
            assert(is_command(self@, c@, command@));
            assert forall|i: int| 0 <= i < list@.len() implies is_check(self@, c@, i, #[trigger] list@[i]) by {}
        }
        Ok(list)
    }

    /// Applies a command. Accepts exactly when the rules in `spec::step` do, and
    /// reports what was approved. First compare the digest with the payload, and
    /// keep the old state if it differs. Then save the new state, then act on it.
    pub fn step(&self, command: &[u8], verdicts: &[Verdict]) -> (r: Result<(State, Approved), Reject>)
        requires
            self.wf(),
        ensures
            match r {
                Ok((next, approved)) => next.wf() && exists|c: CommandS| #[trigger] is_command(self@, c, command@)
                    && step(self@, c, verdicts@) == Some(next@) && describes(approved, c),
                Err(_) => forall|c: CommandS| #[trigger] is_command(self@, c, command@)
                    ==> step(self@, c, verdicts@) is None,
            },
    {
        let c = self.parse(command)?;
        proof {
            assert(is_command(self@, c@, command@));
            assert forall|d: CommandS| #[trigger] is_command(self@, d, command@) implies d == c@ by {
                t6_command_unique(self@.domain, self@.version, d, self@.domain, self@.version, c@);
            }
        }
        let n = self.authority.signers.len();
        match c {
            Command::Authorise { number, digest } => {
                if verdicts.len() != n {
                    return Err(Reject::WrongVerdictCount);
                }
                if number <= self.last_number {
                    return Err(Reject::OldNumber);
                }
                if count(self.authority.mode, verdicts, 0, n) < self.authority.threshold as usize {
                    return Err(Reject::NoQuorum);
                }
                let next = State {
                    domain: copy(self.domain.as_slice(), 0, DOMAIN_LEN),
                    version: self.version,
                    last_number: number,
                    authority: copy_authority(&self.authority),
                };
                assert(next@.domain =~= self@.domain);
                assert(step(self@, c@, verdicts@) == Some(next@));
                Ok((next, Approved::Payload { number, digest }))
            },
            Command::Rotate { new } => {
                if verdicts.len() != n + new.signers.len() {
                    return Err(Reject::WrongVerdictCount);
                }
                if self.version == u64::MAX {
                    return Err(Reject::VersionsExhausted);
                }
                if pq_required(self.authority.mode) && !pq_required(new.mode) {
                    return Err(Reject::Downgrade);
                }
                if count(self.authority.mode, verdicts, 0, n) < self.authority.threshold as usize {
                    return Err(Reject::NoQuorum);
                }
                if count(new.mode, verdicts, n, verdicts.len()) < new.threshold as usize {
                    return Err(Reject::NoNewQuorum);
                }
                let next = State {
                    domain: copy(self.domain.as_slice(), 0, DOMAIN_LEN),
                    version: self.version + 1,
                    last_number: 0,
                    authority: new,
                };
                assert(next@.domain =~= self@.domain);
                assert(step(self@, c@, verdicts@) == Some(next@));
                Ok((next, Approved::NewAuthority))
            },
        }
    }

    pub fn version(&self) -> (r: u64)
        ensures
            r == self@.version,
    {
        self.version
    }

    pub fn last_number(&self) -> (r: u64)
        ensures
            r == self@.last_number,
    {
        self.last_number
    }

    pub fn authority(&self) -> (r: &Authority)
        ensures
            r@ == self@.authority,
    {
        &self.authority
    }

    pub fn domain(&self) -> (r: &[u8])
        ensures
            r@ == self@.domain,
    {
        self.domain.as_slice()
    }
}

/// Entry `i` of the list asks about the right signer and the right keys.
pub open spec fn is_check(s: StateS, c: CommandS, i: int, k: SignerCheck) -> bool {
    let n = s.authority.signers.len();
    let want = if i < n { s.authority.signers[i] } else { c->new.signers[i - n] };
    &&& k.incoming == (i >= n)
    &&& k.id == want.id
    &&& k.classical@ == want.classical
    &&& k.pq@ == want.pq
}

fn push_checks(list: &mut Vec<SignerCheck>, a: &Authority, incoming: bool)
    ensures
        final(list)@.len() == old(list)@.len() + a.signers@.len(),
        forall|i: int| 0 <= i < old(list)@.len() ==> final(list)@[i] == old(list)@[i],
        forall|i: int| old(list)@.len() <= i < final(list)@.len() ==> {
            let k = #[trigger] final(list)@[i];
            let want = a.signers@[i - old(list)@.len()]@;
            k.incoming == incoming && k.id == want.id && k.classical@ == want.classical && k.pq@ == want.pq
        },
{
    let ghost start = list@;
    let mut i: usize = 0;
    while i < a.signers.len()
        invariant
            i <= a.signers@.len(),
            list@.len() == start.len() + i,
            forall|j: int| 0 <= j < start.len() ==> list@[j] == start[j],
            forall|j: int| start.len() <= j < list@.len() ==> {
                let k = #[trigger] list@[j];
                let want = a.signers@[j - start.len()]@;
                k.incoming == incoming && k.id == want.id && k.classical@ == want.classical && k.pq@ == want.pq
            },
        decreases a.signers@.len() - i,
    {
        let s = copy_signer(&a.signers[i]);
        list.push(SignerCheck { incoming, id: s.id, classical: s.classical, pq: s.pq });
        i += 1;
    }
}

fn copy_signer(s: &Signer) -> (r: Signer)
    ensures
        r@ == s@,
{
    let r = Signer {
        id: s.id,
        classical: copy(s.classical.as_slice(), 0, s.classical.len()),
        pq: copy(s.pq.as_slice(), 0, s.pq.len()),
    };
    assert(r@.classical =~= s@.classical);
    assert(r@.pq =~= s@.pq);
    r
}

fn copy_authority(a: &Authority) -> (r: Authority)
    ensures
        r@ == a@,
{
    let mut signers: Vec<Signer> = Vec::new();
    let mut i: usize = 0;
    while i < a.signers.len()
        invariant
            i <= a.signers@.len(),
            signers@.len() == i,
            forall|k: int| 0 <= k < i ==> (#[trigger] signers@[k])@ == a.signers@[k]@,
        decreases a.signers@.len() - i,
    {
        signers.push(copy_signer(&a.signers[i]));
        i += 1;
    }
    let r = Authority { mode: a.mode, threshold: a.threshold, signers };
    assert(r@.signers =~= a@.signers);
    r
}

broadcast proof fn lemma_genesis_layout(d: Seq<u8>, a: AuthorityS)
    requires
        d.len() == DOMAIN_LEN,
    ensures
        (#[trigger] encode_genesis(d, a)).len() >= 40,
        encode_genesis(d, a).subrange(0, 8) == tag_genesis(),
        encode_genesis(d, a).subrange(40, encode_genesis(d, a).len() as int) == encode_authority(a),
{
    let e = encode_genesis(d, a);
    assert(e.subrange(0, 8) =~= tag_genesis());
    assert(e.subrange(40, e.len() as int) =~= encode_authority(a));
}

proof fn lemma_command_layout(d: Seq<u8>, v: u64, c: CommandS)
    requires
        d.len() == DOMAIN_LEN,
        wf_command(c),
    ensures
        ({
            let e = encode_command(d, v, c);
            &&& e.len() >= 48
            &&& e.subrange(0, 8) == (if c is Authorise { tag_authorise() } else { tag_rotate() })
            &&& e.subrange(8, 40) == d
            &&& e.subrange(40, 48) == be64(v)
            &&& c matches CommandS::Authorise { number, digest } ==> e.len() == 88
            &&& c matches CommandS::Rotate { new } ==> e.subrange(48, e.len() as int) == encode_authority(new)
        }),
{
    let e = encode_command(d, v, c);
    assert(e.subrange(0, 8) =~= (if c is Authorise { tag_authorise() } else { tag_rotate() }));
    assert(e.subrange(8, 40) =~= d);
    assert(e.subrange(40, 48) =~= be64(v));
    if let CommandS::Rotate { new } = c {
        assert(e.subrange(48, e.len() as int) =~= encode_authority(new));
    }
}

} // verus!
