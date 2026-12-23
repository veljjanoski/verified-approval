//! T6 (one encoding), and the facts about byte layout that the parser relies on.

use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use crate::spec::*;

verus! {

pub open spec fn signer_len(mode: u8) -> int {
    2 + (if needs_classical(mode) { 1 + CLASSICAL_KEY_LEN as int } else { 0 })
        + (if needs_pq(mode) { 1 + PQ_KEY_LEN as int } else { 0 })
}

/// Where signer `i` starts within the encoded signer list.
pub open spec fn signer_at(mode: u8, i: int) -> int {
    i * signer_len(mode)
}

pub proof fn lemma_signer_at(mode: u8, i: int)
    ensures
        signer_at(mode, i + 1) == signer_at(mode, i) + signer_len(mode),
        signer_at(mode, 0) == 0,
{
    assert((i + 1) * signer_len(mode) == i * signer_len(mode) + signer_len(mode)) by (nonlinear_arith);
}

pub proof fn lemma_signer_at_order(mode: u8, i: int, j: int)
    requires
        0 <= i <= j,
    ensures
        0 <= signer_at(mode, i) <= signer_at(mode, j),
{
    let w = signer_len(mode);
    assert(0 <= i * w <= j * w) by (nonlinear_arith)
        requires 0 <= i <= j, 2 <= w;
}

// ---------------------------------------------------------------- Integers

pub proof fn lemma_be16(a: u16, b: u16)
    ensures
        be16(a) == be16(b) ==> a == b,
{
    if be16(a) == be16(b) {
        assert(be16(a)[0] == be16(b)[0]);
        assert(be16(a)[1] == be16(b)[1]);
        assert((a >> 8) as u8 == (b >> 8) as u8 && (a & 0xff) as u8 == (b & 0xff) as u8 ==> a == b) by (bit_vector);
    }
}

pub proof fn lemma_be64(a: u64, b: u64)
    ensures
        be64(a) == be64(b) ==> a == b,
{
    if be64(a) == be64(b) {
        assert(be64(a)[0] == be64(b)[0]);
        assert(be64(a)[1] == be64(b)[1]);
        assert(be64(a)[2] == be64(b)[2]);
        assert(be64(a)[3] == be64(b)[3]);
        assert(be64(a)[4] == be64(b)[4]);
        assert(be64(a)[5] == be64(b)[5]);
        assert(be64(a)[6] == be64(b)[6]);
        assert(be64(a)[7] == be64(b)[7]);
        assert((a >> 56) as u8 == (b >> 56) as u8
            && ((a >> 48) & 0xff) as u8 == ((b >> 48) & 0xff) as u8
            && ((a >> 40) & 0xff) as u8 == ((b >> 40) & 0xff) as u8
            && ((a >> 32) & 0xff) as u8 == ((b >> 32) & 0xff) as u8
            && ((a >> 24) & 0xff) as u8 == ((b >> 24) & 0xff) as u8
            && ((a >> 16) & 0xff) as u8 == ((b >> 16) & 0xff) as u8
            && ((a >> 8) & 0xff) as u8 == ((b >> 8) & 0xff) as u8
            && (a & 0xff) as u8 == (b & 0xff) as u8 ==> a == b) by (bit_vector);
    }
}

// ---------------------------------------------------------------- Signers

pub proof fn lemma_signer_len(mode: u8, s: SignerS)
    requires
        wf_signer(mode, s),
    ensures
        encode_signer(mode, s).len() == signer_len(mode),
{
}

pub proof fn lemma_signer_unique(mode: u8, a: SignerS, b: SignerS)
    requires
        wf_signer(mode, a),
        wf_signer(mode, b),
        encode_signer(mode, a) == encode_signer(mode, b),
    ensures
        a == b,
{
    let (x, y) = (encode_signer(mode, a), encode_signer(mode, b));
    assert(x.subrange(0, 2) =~= be16(a.id));
    assert(y.subrange(0, 2) =~= be16(b.id));
    lemma_be16(a.id, b.id);
    let c = if needs_classical(mode) { 33int } else { 0 };
    if needs_classical(mode) {
        assert(x.subrange(3, 35) =~= a.classical);
        assert(y.subrange(3, 35) =~= b.classical);
    } else {
        assert(a.classical =~= b.classical);
    }
    if needs_pq(mode) {
        assert(x.subrange(3 + c, 3 + c + PQ_KEY_LEN) =~= a.pq);
        assert(y.subrange(3 + c, 3 + c + PQ_KEY_LEN) =~= b.pq);
    } else {
        assert(a.pq =~= b.pq);
    }
}

pub open spec fn all_wf(mode: u8, ss: Seq<SignerS>) -> bool {
    forall|i: int| 0 <= i < ss.len() ==> wf_signer(mode, #[trigger] ss[i])
}

pub proof fn lemma_signers_len(mode: u8, ss: Seq<SignerS>)
    requires
        all_wf(mode, ss),
    ensures
        encode_signers(mode, ss).len() == signer_at(mode, ss.len() as int),
    decreases ss.len(),
{
    lemma_signer_at(mode, ss.len() - 1);
    if ss.len() > 0 {
        assert(all_wf(mode, ss.drop_last()));
        lemma_signers_len(mode, ss.drop_last());
        lemma_signer_len(mode, ss.last());
    } else {
        lemma_signer_at(mode, 0);
    }
}

/// Signer `i` occupies exactly its own slice of the encoded list.
pub proof fn lemma_signer_slice(mode: u8, ss: Seq<SignerS>, i: int)
    requires
        all_wf(mode, ss),
        0 <= i < ss.len(),
    ensures
        0 <= signer_at(mode, i),
        signer_at(mode, i + 1) <= encode_signers(mode, ss).len(),
        encode_signers(mode, ss).subrange(signer_at(mode, i), signer_at(mode, i + 1)) == encode_signer(mode, ss[i]),
    decreases ss.len(),
{
    let front = ss.drop_last();
    assert(all_wf(mode, front));
    lemma_signers_len(mode, ss);
    lemma_signers_len(mode, front);
    lemma_signer_len(mode, ss.last());
    lemma_signer_at(mode, i);
    lemma_signer_at_order(mode, 0, i);
    lemma_signer_at_order(mode, i + 1, ss.len() as int);
    if i < front.len() {
        lemma_signer_slice(mode, front, i);
        lemma_signer_at_order(mode, i + 1, front.len() as int);
        assert(encode_signers(mode, ss).subrange(signer_at(mode, i), signer_at(mode, i + 1))
            =~= encode_signers(mode, front).subrange(signer_at(mode, i), signer_at(mode, i + 1)));
    } else {
        assert(encode_signers(mode, ss).subrange(signer_at(mode, i), signer_at(mode, i + 1))
            =~= encode_signer(mode, ss[i]));
    }
}

// ---------------------------------------------------------------- Authorities

pub proof fn lemma_authority_layout(a: AuthorityS)
    requires
        wf_authority(a),
    ensures
        encode_authority(a).len() == 3 + signer_at(a.mode, a.signers.len() as int),
        encode_authority(a)[0] == a.mode,
        encode_authority(a)[1] == a.threshold,
        encode_authority(a)[2] == a.signers.len(),
        encode_authority(a).subrange(3, encode_authority(a).len() as int) == encode_signers(a.mode, a.signers),
{
    assert(all_wf(a.mode, a.signers));
    lemma_signers_len(a.mode, a.signers);
    assert(encode_authority(a).subrange(3, encode_authority(a).len() as int)
        =~= encode_signers(a.mode, a.signers));
}

/// The bytes of signer `i` inside an encoded authority.
pub proof fn lemma_authority_signer(a: AuthorityS, i: int)
    requires
        wf_authority(a),
        0 <= i < a.signers.len(),
    ensures
        0 <= signer_at(a.mode, i),
        3 + signer_at(a.mode, i + 1) <= encode_authority(a).len(),
        encode_authority(a).subrange(3 + signer_at(a.mode, i), 3 + signer_at(a.mode, i + 1))
            == encode_signer(a.mode, a.signers[i]),
{
    lemma_authority_layout(a);
    assert(all_wf(a.mode, a.signers));
    lemma_signer_slice(a.mode, a.signers, i);
    lemma_signer_at(a.mode, i);
    let e = encode_authority(a);
    assert(e.subrange(3 + signer_at(a.mode, i), 3 + signer_at(a.mode, i + 1))
        =~= e.subrange(3, e.len() as int).subrange(signer_at(a.mode, i), signer_at(a.mode, i + 1)));
}

/// T6 for authorities.
pub proof fn t6_authority_unique(a: AuthorityS, b: AuthorityS)
    requires
        wf_authority(a),
        wf_authority(b),
        encode_authority(a) == encode_authority(b),
    ensures
        a == b,
{
    lemma_authority_layout(a);
    lemma_authority_layout(b);
    assert forall|i: int| 0 <= i < a.signers.len() implies a.signers[i] == b.signers[i] by {
        lemma_authority_signer(a, i);
        lemma_authority_signer(b, i);
        lemma_signer_unique(a.mode, a.signers[i], b.signers[i]);
    }
    assert(a.signers =~= b.signers);
}

/// T6, continued. Signer order carries no meaning, and it can't create a second
/// encoding: two authorities with the same members are the same authority.
pub proof fn t6_order_is_fixed(a: AuthorityS, b: AuthorityS)
    requires
        wf_authority(a),
        wf_authority(b),
        a.mode == b.mode,
        a.threshold == b.threshold,
        forall|s: SignerS| a.signers.contains(s) <==> b.signers.contains(s),
    ensures
        a == b,
{
    let n = if a.signers.len() <= b.signers.len() { a.signers.len() } else { b.signers.len() };
    lemma_same_prefix(a, b, n as int);
    if a.signers.len() > n {
        lemma_no_extra_signer(a, b, n as int);
    }
    if b.signers.len() > n {
        lemma_no_extra_signer(b, a, n as int);
    }
    assert(a.signers =~= b.signers);
}

/// If `b` is a prefix of `a` and has every member of `a`, then `a` has no more.
proof fn lemma_no_extra_signer(a: AuthorityS, b: AuthorityS, n: int)
    requires
        wf_authority(a),
        b.signers.len() == n < a.signers.len(),
        forall|k: int| 0 <= k < n ==> a.signers[k] == b.signers[k],
        forall|s: SignerS| a.signers.contains(s) ==> b.signers.contains(s),
    ensures
        false,
{
    let s = a.signers[n];
    assert(a.signers.contains(s));
    let j = choose|j: int| 0 <= j < b.signers.len() && b.signers[j] == s;
    assert(a.signers[j].id < a.signers[n].id);
}

proof fn lemma_same_prefix(a: AuthorityS, b: AuthorityS, n: int)
    requires
        wf_authority(a),
        wf_authority(b),
        forall|s: SignerS| a.signers.contains(s) <==> b.signers.contains(s),
        0 <= n <= a.signers.len(),
        n <= b.signers.len(),
    ensures
        forall|k: int| 0 <= k < n ==> a.signers[k] == b.signers[k],
    decreases n,
{
    if n > 0 {
        let i = n - 1;
        lemma_same_prefix(a, b, i);
        let (x, y) = (a.signers[i], b.signers[i]);
        assert(a.signers.contains(x) && b.signers.contains(y));
        let j = choose|j: int| 0 <= j < b.signers.len() && b.signers[j] == x;
        let m = choose|m: int| 0 <= m < a.signers.len() && a.signers[m] == y;
        if j < i {
            assert(a.signers[j].id < a.signers[i].id);
        }
        if m < i {
            assert(b.signers[m].id < b.signers[i].id);
        }
        if j > i {
            assert(b.signers[i].id < b.signers[j].id);
            if m > i {
                assert(a.signers[i].id < a.signers[m].id);
            }
        }
    }
}

// ---------------------------------------------------------------- Commands

/// T6 for commands. It also shows that the bytes fix the domain and version, so
/// a command for one deployment or version can't be read as one for another.
pub proof fn t6_command_unique(
    d1: Seq<u8>, v1: u64, c1: CommandS,
    d2: Seq<u8>, v2: u64, c2: CommandS,
)
    requires
        d1.len() == DOMAIN_LEN,
        d2.len() == DOMAIN_LEN,
        wf_command(c1),
        wf_command(c2),
        encode_command(d1, v1, c1) == encode_command(d2, v2, c2),
    ensures
        d1 == d2,
        v1 == v2,
        c1 == c2,
{
    let (x, y) = (encode_command(d1, v1, c1), encode_command(d2, v2, c2));
    assert(x.subrange(8, 40) =~= d1);
    assert(y.subrange(8, 40) =~= d2);
    assert(x.subrange(40, 48) =~= be64(v1));
    assert(y.subrange(40, 48) =~= be64(v2));
    lemma_be64(v1, v2);
    match (c1, c2) {
        (CommandS::Authorise { number: n1, digest: g1 }, CommandS::Authorise { number: n2, digest: g2 }) => {
            assert(x.subrange(48, 56) =~= be64(n1));
            assert(y.subrange(48, 56) =~= be64(n2));
            lemma_be64(n1, n2);
            assert(x.subrange(56, 88) =~= g1);
            assert(y.subrange(56, 88) =~= g2);
        },
        (CommandS::Rotate { new: a1 }, CommandS::Rotate { new: a2 }) => {
            assert(x.subrange(48, x.len() as int) =~= encode_authority(a1));
            assert(y.subrange(48, y.len() as int) =~= encode_authority(a2));
            t6_authority_unique(a1, a2);
        },
        (CommandS::Authorise { .. }, CommandS::Rotate { .. }) => {
            assert(x[4] == 0x41u8);
            assert(y[4] == 0x52u8);
        },
        (CommandS::Rotate { .. }, CommandS::Authorise { .. }) => {
            assert(x[4] == 0x52u8);
            assert(y[4] == 0x41u8);
        },
    }
}

} // verus!
