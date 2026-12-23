//! The same function as ../src/lib.rt, for Verus: it counts a whole list.
//! This is only for the comparison. The library's own version is in verified/src/lib.rs.
//!
//!     verus --crate-type=lib --no-cheating rattle/verus/count.rs
use vstd::prelude::*;

verus! {

#[derive(Clone, Copy)]
pub struct Verdict {
    pub classical: bool,
    pub pq: bool,
}

// ---------------------------------------------------------------- Rules

pub open spec fn needs_classical(mode: u8) -> bool {
    mode == 1 || mode == 3
}

pub open spec fn needs_pq(mode: u8) -> bool {
    mode == 2 || mode == 3
}

pub open spec fn approves(mode: u8, v: Verdict) -> bool {
    (v.classical || !needs_classical(mode)) && (v.pq || !needs_pq(mode))
}

pub open spec fn count_approvals(mode: u8, vs: Seq<Verdict>) -> nat
    decreases vs.len(),
{
    if vs.len() == 0 {
        0
    } else {
        count_approvals(mode, vs.drop_last()) + if approves(mode, vs.last()) { 1nat } else { 0nat }
    }
}

// ---------------------------------------------------------------- Code

pub fn count(mode: u8, verdicts: &[Verdict]) -> (r: usize)
    ensures
        r == count_approvals(mode, verdicts@),
{
    let mut n: usize = 0;
    let mut i: usize = 0;
    while i < verdicts.len()
        invariant
            n <= i <= verdicts@.len(),
            n == count_approvals(mode, verdicts@.take(i as int)),
        decreases verdicts@.len() - i,
    {
        let v = verdicts[i];
        proof {
            assert(verdicts@.take(i + 1).drop_last() =~= verdicts@.take(i as int));
        }
        let classical_ok = v.classical || !(mode == 1 || mode == 3);
        let pq_ok = v.pq || !(mode == 2 || mode == 3);
        if classical_ok && pq_ok {
            n += 1;
        }
        i += 1;
    }
    assert(verdicts@.take(i as int) =~= verdicts@);
    n
}

} // verus!
