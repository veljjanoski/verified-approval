//! Security theorems about the rules in `spec.rs`. See docs/spec.md, section 7.
//! T6 is in `codec.rs`. T8 holds because Verus checks every function in `lib.rs`
//! for panics, overflow and termination.

use vstd::prelude::*;
use crate::spec::*;
#[cfg(verus_keep_ghost)]
use crate::codec::*;

verus! {

// ---------------------------------------------------------------- Histories

pub struct Event {
    pub command: CommandS,
    pub verdicts: Seq<Verdict>,
}

/// `states[k]` accepts `events[k]` and becomes `states[k + 1]`.
pub open spec fn history(states: Seq<StateS>, events: Seq<Event>) -> bool {
    &&& states.len() == events.len() + 1
    &&& wf_state(states[0])
    &&& forall|k: int| 0 <= k < events.len() ==> #[trigger] accepted_at(states, events, k)
}

pub open spec fn accepted_at(states: Seq<StateS>, events: Seq<Event>, k: int) -> bool {
    &&& wf_command(events[k].command)
    &&& step(states[k], events[k].command, events[k].verdicts) == Some(states[k + 1])
}

/// The bytes signed for event `k`.
pub open spec fn message(states: Seq<StateS>, events: Seq<Event>, k: int) -> Seq<u8> {
    encode_command(states[k].domain, states[k].version, events[k].command)
}

/// A host that always continues from the state it was last given produces a
/// history. `State::init` gives a well-formed
/// state, which is a history of length zero...
pub proof fn history_starts(s: StateS)
    requires
        wf_state(s),
    ensures
        history(seq![s], seq![]),
{
}

/// ...and each accepted `State::step` makes the history one command longer. The
/// preconditions here are the ones that the contract of `State::step` promises.
pub proof fn history_extends(
    states: Seq<StateS>, events: Seq<Event>, c: CommandS, vs: Seq<Verdict>, bytes: Seq<u8>, next: StateS,
)
    requires
        history(states, events),
        is_command(states.last(), c, bytes),
        step(states.last(), c, vs) == Some(next),
    ensures
        history(states.push(next), events.push(Event { command: c, verdicts: vs })),
        message(states.push(next), events.push(Event { command: c, verdicts: vs }), events.len() as int) == bytes,
{
    let (ss, es) = (states.push(next), events.push(Event { command: c, verdicts: vs }));
    assert forall|k: int| 0 <= k < es.len() implies #[trigger] accepted_at(ss, es, k) by {
        if k < events.len() {
            assert(accepted_at(states, events, k));
        }
    }
}

// ---------------------------------------------------------------- T1 Quorum

/// `who` is a set of signer positions, large enough, in which everyone approved.
pub open spec fn is_quorum(a: AuthorityS, vs: Seq<Verdict>, who: Set<int>) -> bool {
    &&& who.len() >= a.threshold
    &&& forall|i: int| #[trigger] who.contains(i) ==> 0 <= i < a.signers.len() && approves(a.mode, vs[i])
}

pub open spec fn approvers(mode: u8, vs: Seq<Verdict>) -> Set<int>
    decreases vs.len(),
{
    if vs.len() == 0 {
        Set::empty()
    } else if approves(mode, vs.last()) {
        approvers(mode, vs.drop_last()).insert(vs.len() - 1)
    } else {
        approvers(mode, vs.drop_last())
    }
}

proof fn lemma_approvers(mode: u8, vs: Seq<Verdict>)
    ensures
        approvers(mode, vs).len() == count_approvals(mode, vs),
        forall|i: int| #[trigger] approvers(mode, vs).contains(i) ==> 0 <= i < vs.len() && approves(mode, vs[i]),
    decreases vs.len(),
{
    broadcast use vstd::set::group_set_lemmas;
    if vs.len() > 0 {
        lemma_approvers(mode, vs.drop_last());
        let prev = approvers(mode, vs.drop_last());
        assert(!prev.contains(vs.len() - 1));
        assert forall|i: int| #[trigger] approvers(mode, vs).contains(i) implies 0 <= i < vs.len()
            && approves(mode, vs[i]) by {
            if prev.contains(i) {
                assert(vs.drop_last()[i] == vs[i]);
            }
        }
    }
}

/// T1. An accepted command has a quorum of different current signers, each valid
/// in every required class. A rotation also has a quorum of new signers.
pub proof fn t1_quorum(s: StateS, c: CommandS, vs: Seq<Verdict>)
    requires
        wf_state(s),
        wf_command(c),
        step(s, c, vs) is Some,
    ensures
        exists|who: Set<int>| is_quorum(s.authority, current_verdicts(s, vs), who),
        c matches CommandS::Rotate { new } ==> exists|who: Set<int>| is_quorum(new, new_verdicts(s, vs), who),
{
    let cur = current_verdicts(s, vs);
    lemma_approvers(s.authority.mode, cur);
    assert(is_quorum(s.authority, cur, approvers(s.authority.mode, cur)));
    if let CommandS::Rotate { new } = c {
        let nv = new_verdicts(s, vs);
        lemma_approvers(new.mode, nv);
        assert(is_quorum(new, nv, approvers(new.mode, nv)));
    }
}

/// T1, continued. Different positions mean different IDs and different keys.
/// Written out in full, so weakening `distinct_signers` would break this proof.
pub proof fn t1_signers_are_distinct(a: AuthorityS, i: int, j: int)
    requires
        wf_authority(a),
        0 <= i < a.signers.len(),
        0 <= j < a.signers.len(),
        i != j,
    ensures
        a.signers[i].id != a.signers[j].id,
        needs_classical(a.mode) ==> a.signers[i].classical != a.signers[j].classical,
        needs_pq(a.mode) ==> a.signers[i].pq != a.signers[j].pq,
{
    if i < j {
        assert(a.signers[i].id < a.signers[j].id);
    } else {
        assert(a.signers[j].id < a.signers[i].id);
    }
}

// ---------------------------------------------------------------- T2 Continuity

proof fn lemma_step_wf(s: StateS, c: CommandS, vs: Seq<Verdict>)
    requires
        wf_state(s),
        wf_command(c),
        step(s, c, vs) is Some,
    ensures
        wf_state(step(s, c, vs)->0),
{
}

proof fn lemma_history_wf(states: Seq<StateS>, events: Seq<Event>, k: int)
    requires
        history(states, events),
        0 <= k < states.len(),
    ensures
        wf_state(states[k]),
        states[k].domain == states[0].domain,
    decreases k,
{
    if k > 0 {
        lemma_history_wf(states, events, k - 1);
        assert(accepted_at(states, events, k - 1));
        lemma_step_wf(states[k - 1], events[k - 1].command, events[k - 1].verdicts);
    }
}

/// T2. Every state is well formed, its threshold is at least one and can be
/// reached, and authority only changes through a rotation approved by a quorum of
/// the authority before it.
pub proof fn t2_continuity(states: Seq<StateS>, events: Seq<Event>)
    requires
        history(states, events),
    ensures
        forall|k: int| 0 <= k < states.len() ==> wf_state(#[trigger] states[k])
            && 1 <= states[k].authority.threshold <= states[k].authority.signers.len(),
        forall|k: int| 0 <= k < events.len() && states[k + 1].authority != states[k].authority ==> {
            &&& (#[trigger] events[k]).command == CommandS::Rotate { new: states[k + 1].authority }
            &&& exists|who: Set<int>|
                is_quorum(states[k].authority, current_verdicts(states[k], events[k].verdicts), who)
        },
{
    assert forall|k: int| 0 <= k < states.len() implies wf_state(#[trigger] states[k])
        && 1 <= states[k].authority.threshold <= states[k].authority.signers.len() by {
        lemma_history_wf(states, events, k);
    }
    assert forall|k: int| 0 <= k < events.len() && states[k + 1].authority != states[k].authority implies {
        &&& (#[trigger] events[k]).command == CommandS::Rotate { new: states[k + 1].authority }
        &&& exists|who: Set<int>|
            is_quorum(states[k].authority, current_verdicts(states[k], events[k].verdicts), who)
    } by {
        assert(accepted_at(states, events, k));
        assert(wf_state(states[k]));
        t1_quorum(states[k], events[k].command, events[k].verdicts);
    }
}

// ---------------------------------------------------------------- T3 No replay

/// `a` comes strictly before `b`.
spec fn earlier(a: StateS, b: StateS) -> bool {
    a.version < b.version || (a.version == b.version && a.last_number < b.last_number)
}

proof fn lemma_progress(states: Seq<StateS>, events: Seq<Event>, i: int, j: int)
    requires
        history(states, events),
        0 <= i < j < states.len(),
    ensures
        earlier(states[i], states[j]),
    decreases j - i,
{
    assert(accepted_at(states, events, j - 1));
    if i < j - 1 {
        lemma_progress(states, events, i, j - 1);
    }
}

/// T3. No command is accepted twice.
pub proof fn t3_no_replay(states: Seq<StateS>, events: Seq<Event>, i: int, j: int)
    requires
        history(states, events),
        0 <= i < j < events.len(),
    ensures
        message(states, events, i) != message(states, events, j),
{
    lemma_history_wf(states, events, i);
    lemma_history_wf(states, events, j);
    assert(accepted_at(states, events, i));
    assert(accepted_at(states, events, j));
    lemma_progress(states, events, i, j);
    if message(states, events, i) == message(states, events, j) {
        t6_command_unique(
            states[i].domain, states[i].version, events[i].command,
            states[j].domain, states[j].version, events[j].command,
        );
        // Same version and same command, so event i was not a rotation...
        if i + 1 < j {
            lemma_progress(states, events, i + 1, j);
        }
        // ...and its number is already used by the time event j arrives.
        assert(states[i + 1].version == states[i].version);
    }
}

// ---------------------------------------------------------------- T4 No downgrade

/// T4. Once post-quantum signatures are required, they always are.
pub proof fn t4_no_downgrade(states: Seq<StateS>, events: Seq<Event>, i: int, j: int)
    requires
        history(states, events),
        0 <= i <= j < states.len(),
        needs_pq(states[i].authority.mode),
    ensures
        needs_pq(states[j].authority.mode),
    decreases j - i,
{
    if i < j {
        t4_no_downgrade(states, events, i, j - 1);
        assert(accepted_at(states, events, j - 1));
    }
}

// ---------------------------------------------------------------- T5 Class failure

pub enum Class {
    Classical,
    PostQuantum,
}

pub open spec fn requires_class(mode: u8, c: Class) -> bool {
    match c {
        Class::Classical => needs_classical(mode),
        Class::PostQuantum => needs_pq(mode),
    }
}

pub open spec fn key_of(s: SignerS, c: Class) -> Seq<u8> {
    match c {
        Class::Classical => s.classical,
        Class::PostQuantum => s.pq,
    }
}

pub open spec fn verdict_of(v: Verdict, c: Class) -> bool {
    match c {
        Class::Classical => v.classical,
        Class::PostQuantum => v.pq,
    }
}

/// `signed(key, message)`: the holder of `key` really signed `message`.
pub type Signed = spec_fn(Seq<u8>, Seq<u8>) -> bool;

/// Class `c` has not failed: whenever a current signer's `c` signature was
/// reported valid, the key's holder really signed that message.
///
/// Nothing is assumed about the other class. The attacker picks its verdicts.
pub open spec fn sound(states: Seq<StateS>, events: Seq<Event>, c: Class, signed: Signed) -> bool {
    forall|k: int, i: int|
        0 <= k < events.len() && 0 <= i < states[k].authority.signers.len()
            && requires_class(states[k].authority.mode, c)
            && verdict_of(#[trigger] events[k].verdicts[i], c)
            ==> signed(key_of(states[k].authority.signers[i], c), message(states, events, k))
}

/// At least `threshold` different signers of `a` really signed `msg`.
pub open spec fn really_signed(a: AuthorityS, c: Class, msg: Seq<u8>, signed: Signed, who: Set<int>) -> bool {
    &&& who.len() >= a.threshold
    &&& forall|i: int| #[trigger] who.contains(i) ==>
        0 <= i < a.signers.len() && signed(key_of(a.signers[i], c), msg)
}

/// The common core of T5: one sound, required class is enough.
proof fn lemma_one_sound_class_is_enough(
    states: Seq<StateS>, events: Seq<Event>, c: Class, signed: Signed, k: int,
)
    requires
        history(states, events),
        sound(states, events, c, signed),
        0 <= k < events.len(),
        requires_class(states[k].authority.mode, c),
    ensures
        exists|who: Set<int>| really_signed(states[k].authority, c, message(states, events, k), signed, who),
{
    lemma_history_wf(states, events, k);
    assert(accepted_at(states, events, k));
    let s = states[k];
    let vs = events[k].verdicts;
    t1_quorum(s, events[k].command, vs);
    let who = choose|who: Set<int>| is_quorum(s.authority, current_verdicts(s, vs), who);
    assert forall|i: int| #[trigger] who.contains(i) implies 0 <= i < s.authority.signers.len()
        && signed(key_of(s.authority.signers[i], c), message(states, events, k)) by {
        assert(current_verdicts(s, vs)[i] == events[k].verdicts[i]);
    }
    assert(really_signed(s.authority, c, message(states, events, k), signed, who));
}

/// T5a. Classical signatures fail completely. From the first state that requires
/// post-quantum signatures, every accepted command, for ever, was really signed
/// by a quorum of the authority in force.
pub proof fn t5a_classical_fails(
    states: Seq<StateS>, events: Seq<Event>, signed: Signed, start: int, k: int,
)
    requires
        history(states, events),
        sound(states, events, Class::PostQuantum, signed),
        0 <= start <= k < events.len(),
        needs_pq(states[start].authority.mode),
    ensures
        exists|who: Set<int>|
            really_signed(states[k].authority, Class::PostQuantum, message(states, events, k), signed, who),
{
    t4_no_downgrade(states, events, start, k);
    lemma_one_sound_class_is_enough(states, events, Class::PostQuantum, signed, k);
}

/// T5b. Post-quantum signatures fail completely. Every command accepted while
/// classical signatures are still required was really signed by a quorum.
pub proof fn t5b_pq_fails(states: Seq<StateS>, events: Seq<Event>, signed: Signed, k: int)
    requires
        history(states, events),
        sound(states, events, Class::Classical, signed),
        0 <= k < events.len(),
        needs_classical(states[k].authority.mode),
    ensures
        exists|who: Set<int>|
            really_signed(states[k].authority, Class::Classical, message(states, events, k), signed, who),
{
    lemma_one_sound_class_is_enough(states, events, Class::Classical, signed, k);
}

/// The limit of T5, stated as a theorem so nobody can miss it. In classical-only
/// mode, an attacker who can forge classical signatures can install any authority
/// whose own signers cooperate.
pub proof fn t5_limit_classical_only_is_exposed(s: StateS, attacker: AuthorityS)
    requires
        wf_state(s),
        s.authority.mode == MODE_CLASSICAL,
        s.version < u64::MAX,
        wf_authority(attacker),
    ensures
        ({
            let forged = Verdict { classical: true, pq: false };
            let own = Verdict { classical: true, pq: true };
            let n = s.authority.signers.len();
            let vs = Seq::new(n + attacker.signers.len(), |i: int| if i < n { forged } else { own });
            step(s, CommandS::Rotate { new: attacker }, vs) is Some
        }),
{
    let forged = Verdict { classical: true, pq: false };
    let own = Verdict { classical: true, pq: true };
    let n = s.authority.signers.len();
    let vs = Seq::new(n + attacker.signers.len(), |i: int| if i < n { forged } else { own });
    lemma_all_approve(s.authority.mode, current_verdicts(s, vs));
    lemma_all_approve(attacker.mode, new_verdicts(s, vs));
}

// ---------------------------------------------------------------- T7 Usefulness

proof fn lemma_all_approve(mode: u8, vs: Seq<Verdict>)
    requires
        forall|i: int| 0 <= i < vs.len() ==> approves(mode, #[trigger] vs[i]),
    ensures
        count_approvals(mode, vs) == vs.len(),
    decreases vs.len(),
{
    if vs.len() > 0 {
        assert(approves(mode, vs[vs.len() - 1]));
        assert forall|i: int| 0 <= i < vs.drop_last().len() implies approves(mode, #[trigger] vs.drop_last()[i]) by {
            assert(approves(mode, vs[i]));
        }
        lemma_all_approve(mode, vs.drop_last());
    }
}

/// Every verdict that is valid in `a` is also valid in `b`.
pub open spec fn at_least(a: Seq<Verdict>, b: Seq<Verdict>) -> bool {
    &&& a.len() == b.len()
    &&& forall|i: int| 0 <= i < a.len() ==>
        ((#[trigger] a[i]).classical ==> b[i].classical) && (a[i].pq ==> b[i].pq)
}

proof fn lemma_count_monotonic(mode: u8, a: Seq<Verdict>, b: Seq<Verdict>)
    requires
        at_least(a, b),
    ensures
        count_approvals(mode, a) <= count_approvals(mode, b),
    decreases a.len(),
{
    if a.len() > 0 {
        assert(a[a.len() - 1].classical ==> b[a.len() - 1].classical);
        assert forall|i: int| 0 <= i < a.drop_last().len() implies ((#[trigger] a.drop_last()[i]).classical
            ==> b.drop_last()[i].classical) && (a.drop_last()[i].pq ==> b.drop_last()[i].pq) by {
            assert(a[i].classical ==> b[i].classical);
        }
        lemma_count_monotonic(mode, a.drop_last(), b.drop_last());
    }
}

/// T7. Extra valid signatures never turn acceptance into rejection.
///
/// The other half of T7, that every command meeting the rules is accepted, is
/// part of the contract of `State::step` in `lib.rs`.
pub proof fn t7_extra_signatures_never_hurt(s: StateS, c: CommandS, a: Seq<Verdict>, b: Seq<Verdict>)
    requires
        wf_state(s),
        wf_command(c),
        at_least(a, b),
        step(s, c, a) is Some,
    ensures
        step(s, c, b) == step(s, c, a),
{
    let (ca, cb) = (current_verdicts(s, a), current_verdicts(s, b));
    assert forall|i: int| 0 <= i < ca.len() implies ((#[trigger] ca[i]).classical ==> cb[i].classical)
        && (ca[i].pq ==> cb[i].pq) by {
        assert(a[i].classical ==> b[i].classical);
    }
    lemma_count_monotonic(s.authority.mode, ca, cb);
    if let CommandS::Rotate { new } = c {
        let (na, nb) = (new_verdicts(s, a), new_verdicts(s, b));
        let n = s.authority.signers.len() as int;
        assert forall|i: int| 0 <= i < na.len() implies ((#[trigger] na[i]).classical ==> nb[i].classical)
            && (na[i].pq ==> nb[i].pq) by {
            assert(a[n + i].classical ==> b[n + i].classical);
        }
        lemma_count_monotonic(new.mode, na, nb);
    }
}

} // verus!
