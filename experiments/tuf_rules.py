#!/usr/bin/env python3
"""Checks two rules proposed in docs/tuf-design.md with a small model.

  python experiments/tuf_rules.py

1. Thresholds, by brute force: how many people must an attacker control once one
   signature type has failed completely?
2. Counters, with random histories: when may a role's counter start again after
   its keys change, without letting an old document return?

This is testing, not proof.
"""
import random
from itertools import combinations, count

TYPES = ("classical", "pq")


# ---------------------------------------------------------------- 1. Thresholds

def flat(t):
    return lambda c, q: len(c) + len(q) >= t


def separate(m):
    return lambda c, q: len(c) >= m and len(q) >= m


def paired(m):
    return lambda c, q: len(c & q) >= m


def people_needed(accepts, p, failed):
    """The fewest people whose keys an attacker needs. `failed` can be forged."""
    everyone = set(range(p))
    for k in range(p + 1):
        for who in combinations(range(p), k):
            c = everyone if failed == "classical" else set(who)
            q = everyone if failed == "pq" else set(who)
            if accepts(c, q):
                return k


def safe(accepts, m, p):
    usable = all(accepts(set(w), set(w)) for w in combinations(range(p), m))
    return usable and all(people_needed(accepts, p, f) >= m for f in (None, *TYPES))


def thresholds():
    groups = [(m, p) for p in range(1, 7) for m in range(1, p + 1)]
    for name, rule in (("separate thresholds", separate), ("paired keys", paired)):
        assert all(safe(rule(m), m, p) for m, p in groups)
        print(f"  {name}: safe for every m-of-p group up to 6 people")
    works = [(m, p) for m, p in groups if any(safe(flat(t), m, p) for t in range(1, 2 * p + 1))]
    assert works == [(m, p) for m, p in groups if m == p]
    print("  one combined threshold: safe only when everyone must sign (m = p)")
    assert people_needed(flat(6), 5, "classical") == 1 and people_needed(flat(3), 5, None) == 2
    print("  3-of-5, combined threshold 6: one person is enough once a type fails")
    print("  3-of-5, combined threshold 3: two people are enough with nothing broken")


# ---------------------------------------------------------------- 2. Counters

def rand_role(R, need_pq, pool):
    types = ("pq",) if need_pq and R.random() < .3 else TYPES if need_pq or R.random() < .5 else ("classical",)
    role = {}
    for t in types:
        keys = frozenset(R.sample(pool, R.randint(1, 4)))
        role[t] = (keys, R.randint(1, len(keys)))
    return role


def keys_of(role):
    return {t: role[t][0] if t in role else frozenset() for t in TYPES}


def too_few(old_keys, new, t):
    keys, threshold = new[t]
    return len(keys & old_keys[t]) < threshold


# (previous role's keys, all keys ever used in the role, new role) -> may the counter start again?
RULES = {
    "restart on every root update": lambda prev, ever, new: True,
    "too few previous keys remain, every type": lambda prev, ever, new: all(too_few(prev, new, t) for t in new),
    "too few keys ever used remain, every type": lambda prev, ever, new: all(too_few(ever, new, t) for t in new),
    "all keys new, but old ones may return later": lambda prev, ever, new: not any(new[t][0] & ever[t] for t in new),
    "all keys new, and old ones never return": lambda prev, ever, new: not any(new[t][0] & ever[t] for t in new),
    "never restart": lambda prev, ever, new: False,
}
NEVER_RETURN = "all keys new, and old ones never return"
HOLD_UP = {NEVER_RETURN, "never restart"}


def accepts(role, counter, doc, failed):
    _, number, sigs = doc
    return number > counter and all(t == failed or len(keys & sigs[t]) >= n for t, (keys, n) in role.items())


def history(R, name, failed):
    """Returns (did an older document come back, how often the counter restarted)."""
    names = count()  # a new key never gets the name of an earlier one
    pool = [next(names) for _ in range(12)]
    role = rand_role(R, False, pool)
    ever, docs, counter, newest, restarts = keys_of(role), [], 0, -1, 0
    for _ in range(14):
        if R.random() < .4:  # a root update; keys may leave and return later
            fresh = R.random() < .4  # sometimes everyone gets a new key
            if fresh:
                pool = pool + [next(names) for _ in range(6)]
            new = rand_role(R, "pq" in role, pool[-6:] if fresh else pool)
            if RULES[name](keys_of(role), ever, new):
                counter, restarts = 0, restarts + 1
                if name == NEVER_RETURN:
                    old = ever["classical"] | ever["pq"]
                    pool = [next(names) if k in old else k for k in pool]
            ever = {t: ever[t] | keys_of(new)[t] for t in TYPES}
            role = new
        else:  # everyone in the role signs a new document, and it is accepted
            doc = (len(docs), counter + 1, keys_of(role))
            assert accepts(role, counter, doc, failed)
            docs.append(doc)
            counter, newest = doc[1], doc[0]
        if set(role) == {failed}:
            continue  # only the failed type is required: nothing can protect this role
        if any(d[0] <= newest and accepts(role, counter, d, failed) for d in docs):
            return True, restarts
    return False, restarts


def smallest_example():
    """Alice signs 1 and 2. The key changes to Bob's, then back to Alice's."""
    alice, bob = ({"classical": (frozenset({k}), 1)} for k in "AB")
    rule = RULES["too few keys ever used remain, every type"]
    old = (1, 2, keys_of(alice))
    assert rule(keys_of(alice), keys_of(alice), bob)  # allowed: the counter goes from 2 to 0
    both = {"classical": frozenset("AB"), "pq": frozenset()}
    assert not rule(keys_of(bob), both, alice)  # no restart now, but the counter is already 0
    assert accepts(alice, 0, old, None)  # so Alice's old document 2 is accepted again
    assert not accepts(alice, 2, old, None)  # without the restart it is refused
    print("  Smallest example: Alice's key -> Bob's key -> Alice's key. Her old document returns.")


def counters(runs):
    bad = set()
    for name in RULES:
        row = []
        for failed in (None, *TYPES):
            R = random.Random(1)
            out = [history(R, name, failed) for _ in range(runs)]
            row.append(sum(b for b, _ in out))
        assert name == "never restart" or sum(n for _, n in out) > runs / 10, "the rule was hardly used"
        print(f"  {name:<46}" + "".join(f"{n:>12,}" for n in row))
        if any(row):
            bad.add(name)
    assert bad == set(RULES) - HOLD_UP, bad


if __name__ == "__main__":
    runs = 5000
    print("Thresholds")
    thresholds()
    print(f"\nCounters: histories in which an old document came back, out of {runs:,}")
    print(f"  {'rule for restarting a counter':<46}{'no failure':>12}{'cl. fails':>12}{'pq fails':>12}")
    counters(runs)
    smallest_example()
    print("\nAll outcomes as expected.")
