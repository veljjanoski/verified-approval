#!/usr/bin/env python3
"""A second, independent implementation of docs/spec.md, used to test the Rust one.

  reference.py vectors          write the fixed test vectors to vectors/vectors.txt
  reference.py random SEED N    print N random cases

Each case is a genesis followed by commands. One line per step:
  case NAME
  genesis HEX accept|reject
  command HEX VERDICTS accept VERSION LAST_NUMBER MODE THRESHOLD   (or: reject)
VERDICTS has one digit per signer: 0 neither, 1 classical, 2 post-quantum, 3 both.
"-" means no verdicts.
"""
import os, random, struct, sys

C, Q, CQ = 1, 2, 3
KEY_LEN = {C: 32, Q: 1952}
MAX = 2**64 - 1


class Reject(Exception):
    pass


# An authority is (mode, threshold, [(id, {class: key})]). A state is a dict.
def classes(mode):
    return [c for c in (C, Q) if mode & c]


def encode_authority(a):
    mode, threshold, signers = a
    out = bytes([mode, threshold, len(signers)])
    for sid, keys in signers:
        out += struct.pack(">H", sid) + b"".join(bytes([c]) + keys[c] for c in classes(mode))
    return out


def genesis(domain, a):
    return b"VAv0GENE" + domain + encode_authority(a)


def authorise(domain, version, number, digest):
    return b"VAv0AUTH" + domain + struct.pack(">QQ", version, number) + digest


def rotate(domain, version, a):
    return b"VAv0ROTA" + domain + struct.pack(">Q", version) + encode_authority(a)


class Reader:
    def __init__(self, b):
        self.b = b

    def take(self, n):
        if len(self.b) < n:
            raise Reject("short")
        out, self.b = self.b[:n], self.b[n:]
        return out


def decode_authority(b, bug=None):
    r = Reader(b)
    mode, threshold, n = r.take(3)
    if mode not in (C, Q, CQ) or not 1 <= n <= 16:
        raise Reject("mode or count")
    if (threshold < 1 and bug != "zero threshold") or (threshold > n and bug != "unreachable threshold"):
        raise Reject("threshold")
    signers, seen = [], set()
    for _ in range(n):
        sid, keys = struct.unpack(">H", r.take(2))[0], {}
        if signers and (sid == signers[-1][0] or (sid < signers[-1][0] and bug != "any order")):
            raise Reject("order")
        for c in classes(mode):
            if r.take(1)[0] != c:
                raise Reject("scheme")
            keys[c] = r.take(KEY_LEN[c])
            if keys[c] in seen and bug != "duplicate keys":
                raise Reject("duplicate key")
            seen.add(keys[c])
        signers.append((sid, keys))
    if r.b and bug != "trailing bytes":
        raise Reject("trailing")
    return mode, threshold, signers


def init(b, bug=None):
    r = Reader(b)
    if r.take(8) != b"VAv0GENE":
        raise Reject("tag")
    return dict(domain=r.take(32), version=1, last=0, authority=decode_authority(r.b, bug))


def quorum(a, verdicts, bug):
    mode, threshold, _ = a
    if bug == "count signatures":
        n = sum(bool(v & c) for v in verdicts for c in classes(mode))
    elif bug == "either class":
        n = sum(bool(v & mode) for v in verdicts)
    else:
        n = sum(v & mode == mode for v in verdicts)
    return n >= threshold


def step(s, b, verdicts, bug=None):
    r = Reader(b)
    tag, domain, version = r.take(8), r.take(32), struct.unpack(">Q", r.take(8))[0]
    if (domain != s["domain"] and bug != "ignore domain") or (version != s["version"] and bug != "ignore version"):
        raise Reject("address")
    cur, n = s["authority"], len(s["authority"][2])
    if tag == b"VAv0AUTH":
        number = struct.unpack(">Q", r.take(8))[0]
        r.take(32)
        if r.b:
            raise Reject("trailing")
        if len(verdicts) != n:
            raise Reject("verdict count")
        if number <= s["last"] and bug != "ignore number":
            raise Reject("number")
        if not quorum(cur, verdicts, bug):
            raise Reject("quorum")
        return dict(s, last=number)
    if tag == b"VAv0ROTA":
        new = decode_authority(r.b, bug)
        if len(verdicts) != n + len(new[2]):
            raise Reject("verdict count")
        if s["version"] == MAX:
            raise Reject("versions")
        if cur[0] & Q and not new[0] & Q and bug != "downgrade":
            raise Reject("downgrade")
        if not quorum(cur, verdicts[:n], bug) and bug != "skip current quorum":
            raise Reject("quorum")
        if not quorum(new, verdicts[n:], bug) and bug != "skip new quorum":
            raise Reject("new quorum")
        return dict(domain=s["domain"], version=s["version"] + 1, last=0, authority=new)
    raise Reject("tag")


BUGS = ["count signatures", "either class", "skip current quorum", "skip new quorum", "downgrade",
        "ignore version", "ignore domain", "ignore number", "duplicate keys", "zero threshold",
        "unreachable threshold", "trailing bytes", "any order"]


def play(gen, commands, bug=None):
    """Yields the outcome of each step, or None for a rejection."""
    try:
        s = init(gen, bug)
    except Reject:
        yield None
        return
    yield s
    for b, verdicts in commands:
        try:
            s = step(s, b, verdicts, bug)
            yield s
        except Reject:
            yield None


def summary(s):
    return None if s is None else (s["version"], s["last"], s["authority"][0], s["authority"][1])


def show(name, gen, commands, out):
    results = [summary(s) for s in play(gen, commands)]
    print("case", name, file=out)
    print("genesis", gen.hex(), "accept" if results[0] else "reject", file=out)
    if results[0]:
        for (b, v), r in zip(commands, results[1:]):
            print("command", b.hex() or "-", "".join(map(str, v)) or "-",
                  "accept %d %d %d %d" % r if r else "reject", file=out)


# ---------------------------------------------------------------- Fixed vectors

D, D2, G = b"\xd0" * 32, b"\xd1" * 32, b"\x9a" * 32


def key(c, t):
    return bytes([t, c]) + bytes(KEY_LEN[c] - 2)


def auth(mode, threshold, tags, ids=None):
    ids = ids or range(1, len(tags) + 1)
    return mode, threshold, [(i, {c: key(c, t) for c in classes(mode)}) for i, t in zip(ids, tags)]


def fixed():
    c23, h23, q23 = auth(C, 2, [1, 2, 3]), auth(CQ, 2, [1, 2, 3]), auth(Q, 2, [1, 2, 3])
    gc, gh = genesis(D, c23), genesis(D, h23)
    yield "full migration", gc, [
        (authorise(D, 1, 1, G), [1, 1, 0]), (rotate(D, 1, h23), [1, 1, 0, 3, 3, 0]),
        (authorise(D, 2, 1, G), [3, 0, 3]), (rotate(D, 2, q23), [0, 3, 3, 2, 2, 0]),
        (authorise(D, 3, 5, G), [2, 2, 0])]
    yield "gaps allowed, going back is not", gc, [
        (authorise(D, 1, 3, G), [1, 1, 0]), (authorise(D, 1, 9, G), [1, 1, 0]),
        (authorise(D, 1, 4, G), [1, 1, 1]), (authorise(D, 1, 9, G), [1, 1, 1]),
        (authorise(D, 1, 0, G), [1, 1, 1]), (authorise(D, 1, MAX, G), [1, 1, 0]),
        (rotate(D, 1, c23), [1, 1, 0, 1, 1, 0]), (authorise(D, 2, 1, G), [1, 1, 0])]
    yield "bug: count signatures", gh, [(authorise(D, 1, 1, G), [3, 0, 0])]
    yield "bug: either class", gh, [(authorise(D, 1, 1, G), [1, 1, 1]), (authorise(D, 1, 1, G), [2, 2, 2]),
                                    (authorise(D, 1, 1, G), [1, 2, 3])]
    yield "bug: skip current quorum", gh, [(rotate(D, 1, auth(CQ, 1, [9])), [3, 0, 0, 3])]
    yield "bug: skip new quorum", gh, [(rotate(D, 1, h23), [3, 3, 3, 3, 0, 0])]
    yield "bug: downgrade", gh, [(rotate(D, 1, c23), [3] * 6)]
    yield "bug: downgrade from post-quantum only", genesis(D, q23), [(rotate(D, 1, c23), [3] * 6)]
    yield "post-quantum only may return to hybrid", genesis(D, q23), [(rotate(D, 1, h23), [3] * 6)]
    yield "bug: ignore version", gc, [(authorise(D, 2, 1, G), [1, 1, 1]), (authorise(D, 0, 1, G), [1, 1, 1])]
    yield "bug: ignore domain", gc, [(authorise(D2, 1, 1, G), [1, 1, 1])]
    yield "bug: ignore number", gc, [(authorise(D, 1, 1, G), [1, 1, 1]), (authorise(D, 1, 1, G), [1, 1, 1])]
    yield "bug: duplicate keys", gc, [(rotate(D, 1, auth(CQ, 2, [5, 5])), [3] * 5)]
    yield "bug: zero threshold", gc, [(rotate(D, 1, auth(C, 0, [5, 6])), [1] * 5)]
    # In a rotation the new-quorum rule would hide this bug, so it is shown at genesis.
    yield "bug: unreachable threshold", genesis(D, auth(C, 3, [5, 6])), []
    yield "unreachable threshold in a rotation", gc, [(rotate(D, 1, auth(C, 3, [5, 6])), [1] * 5)]
    yield "bug: trailing bytes", gc, [(rotate(D, 1, c23) + b"\0", [1] * 6), (authorise(D, 1, 1, G) + b"\0", [1] * 3)]
    yield "bug: any order", gc, [(rotate(D, 1, auth(C, 1, [5, 6], [2, 1])), [1] * 5),
                                 (rotate(D, 1, auth(C, 1, [5, 6], [2, 2])), [1] * 5)]
    yield "wrong verdict count", gc, [(authorise(D, 1, 1, G), v) for v in ([1, 1], [1] * 4, [])] + [
        (rotate(D, 1, c23), [1] * 5), (rotate(D, 1, c23), [1] * 7)]
    yield "malformed commands", gc, [(b, [1] * 3) for b in (
        b"", b"VAv0", authorise(D, 1, 1, G)[:-1], b"XXv0AUTH" + authorise(D, 1, 1, G)[8:],
        b"VAv0GENE" + authorise(D, 1, 1, G)[8:], authorise(D, 1, 1, G)[:47], rotate(D, 1, c23)[:50])]
    r = rotate(D, 1, auth(C, 1, [5]))
    yield "bad authority fields", gc, [(r[:i] + bytes([v]) + r[i + 1:], [1] * 4) for i, v in (
        (48, 0), (48, 4), (48, 2), (48, 3), (50, 0), (50, 2), (50, 17), (53, 2), (53, 0))]
    big = auth(CQ, 16, range(16), [i * 4369 for i in range(16)])
    yield "largest authority", genesis(D, big), [(rotate(D, 1, big), [3] * 32), (authorise(D, 2, 1, G), [3] * 15 + [1])]
    yield "seventeen signers", genesis(D, auth(C, 1, range(17))), []
    for name, g in (("empty", b""), ("wrong tag", authorise(D, 1, 1, G)), ("trailing byte", gc + b"\0"), ("cut short", gc[:-1])):
        yield "genesis: " + name, g, []


# ---------------------------------------------------------------- Random cases

def rand_case(R):
    def ra():
        mode, n = R.choice((C, Q, CQ)), R.randint(1, 4)
        ids = sorted(R.sample(range(65536), n))
        tags = R.sample(range(8), n) if R.random() < .85 else [R.randrange(3) for _ in range(n)]
        if R.random() < .05:
            R.shuffle(ids)
        return auth(mode, R.randint(1, n) if R.random() < .9 else R.randint(0, n + 1), tags, ids)

    gen, commands = genesis(D, ra()), []
    try:
        s = init(gen)
    except Reject:
        return gen, []
    for _ in range(8):
        m, n = R.random(), len(s["authority"][2])
        if commands and m < .1:
            b = R.choice(commands)[0]
        elif m < .55:
            b = authorise(D, s["version"], max(0, s["last"] + R.choice((-1, 0, 1, 1, 1, 7))), G)
        else:
            a = ra()
            b, n = rotate(D, s["version"], a), n + len(a[2])
        if b and R.random() < .12:
            i = R.choice((R.randrange(60), R.randrange(len(b)))) % len(b)
            b = R.choice((b[:i], b + b"\0", b[:i] + bytes([R.randrange(256)]) + b[i + 1:]))
        p = R.choice((.5, .9, 1))
        v = [3 if R.random() < p else R.randrange(4) for _ in range(n)]
        if R.random() < .03:
            v.append(3)
        commands.append((b, v))
        try:
            s = step(s, b, v)
        except Reject:
            pass
    return gen, commands


def main():
    if sys.argv[1:] == ["vectors"]:
        cases = list(fixed())
        for bug in BUGS:  # every planted bug must change the outcome of its own vector
            hit = [n for n, g, c in cases if n.startswith("bug: " + bug)
                   and list(map(summary, play(g, c))) != list(map(summary, play(g, c, bug)))]
            assert hit, "no vector detects: " + bug
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "vectors", "vectors.txt")
        with open(path, "w", newline="\n") as out:
            for name, g, c in cases:
                show(name, g, c, out)
        print(f"{len(cases)} cases written; each of {len(BUGS)} planted bugs is detected by its own vector")
    elif sys.argv[1:2] == ["random"]:
        R = random.Random(sys.argv[2])
        for i in range(int(sys.argv[3])):
            show(f"random {i}", *rand_case(R), sys.stdout)
    else:
        sys.exit(__doc__)


main()
