#!/usr/bin/env python3
"""Do unmodified TUF clients accept a root file with an extra "x-pq" field?

See docs/tuf-design.md. This runs the complete update process of python-tuf's
client on small repositories held in memory. Nothing in the client is changed.

  pip install "tuf==7.0.1" "securesystemslib[crypto]==1.6.0"
  python experiments/tuf_extra_field.py
"""
import copy, json, tempfile
from datetime import datetime, timedelta, timezone
from importlib.metadata import version

import securesystemslib.signer as sslib
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from securesystemslib.signer import CryptoSigner
from tuf.api.exceptions import DownloadHTTPError
from tuf.api.metadata import Metadata, MetaFile, Root, Snapshot, TargetFile, Targets, Timestamp
from tuf.api.serialization.json import CanonicalJSONSerializer, JSONSerializer
from tuf.ngclient import FetcherInterface, Updater, UpdaterConfig

APP = b"the real app"
EXPIRES = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(days=30)
TOP = ("root", "targets", "snapshot", "timestamp")


class Memory(FetcherInterface):
    def __init__(self, files):
        self.files = files

    def _fetch(self, url):
        name = url.split("//", 1)[1].split("/", 1)[1]
        if name not in self.files:
            raise DownloadHTTPError("not found", 404)
        yield self.files[name]


class Person:
    def __init__(self, p256=False):
        self.classical = CryptoSigner.generate_ecdsa() if p256 else CryptoSigner.generate_ed25519()
        self.pq = CryptoSigner(MLDSA65PrivateKey.generate())


def signed(role, signers):
    """The file's bytes, signed by exactly these signers."""
    md = Metadata(role)
    data = CanonicalJSONSerializer().serialize(role)
    for s in signers:
        md.signatures[s.public_key.keyid] = s.sign(data)
    return md.to_bytes(JSONSerializer(compact=False))


def x_pq(people, threshold):
    keys = {p.pq.public_key.keyid: p.pq.public_key.to_dict() for p in people}
    role = {"keyids": sorted(keys), "threshold": threshold}
    return {"keys": keys, "roles": {"root": role, "targets": copy.deepcopy(role)}}


def make_root(number, people, online, threshold=2, extra=None, listed=lambda p: [p.classical], consistent=False):
    root = Root(version=number, expires=EXPIRES, consistent_snapshot=consistent)
    for name in TOP:
        for s in [online] if name in ("snapshot", "timestamp") else [s for p in people for s in listed(p)]:
            root.add_key(s.public_key, name)
        root.roles[name].threshold = 1 if name in ("snapshot", "timestamp") else threshold
    if extra:
        root.unrecognized_fields["x-pq"] = extra
    return root


def repository(roots, target_signers, online):
    """`roots` is a list of finished root files, oldest first."""
    targets = Targets(expires=EXPIRES)
    targets.targets["app"] = TargetFile.from_data("app", APP, ["sha256"])
    files = {f"{i}.root.json": b for i, b in enumerate(roots, 1)}
    files["targets.json"] = signed(targets, target_signers)
    files["snapshot.json"] = signed(Snapshot(expires=EXPIRES, meta={"targets.json": MetaFile(1)}), [online])
    files["timestamp.json"] = signed(Timestamp(expires=EXPIRES, snapshot_meta=MetaFile(1)), [online])
    files["app"] = APP
    files[targets.targets["app"].hashes["sha256"] + ".app"] = APP  # for clients that always add the hash
    files["1.targets.json"], files["1.snapshot.json"] = files["targets.json"], files["snapshot.json"]
    return files


def update(files):
    """A new client that trusts root 1 and installs "app". Returns the outcome."""
    with tempfile.TemporaryDirectory() as meta, tempfile.TemporaryDirectory() as out:
        try:
            u = Updater(meta, "mem://r/", out, "mem://r/", fetcher=Memory(files), bootstrap=files["1.root.json"],
                        config=UpdaterConfig(prefix_targets_with_hash=False))
            u.refresh()
            path = u.download_target(u.get_targetinfo("app"))
            assert open(path, "rb").read() == APP
            return "installed"
        except AssertionError:
            raise
        except Exception as e:
            return f"refused ({type(e).__name__}: {str(e)[:60]})"


def build():
    """The test cases, plus what main() needs for its last checks."""
    a, b, c = people = [Person() for _ in range(3)]
    online = CryptoSigner.generate_ed25519()
    classical = lambda *who: [p.classical for p in who]
    both = lambda *who: [s for p in who for s in (p.classical, p.pq)]
    extra = x_pq(people, 2)

    root1 = signed(make_root(1, people, online), classical(a, b))
    hybrid = make_root(2, people, online, extra=extra)
    root2 = signed(hybrid, both(a, b))
    d = Person()  # replaces c
    root3 = signed(make_root(3, [a, b, d], online, extra=x_pq([a, b, d], 2)), both(a, b, d))

    q, r, _ = sig = [Person(p256=True) for _ in range(3)]
    p1 = signed(make_root(1, sig, online, consistent=True), classical(q, r))
    p2 = signed(make_root(2, sig, online, extra=x_pq(sig, 2), consistent=True), both(q, r))

    changed = json.loads(root2)
    changed["signed"]["x-pq"]["roles"]["root"]["threshold"] = 1
    changed = json.dumps(changed).encode()

    listed = lambda p: [p.classical, p.pq]
    few = lambda role, n: f"refused (UnsignedMetadataError: {role} was signed by {n}/2 keys"
    trap = signed(make_root(2, people, online, listed=listed), classical(a, b))

    cases = [  # name, repository, expected with ML-DSA support, expected without
        ("plain TUF, no new field", repository([root1], classical(a, b), online), "installed", "installed"),
        ("move to hybrid: new field and extra signatures", repository([root1, root2], both(b, c), online), "installed", "installed"),
        ("then replace a person, still hybrid", repository([root1, root2, root3], both(b, d), online), "installed", "installed"),
        ("new installation that starts from a hybrid root", repository([signed(make_root(1, people, online, extra=extra), both(a, b))], both(a, c), online), "installed", "installed"),
        ("move to hybrid, P-256 keys and consistent snapshots, as Sigstore", repository([p1, p2], both(q, r), online), "installed", "installed"),
        ("MUST FAIL: new field changed after signing", repository([root1, changed], both(a, b), online), few("root", 0), few("root", 0)),
        ("MUST FAIL: root has one classical signature, three ML-DSA", repository([root1, signed(hybrid, classical(a) + [p.pq for p in people])], both(a, b), online), few("root", 1), few("root", 1)),
        ("MUST FAIL: targets has one classical signature, three ML-DSA", repository([root1, root2], classical(a) + [p.pq for p in people], online), few("targets", 1), few("targets", 1)),
        ("THE TRAP: ML-DSA keys in the normal list, one person signs", repository([root1, trap], both(a), online), "installed", "refused (DeserializationError"),
    ]

    return cases, root1, root2, extra


def main():
    cases, root1, root2, extra = build()
    print(f"python-tuf {version('tuf')}, securesystemslib {version('securesystemslib')}, cryptography {version('cryptography')}")
    ok = True
    for with_mldsa in (True, False):
        print(f"\nClient {'with' if with_mldsa else 'WITHOUT'} ML-DSA support")
        saved = dict(sslib.KEY_FOR_TYPE_AND_SCHEME)
        if not with_mldsa:  # what an older client looks like: the key type is simply unknown
            for k in [k for k in saved if k[0] == "ml-dsa"]:
                del sslib.KEY_FOR_TYPE_AND_SCHEME[k]
        for name, files, want_new, want_old in cases:
            got, want = update(files), want_new if with_mldsa else want_old
            good = got.startswith(want)
            ok &= good
            print(f"  {name:<66} {got}{'' if good else '   <-- UNEXPECTED, wanted ' + want}")
        sslib.KEY_FOR_TYPE_AND_SCHEME.update(saved)

    same = Metadata[Root].from_bytes(root2)
    ok &= same.signed.unrecognized_fields["x-pq"] == extra
    print(f"\nField is unchanged after the client reads it: {same.signed.unrecognized_fields['x-pq'] == extra}")
    print(f"Root file size: {len(root1):,} bytes classical, {len(root2):,} hybrid (3 people, 2 signing)")
    print("\nAll outcomes as expected." if ok else "\nSOMETHING WAS UNEXPECTED")
    raise SystemExit(not ok)


if __name__ == "__main__":
    main()
