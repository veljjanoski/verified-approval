# Connecting to TUF: design, draft 0

Status: for discussion. So far there is only a [compatibility test](../experiments/tuf_extra_field.py) and a [small model of two rules](../experiments/tuf_rules.py). **The security of the design has not been independently reviewed.** [TUF](https://github.com/theupdateframework/specification/blob/master/tuf-spec.md) (The Update Framework) is a widely used standard for secure software updates. This draft is based on version 1.0.37 of its specification.

## Short answer

**Our rules and TUF's match closely on the most important step, replacing the root keys. But connecting today's library directly to TUF would be unsafe.** The library first needs to count each signature type separately, handle several roles, approve whole documents, and stop resetting its counter on every group change.

I propose to:

1. extend the library with those four things
2. add a small signed field to TUF's root file with a **second, post-quantum threshold** for each role
3. leave everything else to an ordinary TUF client

Clients that don't know the new field should ignore it, so one repository could serve everyone. This works in [the Python, JavaScript, Go and Rust clients I tested](#does-an-unmodified-client-accept-it). TUF's maintainers [discussed this problem](https://github.com/theupdateframework/go-tuf/issues/723) in March 2026 and wanted a solution that doesn't break older clients.

The idea is not entirely new. [pq-tuf-artifact](https://github.com/wxb1104/pq-tuf-artifact) already stores a minimum number of quantum-safe signers in an extra signed root field. But it puts its new key types in the normal key list, which clients without those types can't use. The difference here is keeping the post-quantum keys **out of the normal list**, so existing clients carry on. I haven't found that suggested elsewhere.

## What already matches

| Updating the root file in TUF | Our rotation |
|---|---|
| Signed by a threshold of the **old** root keys | Quorum of the current authority |
| Signed by a threshold of the **new** root keys | Quorum of the new authority |
| The version goes up by exactly 1 | The same |
| Clients step through every version in between | A history |

## Why a direct connection would be unsafe

### 1. Protecting the root file is not enough
TUF has four main roles. *Root* names the keys. *Targets* approves the files that users install. *Snapshot* and *timestamp* keep clients up to date.

If only root becomes hybrid and the classical type breaks, an attacker can't replace the root. But they can forge the *targets* file, and the files that lead to it, and so approve malware. **Root and targets both have to require both signature types.** Our library only knows one group.

### 2. Our counter would allow old files to return
We reset `last_number` on every rotation. That is safe today because each of our commands names the authority version. A TUF targets file doesn't name the root version.

TUF also publishes new root versions often without changing any keys. In [Sigstore's public history](https://github.com/sigstore/root-signing/tree/main/metadata/root_history), 13 of 15 root updates kept the same root and targets public keys, although three of those gave them new key IDs. After each of those, a reset counter would accept an old targets file again.

### 3. Our rotation doesn't cover the whole root file
A TUF root file also holds expiry dates and the keys of the other roles. Our rotation command only carries one new group. Anything else in the file would be used without the library having approved it.

### 4. TUF counts keys, not people
Suppose each person gets two ordinary TUF keys. A single threshold can't handle that safely. For a 3-of-5 group:

- **Threshold 6:** if the classical type breaks, the attacker forges 5 signatures and needs only **one** more key.
- **Threshold 3:** a client that supports both types would accept signatures from just **two** people. TUF's maintainers raised this trap in the discussion above.

## Smaller differences

| | TUF | Our library | Proposal |
|---|---|---|---|
| What is signed | Canonical JSON, or a hash of it [for ML-DSA](https://github.com/theupdateframework/taps/blob/master/tap21.md) | Our own bytes | Check signatures over TUF's bytes |
| Classical keys | Several types. Sigstore uses P-256. | Ed25519 only | Add P-256 |
| Going back to classical keys | Allowed | Refused | Keep refusing |
| Signers per role | No limit stated | 16 | Keep. Sigstore has 5. |
| First version | Any | Always 1 | Take it from the trusted root file |
| Expiry | Required | None | Leave it to TUF |
| Deployment ID | Not in the signed data | `domain` | Never share keys between repositories |

## Proposed design

### A second threshold
The normal key list stays classical. A new signed field lists the post-quantum keys, in the same form that TUF already uses:

```
"x-pq": {
  "keys":  { "<key ID>": { "keytype": "ml-dsa", "scheme": "ml-dsa-65/1", ... } },
  "roles": { "root":    { "keyids": [ ... ], "threshold": 3 },
             "targets": { "keyids": [ ... ], "threshold": 3 } }
}
```

A new client requires **both** thresholds, counted separately. If either type breaks, the attacker still needs three people's keys of the other type. [A brute-force check](../experiments/tuf_rules.py) of every m-of-p group up to 6 people agrees.

| Stage | Older client | New client |
|---|---|---|
| Classical | Normal TUF | Normal TUF |
| Hybrid | Normal TUF, ignoring the new field | Requires both thresholds |
| Post-quantum only | Needs ML-DSA support | Normal TUF counting with ML-DSA keys |

So the extension is only needed during the hybrid stage. An older client gets no extra protection from it.

This is slightly looser than our current rule, where each *person* must provide both signatures. Here, Alice and Bob could supply the classical ones while Bob and Carol supply the post-quantum ones. The protection against a broken type is the same, and nobody has to record which keys belong together.

### Does an unmodified client accept it?
**Yes, in all four languages I tested.** This only shows that existing clients tolerate the field. No client that *enforces* it exists yet. [The test](../experiments/tuf_extra_field.py) runs the full update process of python-tuf 7.0.1 with real Ed25519, P-256 and ML-DSA-65 signatures. I ran everything twice: normally, and with ML-DSA support removed.

[A second test](../experiments/tuf_clients.py) gives the same cases to tuf-js 6.0.3 (JavaScript), go-tuf 2.6.0, tough 0.24.1 (Rust) and python-tuf 3.1.1, a release from February 2024. Each client downloads from a local web server with its own code.

| Case | Result, in every client |
|---|---|
| Move to hybrid, replace a person, start fresh from a hybrid root | Installs |
| New field changed after signing | Refused |
| Too few classical signatures, plus three ML-DSA ones, on root or targets | Refused |

The test also reproduced the trap from section 4. With ML-DSA keys in the *normal* list and a threshold of 2, python-tuf 7.0.1 and go-tuf 2.6.0 installed a file signed by **one** person. tough and the old Python release couldn't read that root file at all, because they don't know ML-DSA. tuf-js refused the file, because it counted only the classical signature. The first two results are good reasons to keep the new keys in a separate field.

This is how these clients behave. I found no rule in the TUF specification that says they must ignore unknown root fields, so the maintainers should be asked whether it can be relied on. Real repositories already do: Sigstore's root file labels keys with their owner.

### Changes to the library
- **Counting:** each signature type gets its own threshold, as above.
- **State:** one group and one counter for each role, plus the root version.
- **Update root:** replaces all groups at once and carries the hash of the whole root file. It needs a quorum of the old and new root groups. Each role that requires post-quantum signatures keeps doing so.
- **Approve:** names a role, a number and the hash of the document. The number must go up.
- **Counters:** a role's counter **never resets**, whatever happens to its keys. See below.
- **Key identity:** compare decoded public keys, not key IDs, because the same key can get a new ID.

### Why the counter never resets
My first idea was to reset a role's counter when too few of its old keys remain to reach the threshold. [Testing it with random histories](../experiments/tuf_rules.py) showed that this is **wrong**. The smallest example: Alice's key is replaced by Bob's, and the counter resets. Later Alice's key comes back, and her old files are accepted again.

Two rules held up in 5,000 random histories each, with nothing broken and with either type broken. (Roles that require only the broken type can't be protected by any rule, so they weren't counted.)
- never reset
- reset only when every key is new, and never let an old key return

The first is simpler and needs no list of old keys. Its drawback is in the first open question. This is testing, not proof.

### Who does what

| Our library | The TUF client |
|---|---|
| Counts signatures for each role and type | Downloads files and limits their size |
| Decides on root changes | Checks expiry dates |
| Blocks downgrades and replays | Checks hashes and versions between files |
| | Reads the JSON and checks signatures |

## What it would and wouldn't promise

**Goal:** if Ed25519 or P-256 breaks completely, every root and targets file accepted by a client that has already moved to hybrid was really signed by enough people. If ML-DSA breaks instead, the same holds while the classical threshold is still required.

**New things to trust:**
- **Reading the file.** The library would rely on ordinary code to turn JSON into groups and keys. A mistake there could undo the proof. For example, two parsers can disagree about a field that appears twice, so the reader must be strict and reject anything unusual. Verifying it is a possible later step.
- **Hashing.** Approving a hash only means something if nobody can find two files with the same one.

**Not covered:**
- clients that never moved to hybrid
- **delegated roles**, where targets hands part of its power to other keys. Any that stay classical can still be forged. Sigstore has one.
- snapshot and timestamp, if they stay classical. An attacker could then hold clients on old information, but not approve new files.

**Cost:** using the sizes in TAP 21, five ML-DSA-65 keys and five signatures add about 47 kB to the root file. If all five keys change at once, ten signatures make it about 80 kB. Clients that limit the root file's size may need a higher limit.

## Alternatives

| Option | Why not first |
|---|---|
| **One combined key type** holding both keys, as in [pq-tuf-artifact](https://github.com/wxb1104/pq-tuf-artifact) | The strongest alternative, also raised by a TUF maintainer. It's simpler, and plain counting works. But older clients can't use such keys, so everyone has to upgrade first. |
| **Two versions of the metadata**, one per signature type | The maintainers see it as workable but complex to sign. Each client trusts only one type, so there is no fallback. |
| **Doubling the threshold** and signing with both types | Suggested in the same discussion as a rough option. Section 4 shows the problem for teams. |
| **TUF's versioning proposal** (TAP 14) | Also suggested there. One maintainer found it a poor fit, because it is about specification versions. |
| **Pairing each person's two keys** | It gives the same protection against a broken type, but needs more bookkeeping. |
| **A separate approval file** next to TUF, in our own format | It needs no change to TUF, but people would sign everything twice. |
| **Go straight to ML-DSA** with TAP 21 | It's the simplest, but there is no fallback if ML-DSA or its implementation fails. |

If everyone who uses a repository can upgrade together, the combined key type is probably the better choice. Our rules and proofs would still apply to it.

## Plan

1. **Test the assumption.** Done, for the Python, JavaScript, Go and Rust clients.
2. **Try the new rules in Python**, with random histories, planted bugs and Sigstore's real root history.
3. **Ask the TUF community,** starting with that discussion, before investing in proofs.
4. **Extend the Verus library** and prove the theorems again for several roles.
5. **Build a demo client** and repeat the attacks from the first demo.

**Stop and rethink if:**
- common clients reject the extra field
- the TUF community already has, or clearly prefers, another hybrid design
- never resetting the counter turns out to be unworkable

## Open questions

1. TUF lets a repository recover when an attacker has pushed version numbers very high, by deleting stored snapshot and timestamp files after their keys change. An attacker with enough *targets* keys could push our counter to its maximum, and it would never come down. How should that be repaired?
2. Must snapshot and timestamp be hybrid too, or is classical acceptable at first?
3. How do clients learn that the new field is required, so that nobody can quietly remove it? The "keeps doing so" rule covers clients that have seen it once, but not new installations with an old root file.

## Limits of this draft

I read the TUF specification, TAP 21 and the pq-tuf-artifact documentation, and examined Sigstore's 16 public root files. An automated reviewer checked the facts and the client test, but did not complete its review of the security design or the counter rule. My own model then showed the first counter rule to be wrong, so other mistakes are possible.

I also searched TUF's issue trackers briefly and read the go-tuf discussion, but not the notes of the community meetings it mentions. The client tests cover small sample repositories without delegated roles, and nobody from the TUF project has seen this.
