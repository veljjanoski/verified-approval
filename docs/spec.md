# Verified approval library: specification, draft 1

Status: implemented and proved in Rust with Verus, not yet reviewed by anyone outside the project. See [prior-art.md](prior-art.md) for how this relates to existing work.

## 1. Purpose

The library answers one question: **did the right people approve this?** It keeps answering correctly while the people, the rules and the cryptography change.

It is a pure function. It has no network, clock, storage, randomness, hashing or signature code, and it holds no secrets.

```
step(state, command, verdicts) → new state and what was approved, or a rejection
```

**First use:** deciding whether a software release is genuine.

## 2. Terms

| Term | Meaning |
|---|---|
| **Class** | A type of cryptography, either *classical* (C) or *post-quantum* (Q). |
| **Mode** | The classes every signer must use: C, CQ (hybrid) or Q. |
| **Signer** | A numbered participant with exactly one key for each class in the mode. |
| **Authority** | A mode, a threshold and a list of signers. |
| **Approval** | A signer approves a command only if its signatures in **every** class of the mode are valid. One is not enough. |
| **Quorum** | Approvals from at least `threshold` different signers. |

## 3. State

| Field | Type | Meaning |
|---|---|---|
| `domain` | 32 bytes | Unique ID of this deployment. Never changes. |
| `version` | u64 | Starts at 1 and goes up by 1 on each rotation. |
| `last_number` | u64 | Number of the last accepted authorisation. Starts at 0. |
| `authority` | Authority | Who may approve now. |

An authority is **well formed** when:

- the mode is C, CQ or Q
- there are 1 to 16 signers, with strictly increasing IDs
- the threshold is between 1 and the number of signers
- each signer has exactly the keys its mode requires
- no key appears twice

## 4. Commands

### Authorise
Approves a 32-byte payload digest, such as the hash of a release. The library treats the digest as opaque.

Accepted when:
1. the domain and version match the state
2. `number` is greater than `last_number`
3. a quorum of the current authority approves

Effect: `last_number` becomes `number`.

Gaps are allowed, so a client can go from release 3 straight to release 9. Once 9 is accepted, 4 to 8 can no longer be.

### Rotate
Replaces the authority.

Accepted when:
1. the domain and version match the state, and the version can still go up
2. the new authority is well formed
3. **if the current mode includes Q, the new mode does too**
4. a quorum of the **current** authority approves
5. a quorum of the **new** authority approves, which shows that enough new keys work

Effect: the new authority takes over, `version` goes up by 1 and `last_number` returns to 0. The reset is safe because every command names its version. It also recovers from a number that was set far too high.

A quorum may lower the threshold or replace every signer. That is a decision for the signers, not the library.

## 5. Byte format

Integers are big-endian. Every signature covers the **entire command**, exactly as received.

```
signer    = id u16 | [scheme u8 | key] for C, if required | [scheme u8 | key] for Q, if required
authority = mode u8 | threshold u8 | count u8 | signers
genesis   = "VAv0GENE" | domain | authority
authorise = "VAv0AUTH" | domain | version u64 | number u64 | payload digest
rotate    = "VAv0ROTA" | domain | version u64 | new authority
```

Modes: `1` = C, `2` = Q, `3` = CQ. In both commands, `version` is the current version.

| Scheme | ID | Class | Public key |
|---|---|---|---|
| Ed25519 | `0x01` | C | 32 bytes |
| ML-DSA-65 | `0x02` | Q | 1,952 bytes |

An authorise command is 88 bytes. The largest rotation is 31,859 bytes. Unknown values, wrong lengths and trailing bytes are rejected.

## 6. Interface

1. `State::init(genesis)` returns the first state.
2. `state.checks(command)` returns one entry per signer: its ID and the keys its mode requires. Current signers come first. For a rotation, the new signers follow.
3. The host checks the signatures and gives one verdict per entry, in the same order: classical valid or not, post-quantum valid or not. A missing signature is not valid. Verdicts for a class that isn't required are ignored.
4. `state.step(command, verdicts)` accepts or rejects. If it accepts, it returns the new state and what was approved: a payload number and digest, or a new authority.
5. **The host compares the digest with the hash of the file it is about to use,** and saves the new state only if they match. Otherwise a genuine approval could be delivered with a different file, or be used up by one.
6. The host saves the approved digest together with the new state, before it uses the file. If it crashes in between, it can finish the job. The same command is not accepted twice.
7. The host limits how many signatures it checks. Two per entry are always enough.

A rejection comes with a reason, such as `NoQuorum`. The rejection is proved. The reason is only a hint.

The library never sees signature bytes. This keeps cryptography libraries out of the proofs and lets the Rattle version avoid unverified foreign calls.

Saving and loading the state is not covered yet. A host can store the genesis and the accepted commands with their signatures, and replay them.

## 7. Theorems

A **history** is any sequence of accepted commands starting from a well-formed genesis. Two small lemmas, `history_starts` and `history_extends`, connect this to the code: a run in which each `step` starts from the state the previous one returned forms a history. A host that goes back to an old state is outside this promise (A4).

A class is **sound** if a valid verdict means the key's holder really signed that exact command. A class that isn't sound gives no guarantee at all: the attacker chooses its verdicts.

| | Theorem | Statement |
|---|---|---|
| T1 | **Quorum** | If a command is accepted, at least `threshold` different signers of the current authority had valid verdicts in every required class. For a rotation, this also holds for the new authority. |
| T2 | **Continuity** | Every state in a history is well formed, and every change of authority was approved by a quorum of the authority before it. |
| T3 | **No replay** | No command is accepted twice in a history. |
| T4 | **No downgrade** | Once a mode includes Q, every later mode includes Q. |
| T5 | **Class failure** | See below. |
| T6 | **One encoding** | Each authority and command has exactly one valid byte form. Signers are treated as a set, so their order can't create a second form. |
| T7 | **Usefulness** | If a command meets every rule in section 4, it is accepted. Extra valid signatures never cause a rejection. |
| T8 | **Totality** | For every input, the library finishes without a panic or overflow. Running out of memory is not covered. |

### T5: class failure, the main result

> **T5a. Classical fails.** Suppose Q is sound and C is not. Take any history, and any state in it whose mode includes Q. From then on, **every** accepted command was really signed by at least `threshold` different signers of the authority in force, using their post-quantum keys.
>
> **T5b. Post-quantum fails.** Suppose C is sound and Q is not. Every command accepted **while the mode includes C** was really signed by at least `threshold` different signers of the authority in force, using their classical keys.

The two differ on purpose. T4 makes Q permanent, so T5a covers the whole future. T5b ends when the group moves from hybrid to post-quantum only, because nothing is left to fall back on.

"Fails" covers more than quantum computers. A signature library that accepts invalid signatures also makes its class unsound.

The one-signature version of T5 is easy and [already proved elsewhere](prior-art.md). The work here is proving it over whole histories, for the code that actually runs.

### What T5 does not promise

**A verifier that is still in mode C is not protected.** If Ed25519 breaks first, an attacker can forge a rotation and take over that verifier. This includes a new installation that starts from an old, classical-only genesis.

Protection depends on what each verifier has already processed, not on what the signers have published. In practice:

- move to hybrid **before** classical cryptography breaks
- ship new installations with a hybrid genesis
- recover verifiers that were left behind through a separate trusted channel

KERI's approach of committing to future keys as hashes could narrow this gap. It is a candidate for a later version.

## 8. Threat model

**The attacker can** send any bytes in any order, replay and withhold messages, forge every signature in one failed class, and control fewer than `threshold` signers.

**We assume:**

| | Assumption |
|---|---|
| A1 | The host follows section 6. It reports a signature as valid only if the signature library accepted that key, command and signature. |
| A2 | At least one class required by the current mode is sound. This is an idealised yes/no assumption, not a probability. |
| A3 | The genesis is authentic and its domain is unique. |
| A4 | The host saves state reliably and never restores an old one. |
| A5 | The verification tools and compiler are correct. For Verus, that includes its SMT solver and the Rust compiler. |

**Not covered:**

- **Stale state:** an attacker who blocks updates can keep a verifier on an old version.
- **Conflicting approvals:** if a quorum signs two different commands for the same position, two verifiers may accept different ones.
- **Stolen quorum:** whoever controls enough current keys is the authority.
- **Real identities:** the library can't tell that two signers are the same person. The host should reject alternative encodings of the same key.
- **Hash collisions:** the library approves a digest. If two files can have the same digest, approving one approves both, so the host must use a sound hash such as SHA-256.
- **Meaning:** a properly approved release can still be malicious.

## 9. Checks done

- **Proofs:** Verus reports 89 verified, 0 errors, with `--no-cheating`, which rejects assumed or skipped steps.
- **Planted bugs:** 25 of 25 make a proof fail, and the correct code passes the same run. Most bugs are planted twice: in the running code, which then no longer matches the rules, and in the rules themselves, which then break a security proof. A failed proof is strong evidence that the theorem no longer holds, but not a proof of that.
- **Second implementation:** a separate Python version agrees with the Rust library on 27 fixed cases and 2,000 random ones (5,861 accepted and 7,891 rejected commands). `scripts/test.sh` repeats exactly this run.
- **Review:** a second AI model instance reviewed the statements, code and documents without seeing the author's reasoning. It led to the digest check in section 6 and to corrected claims in the README. This doesn't replace a review by a human expert.

The theorems are in `verified/src/theorems.rs`, apart from T6, which is in `codec.rs`. The other half of T7, and T8, are part of the contracts in `lib.rs`.

## 10. First milestone

**Build:**
1. The library in Rust, with T1 to T8 proved in Verus. **Done.**
2. Shared test vectors, including one for each of the 13 kinds of bug in the rules. **Done.**
3. A command-line demo that moves a release-signing group from Ed25519 to hybrid to post-quantum, with attacks at each stage. It includes the attack on a classical-only verifier that **succeeds**. **Done.**
4. A Rattle version of one function: counting the signers who approve. **Done.**
5. A short report comparing the two on proof effort, specification size, speed and what must be trusted. **Done,** in [comparison.md](comparison.md).

**Done when:**
- all proofs pass in CI with no skipped or assumed steps, other than A1 to A5
- reintroducing each planted bug makes a proof fail
- someone outside the project can read sections 7 and 8 and agree that they match the code

**Stop and rethink if:**
- existing verified code turns out to cover T5 across rotations
- T5 can't be proved without assumptions that make it trivial

If only the Rattle part fails, we publish that result and carry on.

**Left out:** blockchain, consensus, a policy language, our own cryptography, expiry dates, more than two classes and TUF file compatibility.

## 11. Choices made

| Choice | Pick | Alternative |
|---|---|---|
| Numbering | Gaps allowed, which suits releases | Strictly one by one, which suits payments |
| Leaving hybrid | Allowed, ending T5b protection | Hybrid forever |
| Next step after milestone 1 | TUF adapter | Hash-based signature checking in Rattle |
