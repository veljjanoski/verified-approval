# Verified approval

A small Rust library that answers one question: **did enough of the right people approve this?**

It keeps answering correctly while people join and leave, and while the group moves from today's signatures (Ed25519) to post-quantum ones (ML-DSA-65). The rules and the code that runs are checked by [Verus](https://github.com/verus-lang/verus), a proof tool for Rust.

**The main result:** once a verifier has processed the group's move to both signature types, one type can fail *completely*, and an attacker who controls too few signers still can't approve anything. This is proved for whole histories, across changes of people, thresholds and keys, and not just for one message:

- **If Ed25519 fails,** it holds for the group's whole future.
- **If ML-DSA fails,** it holds for as long as the group still requires Ed25519 too.

> **Status:** research prototype. No outside expert has reviewed it. Don't protect anything important with it yet.

## See it work

```
cargo run --release -p demo
```

A release-signing group migrates while an attacker tries to take over at every stage. One attack succeeds on purpose: a device that never left Ed25519 is taken over once Ed25519 breaks. No verifier can fix that afterwards, so the move has to happen in time.

## Use it

```rust
let state = State::init(&genesis)?;            // trusted starting point
let checks = state.checks(&command)?;          // whose signatures to check
let verdicts = /* check them with your signature library */;
let (next, approved) = state.step(&command, &verdicts)?;
// 1. Compare the hash in `approved` with your file. If it differs, stop and keep the old state.
// 2. Save `next` safely.
// 3. Only then use the file.
```

The library does no cryptography, networking or storage. [`demo/src/host.rs`](demo/src/host.rs) is a complete example of the part you write.

It suits software updates, but the thing approved is just a 32-byte hash. It could equally be a configuration change, a firmware image or a payment instruction.

## What is proved

| | |
|---|---|
| **Quorum** | Accepted means at least `threshold` different signers approved with every required signature type. |
| **Continuity** | The group only changes when a quorum of the group before it agrees. |
| **No replay** | No command is accepted twice. |
| **No downgrade** | Once post-quantum signatures are required, they always are. |
| **Class failure** | One signature type can fail completely, within the limits described above. |
| **One encoding** | Every command has exactly one valid byte form. |
| **Usefulness** | Every command that follows the rules is accepted. |
| **Totality** | The code never panics or overflows, and always finishes, as long as memory doesn't run out. |

The exact statements are in [`spec.rs`](verified/src/spec.rs) and [`theorems.rs`](verified/src/theorems.rs). The [specification](docs/spec.md) explains them in plain language, including [what is not promised](docs/spec.md#what-t5-does-not-promise).

**What you still have to trust:** that your signature library works for at least one required type, that your code reports its results honestly and saves the state safely, that the starting point is genuine, that the hash you use for files (such as SHA-256) has no known collisions, and that Verus, its solver and the Rust compiler are correct.

## Check it yourself

On Linux x86-64, or WSL on Windows:

```
bash scripts/get-verus.sh ~/verus                 # prints the VERUS=... path to use below
VERUS=... bash scripts/verify.sh                  # all proofs, with no assumed or skipped steps
VERUS=... python3 scripts/mutants.py              # plants 25 bugs; each must break a proof
bash scripts/test.sh                              # compares with a separate Python version, runs the demo
```

The planted bugs matter: they are evidence that the theorems really say something. A proof is only worth as much as the statement it proves.

## What is new here, and what isn't

Hybrid signatures, threshold signing and key rotation are all well known, and the theorem for a single hybrid message has [been proved before](docs/prior-art.md). What we did not find elsewhere is a small, reusable, running library with that proof carried across a changing group. "Did not find" is not "does not exist", so corrections are welcome.

## Layout

| | |
|---|---|
| `verified/` | the library, its specification and its proofs |
| `demo/` | example host and attack demo, not verified |
| `reference/`, `vectors/` | independent Python version and shared test vectors |
| `experiments/` | client tests and rule model for the TUF design |
| `rattle/` | experiment: one function proved again in Rattle, with a small example proved down to machine code |
| `scripts/` | proof, planted-bug and test runners |
| `docs/` | specification, prior-art check, draft TUF design and Rattle comparison |

Licence: [Apache 2.0](LICENSE).
