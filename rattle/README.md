# Rattle experiment: counting approvals

> **Proved, as an experiment.** Rattle accepts the function and a small program that uses it, and refuses six broken versions. Only the program's fixed example is proved down to machine code, as [the comparison](../docs/comparison.md#what-each-result-means) explains. Rattle itself is a research preview, so nothing in the library depends on this.

This is the `count` function from [`verified/src/lib.rs`](../verified/src/lib.rs), slightly simplified, written in [Rattle](https://github.com/anthropics/rattle). The point is to compare the two tools on one small, security-critical function: how much work the proof takes, how long the specification is, how fast the result runs, and what has to be trusted.

Verus proves things about Rust source code and then trusts the Rust compiler. Rattle can prove things about the final machine code of a complete program, but it is a research preview with known holes.

| File | Contents |
|---|---|
| `src/lib.rt` | The code and its contract |
| `specs/Lib.antt` | What "approves" and "how many" mean |
| `proofs/Invariants.antt` | What stays true during the loop |
| `proofs/Lib.antt` | The tactic that proves the rest |
| `example/` | A small complete program that uses it. Its contract says that 3 of its 5 signers approve. |
| `check.sh` | Proves all of this, then breaks it in six ways, each of which must be refused |
| `check_definitions.py` | Tests `specs/` with Rattle's proof checker alone |
| `bench/` | The speed test, which is proved safe too |
| `verus/` | The same function in Rust and Verus, for [the comparison](../docs/comparison.md) |

It closely follows the [counting-loop example](https://github.com/anthropics/rattle/blob/main/rattle/docs/REFERENCE.md#a-loop) in Rattle's reference.

The library's version counts within a given range of the list, and this one counts the whole list. So `verus/count.rs` is a Rust version that also counts the whole list.

## To try it

1. [Build Rattle](https://github.com/anthropics/rattle/blob/main/rattle/README.md#building-from-source). Its authors say this takes four to six hours on 12 cores with 32 GiB of memory.
2. Put this project next to the `rattle` checkout, or change the path in `MODULE.bazel`.
3. In this folder, run `bash check.sh`. It takes a few minutes the first time, because it also checks Rattle's own library. If memory is short, use `bash check.sh --jobs=4`.

After an edit, `bazel run //:approvals.dev` lists what is no longer proved.

## Check that the contract means something

`check.sh` breaks the code in these ways, and each one leaves a goal that can't be proved:

- count a signer if **either** signature is valid
- count signatures instead of signers
- start the count at 1
- ignore the mode
- skip the last signer
- promise that the example answers 4

`verus/check.sh` does the first five for the Rust version.
