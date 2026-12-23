# Rattle experiment: counting approvals

> **Draft. It has never been compiled or checked.** It was written from Rattle's documentation. Nothing here is proved until Rattle says so.

This is the `count` function from [`verified/src/lib.rs`](../verified/src/lib.rs), slightly simplified, written in [Rattle](https://github.com/anthropics/rattle). The point is to compare the two tools on one small, security-critical function: how much work the proof takes, how long the specification is, how fast the result runs, and what has to be trusted.

Verus proves things about Rust source code and then trusts the Rust compiler. Rattle aims to prove things about the final machine code, but it is a research preview with known holes, so nothing in the library depends on this folder.

| File | Contents |
|---|---|
| `src/lib.rt` | The code and its contract |
| `specs/Lib.antt` | What "approves" and "how many" mean |
| `proofs/Invariants.antt` | What stays true during the loop |
| `proofs/Lib.antt` | The tactic that should prove the rest |

It closely follows the [counting-loop example](https://github.com/anthropics/rattle/blob/main/rattle/docs/REFERENCE.md#a-loop) in Rattle's reference.

The Verus version counts within a given range of the list, and this one counts the whole list. A fair comparison has to use the same version on both sides.

## To try it

1. [Build Rattle](https://github.com/anthropics/rattle/blob/main/rattle/README.md#building-from-source). Its authors say this takes four to six hours on 12 cores with 32 GiB of memory.
2. Put this project next to the `rattle` checkout, or change the path in `MODULE.bazel`.
3. In this folder, run `bazel run //:approvals.dev` to list what is still unproved, then `bazel build //:approvals`.

## Check that the contract means something

After it proves, break the code in these ways. Each one must be refused:

- count a signer if **either** signature is valid
- count signatures instead of signers
- start the count at 1
- ignore the mode
