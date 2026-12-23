# Rust and Verus compared with Rattle: one small function

Status: **half finished.** The Rust and Verus half is done except for its speed. Rattle hasn't been built yet, so its half is mostly empty.

## What is compared

One function from the library: given the mode and each signer's results, **how many signers approve?** It matters for security, because counting signatures instead of people would let too few people approve.

Both versions count a whole list and have the same rule:

- [`rattle/verus/count.rs`](../rattle/verus/count.rs), in Rust, proved with Verus
- [`rattle/src/lib.rt`](../rattle/src/lib.rt), in Rattle, a draft that has never been compiled

This is one small function, written by the same author with AI help. It can't show which tool is better in general.

## Results

| | Rust and Verus | Rattle |
|---|---|---|
| Proved | **Yes** | Not yet |
| Broken versions refused | [5 of 5](../rattle/verus/check.sh) | Not yet run on the program. Definitions: 4 of 4. |
| Lines: program and data type | 21 | 18 |
| Lines: contract | 2 | 2 |
| Lines: rules | 18 | 9 |
| Lines: proof | 8 | 7 in the draft, and it may need more |
| Lines: imports and wrappers | 3 | 12 |
| Time to check | About 4 s on a busy computer, of which less than 0.1 s is the solver | Not measured |
| Speed, 16 signers | Not measured yet | Not measured |
| Speed, 1,000,000 signers | Not measured yet | Not measured |
| Setting up the tool | One download, plus the Rust version it needs | Built from source. The proof checker alone took 38 minutes. |

Lines leave out blanks, comments and Rattle's Bazel build files. For comparison, the whole library has 89 proved items and takes about 15 to 20 seconds to check.

Checking one signer's two signatures takes about 300,000 ns in [the demo](../demo/src/main.rs), so the speed of this function makes no practical difference. It would only show how good the compiled code is. Trial runs of the Rust version took a few billionths of a second for 16 signers, but varied up to five times because the computer was busy. So no figures are given until both tools can be measured one after the other on an idle computer.

## What each result means

The two proofs don't promise the same thing.

| | Rust and Verus | Rattle |
|---|---|---|
| The proof is about | The Rust source code | The final machine code, for a complete program |
| You trust | Verus, its solver (Z3), its description of Rust's standard library, the Rust compiler and linker, and that the operating system and processor work as expected | AnTT (the proof checker), the step that translates source code, the meaning given to that translated code, the program logic's definitions, the statements of the main theorems, the standard library's contracts, models of the processor and Linux, the driver, the compiler's own bootstrap and the build system |
| Not covered | Running out of memory or stack, timing | Running out of memory or stack, timing |
| Maturity | Actively developed research tool | Research preview. Not maintained, and [its known holes](https://github.com/anthropics/rattle/blob/main/rattle/docs/THREAT_MODEL.md#known-holes) are listed. |

So Rattle's proof would reach further, because it doesn't rely on the Rust compiler to translate the program correctly. It still needs the Rust toolchain, which builds AnTT. And today it rests on newer parts: its authors say that no person has read the proof checker's core line by line.

## What has been checked for Rattle so far

AnTT works without the Rattle compiler, so [a script](../rattle/check_definitions.py) could test the draft's definitions:

- They give the right answer in 267 cases: every single signer and every list of up to three signers, in all three modes.
- The counting step has the same form as in the Verus version. This is proved for lists of any length. That both versions have the same approval rule was tested in those cases and compared by reading, not proved.
- Four deliberately broken versions were refused.

The parts that Rattle would generate were small stand-ins. This shows that the **definitions** are right. It says nothing yet about the program or its contract, which only Rattle itself can check.

## What was hard

**Verus:** little. It needed the usual hint that a list with one more element is the old list plus that element.

**Rattle, so far:** the setup. The build needs hours and a lot of memory. The draft follows [an example in Rattle's reference](https://github.com/anthropics/rattle/blob/main/rattle/docs/REFERENCE.md#a-loop) that has almost the same loop, so this function is an easy case for it.

## How it was measured

- AMD Ryzen 9 5900X, Ubuntu 24.04 in WSL 2, while the computer was also in normal use
- Verus 0.2026.12.20.7c69201, with `--no-cheating`
- Checking time: the middle of five runs. The runs took 3.8 to 6.2 seconds.
- Speed, once the computer is idle: [`rattle/verus/bench.rs`](../rattle/verus/bench.rs), the best of seven rounds, on pseudo-random lists in hybrid mode. It is compiled for the same kind of processor that Rattle assumes (x86-64-v3).
- Rattle at commit `3237c14`

## Still to do

1. Build Rattle, and prove the draft or record what stops it.
2. Prove [the small **complete program**](../rattle/example/src/main.rt) that uses `count`, which is also an uncompiled draft. Rattle's authors say to rely on a library's contract only from a verified program, and its speed has to be measured there too.
3. Break the Rattle program in the same five ways.
4. Measure speed and checking time for both on an idle computer.
5. Fill in the empty cells, including how long the proof took to write.
