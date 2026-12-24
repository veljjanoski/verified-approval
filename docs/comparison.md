# Rust and Verus compared with Rattle: one small function

**In short:** both tools prove this function and refuse every broken version we tried. Rattle can carry a proof down to the machine code of a complete program, which we did for one small example. Verus was much easier to set up, checks faster, and its program runs faster.

## What is compared

One function from the library: given the mode and each signer's results, **how many signers approve?** It matters for security, because counting signatures instead of people would let too few people approve.

Both versions count a whole list and have the same rule:

- [`rattle/verus/count.rs`](../rattle/verus/count.rs), in Rust, proved with Verus
- [`rattle/src/lib.rt`](../rattle/src/lib.rt), in Rattle, with [a small program](../rattle/example/src/main.rt) that uses it

This is one small function, written by the same author with AI help. It can't show which tool is better in general.

## Results

| | Rust and Verus | Rattle |
|---|---|---|
| Proved | **Yes** | **Yes** |
| Broken versions refused | [5 of 5](../rattle/verus/check.sh) | [6 of 6](../rattle/check.sh): the same five, and a false promise about the program |
| Lines: program and data type | 21 | 18 |
| Lines: contract | 2 | 2 |
| Lines: rules | 18 | 9 |
| Lines: proof | 8 | 7 |
| Lines: imports and wrappers | 3 | 12 |
| Time to check the function | 0.8 s | 2.6 s |
| Time to check a complete program, down to machine code | Verus stops at the source code | 4.3 s, plus about 4 minutes the first time for Rattle's library |
| Speed, 5 signers | 2.1 ns | 3.2 ns |
| Speed, 16 signers | 2.8 ns | 7.3 ns |
| Speed, 1,000,000 signers | 0.10 ns each | 0.37 ns each |
| Setting up the tool | One download, plus the Rust version it needs | Built from source: about 3 hours with 12 threads, plus 38 minutes for the proof checker |

Lines leave out blanks, comments and Rattle's Bazel build files. For comparison, the whole library has 89 proved items and takes about 3 seconds to check with Verus.

**Why Rust is faster here:** both compilers turned the loop into vector instructions that count 16 signers at a time. But the loop from Rust's compiler (LLVM) needs only about a quarter as many instructions, and it uses registers twice as wide.

The difference doesn't matter in practice. Checking one signer's two signatures takes about 300,000 ns in [the demo](../demo/src/main.rs), and counting 16 signers takes less than 10 ns with either tool.

## What each result means

The two proofs don't promise the same thing.

| | Rust and Verus | Rattle |
|---|---|---|
| For every list and mode, the proof is about | The Rust source code | MIR, the compiler's intermediate form of the program |
| For the example's one fixed list, it is about | Not tried | The final machine code |
| You trust | Verus, its solver (Z3), its description of Rust's standard library, the Rust compiler and linker, and that the operating system and processor work as expected | AnTT (the proof checker), the step that translates source code, the meaning given to that translated code, the program logic's definitions, the statements of the main theorems, the standard library's contracts, models of the processor and Linux, the driver, the compiler's own bootstrap and the build system |
| Not covered | Running out of memory or stack, timing | Running out of memory or stack, timing |
| Maturity | Actively developed research tool | Research preview. Not maintained, and [its known holes](https://github.com/anthropics/rattle/blob/main/rattle/docs/THREAT_MODEL.md#known-holes) are listed. |

So Rattle's proof reaches further in one direction: from the intermediate form to machine code, the translation is proved and not trusted. But only a complete program gets that guarantee, and only for what its `main` promises. Here that is the answer 3 for five fixed signers.

The step before it, from source code to the intermediate form, is trusted, and Rattle's authors say that it silently miscompiles some programs. Rattle also needs the Rust toolchain, which builds AnTT. And it rests on newer parts: its authors say that no person has read the proof checker's core line by line.

## Does the Rattle proof mean anything?

It passed on the first try, so we looked for reasons not to believe it.

- **Broken versions are refused for the right reason.** In each case Rattle names a proof goal that is left open. Three break the step from one signer to the next, two break the start of the loop, and the last breaks the program's result.
- **No axioms.** A Rattle proof can't use an axiom unless the build files list it, and ours list none.
- **The program's claim is pinned.** [One file](../rattle/example/proofs/Guarantee.antt) states what the finished proof has to say about the whole program: it always ends, never panics, does no input or output, and its exit status is 3. When run, it gives 3.
- **The definitions were tested separately,** with [a script](../rattle/check_definitions.py) that needs only the proof checker: 267 cases, plus a proof for lists of any length that adding a signer changes the count as in the Verus version. That both versions have the same approval rule was tested in those cases and compared by reading, not proved.

An open goal means that Rattle's tactic found no proof. That is strong evidence that the broken version is wrong, but not a proof of it. The same goes for Verus.

## What was hard

**Verus:** little. It needed the usual hint that a list with one more element is the old list plus that element.

**Rattle:** the setup, not the proof. The build takes hours and a lot of memory. The proof itself needed only the loop invariant, and Rattle's default tactic did the rest. But this function is an easy case, because [an example in Rattle's reference](https://github.com/anthropics/rattle/blob/main/rattle/docs/REFERENCE.md#a-loop) has almost the same loop. A harder function could turn out very differently.

## How it was measured

- AMD Ryzen 9 5900X, Ubuntu 24.04 in WSL 2 with 24 GB of memory, while the computer was almost idle
- Verus 0.2026.12.20.7c69201, with `--no-cheating`
- Rattle at commit `3237c14`
- Checking time: the middle of five runs, or of three for the complete program. In both cases the first run was slower. Rattle's time includes compiling.
- Speed: [Rust](../rattle/verus/bench.rs) and [Rattle](../rattle/bench/src/main.rt) programs that do the same work on the same pseudo-random lists, in hybrid mode. Each reports the best of seven rounds. We ran them in turns, four times each, and the results varied by less than 2%.
- Both speed tests use full optimisation, for the kind of processor that Rattle assumes (x86-64-v3).

## What this doesn't show

- That `count` is right in machine code for every list. That would need a verified program that takes any list as input.
- How either tool copes with a larger or harder program.
- How much work the proofs would be for a person. An AI wrote both.
- Anything about Rattle's future speed. It is a research preview.
