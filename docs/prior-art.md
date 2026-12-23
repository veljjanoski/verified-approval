# Prior-art check

Date: 23 December 2026. The project was called "authority kernel" at the time and is now the **verified approval library**.

## Verdict

**Go, but with a narrower claim than first proposed.**

Most of the individual pieces already exist, some of them with machine-checked proofs. In particular, the "one algorithm can fail completely" theorem has already been proved in Lean for a fixed hybrid certificate. We must not present that as new.

What I did not find is the combination:

> A reusable, executable verifier whose signers, thresholds and signature types change over time, with a machine-checked proof that authority holds across the **whole history**, even if one signature type fails completely.

"Did not find" is not "does not exist". See [Limits of this check](#limits-of-this-check).

## Closest work

| Project | What it has | What it lacks for our purpose |
|---|---|---|
| [Mi-Cho-Coq generic multisig](https://github.com/spruceid/mi-cho-coq/blob/main/src/contracts_coq/generic_multisig.v) (Tezos, Coq) | Proof that contract code matches a k-of-n specification with a replay counter and changes to keys and threshold | No signature-type rules or failure model. The specification does not require distinct keys or a sensible new threshold. |
| [dregg](https://github.com/emberian/dregg) (Lean) | [Static proof](https://github.com/emberian/dregg/blob/main/metatheory/Dregg2/Crypto/HybridQuorum.lean) that a hybrid certificate survives total failure of either half. [Separate proofs](https://github.com/emberian/dregg/blob/main/metatheory/Dregg2/Apps/PreRotation.lean) about key rotation. | Its hybrid work also covers threshold signatures. In the files I read, none of this is combined with rotation: the rotation proofs do not mention signature types. It is part of a large operating system, not a small library. |
| [pq-tuf-artifact](https://github.com/wxb1104/pq-tuf-artifact) (Python) | **Closest design.** A threshold plus a minimum number of quantum-safe signers, stored in a signed root field, with root rotation, for TUF and Uptane | Tested with 22 attack cases, not machine-checked. The rotation check I read does not compare the new quantum-safe minimum with the old one. |
| [cardano-keri](https://github.com/lambdasistemi/cardano-keri) (Lean and Aiken) | Substantial Lean model of KERI key rotation, thresholds and conflicting rotations | I found no signature-type failure model. The project tracks places where its model and validator differ. |
| [Nockchain lean-wallets](https://github.com/nockchain/lean-wallets) (Lean) | Deep proofs about post-quantum signatures and a two-branch spending lock | Its hybrid option has "no Lean statement", and multi-key and rotation security are listed as open research. |
| [Winnow](https://github.com/winnowwallet/winnow-lean/issues/139) (Lean) | A shipping Bitcoin wallet with proofs of its curve code | Its issue tracker says nothing is yet proved about finalising a shared account's spend. No post-quantum part. |
| [Uptane 2.1.0 Tamarin models](https://github.com/congenial-max/uptane-2.1.0-formal-verification) | Protocol-level proofs, including root version uniqueness | Thresholds and signature-type failure are not stated in its documentation. No verified implementation. |
| [TUF](https://github.com/theupdateframework/specification/blob/master/tuf-spec.md) | The established rules for rotating trust. [TAP 21](https://github.com/theupdateframework/taps/blob/master/tap21.md) adds ML-DSA. | Thresholds count keys, not signature types. I found no machine-checked TUF client. |
| [KERI](https://github.com/trustoverip/kswg-keri-specification/blob/main/spec/spec-body.md) | Commits to the next keys as hashes, with a procedure for recovering from a surprise quantum attack | I found no machine-checked proof of that procedure. |

## A concrete gap in plain key-counting thresholds

One way to migrate TUF is to give each person two keys, one classical and one post-quantum, and raise the threshold. [The one-signer version with a threshold of 2](https://github.com/awslabs/tough/pull/968), from a closed pull request, works well.

It stops working for teams, because a plain threshold doesn't know which keys belong together.

**Example, 2-of-3 people:** there are 6 keys, and two people can supply 4 signatures, so the threshold must be at most 4. If Ed25519 breaks, the attacker forges 3 signatures for free and needs only **one** more key. A 2-of-3 rule has silently become 1-of-3.

**In general,** for `m`-of-`p` people with two keys each and a plain threshold `t`:

- For any `m` people to be able to approve, `t ≤ 2m`.
- For an attacker who can forge one type to still need `m` people, `t ≥ p + m`.
- Both hold only when `m = p`, so everyone must sign.

[A brute-force check](../experiments/tuf_rules.py) agrees for up to 6 people. It is my own derivation, so it should be reviewed independently. It applies to counting separate keys. Combining both signatures into one hybrid key type, as pq-tuf-artifact does, avoids it.

This is the clearest practical reason not to add both kinds of signature together. The library counts **people whose required signatures are all valid**. Giving each signature type its own threshold also solves it, as [the TUF design](tuf-design.md) found later. TUF's maintainers have [discussed a related trap](https://github.com/theupdateframework/go-tuf/issues/723): with a low threshold, one person's two keys count as two people.

## Lessons to adopt

1. **Follow TUF's rotation rule.** Both the old and the new group must approve, and versions go up by exactly one. It is well understood, and it leaves the door open to a TUF adapter.
2. **Don't assume hashes never collide.** dregg found that its first rotation proofs relied on a hash assumption that is false for any real hash, which made them meaningless in practice. Our library avoids hashing altogether.
3. **Prove that valid commands are accepted.** Otherwise a library that rejects everything passes every safety theorem.
4. **Keep the model and the code together.** cardano-keri has to track differences between the two. We prove the code itself.

## What we can and can't claim

**We can aim to claim:** a small, reusable, verified implementation; authority proved over full histories that include migration; and a side-by-side comparison of Verus and Rattle on the same problem.

**We must not claim:** the first verified multisig, the first proof that hybrid signatures survive one failure, or the first quantum-safe quorum design for software updates.

**Contribute instead of building if** we find existing verified code that covers signature-type failure across rotations. The most useful early contacts are the pq-tuf-artifact author and the TUF community.

## Limits of this check

- It was a focused search, not a systematic literature review.
- I read source files or project documentation directly for the projects above, except the Uptane models, where I relied on a summary of the documentation. I built and re-checked none of the proofs.
- I could not find the paper that accompanies pq-tuf-artifact.
- I did not open the Certora and OtterSec verification reports for the [Squads](https://squads.xyz/blog/certora-formal-verification-squads-protocol-v4) multisig on Solana. Read these before publishing any novelty claim.
