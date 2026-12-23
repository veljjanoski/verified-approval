#!/usr/bin/env python3
"""Plants known bugs and checks that Verus rejects every one.

Each bug is planted twice where that makes sense:
  code: only the running code is wrong, so it no longer matches the rules.
  spec: the rules themselves are wrong, so a security theorem must fail.

Usage: VERUS=/path/to/verus python3 scripts/mutants.py [--jobs N]
"""
import os, re, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "verified", "src")
VERUS = os.environ.get("VERUS", "verus")

# (name, where, file, old text, new text)
MUTANTS = [
    ("signatures counted instead of signers", "code", "lib.rs",
     "        if (!c || v.classical) && (!q || v.pq) {\n            n += 1;\n        }",
     "        if c && v.classical {\n            n += 1;\n        }\n        if q && v.pq {\n            n += 1;\n        }"),
    ("signatures counted instead of signers", "spec", "spec.rs",
     "if approves(mode, vs.last()) { 1nat } else { 0nat }",
     "(if needs_classical(mode) && vs.last().classical { 1nat } else { 0nat }) + (if needs_pq(mode) && vs.last().pq { 1nat } else { 0nat })"),
    ("either class is enough", "code", "lib.rs",
     "(!c || v.classical) && (!q || v.pq)", "(c && v.classical) || (q && v.pq)"),
    ("either class is enough", "spec", "spec.rs",
     "    &&& needs_classical(mode) ==> v.classical\n    &&& needs_pq(mode) ==> v.pq",
     "    (needs_classical(mode) && v.classical) || (needs_pq(mode) && v.pq)"),
    ("rotation skips the current quorum", "code", "lib.rs",
     "return Err(Reject::Downgrade);\n                }\n                if count(self.authority.mode, verdicts, 0, n) < self.authority.threshold as usize {",
     "return Err(Reject::Downgrade);\n                }\n                if false {"),
    ("rotation skips the current quorum", "spec", "spec.rs",
     "|| !has_quorum(s.authority, current_verdicts(s, vs)) {",
     "|| (c is Authorise && !has_quorum(s.authority, current_verdicts(s, vs))) {"),
    ("rotation skips the new quorum", "code", "lib.rs",
     "if count(new.mode, verdicts, n, verdicts.len()) < new.threshold as usize {", "if false {"),
    ("rotation skips the new quorum", "spec", "spec.rs",
     "                && has_quorum(new, new_verdicts(s, vs)) {", "                {"),
    ("downgrade allowed", "code", "lib.rs",
     "if pq_required(self.authority.mode) && !pq_required(new.mode) {", "if false {"),
    ("downgrade allowed", "spec", "spec.rs",
     "&& (needs_pq(s.authority.mode) ==> needs_pq(new.mode))", ""),
    ("version ignored", "code", "lib.rs", "if version != self.version {", "if false {"),
    ("version not signed", "spec", "spec.rs",
     "tag_authorise() + domain + be64(version) + be64(number) + digest",
     "tag_authorise() + domain + be64(0) + be64(number) + digest"),
    ("domain ignored", "code", "lib.rs", "if !same(&copy(b, 8, 40), &self.domain) {", "if false {"),
    ("number ignored", "code", "lib.rs", "if number <= self.last_number {", "if false {"),
    ("number ignored", "spec", "spec.rs", "if number > s.last_number {", "if true {"),
    ("duplicate keys allowed", "code", "lib.rs",
     "if q.id >= s.id || (classical_required(mode) && same(&q.classical, &s.classical))\n            || (pq_required(mode) && same(&q.pq, &s.pq)) {",
     "if q.id >= s.id {"),
    ("duplicate keys allowed", "spec", "spec.rs",
     "    &&& needs_classical(mode) ==> a.classical != b.classical\n    &&& needs_pq(mode) ==> a.pq != b.pq\n", ""),
    ("threshold of zero allowed", "code", "lib.rs", "threshold < 1 || ", ""),
    ("threshold of zero allowed", "spec", "spec.rs",
     "&&& 1 <= a.threshold <= a.signers.len()", "&&& a.threshold <= a.signers.len()"),
    ("unreachable threshold allowed", "code", "lib.rs", " || threshold > n {", " {"),
    ("unreachable threshold allowed", "spec", "spec.rs",
     "&&& 1 <= a.threshold <= a.signers.len()", "&&& 1 <= a.threshold"),
    ("trailing bytes allowed", "code", "lib.rs",
     "if total != 3 + n as usize * width {", "if total < 3 + n as usize * width {"),
    ("wrong payload number reported", "code", "lib.rs",
     "Approved::Payload { number, digest }))", "Approved::Payload { number: self.last_number, digest }))"),
    ("signers in any order", "code", "lib.rs", "if q.id >= s.id ||", "if q.id == s.id ||"),
    ("signers in any order", "spec", "spec.rs",
     "        (#[trigger] a.signers[i]).id < (#[trigger] a.signers[j]).id\n        && distinct",
     "        (#[trigger] a.signers[i]).id != (#[trigger] a.signers[j]).id\n        && distinct"),
]


def run(m):
    name, where, file, old, new = m   # old == new means: the correct code, as a control
    with tempfile.TemporaryDirectory() as d:
        src = os.path.join(d, "src")
        shutil.copytree(ROOT, src)
        path = os.path.join(src, file)
        text = open(path, encoding="utf-8").read()
        if old != new and text.count(old) != 1:
            return m, "STALE", f"text found {text.count(old)} times"
        open(path, "w", encoding="utf-8").write(text.replace(old, new) if old != new else text)
        cmd = [VERUS, "--crate-type=lib", "--triggers-mode", "silent", "--num-threads", "2"]
        if where == "spec":  # only theorems count here, not the code that no longer matches
            cmd += ["--verify-module", "theorems", "--verify-module", "codec"]
        else:  # the running code is all in lib.rs
            cmd += ["--verify-root"]
        out = subprocess.run(cmd + [os.path.join(src, "lib.rs")], capture_output=True, text=True, cwd=d)
        text = out.stdout + out.stderr
    res = re.search(r"verification results:: (\d+) verified, (\d+) errors", text)
    if not res:
        return m, "BROKEN", text.strip()[:300]   # did not even compile: proves nothing
    failed = set()
    for f, line in re.findall(r"^error.*\n\s*--> \S*?(\w+\.rs):(\d+)", text, re.M):
        for prev in reversed(open(os.path.join(ROOT, f), encoding="utf-8").read().split("\n")[:int(line)]):
            fn = re.match(r"\s*(?:pub |broadcast |proof )*fn (\w+)", prev)
            if fn:
                failed.add(fn[1])
                break
    return m, "caught" if int(res[2]) else "MISSED" if old != new else "clean", "fails: " + (", ".join(sorted(failed)) or "nothing")


def main():
    jobs = int(sys.argv[sys.argv.index("--jobs") + 1]) if "--jobs" in sys.argv else 4
    texts = {(open(os.path.join(ROOT, f), encoding="utf-8").read().replace(a, b), f) for _, _, f, a, b in MUTANTS}
    assert len(texts) == len(MUTANTS), "two planted bugs are the same"
    # Without this control, a proof that always fails would count as catching everything.
    controls = [("correct code", "code", "lib.rs", "", ""), ("correct code", "spec", "spec.rs", "", "")]
    bad = 0
    with ThreadPoolExecutor(jobs) as pool:
        for (name, where, *_), status, detail in pool.map(run, controls + MUTANTS):
            bad += status != ("clean" if name == "correct code" else "caught")
            print(f"{status:7} {where:5} {name:40} {detail}", flush=True)
    print(f"{bad} problems" if bad else f"all {len(MUTANTS)} planted bugs caught, correct code passes")
    sys.exit(bad != 0)


main()
