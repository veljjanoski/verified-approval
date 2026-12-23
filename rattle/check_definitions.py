#!/usr/bin/env python3
"""Tests specs/Lib.antt with AnTT, Rattle's proof checker. It doesn't need the Rattle compiler.

  python3 rattle/check_definitions.py RATTLE_CHECKOUT ANTT

It checks the definitions against every list of up to three signers, proves that adding a
signer changes the count as in the Verus version, and makes sure that four broken versions are refused. The parts that Rattle would
generate are small stand-ins here, so this says nothing about src/lib.rt or its proof.
"""
import itertools, json, pathlib, re, subprocess, sys, tempfile

checkout, antt = (pathlib.Path(a).resolve() for a in sys.argv[1:])
spec = (pathlib.Path(__file__).parent / "specs/Lib.antt").read_text(encoding="utf-8")
library = {"std": f"{checkout}/antt/lib", "native": f"{checkout}/antt/lib/native"}

PRELUDE = """pub from Prim.Native.Nat use ℕ, ◌+◌
pub from std.Bool use Bool, cond, false, not, true, ◌&&◌, ◌||◌
pub from native.Bool use eqb
pub from std.List use List, [], ◌∷◌
pub from std.Path use refl, ◌≡◌
"""
TYPES = """from std.Bool use Bool

pub record Verdict : Type 0 where
  pub classical : Bool
  pub pq : Bool
"""
LAW = """from Prim.Native.Nat use ℕ, ◌+◌
from RattleGenerated.Prelude use List, [], cond, ◌∷◌, ◌≡◌
from Rattle.approvals.types use Verdict
from Rattle.approvals.specs use approves, count_approvals
from native.Nat use add_assoc, add_comm
from std.List use ◌++◌
from std.Path use ap, sym, ◌∙◌

-- A signer at the end adds one if they approve. The Verus version is defined this way.
at_end : (mode : ℕ) (vs : List Verdict) (v : Verdict) →
    count_approvals mode (vs ++ (v ∷ [])) ≡ count_approvals mode vs + cond (approves mode v) 1 0
at_end mode [] v = add_comm (cond (approves mode v) 1 0) 0
at_end mode (x ∷ vs) v =
    ap (λ n. cond (approves mode x) 1 0 + n) (at_end mode vs v)
    ∙ sym (add_assoc (cond (approves mode x) 1 0) (count_approvals mode vs) (cond (approves mode v) 1 0))
"""


def cases():
    """Expected answers come from the rule in reference/reference.py: bit 1 is classical, bit 2 is post-quantum."""
    names, text = ["neither", "classical", "pq", "both"], lambda x: "true" if x else "false"
    lines = ["from RattleGenerated.Prelude use [], false, true, ◌∷◌, ◌≡◌, refl", "from Rattle.approvals.types use Verdict",
             "from Rattle.approvals.specs use approves, count_approvals", ""]
    for v, name in enumerate(names):
        lines += [f"abbrev {name} : Verdict", f"{name} = record {{ classical = {text(v & 1)}; pq = {text(v & 2)} }}", ""]
    facts = []
    for mode in (1, 2, 3):
        facts += [f"approves {mode} {names[v]} ≡ {text(v & mode == mode)}" for v in range(4)]
        for size in range(4):
            for vs in itertools.product(range(4), repeat=size):
                listed = "".join(f"{names[v]} ∷ " for v in vs)
                facts.append(f"count_approvals {mode} ({listed}[]) ≡ {sum(v & mode == mode for v in vs)}")
    for i, fact in enumerate(facts):
        lines += [f"case{i} : {fact}", f"case{i} = refl", ""]
    return len(facts), "\n".join(lines)


def broken(old, new):
    assert spec.count(old) == 1, old
    return spec.replace(old, new)


def main():
    rule = "(v.classical || not (needs_classical mode)) && (v.pq || not (needs_pq mode))"
    versions = {
        "our definitions": spec,
        "either signature is enough": broken(rule, rule.replace("&&", "||")),
        "ignore the mode": broken(rule, "v.classical && v.pq"),
        "count signatures": broken("cond (approves mode v) 1 0 +", "cond v.classical 1 0 + cond v.pq 1 0 +"),
        "start at 1": broken("count_approvals _ [] = 0", "count_approvals _ [] = 1"),
    }
    total, facts = cases()
    ok = True
    with tempfile.TemporaryDirectory() as top:
        def write(folder, project, **files):
            folder = pathlib.Path(top) / folder
            folder.mkdir()
            project = {"src": ".", "native-extensions": ["nat"], **project}
            (folder / "antt-project.json").write_text(json.dumps(project))
            files["Lib"] = "".join(f"pub mod {name}\n" for name in files)
            for name, text in files.items():
                (folder / f"{name}.antt").write_text(text, encoding="utf-8")
            return folder

        def check(folder, file):
            run = subprocess.run([antt, "check", f"{file}.antt"], cwd=folder, capture_output=True, text=True,
                                 encoding="utf-8", env={"ANTT_CACHE_DIR": f"{top}/cache"}, timeout=300)
            text = run.stdout + run.stderr
            count = re.search(r"(\d+) declaration\(s\) admitted, (\d+) rejected", text)
            return run.returncode, int(count[1]), int(count[2]), text

        write("prelude", {"name": "RattleGenerated", "mounts": library}, Prelude=PRELUDE)
        for i, (name, text) in enumerate(versions.items()):
            mounts = library | {"RattleGenerated": "../prelude", "Rattle.approvals": "."}
            folder = write(f"v{i}", {"name": f"Version{i}", "mounts": mounts}, types=TYPES, specs=text, Cases=facts, Law=LAW)
            code, right, wrong, output = check(folder, "Cases")
            if i:
                good = code == 1 and wrong > 0 and "TypeMismatch" in output
                print(f"{name}: {'refused' if good else 'NOT REFUSED'}, {wrong} wrong answers")
            else:
                law_code, _, _, law_output = check(folder, "Law")
                good = (code, right, wrong, law_code) == (0, total + 4, 0, 0)  # four signers are defined first
                print(f"{name}: {total} cases {'pass' if code == 0 else 'FAIL'}, counting law {'proved' if law_code == 0 else 'NOT PROVED'}")
                if not good:
                    print(output[:2000], law_output[:2000])
            ok &= good
    raise SystemExit(not ok)


main()
