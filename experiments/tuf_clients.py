#!/usr/bin/env python3
"""Runs the cases from tuf_extra_field.py through other TUF clients.

Each client is unmodified and downloads from a web server on this computer,
with its own download code. Give one or more clients:

  python experiments/tuf_clients.py js=FOLDER old=PYTHON go=PROGRAM rust=PROGRAM

  FOLDER   where "npm install tuf-js" was run
  PYTHON   a Python that has an old python-tuf, such as tuf==3.1.1 with
           securesystemslib[crypto]==0.31.0
  PROGRAM  built in experiments/clients/go or experiments/clients/rust
"""
import functools, http.server, pathlib, re, subprocess, sys, tempfile, threading

from tuf_extra_field import build

HERE = pathlib.Path(__file__).parent / "clients"
COMMANDS = {
    "js": lambda where: ["node", str(HERE / "client.mjs"), str(pathlib.Path(where).resolve())],
    "old": lambda where: [where, str(HERE / "client_old.py")],
    "go": lambda where: [where],
    "rust": lambda where: [where],
}


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def main(arguments):
    cases, *_ = build()
    ok = True
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as top:
        folder = pathlib.Path(top) / "cases"
        for i, (_, files, *_) in enumerate(cases):
            (folder / f"case{i}").mkdir(parents=True)
            for name, data in files.items():
                (folder / f"case{i}" / name).write_bytes(data)
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=folder))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_port}"

        for argument in arguments:
            kind, where = argument.split("=", 1)
            run = subprocess.run(COMMANDS[kind](where) + [url, str(folder)], capture_output=True, text=True, timeout=100)
            if run.returncode:
                raise SystemExit(f"{kind} client did not run:\n{run.stderr[-2000:]}")
            title, *lines = run.stdout.splitlines()
            got = dict(line.split("\t", 1) for line in lines)
            assert len(got) == len(cases), "a case is missing"
            print(f"\n{title}")
            for i, (name, _, _, want) in enumerate(cases):
                result = got[f"case{i}"]
                if name.startswith("THE TRAP"):  # differs between clients, so it is only shown
                    good = True
                elif want == "installed":
                    good = result == want
                else:  # the right refusal: "root was signed by 1/2 keys", or how go-tuf and tough say it
                    role, n = re.search(r": (\w+) was signed by (\d)/2 keys", want).groups()
                    reasons = want.split(": ", 1)[1], f"Verifying {role} failed, not enough signatures, got {n}, want 2", \
                        f"Signature threshold of 2 not met for role {role} ({n} valid signatures)"
                    good = result.startswith("refused") and any(r in result for r in reasons)
                ok &= good
                print(f"  {name:<66} {result[:95]}{'' if good else '   <-- UNEXPECTED, wanted ' + want}")
        server.shutdown()
    print("\nAll outcomes as expected." if ok else "\nSOMETHING WAS UNEXPECTED")
    raise SystemExit(not ok)


if __name__ == "__main__":
    main(sys.argv[1:] or sys.exit(__doc__))
