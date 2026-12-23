"""Runs an old python-tuf, unchanged, on every case. Started by ../tuf_clients.py."""
import os, shutil, sys, tempfile
from importlib.metadata import version

from tuf.ngclient import Updater, UpdaterConfig

url, cases = sys.argv[1:]
print(f"python-tuf {version('tuf')}, securesystemslib {version('securesystemslib')}")
for case in sorted(os.listdir(cases)):
    work = tempfile.mkdtemp(prefix="py-", dir=os.path.dirname(cases))
    shutil.copy(os.path.join(cases, case, "1.root.json"), os.path.join(work, "root.json"))
    try:
        u = Updater(work, f"{url}/{case}/", work, f"{url}/{case}/", config=UpdaterConfig(prefix_targets_with_hash=False))
        u.refresh()
        path = u.download_target(u.get_targetinfo("app"))
        result = "installed" if open(path, "rb").read() == b"the real app" else "WRONG FILE"
    except Exception as e:
        result = f"refused ({type(e).__name__}: {e})"
    print(f"{case}\t{' '.join(result.split())[:160]}")
