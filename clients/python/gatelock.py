"""The lock the gate runs the client's own suite on (gate-requirements.txt), asked three
questions of the package index.

    python3 -I clients/python/gatelock.py advisories          make py-vuln
    python3 -I clients/python/gatelock.py newest-install      make py-newest-h11
    python3 -I clients/python/gatelock.py newest-is-locked    make py-newest-h11-locked

``advisories`` asks the index for each pinned release and fails when it lists a
security advisory for one. It also asks for a release that is known to have one
(CANARY) and fails when the index no longer says so: an answer that lists nothing
proves nothing unless the same question, asked of a release with an advisory, lists
it. It installs nothing and runs no package's code.

``newest-install`` builds tmp/py-client-newest with the newest release of each pinned
package, whatever the lock says, and ``newest-is-locked`` fails when that release is
not the pinned one, which is how a new release becomes known. Installing a release
nobody here has read, without hashes, runs its code: do it only where nothing can be
taken (.github/workflows/newest-frameworks.yml is that place).

Standard library only.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

CLIENT = Path(__file__).resolve().parent  # clients/python
LOCK = CLIENT / "gate-requirements.txt"
NEWEST = CLIENT.parent.parent / "tmp" / "py-client-newest"
RELEASE = "https://pypi.org/pypi/{name}/{version}/json"

# A release the index lists an advisory for, and the advisory: h11 0.14.0 accepts some
# malformed chunked bodies (CVE-2025-43859), fixed in 0.16.0.
CANARY = ("h11", "0.14.0", "GHSA-vqfr-h8mv-ghfj")

_PIN = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)==([0-9]+(?:\.[0-9]+)*)((?:\s+--hash=sha256:[0-9a-f]{64})+)")


def pins(lock: str) -> List[Tuple[str, str]]:
    """The (name, version) pairs a lock pins: every line that is not a comment is
    NAME==VERSION with at least one sha256 hash, and there is at least one."""
    found: List[Tuple[str, str]] = []
    for line in lock.replace("\\\n", " ").splitlines():
        line = line.split("#")[0].strip()
        if not line:
            continue
        m = _PIN.fullmatch(line)
        if not m:
            raise SystemExit(f"gatelock: not NAME==VERSION --hash=sha256:...: {line!r}")
        found.append((m.group(1).lower(), m.group(2)))
    if not found:
        raise SystemExit("gatelock: the lock pins nothing")
    if len({name for name, _ in found}) != len(found):
        raise SystemExit("gatelock: the lock pins a package twice")
    return found


def advisories(answer: Any) -> List[Tuple[List[str], str]]:
    """The advisories an index's answer for one release lists, less the ones their
    publisher withdrew: each one's names (its ID and aliases) and a line that says it.
    An answer with no list of them is refused: its silence would read as a release
    with none."""
    listed = answer.get("vulnerabilities") if isinstance(answer, dict) else None
    if not isinstance(listed, list):
        raise SystemExit("gatelock: the index's answer has no vulnerabilities list, so it says nothing about advisories")
    out = []
    for v in listed:
        if not isinstance(v, dict) or not isinstance(v.get("id"), str):
            raise SystemExit("gatelock: the index lists an advisory in a form this check does not read")
        if v.get("withdrawn"):
            continue
        names = [v["id"], *[str(a) for a in v.get("aliases") or []]]
        fixed = ", ".join(str(f) for f in v.get("fixed_in") or []) or "no release yet"
        out.append((names, f"{', '.join(names)} (fixed in {fixed}): {v.get('link') or 'no link given'}"))
    return out


def release(name: str, version: str) -> Any:
    with urllib.request.urlopen(RELEASE.format(name=name, version=version), timeout=60) as answer:
        return json.load(answer)


def check_advisories(locked: Sequence[Tuple[str, str]]) -> int:
    name, version, advisory = CANARY
    if not any(advisory in names for names, _ in advisories(release(name, version))):
        print(f"py-vuln: the index does not list {advisory} for {name} {version}, which has it: its answers no longer say what this check reads", file=sys.stderr)
        return 1
    failed = False
    for name, version in locked:
        found = advisories(release(name, version))
        for _, line in found:
            failed = True
            print(f"py-vuln: {name} {version}: {line}", file=sys.stderr)
        if not found:
            print(f"py-vuln: {name} {version}: the index lists no advisory (it lists {advisory} for {CANARY[0]} {CANARY[1]}, so it is answering)")
    return 1 if failed else 0


def newest_of(name: str) -> str:
    """The newest final release of a package that still has a file nobody yanked."""
    sys.path.insert(0, str(CLIENT))
    from frameworks import newest

    return newest.released(newest.index(name), name)[-1][1]


def newest_install(locked: Sequence[Tuple[str, str]]) -> int:
    if NEWEST.exists():
        shutil.rmtree(NEWEST)
    NEWEST.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run([sys.executable, "-m", "venv", str(NEWEST)], check=True)
    pip = [str(NEWEST / "bin" / "python"), "-I", "-m", "pip", "--isolated", "--disable-pip-version-check"]
    for name, version in locked:
        want = newest_of(name)
        print(f"{name}: the newest release is {want}; the gate pins {version}", flush=True)
        # --no-cache-dir: nothing an unread package brought is kept for a later install.
        done = subprocess.run([*pip, "install", "--quiet", "--no-cache-dir", "--no-deps", "--index-url", "https://pypi.org/simple/", f"{name}=={want}"])
        if done.returncode != 0:
            print(f"gatelock: pip could not install {name}=={want}", file=sys.stderr)
            return 1
    subprocess.run([*pip, "freeze", "--all"], check=True)
    return 0


def newest_is_locked(locked: Sequence[Tuple[str, str]]) -> int:
    failed = False
    for name, version in locked:
        want = newest_of(name)
        if want != version:
            failed = True
            print(f"gatelock: {name} {want} is out and the gate pins {version}: read what changed, lock it in gate-requirements.txt and test it", file=sys.stderr)
        else:
            print(f"{name}: the newest release, {want}, is the pinned one")
    return 1 if failed else 0


def main(argv: Sequence[str]) -> int:
    commands: Dict[str, Any] = {"advisories": check_advisories, "newest-install": newest_install, "newest-is-locked": newest_is_locked}
    if len(argv) != 1 or argv[0] not in commands:
        print("usage: gatelock.py advisories|newest-install|newest-is-locked", file=sys.stderr)
        return 2
    return int(commands[argv[0]](pins(LOCK.read_text(encoding="utf-8"))))


if __name__ == "__main__":
    os.environ.pop("PYTHONPATH", None)
    sys.exit(main(sys.argv[1:]))
