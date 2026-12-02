"""The newest release of a framework inside the range its plimsoll package accepts.

    python3 clients/python/frameworks/newest.py install crewai langchain
    python3 clients/python/frameworks/newest.py range crewai langchain

A package such as crewai-plimsoll accepts a range of its framework's versions, and the gate
tests the first of them, the locked one. ``install`` reads the range from the package's
pyproject.toml, asks the package index for the framework's releases, and installs the newest
inside the range into tmp/py-frameworks-newest/<name>, a new environment, with whatever pip
resolves beside it and the test tools the suite's requirements.in names; it fails when pip
would install another version than that one. ``range`` fails when the newest release of all
is outside the range, which is how a new minor release becomes known.

This installs packages nobody here has read, without hashes, and runs their code. Run it
only where nothing can be taken: no token that can write, no key, no cache another job
restores. .github/workflows/newest-frameworks.yml is that place. Standard library only.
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
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Tuple

CLIENT = Path(__file__).resolve().parent.parent  # clients/python
ENVIRONMENTS = CLIENT.parent.parent / "tmp" / "py-frameworks-newest"
INDEX = "https://pypi.org/simple/"

Version = Tuple[int, ...]


class Range(NamedTuple):
    """A package's requirement ``distribution>=floor,<ceiling``."""

    distribution: str
    floor: Version
    ceiling: Version
    requirement: str

    def holds(self, version: Version) -> bool:
        return self.floor <= version < self.ceiling


def final(text: str) -> Optional[Version]:
    """A final release's version, or None for a pre-release, a development or a post release.

    Trailing zeros go, so 1.16 and 1.16.0 are one version."""
    if not re.fullmatch(r"[0-9]+(\.[0-9]+)*", text):
        return None
    parts = [int(p) for p in text.split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def declared(pyproject: str) -> Range:
    """The one range among a package's [project] dependencies."""
    project = re.search(r"(?ms)^\[project\]$(.*?)(?=^\[|\Z)", pyproject)
    listed = project and re.search(r"(?ms)^dependencies = \[(.*?)^\]", project.group(1))
    if not listed:
        raise SystemExit("newest: no [project] dependencies list, one requirement a line")
    found = []
    for requirement in re.findall(r'"([^"]+)"', listed.group(1)):
        m = re.fullmatch(r"([A-Za-z0-9._-]+)>=([0-9.]+),<([0-9.]+)", requirement)
        if m:
            floor, ceiling = final(m.group(2)), final(m.group(3))
            if floor is None or ceiling is None or floor >= ceiling:
                raise SystemExit(f"newest: {requirement!r} is not a range of final releases")
            found.append(Range(m.group(1), floor, ceiling, requirement))
    if len(found) != 1:
        raise SystemExit(f"newest: want one requirement NAME>=FLOOR,<CEILING, found {len(found)}")
    return found[0]


def released(answer: Dict[str, Any], distribution: str) -> List[Tuple[Version, str]]:
    """The final releases an index's answer lists that still have a file nobody yanked, oldest first."""
    available = set()
    for f in answer["files"]:
        # A wheel is NAME-VERSION-TAGS.whl and a source archive NAME-VERSION.tar.gz.
        name = f["filename"]
        if f.get("yanked"):
            continue
        if name.endswith(".whl"):
            available.add(name.split("-")[1])
        elif name.endswith(".tar.gz"):
            available.add(name[: -len(".tar.gz")].rpartition("-")[2])
    out = [(v, text) for text in available for v in [final(text)] if v is not None]
    if not out:
        raise SystemExit(f"newest: the index lists no final release of {distribution}")
    return sorted(out)


def index(distribution: str) -> Dict[str, Any]:
    request = urllib.request.Request(
        f"{INDEX}{distribution}/", headers={"Accept": "application/vnd.pypi.simple.v1+json"}
    )
    with urllib.request.urlopen(request, timeout=60) as answer:
        return json.load(answer)


def test_tools(requirements_in: str, distribution: str) -> List[str]:
    """The other lines of a suite's requirements.in: what the suite needs beside the framework."""
    lines = [line.split("#")[0].strip() for line in requirements_in.splitlines()]
    return [r for r in lines if r and not re.match(re.escape(distribution) + r"(?![A-Za-z0-9._-])", r)]


def out_of_range(accepted: Range, releases: Sequence[Tuple[Version, str]]) -> Optional[str]:
    newest, text = releases[-1]
    if accepted.holds(newest):
        return None
    return (
        f"the newest release is {accepted.distribution} {text}, outside the accepted range "
        f"{accepted.requirement}: lock and test it, then move the range"
    )


def install(name: str, accepted: Range, releases: Sequence[Tuple[Version, str]]) -> Optional[str]:
    inside = [(v, text) for v, text in releases if accepted.holds(v)]
    if not inside:
        return f"the index lists no release inside {accepted.requirement}"
    want, text = inside[-1]
    print(f"{name}: the newest release inside {accepted.requirement} is {text}", flush=True)
    place = ENVIRONMENTS / name
    if place.exists():
        shutil.rmtree(place)
    subprocess.run([sys.executable, "-m", "venv", str(place)], check=True)
    python = str(place / "bin" / "python")
    tools = test_tools((CLIENT / "frameworks" / name / "requirements.in").read_text(), accepted.distribution)
    pip = [python, "-I", "-m", "pip", "--isolated", "--disable-pip-version-check"]
    # --no-cache-dir: nothing an unread package brought is kept for a later install.
    done = subprocess.run([*pip, "install", "--quiet", "--no-cache-dir", "--index-url", INDEX, accepted.requirement, *tools])
    if done.returncode != 0:
        return f"pip could not install {accepted.requirement}"
    subprocess.run([*pip, "freeze", "--all"], check=True)
    listed = json.loads(subprocess.run([*pip, "list", "--format=json"], check=True, stdout=subprocess.PIPE).stdout)
    got = {re.sub(r"[-_.]+", "-", p["name"]).lower(): p["version"] for p in listed}.get(accepted.distribution.lower())
    if got is None or final(got) != want:
        return f"pip installed {accepted.distribution} {got}, and the newest release inside the range is {text}"
    return None


def main(argv: Sequence[str]) -> int:
    if len(argv) < 2 or argv[0] not in ("install", "range"):
        print("usage: newest.py install|range FRAMEWORK...", file=sys.stderr)
        return 2
    failed = False
    for name in argv[1:]:
        if not re.fullmatch(r"[a-z_]+", name):
            raise SystemExit(f"newest: {name!r} is not a framework's directory")
        package = CLIENT / f"{name.replace('_', '-')}-plimsoll"
        accepted = declared((package / "pyproject.toml").read_text())
        releases = released(index(accepted.distribution), accepted.distribution)
        fault = install(name, accepted, releases) if argv[0] == "install" else out_of_range(accepted, releases)
        if fault:
            failed = True
            print(f"newest: {name}: {fault}", file=sys.stderr, flush=True)
        elif argv[0] == "range":
            print(f"{name}: the newest release, {releases[-1][1]}, is inside {accepted.requirement}")
    return 1 if failed else 0


if __name__ == "__main__":
    os.environ.pop("PYTHONPATH", None)
    sys.exit(main(sys.argv[1:]))
