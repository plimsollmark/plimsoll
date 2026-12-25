"""The package promises Python 3.10. These parse every module of it, the subpackages'
included, with the 3.10 grammar, which catches syntax a newer interpreter accepts and
3.10 does not (``except*``, type parameter lists, and the like), and look for most of what
that grammar check cannot see from 3.12 on: a replacement field inside an f-string that
reuses the f-string's own quotes, holds a backslash or a comment, or breaks its line. Two
kinds get past: a line continued with a backslash inside the braces, and the quotes of an
f-string two levels out used again. Only a run on Python 3.10 sees every one. Neither can
see a call to a newer standard-library function."""

from __future__ import annotations

import ast
import io
import pathlib
import sys
import tokenize
import unittest
from typing import List

PACKAGE = pathlib.Path(__file__).resolve().parent.parent / "src" / "plimsoll_client"


def _delimiter(token: str) -> str:
    body = token.lstrip("rRbBfFuU")
    return body[:3] if body[:3] in ('"""', "'''") else body[:1]


def refused_by_310(src: str) -> List[str]:
    """What Python 3.10 refuses in src, a line each."""
    try:
        ast.parse(src, feature_version=(3, 10))
    except SyntaxError as e:
        return [f"line {e.lineno}: {e.msg}"]
    if sys.version_info < (3, 12):
        return []  # its own parser is older than the f-strings below
    start, middle, end = (getattr(tokenize, f"FSTRING_{part}") for part in ("START", "MIDDLE", "END"))
    outer: List[str] = []
    found = []
    for tok in tokenize.generate_tokens(io.StringIO(src).readline):
        if outer:
            why = ""
            if tok.type in (start, tokenize.STRING):
                inner = _delimiter(tok.string)
                if inner == outer[-1] or (len(outer[-1]) == 1 and inner[0] == outer[-1]):
                    why = "reuses the f-string's own quotes"
            if "\\" in tok.string and (tok.type == tokenize.STRING or (tok.type == middle and len(outer) > 1)):
                why = "holds a backslash"
            if tok.type == tokenize.COMMENT or (tok.type == tokenize.NL and len(outer[-1]) == 1):
                why = "holds a comment or a line break"
            if why:
                found.append(f"line {tok.start[0]}: a replacement field {why}")
        if tok.type == start:
            outer.append(_delimiter(tok.string))
        elif tok.type == end:
            outer.pop()
    return found


class Python310(unittest.TestCase):
    def test_every_module_compiles(self) -> None:
        modules = sorted(PACKAGE.rglob("*.py"))
        self.assertIn(PACKAGE / "client.py", modules)
        for init in PACKAGE.glob("*/__init__.py"):  # a subpackage's modules are read too
            self.assertIn(init, modules)
        for path in modules:
            with self.subTest(str(path.relative_to(PACKAGE))):
                self.assertEqual(refused_by_310(path.read_text(encoding="utf-8")), [])

    def test_the_check_sees_what_310_refuses(self) -> None:
        for src in ("f'{d['k']}'", "f'{\"\\n\".join(x)}'", "f'{f\"\\n\"}'", "f'{\nx}'", "f'''{x # why\n}'''", "try: pass\nexcept* ValueError: pass"):
            with self.subTest(src):
                self.assertNotEqual(refused_by_310(src), [])
        for src in ("f'{d[\"k\"]}\\n'", "f'''{\nx}'''", "f\"{', '.join(f'{x}' for x in y)}\""):
            with self.subTest(src):
                self.assertEqual(refused_by_310(src), [])


if __name__ == "__main__":
    unittest.main()
