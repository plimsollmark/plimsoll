"""Settings the Go test (client_test.go) passes to the suites that need a daemon.

Run alone, those suites skip, except the ones whose daemons tests/_standin.py can stand in for
(test_execution.py starts them itself). Under ``go test ./clients/python``,
PLIMSOLL_INTEGRATION_REQUIRED=1 turns a missing setting into a failure, so a pass
there means every case ran.
"""

from __future__ import annotations

import os
import unittest
from typing import Optional

REQUIRED = os.environ.get("PLIMSOLL_INTEGRATION_REQUIRED") == "1"


# The stand-ins a test module started (tests/_standin.py Fleet), or None. A setting the Go driver
# gave is always the real daemon's; a stand-in answers only where there is none, never under
# PLIMSOLL_INTEGRATION_REQUIRED=1.
fleet: Optional[object] = None


def setting(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        if REQUIRED:
            raise RuntimeError(f"{name} is not set, and PLIMSOLL_INTEGRATION_REQUIRED=1")
        stood = fleet.value(name) if fleet is not None else None  # type: ignore[attr-defined]
        if stood is not None:
            return stood
        raise unittest.SkipTest(f"{name} is not set; run through `go test ./clients/python`")
    return value
