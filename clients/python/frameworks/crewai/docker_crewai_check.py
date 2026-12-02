"""PlimsollCodeTool on a real docker daemon (plimsoll/sandbox-python under the docker provider),
run by TestCrewAIDocker in make docker-suite: two calls in a row through CrewAI's own tool-call
path (BaseTool.run), and the second finds nothing the first left behind. The first call writes a
file in its working directory, in /tmp and in /dev/shm (the three places a project run can
write), and starts a background process in a session of its own; it then looks for all four
with the same search the second call makes, so the search is shown to find them. The second
call finds none of them, on another host name. The tool's calls go through CodeExecutor and the
shared code-tool path that the Agno and LangChain tools use too, so this covers those tools'
calls as well.

Not a test_*.py, so the framework suite (TestPythonFrameworks, with no docker) never collects
it."""

from __future__ import annotations

import json
import os
import secrets
import sys
import unittest

from plimsoll_client import Client
from plimsoll_client.crewai import PlimsollCodeTool
from plimsoll_client.execution import CodeExecutor

URL = os.environ.get("PLIMSOLL_DOCKER_SESSIONS_URL", "")
# The tier the daemon's docker runtime gives: container under runc, kernel under runsc.
FLOOR = os.environ.get("PLIMSOLL_DOCKER_FLOOR", "container")

if not URL:
    sys.exit("PLIMSOLL_DOCKER_SESSIONS_URL is not set: run through TestCrewAIDocker (make docker-suite)")

# What each call runs: plant (the first call only), then report what it can find of the mark.
# The process is found by its command line in /proc, which in a container lists only that
# container's processes; the call's own process is left out.
CODE = """
import json, os, socket, subprocess, sys
MARK = {mark!r}
PLACES = [os.path.join(os.getcwd(), MARK), "/tmp/" + MARK, "/dev/shm/" + MARK]
if {plant!r}:
    for p in PLACES:
        with open(p, "w") as f:
            f.write("left by the first call")
    subprocess.Popen([sys.executable, "-c", "import time; time.sleep(600)", MARK], start_new_session=True,
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    import time; time.sleep(0.5)
procs = []
for pid in os.listdir("/proc"):
    if not pid.isdigit() or int(pid) == os.getpid():
        continue
    try:
        with open("/proc/" + pid + "/cmdline", "rb") as f:
            if MARK.encode() in f.read():
                procs.append(int(pid))
    except OSError:
        pass
print(json.dumps({{"host": socket.gethostname(), "cwd": os.getcwd(),
                  "files": [p for p in PLACES if os.path.exists(p)], "processes": procs}}))
"""


class TwoCallsShareNoSandbox(unittest.TestCase):
    def test_the_second_call_finds_nothing_the_first_left_behind(self) -> None:
        tool = PlimsollCodeTool(CodeExecutor(Client(URL), minimum_isolation=FLOOR))
        mark = "plimsoll-left-behind-" + secrets.token_hex(8)

        def call(plant: bool) -> dict:
            answer = json.loads(tool.run(code=CODE.format(mark=mark, plant=plant)))
            self.assertEqual((answer.get("ran"), answer.get("exit_code")), (True, 0), answer)
            print(f"\n{'first' if plant else 'second'} call: {answer['stdout'].strip()}")
            return json.loads(answer["stdout"])

        first = call(True)
        # The search finds what the first call left: all three files and the process.
        self.assertEqual(len(first["files"]), 3, first)
        self.assertEqual(len(first["processes"]), 1, first)

        second = call(False)
        self.assertEqual(second["files"], [], "a file the first call wrote is still there")
        self.assertEqual(second["processes"], [], "a process the first call started is still running")
        self.assertNotEqual(second["host"], first["host"], "the second call ran on the first call's host")


if __name__ == "__main__":
    unittest.main()
