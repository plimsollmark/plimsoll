"""The asyncio faces' worker threads are the client's own pool, not the event loop's
default executor: more calls than that executor holds are in flight at once, the
application's own ``asyncio.to_thread`` work and the client's calls do not wait for
each other, one pool serves every event loop and a forked child, a call past the
limit waits and is dropped unsent when cancelled, and no thread is left after
``shutdown_threads`` or at interpreter exit. A child forked while another thread holds
one of the client's module locks gets locks of its own, so its call is not left waiting
for a thread it does not have."""

from __future__ import annotations

import asyncio
import contextvars
import os
import subprocess
import sys
import threading
import time
import unittest
import warnings
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, List

from plimsoll_client import AsyncClient, Client, PlimsollError, aio
from plimsoll_client import _exchange, _transport

from .test_cancel import Server, describe_answer, wait_for

# Seconds a state that should come at once may take to come. Nothing here passes by
# waiting: each test ends as soon as its state is reached, and only a failure waits this long.
WAIT = 5.0


async def until(pred: Callable[[], bool]) -> bool:
    """Polls on the event loop, so the wait needs no thread of any pool."""
    deadline = time.monotonic() + WAIT
    while not pred():
        if time.monotonic() > deadline:
            return False
        await asyncio.sleep(0.005)
    return True


def pool_threads() -> List[str]:
    return sorted(t.name for t in threading.enumerate() if t.name.startswith("plimsoll-client"))


def reset_pool() -> None:
    aio.shutdown_threads()
    aio.set_max_threads(aio.DEFAULT_MAX_THREADS)


class Pool(unittest.TestCase):
    def setUp(self) -> None:
        reset_pool()  # no thread of an earlier test's
        self.addCleanup(lambda: reset_pool())  # after the server's close, which releases every held call
        self.server = Server()
        self.server.answers["Describe"] = describe_answer()
        self.addCleanup(self.server.close)

    def held_calls(self, n: int) -> int:
        """Starts n calls the server holds and returns how many were in flight at once."""

        async def main() -> int:
            client = AsyncClient(self.server.url)
            calls = [asyncio.ensure_future(client.describe()) for _ in range(n)]
            try:
                await until(lambda: self.server.waiting == n)
                return self.server.waiting
            finally:
                self.server.release.set()
                await asyncio.gather(*calls)

        return asyncio.run(main())

    def test_more_calls_than_the_default_executor_holds_are_all_in_flight_at_once(self) -> None:
        # asyncio's default executor holds min(32, CPUs + 4) threads, so never more than 32.
        self.server.held = {"Describe"}
        self.assertEqual(self.held_calls(100), 100, "calls in flight at once, of 100 awaited together")

    def test_two_event_loops_share_the_one_pool(self) -> None:
        self.server.held = {"Describe"}
        aio.set_max_threads(6)

        async def main() -> None:
            client = AsyncClient(self.server.url)
            await asyncio.gather(*(client.describe() for _ in range(5)))

        loops = [threading.Thread(target=asyncio.run, args=(main(),)) for _ in range(2)]
        for t in loops:
            t.start()
        try:
            # Ten calls from two loops, six threads between them: a pool for each loop would hold all ten.
            self.assertTrue(wait_for(lambda: self.server.waiting == 6, WAIT))
            self.assertEqual(self.server.count("Describe"), 6)  # every thread is held, so no seventh was sent
            self.assertEqual(len(pool_threads()), 6)
        finally:
            self.server.release.set()
            for t in loops:
                t.join()
        self.assertEqual(self.server.count("Describe"), 10)

    def test_the_applications_thread_work_and_the_clients_calls_do_not_wait_for_each_other(self) -> None:
        self.server.held = {"Describe"}
        gate = threading.Event()

        async def main() -> None:
            # The application's pool, as small as one can be, so one call is enough to fill it.
            asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(1))
            client = AsyncClient(self.server.url)
            held = asyncio.ensure_future(client.describe())
            try:
                self.assertTrue(await until(lambda: self.server.waiting == 1))
                ran = asyncio.ensure_future(asyncio.to_thread(lambda: "ran"))
                self.assertTrue(await until(ran.done), "the application's to_thread work waited behind a client call")
                self.server.held = set()  # later calls are answered at once
                app = asyncio.ensure_future(asyncio.to_thread(gate.wait))  # the application's one thread is taken
                call = asyncio.ensure_future(client.describe())
                self.assertTrue(await until(call.done), "a client call waited behind the application's to_thread work")
                self.assertEqual(call.result().provider, "stub")
            finally:
                gate.set()
                self.server.release.set()
            await asyncio.gather(held, app)

        asyncio.run(main())

    def test_a_call_past_the_limit_waits_and_cancelled_while_waiting_is_never_sent(self) -> None:
        self.server.held = {"Describe"}
        aio.set_max_threads(2)

        async def main() -> None:
            client = AsyncClient(self.server.url)
            calls = [asyncio.ensure_future(client.describe()) for _ in range(4)]
            try:
                self.assertTrue(await until(lambda: self.server.waiting == 2))
                # Both threads are held, so the other two calls cannot have been sent.
                self.assertEqual(self.server.count("Describe"), 2)
                self.assertEqual(len(pool_threads()), 2)
                calls[3].cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await calls[3]
            finally:
                self.server.release.set()
            await asyncio.gather(*calls[:3])

        asyncio.run(main())
        self.assertEqual(self.server.count("Describe"), 3)
        for bad in (0, -1, True, 2.0, "4"):
            with self.assertRaises(ValueError):
                aio.set_max_threads(bad)  # type: ignore[arg-type]
        with self.assertRaises(RuntimeError):
            aio.set_max_threads(3)  # the pool has threads, which a new limit would not reach
        aio.shutdown_threads()
        aio.set_max_threads(3)

    def test_the_threads_are_named_and_none_is_left_after_shutdown_threads(self) -> None:
        self.assertEqual(pool_threads(), [])
        self.server.held = {"Describe"}
        self.assertEqual(self.held_calls(3), 3)
        # They outlive the event loop that used them: the next loop's calls find them idle.
        self.assertEqual(pool_threads(), ["plimsoll-client_0", "plimsoll-client_1", "plimsoll-client_2"])
        aio.shutdown_threads()
        self.assertEqual(pool_threads(), [])
        asyncio.run(AsyncClient(self.server.url).describe())  # a later call starts the pool again
        self.assertEqual(pool_threads(), ["plimsoll-client_0"])

    def test_a_call_runs_in_a_copy_of_its_callers_context(self) -> None:
        var: contextvars.ContextVar[str] = contextvars.ContextVar("pool_test", default="unset")

        async def main() -> str:
            var.set("the caller's")
            return await _transport.to_thread(var.get)

        self.assertEqual(asyncio.run(main()), "the caller's")

    def test_a_forked_child_starts_a_pool_of_its_own(self) -> None:
        if not hasattr(os, "fork"):
            self.skipTest("no fork on this platform")
        self.server.held = {"Describe"}
        self.assertEqual(self.held_calls(2), 2)  # the parent's pool has threads, which the child will not
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)  # Python 3.12 warns of any fork with threads
            pid = os.fork()
        if pid == 0:
            code = 1
            try:
                info = asyncio.run(asyncio.wait_for(AsyncClient(self.server.url).describe(), WAIT))
                code = 0 if info.provider == "stub" else 2
            finally:
                os._exit(code)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), 0, "the child's call found no thread")

    def test_no_thread_is_left_and_nothing_is_printed_at_interpreter_exit(self) -> None:
        # Two calls are still in their threads when the event loop ends. asyncio.run cancels both awaits:
        # that cuts the first call's connection, and the open, which is never cut, stays in its thread
        # until the server answers it, with nobody waiting for it and its event loop closed. The
        # interpreter's exit waits for both threads and the idle ones.
        script = """
import asyncio, atexit, threading
from plimsoll_client import AsyncClient
from tests.test_cancel import Server, describe_answer

def left():
    print("left:", sorted(t.name for t in threading.enumerate() if t is not threading.main_thread() and not t.daemon))

atexit.register(left)  # runs after the interpreter has joined its threads
server = Server()
server.answers["Describe"] = describe_answer()

async def main():
    client = AsyncClient(server.url)
    await asyncio.gather(*(client.describe() for _ in range(40)))
    print("pool:", sorted({t.name.rsplit("_", 1)[0] for t in threading.enumerate() if t.name.startswith("plimsoll-client")}))
    server.held = {"Describe", "OpenSession"}
    asyncio.ensure_future(client.describe())
    asyncio.ensure_future(client.open_session())
    while server.waiting < 2:
        await asyncio.sleep(0.005)

asyncio.run(main())
print("the open is still held:", server.count("OpenSession") == 1 and server.waiting >= 1)
server.close()  # answers the open
"""
        out = subprocess.run([sys.executable, "-B", "-W", "error", "-c", script], capture_output=True, text=True, timeout=60)
        self.assertEqual((out.returncode, out.stderr), (0, ""))
        self.assertEqual(out.stdout.splitlines(), ["pool: ['plimsoll-client']", "the open is still held: True", "left: []"])


if __name__ == "__main__":
    unittest.main()


class ForkWhileLocked(unittest.TestCase):
    """hunt-security-50: a thread holds one of the client's module locks across a fork;
    the child's call must end, answered or refused, within its deadline (before, it
    waited for the lock forever, before its deadline existed)."""

    def setUp(self) -> None:
        self.server = Server()
        self.server.answers["Describe"] = describe_answer()
        self.addCleanup(self.server.close)

    def fork_while_held(self, lock_of: Callable[[], threading.Lock], url: str, must_answer: bool) -> None:
        if not hasattr(os, "fork"):
            self.skipTest("no fork on this platform")
        lock = lock_of()
        taken, release = threading.Event(), threading.Event()

        def hold() -> None:
            with lock:
                taken.set()
                release.wait(WAIT)

        holder = threading.Thread(target=hold, daemon=True)
        holder.start()
        self.assertTrue(taken.wait(WAIT))
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)  # Python 3.12 warns of any fork with threads
                pid = os.fork()
            if pid == 0:
                code = 3  # the call did not end within its deadline
                try:
                    outcome: List[str] = []

                    def call() -> None:
                        try:
                            info = Client(url, request_timeout=2.0).describe()
                            outcome.append("answered" if info.provider == "stub" else "other")
                        except PlimsollError as e:
                            outcome.append(f"refused: {type(e).__name__}")

                    t = threading.Thread(target=call, daemon=True)
                    t.start()
                    t.join(WAIT)
                    if outcome:
                        code = 0 if outcome[0] == "answered" or not must_answer else 2
                finally:
                    os._exit(code)
        finally:
            release.set()
            holder.join(WAIT)
        deadline = time.monotonic() + 2 * WAIT
        status = None
        while time.monotonic() < deadline:
            done, status = os.waitpid(pid, os.WNOHANG)
            if done:
                break
            time.sleep(0.01)
        else:
            os.kill(pid, 9)
            os.waitpid(pid, 0)
            self.fail("the forked child did not exit")
        self.assertEqual(os.waitstatus_to_exitcode(status), 0, "the child's call did not end within its deadline (3) or was refused (2)")

    def test_the_self_check_lock(self) -> None:
        self.fork_while_held(lambda: _exchange._check_lock, self.server.url, must_answer=True)

    def test_the_name_lookup_lock(self) -> None:
        # A host name, so the call resolves it under the lookup lock; whether localhost
        # reaches the server's IPv4 socket is the resolver's, so a refusal also ends the call.
        url = self.server.url.replace("127.0.0.1", "localhost")
        self.fork_while_held(lambda: _transport._lookups, url, must_answer=False)
