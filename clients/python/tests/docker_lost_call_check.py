"""A lost call end to end on a real docker session, through the Python client (sync and async).

Run by lost_call_docker_test.go against a daemon on the docker provider with the dropped-answer proxy in
front of it (clientsuite.ServeDropped): a session call whose trace ID is ``drop-answer`` runs to its end on
the daemon and its connection is cut before the answer, so the call ran and its sender never heard. A second
client takes the session over from the checkpoint store and is held to what docs/sessions.md says of a
lost call: the session is recovering and refuses every call before sending it; the kept answer came back and
is the lost record's; a checkpoint saved while recovering makes the next client recovering too; after
``resolve_lost_call`` calls go on from the lost record's place in the chain; the lost command ran once.
"""

import asyncio
import json
import os
import unittest
from typing import List

from plimsoll_client import (
    AsyncClient,
    CellResult,
    Client,
    MemoryCheckpointStore,
    PlimsollError,
    RecoveringError,
)

DAEMON = "docker-lost-call"
LOST = "open('/work/lost.log', 'a').write('ran\\n')\nprint('lost-output-7431')"
COUNT = "print(open('/work/lost.log').read().count('ran'))"


def _env(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        if os.environ.get("PLIMSOLL_DOCKER_REQUIRED") == "1":
            raise RuntimeError(f"{name} is not set")
        raise unittest.SkipTest(f"{name} is not set; run through lost_call_docker_test.go")
    return value


def _client() -> Client:
    return Client(_env("PLIMSOLL_DOCKER_LOSTCALL_URL"), _env("PLIMSOLL_DOCKER_LOSTCALL_TOKEN"), daemon_name=DAEMON)


def _audit_calls(session: str) -> List[int]:
    """The session call numbers the daemon's audit log shows it ran ("code run" lines)."""
    calls = []
    with open(_env("PLIMSOLL_DOCKER_AUDIT_LOG"), encoding="utf-8") as f:
        for line in f:
            entry = json.loads(line)
            if entry.get("msg") == "code run" and entry.get("session") == session:
                calls.append(int(entry["session_call"]))
    return calls


class DockerLostCall(unittest.TestCase):
    def test_sync_client_takes_over_across_a_lost_call(self) -> None:
        store = MemoryCheckpointStore()
        a = _client().open_session(checkpoint_store=store, checkpoint_key="user-1/lost")
        session = a.fingerprint
        self.addCleanup(self._close, store, "user-1/lost")
        a.run_cell("x = 1")
        with self.assertRaises(PlimsollError) as lost:
            a.run_cell(LOST, trace_id="drop-answer")
        self.assertIsNone(lost.exception.not_dispatched, "the call was sent and may have run")
        pending = store.load("user-1/lost")
        assert pending is not None
        self.assertEqual((pending.state, pending.request_sha256), ("pending", a.lost_request_sha256))

        b = _client().attach_session("user-1/lost", store=store)
        call = b.lost_call
        assert call is not None and call.record is not None
        self.assertEqual(call.request_sha256, a.lost_request_sha256)
        self.assertEqual(call.record.sequence, 2)
        # The kept answer: the lost call's own, its result digest the record's (the client recomputed it).
        assert isinstance(call.answer, CellResult), call.answer
        self.assertIn("lost-output-7431", call.answer.stdout_text)
        assert call.answer.record is not None
        self.assertEqual(call.answer.record.sha256, call.record.sha256)

        # Recovering: every call is refused before it is sent, the lost call's repeat included.
        for code in (LOST, "w = 0"):
            with self.assertRaises(RecoveringError) as refused:
                b.run_cell(code)
            self.assertEqual(refused.exception.not_dispatched, "request")
        self.assertIsNotNone(b.lost_call, "a refusal resolved the session")
        b.checkpoint()
        self.assertIsNotNone(b.lost_call, "saving a checkpoint resolved the session")
        self.assertEqual(_audit_calls(session), [1, 2], "a call ran while recovering")

        # A checkpoint saved while recovering: the next client is recovering too, with the digest alone.
        held = store.load("user-1/lost")
        assert held is not None
        self.assertEqual(held.checkpoint.recovering_request_sha256, a.lost_request_sha256)
        c = _client().attach_session("user-1/lost", store=store)
        self.assertIsNotNone(c.lost_call)
        assert c.lost_call is not None
        self.assertEqual((c.lost_call.request_sha256, c.lost_call.record, c.lost_call.answer),
                         (a.lost_request_sha256, None, None))
        # The earlier holder is still recovering, so it is refused before it sends (it would be stale if it sent).
        for holder in (b, c):
            with self.assertRaises(RecoveringError) as refused:
                holder.run_cell("w = 0")
            self.assertEqual(refused.exception.not_dispatched, "request")

        c.resolve_lost_call()
        self.assertIsNone(c.lost_call)
        res = c.run_cell(COUNT)
        self.assertEqual(res.stdout_text.strip(), "1", "the lost command did not run exactly once")
        assert res.record is not None
        self.assertEqual((res.record.sequence, res.record.previous_sha256), (3, call.record.sha256))
        summary = c.close()
        self.assertEqual((summary.calls, summary.last_record_sha256), (3, res.record.sha256))
        self.assertEqual(_audit_calls(session), [1, 2, 3], "the lost call ran again")

    def test_async_client_takes_over_across_a_lost_call(self) -> None:
        async def run() -> None:
            store = MemoryCheckpointStore()
            ac = AsyncClient(_env("PLIMSOLL_DOCKER_LOSTCALL_URL"), _env("PLIMSOLL_DOCKER_LOSTCALL_TOKEN"), daemon_name=DAEMON)
            a = await ac.open_session(checkpoint_store=store, checkpoint_key="user-1/async-lost")
            session = a.fingerprint
            self.addCleanup(self._close, store, "user-1/async-lost")
            await a.run_cell("x = 1")
            with self.assertRaises(PlimsollError) as lost:
                await a.run_cell(LOST, trace_id="drop-answer")
            self.assertIsNone(lost.exception.not_dispatched)
            b = await ac.attach_session("user-1/async-lost", store=store)
            call = b.lost_call
            assert call is not None and call.record is not None
            assert isinstance(call.answer, CellResult), call.answer
            self.assertIn("lost-output-7431", call.answer.stdout_text)
            assert call.answer.record is not None
            self.assertEqual(call.answer.record.sha256, call.record.sha256)
            for code in (LOST, "w = 0"):
                with self.assertRaises(RecoveringError) as refused:
                    await b.run_cell(code)
                self.assertEqual(refused.exception.not_dispatched, "request")
            self.assertEqual(_audit_calls(session), [1, 2], "a call ran while recovering")
            await b.resolve_lost_call()
            self.assertIsNone(b.lost_call)
            res = await b.run_cell(COUNT)
            self.assertEqual(res.stdout_text.strip(), "1", "the lost command did not run exactly once")
            assert res.record is not None
            self.assertEqual((res.record.sequence, res.record.previous_sha256), (3, call.record.sha256))
            summary = await b.close()
            self.assertEqual(summary.calls, 3)
            self.assertEqual(_audit_calls(session), [1, 2, 3])

        asyncio.run(run())

    @staticmethod
    def _close(store: MemoryCheckpointStore, key: str) -> None:
        """Closes whatever the store still holds open, by taking it over (a no-op once closed)."""
        try:
            s = _client().attach_session(key, store=store)
        except PlimsollError:
            return
        s.resolve_lost_call()
        s.close()


if __name__ == "__main__":
    unittest.main()
