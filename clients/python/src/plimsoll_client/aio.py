"""An asyncio face on the client, for async agent frameworks.

Each call runs the blocking client in a worker thread, so the checks, the errors
and the results are exactly the synchronous client's.

The threads are the client's own, one pool for the process and every event loop in
it, named ``plimsoll-client_N``: the calls neither wait behind the application's
``asyncio.to_thread`` work nor take its threads. At most :data:`DEFAULT_MAX_THREADS`
calls (100) run at once; one more waits for a free thread, in order, with no limit on
how many wait and nothing raised, and its request timeout starts when its thread does.
:func:`set_max_threads` changes the limit. The framework adapters' async paths use the
same pool. Idle threads stay for the next call and end when the interpreter exits;
:func:`shutdown_threads` ends them sooner.

Cancelling an awaiting task cancels its request too, through a
:class:`~plimsoll_client.CancelHandle`: a request not yet sent (a session call
waiting for the one before it, say) is never sent, and a request in flight has its
connection cut, so its thread returns at once. A cut request may still have run
on the daemon; a session whose call was cut sends nothing more (see
:class:`~plimsoll_client.Session`).

Two calls are left to finish instead. ``open_session``: cutting it once the daemon
had answered would leave a session nobody holds the ID of until it expired, so the
open runs to its answer in its thread and a session it opens after the cancel is
closed. And ``AsyncSession.close``, which is the release of the session.
"""

from __future__ import annotations

import asyncio
import ssl
import threading
from typing import Any, List, Optional, Sequence

from . import _validate as v
from ._transport import DEFAULT_MAX_THREADS, DEFAULT_RATE_LIMIT_MAX_WAIT, DEFAULT_RATE_LIMIT_RETRIES, close_abandoned, in_thread, set_max_threads, shutdown_threads, to_thread
from .checkpoint import CheckpointStore, SessionCheckpoint
from .client import DEFAULT_REQUEST_TIMEOUT, Client, Session, _close_failed
from .files import FilesOperation, FilesResult
from .types import (
    CellResult,
    Info,
    JavaScriptResult,
    LostCall,
    ModuleResult,
    ProjectResult,
    RepeatHint,
    SessionEnded,
    SessionSummary,
    SoftwareRule,
)

__all__ = ["AsyncClient", "AsyncSession", "DEFAULT_MAX_THREADS", "set_max_threads", "shutdown_threads"]


class AsyncClient:
    """The asynchronous counterpart of :class:`Client`, with the same arguments."""

    def __init__(
        self,
        base_url: str,
        token: Optional[str] = None,
        *,
        insecure_http: bool = False,
        request_timeout: float = DEFAULT_REQUEST_TIMEOUT,
        ssl_context: Optional[ssl.SSLContext] = None,
        daemon_name: Optional[str] = None,
        rate_limit_retries: int = DEFAULT_RATE_LIMIT_RETRIES,
        rate_limit_max_wait: float = DEFAULT_RATE_LIMIT_MAX_WAIT,
    ) -> None:
        # A rate refusal's wait is waited in the call's own thread of the client's pool.
        self.sync = Client(
            base_url, token, insecure_http=insecure_http, request_timeout=request_timeout, ssl_context=ssl_context, daemon_name=daemon_name,
            rate_limit_retries=rate_limit_retries, rate_limit_max_wait=rate_limit_max_wait,
        )
        """The synchronous client every call goes through."""

    def __repr__(self) -> str:
        return f"AsyncClient({self.sync.base_url!r})"

    async def describe(self) -> Info:
        return await in_thread(self.sync.describe)

    async def run_cell(
        self,
        code: str,
        language: str = "python",
        *,
        files: v.FilesArg = None,
        prefer_warm: bool = False,
        timeout: Optional[float] = None,
        minimum_isolation: Optional[str] = None,
        software: Optional[SoftwareRule] = None,
        trace_id: Optional[str] = None,
    ) -> CellResult:
        """:meth:`Client.run_cell` in a worker thread."""
        return await in_thread(
            self.sync.run_cell, code, language, files=files, prefer_warm=prefer_warm, timeout=timeout,
            minimum_isolation=minimum_isolation, software=software, trace_id=trace_id,
        )

    async def run_javascript(
        self,
        code: str,
        *,
        timeout: Optional[float] = None,
        minimum_isolation: Optional[str] = None,
        software: Optional[SoftwareRule] = None,
        grant_profile: Optional[str] = None,
        trace_id: Optional[str] = None,
    ) -> JavaScriptResult:
        return await in_thread(
            self.sync.run_javascript,
            code,
            timeout=timeout,
            minimum_isolation=minimum_isolation,
            software=software,
            grant_profile=grant_profile,
            trace_id=trace_id,
        )

    async def run_project(
        self,
        files: v.FilesArg,
        steps: Sequence[str],
        artifacts: Sequence[str] = (),
        *,
        timeout: Optional[float] = None,
        minimum_isolation: Optional[str] = None,
        software: Optional[SoftwareRule] = None,
        grant_profile: Optional[str] = None,
        trace_id: Optional[str] = None,
    ) -> ProjectResult:
        return await in_thread(
            self.sync.run_project,
            files,
            steps,
            artifacts,
            timeout=timeout,
            minimum_isolation=minimum_isolation,
            software=software,
            grant_profile=grant_profile,
            trace_id=trace_id,
        )

    async def run_module(
        self,
        model: str,
        rows: Sequence[Sequence[float]],
        *,
        end_time: float,
        step: float,
        timeout: Optional[float] = None,
        minimum_isolation: Optional[str] = None,
        software: Optional[SoftwareRule] = None,
        trace_id: Optional[str] = None,
    ) -> ModuleResult:
        return await in_thread(
            self.sync.run_module,
            model,
            rows,
            end_time=end_time,
            step=step,
            timeout=timeout,
            minimum_isolation=minimum_isolation,
            software=software,
            trace_id=trace_id,
        )

    async def open_session(
        self,
        *,
        minimum_isolation: Optional[str] = None,
        software: Optional[SoftwareRule] = None,
        lifetime: Optional[float] = None,
        idle_timeout: Optional[float] = None,
        trace_id: Optional[str] = None,
        languages: Optional[Sequence[str]] = None,
        owner: Optional[str] = None,
        warm_only: bool = False,
        keep_no_answer: bool = False,
        repeat_hint: bool = False,
        checkpoint_store: Optional[CheckpointStore] = None,
        checkpoint_key: Optional[str] = None,
    ) -> "AsyncSession":
        # Cancelling the await does not stop the open in its thread, and a session
        # the daemon opens after the cancel would reach nobody and hold its slot
        # until it expired. So the thread closes a session nobody waits for any
        # more, and one it handed over just as the cancel came is closed here.
        lock = threading.Lock()
        handed: List[Session] = []
        abandoned = False

        def open_in_thread() -> Optional[Session]:
            s = self.sync.open_session(
                minimum_isolation=minimum_isolation,
                software=software,
                lifetime=lifetime,
                idle_timeout=idle_timeout,
                trace_id=trace_id,
                languages=languages,
                owner=owner,
                warm_only=warm_only,
                keep_no_answer=keep_no_answer,
                repeat_hint=repeat_hint,
                checkpoint_store=checkpoint_store,
                checkpoint_key=checkpoint_key,
            )
            with lock:
                if not abandoned:
                    handed.append(s)
                    return s
            s._close_quietly()
            return None

        try:
            s = await to_thread(open_in_thread)
        except asyncio.CancelledError:
            with lock:
                abandoned = True
                orphans = list(handed)
            for o in orphans:
                close_abandoned(o._close_quietly)
            raise
        if s is None:  # unreachable: only a cancel abandons the open
            raise asyncio.CancelledError()
        return AsyncSession(s)

    async def attach_session(
        self, key: str, *, store: CheckpointStore, fingerprint: Optional[str] = None, trace_id: Optional[str] = None
    ) -> "AsyncSession":
        """:meth:`Client.attach_session`. Cancelling the await cuts the attach's
        connection; the daemon may have moved the session to this worker all the same,
        so nothing is retried and the stored checkpoint may now be stale."""
        return AsyncSession(await in_thread(self.sync.attach_session, key, store=store, fingerprint=fingerprint, trace_id=trace_id))


class AsyncSession:
    """The asynchronous counterpart of :class:`Session`; ``async with`` closes it."""

    def __init__(self, session: Session) -> None:
        self.sync = session
        """The synchronous session every call goes through."""

    def __repr__(self) -> str:
        return f"Async{self.sync!r}"

    async def __aenter__(self) -> "AsyncSession":
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        # A cancel that comes during the close is not an Exception, and is raised.
        try:
            await self.close()
        except Exception as close_error:
            _close_failed(exc, close_error)

    @property
    def fingerprint(self) -> str:
        return self.sync.fingerprint

    @property
    def isolation(self) -> str:
        return self.sync.isolation

    @property
    def repeat_hint_after(self) -> int:
        return self.sync.repeat_hint_after

    @property
    def last_repeat_hint(self) -> Optional[RepeatHint]:
        return self.sync.last_repeat_hint

    @property
    def ended(self) -> Optional[SessionEnded]:
        return self.sync.ended

    @property
    def stopped(self) -> Optional[str]:
        return self.sync.stopped

    @property
    def calls(self) -> int:
        return self.sync.calls

    @property
    def lost_call(self) -> Optional[LostCall]:
        """:attr:`Session.lost_call`: the call this session is recovering from, or None."""
        return self.sync.lost_call

    async def resolve_lost_call(self) -> None:
        """:meth:`Session.resolve_lost_call`, in a thread: a store-backed session writes its
        store."""
        await to_thread(self.sync.resolve_lost_call)

    async def checkpoint(self) -> SessionCheckpoint:
        """:meth:`Session.checkpoint`, in a thread: it waits for a call in flight."""
        return await to_thread(self.sync.checkpoint)

    async def run_javascript(
        self,
        code: str,
        *,
        timeout: Optional[float] = None,
        minimum_isolation: Optional[str] = None,
        software: Optional[SoftwareRule] = None,
        grant_profile: Optional[str] = None,
        trace_id: Optional[str] = None,
    ) -> JavaScriptResult:
        return await in_thread(
            self.sync.run_javascript,
            code,
            timeout=timeout,
            minimum_isolation=minimum_isolation,
            software=software,
            grant_profile=grant_profile,
            trace_id=trace_id,
        )

    async def run_project(
        self,
        files: v.FilesArg,
        steps: Sequence[str],
        artifacts: Sequence[str] = (),
        *,
        timeout: Optional[float] = None,
        minimum_isolation: Optional[str] = None,
        software: Optional[SoftwareRule] = None,
        grant_profile: Optional[str] = None,
        trace_id: Optional[str] = None,
    ) -> ProjectResult:
        return await in_thread(
            self.sync.run_project,
            files,
            steps,
            artifacts,
            timeout=timeout,
            minimum_isolation=minimum_isolation,
            software=software,
            grant_profile=grant_profile,
            trace_id=trace_id,
        )

    async def run_cell(
        self,
        code: str,
        language: str = "python",
        *,
        files: v.FilesArg = None,
        timeout: Optional[float] = None,
        minimum_isolation: Optional[str] = None,
        software: Optional[SoftwareRule] = None,
        trace_id: Optional[str] = None,
    ) -> CellResult:
        return await in_thread(
            self.sync.run_cell,
            code,
            language,
            files=files,
            timeout=timeout,
            minimum_isolation=minimum_isolation,
            software=software,
            trace_id=trace_id,
        )

    async def run_files(
        self,
        op: FilesOperation,
        *,
        timeout: Optional[float] = None,
        minimum_isolation: Optional[str] = None,
        software: Optional[SoftwareRule] = None,
        trace_id: Optional[str] = None,
    ) -> FilesResult:
        return await in_thread(
            self.sync.run_files,
            op,
            timeout=timeout,
            minimum_isolation=minimum_isolation,
            software=software,
            trace_id=trace_id,
        )

    async def close(self) -> SessionSummary:
        return await to_thread(self.sync.close)
