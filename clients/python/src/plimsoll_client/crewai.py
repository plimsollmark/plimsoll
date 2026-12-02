"""A CrewAI tool that runs model-written code in plimsoll.

    from crewai import Agent
    from plimsoll_client import Client
    from plimsoll_client.crewai import PlimsollCodeTool
    from plimsoll_client.execution import CodeExecutor

    executor = CodeExecutor(Client("https://plimsoll.internal:8746", token=TOKEN))
    agent = Agent(role=..., goal=..., backstory=..., tools=[PlimsollCodeTool(executor)])

CrewAI no longer ships a code interpreter of its own (since April 2026 an agent's
``allow_code_execution`` only warns and points to hosted sandboxes), so this tool is how a
crew runs code on infrastructure you choose.

A crew or agent that opts into CrewAI's tool cache (``Crew(cache=True)``, an agent with
``cache=True`` set or a ``cache_handler``; both off by default in CrewAI 1.15.47) looks a
call up in that cache by tool name and arguments before calling the tool, whatever the
tool's ``cache_function`` says, so another tool of the same name could
answer for this one with nothing run and no run record checked. The tool never writes
to the cache, and constructing one makes every read of CrewAI's ``CacheHandler`` miss
for its name, so no cached answer stands in for a run. A cache handler of your own that
overrides ``read`` is not covered: keep caching off for such a crew (``cache=False``).

The tool, ``plimsoll_run_code`` (code, language, input_files), answers with the dict
``plimsoll_client._code_tool`` describes, as JSON, sized so CrewAI hands the model all of it:
CrewAI 1.15.47 keeps a tool answer estimated at more than a quarter of the model's usable window
in a file and shows the model only its first 2,000 characters. The tool keeps the start and the
end of stdout and stderr and leaves out the middle, marked in ``stdout_cut`` or ``stderr_cut``
(``_code_tool.fit_ends``), so the whole answer stays under that quarter. It learns the model's
window from the agent calling it, through a before-tool-call hook it registers with CrewAI once
per process (it only reads the window and never blocks a call); called outside an agent, it
sizes for CrewAI's assumption about a model whose window it does not know. Every call runs in a fresh
sandbox through :class:`~plimsoll_client.execution.CodeExecutor`, which sets the
isolation floor, the time budget and the software rule; nothing persists between
calls and nothing is installed. Needs ``crewai`` (``pip install
'plimsoll-client[crewai]'``).
"""

from __future__ import annotations

import inspect
import sys
import threading
import warnings
from contextvars import ContextVar
from importlib.metadata import version as _version
from typing import Any, List, Literal, Optional, Sequence, Set, Type

try:
    from crewai.agents.cache.cache_handler import CacheHandler
except ImportError as e:  # pragma: no cover
    raise ImportError("plimsoll_client.crewai needs CrewAI: pip install 'plimsoll-client[crewai]'") from e
import crewai.llms.base_llm as _crewai_llm
import crewai.llms.context_window as _crewai_window
from crewai.hooks import get_before_tool_call_hooks, register_before_tool_call_hook
from crewai.tools import BaseTool
from crewai.utilities.string_utils import sanitize_tool_name
from pydantic import BaseModel, Field, PrivateAttr, create_model

from . import _code_tool as ct
from .execution import CodeExecutor

__all__ = ["PlimsollCodeTool", "InputFile"]


class InputFile(BaseModel):
    """One text file written into the sandbox before the code runs."""

    path: str = Field(description=ct.PATH_HELP)
    content: str = Field(description=ct.CONTENT_HELP)


def _never_cache(_args: Any = None, _result: Any = None) -> bool:
    """A crew with caching on would answer a repeated call from its cache: a run that
    did not happen, with the last call's result (a capacity refusal included)."""
    return False


def _args_schema(languages: Sequence[str]) -> Type[BaseModel]:
    # The language enum names exactly the languages this tool offers.
    return create_model(
        "PlimsollCodeInput",
        code=(str, Field(description=ct.CODE_HELP)),
        language=(Literal[tuple(languages)], Field(default=languages[0], description=f'{ct.LANGUAGE_HELP} Default "{languages[0]}".')),  # type: ignore[valid-type]
        input_files=(Optional[List[InputFile]], Field(default=None, description=ct.FILES_HELP)),
    )


# The names of the plimsoll tools constructed in this process, as CrewAI sanitizes them.
_uncached: Set[str] = set()
_uncached_lock = threading.Lock()


# The CrewAI release whose cache reads were checked, all through CacheHandler.read (the
# framework suite's test_every_cache_read_goes_through_the_handler fails when a locked
# CrewAI reads elsewhere). Another release gets a warning, not a refusal.
_CHECKED_CREWAI = "1.15."


def _never_read_from_cache(name: str) -> None:
    """Makes every CacheHandler read miss for the tool name. CrewAI 1.15.47 reads its
    cache before calling a tool in four places (tools/tool_usage.py twice,
    utilities/agent_utils.py, agents/agent_executor.py), all through CacheHandler.read
    and none asking the tool, so the read is wrapped once, process wide; it changes
    nothing for any other tool's name.
    A CacheHandler.read of another shape is refused, since the guard could not hold."""
    with _uncached_lock:
        _uncached.add(sanitize_tool_name(name))
        if getattr(CacheHandler.read, "_plimsoll_guard", False):
            return
        original = CacheHandler.read
        if list(inspect.signature(original).parameters)[:3] != ["self", "tool", "input"]:
            raise TypeError(
                "plimsoll: this CrewAI's CacheHandler.read does not take (tool, input), so the "
                "guard that keeps a cached answer from standing in for a plimsoll run cannot apply"
            )
        crewai_version = _version("crewai")
        if not crewai_version.startswith(_CHECKED_CREWAI):
            warnings.warn(
                f"plimsoll: the CrewAI cache guard was checked on CrewAI {_CHECKED_CREWAI}x, not "
                f"{crewai_version}; keep tool caching off (cache=False) for crews with plimsoll "
                "tools until it is", stacklevel=3)

        def read(self: CacheHandler, tool: str, input: str) -> Any:
            if sanitize_tool_name(tool) in _uncached:
                return None
            return original(self, tool, input)

        read._plimsoll_guard = True  # type: ignore[attr-defined]
        CacheHandler.read = read  # type: ignore[method-assign]


# CrewAI's own numbers, read from it: it defers an answer estimated at more than THRESHOLD of the usable window, and a
# model whose window it does not know gets DEFAULT tokens of which USAGE are usable. The values beside them are
# CrewAI 1.15.47's, for a release that renames one (the framework suite fails then).
_THRESHOLD = float(getattr(_crewai_llm, "TOOL_RESULT_CONTEXT_WINDOW_THRESHOLD", 0.25))
_UNKNOWN_WINDOW = int(getattr(_crewai_window, "DEFAULT_CONTEXT_WINDOW_SIZE", 8192)
                      * getattr(_crewai_window, "CONTEXT_WINDOW_USAGE_RATIO", 0.85))


def answer_limit(window: int) -> int:
    """The longest answer, in characters, CrewAI hands whole to a model of this usable window (tokens). CrewAI
    estimates a tool answer at one token per four characters, rounded up ((chars + 3) // 4), unless the model's
    class counts tokens itself, and defers it above window * _THRESHOLD tokens; the largest answer it keeps is then
    four times that, rounded down. A class that counts tokens itself (the OpenAI, Anthropic and Gemini ones) counts
    differently, so for it this is an estimate."""
    return 4 * int(window * _THRESHOLD)


# The usable window of the model whose agent is about to call a plimsoll tool, set by _note_window, CrewAI's
# before-tool-call hook, and taken (read and cleared) by the call. The hook and the call run in the same thread
# and context, one call after the other (AgentExecutor._execute_single_native_tool_call in 1.15.47).
_window: ContextVar[Optional[int]] = ContextVar("plimsoll_crewai_window", default=None)
_hook_lock = threading.Lock()


def _note_window(context: Any) -> None:
    """Keeps the window of the calling agent's model for a plimsoll tool's call; for any other tool, nothing. Never
    blocks a call (only False would)."""
    if not isinstance(getattr(context.tool, "_original_tool", None), PlimsollCodeTool):
        return None
    size = getattr(getattr(context.agent, "llm", None), "get_context_window_size", None)
    try:
        window = size() if callable(size) else None
    except Exception:
        window = None
    if isinstance(window, int) and not isinstance(window, bool) and window > 0:
        _window.set(window)
    return None


def _hook_window() -> None:
    """Registers _note_window with CrewAI once, and again if the application cleared CrewAI's hooks since."""
    with _hook_lock:
        if _note_window not in get_before_tool_call_hooks():
            register_before_tool_call_hook(_note_window)


def _take_window() -> int:
    window = _window.get()
    _window.set(None)
    return window if window is not None else _UNKNOWN_WINDOW


class PlimsollCodeTool(BaseTool):
    """CrewAI tool ``plimsoll_run_code``.

    ``languages`` are the languages the tool offers, the first being the default;
    offer only what the daemon's project image runs. ``max_output_chars`` cuts stdout
    and stderr before the model sees them, each to its start and its end (the result says
    ``truncated``, and ``stdout_cut`` or ``stderr_cut`` where the middle was left out); the
    whole answer is also cut so CrewAI shows the model all of it (the module's docstring). Other
    keyword arguments are CrewAI's tool fields (``max_usage_count``,
    ``result_as_answer``, ...).

    The async path (``arun``) calls the tool in a worker thread. Cancelling it cancels
    the call: if Run has not been sent (the daemon's Describe is still answering, say)
    it never is, and a Run in flight has its connection cut, so the worker thread ends
    at once rather than at the executor's deadline. Whether the daemon then stops the
    code depends on its provider (see the README).
    """

    # The cache is closed to it by _never_read_from_cache, not by the name.
    name: str = ct.TOOL_NAME
    description: str = ct.description(ct.LANGUAGES)
    args_schema: Type[BaseModel] = _args_schema(ct.LANGUAGES)

    _executor: CodeExecutor = PrivateAttr()
    _languages: tuple = PrivateAttr()
    _max_output_chars: int = PrivateAttr()

    def __init__(
        self,
        executor: CodeExecutor,
        *,
        languages: Sequence[str] = ct.LANGUAGES,
        max_output_chars: int = ct.MAX_OUTPUT_CHARS,
        **kwargs: Any,
    ) -> None:
        if not isinstance(executor, CodeExecutor):
            raise TypeError("plimsoll: PlimsollCodeTool needs a plimsoll_client.execution.CodeExecutor")
        if "cache_function" in kwargs:
            raise ValueError("plimsoll: PlimsollCodeTool runs every call; its answers are never cached")
        kwargs["cache_function"] = _never_cache
        langs = ct.offered(executor, languages)
        if executor.grant is not None and "description" in kwargs:
            raise ValueError("plimsoll: a granted tool's description is plimsoll's, with the API's own; it tells the model what the code can call")
        kwargs.setdefault("description", ct.description(langs, executor.grant))
        kwargs.setdefault("args_schema", _args_schema(langs))
        super().__init__(**kwargs)
        _never_read_from_cache(self.name)
        _hook_window()
        self._executor = executor
        self._languages = langs
        self._max_output_chars = ct.check_max_output(max_output_chars)

    @property
    def executor(self) -> CodeExecutor:
        return self._executor

    @property
    def languages(self) -> tuple:
        """The languages the tool offers, the first being the default."""
        return self._languages

    # The streams come back whole (sys.maxsize) and fit_ends cuts them, so their ends are kept.
    def _run(self, code: str, language: Optional[str] = None, input_files: Optional[List[Any]] = None) -> str:
        limit = answer_limit(_take_window())
        answer = ct.run(self._executor, self._languages, sys.maxsize, code, language, input_files)
        return ct.answer_json(ct.fit_ends(answer, self._max_output_chars, limit))

    async def _arun(self, code: str, language: Optional[str] = None, input_files: Optional[List[Any]] = None) -> str:
        limit = answer_limit(_take_window())
        answer = await ct.arun(self._executor, self._languages, sys.maxsize, code, language, input_files)
        return ct.answer_json(ct.fit_ends(answer, self._max_output_chars, limit))
