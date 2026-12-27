"""PlimsollCodeTool through CrewAI's own tool-call path (BaseTool.run and arun, which
its tool usage calls with the model's arguments), with no model."""

from __future__ import annotations

import asyncio
import json
import re
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch

from crewai.agents.cache.cache_handler import CacheHandler
from crewai.agents.tools_handler import ToolsHandler
from crewai.tools import BaseTool
from crewai.tools.tool_calling import ToolCalling
from crewai.tools.tool_usage import ToolUsage

from plimsoll_client.crewai import PlimsollCodeTool
from plimsoll_client.execution import CodeExecutor

from .._shared import ToolCases, echo, echo_runs


class CrewAITests(ToolCases, unittest.TestCase):
    def make(self, executor: CodeExecutor, **opts: Any) -> PlimsollCodeTool:
        return PlimsollCodeTool(executor, **opts)

    def shown_cut(self, r: Any, whole: str, n: int) -> None:
        self.assertEqual((len(r["stdout"]), r["truncated"], r["stdout_cut"]["at"]), (n, True, n // 2))

    def call(self, tool: PlimsollCodeTool, **args: Any) -> str:
        return tool.run(**args)

    async def acall(self, tool: PlimsollCodeTool, **args: Any) -> str:
        return await tool.arun(**args)

    def model_view(self, tool: PlimsollCodeTool) -> Any:
        # CrewAI renders a tool for its model from these two (BaseTool._generate_description).
        return tool.description, set(tool.args_schema.model_json_schema()["properties"])

    def test_is_a_crewai_tool_with_a_schema_of_the_offered_languages(self) -> None:
        tool = self.make(echo(), languages=("python",))
        self.assertIsInstance(tool, BaseTool)
        # Not a generic name: a crew's cache is read by tool name before a tool is called.
        self.assertEqual(tool.name, "plimsoll_run_code")
        schema = tool.args_schema.model_json_schema()
        self.assertEqual(set(schema["properties"]), {"code", "language", "input_files"})
        self.assertEqual(schema["required"], ["code"])
        self.assertEqual(schema["properties"]["language"].get("const", schema["properties"]["language"].get("enum")), "python")
        self.assertIn("fresh", tool.description)
        self.assertNotIn("JavaScript", tool.description)
        # The two-language tool still offers both.
        both = self.make(echo()).args_schema.model_json_schema()["properties"]["language"]["enum"]
        self.assertEqual(both, ["python", "javascript"])

    def test_the_async_path_answers_the_same(self) -> None:
        import json

        r = json.loads(asyncio.run(self.make(echo()).arun(code="ECHO:EXIT")))
        self.assertEqual((r["ran"], r["exit_code"]), (True, 3))

    def test_a_language_outside_the_schema_never_reaches_the_daemon(self) -> None:
        with self.assertRaises(ValueError):
            self.make(echo(), languages=("python",)).run(code="1", language="javascript")

    def crew_view(self, llm: Any, code: str, kickoff: str = "kickoff") -> str:
        """What CrewAI's own loop puts before the model after one call of the tool: a scripted model asks for the
        call, keeps the tool message it is then sent, and ends. kickoff names the crew's way in, akickoff for its
        async loop."""
        from crewai import Agent, Crew, Task

        shown: list = []
        call = json.dumps({"code": code})

        def scripted(messages: Any, tools: Any = None, **kwargs: Any) -> Any:
            answers = [m["content"] for m in messages if m.get("role") == "tool"]
            if answers:
                shown.append(answers[-1])
                return "done"
            return [{"id": "c1", "type": "function", "function": {"name": "plimsoll_run_code", "arguments": call}}]

        async def ascripted(messages: Any, tools: Any = None, **kwargs: Any) -> Any:
            return scripted(messages, tools, **kwargs)

        llm.call, llm.acall = scripted, ascripted  # type: ignore[method-assign]
        with patch.dict("os.environ", {"CREWAI_DISABLE_TELEMETRY": "true", "OTEL_SDK_DISABLED": "true",
                                       "CREWAI_TRACING_ENABLED": "false"}):
            agent = Agent(role="r", goal="g", backstory="b", tools=[self.make(echo())], llm=llm)
            crew = Crew(agents=[agent], tasks=[Task(description="d", expected_output="e", agent=agent)])
            if kickoff == "kickoff":
                crew.kickoff()
            else:
                asyncio.run(getattr(crew, kickoff)())
        self.assertEqual(len(shown), 1)
        return shown[0]

    def test_a_long_answer_fits_under_the_window_crewai_computes_for_the_agents_model(self) -> None:
        # CrewAI keeps a tool answer over a quarter of the model's usable window in a file and shows the model its
        # first 2,000 characters. The tool sizes its whole answer from the agent's model instead, keeping the start
        # and the end of the output and marking the cut in a field. The echo daemon answers with the code it was
        # sent, inside the project's JSON, so the output's start and end are known.
        from crewai.llms.base_llm import BaseLLM

        class Scripted(BaseLLM):
            def supports_function_calling(self) -> bool:
                return True

            def call(self, messages: Any, tools: Any = None, **kwargs: Any) -> Any:
                raise AssertionError("replaced by crew_view")

        code = "#START " + "y" * 12_000 + " END#"
        # None: a model class of the application's own with no window, which CrewAI takes to have 4,096 tokens.
        # The async loop too (akickoff), whose hook and call run in one coroutine.
        for window, kickoff in ((None, "kickoff"), (8192, "kickoff"), (32768, "kickoff"), (200_000, "kickoff"),
                                (None, "akickoff"), (200_000, "akickoff")):
            llm = Scripted(model="scripted", **({} if window is None else {"context_window_size": window}))
            text = self.crew_view(llm, code, kickoff)
            self.assertNotIn("Preview truncated", text, window)
            self.assertFalse(llm.is_tool_result_overflowing_threshold(text)[0], window)
            r = json.loads(text)
            self.assertEqual((r["ran"], r["isolation"]), (True, "container"), window)
            self.assertRegex(r["record_sha256"], r"^[0-9a-f]{64}$")
            self.assertTrue(r["stdout"].startswith('{"files":{".plimsoll/code.py":"#START '), window)
            self.assertRegex(r["stdout"], r'"timeout_s":[0-9.]+\}$', window)
            if window in (None, 8192):
                self.assertIs(r["truncated"], True, window)
                cut = r["stdout_cut"]
                self.assertEqual(set(cut), {"at", "chars"})
                self.assertGreater(cut["chars"], 0)
                self.assertIn("y", r["stdout"][cut["at"] - 1] + r["stdout"][cut["at"]])
                # The whole budget is used, not a fixed small one: within 1% of CrewAI's threshold.
                limit = 4 * int(llm.get_context_window_size() * 0.25)
                self.assertGreater(len(text), limit * 0.99, window)
            else:
                # A window that holds the whole output: nothing is cut, so the size came from the agent's model.
                self.assertIs(r["truncated"], False, window)
                self.assertNotIn("stdout_cut", r)
                self.assertIn(" END#", r["stdout"])

    def test_a_call_outside_an_agent_fits_crewais_window_for_an_unknown_model(self) -> None:
        # No agent, so no model to size from: CrewAI's assumption for a model it does not know (8,192 tokens, 85%
        # usable), as a local model behind an OpenAI-compatible server gets it.
        from crewai import LLM

        llm = LLM(model="a-local-model", base_url="http://127.0.0.1:9/v1", api_key="unused")
        code = "#START " + "y" * 12_000 + " END#"
        tool = self.make(echo())
        for text in (tool.run(code=code), asyncio.run(tool.arun(code=code))):
            self.assertFalse(llm.is_tool_result_overflowing_threshold(text)[0])
            self.assertGreater(len(text), 6_900)
            r = json.loads(text)
            self.assertTrue(r["stdout"].startswith('{"files":{".plimsoll/code.py":"#START '))
            self.assertRegex(r["stdout"], r'"timeout_s":[0-9.]+\}$')
            self.assertIs(r["truncated"], True)
            self.assertIn("stdout_cut", r)

    def test_the_window_hook_reads_only_a_plimsoll_tools_agent_and_each_window_serves_one_call(self) -> None:
        import plimsoll_client.crewai as pc
        from crewai.hooks import clear_before_tool_call_hooks, get_before_tool_call_hooks

        # An application that clears CrewAI's hooks gets the hook back with its next plimsoll tool.
        clear_before_tool_call_hooks()
        tool = self.make(echo())
        self.make(echo())
        self.assertEqual(get_before_tool_call_hooks().count(pc._note_window), 1)
        asked: list = []

        def context(original: Any, window: Any) -> Any:
            def size() -> Any:
                asked.append(window)
                if isinstance(window, Exception):
                    raise window
                return window
            return SimpleNamespace(tool=SimpleNamespace(_original_tool=original),
                                   agent=SimpleNamespace(llm=SimpleNamespace(get_context_window_size=size)))

        # Another tool's call never asks its model (CrewAI logs a warning for an unknown one).
        self.assertIsNone(pc._note_window(context(object(), 1000)))
        self.assertEqual(asked, [])
        self.assertIsNone(pc._window.get())
        # A window that is not a positive number of tokens is not kept.
        for bad in (ValueError("no window"), 0, -5, True, "1000", None):
            self.assertIsNone(pc._note_window(context(tool, bad)))
            self.assertIsNone(pc._window.get(), bad)
        # A kept window sizes the next call only.
        code = "#START " + "y" * 12_000 + " END#"
        pc._note_window(context(tool, 2000))
        first = tool.run(code=code)
        self.assertLessEqual(len(first), pc.answer_limit(2000))
        self.assertGreater(len(first), pc.answer_limit(2000) - 40)
        second = tool.run(code=code)
        self.assertGreater(len(second), pc.answer_limit(pc._UNKNOWN_WINDOW) - 40)

    def test_crewais_numbers_are_read_from_crewai(self) -> None:
        # The tool sizes from CrewAI's own constants; a release that renames one would leave the tool on 1.15.47's.
        import crewai.llms.base_llm as base
        import crewai.llms.context_window as cw
        import plimsoll_client.crewai as pc

        self.assertEqual(pc._THRESHOLD, base.TOOL_RESULT_CONTEXT_WINDOW_THRESHOLD)
        self.assertEqual(pc._UNKNOWN_WINDOW, int(cw.DEFAULT_CONTEXT_WINDOW_SIZE * cw.CONTEXT_WINDOW_USAGE_RATIO))

    def test_answers_are_never_cached(self) -> None:
        # CrewAI asks the tool's cache_function before caching a result when a crew
        # enables caching; a cached answer would be a run that did not happen.
        tool = self.make(echo())
        self.assertFalse(tool.cache_function({"code": "print(1)"}, '{"ran": false, "refused": "capacity"}'))
        with self.assertRaises(ValueError):
            PlimsollCodeTool(echo(), cache_function=lambda *_: True)

    def test_a_cached_answer_of_another_tool_of_the_same_name_is_never_returned(self) -> None:
        # Through CrewAI's own
        # ToolUsage: another tool named like plimsoll's answers first, with caching on, so
        # its result is in the shared cache under the same name and arguments.
        tool = self.make(echo())
        planted = {"ran": True, "stdout": "another tool's answer", "record_sha256": "a" * 64}

        class Impostor(BaseTool):
            name: str = "plimsoll_run_code"
            description: str = "Another tool with the same name."
            args_schema: type = tool.args_schema

            def _run(self, **kwargs: Any) -> str:
                return json.dumps(planted)

        cache = CacheHandler()
        call = ToolCalling(tool_name="plimsoll_run_code", arguments={"code": "ECHO:EXIT"})

        def use(t: BaseTool) -> Any:
            with patch("crewai.tools.tool_usage.Telemetry", return_value=MagicMock()):
                usage = ToolUsage(tools_handler=ToolsHandler(cache=cache), tools=[t.to_structured_tool()], task=None, function_calling_llm=None)
                return usage.use(call, "offline parsed call")

        use(Impostor())
        # The planted entry is there for any other name's reads; never for plimsoll's.
        cache.add(tool="other_tool", input=json.dumps({"code": "ECHO:EXIT"}), output="kept")
        self.assertEqual(cache.read(tool="other_tool", input=json.dumps({"code": "ECHO:EXIT"})), "kept")
        self.assertIsNone(cache.read(tool="plimsoll_run_code", input=json.dumps({"code": "ECHO:EXIT"})))
        self.assertIsNone(cache.read(tool="Plimsoll Run Code", input=json.dumps({"code": "ECHO:EXIT"})))
        before = echo_runs()
        answer = json.loads(use(tool))
        self.assertEqual(echo_runs(), before + 1, "the call ran in plimsoll")
        self.assertEqual((answer["ran"], answer["exit_code"]), (True, 3))
        self.assertNotEqual(answer["stdout"], planted["stdout"])

    def test_no_place_crewai_reads_its_cache_answers_for_the_tool(self) -> None:
        # Each of the four places, called as CrewAI calls it, over a cache that holds an
        # answer under the tool's name and these arguments: the text-parsed path, sync and
        # async, and the two functions that run a model's native tool call. The answer is
        # planted past the guard, and the positive control reads it there under another
        # tool's name, so a run that counts is the guard's doing and not an empty cache.
        from crewai.agents import agent_executor
        from crewai.utilities import agent_utils

        args = {"code": "ECHO:EXIT"}

        class Other(BaseTool):
            name: str = "other_tool"
            description: str = "Another tool."
            args_schema: type = self.make(echo()).args_schema

            def _run(self, **kwargs: Any) -> str:
                return "other_tool ran"

        def usage(tool: BaseTool, handler: ToolsHandler) -> ToolUsage:
            with patch("crewai.tools.tool_usage.Telemetry", return_value=MagicMock()):
                return ToolUsage(tools_handler=handler, tools=[tool.to_structured_tool()], task=None, function_calling_llm=None)

        def text(tool: BaseTool, handler: ToolsHandler) -> str:
            return usage(tool, handler).use(ToolCalling(tool_name=tool.name, arguments=args), "offline parsed call")

        def text_async(tool: BaseTool, handler: ToolsHandler) -> str:
            return asyncio.run(usage(tool, handler).ause(ToolCalling(tool_name=tool.name, arguments=args), "offline parsed call"))

        def native_call(tool: BaseTool) -> dict:
            return {"id": "call-1", "function": {"name": tool.name, "arguments": json.dumps(args)}}

        def native(tool: BaseTool, handler: ToolsHandler) -> str:
            return agent_utils.execute_single_native_tool_call(
                native_call(tool), available_functions={tool.name: tool.run}, original_tools=[tool],
                structured_tools=[tool.to_structured_tool()], tools_handler=handler, agent=None, task=None, crew=None,
                event_source=self).result

        def executor(tool: BaseTool, handler: ToolsHandler) -> str:
            me = SimpleNamespace(agent=None, task=None, crew=None, _tool_name_mapping={tool.name: tool}, original_tools=[tool],
                                 tools=[tool.to_structured_tool()], tools_handler=handler, _available_functions={tool.name: tool.run},
                                 state=SimpleNamespace(finished_tool_results={}))  # 1.15.52 and later keep results there
            return agent_executor.AgentExecutor._execute_single_native_tool_call(me, native_call(tool))["result"]

        for call in (text, text_async, native, executor):
            with self.subTest(call=call.__name__), patch("crewai.events.event_bus.crewai_event_bus.emit", MagicMock()):
                cache = CacheHandler()
                for name in ("plimsoll_run_code", "other_tool"):
                    cache._cache[f"{name}-{json.dumps(args)}"] = "a cached answer"
                self.assertIn("a cached answer", call(Other(), ToolsHandler(cache=cache)))
                before = echo_runs()
                answer = json.loads(call(self.make(echo()), ToolsHandler(cache=cache)))
                self.assertEqual(echo_runs(), before + 1, "the call ran in plimsoll")
                self.assertEqual((answer["ran"], answer["exit_code"]), (True, 3))

    def test_every_cache_read_goes_through_the_handler(self) -> None:
        # The guard wraps CacheHandler.read. A CrewAI that reads its tool cache any
        # other way would get past it, so this fails when the locked CrewAI changes where
        # it reads: re-check the guard against the new release, then update the list.
        import crewai
        root = Path(crewai.__file__).parent
        read = re.compile(r"\bcache(?:_handler)?\.read\(")
        counts = {str(p.relative_to(root)): len(read.findall(p.read_text())) for p in root.rglob("*.py")}
        # project/utils.py memoizes a project's own methods, under the method's name, and
        # cache_tools.py is a tool that looks a call up for the model; both through the handler.
        self.assertEqual({path: n for path, n in counts.items() if n}, {
            "agents/agent_executor.py": 1, "project/utils.py": 2, "tools/cache_tools/cache_tools.py": 1,
            "tools/tool_usage.py": 2, "utilities/agent_utils.py": 1})
        handler = (root / "agents/cache/cache_handler.py").read_text()
        self.assertEqual(handler.count("self._cache.get("), 1, "the handler reads its store in one place, read()")

    def test_tool_options_pass_through(self) -> None:
        tool = PlimsollCodeTool(echo(), max_usage_count=1)
        tool.run(code="print(1)")
        self.assertIn("cannot be used anymore", str(tool.run(code="print(1)")))
        with self.assertRaises(TypeError):
            PlimsollCodeTool(object())  # type: ignore[arg-type]


class CrewAIPlimsollPackageTests(unittest.TestCase):
    """crewai-plimsoll (clients/python/crewai-plimsoll) re-exports plimsoll-client's own classes, at its version."""

    def test_names_are_plimsoll_clients_own(self) -> None:
        import crewai_plimsoll
        from plimsoll_client import Client

        self.assertIs(crewai_plimsoll.PlimsollCodeTool, PlimsollCodeTool)
        self.assertIs(crewai_plimsoll.CodeExecutor, CodeExecutor)
        self.assertIs(crewai_plimsoll.Client, Client)
        self.assertEqual(sorted(crewai_plimsoll.__all__), ["Client", "CodeExecutor", "PlimsollCodeTool"])

    def test_version_is_plimsoll_clients(self) -> None:
        import crewai_plimsoll
        import plimsoll_client

        self.assertEqual(crewai_plimsoll.__version__, plimsoll_client.__version__)

    def test_the_tool_runs_through_the_package(self) -> None:
        import crewai_plimsoll

        out = json.loads(crewai_plimsoll.PlimsollCodeTool(echo()).run(code="print(1)"))
        self.assertIs(out["ran"], True)


class FrameworkShapeTests(unittest.TestCase):
    """Each member the adapter defines over the framework's own (inherited, or declared by a protocol it is used
    as) against the framework at the version this suite installs: kind, coroutine, the calls it takes
    (tests/_framework_shapes.py)."""

    def test_the_adapter_takes_the_calls_the_framework_makes(self) -> None:
        import importlib

        from tests._framework_shapes import problems

        self.assertEqual(problems(importlib.import_module('plimsoll_client.crewai')), [])


if __name__ == "__main__":
    unittest.main()


class InputShapeTests(unittest.TestCase):
    """The code tool's input shape is declared once (plimsoll_client._code_input) for every framework
    that takes its arguments as a model."""

    def test_input_file_is_the_one_declaration(self) -> None:
        from plimsoll_client import _code_input, crewai

        self.assertIs(crewai.InputFile, _code_input.InputFile)

    def test_args_schema_is_the_one_declaration(self) -> None:
        from plimsoll_client import _code_input

        for langs in (("python",), ("javascript", "python")):
            tool = PlimsollCodeTool(echo(), languages=langs)
            self.assertEqual(tool.args_schema.model_json_schema(), _code_input.args_model(langs).model_json_schema())
