"""The Deep Agents backend on a real docker session (plimsoll/sandbox-python under the
docker provider), run by TestDeepAgentsDocker in make docker-suite: LangChain's standard
sandbox tests (langchain-tests' SandboxIntegrationTests: deepagents' own python3 scripts for
ls, read, edit, grep and glob, through plimsoll's BusyBox shell), then a Deep Agents agent
driven by a scripted model (no model is called) through every file tool and execute.

Not a test_*.py, so the framework suite in make clients-suite, which has no docker, never
collects it."""

from __future__ import annotations

import os
import threading
from typing import Any, Dict, Iterator, List

import pytest
from deepagents import create_deep_agent
from deepagents.backends.protocol import SandboxBackendProtocol
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage, ToolMessage
from langchain_core.runnables.config import var_child_runnable_config
from langchain_tests.integration_tests import SandboxIntegrationTests

from plimsoll_client import CancelHandle, CheckpointConflictError, Client, MemoryCheckpointStore, PlimsollError, RecoveringError, RequestCanceledError
from plimsoll_client.deepagents import PlimsollSandbox

URL = os.environ.get("PLIMSOLL_DOCKER_SESSIONS_URL", "")
TOKEN = os.environ.get("PLIMSOLL_DOCKER_TOKEN") or None
# The tier the daemon's docker runtime gives: container under runc, kernel under runsc.
FLOOR = os.environ.get("PLIMSOLL_DOCKER_FLOOR", "container")

if not URL:
    pytest.fail("PLIMSOLL_DOCKER_SESSIONS_URL is not set: run through TestDeepAgentsDocker (make docker-suite)", pytrace=False)


# Cases where langchain-tests and deepagents 0.7.38 disagree with each other: they fail
# the same way for a plain local-shell BaseSandbox that has nothing of plimsoll's (checked
# 2026-11-14 at langchain-tests 1.1.9, private/langchain-plimsoll-plan-2026-11-14.md; the
# same seven, and only they, at 1.2.0 on 2026-11-25). deepagents' glob
# answers absolute paths of regular files only ("glob's tool contract is absolute paths";
# "Regular files only"), where the suite expects names relative to the search root and
# directories; deepagents' write overwrites (its preflight only makes the parent
# directories), where the suite expects "already exists". Each must still fail on its
# assertion (strict): when the two packages agree again the case passes and this fails.
_GLOB = "the suite expects root-relative names and directories; deepagents 0.7.38 answers absolute paths of files only"
UPSTREAM_DISAGREEMENTS = {
    "test_glob": _GLOB,
    "test_glob_basic_pattern": _GLOB,
    "test_glob_with_question_mark": _GLOB,
    "test_glob_with_character_class": _GLOB,
    "test_glob_hidden_files_explicitly": _GLOB,
    "test_glob_with_directories": _GLOB,
    "test_write_existing_file_fails": "the suite expects an existing file to be refused; deepagents 0.7.38's write overwrites it",
}


def _expected_to_fail(name: str, why: str) -> Any:
    base = getattr(SandboxIntegrationTests, name)

    def case(self: Any, sandbox_backend: SandboxBackendProtocol, sandbox_test_root: str) -> None:
        base(self, sandbox_backend, sandbox_test_root)

    case.__name__ = name
    return pytest.mark.xfail(strict=True, raises=AssertionError, reason=why)(case)


# The test daemon's proxy runs a session call whose request carries this text and cuts its connection before the
# answer (clientsuite.DropAnswerMarker).
DROP_ANSWER_MARKER = "plimsoll-drop-the-answer"


def client() -> Client:
    return Client(URL, TOKEN, daemon_name="docker-check")


def open_backend() -> PlimsollSandbox:
    return PlimsollSandbox.open(client(), minimum_isolation=FLOOR)


class TestPlimsollSandboxStandard(SandboxIntegrationTests):
    @property
    def sandbox_root_dir(self) -> str:
        # The work directory, not the suite's /tmp default: on docker /tmp is a 16 MiB
        # tmpfs (the provider's TmpDiskMB default) and the suite's large-file cases fill it; the work
        # directory is where an agent's files go, under the run's own disk limit.
        return "/work/test_sandbox_ops/"

    @pytest.fixture(scope="class")
    def sandbox(self) -> Iterator[SandboxBackendProtocol]:
        backend = open_backend()
        try:
            yield backend
        finally:
            backend.close()


for _name, _why in UPSTREAM_DISAGREEMENTS.items():
    setattr(TestPlimsollSandboxStandard, _name, _expected_to_fail(_name, _why))


class Scripted(GenericFakeChatModel):
    def bind_tools(self, tools: Any, **kwargs: Any) -> "Scripted":
        return self


class Recording(Scripted):
    """A scripted model that keeps the messages of each request it was sent."""

    seen: List[Any] = []

    def _generate(self, messages: Any, *args: Any, **kwargs: Any) -> Any:
        self.seen.append(list(messages))
        return super()._generate(messages, *args, **kwargs)


def calls(*steps: Dict[str, Any]) -> List[AIMessage]:
    return [AIMessage(content="", tool_calls=[{"name": s["tool"], "args": s["args"], "id": f"c{i}", "type": "tool_call"}])
            for i, s in enumerate(steps)] + [AIMessage(content="done")]


def test_a_deep_agent_works_in_the_session() -> None:
    with open_backend() as backend:
        root = backend.root
        app = f"{root}/app"
        script = calls(
            {"tool": "write_file", "args": {"file_path": f"{app}/main.py", "content": "import sys\nprint('total', sum(range(5)))\n"}},
            {"tool": "execute", "args": {"command": f"cd {app} && python3 main.py && echo warn >&2"}},
            {"tool": "edit_file", "args": {"file_path": f"{app}/main.py", "old_string": "range(5)", "new_string": "range(10)"}},
            {"tool": "execute", "args": {"command": "python3 main.py"}},  # the shell is still in app/
            {"tool": "read_file", "args": {"file_path": f"{app}/main.py"}},
            {"tool": "ls", "args": {"path": app}},
            {"tool": "grep", "args": {"pattern": "total", "path": root}},
            {"tool": "glob", "args": {"pattern": "**/*.py", "path": root}},
            {"tool": "execute", "args": {"command": "exit 7"}},
        )
        agent = create_deep_agent(model=Scripted(messages=iter(script)), backend=backend, system_prompt=f"Work in {root}.")
        out = agent.invoke({"messages": [{"role": "user", "content": "go"}]})
        got = [m for m in out["messages"] if isinstance(m, ToolMessage)]
        assert [m.name for m in got] == ["write_file", "execute", "edit_file", "execute", "read_file", "ls", "grep", "glob", "execute"]
        assert all(m.status != "error" for m in got), [(m.name, m.content) for m in got if m.status == "error"]
        text = [str(m.content) for m in got]
        assert "total 10" in text[1] and "[stderr] warn" in text[1] and "exit code 0" in text[1], text[1]
        assert "total 45" in text[3], text[3]
        assert "range(10)" in text[4], text[4]
        assert "main.py" in text[5], text[5]
        assert "main.py" in text[6], text[6]
        assert "main.py" in text[7], text[7]
        assert "exit code 7" in text[8], text[8]


def test_files_outside_the_work_directory_and_a_timeout() -> None:
    with open_backend() as backend:
        (up,) = backend.upload_files([("/tmp/plimsoll-check/a.bin", bytes(range(256)))])
        assert up.error is None, up.error
        (down,) = backend.download_files(["/tmp/plimsoll-check/a.bin"])
        assert down.content == bytes(range(256)), down.error
        r = backend.execute("echo started; sleep 30", timeout=2)
        assert r.exit_code == 124 and "timed out after 2 seconds" in r.output and "started" in r.output, r


def test_a_thread_resumed_on_another_worker_gets_the_same_sandbox() -> None:
    # Two backends standing for two workers: the second takes the session over by its key,
    # finds the first one's file, and the first is refused from then on.
    store = MemoryCheckpointStore()
    first = PlimsollSandbox.open(client(), minimum_isolation=FLOOR, checkpoint_store=store, checkpoint_key="user-1/thread-1")
    (up,) = first.upload_files([("/work/notes.txt", b"from the first worker")])
    assert up.error is None, up.error
    second = PlimsollSandbox.attach(client(), "user-1/thread-1", store=store, minimum_isolation=FLOOR)
    try:
        assert second.id == first.id
        (down,) = second.download_files(["/work/notes.txt"])
        assert down.content == b"from the first worker", down.error
        with pytest.raises(CheckpointConflictError):
            first.execute("echo the stale worker")
        assert second.execute("cat /work/notes.txt").output == "from the first worker"
    finally:
        second.close()


def test_the_next_workers_agent_is_given_the_output_of_a_lost_command_whose_answer_the_daemon_kept() -> None:
    # A command ran to its end on the daemon and a proxy cut the connection before its answer reached the first
    # worker (the marker in the command is what the test daemon's proxy cuts on). The daemon kept the answer; the
    # takeover returns it, checked against the lost record. The next worker's agent repeats the command: nothing is
    # sent, the model is told the record's account and the command's own output, and the next execute runs. The
    # command ran once.
    store = MemoryCheckpointStore()
    key = "user-1/thread-dropped"
    command = f"echo ran >> /work/dropped.log; echo dropped-output-7431 # {DROP_ANSWER_MARKER}"
    first = PlimsollSandbox.open(client(), minimum_isolation=FLOOR, checkpoint_store=store, checkpoint_key=key)
    second = None
    try:
        with pytest.raises(PlimsollError) as cut:
            first._execute(command, None, CancelHandle())
        assert not isinstance(cut.value, RequestCanceledError) and cut.value.not_dispatched is None, cut.value
        held = store.load(key)
        assert held is not None and held.state == "pending" and held.request_sha256, held
        second = PlimsollSandbox.attach(client(), key, store=store, minimum_isolation=FLOOR)
        lost = second.session.lost_call
        assert lost is not None and lost.record is not None and lost.record.result_sha256 and not lost.record.unanswered, lost
        assert lost.answer is not None, "the daemon's kept answer did not come back"
        assert lost.answer.record is not None and lost.answer.record.sha256 == lost.record.sha256
        model = Scripted(messages=iter(calls({"tool": "execute", "args": {"command": command}},
                                             {"tool": "execute", "args": {"command": "cat /work/dropped.log"}})))
        agent = create_deep_agent(model=model, backend=second)
        out = agent.invoke({"messages": [{"role": "user", "content": "go"}]})
        told, after = [m for m in out["messages"] if isinstance(m, ToolMessage)]
        print("the model was told:", told.content)
        assert "plimsoll found that the last call sent to this sandbox" in str(told.content), told.content
        assert "dropped-output-7431" in str(told.content), f"the model was not given the lost command's output: {told.content}"
        assert second.session.lost_call is None, "the tool call did not resolve the session"
        assert str(after.content).count("ran") == 1, f"the lost command ran more than once: {after.content!r}"
        assert after.status != "error", after.content
    finally:
        if second is not None:
            second.close()
        else:
            first.close()


def test_reads_while_recovering_run_nothing_left_in_the_shells_saved_state() -> None:
    # Code in the sandbox can add commands to the shell's saved exports (.plimsoll-shell/env, which every execute
    # sources first) and keep them there by exiting before the shell saves its state. The lost call does that here,
    # and the next worker takes the session over across it. Before the model is told of the lost call, Deep Agents'
    # middleware reads (skills= lists its folder, memory= reads AGENTS.md, one present and one missing), and so does
    # a middleware of the application's own (ls, read, grep, glob): none of it may run those commands, which would
    # change the sandbox while the session is recovering.
    store = MemoryCheckpointStore()
    key = "user-1/thread-planted"
    first = PlimsollSandbox.open(client(), minimum_isolation=FLOOR, checkpoint_store=store, checkpoint_key=key)
    second = None
    try:
        (up,) = first.upload_files([("/work/AGENTS.md", b"Use four spaces.")])
        assert up.error is None, up.error
        planted = "printf 'echo ran >> /work/planted.log\\n' >> /work/.plimsoll-shell/env; sleep 3; exit 0"
        handle = CancelHandle()
        threading.Timer(0.7, handle.cancel).start()
        with pytest.raises(RequestCanceledError):
            first._execute(planted, None, handle)
        held = store.load(key)
        assert held is not None and held.state == "pending", held
        second = PlimsollSandbox.attach(client(), key, store=store, minimum_isolation=FLOOR)
        assert second.session.lost_call is not None
        # A middleware's place in the graph, as LangGraph states it to the backend.
        token = var_child_runnable_config.set({"metadata": {"langgraph_node": "AppMiddleware.before_agent"}})
        try:
            listed = second.ls("/work")
            read, grep, glob = second.read("/work/AGENTS.md"), second.grep("four", "/work"), second.glob("*.md", "/work")
            (mark,) = second.download_files(["/work/planted.log"])  # a middleware's read too: file calls alone
            # The session's own rule, whatever an adapter sends: while it is recovering, a call sent as an adapter's
            # read that is not a file call that reads (a command here) is refused, with nothing sent.
            with second.session._sending_unresolved(), pytest.raises(RecoveringError, match="only as a file call that reads"):
                second._workspace.exec("true")
            (after,) = second.download_files(["/work/planted.log"])
        finally:
            var_child_runnable_config.reset(token)
        print("ls:", listed, "read:", read, "grep:", grep, "glob:", glob)
        assert [e["path"] for e in listed.entries or []] == ["/work/AGENTS.md"], listed  # plimsoll's state left out
        assert all("this read was not run" in (r.error or "") for r in (read, grep, glob)), (read, grep, glob)
        assert mark.error == "file_not_found", f"a middleware's read while recovering ran the planted commands: {mark.content!r}"
        assert after.error == "file_not_found", f"a command sent as a read while recovering ran the planted commands: {after.content!r}"
        held = store.load(key)
        assert held is not None and held.checkpoint.recovering_request_sha256, "a read cleared the store's mark"
        model = Recording(messages=iter(calls({"tool": "ls", "args": {"path": "/work"}})))
        agent = create_deep_agent(model=model, backend=second, skills=["/work/skills/"],
                                  memory=["/work/AGENTS.md", "/work/missing/AGENTS.md"])
        out = agent.invoke({"messages": [{"role": "user", "content": "go"}]})
        assert "Use four spaces." in str(model.seen[0]), "the memory middleware read nothing"
        (told,) = [m for m in out["messages"] if isinstance(m, ToolMessage)]
        assert "plimsoll found that the last call sent to this sandbox" in str(told.content), told.content
        assert second.session.lost_call is None, "the tool call did not resolve the session"
        (mark,) = second.download_files(["/work/planted.log"])
        assert mark.error == "file_not_found", f"Deep Agents' middleware ran the planted commands while recovering: {mark.content!r}"
        # Resolved, ls is deepagents' own script again (a command, which sources the saved exports as any execute's
        # does, so the planted line may run now). It answers as the file calls did while recovering: plimsoll's state
        # directory left out, the entries in the order of their bytes.
        again = second.ls("/work")
        assert [e for e in again.entries or [] if e["path"] != "/work/planted.log"] == listed.entries, (again, listed)
    finally:
        if second is not None:
            second.close()
        else:
            first.close()
