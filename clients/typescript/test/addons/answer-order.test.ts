// What a model reads first in an answer: plimsoll's own facts come before the code's output,
// since a framework may show a model only the start of a long answer (CrewAI 1.15.47 shows
// its first 2,000 characters). Each test reads the text the framework hands its model, with
// the framework's own loop run by a scripted one; the order of the object a tool returns is
// not enough, since Mastra validates it and zod rebuilds it in the schema's order.

import assert from "node:assert/strict";
import { test } from "node:test";
import { Agent } from "@mastra/core/agent";
import { generateText, stepCountIs } from "ai";
import { MockLanguageModelV3 } from "ai/test";

import { plimsollCodeTools, plimsollGrantedCodeTool } from "../../src/ai-sdk.ts";
import { PlimsollClient } from "../../src/index.ts";
import { plimsollExecuteCode, plimsollGrantedExecuteCode } from "../../src/mastra.ts";
import { executeCodeOutput } from "../../src/tool.ts";

const sessionsURL = process.env.PLIMSOLL_SESSIONS_URL;
const toolEchoURL = process.env.PLIMSOLL_TOOL_ECHO_URL;
const grantURL = process.env.PLIMSOLL_GRANT_ECHO_URL;
const grantToken = process.env.PLIMSOLL_GRANT_ECHO_TOKEN;
const wasmURL = process.env.PLIMSOLL_WASM_URL;
const skip = sessionsURL && toolEchoURL && grantURL && grantToken && wasmURL ? false : "run through go test ./clients/typescript";
const usage = { inputTokens: { total: 0, noCache: 0, cacheRead: 0, cacheWrite: 0 }, outputTokens: { total: 0, text: 0, reasoning: 0 } };

// The characters CrewAI shows.
const SHOWN = 2_000;
// Every field, as an answer with each optional one present puts them.
const ORDER = ["language", "exitCode", "timedOut", "truncated", "stateKept", "freshInterpreter", "filesPersist", "freshSandbox",
  "isolation", "isolationQualification", "recordSha256", "stdout", "stderr"];
// 20,000 characters of output on every daemon here: the echo provider's marker, and for the
// sessions provider, which answers a cell with its code, the code itself.
const LOUD = "ECHO:LOUD " + "x".repeat(20_000);

// A model that asks for one run, then ends, and the text of the answer it was then sent.
async function shownTo(loop: (model: MockLanguageModelV3) => Promise<unknown>, language: string, code = LOUD): Promise<string> {
  const model = new MockLanguageModelV3({ doGenerate: [
    { content: [{ type: "tool-call", toolCallId: "code-1", toolName: "executeCode", input: JSON.stringify({ code, language }) }], finishReason: { unified: "tool-calls", raw: undefined }, usage, warnings: [] },
    { content: [{ type: "text", text: "done" }], finishReason: { unified: "stop", raw: undefined }, usage, warnings: [] },
  ] });
  await loop(model);
  const results = model.doGenerateCalls.at(-1)!.prompt.flatMap((m) => (m.role === "tool" ? m.content : []));
  assert.equal(model.doGenerateCalls.length, 2);
  assert.equal(results.length, 1);
  const result = results[0]!;
  assert.ok(result.type === "tool-result" && result.output.type === "json", JSON.stringify(result).slice(0, 300));
  return JSON.stringify(result.output.value);
}

function checkStart(text: string): void {
  assert.ok(text.length > 10_000, `an answer of ${text.length} characters checks nothing`);
  const start = text.slice(0, SHOWN);
  assert.match(start, /"isolation":"container"/);
  assert.match(start, /"recordSha256":"[0-9a-f]{64}"/);
  assert.match(start, /"exitCode":0,/);
  assert.match(start, /"truncated":true/);
  assert.match(start, /"stateKept":(true|false)/);
  const keys = Object.keys(JSON.parse(text));
  assert.deepEqual(keys, ORDER.filter((k) => keys.includes(k)));
}

const aiSDK = (executeCode: any) => (model: MockLanguageModelV3) =>
  generateText({ model, prompt: "offline", tools: { executeCode }, stopWhen: stepCountIs(2) });
const mastra = (executeCode: any) => (model: MockLanguageModelV3) =>
  new Agent({ id: "a", name: "a", instructions: "i", model: model as any, tools: { executeCode } }).generate("offline", { maxSteps: 2 });

test("the AI SDK's model reads plimsoll's facts before the output, fresh, kept and granted", { skip }, async () => {
  const fresh = plimsollCodeTools({ client: new PlimsollClient({ baseUrl: toolEchoURL! }), minimumIsolation: "container" });
  checkStart(await shownTo(aiSDK(fresh.executeCode), "python"));

  const kept = plimsollCodeTools({ client: new PlimsollClient({ baseUrl: sessionsURL! }), minimumIsolation: "container" });
  const first = await shownTo(aiSDK(kept.forConversation({ userId: "u", conversationId: "c" })), "python");
  checkStart(first);
  assert.match(first.slice(0, SHOWN), /"freshInterpreter":true,"filesPersist":true,"freshSandbox":true,/);
  await kept.disposeAll();

  const granted = await plimsollGrantedCodeTool({ client: new PlimsollClient({ baseUrl: grantURL!, token: grantToken! }), minimumIsolation: "container", grant: { profile: "echo-api", apiDescription: "An API.\n" } });
  checkStart(await shownTo(aiSDK(granted.executeCode), "python"));
});

test("Mastra's model reads plimsoll's facts before the output, fresh, kept and granted", { skip }, async () => {
  const fresh = plimsollExecuteCode({ client: new PlimsollClient({ baseUrl: toolEchoURL! }), minimumIsolation: "container" });
  checkStart(await shownTo(mastra(fresh.executeCode), "python"));

  // An agent's thread comes from its memory, which needs a store; the tool's execute takes
  // the same context, and validates its answer, without one.
  const kept = plimsollExecuteCode({ client: new PlimsollClient({ baseUrl: sessionsURL! }), minimumIsolation: "container" });
  const ctx = { agent: { threadId: "t", resourceId: "r", toolCallId: "c", messages: [], agentId: "a", suspend: async () => {} } };
  const first = JSON.stringify(await kept.executeCode.execute!({ code: LOUD, language: "python" }, ctx as any));
  checkStart(first);
  assert.match(first.slice(0, SHOWN), /"freshInterpreter":true,"filesPersist":true,"freshSandbox":true,/);
  await kept.sandboxes.disposeAll();

  const granted = await plimsollGrantedExecuteCode({ client: new PlimsollClient({ baseUrl: grantURL!, token: grantToken! }), minimumIsolation: "container", grant: { profile: "echo-api", apiDescription: "An API.\n" } });
  checkStart(await shownTo(mastra(granted.executeCode), "python"));
});

test("the ends no daemon here gives keep the order: a granted project with no step's report, and a granted snippet", { skip }, async () => {
  // The daemon's real answer with its step's report removed, and a wasm daemon's answer to the
  // same snippet without the grant, which that daemon serves no profile for.
  class StepLost extends PlimsollClient {
    override async runProject(...a: Parameters<PlimsollClient["runProject"]>) {
      return { ...(await super.runProject(...a)), outcome: "timed_out" as const, steps: [] };
    }
  }
  class NoProfile extends PlimsollClient {
    override runJavaScript(code: string, opts: Parameters<PlimsollClient["runJavaScript"]>[1]) {
      return super.runJavaScript(code, { ...opts, grantProfile: undefined });
    }
  }
  const plan = { profile: "echo-api", apiDescription: "An API.\n" };
  const lost = await plimsollGrantedCodeTool({ client: new StepLost({ baseUrl: grantURL!, token: grantToken! }), minimumIsolation: "container", grant: plan });
  const a = await lost.sandboxes.run(undefined, { code: "1", language: "python" });
  assert.deepEqual([a.exitCode, a.timedOut, a.truncated, a.stdout, a.stderr], [124, true, false, "", ""]);
  const snippet = await plimsollGrantedCodeTool({ client: new NoProfile({ baseUrl: wasmURL! }), minimumIsolation: "process", grant: plan });
  const b = await snippet.sandboxes.run(undefined, { code: "'x'.repeat(20000)", language: "javascript" });
  assert.deepEqual([b.exitCode, b.timedOut, b.truncated, b.stdout.replace(/\n\[\d+ characters left out here\]\n/, "").length, b.isolation], [0, false, true, 16_000, "process"]);
  for (const answer of [a, b]) {
    const keys = Object.keys(answer);
    assert.deepEqual(keys, ORDER.filter((k) => keys.includes(k)));
    assert.deepEqual([answer.stateKept, answer.filesPersist], [false, false]);
  }
});

// Mastra validates an answer with this schema, and zod rebuilds the object in the schema's
// order whatever the order it was given, so the schema states every field in it.
test("the output schema puts the code's output last, whatever order it is given", () => {
  assert.deepEqual(Object.keys(executeCodeOutput.shape), ORDER);
  const answer: Record<string, unknown> = {
    stdout: "x".repeat(16_000), stderr: "y".repeat(16_000), language: "python", exitCode: 0, timedOut: false, truncated: true,
    stateKept: true, freshInterpreter: true, filesPersist: true, freshSandbox: true, isolation: "container",
    isolationQualification: "q".repeat(1_024), recordSha256: "0".repeat(64), // 1,024 bytes: the longest a record may state
  };
  const text = JSON.stringify(executeCodeOutput.parse(answer));
  const start = text.slice(0, SHOWN);
  assert.deepEqual(Object.keys(JSON.parse(text)), ORDER);
  assert.match(start, /"isolation":"container"/);
  assert.match(start, /"recordSha256":"0{64}"/);
});
