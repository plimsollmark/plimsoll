// The shared cases of finding hunt-quality-96 (the decision of 2026-12-03), where the three
// clients disagreed and now read alike, judged with every other shared case
// (internal/clientcases): answers to Describe whose HTTP status or content type is not a
// success's (internal/clientsuite/testdata/status-answers.json, from the cut daemon), base
// URLs, lengths of time and run requests at and past the wire limits
// (internal/clientcases/testdata/inputs.json), and a session refused at its open whose close
// the liar daemon never answers. The loopback ports where nothing listens are in
// own-stack.test.ts, since they are about Node's own fetch.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { durationMs, rejectedClose, timeoutMs } from "../src/client.ts";
import { PlimsollClient, PlimsollError } from "../src/index.ts";
import * as tables from "../src/tables.gen.ts";
import { saysOf, verdict } from "./cases.ts";

type Expect = "accepted" | { code: string; notDispatched: string };
type Payload = { name: string; kind: string; vary: string; limit?: string; plus?: number; n?: number; text?: string; char?: string; expect: string };
const status: { name: string; path: string; expect: Expect }[] = JSON.parse(
  readFileSync(new URL("../../../internal/clientsuite/testdata/status-answers.json", import.meta.url), "utf8"),
).answers;
const inputs: {
  baseUrls: { name: string; url: string; insecure?: boolean; expect: string }[];
  unreachable: { name: string; url: string; expect: string }[];
  durations: { name: string; ms: number; expect: Record<string, number> }[];
  payloads: Payload[];
} = JSON.parse(readFileSync(new URL("../../../internal/clientcases/testdata/inputs.json", import.meta.url), "utf8"));

// What this client says instead, where internal/clientcases/testdata/differences.json states a difference.
const stated = new Map<string, unknown>(
  (
    JSON.parse(readFileSync(new URL("../../../internal/clientcases/testdata/differences.json", import.meta.url), "utf8")) as {
      differences: { client: string; cases: string[]; says: unknown }[];
    }
  ).differences
    .filter((d) => d.client === "typescript")
    .flatMap((d) => d.cases.map((c) => [c, d.says] as [string, unknown])),
);

const cutUrl = process.env.PLIMSOLL_CUT_URL;
const liarUrl = process.env.PLIMSOLL_LIAR_URL;
const through = "run through `go test ./clients/typescript`";

test("every status answer reads as the file says", { skip: !cutUrl && through }, async () => {
  assert.ok(status.length >= 8, `only ${status.length} answers`);
  const wrong: string[] = [];
  for (const a of status) {
    let got: Expect = "accepted";
    try {
      await new PlimsollClient({ baseUrl: `${cutUrl}/${a.path}` }).describe();
    } catch (e) {
      if (!(e instanceof PlimsollError)) {
        wrong.push(`${a.name}: ${String(e)}`);
        continue;
      }
      got = { code: e.code, notDispatched: e.notDispatched ?? "" };
    }
    verdict(`status-answers/${a.name}`, "answer-status", got);
    const want = stated.get(`status-answers/${a.name}`) ?? a.expect;
    if (JSON.stringify(got) !== JSON.stringify(want)) wrong.push(`${a.name}: ${JSON.stringify(got)}, the files state ${JSON.stringify(want)}`);
  }
  assert.deepEqual(wrong, []);
});

test("every base URL is taken or refused as the file says", () => {
  for (const u of inputs.baseUrls) {
    let got = "accepted";
    try {
      new PlimsollClient({ baseUrl: u.url, insecureHttp: u.insecure ?? false });
    } catch (e) {
      assert.ok(e instanceof PlimsollError, String(e));
      got = "refused";
    }
    verdict(`base-urls/${u.name}`, "base-url", got);
    assert.equal(got, u.expect, u.name);
  }
});

test("every length of time is sent as the file says", () => {
  for (const d of inputs.durations) {
    const got = { "session-duration": durationMs(d.ms), "run-timeout": timeoutMs(d.ms) };
    for (const [path, ms] of Object.entries(got)) verdict(`durations/${d.name}`, path, ms);
    assert.deepEqual(got, d.expect, d.name);
  }
});

test("a rejected open's close waits its budget, not the request timeout", { skip: !liarUrl && through }, async () => {
  const old = rejectedClose.budgetMs;
  rejectedClose.budgetMs = 300;
  try {
    const requestTimeoutMs = 20_000;
    const start = performance.now();
    const e: unknown = await new PlimsollClient({ baseUrl: liarUrl!, requestTimeoutMs })
      .openSession({ traceId: "bad-fingerprint-stalled-close" })
      .then(() => undefined, (e) => e);
    const took = performance.now() - start;
    assert.ok(e instanceof PlimsollError, String(e));
    const got = { code: e.code, waited: took < requestTimeoutMs / 2 ? "budget" : "request-timeout" };
    verdict("session/rejected-open-stalled-close", "rejected-close", got);
    assert.deepEqual(got, { code: "data_loss", waited: "budget" });
  } finally {
    rejectedClose.budgetMs = old;
  }
});

// A payload case's n: its named limit of the generated tables plus plus, or n.
function size(p: Payload): number {
  if (p.n !== undefined) return p.n;
  const limit = (tables as Record<string, unknown>)[p.limit ?? ""];
  assert.equal(typeof limit, "number", `${p.name}: the tables hold no limit ${p.limit}`);
  return (limit as number) + (p.plus ?? 0);
}

// A payload case's text, or n bytes of its char repeated while it fits, then "a".
function text(p: Payload): string {
  if (p.text !== undefined) return p.text;
  const char = p.char ?? "a";
  const n = size(p);
  const s = char.repeat(Math.floor(n / Buffer.byteLength(char)));
  return s + "a".repeat(n - Buffer.byteLength(s));
}

function files(p: Payload): { path: string; content: string }[] {
  if (p.vary === "fileBytes") return [{ path: "a.txt", content: text(p) }];
  if (p.vary === "files") return Array.from({ length: size(p) }, (_, i) => ({ path: `f${i}`, content: "" }));
  return [{ path: text(p), content: "" }];
}

// Runs a payload case's request through the method a caller uses (inputs.json, payloads).
// This client sends no module run: such a case is a stated difference and is not run.
async function runPayload(client: PlimsollClient, p: Payload): Promise<void> {
  if (p.kind === "javascript") {
    let code = "1";
    const opts: Parameters<PlimsollClient["runJavaScript"]>[1] = {};
    if (p.vary === "code") code = text(p);
    else if (p.vary === "traceId") opts.traceId = text(p);
    else if (p.vary === "identities") opts.software = { mode: "approved", identities: Array.from({ length: size(p) }, (_, i) => `i${i}`) };
    else if (p.vary === "identityBytes") opts.software = { mode: "exact", identities: [text(p)] };
    await client.runJavaScript(code, opts);
  } else if (p.kind === "cell") {
    await client.runCell(p.vary === "code" ? { language: "python", code: text(p) } : { language: "python", code: "1", files: files(p) });
  } else if (p.kind === "project") {
    const req = { files: [] as { path: string; content: string }[], steps: ["true"], artifacts: [] as string[] };
    if (p.vary === "steps") req.steps = Array.from({ length: size(p) }, () => "true");
    else if (p.vary === "stepBytes") req.steps = [text(p)];
    else if (p.vary === "artifacts") req.artifacts = Array.from({ length: size(p) }, (_, i) => `a${i}`);
    else if (p.vary === "artifactPath") req.artifacts = [text(p)];
    else req.files = files(p);
    await client.runProject(req);
  } else {
    throw new Error(`${p.name}: this client sends no ${p.kind} request`);
  }
}

test("every payload is sent or refused as the file says", async () => {
  assert.ok(inputs.payloads.length >= 40, `only ${inputs.payloads.length} payloads`);
  const wrong: string[] = [];
  for (const p of inputs.payloads) {
    const id = `payloads/${p.name}`;
    if (stated.get(id) === "not_checked") continue;
    let sent = 0;
    const client = new PlimsollClient({
      baseUrl: "http://127.0.0.1:9",
      fetch: async () => {
        sent++;
        throw new Error("the payload runner sends nothing");
      },
    });
    let got = "accepted";
    try {
      await runPayload(client, p);
    } catch (e) {
      if (!sent) got = saysOf(e);
    }
    verdict(id, "payload", got);
    const want = stated.get(id) ?? p.expect;
    if (got !== want) wrong.push(`${p.name}: ${got}, the files state ${JSON.stringify(want)}`);
  }
  assert.deepEqual(wrong, []);
});
