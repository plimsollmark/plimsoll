// A refusal marked not dispatched, reason capacity, that states a wait (a daemon's rate
// states the time until the caller's next token, as a google.rpc.RetryInfo detail) is
// waited out and sent again; nothing else is (queue item 26: both stopped runs of the D1
// review died on such a refusal). The real daemon is client_test.go's rate daemon
// (PLIMSOLL_RATE_URL: 60 runs a minute, burst 1); the loop's rules run against the shared
// answers (protocol/testdata/answers.json) through a fetch that serves them.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { rateWait } from "../src/client.ts";
import { PlimsollClient, PlimsollError } from "../src/index.ts";

const env = (name: string) => process.env[name];
const skip = env("PLIMSOLL_RATE_URL") ? false : "run through `go test ./clients/typescript`";

type Answer = { name: string; status: number; contentType: string; body: string; echo: string; mark?: string };
const answers = new Map<string, Answer>(
  (JSON.parse(readFileSync(new URL("../../../protocol/testdata/answers.json", import.meta.url), "utf8")).answers as Answer[]).map((a) => [a.name, a]),
);

function plimsollError(e: unknown): PlimsollError {
  assert.ok(e instanceof PlimsollError, String(e));
  return e;
}

// The daemon refills its one token every second; this waits for it so each test's first run
// is admitted whatever ran before it.
const refill = () => new Promise((r) => setTimeout(r, 1010));

test("a rate refusal is waited out and sent again", { skip }, async () => {
  await refill();
  const c = new PlimsollClient({ baseUrl: env("PLIMSOLL_RATE_URL")! });
  await c.runJavaScript("1");
  const start = performance.now();
  assert.equal((await c.runJavaScript("console.log(2)")).stdout, "2\n");
  assert.ok(performance.now() - start >= 900, "sent again before the stated wait");
});

test("with retries off the refusal states its wait", { skip }, async () => {
  await refill();
  const c = new PlimsollClient({ baseUrl: env("PLIMSOLL_RATE_URL")!, rateLimitRetries: 0 });
  await c.runJavaScript("1");
  const e = plimsollError(await c.runJavaScript("1").catch((e) => e));
  assert.deepEqual([e.notDispatched, e.capacityLimit], ["capacity", "rate"]);
  assert.ok(e.retryAfterMs !== undefined && e.retryAfterMs > 0 && e.retryAfterMs <= 1000, `retryAfterMs ${e.retryAfterMs}`);
});

// A client whose every request is answered with the shared answer named, its ID echoed as
// the case says; sent counts the requests, waits the waits begun.
function scripted(name: string, opts: { rateLimitRetries?: number; rateLimitMaxWaitMs?: number; requestTimeoutMs?: number } = {}) {
  const a = answers.get(name);
  assert.ok(a, name);
  const ids: string[] = [];
  const fetchImpl = (async (_url: string, init: RequestInit) => {
    const id = (init.headers as Record<string, string>)["Plimsoll-Request-Id"]!;
    ids.push(id);
    const headers: Record<string, string> = { "Content-Type": a.contentType };
    if (a.echo === "match") headers["Plimsoll-Request-Id"] = id;
    if (a.echo === "other") headers["Plimsoll-Request-Id"] = "another-request";
    if (a.mark) headers["Plimsoll-Not-Dispatched"] = a.mark;
    return new Response(a.body, { status: a.status, headers });
  }) as unknown as typeof fetch;
  return { client: new PlimsollClient({ baseUrl: "http://127.0.0.1:1", fetch: fetchImpl, ...opts }), ids };
}

async function withWaits<T>(answer: boolean, f: (waits: number[]) => Promise<T>): Promise<T> {
  const waits: number[] = [];
  const real = rateWait.wait;
  rateWait.wait = async (ms: number) => {
    waits.push(ms);
    return answer;
  };
  try {
    return await f(waits);
  } finally {
    rateWait.wait = real;
  }
}

test("only a bound marked capacity refusal with a wait is sent again", async () => {
  for (const [name, sent] of [
    ["a rate refusal whose wait has a field a newer daemon added", 3],
    ["a rate refusal's wait, but the echo is missing", 1],
    ["a wait with no mark, which may have run", 1],
    ["a wait beside a mark for the request", 1],
    ["a rate refusal whose wait does not decode", 1],
    ["a rate refusal whose wait is negative", 1],
    ["at capacity: a call already waiting for its session's turn", 1],
  ] as const) {
    await withWaits(true, async (waits) => {
      const { client, ids } = scripted(name);
      plimsollError(await client.describe().catch((e) => e));
      assert.equal(ids.length, sent, name);
      assert.equal(new Set(ids).size, ids.length, `${name}: a request ID sent twice`);
      assert.equal(waits.length, sent - 1, name);
      for (const w of waits) assert.ok(w >= 1500 && w <= 1800, `${name}: waited ${w} ms for a stated 1500`);
    });
  }
});

test("the budget and the request timeout bound the waits", async () => {
  const name = "a rate refusal whose wait has a field a newer daemon added"; // 1.5 s
  await withWaits(true, async (waits) => {
    const { client, ids } = scripted(name, { rateLimitRetries: 5, rateLimitMaxWaitMs: 3000 });
    plimsollError(await client.describe().catch((e) => e));
    assert.deepEqual([ids.length, waits.length], [2, 1], "a second wait of 1.5 s or more passes a budget of 3 s");
  });
  await withWaits(true, async (waits) => {
    const { client, ids } = scripted(name, { requestTimeoutMs: 1000 });
    plimsollError(await client.describe().catch((e) => e));
    assert.deepEqual([ids.length, waits.length], [1, 0], "a wait as long as the request timeout is not begun");
  });
  await withWaits(true, async (waits) => {
    const { client, ids } = scripted("at capacity: the caller's runs per minute"); // a minute, past the default 30 s
    const e = plimsollError(await client.describe().catch((e) => e));
    assert.deepEqual([ids.length, waits.length, e.retryAfterMs], [1, 0, 60_000]);
  });
  await withWaits(true, async () => {
    const { client, ids } = scripted(name, { rateLimitRetries: 0 });
    plimsollError(await client.describe().catch((e) => e));
    assert.equal(ids.length, 1);
  });
});

test("an abort during the wait is marked not dispatched", async () => {
  await withWaits(false, async () => {
    const { client, ids } = scripted("a rate refusal whose wait has a field a newer daemon added");
    const e = plimsollError(await client.describe(new AbortController().signal).catch((e) => e));
    assert.deepEqual([e.code, e.notDispatched, ids.length], ["canceled", "request", 1]);
  });
});

test("the options are checked", () => {
  for (const opts of [{ rateLimitRetries: -1 }, { rateLimitRetries: 1.5 }, { rateLimitMaxWaitMs: -1 }, { rateLimitMaxWaitMs: Infinity }]) {
    assert.throws(() => new PlimsollClient({ baseUrl: "http://127.0.0.1:1", ...opts }), PlimsollError, JSON.stringify(opts));
  }
});
