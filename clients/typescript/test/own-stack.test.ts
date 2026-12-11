// The shared cases of finding hunt-quality-96 (the decision of 2026-12-03) that are about the
// client's own HTTP stack, Node's fetch: a loopback port where nothing listens
// (internal/clientcases/testdata/inputs.json, "unreachable"), and a port Node's fetch blocks
// before it connects. They skip in the run that gives every client undici's fetch
// (PLIMSOLL_TS_CALLER_FETCH, client_test.go): there the client's own fetch is not in use, and on
// the affected Node that run uses, the client refuses its own fetch at construction. That run's
// judge leaves this file's cases out, and the run on the client's own fetch judges them.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createServer } from "node:net";
import { test } from "node:test";

import { PlimsollClient, PlimsollError } from "../src/index.ts";
import { saysOf, verdict } from "./cases.ts";

const inputs: { unreachable: { name: string; url: string; expect: string }[] } = JSON.parse(
  readFileSync(new URL("../../../internal/clientcases/testdata/inputs.json", import.meta.url), "utf8"),
);
const ownFetchOnly = process.env.PLIMSOLL_TS_CALLER_FETCH === "1" ? "tests Node's own fetch; this run gives every client undici's" : false;

test("a loopback port where nothing listens ran nothing", { skip: ownFetchOnly }, async () => {
  for (const u of inputs.unreachable) {
    const e: unknown = await new PlimsollClient({ baseUrl: u.url, requestTimeoutMs: 20_000 }).describe().then(() => undefined, (e) => e);
    const got = saysOf(e);
    verdict(`unreachable/${u.name}`, "unreachable", got);
    assert.equal(got, u.expect, `${u.name}: ${String(e)}`);
  }
});

// Node's own fetch refuses a port the Fetch standard blocks before it connects, so nothing
// ran even with a listener there: the listener sees no connection.
test("a port Node's fetch blocks is refused before any connection, marked not dispatched", { skip: ownFetchOnly }, async (t) => {
  const server = createServer();
  let connections = 0;
  server.on("connection", (s) => {
    connections++;
    s.destroy();
  });
  // Blocked ports above 1023, which a user may bind: the first one free.
  let port = 0;
  for (const p of [10080, 6665, 6666, 6667, 4190]) {
    const ok = await new Promise<boolean>((resolve) => {
      server.once("error", () => resolve(false));
      server.listen(p, "127.0.0.1", () => resolve(true));
    });
    if (ok) {
      port = p;
      break;
    }
  }
  if (port === 0) {
    t.skip("every blocked port tried is taken on this machine");
    return;
  }
  try {
    const e: unknown = await new PlimsollClient({ baseUrl: `http://127.0.0.1:${port}`, requestTimeoutMs: 20_000 }).describe().then(() => undefined, (e) => e);
    assert.ok(e instanceof PlimsollError, String(e));
    assert.equal(e.notDispatched, "environment");
    assert.equal(connections, 0);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
  // A fetch of the caller's own proves nothing about what it sent: the same words from it
  // mark nothing.
  const own = new PlimsollClient({ baseUrl: "http://127.0.0.1:10080", fetch: async () => { throw new TypeError("fetch failed", { cause: new Error("bad port") }); } });
  const e: unknown = await own.describe().then(() => undefined, (e) => e);
  assert.ok(e instanceof PlimsollError && e.notDispatched === undefined, String(e));
});
