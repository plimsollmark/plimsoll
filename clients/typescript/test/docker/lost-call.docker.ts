// A lost call end to end on a real docker session, through the TypeScript client.
//
// Run by lost_call_docker_test.go (not by `go test ./clients/typescript`'s own suites: this file is outside
// the test/*.test.ts glob) against a daemon on the docker provider with the dropped-answer proxy in front of
// it (clientsuite.ServeDropped): a session call whose trace ID is `drop-answer` runs to its end on the daemon
// and its connection is cut before the answer, so the call ran and its sender never heard. A second client
// takes the session over from the checkpoint and is held to what docs/sessions.md says of a lost call, the
// same account the Go and Python clients are held to (docker/lost_call_docker_test.go,
// clients/python/tests/docker_lost_call_check.py): the session is recovering and refuses every call before
// it is sent; the kept answer came back and is the lost record's; a checkpoint saved while recovering makes
// the next client recovering too; after resolveLostCall calls go on from the lost record's place in the
// chain; the lost command ran once, which the daemon's audit log and the sandbox's own file both show.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { PlimsollClient, PlimsollError, RecoveringError } from "../../src/index.ts";

const need = (name: string): string => {
  const v = process.env[name];
  if (!v) throw new Error(`${name} is not set: run through clients/typescript/lost_call_docker_test.go`);
  return v;
};

const DAEMON = "docker-lost-call";
const LOST = "open('/work/lost.log', 'a').write('ran\\n')\nprint('lost-output-7431')";
const COUNT = "print(open('/work/lost.log').read().count('ran'))";

const client = () => new PlimsollClient({ baseUrl: need("PLIMSOLL_DOCKER_LOSTCALL_URL"), token: need("PLIMSOLL_DOCKER_LOSTCALL_TOKEN"), daemonName: DAEMON });

// The session call numbers the daemon's audit log shows it ran ("code run" lines).
function auditCalls(session: string): number[] {
  const calls: number[] = [];
  for (const line of readFileSync(need("PLIMSOLL_DOCKER_AUDIT_LOG"), "utf8").split("\n")) {
    if (!line) continue;
    const e = JSON.parse(line);
    if (e.msg === "code run" && e.session === session) calls.push(Number(e.session_call));
  }
  return calls;
}

const refusedBeforeSending = (e: unknown) => e instanceof RecoveringError && e.notDispatched === "request";

test("a second TypeScript client takes over across a lost call on a real docker session", async () => {
  const a = await client().openSession({});
  const session = a.fingerprint;
  let b: Awaited<ReturnType<PlimsollClient["attachSession"]>> | undefined;
  let c: typeof b;
  try {
    await a.runCell({ language: "python", code: "x = 1" });
    const cp = await a.checkpoint();
    await assert.rejects(
      a.runCell({ language: "python", code: LOST }, { traceId: "drop-answer" }),
      (e: unknown) => e instanceof PlimsollError && !e.notDispatched,
      "the call was sent and may have run",
    );
    const lost = a.lostRequestSha256;
    assert.match(lost, /^[0-9a-f]{64}$/);

    b = await client().attachSession(cp, { lostRequestSha256: lost });
    const lc = b.lostCall;
    assert.equal(lc?.requestSha256, lost);
    assert.equal(lc?.record?.sequence, 2n);
    // The kept answer: the lost call's own, its result digest the record's (the client recomputed it).
    assert.equal(lc?.answer?.kind, "cell");
    assert.ok(lc?.answer?.result.stdout.includes("lost-output-7431"), `the kept answer is not the lost call's output: ${lc?.answer?.result.stdout}`);
    assert.equal(lc?.answer?.result.record.sha256, lc?.record?.sha256);

    // Recovering: every call is refused before it is sent, the lost call's repeat included.
    await assert.rejects(b.runCell({ language: "python", code: LOST }), refusedBeforeSending, "the lost call repeated");
    await assert.rejects(b.runCell({ language: "python", code: "w = 0" }), refusedBeforeSending, "another call");
    assert.ok(b.lostCall, "a refusal resolved the session");
    const cp2 = await b.checkpoint();
    assert.ok(b.lostCall, "saving a checkpoint resolved the session");
    assert.deepEqual(auditCalls(session), [1, 2], "a call ran while recovering");

    // A checkpoint saved while recovering: the next client is recovering too, with the digest alone.
    assert.equal(cp2.recoveringRequestSha256, lost);
    c = await client().attachSession(cp2);
    assert.deepEqual(c.lostCall, { requestSha256: lost });
    for (const holder of [b, c]) {
      await assert.rejects(holder.runCell({ language: "python", code: "w = 0" }), refusedBeforeSending, "a holder still recovering");
    }

    c.resolveLostCall();
    assert.equal(c.lostCall, undefined);
    const res = await c.runCell({ language: "python", code: COUNT });
    assert.equal(res.stdout.trim(), "1", "the lost command did not run exactly once");
    assert.deepEqual([res.record.sequence, res.record.previousSha256], [3n, lc?.record?.sha256]);
    const summary = await c.close();
    assert.deepEqual([summary.calls, summary.lastRecordSha256], [3n, res.record.sha256]);
    assert.deepEqual(auditCalls(session), [1, 2, 3], "the lost call ran again");
  } finally {
    // Whatever happened, the session is closed (a no-op once closed) so no container is left.
    for (const s of [c, b, a]) await s?.close().catch(() => undefined);
  }
});
