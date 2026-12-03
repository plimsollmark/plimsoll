// The cut answers every client reads alike (internal/clientsuite/testdata/cut-answers.json),
// through this client's own HTTP stack from the cut daemon (client_test.go serves it): an
// error answer whose body ends before its framing says it does states nothing, where the
// same answer whole says that nothing ran (finding hunt-quality-120).

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { PlimsollClient, PlimsollError } from "../src/index.ts";
import { verdict } from "./cases.ts";

type CutAnswer = { name: string; path: string; whole: boolean; answer: string; expect: { code: string; notDispatched: string } };

const answers: CutAnswer[] = JSON.parse(readFileSync(new URL("../../../internal/clientsuite/testdata/cut-answers.json", import.meta.url), "utf8")).answers;
const url = process.env.PLIMSOLL_CUT_URL;
const skip = url ? false : "run through `go test ./clients/typescript`";

test("every cut answer reads as the file says", { skip }, async () => {
  assert.ok(answers.length >= 10, `only ${answers.length} answers`);
  // Every answer is read and given its verdict before any is judged, so one wrong answer
  // does not hide the rest (on Node 22.18 the first failure hid four more, 2026-12-03).
  const wrong: string[] = [];
  for (const a of answers) {
    const e: unknown = await new PlimsollClient({ baseUrl: `${url}/${a.path}` }).describe().catch((e) => e);
    if (!(e instanceof PlimsollError)) {
      wrong.push(`${a.name}: ${String(e)}`);
      continue;
    }
    const got = { code: e.code, notDispatched: e.notDispatched ?? "" };
    verdict(`cut-answers/${a.name}`, "cut-answer", got);
    if (got.code !== a.expect.code || got.notDispatched !== a.expect.notDispatched) {
      wrong.push(`${a.name}: ${JSON.stringify(got)}, the file states ${JSON.stringify(a.expect)}`);
    }
    // A cut is the read of the body failing, which fetch reports and this client does
    // not reword: the call was sent, so it may have run.
    if (e.message.startsWith("plimsoll: reading the answer to Describe: ") !== !a.whole) wrong.push(`${a.name}: ${e.message}`);
  }
  assert.deepEqual(wrong, [], `on node ${process.version} (undici ${process.versions.undici})`);
});

// The same cut handed over as if whole by a fetch of the caller's own: the 8 bytes of a
// stated 40, and then the body's end with no error. The client holds a stated length to
// the bytes read itself, as the Go client does, so the header's mark is not believed.
const ownFetch = (body: string, headers: Record<string, string>) =>
  new PlimsollClient({
    baseUrl: "http://127.0.0.1:1",
    fetch: async (_input, init) =>
      new Response(body, {
        status: 404,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Plimsoll-Request-Id": new Headers(init?.headers).get("Plimsoll-Request-Id") ?? "",
          "Plimsoll-Not-Dispatched": "unsupported",
          ...headers,
        },
      }),
  });

test("a cut answer a fetch of the caller's own hands over as whole is believed in nothing", async () => {
  const e: unknown = await ownFetch("404 page", { "Content-Length": "40" }).describe().catch((e) => e);
  assert.ok(e instanceof PlimsollError, String(e));
  const got = { code: e.code, notDispatched: e.notDispatched ?? "" };
  verdict("cut-answers/own-stack/a page marked by its header, 8 bytes of a stated 40", "cut-answer-own-stack", got);
  assert.deepEqual(got, { code: "unavailable", notDispatched: "" });
  assert.match(e.message, /^plimsoll: reading the answer to Describe: the answer's body is 8 bytes, and its stated length is 40$/);
});

// The controls: a whole answer keeps its mark; so does one with no stated length, and one
// with a content coding, whose Content-Length counts the coded bytes fetch decoded.
test("a whole answer from a fetch of the caller's own keeps its mark", async () => {
  for (const headers of [{ "Content-Length": "8" }, {}, { "Content-Length": "40", "Content-Encoding": "gzip" }] as Record<string, string>[]) {
    const e: unknown = await ownFetch("404 page", headers).describe().catch((e) => e);
    assert.ok(e instanceof PlimsollError, String(e));
    assert.deepEqual({ code: e.code, notDispatched: e.notDispatched }, { code: "unimplemented", notDispatched: "unsupported" }, JSON.stringify(headers));
  }
});
