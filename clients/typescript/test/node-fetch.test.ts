// The client refuses to be built on Node's own fetch where that fetch reads a chunked answer
// cut short as whole when the answer says it will close (undici before 6.26.0, 7.26.0 and
// 8.3.0, nodejs/undici#5273; Node 22 before 22.23.0, 24 before 24.17.0, 26 before 26.2.0):
// there it cannot tell a cut answer from a whole one, and would believe a mark that nothing
// ran. A fetch the caller passes is the caller's, and is not checked.

import assert from "node:assert/strict";
import { test } from "node:test";

import { PlimsollClient, PlimsollError } from "../src/index.ts";
import { wholeReadingNodeFetch } from "../src/client.ts";

type Versions = Record<string, string | undefined>;

// The refusals are of Node's own fetch, so they skip when the suite gives every client built
// without a fetch undici's (client_test.go, PLIMSOLL_TS_CALLER_FETCH).
const skip = process.env.PLIMSOLL_TS_CALLER_FETCH === "1" ? "tests Node's own fetch; this run gives every client undici's" : false;

// Builds a client with process.versions replaced by v for the call, then puts it back.
function buildWith(v: Versions, opts: { fetch?: typeof fetch } = {}): PlimsollClient {
  const real = Object.getOwnPropertyDescriptor(process, "versions");
  assert.ok(real);
  Object.defineProperty(process, "versions", { ...real, value: v });
  try {
    return new PlimsollClient({ baseUrl: "http://127.0.0.1:1", ...opts });
  } finally {
    Object.defineProperty(process, "versions", real);
  }
}

const affected: Versions[] = [
  { node: "22.18.0", undici: "6.21.2" },
  { node: "22.22.3", undici: "6.24.1" },
  { node: "24.16.0", undici: "7.25.0" },
  { node: "26.1.0", undici: "8.2.9" },
  { node: "20.19.0", undici: "6.21.1" },
  { node: "18.20.0", undici: "5.28.4" },
  // No undici stated: Node's own version, against the same floor.
  { node: "22.22.3" },
  { node: "24.16.9" },
  { node: "26.1.0" },
  { node: "23.11.0" },
  { node: "25.9.0" },
  { node: "20.19.0" },
  // A version this cannot read is not taken as fixed.
  { node: "22.23.0", undici: "six" },
  { node: "garbled" },
];

const fixed: Versions[] = [
  { node: "22.23.0", undici: "6.26.0" },
  { node: "22.23.5", undici: "6.29.1" },
  { node: "24.17.0", undici: "7.26.0" },
  { node: "26.2.0", undici: "8.3.0" },
  { node: "26.3.1", undici: "8.5.0" },
  { node: "27.0.0", undici: "9.0.0" },
  // A Node whose undici was updated past the fix: undici decides when Node states it.
  { node: "22.22.3", undici: "6.26.0" },
  { node: "22.23.0" },
  { node: "24.17.0" },
  { node: "26.2.0" },
  { node: "27.1.0" },
];

const outsideNode: Versions[] = [
  {},
  { bun: "1.3.0", node: "24.3.0" },
  { deno: "2.5.0", node: "22.12.0" },
];

test("which Node fetch reads a cut answer as whole", () => {
  for (const v of affected) assert.notEqual(wholeReadingNodeFetch(v), undefined, JSON.stringify(v));
  for (const v of [...fixed, ...outsideNode]) assert.equal(wholeReadingNodeFetch(v), undefined, JSON.stringify(v));
  assert.equal(wholeReadingNodeFetch(undefined), undefined);
});

test("on an affected Node, building a client with Node's own fetch is refused", { skip }, () => {
  for (const v of affected) {
    assert.throws(
      () => buildWith(v),
      (e: unknown) => {
        assert.ok(e instanceof PlimsollError, String(e));
        assert.equal(e.code, "failed_precondition");
        assert.equal(e.notDispatched, undefined);
        assert.ok(e.message.startsWith(`plimsoll: Node ${v.node}'s built-in fetch `), e.message);
        if (v.undici !== undefined) assert.ok(e.message.includes(`(undici ${v.undici})`), e.message);
        assert.match(e.message, /Use Node 22\.23\.0 or later on 22, 24\.17\.0 or later on 24, or 26\.2\.0 or later; /);
        assert.match(e.message, /pass the fetch of the undici package, 6\.26\.0, 7\.26\.0, 8\.3\.0 or later, as the fetch option$/);
        return true;
      },
      JSON.stringify(v),
    );
  }
});

test("the refusal's exact text", { skip }, () => {
  assert.throws(() => buildWith({ node: "22.18.0", undici: "6.21.2" }), {
    message:
      "plimsoll: Node 22.18.0's built-in fetch (undici 6.21.2) reads an answer cut short as whole when the answer says it will close, " +
      "so this client could believe a mark that nothing ran on an answer it never fully got. Use Node 22.23.0 or later on 22, " +
      "24.17.0 or later on 24, or 26.2.0 or later; or pass the fetch of the undici package, 6.26.0, 7.26.0, 8.3.0 or later, as the fetch option",
  });
});

test("on a fixed Node, or outside Node, a client is built with Node's own fetch", () => {
  for (const v of [...fixed, ...outsideNode]) assert.ok(buildWith(v) instanceof PlimsollClient, JSON.stringify(v));
});

test("with a fetch of the caller's own, a client is built on any Node, and that fetch is not checked", () => {
  const own: typeof fetch = async () => new Response("");
  for (const v of affected) assert.ok(buildWith(v, { fetch: own }) instanceof PlimsollClient, JSON.stringify(v));
});

// The Node running the suite: the gate runs it on the engines floor's line (the Makefile's
// NODE_VERSION) and on the node first on PATH, both fixed.
test("this Node's own fetch", { skip }, () => {
  const broken = wholeReadingNodeFetch(process.versions);
  if (broken === undefined) assert.ok(new PlimsollClient({ baseUrl: "http://127.0.0.1:1" }) instanceof PlimsollClient);
  else assert.throws(() => new PlimsollClient({ baseUrl: "http://127.0.0.1:1" }), { code: "failed_precondition" });
});
