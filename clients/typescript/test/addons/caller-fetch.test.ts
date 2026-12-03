// The escape the client's refusal names: on a Node whose own fetch reads a cut answer as whole,
// a caller passes the fetch of the undici package (6.26.0, 7.26.0, 8.3.0 or later), and the
// client reads every shared cut answer through it as the file says. A test-only dependency:
// undici is in devDependencies, never in dependencies.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { fetch as undiciFetch } from "undici";
import undiciPackage from "undici/package.json" with { type: "json" };

import { PlimsollClient, PlimsollError } from "../../src/index.ts";
import { wholeReadingNodeFetch } from "../../src/client.ts";

type CutAnswer = { name: string; path: string; whole: boolean; expect: { code: string; notDispatched: string } };

const answers: CutAnswer[] = JSON.parse(readFileSync(new URL("../../../../internal/clientsuite/testdata/cut-answers.json", import.meta.url), "utf8")).answers;
const url = process.env.PLIMSOLL_CUT_URL;
const skip = url ? false : "run through `go test ./clients/typescript`";
const callerFetch = undiciFetch as unknown as typeof fetch;

test("the undici this test passes is one the refusal names as fixed", () => {
  assert.equal(wholeReadingNodeFetch({ node: "22.18.0", undici: undiciPackage.version }), undefined, undiciPackage.version);
});

test("every cut answer reads as the file says through undici's fetch passed by the caller", { skip }, async () => {
  assert.ok(answers.length >= 10, `only ${answers.length} answers`);
  const wrong: string[] = [];
  for (const a of answers) {
    const e: unknown = await new PlimsollClient({ baseUrl: `${url}/${a.path}`, fetch: callerFetch }).describe().catch((e) => e);
    if (!(e instanceof PlimsollError)) {
      wrong.push(`${a.name}: ${String(e)}`);
      continue;
    }
    // A fetch of the caller's own is never believed on a refused connection, but every cut
    // answer here was answered, so its verdict is the file's whatever fetch read it.
    const got = { code: e.code, notDispatched: e.notDispatched ?? "" };
    if (got.code !== a.expect.code || got.notDispatched !== a.expect.notDispatched) {
      wrong.push(`${a.name}: ${JSON.stringify(got)}, the file states ${JSON.stringify(a.expect)}`);
    }
  }
  assert.deepEqual(wrong, [], `undici ${undiciPackage.version} on node ${process.version}`);
});
