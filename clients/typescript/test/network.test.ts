// The shared cases of a bad network (internal/clientsuite/testdata/network.json, whose about
// lines say what each field means): an answer sent before the whole request was, a daemon's
// name whose first address does not work, and waits that add up. Each call goes through the
// client's own HTTP stack to the network daemon (PLIMSOLL_NETWORK), and the judge
// (internal/clientcases) holds the verdicts to the file. A case this client answers otherwise
// is stated in internal/clientcases/testdata/differences.json and held here to what that says.

import assert from "node:assert/strict";
import dns from "node:dns";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { PlimsollClient, PlimsollError } from "../src/index.ts";
import { verdict } from "./cases.ts";

type Case = { name: string; send: string; timeoutMs: number; withinMs: number; expect: Record<string, unknown> };
const shared = (path: string): string => readFileSync(new URL(`../../../internal/${path}`, import.meta.url), "utf8");
const { cases }: { cases: Case[] } = JSON.parse(shared("clientsuite/testdata/network.json"));
const { differences }: { differences: { client: string; cases: string[]; says: unknown }[] } = JSON.parse(shared("clientcases/testdata/differences.json"));
const stated = (id: string): unknown => differences.find((d) => d.client === "typescript" && d.cases.includes(id))?.says;

const served = process.env.PLIMSOLL_NETWORK;

test("every call on a bad network says what the file says", { skip: served ? false : "PLIMSOLL_NETWORK is not set (go test ./clients/typescript serves the daemon)" }, async (t) => {
  const daemons: Record<string, { url: string; addresses: string[] | null }> = JSON.parse(served!);
  const names = new Map(Object.values(daemons).flatMap((d) => (d.addresses ? [[new URL(d.url).hostname, d.addresses] as const] : [])));
  // Node's connections look a name up through dns.lookup.
  const real = dns.lookup;
  const stub = (host: string, options: unknown, callback?: unknown): void => {
    const addresses = names.get(host)?.map((address) => ({ address, family: address.includes(":") ? 6 : 4 }));
    const done = (callback ?? options) as (e: Error | null, a: unknown, family?: number) => void;
    if (!addresses) return (real as (...args: unknown[]) => void)(host, options, callback);
    if ((options as { all?: boolean }).all) return done(null, addresses);
    done(null, addresses[0]!.address, addresses[0]!.family);
  };
  dns.lookup = stub as unknown as typeof dns.lookup;
  t.after(() => {
    dns.lookup = real;
  });
  const wrong: string[] = [];
  // Together, since most of a case's time is waiting.
  await Promise.all(cases.map(async (c) => {
    const client = new PlimsollClient({ baseUrl: daemons[c.name]!.url, insecureHttp: true, requestTimeoutMs: c.timeoutMs });
    const files = [0, 1, 2, 3].map((i) => ({ path: `f${i}`, content: "a".repeat(1 << 20) }));
    const start = performance.now();
    const e: unknown = await (c.send === "project" ? client.runProject({ files, steps: ["true"] }) : client.describe()).then(() => undefined, (e) => e);
    const took = performance.now() - start;
    const whole: Record<string, unknown> = {
      code: e === undefined ? "" : e instanceof PlimsollError ? e.code : String(e),
      notDispatched: e instanceof PlimsollError ? (e.notDispatched ?? "") : "",
      within: took <= c.withinMs,
    };
    const says = Object.fromEntries(Object.keys(c.expect).map((k) => [k, whole[k]]));
    const id = `network/${c.name}`;
    t.diagnostic(`${c.name}: ${JSON.stringify(says)} in ${Math.round(took)} ms${e === undefined ? "" : `: ${String(e)}`}`);
    verdict(id, "network", says);
    try {
      assert.deepEqual(says, stated(id) ?? c.expect);
    } catch {
      wrong.push(`${c.name}: ${JSON.stringify(says)}: ${String(e)}`);
    }
  }));
  assert.deepEqual(wrong, []);
});
