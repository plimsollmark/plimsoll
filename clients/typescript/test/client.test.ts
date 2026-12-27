// The client against a real daemon handler, served by client_test.go: wasm for
// single runs, the in-memory session provider for sessions.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createServer, type Server } from "node:http";
import { connect as connectTCP, createServer as createTCPServer, type AddressInfo, type Socket } from "node:net";
import { before, test } from "node:test";
import { inspect } from "node:util";

import { meets, PlimsollClient, PlimsollError, PROTOCOL } from "../src/index.ts";
import { errorFromWire, sessionEndFromWire } from "../src/errors.ts";
import { recordDigest, recordFromWire, validText } from "../src/record.ts";
import { statedScopes } from "../src/files.ts";
import { RECORD_VERSION } from "../src/tables.gen.ts";

// The rewritten answer keeps the daemon's echo of the request ID, as a proxy that edits
// a body would; without it the client refuses the answer as another request's.
function rewritten(res: Response, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { "Content-Type": "application/json", "Plimsoll-Request-Id": res.headers.get("Plimsoll-Request-Id") ?? "" },
  });
}

const wasmUrl = process.env.PLIMSOLL_WASM_URL;
const sessionsUrl = process.env.PLIMSOLL_SESSIONS_URL;
const quickIdleUrl = process.env.PLIMSOLL_QUICK_IDLE_URL;
const skip = !wasmUrl || !sessionsUrl ? "run through `go test ./clients/typescript`" : false;

let wasm: PlimsollClient;
let sessions: PlimsollClient;
before(() => {
  if (skip) return;
  wasm = new PlimsollClient({ baseUrl: wasmUrl! });
  sessions = new PlimsollClient({ baseUrl: sessionsUrl! });
});

// A fetch that rewrites the daemon's answer before the client reads it.
function tampering(url: string, edit: (body: any) => void): PlimsollClient {
  return new PlimsollClient({
    baseUrl: url,
    fetch: async (input, init) => {
      const res = await fetch(input, init);
      if (!res.ok) return res;
      const body = await res.json();
      edit(body);
      return rewritten(res, body);
    },
  });
}

test("base URLs are checked before anything is sent", () => {
  assert.throws(() => new PlimsollClient({ baseUrl: "http://sandbox.example:8080" }), /insecureHttp/);
  assert.throws(() => new PlimsollClient({ baseUrl: "ftp://127.0.0.1" }), /http or https/);
  assert.throws(() => new PlimsollClient({ baseUrl: "https://u:p@sandbox.example" }), /userinfo/);
  new PlimsollClient({ baseUrl: "https://sandbox.example" });
  new PlimsollClient({ baseUrl: "http://sandbox.example", insecureHttp: true });
  // Loopback is an address, not a name that starts like one.
  assert.throws(() => new PlimsollClient({ baseUrl: "http://127.evil.example:8080" }), /insecureHttp/);
  assert.throws(() => new PlimsollClient({ baseUrl: "http://localhost.evil.example" }), /insecureHttp/);
  new PlimsollClient({ baseUrl: "http://127.0.0.2:8080" });
  new PlimsollClient({ baseUrl: "http://[::1]:8080" });
  new PlimsollClient({ baseUrl: "http://localhost:8080" });
});

// A redirect is never followed: fetch's default would send the code to wherever it
// points. The client refuses it and the redirect's target hears nothing.
test("a redirect is not followed", async () => {
  let elsewhere = 0;
  const other = createServer((_req, res) => {
    elsewhere++;
    res.writeHead(200, { "Content-Type": "application/json" }).end("{}");
  });
  await new Promise<void>((resolve) => other.listen(0, "127.0.0.1", resolve));
  const target = `http://127.0.0.1:${(other.address() as AddressInfo).port}`;
  const redirecting = createServer((req, res) => {
    res.writeHead(307, { Location: target + req.url }).end();
  });
  await new Promise<void>((resolve) => redirecting.listen(0, "127.0.0.1", resolve));
  try {
    const c = new PlimsollClient({ baseUrl: `http://127.0.0.1:${(redirecting.address() as AddressInfo).port}`, token: "tok" });
    await assert.rejects(c.runJavaScript("secret()"), (e: unknown) => {
      assert.ok(e instanceof PlimsollError);
      assert.equal(e.code, "unknown");
      assert.equal(e.notDispatched, undefined);
      assert.match(e.message, /redirect \(HTTP 307\)/);
      return true;
    });
    assert.equal(elsewhere, 0);
  } finally {
    redirecting.close();
    other.close();
  }
});

// A daemon that accepts the request and then stalls: before its headers, or after
// them in the middle of its body.
async function stalling(afterHeaders: boolean): Promise<{ url: string; server: Server }> {
  const server = createServer((req, res) => {
    req.resume();
    if (afterHeaders) {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.write('{"protocol":');
    }
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return { url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, server };
}

for (const afterHeaders of [false, true]) {
  test(`a daemon that stalls ${afterHeaders ? "in its body" : "before answering"} fails the call by the request deadline`, async () => {
    const { url, server } = await stalling(afterHeaders);
    try {
      const c = new PlimsollClient({ baseUrl: url, requestTimeoutMs: 200 });
      const start = performance.now();
      await assert.rejects(c.describe(), (e: unknown) => e instanceof PlimsollError && e.code === "deadline_exceeded" && e.notDispatched === undefined);
      assert.ok(performance.now() - start < 5_000, `took ${Math.round(performance.now() - start)} ms against a 200 ms deadline`);
      // The caller's own signal still wins, as canceled.
      const ac = new AbortController();
      setTimeout(() => ac.abort(), 50);
      await assert.rejects(new PlimsollClient({ baseUrl: url }).describe(ac.signal), { code: "canceled" });
    } finally {
      server.closeAllConnections();
      server.close();
    }
  });
}

test("requestTimeoutMs must be a positive whole number", () => {
  // A fraction passed once and made every call throw an unmarked RangeError (hunt-quality-148).
  for (const bad of [0, -1, Number.NaN, 2 ** 31, 1500.5, Number.POSITIVE_INFINITY]) {
    assert.throws(() => new PlimsollClient({ baseUrl: "http://127.0.0.1:1", requestTimeoutMs: bad }), /requestTimeoutMs/);
  }
});

test("a token that is not visible ASCII is refused at once, and no error repeats it", () => {
  // Sent as a header, one with a line break inside made fetch's own error quote it whole.
  for (const bad of ["sk-secret\nvalue", "sk-secret\n", " sk-secret", "sk secret", "sk-secret\r\nX: y", "sk-secret\0", "sk-secret\u007f", "sk-secr\u00e9t", "sk-secret\u2028", ["sk-secret"] as unknown as string]) {
    assert.throws(() => new PlimsollClient({ baseUrl: "http://127.0.0.1:1", token: bad }), (e: unknown) => {
      assert.ok(e instanceof PlimsollError);
      assert.equal(e.code, "invalid_argument");
      assert.match(e.message, /the token must be visible ASCII/);
      assert.doesNotMatch(`${inspect(e, { depth: 9 })} ${JSON.stringify(e)}`, /sk.secr/);
      return true;
    }, JSON.stringify(bad));
  }
  for (const good of [undefined, "", "!~sk-Secret.0_9/+=", "a".repeat(4096)]) new PlimsollClient({ baseUrl: "http://127.0.0.1:1", token: good });
});

test("an answer fetch cannot read puts no token into the error, its causes included", async (t) => {
  const token = "sk-secret-0123456789";
  for (const [name, answer] of Object.entries({
    "a status line": `${token}\r\n\r\n`,
    "a status code": `HTTP/1.1 ${token}\r\n\r\n`,
    "a content length": `HTTP/1.1 200 OK\r\nContent-Length: ${token}\r\n\r\n`,
    "a chunk, read with the body": `HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n${token}\r\n\r\n`,
  })) {
    const server = createTCPServer((c) => {
      c.on("error", () => undefined);
      c.once("data", () => c.end(answer));
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    t.after(() => server.close());
    const client = new PlimsollClient({ baseUrl: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, token });
    await assert.rejects(client.describe(), (e: unknown) => {
      assert.ok(e instanceof PlimsollError && e.code === "unavailable" && e.notDispatched === undefined, name);
      assert.ok(e.cause instanceof TypeError, name);
      assert.doesNotMatch(inspect(e, { depth: 9 }), /sk-secret/, name);
      return true;
    });
  }
  // An error whose text cannot be set is still answered as this client's.
  const fixed = new PlimsollClient({ baseUrl: "http://127.0.0.1:1", token: "aborted", fetch: async () => { throw new DOMException("aborted", "AbortError"); } });
  await assert.rejects(fixed.describe(), (e: unknown) => e instanceof PlimsollError && e.code === "unavailable");
});

test("an answer this client reads puts no token into its error", async () => {
  const token = "Tok-3f9a1c5e7B2d4680aa11";
  const ended = Buffer.concat([Buffer.from([8, 1, 18, token.length]), Buffer.from(token)]).toString("base64").replace(/=+$/, "");
  const json = "application/json";
  for (const [name, status, type, body] of [
    ["a refusal's message", 503, json, JSON.stringify({ code: "unavailable", message: `nobody knows ${token}` })],
    ["a session's end", 400, json, JSON.stringify({ code: "failed_precondition", message: token, details: [{ type: "plimsoll.v1.SessionEnded", value: ended }] })],
    ["a content type", 200, `text/${token}`, ""],
    ["a field given twice", 200, json, `{"${token}":1,"${token}":2}`],
  ] as const) {
    const client = new PlimsollClient({
      baseUrl: "http://127.0.0.1:1",
      token,
      fetch: async (_url, init) => new Response(body, { status, headers: { "Content-Type": type, "Plimsoll-Request-Id": new Headers(init?.headers).get("Plimsoll-Request-Id")! } }),
    });
    await assert.rejects(client.describe(), (e: unknown) => {
      assert.ok(e instanceof PlimsollError && e.notDispatched === undefined, name);
      assert.doesNotMatch(inspect(e, { depth: 9 }) + e.message + e.stack, new RegExp(token, "i"), name);
      if (name === "a session's end") assert.equal(e.sessionEnded?.detail, "<redacted>");
      return true;
    });
  }
});

test("a caller's own abort reason comes back as the caller made it", async () => {
  const reason = Object.assign(new Error("stopped by sk-secret"), { sessionEnded: Object.freeze({ detail: "sk-secret" }) });
  const early = new AbortController();
  early.abort(reason);
  const late = new AbortController();
  const client = new PlimsollClient({ baseUrl: "http://127.0.0.1:1", token: "sk-secret", fetch: async (_url, init) => { late.abort(reason); throw init!.signal!.reason; } });
  for (const signal of [early.signal, late.signal]) {
    await assert.rejects(client.describe(signal), (e: unknown) => e instanceof PlimsollError && e.code === "canceled" && e.cause === reason && reason.message === "stopped by sk-secret");
  }
});

test("a client that is logged or written as JSON shows no token, and still sends it", async () => {
  let sent: string | null = null;
  const client = new PlimsollClient({ baseUrl: "http://127.0.0.1:1", token: "sk-secret", fetch: async (_url, init) => {
    sent = new Headers(init?.headers).get("Authorization");
    return new Response("{}", { status: 500 });
  } });
  assert.doesNotMatch(`${inspect({ client }, { depth: 9 })} ${JSON.stringify({ client })} ${JSON.stringify({ ...client })}`, /sk-secret/);
  await assert.rejects(client.describe(), PlimsollError);
  assert.equal(sent, "Bearer sk-secret");
});

// These inspect the real fetch cause as well as the public mark, so each code in
// the client's closed list is witnessed on the Node running the suite. They test Node's own
// fetch, so they skip when the suite gives every client undici's (client_test.go,
// PLIMSOLL_TS_CALLER_FETCH).
const ownFetchOnly = process.env.PLIMSOLL_TS_CALLER_FETCH === "1" ? "tests Node's own fetch; this run gives every client undici's" : false;
function unsentCode(code: string): (e: unknown) => boolean {
  return (e) => {
    assert.ok(e instanceof PlimsollError);
    assert.equal(e.code, "unavailable");
    assert.equal(e.notDispatched, "environment");
    assert.equal((e.cause as Error & { cause: { code: string } }).cause.code, code);
    return true;
  };
}

test("a refused connection is marked environment by its ECONNREFUSED cause", { skip: ownFetchOnly }, async () => {
  // Fetch blocks port 1 before connecting and supplies no code, so it cannot prove
  // ECONNREFUSED; its "bad port" proves nothing was sent instead (agreement.test.ts, finding
  // hunt-quality-96, point f). A closed port that fetch does not block is the proof here.
  await assert.rejects(new PlimsollClient({ baseUrl: "http://127.0.0.1:1" }).describe(), (e: unknown) => {
    assert.ok(e instanceof PlimsollError);
    assert.equal(e.notDispatched, "environment");
    assert.equal((e.cause as Error & { cause: { code?: string } }).cause.code, undefined);
    return true;
  });
  const listener = createTCPServer();
  await new Promise<void>((resolve) => listener.listen(0, "127.0.0.1", resolve));
  const url = `http://127.0.0.1:${(listener.address() as AddressInfo).port}`;
  await new Promise<void>((resolve) => listener.close(() => resolve()));
  await assert.rejects(new PlimsollClient({ baseUrl: url }).describe(), unsentCode("ECONNREFUSED"));
});

// A fetch given in the options may retry: it can deliver the code on one attempt and
// fail to connect on its last. Its error then carries the same ECONNREFUSED cause a call
// never sent carries, so it proves nothing and earns no mark.
test("a fetch given in the options never earns the not-dispatched mark", async () => {
  const listener = createTCPServer();
  await new Promise<void>((resolve) => listener.listen(0, "127.0.0.1", resolve));
  const url = `http://127.0.0.1:${(listener.address() as AddressInfo).port}`;
  await new Promise<void>((resolve) => listener.close(() => resolve()));
  const client = new PlimsollClient({ baseUrl: url, fetch: (input, init) => fetch(input, init) });
  await assert.rejects(client.describe(), (e: unknown) => {
    assert.ok(e instanceof PlimsollError);
    assert.equal(e.code, "unavailable");
    assert.equal((e.cause as Error & { cause: { code?: string } }).cause.code, "ECONNREFUSED");
    assert.equal(e.notDispatched, undefined);
    return true;
  });
});

test("TLS against a cleartext listener is marked by ERR_SSL_WRONG_VERSION_NUMBER", { skip: ownFetchOnly }, async () => {
  const sockets = new Set<Socket>();
  const listener = createTCPServer((socket) => {
    sockets.add(socket);
    socket.on("error", () => undefined);
    socket.on("close", () => sockets.delete(socket));
    socket.end("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
  });
  await new Promise<void>((resolve) => listener.listen(0, "127.0.0.1", resolve));
  try {
    const url = `https://127.0.0.1:${(listener.address() as AddressInfo).port}`;
    await assert.rejects(new PlimsollClient({ baseUrl: url }).describe(), unsentCode("ERR_SSL_WRONG_VERSION_NUMBER"));
  } finally {
    for (const socket of sockets) socket.destroy();
    await new Promise<void>((resolve) => listener.close(() => resolve()));
  }
});

test("an untrusted certificate is marked by DEPTH_ZERO_SELF_SIGNED_CERT", { skip: skip || ownFetchOnly }, async () => {
  assert.ok(process.env.PLIMSOLL_TLS_URL);
  await assert.rejects(new PlimsollClient({ baseUrl: process.env.PLIMSOLL_TLS_URL! }).describe(), unsentCode("DEPTH_ZERO_SELF_SIGNED_CERT"));
});

test("unknown fetch causes, aborts and answer-read failures remain unmarked", async () => {
  for (const code of ["ECONNRESET", "ERR_SSL_UNPROVEN", "ERR_TLS_UNPROVEN", "ENOTFOUND", "EAI_AGAIN", "UND_ERR_CONNECT_TIMEOUT"]) {
    const error = new TypeError("fetch failed", { cause: Object.assign(new Error("failure"), { code }) });
    const c = new PlimsollClient({ baseUrl: "http://127.0.0.1", fetch: async () => { throw error; } });
    await assert.rejects(c.describe(), (e: unknown) => e instanceof PlimsollError && e.notDispatched === undefined);
  }
  const error = new TypeError("fetch failed", { cause: Object.assign(new Error("failure"), { code: "ECONNREFUSED" }) });
  const ac = new AbortController();
  const canceled = new PlimsollClient({ baseUrl: "http://127.0.0.1", fetch: async () => { ac.abort(); throw error; } });
  await assert.rejects(canceled.describe(ac.signal), (e: unknown) => e instanceof PlimsollError && e.code === "canceled" && e.notDispatched === undefined);
  // The deadline is AbortSignal.timeout, whose timer does not keep Node's event loop alive.
  // A real fetch holds a socket that does; this fake holds a timer in its place, or the test
  // runner can find the loop empty before the deadline fires and cancel every later test.
  const expired = new PlimsollClient({ baseUrl: "http://127.0.0.1", requestTimeoutMs: 1, fetch: async (_input, init) => {
    const held = setTimeout(() => {}, 60_000);
    try {
      await new Promise<void>((resolve) => init!.signal!.addEventListener("abort", () => resolve(), { once: true }));
    } finally {
      clearTimeout(held);
    }
    throw error;
  } });
  await assert.rejects(expired.describe(), (e: unknown) => e instanceof PlimsollError && e.code === "deadline_exceeded" && e.notDispatched === undefined);
  const bodyFailed = new PlimsollClient({ baseUrl: "http://127.0.0.1", fetch: async () => new Response(new ReadableStream({
    start(controller) { controller.error(error); },
  })) });
  await assert.rejects(bodyFailed.describe(), (e: unknown) => e instanceof PlimsollError && e.notDispatched === undefined);
});

// listenOn listens on port, rejecting on a listen error instead of leaving it unhandled.
function listenOn(server: ReturnType<typeof createTCPServer>, port: number): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", () => {
      server.off("error", reject);
      resolve();
    });
  });
}

// listenOutsideEphemeral listens on a free port below Linux's ephemeral range (32768 to
// 60999), so the port stays free while a test stops listening for a call: an ephemeral
// port can be taken meanwhile by any outbound connection, and the gate runs many tests
// at once.
async function listenOutsideEphemeral(server: ReturnType<typeof createTCPServer>): Promise<number> {
  for (let i = 0; i < 50; i++) {
    const port = 20000 + Math.floor(Math.random() * 10000);
    try {
      await listenOn(server, port);
      return port;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "EADDRINUSE") throw e;
    }
  }
  throw new Error("no free port between 20000 and 29999");
}

test("a refused connection keeps the session usable", { skip: skip || ownFetchOnly }, async () => {
  // The client's own fetch has to see the refusal: a fetch given in the options earns
  // no mark. So the session talks through a proxy that is stopped for one call, every
  // connection it carried cut, and started again on the same port.
  const target = new URL(sessionsUrl!);
  const inbounds = new Set<Socket>();
  const proxy = createTCPServer((inbound) => {
    const outbound = connectTCP(Number(target.port), target.hostname);
    const cut = () => {
      inbound.destroy();
      outbound.destroy();
      inbounds.delete(inbound);
    };
    inbounds.add(inbound);
    for (const end of [inbound, outbound]) end.on("error", cut).on("close", cut);
    inbound.pipe(outbound).pipe(inbound);
  });
  const port = await listenOutsideEphemeral(proxy);
  // Each connection is ended and its close awaited, which comes once the client has
  // closed its side too, so the client's pool keeps no connection the next call could be
  // written on. Destroyed instead, a connection could still sit in the pool under load;
  // a request written on it may have been delivered, so it is rightly unmarked, and the
  // call below failed unmarked in two of four gate runs on 2026-10-23.
  const stop = async () => {
    await Promise.all([...inbounds].map((socket) => new Promise<void>((resolve) => {
      const forced = setTimeout(() => socket.destroy(), 5_000);
      socket.once("close", () => {
        clearTimeout(forced);
        resolve();
      });
      socket.end();
    })));
    await new Promise<void>((resolve) => proxy.close(() => resolve()));
  };
  const s = await new PlimsollClient({ baseUrl: `http://127.0.0.1:${port}` }).openSession();
  try {
    await stop();
    await assert.rejects(s.runJavaScript("1"), unsentCode("ECONNREFUSED"));
    assert.equal(s.stopped, undefined);
    assert.equal(s.ended, undefined);
    await listenOn(proxy, port);
    assert.equal((await s.runJavaScript("1")).record.sequence, 1n);
  } finally {
    // Listening again first, so a failure above is reported as itself and not as the
    // close's refused connection, which once hid it.
    if (!proxy.listening) await listenOn(proxy, port);
    await s.close();
    await stop();
  }
});

// A stub daemon's Describe answer, bound to its request as the real one is.
function describing(extra: Record<string, unknown>): PlimsollClient {
  return new PlimsollClient({
    baseUrl: "http://127.0.0.1:1",
    fetch: async (_input, init) => {
      const rid = new Headers(init?.headers).get("Plimsoll-Request-Id") ?? "";
      return new Response(JSON.stringify({ sandbox: "stub", isolation: "vm", protocol: PROTOCOL, ...extra }), {
        status: 200,
        headers: { "Content-Type": "application/json", "Plimsoll-Request-Id": rid },
      });
    },
  });
}

// Protocol 9 came with record version 6 (results under plimsoll.run-result.v2, requests under
// plimsoll.run-request.v3, both with the files kind): a protocol 8 daemon writes version 5,
// which this client refuses of a live answer. Protocol 8 (the head on every session call) and
// 7 (the provider name's rule, record.ValidText) still hold. A daemon of protocol 8 refuses
// this client's run before anything runs, and the refusal is marked not dispatched.
test("this client speaks protocol 9, and a protocol 8 daemon refuses it before anything runs", async () => {
  assert.equal(PROTOCOL, 9, "this test pins protocol 9 to record version 6");
  assert.equal(RECORD_VERSION, 6);
  assert.equal(validText("docker\u001b[2J"), false);
  const stated: unknown[] = [];
  const client = new PlimsollClient({
    baseUrl: "http://127.0.0.1:1",
    fetch: async (_input, init) => {
      stated.push(JSON.parse(String(init?.body)).protocol);
      const rid = new Headers(init?.headers).get("Plimsoll-Request-Id") ?? "";
      const body = { code: "unimplemented", message: "this daemon serves protocol 8 and the request states 9; nothing ran",
        details: [{ type: "plimsoll.v1.NotDispatched", value: "CAM" }] };
      return new Response(JSON.stringify(body), { status: 501, headers: { "Content-Type": "application/json", "Plimsoll-Request-Id": rid } });
    },
  });
  await assert.rejects(client.runJavaScript("1"), (e: unknown) => e instanceof PlimsollError && e.code === "unimplemented" && e.notDispatched === "protocol");
  assert.deepEqual(stated, [9]);
});

test("describe reads the isolation qualification whole, and an answer without it as empty", async () => {
  const sentence = "Hyper-V VM per run. Microsoft states that WSL is not a security sandbox for running untrusted code; the VM wall is Hyper-V's.";
  assert.equal((await describing({ isolationQualification: sentence }).describe()).isolationQualification, sentence);
  assert.equal((await describing({}).describe()).isolationQualification, "");
});

test("describe states the daemon's protocol and provider", { skip }, async () => {
  const info = await wasm.describe();
  assert.equal(info.protocol, PROTOCOL);
  assert.equal(info.sandbox, "wasm");
  assert.equal(info.isolation, "process");
  assert.equal(info.supportsSessions, false);
  assert.equal((await sessions.describe()).supportsSessions, true);
});

test("a snippet runs and its record checks", { skip }, async () => {
  const r = await wasm.runJavaScript("console.log(6*7)", { traceId: "ts-1", timeoutMs: 10_000 });
  assert.equal(r.exitCode, 0);
  assert.equal(r.stdout, "42\n");
  assert.equal(r.isolation, "process");
  assert.equal(r.record.provider, "wasm");
  assert.equal(r.record.session, "");
  assert.match(r.record.sha256, /^[0-9a-f]{64}$/);
});

test("a failing snippet is a result, not an error", { skip }, async () => {
  const r = await wasm.runJavaScript("throw new Error('boom')");
  assert.notEqual(r.exitCode, 0);
  assert.match(r.stderr, /boom/);
});

test("a floor above the provider's tier is refused before dispatch", { skip }, async () => {
  await assert.rejects(wasm.runJavaScript("console.log(1)", { minimumIsolation: "container" }), (e: unknown) => {
    assert.ok(e instanceof PlimsollError);
    assert.equal(e.code, "failed_precondition");
    assert.equal(e.notDispatched, "isolation");
    return true;
  });
});

test("a changed output byte is data loss, with the result attached", { skip }, async () => {
  const c = tampering(wasmUrl!, (b) => {
    b.javascript.stdout = Buffer.from("43\n").toString("base64");
  });
  await assert.rejects(c.runJavaScript("console.log(42)"), (e: unknown) => {
    assert.ok(e instanceof PlimsollError);
    assert.equal(e.code, "data_loss");
    assert.equal(e.notDispatched, undefined);
    assert.match(e.message, /result digest/);
    assert.ok(e.result);
    return true;
  });
});

test("an answer without a record is data loss", { skip }, async () => {
  const c = tampering(wasmUrl!, (b) => delete b.record);
  await assert.rejects(c.runJavaScript("console.log(1)"), { code: "data_loss" });
});

test("a single run's record with session fields is data loss, though its digest checks", { skip }, async () => {
  const c = tampering(wasmUrl!, (b) => {
    b.record.session = "f".repeat(64);
    b.record.sequence = "1";
    b.record.recordSha256 = recordDigest(recordFromWire(b.record));
  });
  await assert.rejects(c.runJavaScript("console.log(1)"), (e: unknown) => {
    assert.ok(e instanceof PlimsollError);
    assert.equal(e.code, "data_loss");
    assert.match(e.message, /session fields/);
    return true;
  });
});

test("an answer holding two results is data loss", { skip }, async () => {
  const c = tampering(wasmUrl!, (b) => (b.project = { outcome: "OUTCOME_COMPLETED" }));
  await assert.rejects(c.runJavaScript("console.log(1)"), (e: unknown) => {
    assert.ok(e instanceof PlimsollError);
    assert.equal(e.code, "data_loss");
    assert.match(e.message, /holds 2 results/);
    return true;
  });
});

// Whatever shape a broken or hostile daemon answers in, the caller gets a PlimsollError
// saying the call may have run, never a TypeError from deep in the decoder.
test("a malformed answer is data loss, not a raw error", { skip }, async () => {
  const edits: [string, (b: any) => void][] = [
    ["a number for output bytes", (b) => (b.javascript.stdout = 5)],
    ["an object for a record time", (b) => (b.record.startedUnixMs = {})],
    ["a string for the record", (b) => (b.record = "x")],
    ["a number for the result", (b) => (b.javascript = 7)],
    ["a list for the exit code", (b) => (b.javascript.exitCode = [1])],
    ["an object for the provider", (b) => (b.record.provider = {})],
  ];
  const isDataLoss = (e: unknown) => e instanceof PlimsollError && e.code === "data_loss" && e.notDispatched === undefined;
  for (const [name, edit] of edits) {
    await assert.rejects(tampering(wasmUrl!, edit).runJavaScript("console.log(1)"), isDataLoss, name);
  }
  const s = await tampering(sessionsUrl!, (b) => {
    if ("lastRecordSha256" in b) b.calls = "x";
  }).openSession();
  await s.runJavaScript("1");
  await assert.rejects(s.close(), isDataLoss, "a close whose count is not a number");
});

test("an error answer in any shape is a PlimsollError with a known code", async () => {
  const codes = ["canceled", "unknown", "invalid_argument", "deadline_exceeded", "not_found", "already_exists", "permission_denied", "resource_exhausted", "failed_precondition", "aborted", "out_of_range", "unimplemented", "internal", "unavailable", "data_loss", "unauthenticated"];
  const bodies: unknown[] = [{ code: "internal", details: 5 }, { code: 7, message: {} }, { code: "bogus" }, { details: [null, 3, "x"] }, [1], "s"];
  for (const body of bodies) {
    const c = new PlimsollClient({
      baseUrl: "http://127.0.0.1:9",
      fetch: async () => new Response(JSON.stringify(body), { status: 500, headers: { "Content-Type": "application/json" } }),
    });
    await assert.rejects(
      c.runJavaScript("1"),
      (e: unknown) => e instanceof PlimsollError && codes.includes(e.code) && typeof e.message === "string" && e.notDispatched === undefined,
      JSON.stringify(body),
    );
  }
});

test("a tier the record does not state is data loss", { skip }, async () => {
  const c = tampering(wasmUrl!, (b) => (b.isolation = "vm"));
  await assert.rejects(c.runJavaScript("console.log(1)"), { code: "data_loss" });
});

test("a session keeps one sandbox and chains its records", { skip }, async () => {
  const s = await sessions.openSession({ minimumIsolation: "container" });
  assert.equal(s.isolation, "container");
  const a = await s.runJavaScript("1");
  const b = await s.runJavaScript("2");
  // The fake answers its nth call with n "x"s: one sandbox saw both calls.
  assert.equal(a.stdout, "x");
  assert.equal(b.stdout, "xx");
  assert.equal(a.record.sequence, 1n);
  assert.equal(b.record.sequence, 2n);
  assert.equal(b.record.previousSha256, a.record.sha256);
  assert.equal(b.record.session, s.fingerprint);
  const sum = await s.close();
  assert.equal(sum.calls, 2n);
  assert.equal(sum.lastRecordSha256, b.record.sha256);
  assert.equal(sum.end, "closed");
});

test("cells run in the session's interpreter and chain with its other calls", { skip }, async () => {
  const s = await sessions.openSession();
  await s.runJavaScript("1");
  const a = await s.runCell({ language: "python", code: "x = 1" });
  const b = await s.runCell({ language: "python", code: "x + 1", files: [{ path: "in/a.csv", content: "a" }] });
  // The fake answers a cell with its language, its count of cells and its code,
  // and lists its files on stderr.
  assert.equal(a.stdout, "python 1: x = 1");
  assert.equal(a.interpreterStarted, true);
  assert.equal(b.stdout, "python 2: x + 1");
  assert.equal(b.stderr, "in/a.csv\n");
  assert.equal(b.interpreterStarted, false);
  assert.equal(b.record.sequence, 3n);
  assert.equal(b.record.previousSha256, a.record.sha256);
  await assert.rejects(s.runCell({ language: "ruby" as never, code: "1" }), { notDispatched: "request" });
  assert.equal((await s.close()).calls, 3n);
});

// The wire limits themselves are the shared payload cases (agreement.test.ts); these are
// the session's own paths to the same checks. A floor this client does not know once ranked
// below the session's and was replaced by it without a word.
test("a session call is checked before it is sent, its floor included", { skip }, async () => {
  const s = await sessions.openSession({ minimumIsolation: "container" });
  const refused = { code: "invalid_argument", notDispatched: "request" };
  await assert.rejects(s.runJavaScript("1", { minimumIsolation: "strong" as never }), refused);
  await assert.rejects(s.runJavaScript("1", { traceId: "a/b" }), refused);
  await assert.rejects(s.runJavaScript(""), refused);
  await assert.rejects(s.runCell({ language: "python", code: "1", files: [{ path: "../x", content: "" }] }), refused);
  await assert.rejects(s.runProject({ files: [{ path: "a", content: "" }, { path: "a", content: "" }], steps: ["true"] }), refused);
  await assert.rejects(s.runProject({ files: [], steps: ["true"], artifacts: ["a", "a"] }), refused);
  // Nothing was sent: the next call is the session's first.
  assert.equal((await s.runJavaScript("1")).record.sequence, 1n);
  await s.close();
  await assert.rejects(sessions.openSession({ traceId: "x".repeat(65) }), refused);
  await assert.rejects(sessions.openSession({ minimumIsolation: "none" as never }), refused);
});

test("a language hint is sent and checked", { skip }, async () => {
  // The daemon parses the field (an unknown one would fail the open); the fake states
  // no languages, so only the client's check refuses.
  const s = await sessions.openSession({ languages: ["python", "javascript", "python"] });
  assert.equal((await s.runCell({ language: "python", code: "1" })).stdout, "python 1: 1");
  await s.close();
  await assert.rejects(sessions.openSession({ languages: ["cobol" as never] }), { code: "invalid_argument", notDispatched: "request" });
});

// An owner read from an optional field arrives as "" for a request without one; sent as
// no owner, it would escape the daemon's per-owner cap.
test("an empty owner is refused before anything is sent; an owner is sent as its digest", { skip }, async () => {
  const bodies: string[] = [];
  const c = new PlimsollClient({
    baseUrl: sessionsUrl!,
    fetch: (input, init) => {
      bodies.push(String(init?.body));
      return fetch(input, init);
    },
  });
  await assert.rejects(c.openSession({ owner: "" }), { code: "invalid_argument", notDispatched: "request" });
  await assert.rejects(c.openSession({ owner: 7 as never }), { code: "invalid_argument", notDispatched: "request" });
  assert.equal(bodies.length, 0, "nothing was sent");
  const s = await c.openSession({ owner: "alice" });
  await s.close();
  assert.match(JSON.parse(bodies[0]!).owner, /^[0-9a-f]{64}$/);
});

test("concurrent calls on one session are serialized and keep the chain", { skip }, async () => {
  const s = await sessions.openSession();
  const results = await Promise.all([1, 2, 3, 4].map((n) => s.runJavaScript(String(n))));
  assert.deepEqual(results.map((r) => r.record.sequence), [1n, 2n, 3n, 4n]);
  assert.equal((await s.close()).calls, 4n);
});

test("a call on an ended session is refused, marked not dispatched", { skip }, async () => {
  const s = await sessions.openSession();
  await s.runJavaScript("1");
  await fetch(`${sessionsUrl}/test/end-sessions`, { method: "POST" });
  await assert.rejects(s.runJavaScript("2"), (e: unknown) => {
    assert.ok(e instanceof PlimsollError);
    assert.ok(e.notDispatched, "an ended session ran nothing");
    assert.equal(e.sessionEnded?.reason, "expired");
    return true;
  });
  assert.equal(s.ended?.reason, "expired");
  await s.close();
});

// The daemon closes a session no request named by its first idle timeout (1 s on this
// one), as it does one whose open answer was lost; here, the client waited.
test("a session nobody claimed by its first idle timeout is an end", { skip }, async () => {
  assert.ok(quickIdleUrl, "run through `go test ./clients/typescript`");
  const s = await new PlimsollClient({ baseUrl: quickIdleUrl }).openSession();
  assert.equal((await fetch(`${quickIdleUrl}/test/wait-ended`, { method: "POST" })).status, 200);
  await assert.rejects(s.runJavaScript("1"), (e: unknown) => {
    assert.ok(e instanceof PlimsollError);
    assert.equal(e.notDispatched, "request");
    assert.equal(e.sessionEnded?.reason, "unclaimed");
    return true;
  });
  assert.equal(s.ended?.reason, "unclaimed");
  const summary = await s.close();
  assert.equal(summary.end, "unclaimed");
  assert.equal(summary.calls, 0n);
});

// A daemon one enum value newer than this client can end a session for a reason the
// client has no name for: that still says the session ended.
test("an unanswered call's record cut short inside a field it does not know is not believed", () => {
  // UnansweredCall.record (field 1) of a warm record (field 19, a varint) and then field 21, a fixed64 of which 4 bytes came.
  const record = [0x98, 0x01, 0x01, 0xa9, 0x01, 1, 2, 3, 4];
  const cut = (bytes: number[]) =>
    errorFromWire(500, { code: "internal", details: [{ type: "plimsoll.v1.UnansweredCall", value: Buffer.from([0x0a, bytes.length, ...bytes]).toString("base64") }] }, { bound: true });
  assert.deepEqual(cut([...record, 5, 6, 7, 8]).unanswered, { warm: true });
  assert.equal(cut(record).unanswered, undefined);
});

test("a session end this client has no name for is an end, never open", { skip }, async () => {
  assert.equal(sessionEndFromWire(undefined), "open");
  assert.equal(sessionEndFromWire(0), "open");
  assert.equal(sessionEndFromWire("SESSION_END_UNSPECIFIED"), "open");
  assert.equal(sessionEndFromWire("SESSION_END_REPLACED"), "replaced");
  assert.equal(sessionEndFromWire(8), "replaced");
  assert.equal(sessionEndFromWire(9), "not_found");
  assert.equal(sessionEndFromWire("SESSION_END_NOT_FOUND"), "not_found");
  assert.equal(sessionEndFromWire(10), "unclaimed");
  assert.equal(sessionEndFromWire("SESSION_END_UNCLAIMED"), "unclaimed");
  for (const v of [11, 99, -1, "SESSION_END_HOST_LOST", "SESSION_END_OPEN", "SESSION_END_UNKNOWN", "bogus"]) {
    assert.equal(sessionEndFromWire(v), "unknown", String(v));
  }
  // A SessionEnded detail says the session ended, whatever reason it names.
  const detail = (reason: number) => ({ type: "plimsoll.v1.SessionEnded", value: Buffer.from(reason ? [8, reason] : []).toString("base64") });
  assert.equal(errorFromWire(412, { code: "failed_precondition", details: [detail(0)] }, { bound: true }).sessionEnded?.reason, "unknown");
  assert.equal(errorFromWire(412, { code: "failed_precondition", details: [detail(42)] }, { bound: true }).sessionEnded?.reason, "unknown");
  assert.equal(errorFromWire(412, { code: "failed_precondition", details: [detail(2)] }, { bound: true }).sessionEnded?.reason, "expired");
  // A newer daemon's NotDispatched detail with a field this client does not know keeps
  // its mark, as in Go and Python: a varint, a string and a fixed-width field after the
  // reason (review B8, 2026-10-23).
  for (const extra of [[24, 7], [34, 1, 120], [41, 1, 2, 3, 4, 5, 6, 7, 8], [45, 1, 2, 3, 4]]) {
    const nd = { type: "plimsoll.v1.NotDispatched", value: Buffer.from([8, 6, ...extra]).toString("base64") };
    assert.equal(errorFromWire(429, { code: "resource_exhausted", details: [nd] }, { bound: true }).notDispatched, "capacity", String(extra));
  }

  const c = tampering(sessionsUrl!, (b) => {
    if (b.run) b.ended = "SESSION_END_HOST_LOST";
  });
  const s = await c.openSession();
  await s.runJavaScript("1");
  assert.equal(s.ended?.reason, "unknown", "the answer said the session ended");
});

// Every daemon opens a session at generation 1. An answer that states none is refused
// as data loss, and the session it names is closed first, with generation 1: it exists
// on the daemon either way, and nothing else holds its ID.
test("an open answer without a generation is refused and the session closed", { skip }, async () => {
  const closes: { generation?: string; ok: boolean; ended?: string }[] = [];
  const c = new PlimsollClient({
    baseUrl: sessionsUrl!,
    fetch: async (input, init) => {
      const res = await fetch(input, init);
      if (!res.ok) return res;
      const body = await res.json();
      if (String(input).endsWith("/OpenSession")) delete body.generation;
      if (String(input).endsWith("/CloseSession")) closes.push({ generation: JSON.parse(String(init?.body)).generation, ok: res.ok, ended: body.ended });
      return rewritten(res, body);
    },
  });
  await assert.rejects(c.openSession(), (e: unknown) => e instanceof PlimsollError && e.code === "data_loss" && /generation/.test(e.message));
  assert.deepEqual(closes, [{ generation: "1", ok: true, ended: "SESSION_END_CLOSED" }]);
});

test("a session call whose record skips a call is data loss", { skip }, async () => {
  const c = tampering(sessionsUrl!, (b) => {
    if (b.run?.record) b.run.record.sequence = "5";
  });
  const s = await c.openSession();
  await assert.rejects(s.runJavaScript("1"), { code: "data_loss" });
});

test("a wasm daemon has no sessions", { skip }, async () => {
  await assert.rejects(wasm.openSession(), (e: unknown) => {
    assert.ok(e instanceof PlimsollError);
    assert.equal(e.code, "unimplemented");
    assert.equal(e.notDispatched, "unsupported");
    return true;
  });
});

// A session call whose answer is lost after the daemon ran it leaves the client's
// chain behind the daemon's. The session refuses every later call itself, marked
// not dispatched, instead of sending calls that would run and then fail the check.
test("a session sends nothing after a call that ended without an answer", { skip }, async () => {
  let runs = 0;
  let drop = false;
  const lossy = new PlimsollClient({
    baseUrl: sessionsUrl!,
    fetch: async (input, init) => {
      const res = await fetch(input, init);
      if (String(input).endsWith("/SessionRun")) {
        runs++;
        if (drop) throw new TypeError("the connection dropped after the daemon answered");
      }
      return res;
    },
  });
  const s = await lossy.openSession();
  await s.runCell({ language: "python", code: "x = 1" });
  drop = true;
  await assert.rejects(s.runCell({ language: "python", code: "x" }), (e: unknown) => e instanceof PlimsollError && e.notDispatched === undefined);
  drop = false;
  await assert.rejects(s.runCell({ language: "python", code: "x" }), (e: unknown) => {
    assert.ok(e instanceof PlimsollError);
    assert.equal(e.code, "failed_precondition");
    assert.equal(e.notDispatched, "request");
    return true;
  });
  assert.equal(runs, 2, "the refused call reached the daemon");
  await s.close().catch(() => undefined); // its count is ahead of this client's
});

// A session call that may have run but ended in an error comes with its record: the
// session keeps it in its chain and goes on, and the close's count agrees.
test("an unanswered session call is in the chain and the session goes on", { skip: process.env.PLIMSOLL_BREAKING_URL ? false : "run through `go test ./clients/typescript`" }, async () => {
  const c = new PlimsollClient({ baseUrl: process.env.PLIMSOLL_BREAKING_URL! });
  const s = await c.openSession();
  await s.runJavaScript("1");
  await assert.rejects(s.runJavaScript("2"), (e: unknown) => {
    assert.ok(e instanceof PlimsollError);
    assert.equal(e.notDispatched, undefined, "a call that may have run is never marked not dispatched");
    assert.equal(e.unanswered?.version, RECORD_VERSION);
    return true;
  });
  const r = await s.runJavaScript("3");
  assert.equal(r.record.sequence, 3n);
  const sum = await s.close();
  assert.equal(sum.calls, 3n);
});

// Every holder of a session can close it; the daemon forgets it at the first close and
// answers a second NotFound, which would read as a failed close.
test("a session closes once, however many holders close it", { skip }, async () => {
  const procedures: string[] = [];
  const c = new PlimsollClient({
    baseUrl: sessionsUrl!,
    fetch: (input, init) => {
      procedures.push(String(input).split("/").pop()!);
      return fetch(input, init);
    },
  });
  const s = await c.openSession();
  await s.runJavaScript("1");
  const [a, b] = await Promise.all([s.close(), s.close()]);
  assert.equal(a, b, "the second close is the first one's answer");
  assert.equal(a.calls, 1n);
  assert.equal(await s.close(), a, "and so is a later one");
  assert.equal(procedures.filter((p) => p === "CloseSession").length, 1);
  // A close refused before it was sent closed nothing, so a later close tries again.
  const t = await c.openSession();
  const aborted = new AbortController();
  aborted.abort();
  await assert.rejects(t.close(aborted.signal), { code: "canceled", notDispatched: "request" });
  assert.equal((await t.close()).calls, 0n);
  assert.equal(procedures.filter((p) => p === "CloseSession").length, 2);
});

// Finding hunt-quality-90: a close that got no answer is sent again, as docs/sessions.md
// allows, so the session is closed and its count collected; a close the
// daemon answered with its count is never sent again, even when that count is not the
// one this client saw (the same rule as the Go and Python clients).
test("a close with no answer is sent again, an answered one never", { skip }, async () => {
  let closes = 0;
  let lose = true;
  const lossy = new PlimsollClient({
    baseUrl: sessionsUrl!,
    fetch: async (input, init) => {
      if (String(input).endsWith("/CloseSession")) {
        closes++;
        if (lose) {
          lose = false;
          throw new TypeError("the connection dropped before the daemon read the close");
        }
      }
      return fetch(input, init);
    },
  });
  const s = await lossy.openSession();
  await s.runJavaScript("1");
  await assert.rejects(s.close(), (e: unknown) => e instanceof PlimsollError && e.notDispatched === undefined);
  const sum = await s.close();
  assert.equal(sum.calls, 1n, "the close sent again collected the daemon's count");
  assert.equal(closes, 2);
  assert.equal(await s.close(), sum, "and a later close is that answer");
  assert.equal(closes, 2);

  let counted = 0;
  const miscounting = new PlimsollClient({
    baseUrl: sessionsUrl!,
    fetch: async (input, init) => {
      const res = await fetch(input, init);
      if (!String(input).endsWith("/CloseSession") || !res.ok) return res;
      counted++;
      const body = await res.json();
      body.calls = "7";
      return rewritten(res, body);
    },
  });
  const t = await miscounting.openSession();
  const isDataLoss = (e: unknown) => e instanceof PlimsollError && e.code === "data_loss" && /counts 7 calls/.test(e.message);
  await assert.rejects(t.close(), isDataLoss);
  await assert.rejects(t.close(), isDataLoss, "a second close is the first one's answer");
  assert.equal(counted, 1, "the answered close was not sent again");
});

// An unanswered call's record must meet the session's floor, which every call carries,
// and repeat what the session stated at open; otherwise it is data loss and the session
// sends nothing more (v0.15.0 review, M5.3 and L24).
test("an unanswered record must state the session's evidence", { skip: !process.env.PLIMSOLL_LIAR_URL && "run through `go test ./clients/typescript`" }, async () => {
  const c = new PlimsollClient({ baseUrl: process.env.PLIMSOLL_LIAR_URL! });
  const s = await c.openSession({ minimumIsolation: "container" });
  await assert.rejects(s.runJavaScript("weaker"), (e: unknown) => e instanceof PlimsollError && e.code === "data_loss" && /below the call's minimum container/.test(e.message));
  await assert.rejects(s.runJavaScript("next"), (e: unknown) => e instanceof PlimsollError && e.notDispatched === "request");
  const other = await c.openSession();
  await assert.rejects(other.runJavaScript("other-provider"), (e: unknown) => e instanceof PlimsollError && e.code === "data_loss" && /the session opened as liar/.test(e.message));
});

// A session call aborted while it waits its turn was never sent: a refusal, and the
// session stays usable (v0.15.0 review, L21). A floor outside the four tiers meets
// nothing (L24).
test("a queued call aborted before it is sent leaves the session usable", { skip }, async () => {
  const s = await sessions.openSession();
  const ac = new AbortController();
  const a = s.runJavaScript("1");
  const b = s.runJavaScript("2", { signal: ac.signal });
  ac.abort();
  await a;
  await assert.rejects(b, (e: unknown) => e instanceof PlimsollError && e.notDispatched === "request");
  assert.equal(s.stopped, undefined);
  await s.runJavaScript("3");
  await s.close();
  assert.equal(meets("vm", "bogus" as never), false);
});

// A signal the runtime's AbortSignal.any does not take (another package's, a mock, an
// object with only the prototype) is refused with a call's other arguments: nothing is
// sent, so a session is not stopped and loses no call (hunt-quality-542).
test("a signal that is not this runtime's AbortSignal is refused before anything is sent", { skip }, async () => {
  let sent = 0;
  const c = new PlimsollClient({
    baseUrl: sessionsUrl!,
    fetch: (input, init) => {
      sent++;
      return fetch(input, init);
    },
  });
  const refused = (e: unknown) => e instanceof PlimsollError && e.code === "invalid_argument" && e.notDispatched === "request" && /signal/.test(e.message);
  const mock = { aborted: false, addEventListener() {}, removeEventListener() {} } as unknown as AbortSignal;
  const shaped = Object.create(AbortSignal.prototype) as AbortSignal;
  // Each half of the client's check is alone in refusing one of these two, on every Node
  // (hunt-quality-548): a signal whose prototype was replaced passes the getter, and the
  // prototype with an aborted property of its own passes instanceof and AbortSignal.any.
  const reshaped = Object.setPrototypeOf(new AbortController().signal, EventTarget.prototype) as AbortSignal;
  const dressed = Object.create(AbortSignal.prototype, { aborted: { value: false } }) as AbortSignal;
  const s = await c.openSession();
  const opened = sent;
  for (const signal of [mock, shaped, reshaped, dressed]) {
    await assert.rejects(c.describe(signal), refused);
    await assert.rejects(s.runJavaScript("1", { signal }), refused);
    await assert.rejects(s.close(signal), refused);
  }
  assert.equal(sent, opened);
  assert.equal(s.stopped, undefined);
  assert.equal(s.lostRequestSha256, "");
  // undefined and null both mean no signal (hunt-quality-562), as for the runtime's fetch.
  for (const none of [undefined, null]) assert.ok(await c.describe(none as unknown as AbortSignal));
  assert.equal((await s.runJavaScript("1")).record.sequence, 1n);
  assert.equal((await s.close()).calls, 1n);
});

// false, 0, "" and NaN are wrong kinds too, not "no signal" (hunt-quality-547). The daemon
// would answer each call with a rate refusal that states a wait of 0.2 s: the wait once
// called a method on such a value, and its timer then ended the caller's process. So this
// runs in a process of its own, which must still be alive 2 s after the stated wait.
test("a falsy signal that is not undefined or null is refused, and the process lives on", { skip }, () => {
  const child = `
    const { PlimsollClient, PlimsollError } = await import(${JSON.stringify(new URL("../src/index.ts", import.meta.url).href)});
    const retry = Buffer.from([0x0a, 0x05, 0x10, 0x80, 0x84, 0xaf, 0x5f]).toString("base64").replace(/=+$/, "");
    const rate = JSON.stringify({ code: "resource_exhausted", message: "rate limit", details: [{ type: "plimsoll.v1.NotDispatched", value: "CAYYBg" }, { type: "google.rpc.RetryInfo", value: retry }] });
    let limited = false, sent = 0;
    const c = new PlimsollClient({ baseUrl: process.env.PLIMSOLL_SESSIONS_URL, fetch: (input, init) => {
      if (!limited) return fetch(input, init);
      sent++;
      return new Response(rate, { status: 429, headers: { "Content-Type": "application/json", "Plimsoll-Request-Id": init.headers["Plimsoll-Request-Id"] } });
    } });
    const s = await c.openSession();
    limited = true;
    const refusals = [];
    for (const signal of [false, 0, "", NaN]) for (const call of [() => c.describe(signal), () => s.runJavaScript("1", { signal }), () => s.close(signal)]) {
      const e = await call().catch((e) => e);
      refusals.push(e instanceof PlimsollError ? e.code + "/" + e.notDispatched : "raw " + e);
    }
    const state = { refusals: [...new Set(refusals)], count: refusals.length, sent, stopped: s.stopped ?? null, lost: s.lostRequestSha256 };
    limited = false;
    state.next = String((await s.runJavaScript("1")).record.sequence);
    state.calls = String((await s.close()).calls);
    console.log(JSON.stringify(state));
    setTimeout(() => console.log("alive"), 2200);
  `;
  const r = spawnSync(process.execPath, ["--input-type=module", "-e", child], { encoding: "utf8", timeout: 30_000 });
  assert.equal(r.status, 0, r.stderr);
  const [state, alive] = r.stdout.trim().split("\n");
  assert.deepEqual(JSON.parse(state!), { refusals: ["invalid_argument/request"], count: 12, sent: 0, stopped: null, lost: "", next: "1", calls: "1" });
  assert.equal(alive, "alive");
});

// A close answered for another session names the fingerprints: the counts and heads can
// be equal (hunt-quality-543). One that differs in its count alone names the counts.
test("a close answer says which of its fields differs", { skip }, async () => {
  const closing = (answer: (body: any) => unknown) =>
    new PlimsollClient({
      baseUrl: sessionsUrl!,
      fetch: async (input, init) => {
        const res = await fetch(input, init);
        return res.ok && String(input).endsWith("/CloseSession") ? rewritten(res, answer(await res.json())) : res;
      },
    }).openSession();
  const dataLoss = (text: string) => (e: unknown) => e instanceof PlimsollError && e.code === "data_loss" && e.message.includes(text);
  const other = await closing(() => ({}));
  await assert.rejects(
    other.close(),
    dataLoss(`the close names session "", this session is "${other.fingerprint}"; the daemon counts 0 calls ending "", this client saw 0 ending ""`),
  );
  const counted = await closing((body) => ({ ...body, calls: "1" }));
  await assert.rejects(counted.close(), dataLoss(`plimsoll: the daemon counts 1 calls ending "", this client saw 0 ending ""`));
});

// JSON can carry a lone surrogate as an escape, but no protobuf string can hold one, so
// the daemon would refuse the request after it arrived, with no not-dispatched mark. The
// client refuses it before anything is sent, marked, on every path.
const refusedAsText = (e: unknown) => e instanceof PlimsollError && e.code === "invalid_argument" && e.notDispatched === "request";

test("text that is not well-formed is refused before anything is sent", async () => {
  const lone = String.fromCharCode(0xd800);
  let sent = 0;
  const c = new PlimsollClient({
    baseUrl: "http://127.0.0.1:9",
    fetch: async () => {
      sent++;
      return new Response("{}", { status: 500 });
    },
  });
  await assert.rejects(c.runJavaScript("x" + lone), refusedAsText);
  await assert.rejects(c.runProject({ files: [{ path: "a.js", content: lone }], steps: ["node a.js"] }), refusedAsText);
  await assert.rejects(c.runProject({ files: [], steps: [lone] }), refusedAsText);
  await assert.rejects(c.runJavaScript("1", { traceId: lone }), refusedAsText);
  assert.equal(sent, 0);
});

// A setting with nothing after its equals sign gives an empty text. Read as no floor, the run
// would go out with none and nothing would say so (hunt-quality-1035).
test("an empty isolation setting is refused before anything is sent", async () => {
  let sent = 0;
  const c = new PlimsollClient({
    baseUrl: "http://127.0.0.1:9",
    fetch: async () => {
      sent++;
      return new Response("{}", { status: 500 });
    },
  });
  await assert.rejects(c.runJavaScript("1", { minimumIsolation: "" as never }), refusedAsText);
  assert.equal(sent, 0);
});

test("a session refuses text that is not well-formed and goes on", { skip }, async () => {
  const lone = String.fromCharCode(0xdfff);
  const s = await sessions.openSession();
  await assert.rejects(s.runJavaScript(lone), refusedAsText);
  await assert.rejects(s.runCell({ language: "python", code: "1", files: [{ path: lone, content: "" }] }), refusedAsText);
  assert.equal(s.stopped, undefined);
  await s.runJavaScript("1");
  assert.equal(s.chain.calls, 1n);
  await s.close();
});

// The scopes a session's open states: names or numbers, each once, in the enum's order; a
// value this client does not know is left out, and a statement that is not a list states none.
test("a session's stated file scopes", () => {
  assert.deepEqual(statedScopes(undefined), []);
  assert.deepEqual(statedScopes(["FILES_SCOPE_SANDBOX"]), ["sandbox"]);
  assert.deepEqual(statedScopes(["FILES_SCOPE_SANDBOX", "FILES_SCOPE_WORK", 2]), ["work", "sandbox"]);
  assert.deepEqual(statedScopes(["FILES_SCOPE_UNSPECIFIED", "FILES_SCOPE_LATER", 7, 0]), []);
  assert.deepEqual(statedScopes("FILES_SCOPE_WORK"), []);
});
