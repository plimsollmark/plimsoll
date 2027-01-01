// A plimsolld client for TypeScript: Connect's JSON protocol over fetch, no
// protobuf runtime and no dependencies. It keeps the official Go client's
// promises (package client): it states the protocol number on every request,
// checks every run record against what it sent and received, checks the
// isolation evidence against the caller's floor, and tracks a session's chain of
// records so a call it did not make is caught.

import { isUtf8 } from "node:buffer";
import { createHash, createHmac, randomBytes } from "node:crypto";
import { BlockList, isIP } from "node:net";

import {
  checkLostAnswer,
  checkRecord,
  checkUnanswered,
  decodeAdvice,
  decodeEvidence,
  decodeOutput,
  decodeProject,
  filesOp,
  recordDigest,
  recordFromWire,
  requestDigest,
  sessionFingerprint,
  softwareRuleAllows,
  softwareRuleId,
  statesOnlyProblem,
  type DigestPayload,
  type RunRecord,
} from "./record.ts";
import {
  LANGUAGES,
  MAX_RESPONSE_BYTES,
  MAX_SOFTWARE_IDENTITIES,
  MAX_SOFTWARE_IDENTITY_BYTES,
  NOT_DISPATCHED_HEADER,
  OUTCOME_NAMES,
  CHECKPOINT_VERSION,
  PROTOCOL,
  RECORD_VERSION,
  RECOVERING_TEXT,
  REQUEST_ID_HEADER,
  SOFTWARE_IDENTITY_PATTERN,
  TIERS,
} from "./tables.gen.ts";
import { checkpointProblem, validDaemonName, type SessionCheckpoint } from "./checkpoint.ts";
import { code as validCode, files as validFiles, floor as validFloor, project as validProject, traceId as validTraceId } from "./validate.ts";
import { filesOutcome, filesPayload, statedScopes, type FilesOperation, type FilesOutcome, type FilesPath, type FilesScope } from "./files.ts";
import {
  errorFromWire,
  HeadMismatchError,
  PlimsollError,
  RecoveringError,
  sessionEndFromWire,
  StaleOwnerError,
  unboundSuccess,
  type SessionEnd,
} from "./errors.ts";
import type {
  WireAdvice,
  WireAttachSessionRequest,
  WireAttachSessionResponse,
  WireCellRun,
  WireCloseSessionRequest,
  WireCloseSessionResponse,
  WireDescribeResponse,
  WireEnvelope,
  WireError,
  WireFilesRun,
  WireOpenSessionRequest,
  WireOpenSessionResponse,
  WirePayloadEnvironment,
  WireRunResponse,
  WireSessionRunRequest,
  WireSessionRunResponse,
  WireSoftwareRule,
} from "./wire.ts";
import { INT64, repeatedKey, trailing, UINT32, UINT64, wholeInt } from "./wire.ts";

// PROTOCOL, the wire protocol number this client speaks, and MAX_RESPONSE_BYTES, above the
// largest legitimate project response so a misbehaving daemon cannot make the client buffer
// without bound, are generated from the Go protocol and client packages (tables.gen.ts).
export { PROTOCOL };

const SERVICE = "plimsoll.v1.SandboxService";

const SOFTWARE_IDENTITY_FORM = new RegExp(SOFTWARE_IDENTITY_PATTERN);

/** How strong the boundary is, weakest first. */
export type Isolation = (typeof TIERS)[number];

/**
 * Whether a tier the daemon reported is at least `floor`, as the Go client's
 * IsolationClass.Meets and the Python client's meets. A tier or floor this client does
 * not know (including an empty one) meets nothing; every known tier meets "none". A
 * request cannot state "none" as its floor (minimumIsolation), which is a separate rule.
 */
export function meets(actual: string, floor: Isolation): boolean {
  const a = (TIERS as readonly string[]).indexOf(actual);
  const f = (TIERS as readonly string[]).indexOf(floor);
  return a >= 0 && f >= 0 && a >= f;
}

/** A caller's rule for the selected software: one exact identity, or 1 to 32 approved ones. */
export type SoftwareRule = { mode: "exact" | "approved"; identities: string[] };

export type ClientOptions = {
  /** The daemon's absolute http(s) URL. Cleartext to a non-loopback host needs insecureHttp. */
  baseUrl: string;
  /**
   * Bearer token with the code:run scope: visible ASCII, no space or line break, or the
   * constructor refuses it without repeating it. Omit for an open development daemon.
   */
  token?: string;
  /** Explicitly permits cleartext HTTP to a non-loopback host. Development only. */
  insecureHttp?: boolean;
  /** Named server-side grant profile for snippets (PLIMSOLL_GRANTS_FILE). Empty = no network. */
  javascriptGrantProfile?: string;
  /** Named server-side grant profile for projects. */
  projectGrantProfile?: string;
  /**
   * A fetch implementation; defaults to the global one. It must not retry a request: a
   * retried call can run twice. A failure through a fetch given here is never marked
   * not dispatched, since its error describes only the last attempt it made, and an
   * earlier one may have delivered the code. It must honor init.signal: until the answer's
   * headers arrive, requestTimeoutMs and a call's signal act only through it. It must also
   * fail the read of a chunked body that ends before its last chunk, as Node's own fetch
   * does from Node 22.23.0, 24.17.0 and 26.2.0 (undici 6.26.0, 7.26.0 and 8.3.0): an answer
   * cut short is believed in nothing, and fetch shows this client no chunked framing. A
   * stated Content-Length the client checks itself, on an answer with no content coding: a
   * refusal, since a daemon's success answers arrive compressed. An answer that states
   * neither a length nor chunks is read as whole.
   * On an earlier Node, whose own fetch reads such a body as whole, the client refuses to
   * be built without this option; the undici package's fetch, 6.26.0, 7.26.0, 8.3.0 or
   * later, does.
   */
  fetch?: typeof fetch;
  /**
   * The application's own name for this daemon, never a URL: 1 to 64 of [A-Za-z0-9._-]. A
   * session's checkpoint states it, and attachSession takes only a checkpoint that names
   * it, so a checkpoint read from the application's store can only reach a daemon the
   * application configured. Without it, sessions cannot be checkpointed or attached.
   */
  daemonName?: string;
  /**
   * Bounds each HTTP exchange, sending and reading the answer, in milliseconds.
   * Default 7 minutes, as the Go, Python and Rust clients: the daemon's five-minute
   * ceiling on a run, plus 30 s to start a provider's sandbox and 38 s to read its
   * artifacts and delete it (6 min 8 s), with margin. A run's timeoutMs bounds what
   * the daemon executes, not a stalled connection; a call cut off here may have run. The two are not compared:
   * where the daemon allows longer runs, raise this too.
   */
  requestTimeoutMs?: number;
  /**
   * How many more times a refusal marked not dispatched, reason capacity, that states a
   * wait (a daemon's rate states the time until the caller's next token, as a
   * google.rpc.RetryInfo detail) is sent again after waiting it out, as a new request with
   * a fresh ID. Each wait is the stated one plus up to a fifth more at random; a wait that
   * would pass rateLimitMaxWaitMs is not begun, and the refusal is thrown with its
   * retryAfterMs. Default 2 (three sends in all, as the Anthropic and OpenAI SDKs' default
   * of two retries); 0 turns it off. Nothing else is sent again: an error without the mark
   * may have run. Go: client.WithRateLimitRetries.
   */
  rateLimitRetries?: number;
  /** The most milliseconds spent waiting on rate refusals in one call. Default 30 s. */
  rateLimitMaxWaitMs?: number;
};

const DEFAULT_REQUEST_TIMEOUT_MS = 7 * 60_000;

/** The Content-Type values connect-go v1.20.0 reads an error answer's body under, exactly. */
const JSON_ERROR_TYPES: readonly string[] = ["application/json", "application/json; charset=utf-8"];

/** The default of ClientOptions.rateLimitRetries (Go: client.DefaultRateLimitRetries). */
export const DEFAULT_RATE_LIMIT_RETRIES = 2;
/** The default of ClientOptions.rateLimitMaxWaitMs (Go: client.DefaultRateLimitMaxWait). */
export const DEFAULT_RATE_LIMIT_MAX_WAIT_MS = 30_000;

/**
 * @internal The one check of a caller's signal, made before anything is sent and before
 * any timer or listener is set: undefined and null mean no signal, and a value the
 * runtime's own kind test refuses is refused, marked not dispatched (false, 0, "" and NaN
 * too, as the runtime's own fetch refuses them). Both halves of the test are needed on
 * every Node: an object given the prototype passes instanceof, and the prototype's own
 * getter takes a signal whose prototype was replaced. The limit: the check is that kind
 * test, no more. A signal of this runtime that was altered (frozen, its own aborted or
 * its event methods replaced) and a Proxy that answers for the prototype pass it and are
 * not checked, and nothing is promised of a call given one: it may end in a raw or unmarked
 * error, the rate wait's timer may throw where no caller can catch it and end the process,
 * or the value may be sent and never followed.
 */
export function callerSignal(signal: unknown, what: string): AbortSignal | undefined {
  if (signal === undefined || signal === null) return undefined;
  try {
    if (!(signal instanceof AbortSignal)) throw new TypeError("not an instance of AbortSignal");
    Reflect.get(AbortSignal.prototype, "aborted", signal);
  } catch (e) {
    throw new PlimsollError("invalid_argument", `plimsoll: the signal given to ${what} is not an AbortSignal of this runtime`, { notDispatched: "request", cause: e });
  }
  return signal;
}

/**
 * @internal The rate retries' wait: resolves true after ms, false at once when signal
 * aborts first. A test replaces it.
 */
export const rateWait = {
  wait(ms: number, signal?: AbortSignal): Promise<boolean> {
    return new Promise((resolve) => {
      if (signal?.aborted) return resolve(false);
      const onAbort = (): void => {
        clearTimeout(timer);
        resolve(false);
      };
      const timer = setTimeout(() => {
        signal?.removeEventListener("abort", onAbort);
        resolve(true);
      }, ms);
      signal?.addEventListener("abort", onAbort, { once: true });
    });
  },
};

/**
 * @internal The milliseconds the close of a session refused at its open may take (Go:
 * rejectedCloseBudget), within the request timeout; a test shortens it.
 */
export const rejectedClose = { budgetMs: 10_000 };

// closeRejected closes a session refused at its open, which exists on the daemon either way
// and whose ID nothing else holds, within rejectedClose.budgetMs and not the whole request
// timeout: the caller is waiting for the refusal, and the daemon ends a session it never
// hears from again at its lifetime (finding hunt-quality-96, point c). Its error is not the
// one to report.
async function closeRejected(s: Session): Promise<void> {
  await s.close(AbortSignal.timeout(rejectedClose.budgetMs)).catch(() => undefined);
}

export type RunOptions = {
  /** Whole-run budget; defaulted and clamped by the daemon. */
  timeoutMs?: number;
  /** The weakest tier this run accepts, checked before dispatch and again on the answer. */
  minimumIsolation?: Exclude<Isolation, "none">;
  software?: SoftwareRule;
  /** An opaque correlation id for the daemon's audit line: [A-Za-z0-9._:-]{1,64}, else refused before anything is sent. */
  traceId?: string;
  signal?: AbortSignal;
};

/**
 * A run of a snippet or a project, with the grant profile it selects for this call alone:
 * it replaces the client's javascriptGrantProfile or projectGrantProfile, and "" selects
 * none. A cell carries no grant, so runCell takes RunOptions.
 */
export type GrantRunOptions = RunOptions & { grantProfile?: string };

/** Evidence every answered run carries: configuration and provider evidence, never attestation. */
export type Evidence = {
  sandbox: string;
  isolation: string;
  /**
   * The sentence the provider's vendor or design requires beside `isolation`, as the daemon
   * states it (WSL containers: Microsoft's statement that WSL is not a security sandbox for
   * running untrusted code; docker under gVisor: whether that release has a known hole), or "" when it states none. Show
   * it wherever you show the tier. The record repeats it, signed.
   */
  isolationQualification: string;
  softwareIdentity: string;
  environment: string;
  /** The sandbox instance that ran it, as a typed reference (`k8s-pod-uid:` and a pod's UID), or "" when the provider names none. */
  instance: string;
  durationMs: number;
  /** The checked run record. */
  record: RunRecord;
};

export type AdviceFinding = {
  pattern: string;
  severity: string;
  remedy: string;
  method: string;
  route: string;
  detail: string;
  suggestedMethod: string;
  suggestedRoute: string;
  extraCalls: number;
  addedLatencyMs: number;
  bytesMoved: number;
};

export type JavaScriptResult = Evidence & {
  /** Guest output decoded as UTF-8 (invalid sequences replaced); the raw bytes are beside it. */
  stdout: string;
  stderr: string;
  stdoutBytes: Uint8Array;
  stderrBytes: Uint8Array;
  /** A non-zero exit code is a normal result: the guest's code failed. */
  exitCode: number;
  timedOut: boolean;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  advice: AdviceFinding[];
};

export type ProjectRequest = {
  files: { path: string; content: string }[];
  /** Shell commands run in order; the run stops at the first that fails. */
  steps: string[];
  /** Relative paths to capture and return. */
  artifacts?: string[];
};

export type ProjectOutcome = (typeof OUTCOME_NAMES)[number];

export type StepResult = {
  command: string;
  stdout: string;
  stderr: string;
  exitCode: number;
  timedOut: boolean;
  durationMs: number;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
};

export type ProjectResult = Evidence & {
  outcome: ProjectOutcome;
  detail: string;
  steps: StepResult[];
  artifacts: { path: string; content: Uint8Array }[];
  artifactsTruncated: boolean;
  advice: AdviceFinding[];
};

/**
 * A file call's result (Session.runFiles): its outcome, error and answer
 * (docs/session-files.md), with the evidence every answered call carries. Paths and
 * contents are bytes.
 */
export type FilesResult = Evidence & FilesOutcome;

/** An interpreter language: a cell's, and one an environment states. */
export type Language = (typeof LANGUAGES)[number];

/**
 * Where one payload kind runs. languages are the interpreters the daemon's startup
 * checks proved: what a project's steps can invoke, and in a session what a cell may use.
 */
export type PayloadEnvironment = { identity: string; softwareIdentity: string; maxTimeoutMs: number; languages: Language[] };

/** A cell: code for the session's interpreter, with files written into the work directory first. */
export type CellRequest = { language: Language; code: string; files?: { path: string; content: string }[] };

export type CellResult = Evidence & {
  stdout: string;
  stderr: string;
  stdoutBytes: Uint8Array;
  stderrBytes: Uint8Array;
  /** 0: the code ran; 1: it raised (the error is on stderr); 124: the deadline ended it. */
  exitCode: number;
  timedOut: boolean;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  /** This call started a fresh interpreter: nothing an earlier cell defined exists. */
  interpreterStarted: boolean;
  /** The interpreter ended during this call; the next cell starts a fresh one. */
  interpreterEnded: boolean;
  /**
   * A waiting pool member ran the cell: a sandbox made before the call that had run only
   * plimsoll's own programs, handed to this call alone and deleted after it (runCell with
   * preferWarm). False for a session's cell and for one run in a sandbox made for it. The
   * record states it.
   */
  warm: boolean;
};

export type Info = {
  sandbox: string;
  isolation: string;
  protocol: number;
  supportsProject: boolean;
  supportsModule: boolean;
  supportsJavaScriptGrants: boolean;
  supportsProjectGrants: boolean;
  supportsSessions: boolean;
  sessionLifetimeMs: number;
  sessionIdleTimeoutMs: number;
  /** Where a session's calls run (on docker the project image), stated with supportsSessions. */
  sessionEnvironment: PayloadEnvironment;
  /**
   * The daemon's caps on this caller's sessions and on one owner's of them
   * (openSession's owner), 0 when there is none. An app that relies on the per-owner
   * cap across its processes checks maxSessionsPerOwner.
   */
  maxSessionsPerCaller: number;
  maxSessionsPerOwner: number;
  /**
   * How many sandboxes the daemon keeps ready for sessions, 0 when it keeps none: with
   * one, a cell run with runCell's preferWarm, or a session opened with warmOnly, can
   * answer without a sandbox being made for it. Stated with supportsSessions.
   */
  sessionPool: number;
  /**
   * The sentence the provider states beside its tier, "" when it has none (the WSL
   * containers provider's per-run mode states Microsoft's). Show it wherever the tier is
   * shown; informational, and a daemon that states none is a normal answer.
   */
  isolationQualification: string;
  environments: { javascript: PayloadEnvironment; project: PayloadEnvironment; module: PayloadEnvironment; policy: string };
  resources: { memoryMb: number; cpus: number; pids: number; diskMb: number };
};

export type SessionOptions = {
  minimumIsolation?: Exclude<Isolation, "none">;
  software?: SoftwareRule;
  /** Shorter than the daemon's own, or omitted for the daemon's. */
  lifetimeMs?: number;
  idleTimeoutMs?: number;
  traceId?: string;
  /**
   * The languages the session's cells will use: a hint, so a daemon with a warm pool
   * hands over a sandbox with those interpreters already running. A cell in any
   * language the daemon states still runs.
   */
  languages?: Language[];
  /**
   * The end user the session is for (an account ID, an email), so a daemon with a
   * per-owner cap (SANDBOX_MAX_SESSIONS_PER_OWNER) keeps each user to it across every
   * process of the app: at the cap it closes that user's least recently used session
   * with no call in progress. It never leaves this process: the daemon gets a digest
   * keyed by this client's token (ownerDigest). Omit it for none; an empty string is
   * refused before anything is sent.
   */
  owner?: string;
  /**
   * A waiting pool member or nothing: on a daemon with none to hand over the open is
   * refused, not dispatched, reason capacity, and no sandbox is made, so the caller can
   * run fresh instead. It never closes another session of the owner to make room. A
   * daemon that predates the field would have ignored it and made a sandbox, so it came
   * with protocol 5, which such a daemon refuses before reading the open. A cell for one
   * call needs no session of its own: runCell with preferWarm.
   */
  warmOnly?: boolean;
  /**
   * Ask the daemon to keep no call's answer. By default it keeps the last answered call's
   * answer in memory, until the next call starts or the session suspends or ends, so that
   * a worker taking the session over across that call's lost answer gets it back
   * (session.lostCall.answer). Set it when the application promises its users that the
   * daemon retains no output; it holds for the whole session.
   */
  keepNoAnswer?: boolean;
  /**
   * Ask for the repeat hint: when the session makes the same call with the same result
   * several times in a row, the answer says so (session.lastRepeatHint). Advice only, and
   * off unless the operator enabled it on the daemon (SANDBOX_SESSION_REPEAT_HINT), which
   * ignores the ask otherwise: session.repeatHintAfter is 0 then.
   */
  repeatHint?: boolean;
  signal?: AbortSignal;
};

/**
 * The session made the same call, with the same result, `count` times in a row; `after` is
 * the threshold the session was opened with. Advice, and no claim that the caller is stuck:
 * a poll may repeat legitimately. Digests and counts only.
 */
export type RepeatHint = { count: number; after: number; requestSha256: string; resultSha256: string };

/**
 * A call that was sent once and whose answer never reached the worker that sent it, as a
 * session taken over across it knows it (session.lostCall; Go: client.LostCall).
 */
export type LostCall = {
  /** The lost call's request digest. */
  requestSha256: string;
  /**
   * The lost call's record, as the attach returned it and this client checked it, or
   * undefined on a session attached from a checkpoint saved while recovering, which carries
   * the request digest alone. It says whether the daemon answered the call: a result digest
   * when it answered, which does not show that the call ran to its end (a step stopped at
   * its time limit and a setup that failed are answers too), or an unanswered code when it
   * ended without an answer, so that it may have done none, part or all of its work.
   */
  record?: RunRecord;
  /**
   * The lost call's answer when the daemon kept it and the attach returned it, checked
   * against record (the same record, its result digest recomputed), or undefined: the call
   * ended unanswered, the answer was above the daemon's cap, the session was opened with
   * keepNoAnswer, or the daemon dropped it (a call started, or the session suspended,
   * after the lost one).
   */
  answer?: LostAnswer;
};

/** A lost call's answer, by the kind of call it was: the result that call would have returned. */
export type LostAnswer =
  | { kind: "javascript"; result: JavaScriptResult }
  | { kind: "project"; result: ProjectResult }
  | { kind: "cell"; result: CellResult }
  | { kind: "files"; result: FilesResult };

/**
 * What an owner is sent as: hex(HMAC-SHA256(key = SHA-256("plimsoll session owner key
 * v2\n" + the client's token), message = "plimsoll session owner v2\n" + owner)), the
 * same in every official client, so the processes of one app agree on a user. The
 * daemon stores only a token's SHA-256, so it cannot test a guessed name against a
 * digest; without a token anyone can. The key is derived, not the token itself: HMAC
 * replaces a key longer than 64 bytes with its SHA-256, which for a long imported
 * token is exactly the token_sha256 the clients file holds.
 * @internal
 */
export function ownerDigest(token: string | undefined, owner: string): string {
  const key = createHash("sha256").update("plimsoll session owner key v2\n" + (token ?? ""), "utf8").digest();
  return createHmac("sha256", key).update("plimsoll session owner v2\n" + owner, "utf8").digest("hex");
}

export type SessionSummary = { session: string; calls: bigint; lastRecordSha256: string; end: SessionEnd };

// The loopback addresses as the Go client's net.IP.IsLoopback reads them: 127.0.0.0/8 and
// ::1. A BlockList also matches an IPv4-mapped IPv6 address (::ffff:127.0.0.1) by its IPv4
// address, as Go does (finding hunt-quality-96, point e).
const LOOPBACK = new BlockList();
LOOPBACK.addSubnet("127.0.0.0", 8, "ipv4");
LOOPBACK.addAddress("::1", "ipv6");

// A host is loopback by name or as an address, never by a prefix: 127.evil.example is a
// domain name, and the token must not go to it in cleartext. hostname is the URL's, written
// is the authority as the caller wrote it, lower case: an IPv4 address counts only written
// as the URL states it, four decimal numbers.
function isLoopbackHost(hostname: string, written: string): boolean {
  if (hostname === "localhost") return true;
  const host = hostname.replace(/^\[|\]$/g, "");
  switch (isIP(host)) {
    case 4:
      return (written === host || written.startsWith(host + ":")) && LOOPBACK.check(host, "ipv4");
    case 6:
      return LOOPBACK.check(host, "ipv6");
    default:
      return false;
  }
}

function validateBaseUrl(raw: string, insecureHttp: boolean): string {
  if (raw === "" || raw !== raw.trim()) throw new PlimsollError("invalid_argument", "plimsoll: base URL must be non-empty with no surrounding whitespace");
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw new PlimsollError("invalid_argument", "plimsoll: base URL must be an absolute HTTP or HTTPS URL");
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") throw new PlimsollError("invalid_argument", "plimsoll: base URL scheme must be http or https");
  // The authority as written: the URL parser drops an empty userinfo ("http://@host") and
  // rewrites an IPv4 host written any other way than four decimal numbers ("127.1",
  // "2130706433", "0x7f.0.0.1") to that form, which neither the Go nor the Python client
  // reads as an address (the shared base URLs, internal/clientcases/testdata/inputs.json).
  const authority = (/^[A-Za-z][A-Za-z0-9+.-]*:\/\/([^/?#]*)/.exec(raw)?.[1] ?? "").toLowerCase();
  if (u.username || u.password || u.search || raw.includes("?") || raw.includes("#") || authority.includes("@")) {
    throw new PlimsollError("invalid_argument", "plimsoll: userinfo, query and fragment are not permitted in the base URL");
  }
  if (u.protocol === "http:" && !isLoopbackHost(u.hostname, authority) && !insecureHttp) {
    throw new PlimsollError("invalid_argument", "plimsoll: cleartext HTTP to a non-loopback daemon requires insecureHttp");
  }
  const s = u.toString();
  return s.slice(0, s.length - trailing(s, "/")); // not /\/+$/, which is quadratic in a run of "/" (hunt-security-35)
}

// A length of time as the wire states it, as the Go and Python clients send it: 0 for none
// or not positive (the daemon's own), whole milliseconds cut down, at least 1 for a positive
// time (0 would ask for the daemon's whole default, the opposite of almost no time), and
// the field's largest value past it (the shared durations, internal/clientcases/testdata/
// inputs.json; finding hunt-quality-96, point d).
function wireMs(ms: number | undefined, max: number): number {
  if (ms === undefined || !(ms > 0)) return 0;
  return Math.min(Math.max(1, Math.trunc(ms)), max);
}

/** @internal A run's timeout as the int32 field of the wire states it. */
export function timeoutMs(ms: number | undefined): number {
  return wireMs(ms, 2 ** 31 - 1);
}

/** @internal A session's lifetime or idle timeout as the uint32 field of the wire states it. */
export function durationMs(ms: number | undefined): number {
  return wireMs(ms, 2 ** 32 - 1);
}

function validateRule(rule: SoftwareRule | undefined): WireSoftwareRule | undefined {
  if (!rule) return undefined;
  const ids = rule.identities;
  const ok =
    (rule.mode === "exact" ? ids.length === 1 : rule.mode === "approved" && ids.length >= 1 && ids.length <= MAX_SOFTWARE_IDENTITIES) &&
    new Set(ids).size === ids.length &&
    ids.every((id) => id.length > 0 && id.length <= MAX_SOFTWARE_IDENTITY_BYTES && SOFTWARE_IDENTITY_FORM.test(id));
  if (!ok) {
    throw new PlimsollError("invalid_argument", `plimsoll: software rule needs exact with one identity or approved with 1 to ${MAX_SOFTWARE_IDENTITIES} identities`, {
      notDispatched: "request",
    });
  }
  return { mode: rule.mode, identities: [...ids] };
}

// The intersection of a session's rule and a call's: neither can be weakened.
function mergeRules(a: WireSoftwareRule | undefined, b: WireSoftwareRule | undefined): WireSoftwareRule | undefined {
  if (!a) return b;
  if (!b) return a;
  const ids = a.identities.filter((id) => b.identities.includes(id));
  if (ids.length === 0) {
    throw new PlimsollError("invalid_argument", "plimsoll: the call's software rule shares no identity with the session's", { notDispatched: "request" });
  }
  return { mode: ids.length === 1 ? "exact" : "approved", identities: ids };
}

const text = (b: Uint8Array): string => Buffer.from(b).toString("utf8");

function adviceFromWire(a: WireAdvice[] | undefined, name: string): AdviceFinding[] {
  return decodeAdvice(a, name);
}

function evidence(resp: WireRunResponse, record: RunRecord): Evidence {
  return {
    sandbox: resp.sandbox ?? "",
    isolation: resp.isolation ?? "",
    isolationQualification: resp.isolationQualification ?? "",
    softwareIdentity: resp.softwareIdentity ?? "",
    environment: resp.environment ?? "",
    instance: resp.instance ?? "",
    durationMs: decodeEvidence(resp).durationMs,
    record,
  };
}

function javascriptResult(resp: WireRunResponse, record: RunRecord): JavaScriptResult {
  // The values the record check hashed (decodeOutput), never the raw JSON.
  const j = decodeOutput(resp.javascript, "javascript");
  const out = new Uint8Array(j.stdout);
  const err = new Uint8Array(j.stderr);
  return {
    ...evidence(resp, record),
    stdout: text(out),
    stderr: text(err),
    stdoutBytes: out,
    stderrBytes: err,
    exitCode: j.exitCode,
    timedOut: j.timedOut,
    stdoutTruncated: j.stdoutTruncated,
    stderrTruncated: j.stderrTruncated,
    advice: adviceFromWire(resp.javascript?.advice, "javascript.advice"),
  };
}

function outcomeFromWire(v: string | number | undefined): ProjectOutcome {
  if (typeof v === "number") return OUTCOME_NAMES[v] ?? "unspecified";
  const name = (v ?? "").replace(/^PROJECT_OUTCOME_/, "").toLowerCase();
  return (OUTCOME_NAMES as readonly string[]).includes(name) ? (name as ProjectOutcome) : "unspecified";
}

function projectResult(resp: WireRunResponse, record: RunRecord): ProjectResult {
  // The values the record check hashed (decodeProject), never the raw JSON.
  const p = decodeProject(resp.project);
  return {
    ...evidence(resp, record),
    outcome: outcomeFromWire(p.outcome),
    detail: p.outcomeDetail,
    steps: p.steps.map((s) => ({
      command: s.command,
      stdout: text(s.stdout),
      stderr: text(s.stderr),
      exitCode: s.exitCode,
      timedOut: s.timedOut,
      durationMs: s.durationMs,
      stdoutTruncated: s.stdoutTruncated,
      stderrTruncated: s.stderrTruncated,
    })),
    artifacts: p.artifacts.map((a) => ({ path: a.path, content: new Uint8Array(a.content) })),
    artifactsTruncated: p.artifactsTruncated,
    advice: adviceFromWire(resp.project?.advice, "project.advice"),
  };
}

function filesResult(resp: WireRunResponse, record: RunRecord): FilesResult {
  return { ...evidence(resp, record), ...filesOutcome(resp.files ?? {}) };
}

function cellResult(resp: WireRunResponse, record: RunRecord): CellResult {
  // The values the record check hashed (decodeOutput), never the raw JSON.
  const c = decodeOutput(resp.cell, "cell");
  const out = new Uint8Array(c.stdout);
  const err = new Uint8Array(c.stderr);
  return {
    ...evidence(resp, record),
    stdout: text(out),
    stderr: text(err),
    stdoutBytes: out,
    stderrBytes: err,
    exitCode: c.exitCode,
    timedOut: c.timedOut,
    stdoutTruncated: c.stdoutTruncated,
    stderrTruncated: c.stderrTruncated,
    interpreterStarted: c.interpreterStarted,
    interpreterEnded: c.interpreterEnded,
    warm: decodeEvidence(resp).warm,
  };
}

type Payload =
  | { javascript: { code: string; grantProfile?: string } }
  | { project: { files: ProjectRequest["files"]; steps: string[]; artifacts: string[]; grantProfile?: string } }
  | { cell: WireCellRun & { files: { path: string; content: string }[] } }
  | { files: WireFilesRun };

type SessionKind = "javascript" | "project" | "cell" | "files";

const payloadKind = (p: Payload): SessionKind => ("javascript" in p ? "javascript" : "project" in p ? "project" : "cell" in p ? "cell" : "files");

// A lone surrogate has no UTF-8 form, so no protobuf string can hold one, though JSON
// carries it as an escape: the daemon would refuse the request after it arrived, with
// no not-dispatched mark. Every request is checked here before it is sent instead.
function refuseIllFormed(v: unknown, at: string): void {
  if (typeof v === "string") {
    if (!v.isWellFormed()) {
      throw new PlimsollError("invalid_argument", `plimsoll: ${at} is not well-formed text (a lone surrogate)`, { notDispatched: "request" });
    }
  } else if (Array.isArray(v)) {
    v.forEach((x, i) => refuseIllFormed(x, `${at}[${i}]`));
  } else if (v !== null && typeof v === "object") {
    for (const [k, x] of Object.entries(v)) refuseIllFormed(x, `${at}.${k}`);
  }
}

// Reads an answer the daemon gave. A broken or hostile daemon can answer in any shape, so
// anything but a PlimsollError thrown while it is checked or decoded (a TypeError from a
// number where bytes belong, say) is data loss: the call may have run.
function decoded<T>(read: () => T): T {
  try {
    return read();
  } catch (e) {
    if (e instanceof PlimsollError) throw e;
    throw new PlimsollError("data_loss", `plimsoll: the daemon's answer is malformed (${e instanceof Error ? e.message : String(e)})`, { cause: e });
  }
}

function digestPayload(p: Payload): DigestPayload {
  if ("files" in p) return { kind: "files", files: p.files };
  if ("javascript" in p) return { kind: "javascript", code: p.javascript.code, grantProfile: p.javascript.grantProfile ?? "" };
  if ("cell" in p) return { kind: "cell", language: p.cell.language, code: p.cell.code, files: p.cell.files };
  return { kind: "project", grantProfile: p.project.grantProfile ?? "", files: p.project.files, steps: p.project.steps, artifacts: p.project.artifacts };
}

// Only codes reproduced before any HTTP request was sent by Node's bundled fetch.
// No prefixes: other TLS errors can come from reading an answer after dispatch.
function fetchDidNotSend(error: unknown, port: string): boolean {
  const seen = new Set<object>();
  while (error !== null && typeof error === "object" && !seen.has(error)) {
    seen.add(error);
    const cause = error as { code?: unknown; cause?: unknown; message?: unknown };
    if (cause.code === "ECONNREFUSED" || cause.code === "ERR_SSL_WRONG_VERSION_NUMBER" || cause.code === "DEPTH_ZERO_SELF_SIGNED_CERT") return true;
    // Node's fetch refuses a port the Fetch standard blocks (1, 6000, 10080 and others)
    // before it connects, with a network error whose cause is an Error "bad port" and no
    // code (undici's mainFetch, lib/web/fetch/index.js), so nothing was sent, as for a
    // connection the Go client never opened (finding hunt-quality-96, point f). A blocked
    // port is never the scheme's default, so the URL names one.
    if (port !== "" && cause.code === undefined && cause.message === "bad port") return true;
    error = cause.cause;
  }
  return false;
}

// Node's own fetch, before undici 6.26.0, 7.26.0 and 8.3.0 (nodejs/undici#5273), reads a
// chunked answer that ends before its last chunk as whole when the answer says it will close
// the connection. This client sees no chunked framing through fetch, so on that fetch it
// cannot tell a cut answer from a whole one and would believe a mark that nothing ran. Those
// undici releases came with Node 22.23.0, 24.17.0 and 26.2.0, the package's engines floor.
const FIXED_UNDICI: Readonly<Record<number, number>> = { 6: 26, 7: 26, 8: 3 };
const FIXED_NODE: Readonly<Record<number, number>> = { 22: 23, 24: 17, 26: 2 };

// Whether a version is at or past the fixed minor of its major in the table, or of a major
// from anyFrom on; a version this cannot read is not.
function fixedIn(version: string, table: Readonly<Record<number, number>>, anyFrom: number): boolean {
  const m = /^(\d+)\.(\d+)\.\d+/.exec(version);
  if (!m) return false;
  const major = Number(m[1]);
  if (major >= anyFrom) return true;
  const minor = table[major];
  return minor !== undefined && Number(m[2]) >= minor;
}

/**
 * @internal What Node's own fetch is, named for an error, when it reads a cut answer as
 * whole; undefined when it does not, or when this is not Node (no versions.node, or Bun or
 * Deno, which state a Node version but have a fetch of their own). Decided by the bundled
 * undici's version when Node states it, by Node's otherwise.
 */
export function wholeReadingNodeFetch(versions: Readonly<Record<string, string | undefined>> | undefined): string | undefined {
  const node = versions?.node;
  if (typeof node !== "string" || versions?.bun !== undefined || versions?.deno !== undefined) return undefined;
  const undici = versions?.undici;
  if (typeof undici === "string" && undici !== "") return fixedIn(undici, FIXED_UNDICI, 9) ? undefined : `Node ${node}'s built-in fetch (undici ${undici})`;
  return fixedIn(node, FIXED_NODE, 27) ? undefined : `Node ${node}'s built-in fetch`;
}

// A call's error with the token taken out of its text, its causes' included, in place: an
// answer can repeat the token it was sent, a refusal's message is quoted, and Node's fetch
// keeps the bytes of an answer it cannot read in its cause's data (Go: withoutToken). The
// reason the caller gave its abort is the caller's own, so it is left as it is.
function withoutToken(e: unknown, token: string | undefined, reason: unknown): void {
  let at = e;
  for (let depth = 0; token && depth < 8 && typeof at === "object" && at !== null && at !== reason; depth++) {
    const err = at as Record<string, unknown>;
    for (const key of ["message", "stack", "data"]) {
      const text = err[key];
      // Reflect.set, since a DOMException's message cannot be set, and assigning would throw.
      if (typeof text === "string" && text.includes(token)) Reflect.set(err, key, text.replaceAll(token, "<redacted>"));
    }
    if (at instanceof PlimsollError && at.sessionEnded) at.sessionEnded.detail = at.sessionEnded.detail.replaceAll(token, "<redacted>");
    at = err.cause;
  }
}

export class PlimsollClient {
  private readonly base: string;
  // The base URL's port as it states one, "" for the scheme's default.
  private readonly port: string;
  private readonly token: string | undefined;
  private readonly fetchImpl: typeof fetch;
  // Only Node's own fetch, which makes one attempt per POST, has errors that prove a
  // request unsent.
  private readonly ownFetch: boolean;
  private readonly requestTimeoutMs: number;
  private readonly rateLimitRetries: number;
  private readonly rateLimitMaxWaitMs: number;
  /** @internal */ readonly jsGrant: string;
  /** @internal */ readonly projectGrant: string;
  /** @internal */ readonly daemonName: string | undefined;

  constructor(opts: ClientOptions) {
    this.base = validateBaseUrl(opts.baseUrl, opts.insecureHttp ?? false);
    this.port = new URL(this.base).port;
    // The daemon's own rule for a token (docs/callers.md). Any other is refused here, unquoted:
    // fetch quotes a header value it refuses in its error, which reaches logs and a model.
    if (opts.token != null && !(typeof opts.token === "string" && /^[\x21-\x7e]*$/.test(opts.token))) {
      throw new PlimsollError("invalid_argument", "plimsoll: the token must be visible ASCII characters with no space or line break (a token read from a file often ends in one)");
    }
    this.token = opts.token;
    // Not enumerable, so a client that is logged, inspected or written as JSON shows no token.
    Object.defineProperty(this, "token", { enumerable: false });
    if (opts.fetch === undefined) {
      const broken = wholeReadingNodeFetch((globalThis as { process?: { versions?: Record<string, string | undefined> } }).process?.versions);
      if (broken !== undefined) {
        throw new PlimsollError(
          "failed_precondition",
          `plimsoll: ${broken} reads an answer cut short as whole when the answer says it will close, so this client could believe ` +
            "a mark that nothing ran on an answer it never fully got. Use Node 22.23.0 or later on 22, 24.17.0 or later on 24, " +
            "or 26.2.0 or later; or pass the fetch of the undici package, 6.26.0, 7.26.0, 8.3.0 or later, as the fetch option",
        );
      }
    }
    this.fetchImpl = opts.fetch ?? fetch;
    this.ownFetch = opts.fetch === undefined;
    const rt = opts.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
    if (typeof rt !== "number" || !Number.isInteger(rt) || rt <= 0 || rt > 2 ** 31 - 1) {
      throw new PlimsollError("invalid_argument", "plimsoll: requestTimeoutMs must be a whole number of milliseconds, 1 to 2147483647");
    }
    this.requestTimeoutMs = rt;
    const retries = opts.rateLimitRetries ?? DEFAULT_RATE_LIMIT_RETRIES;
    if (typeof retries !== "number" || !Number.isInteger(retries) || retries < 0) {
      throw new PlimsollError("invalid_argument", "plimsoll: rateLimitRetries must be an integer of 0 or more");
    }
    const maxWait = opts.rateLimitMaxWaitMs ?? DEFAULT_RATE_LIMIT_MAX_WAIT_MS;
    if (typeof maxWait !== "number" || !(maxWait >= 0) || !Number.isFinite(maxWait)) {
      throw new PlimsollError("invalid_argument", "plimsoll: rateLimitMaxWaitMs must be a finite number of milliseconds, 0 or more");
    }
    this.rateLimitRetries = retries;
    this.rateLimitMaxWaitMs = maxWait;
    this.jsGrant = opts.javascriptGrantProfile ?? "";
    this.projectGrant = opts.projectGrantProfile ?? "";
    if (opts.daemonName !== undefined && !validDaemonName(opts.daemonName)) {
      throw new PlimsollError("invalid_argument", "plimsoll: daemonName is 1 to 64 of [A-Za-z0-9._-], never a URL");
    }
    this.daemonName = opts.daemonName;
  }

  /**
   * @internal One unary Connect call with the JSON codec (send), sent again after a
   * refusal marked not dispatched, reason capacity, that states a wait, within
   * rateLimitRetries and rateLimitMaxWaitMs (ClientOptions). An abort during a wait throws
   * a refusal marked not dispatched, reason request: nothing of the next send left.
   */
  async call<T>(method: string, body: unknown, given?: AbortSignal): Promise<T> {
    const signal = callerSignal(given, method);
    let waited = 0;
    for (let attempt = 0; ; attempt++) {
      try {
        return await this.send<T>(method, body, signal);
      } catch (e) {
        withoutToken(e, this.token, signal?.reason);
        const hint = e instanceof PlimsollError && e.notDispatched === "capacity" && !e.answerNotBound ? e.retryAfterMs : undefined;
        if (hint === undefined || attempt >= this.rateLimitRetries) throw e;
        // At least the stated wait, as RetryInfo asks, and up to a fifth more, so callers
        // refused together do not all come back in the same instant.
        const wait = hint * (1 + Math.random() / 5);
        if (waited + wait > this.rateLimitMaxWaitMs || wait >= this.requestTimeoutMs) throw e;
        if (!(await rateWait.wait(wait, signal))) {
          throw new PlimsollError("canceled", `plimsoll: ${method} was canceled before it was sent`, { notDispatched: "request", cause: signal?.reason });
        }
        waited += wait;
      }
    }
  }

  // One unary Connect call with the JSON codec: one request, one answer.
  private async send<T>(method: string, body: unknown, signal?: AbortSignal): Promise<T> {
    // The signal is call's, checked there (callerSignal), so the join takes it.
    const deadline = AbortSignal.timeout(this.requestTimeoutMs);
    const both = signal ? AbortSignal.any([signal, deadline]) : deadline;
    // Aborted before it was sent (a session call waiting its turn, say): nothing left
    // this process, so it is a refusal, not a call that may have run.
    if (signal?.aborted) throw new PlimsollError("canceled", `plimsoll: ${method} was canceled before it was sent`, { notDispatched: "request", cause: signal.reason });
    refuseIllFormed(body, "the request");
    // A fresh ID per request; an answer counts only if it carries the ID back.
    const requestId = randomBytes(16).toString("hex");
    const headers: Record<string, string> = { "Content-Type": "application/json", "Connect-Protocol-Version": "1", [REQUEST_ID_HEADER]: requestId };
    if (this.token) headers["Authorization"] = `Bearer ${this.token}`;
    // Neither error is marked not-dispatched: the request may have reached the daemon.
    const cut = (e: unknown): PlimsollError | undefined => {
      if (signal?.aborted) return new PlimsollError("canceled", "plimsoll: the call was canceled", { cause: e });
      if (deadline.aborted) return new PlimsollError("deadline_exceeded", `plimsoll: ${method} did not finish within ${this.requestTimeoutMs} ms`, { cause: e });
      return undefined;
    };
    let res: Response;
    try {
      // A Connect call is never redirected, and fetch's default follows a 307 or 308 by
      // sending the request again, the code in it included, wherever it points (it
      // drops the token only across origins). So a redirect is the answer, an error.
      res = await this.fetchImpl(`${this.base}/${SERVICE}/${method}`, { method: "POST", headers, body: JSON.stringify(body), signal: both, redirect: "manual" });
    } catch (e) {
      const unsent = this.ownFetch && fetchDidNotSend(e, this.port); // reads the error as it came
      throw cut(e) ?? new PlimsollError("unavailable", `plimsoll: ${(e as Error).message}`, { cause: e, notDispatched: unsent ? "environment" : undefined });
    }
    if (res.type === "opaqueredirect" || (res.status >= 300 && res.status < 400)) {
      void res.body?.cancel().catch(() => undefined);
      throw new PlimsollError("unknown", `plimsoll: ${method} was answered with a redirect (HTTP ${res.status}), which this client never follows`);
    }
    let answerBytes: Buffer;
    try {
      answerBytes = await readCapped(res, both);
    } catch (e) {
      if (e instanceof PlimsollError) throw e;
      throw cut(e) ?? new PlimsollError("unavailable", `plimsoll: reading the answer to ${method}: ${(e as Error).message}`, { cause: e });
    }
    const raw = answerBytes.toString("utf8");
    let parsed: unknown;
    try {
      parsed = raw.length ? JSON.parse(raw) : {};
    } catch {
      parsed = undefined;
    }
    // What an answer says about the call holds only for the request it answers: one
    // without this request's ID (a daemon older than protocol 3, or an intermediary that
    // served another request's answer or dropped the header) is believed in nothing.
    // Two echoes come back joined, which never equals one ID.
    const bound = res.headers.get(REQUEST_ID_HEADER) === requestId;
    // A Connect success is a 200 and nothing else: any other 2xx (res.ok) is an error, its
    // code from its body or its status, as the Go and Python clients read it (shared
    // status answers, internal/clientsuite/testdata/status-answers.json; finding
    // hunt-quality-96, point a).
    // An error's body is read only when its content type is exactly application/json or
    // application/json; charset=utf-8, as connect-go reads it; of any other the code is the
    // HTTP status's and no detail is read (status-answers.json, finding rust-client-5). Two
    // Content-Type headers come back joined, which matches neither.
    const errorBody = JSON_ERROR_TYPES.includes(res.headers.get("Content-Type") ?? "") ? (parsed as WireError | undefined) : {};
    if (res.status !== 200) throw errorFromWire(res.status, errorBody, { bound, mark: res.headers.get(NOT_DISPATCHED_HEADER) });
    if (!bound) throw unboundSuccess(method);
    // And of application/json: a 200 of another content type is an answer this client could
    // not read, sent after the request, so the call may have run.
    const ctype = (res.headers.get("Content-Type") ?? "").split(";", 1)[0]!.trim(); // quoted as it came
    if (ctype.toLowerCase() !== "application/json") {
      throw new PlimsollError("data_loss", `plimsoll: ${method} answered with content type ${JSON.stringify(ctype || "none")}, not application/json; the call may have run`);
    }
    if (parsed === undefined || typeof parsed !== "object") throw new PlimsollError("internal", "plimsoll: the daemon's answer is not a JSON message");
    // Nor is one that is not UTF-8 (toString read each bad byte as U+FFFD, a value the
    // daemon never sent), or one that gives a field twice (JSON.parse kept the last): the
    // Go, Python and Rust clients refuse both, so a record sealed over what this reader
    // alone believed is refused here too (the differential hunt of 2026-12-10).
    if (!isUtf8(answerBytes)) throw new PlimsollError("internal", "plimsoll: the daemon's answer is not UTF-8, so not a JSON message");
    const twice = repeatedKey(raw);
    if (twice !== undefined) {
      const said = twice.first === twice.again
        ? `${JSON.stringify(twice.first)} twice in one object`
        : `${JSON.stringify(twice.field)} under both ${JSON.stringify(twice.first)} and ${JSON.stringify(twice.again)}`;
      throw new PlimsollError("internal", `plimsoll: the daemon's answer gives the field ${said}`);
    }
    return parsed as T;
  }

  /** The daemon's own statement of its provider, tier and what it supports. */
  async describe(signal?: AbortSignal): Promise<Info> {
    const m = await this.call<WireDescribeResponse>("Describe", {}, signal);
    return decoded(() => this.info(m));
  }

  private info(m: WireDescribeResponse): Info {
    const env = (e: WirePayloadEnvironment | undefined): PayloadEnvironment => ({
      identity: e?.identity ?? "",
      softwareIdentity: e?.softwareIdentity ?? "",
      maxTimeoutMs: e?.maxTimeoutMs ?? 0,
      languages: (e?.languages ?? []).filter((l): l is Language => l === "javascript" || l === "python"),
    });
    return {
      sandbox: m.sandbox ?? "",
      isolation: m.isolation ?? "",
      protocol: m.protocol ?? 0,
      supportsProject: m.supportsProject ?? false,
      supportsModule: m.supportsModule ?? false,
      supportsJavaScriptGrants: m.supportsJavascriptGrants ?? false,
      supportsProjectGrants: m.supportsProjectGrants ?? false,
      supportsSessions: m.supportsSessions ?? false,
      sessionLifetimeMs: m.sessionLifetimeMs ?? 0,
      sessionIdleTimeoutMs: m.sessionIdleTimeoutMs ?? 0,
      sessionEnvironment: env(m.sessionEnvironment),
      maxSessionsPerCaller: m.maxSessionsPerCaller ?? 0,
      maxSessionsPerOwner: m.maxSessionsPerOwner ?? 0,
      sessionPool: m.sessionPool ?? 0,
      isolationQualification: m.isolationQualification ?? "",
      environments: {
        javascript: env(m.javascriptEnvironment),
        project: env(m.projectEnvironment),
        module: env(m.moduleEnvironment),
        policy: m.policy ?? "",
      },
      resources: {
        memoryMb: m.resources?.memoryMb ?? 0,
        cpus: m.resources?.cpus ?? 0,
        pids: m.resources?.pids ?? 0,
        diskMb: m.resources?.diskMb ?? 0,
      },
    };
  }

  /** Runs a JavaScript snippet in a fresh sandbox. */
  async runJavaScript(code: string, opts: GrantRunOptions = {}): Promise<JavaScriptResult> {
    const profile = grantFor(opts, this.jsGrant);
    const resp = await this.exchange("Run", this.envelope(opts, validateRule(opts.software)), { javascript: { code: validCode(code), grantProfile: profile || undefined } }, opts);
    return decoded(() => finish(resp.run, resp.record, javascriptResult, "javascript", opts.minimumIsolation));
  }

  /** Writes a multi-file project into a fresh sandbox and runs its steps in order. */
  async runProject(req: ProjectRequest, opts: GrantRunOptions = {}): Promise<ProjectResult> {
    const resp = await this.exchange("Run", this.envelope(opts, validateRule(opts.software)), projectPayload(req, grantFor(opts, this.projectGrant)), opts);
    return decoded(() => finish(resp.run, resp.record, projectResult, "project", opts.minimumIsolation));
  }

  /**
   * Runs a cell by itself: code for an interpreter of its language, its files written
   * into the work directory first, its final expression's value printed, in a sandbox
   * of its own that keeps nothing after the call (interpreterStarted and
   * interpreterEnded are both true). Files under .plimsoll/, where the code and its
   * runner go, are refused.
   *
   * preferWarm lets the daemon run it in a sandbox it keeps ready for sessions
   * (Info.sessionPool): one that has run only plimsoll's own programs, with the
   * interpreter already running, claimed for this call alone and deleted after it, so
   * the call answers without a sandbox being made for it. When none fits the cell runs
   * in a sandbox made for it, as without the flag: a miss is never a refusal. The
   * result's warm says which ran. What it costs: a pool member runs the cell in the
   * session image (on docker the project image, which a fresh cell uses too), in a
   * sandbox that waited with plimsoll's interpreters in it. The record is a single
   * run's either way, and states warm.
   */
  async runCell(req: CellRequest, opts: RunOptions & { preferWarm?: boolean } = {}): Promise<CellResult> {
    if (req.language !== "javascript" && req.language !== "python") {
      throw new PlimsollError("invalid_argument", `plimsoll: unknown cell language ${JSON.stringify(req.language)}`, { notDispatched: "request" });
    }
    if (opts.preferWarm !== undefined && typeof opts.preferWarm !== "boolean") {
      throw new PlimsollError("invalid_argument", "plimsoll: preferWarm must be a boolean", { notDispatched: "request" });
    }
    const env: WireEnvelope = { ...this.envelope(opts, validateRule(opts.software)), preferWarm: opts.preferWarm || undefined };
    const resp = await this.exchange("Run", env, { cell: { language: req.language, code: validCode(req.code), files: validFiles(req.files ?? []) } }, opts);
    return decoded(() => finish(resp.run, resp.record, cellResult, "cell", opts.minimumIsolation));
  }

  /**
   * Opens a session: one sandbox kept for many calls, files persisting, and of
   * processes only the interpreters runCell keeps. Only on a daemon whose Describe
   * states supportsSessions.
   */
  async openSession(opts: SessionOptions = {}): Promise<Session> {
    const rule = validateRule(opts.software);
    for (const l of opts.languages ?? []) {
      if (l !== "javascript" && l !== "python") {
        throw new PlimsollError("invalid_argument", `plimsoll: unknown language ${JSON.stringify(l)} in the hint`, { notDispatched: "request" });
      }
    }
    // Undefined is no owner; anything else names one. An empty owner sent as none would
    // escape the daemon's per-owner cap without a word.
    if (opts.owner !== undefined && (typeof opts.owner !== "string" || opts.owner === "")) {
      throw new PlimsollError("invalid_argument", "plimsoll: owner must be a nonempty string, or omitted for none", { notDispatched: "request" });
    }
    if (opts.warmOnly !== undefined && typeof opts.warmOnly !== "boolean") {
      throw new PlimsollError("invalid_argument", "plimsoll: warmOnly must be a boolean", { notDispatched: "request" });
    }
    if (opts.keepNoAnswer !== undefined && typeof opts.keepNoAnswer !== "boolean") {
      throw new PlimsollError("invalid_argument", "plimsoll: keepNoAnswer must be a boolean", { notDispatched: "request" });
    }
    if (opts.repeatHint !== undefined && typeof opts.repeatHint !== "boolean") {
      throw new PlimsollError("invalid_argument", "plimsoll: repeatHint must be a boolean", { notDispatched: "request" });
    }
    const body: WireOpenSessionRequest = {
      protocol: PROTOCOL,
      minimumIsolation: validFloor(opts.minimumIsolation),
      traceId: validTraceId(opts.traceId),
      lifetimeMs: durationMs(opts.lifetimeMs) || undefined,
      idleTimeoutMs: durationMs(opts.idleTimeoutMs) || undefined,
      softwareRule: rule,
      languages: opts.languages?.length ? [...new Set(opts.languages)] : undefined,
      owner: opts.owner === undefined ? undefined : ownerDigest(this.token, opts.owner),
      warmOnly: opts.warmOnly || undefined,
      keepNoAnswer: opts.keepNoAnswer || undefined,
      repeatHint: opts.repeatHint || undefined,
    };
    const m = await this.call<WireOpenSessionResponse>("OpenSession", body, opts.signal);
    const s = decoded(() => new Session(this, m, rule, opts.minimumIsolation));
    if (opts.repeatHint) s.askedRepeatHint(m);
    if (m.generation !== "1" && m.generation !== 1) {
      // The session exists on the daemon either way, and nothing else holds its ID.
      await closeRejected(s);
      throw new PlimsollError("data_loss", "plimsoll: the daemon's answer to the open states an ownership generation other than 1; the session was closed");
    }
    if (wholeInt(m.expiresUnixMs, INT64) === undefined || wholeInt(m.idleTimeoutMs, UINT32) === undefined) {
      // A checkpoint states both, and an attach answer must repeat them exactly.
      await closeRejected(s);
      throw new PlimsollError("data_loss", "plimsoll: the daemon's answer to the open states an expiry or idle timeout that is not one whole decimal; the session was closed");
    }
    if (decoded(() => s.fingerprint !== sessionFingerprint(m.sessionId ?? ""))) {
      // The session exists on the daemon either way, and nothing else holds its ID.
      await closeRejected(s);
      throw new PlimsollError("data_loss", "plimsoll: the daemon's session fingerprint does not match its session ID; the session was closed");
    }
    if ((m.minimumIsolation ?? "") !== (opts.minimumIsolation ?? "") || decoded(() => wireRuleId(m.softwareRule)) !== softwareRuleId(rule)) {
      // The floor and rule the daemon keeps for the session are what an attach answer
      // repeats and a checkpoint states, so they must be the ones sent.
      await closeRejected(s);
      throw new PlimsollError("data_loss", "plimsoll: the daemon's answer to the open states another floor or software rule than the open sent; the session was closed");
    }
    if (opts.minimumIsolation && !meets(s.isolation, opts.minimumIsolation)) {
      await closeRejected(s);
      throw new PlimsollError("data_loss", `plimsoll: the session opened at ${s.isolation}, below the requested ${opts.minimumIsolation}`);
    }
    if (!softwareRuleAllows(rule, m.softwareIdentity ?? "")) {
      await closeRejected(s);
      throw new PlimsollError("data_loss", "plimsoll: the session's selected software is outside the requested rule");
    }
    return s;
  }

  /**
   * Takes over the session `cp` names and carries its chain on from cp's head (Go:
   * Remote.AttachSession): the daemon raises the session's ownership generation by one, and
   * every call or close a worker holding an older one sends is refused before it runs
   * (StaleOwnerError).
   *
   * Refused here, with nothing sent, when cp does not validate, when it names another daemon
   * than this client's daemonName, or when the client has none. The daemon refuses an
   * unknown, ended or another caller's session as not found, a stale generation as
   * StaleOwnerError and a checkpoint that is not its head (a call ran after cp was saved)
   * as CheckpointMismatchError; open development mode refuses every attach.
   *
   * The answer must repeat cp exactly, else data_loss, and the session is not closed: a bad
   * answer gives this client no right to destroy a session another worker may be using. A
   * transport failure or an abort after sending is thrown as it is and never retried: the
   * daemon may have raised the generation, so cp may already be stale.
   *
   * opts.lostRequestSha256 names the call this application believes ran after cp with no
   * answer reaching it (session.lostRequestSha256 gives it for a call of this process).
   * With it, the daemon takes the session over from a checkpoint exactly one call behind
   * its head when its last record is that call, following cp (the explained gap), and
   * returns the record, and the call's answer when the daemon still keeps it. The record
   * must check on its own, be the call named, at cp's next place, stating the evidence the
   * session stated at open, and be the new head; the answer must carry that same record
   * and a result whose digest is the record's. A lost call's record the attach did not
   * name, and a lost answer with no lost record, are refused as data_loss.
   *
   * A session attached across a lost call, or from a checkpoint saved while recovering, is
   * recovering: session.lostCall says what it knows of the lost call, and every call is
   * refused before it is sent (RecoveringError) until session.resolveLostCall(). From a
   * checkpoint saved while recovering, across a later lost call (one sent while recovering),
   * the session still recovers from the call the checkpoint names, and the later call's
   * record, checked as above, is session.lostWhileRecovering.
   */
  async attachSession(cp: SessionCheckpoint, opts: { traceId?: string; signal?: AbortSignal; lostRequestSha256?: string } = {}): Promise<Session> {
    const problem = checkpointProblem(cp);
    if (problem) throw new PlimsollError("invalid_argument", `plimsoll: invalid session checkpoint: ${problem}`, { notDispatched: "request" });
    const lost = opts.lostRequestSha256 ?? "";
    if (lost !== "" && !/^[0-9a-f]{64}$/.test(lost)) {
      throw new PlimsollError("invalid_argument", "plimsoll: the lost call's request digest is not 64 lowercase hex digits", { notDispatched: "request" });
    }
    if (this.daemonName === undefined || cp.daemon !== this.daemonName) {
      throw new PlimsollError("invalid_argument", "plimsoll: the checkpoint names another daemon than this client's daemonName", { notDispatched: "request" });
    }
    const body: WireAttachSessionRequest = {
      protocol: PROTOCOL,
      session: cp.session,
      checkpoint: { generation: cp.generation.toString(), calls: cp.calls.toString(), lastRecordSha256: cp.lastRecordSha256 },
      traceId: validTraceId(opts.traceId),
      lostRequestSha256: lost || undefined,
    };
    const m = await this.call<WireAttachSessionResponse>("AttachSession", body, opts.signal);
    return decoded(() => this.attached(cp, m, lost));
  }

  // The attached session, once the answer repeats the checkpoint exactly, or carries the
  // record of the call lost names at the checkpoint's next place and a head after it (and,
  // beside that record, the call's answer, when the daemon kept it).
  private attached(cp: SessionCheckpoint, m: WireAttachSessionResponse, lost: string): Session {
    const info = m.sessionInfo;
    const head = m.checkpoint;
    let problem: string | undefined;
    let recovering: LostCall | undefined = cp.recoveringRequestSha256 ? { requestSha256: cp.recoveringRequestSha256 } : undefined;
    let lostCall: RunRecord | undefined;
    let lostWhileRecovering: RunRecord | undefined;
    if (m.lostAnswer !== undefined && m.lostAnswer !== null && !m.lostRecord) {
      problem = "carries a lost call's answer without the lost call's record";
    } else if (m.lostRecord) {
      const checked = lostRecord(cp, lost, m.lostRecord);
      if ("problem" in checked) problem = checked.problem;
      else {
        lostCall = checked.record;
        let answer: LostCall["answer"];
        if (m.lostAnswer !== undefined && m.lostAnswer !== null) {
          const kind = checkLostAnswer(m.lostAnswer, lostCall);
          if ("problem" in kind) problem = `carries a lost call's answer that does not check against its record (${kind.problem})`;
          else answer = lostAnswerResult(m.lostAnswer, lostCall, kind.kind);
        }
        if (recovering !== undefined) {
          // The checkpoint was saved while recovering, so the call lost since was sent while
          // recovering: the session still recovers from the call the checkpoint names, which
          // may have changed files, and keeps the later one's record (release-135, as the
          // Python client and docs/sessions.md do).
          lostWhileRecovering = lostCall;
        } else {
          recovering = { requestSha256: lostCall.requestSha256, record: lostCall };
          if (answer !== undefined) recovering.answer = answer;
        }
      }
    }
    const calls = lostCall ? lostCall.sequence : cp.calls;
    const last = lostCall ? lostCall.sha256 : cp.lastRecordSha256;
    if (problem) {
      // the lost call's record or answer does not check
    } else if (!info || !head) problem = "lacks the session or its checkpoint";
    else if ((info.session ?? "") !== cp.session || sessionFingerprint(info.sessionId ?? "") !== cp.session) {
      problem = "names another session, or a session ID whose SHA-256 is not the fingerprint";
    } else if (wholeInt(info.generation, UINT64) !== cp.generation + 1n || wholeInt(head.generation, UINT64) !== cp.generation + 1n) {
      problem = "states a generation other than one past the checkpoint's";
    } else if (wholeInt(head.calls, UINT64) !== calls || (head.lastRecordSha256 ?? "") !== last) {
      problem = "states another chain head than the checkpoint's (or, across an explained gap, than the lost call's)";
    } else if (
      (info.sandbox ?? "") !== cp.provider || (info.isolation ?? "") !== cp.isolation ||
      (info.isolationQualification ?? "") !== cp.isolationQualification || (info.softwareIdentity ?? "") !== cp.softwareIdentity
    ) {
      problem = "states another provider, tier, qualification or software than the session stated at open";
    } else if ((info.minimumIsolation ?? "") !== cp.openFloor || wireRuleId(info.softwareRule) !== cp.openRule) {
      problem = "states another floor or software rule than the session was opened with";
    } else if (wholeInt(info.expiresUnixMs, INT64) !== BigInt(cp.expiresUnixMs) || wholeInt(info.idleTimeoutMs, UINT32) !== BigInt(cp.idleTimeoutMs)) {
      problem = "states another lifetime or idle timeout than the session's";
    }
    if (problem || !info) throw new PlimsollError("data_loss", `plimsoll: the daemon's answer to the attach ${problem}; the session was left as it is`);
    const rule = cp.openRule && info.softwareRule ? { mode: info.softwareRule.mode, identities: [...info.softwareRule.identities] } : undefined;
    const floor = cp.openFloor === "" ? undefined : (cp.openFloor as Exclude<Isolation, "none">);
    return new Session(this, info, rule, floor, { generation: cp.generation + 1n, calls, last, recovering, lostWhileRecovering });
  }

  /** @internal */
  envelope(opts: RunOptions, rule: WireSoftwareRule | undefined): WireEnvelope {
    return {
      protocol: PROTOCOL,
      minimumIsolation: validFloor(opts.minimumIsolation),
      traceId: validTraceId(opts.traceId),
      timeoutMs: timeoutMs(opts.timeoutMs) || undefined,
      softwareRule: rule,
    };
  }

  // Sends one Run and checks its record.
  private async exchange(method: "Run", env: WireEnvelope, payload: Payload, opts: RunOptions): Promise<{ run: WireRunResponse; record: RunRecord }> {
    const resp = await this.call<WireRunResponse>(method, { ...env, ...payload }, opts.signal);
    return decoded(() => this.checked(env, payload, resp));
  }

  private checked(env: WireEnvelope, payload: Payload, resp: WireRunResponse): { run: WireRunResponse; record: RunRecord } {
    const checked = checkRecord(
      requestDigest({ protocol: env.protocol, minimumIsolation: env.minimumIsolation ?? "", timeoutMs: env.timeoutMs ?? 0, softwareRule: env.softwareRule, payload: digestPayload(payload) }),
      payloadKind(payload),
      env.softwareRule,
      resp,
      "files" in payload ? filesOp(payload.files) : "",
    );
    if ("problem" in checked) throw new PlimsollError("data_loss", `plimsoll: ${checked.problem}`, { result: resp });
    const r = checked.record;
    if (r.session !== "" || r.sequence !== 0n || r.previousSha256 !== "") {
      throw new PlimsollError("data_loss", "plimsoll: a single run's record carries session fields", { result: resp });
    }
    return { run: resp, record: r };
  }
}

// The record an attach answer returns for the call the attach named (lost), once it is a
// live record that checks on its own, of the session cp names, at cp's next place in the
// chain, carrying the named request digest and the evidence the session stated at open.
// Exported for the shared test cases (internal/clientcases); not part of the package's API.
/** @internal */
export function lostRecord(cp: SessionCheckpoint, lost: string, m: NonNullable<WireAttachSessionResponse["lostRecord"]>): { record: RunRecord } | { problem: string } {
  if (lost === "") return { problem: "carries a lost call's record, but the attach named no lost call" };
  const r = recordFromWire(m);
  if (r.version !== RECORD_VERSION) return { problem: `carries a lost call's record of version ${r.version}, not the live version ${RECORD_VERSION}` };
  const states = statesOnlyProblem(r);
  if (states) return { problem: `carries a lost call's record that does not check (${states})` };
  if (recordDigest(r) !== r.sha256) return { problem: "carries a lost call's record whose own digest does not match" };
  if (r.session !== cp.session || r.sequence !== cp.calls + 1n || r.previousSha256 !== cp.lastRecordSha256) {
    return { problem: "carries a lost call's record that is not the checkpoint's next call" };
  }
  if (r.requestSha256 !== lost) return { problem: "carries the record of another call than the one the attach named" };
  if (r.provider !== cp.provider || r.isolation !== cp.isolation || r.softwareIdentity !== cp.softwareIdentity || r.isolationQualification !== cp.isolationQualification) {
    return { problem: "carries a lost call's record stating other evidence than the session stated at open" };
  }
  return { record: r };
}

// A lost call's checked answer as the result its kind maps to, as the call would have
// returned it.
function lostAnswerResult(resp: WireRunResponse, record: RunRecord, kind: SessionKind): LostAnswer {
  if (kind === "javascript") return { kind, result: javascriptResult(resp, record) };
  if (kind === "project") return { kind, result: projectResult(resp, record) };
  if (kind === "files") return { kind, result: filesResult(resp, record) };
  return { kind, result: cellResult(resp, record) };
}

// The ID of a software rule as the daemon sent it, "" for none; a rule this client would
// not send (an unknown mode, a malformed identity) has an ID no checkpoint states.
function wireRuleId(r: WireSoftwareRule | undefined): string {
  if (!r || (!r.mode && !(r.identities ?? []).length)) return "";
  try {
    return softwareRuleId(validateRule({ mode: r.mode as SoftwareRule["mode"], identities: [...(r.identities ?? [])] }));
  } catch {
    return "invalid";
  }
}

// The grant profile a run selects: the call's own when it names one ("" for none), else
// the client's.
function grantFor(opts: GrantRunOptions, client: string): string {
  if (opts.grantProfile === undefined) return client;
  if (typeof opts.grantProfile !== "string") {
    throw new PlimsollError("invalid_argument", "plimsoll: grantProfile must be a string", { notDispatched: "request" });
  }
  return opts.grantProfile;
}

/** @internal */
export function projectPayload(req: ProjectRequest, grantProfile: string): Payload {
  return { project: { ...validProject(req), grantProfile: grantProfile || undefined } };
}

// Maps a checked response and applies the two checks that follow the record:
// the result is of the request's kind, and the tier meets the floor.
function finish<T extends Evidence>(
  resp: WireRunResponse,
  record: RunRecord,
  map: (r: WireRunResponse, rec: RunRecord) => T,
  kind: SessionKind,
  floor: Isolation | undefined,
): T {
  const kinds = (["javascript", "project", "module", "cell", "files"] as const).filter((k) => resp[k] !== undefined && resp[k] !== null);
  if (kinds.length > 1) throw new PlimsollError("data_loss", `plimsoll: the answer holds ${kinds.length} results; a run has one`, { result: resp });
  if (!resp[kind]) throw new PlimsollError("data_loss", "plimsoll: the daemon's result is not of the request's kind", { result: resp });
  const out = map(resp, record);
  if (floor && !meets(out.isolation, floor)) {
    throw new PlimsollError("data_loss", `plimsoll: result isolation ${out.isolation} is below the requested ${floor}; execution may have occurred`, { result: out });
  }
  return out;
}

/**
 * An open session. Calls are serialized here as they are on the daemon, so the
 * chain this client tracks follows the daemon's; a record that does not continue
 * it means someone else holding the session ID made a call. A call that ends
 * without an answer this client can check (any error not marked notDispatched)
 * may have run, so the session refuses every later call, marked notDispatched.
 * A call's signal is read when its turn comes: one aborted while the call waits behind
 * others refuses it then, marked notDispatched, and not before.
 */
export class Session {
  /** The SHA-256 of the session ID, as the session's records carry it. */
  readonly fingerprint: string;
  /** The tier the daemon measured when the session opened. */
  readonly isolation: string;
  /** The sentence the provider states beside that tier, "" when it states none. Every call's record states it too. */
  readonly isolationQualification: string;
  readonly sandbox: string;
  /** The selected software the daemon stated at open. */
  readonly softwareIdentity: string;
  readonly expiresAtMs: number;
  readonly idleTimeoutMs: number;
  /**
   * The scopes the open stated the session takes file calls in (runFiles), work then sandbox; empty when it takes none.
   * An OpenShell session states ["sandbox"] alone: its work folder is not a mount of its own, so the work scope's
   * confinement is not offered there. Informational: the daemon refuses a call in a scope it does not take, not dispatched.
   */
  readonly fileScopes: readonly FilesScope[];
  /** The session's work folder as the open stated it, the folder a "work" path resolves from; "" when it stated none. */
  readonly workDir: string;
  #repeatAfter = 0;
  #repeatHint: RepeatHint | undefined;
  // The session ID is a capability: it goes to the daemon and nowhere else.
  readonly #id: string;
  readonly #generation: bigint;
  readonly #client: PlimsollClient;
  // The rule and floor given at open, which a checkpoint states.
  readonly #rule: WireSoftwareRule | undefined;
  // The floor given at open: every call carries it unless the call asks for more.
  readonly #floor: Exclude<Isolation, "none"> | undefined;
  #calls = 0n;
  #last = "";
  #end: { reason: SessionEnd; detail: string } | undefined;
  // Set once a call ended without an answer this client could check: the daemon may
  // have run it and moved its chain on, so every later call would run and then fail
  // the chain check. They are refused here instead, before anything is sent.
  #unknown: string | undefined;
  // Set once the daemon refused a call or close because another worker attached the
  // session: this worker must not use it again.
  #stale: string | undefined;
  // Set once the daemon refused a call because the head it carried is not the session's
  // (HeadMismatchError): the chain this client tracks no longer follows the daemon's.
  #diverged: string | undefined;
  // Set once the daemon answered this client's close.
  #closed = false;
  // The lost call this session is recovering from, set by an attach across an explained
  // gap or from a checkpoint saved while recovering: while it is set every call is refused
  // before anything is sent, until resolveLostCall(). And the request digest of the call
  // after which this session stopped with no answer it could check.
  #recovering: LostCall | undefined;
  // The record of a call sent while the session was recovering and lost before this session
  // was attached (lostWhileRecovering).
  #lostWhileRecovering: RunRecord | undefined;
  #lostRequest = "";
  #queue: Promise<unknown> = Promise.resolve();
  #closing: Promise<SessionSummary> | undefined;

  /** @internal */
  constructor(
    client: PlimsollClient,
    m: WireOpenSessionResponse,
    rule: WireSoftwareRule | undefined,
    floor?: Exclude<Isolation, "none">,
    attached?: { generation: bigint; calls: bigint; last: string; recovering: LostCall | undefined; lostWhileRecovering?: RunRecord },
  ) {
    this.#client = client;
    this.#id = m.sessionId ?? "";
    // Every daemon opens a session at generation 1; openSession refuses an answer that
    // says otherwise, after closing the session with this one. An attached session
    // carries on from the checkpoint it was attached with.
    this.#generation = attached?.generation ?? 1n;
    if (attached) {
      this.#calls = attached.calls;
      this.#last = attached.last;
      this.#recovering = attached.recovering;
      this.#lostWhileRecovering = attached.lostWhileRecovering;
    }
    this.#rule = rule;
    this.#floor = floor;
    this.fingerprint = m.session ?? "";
    this.isolation = m.isolation ?? "";
    this.isolationQualification = m.isolationQualification ?? "";
    this.sandbox = m.sandbox ?? "";
    this.softwareIdentity = m.softwareIdentity ?? "";
    // openSession refuses an answer whose expiry or idle timeout is not one whole decimal,
    // after closing the session with this one; attached() compares both with the checkpoint.
    this.expiresAtMs = Number(wholeInt(m.expiresUnixMs, INT64) ?? 0n);
    this.idleTimeoutMs = Number(wholeInt(m.idleTimeoutMs, UINT32) ?? 0n);
    this.fileScopes = statedScopes(m.fileScopes);
    this.workDir = typeof m.workDir === "string" ? m.workDir : "";
  }

  /** @internal The open asked for the repeat hint; the answer says at which streak the daemon gives it. */
  askedRepeatHint(m: WireOpenSessionResponse): void {
    this.#repeatAfter = Number(wholeInt(m.repeatHintAfter, UINT32) ?? 0n);
  }

  /**
   * The streak at which the daemon gives this session the repeat hint, 0 for none: the open
   * did not ask (repeatHint: true), or the operator has not enabled it. A session attached
   * from a checkpoint has none either, since the checkpoint does not say it was asked.
   */
  get repeatHintAfter(): number {
    return this.#repeatAfter;
  }

  /**
   * The repeat hint the last answered call carried, or undefined. Advice: the run it came
   * with is whole without it. Kept only when the session asked for it and it names the
   * call's own request and result digests.
   */
  get lastRepeatHint(): RepeatHint | undefined {
    return this.#repeatHint;
  }

  /**
   * Why this client sends nothing more on the session, once a call ended without an
   * answer it could check (the call may have run); undefined while it is usable.
   */
  get stopped(): string | undefined {
    return this.#stale ?? this.#unknown ?? this.#diverged;
  }

  /**
   * The request digest of the call after which this session stopped with no answer it could
   * check, or "": the call that may have run, for another worker's attachSession to name
   * (lostRequestSha256) together with a checkpoint saved before it.
   */
  get lostRequestSha256(): string {
    return this.#lostRequest;
  }

  /**
   * The call this session is recovering from, or undefined when it is not recovering: after
   * an attach across an explained gap (attachSession with lostRequestSha256), or from a
   * checkpoint saved while recovering, until resolveLostCall(). While it is defined every
   * call is refused before it is sent (RecoveringError). Its record says whether the daemon
   * answered the call, and its answer, when the daemon kept it, is that call's result.
   */
  get lostCall(): LostCall | undefined {
    const lc = this.#recovering;
    return lc === undefined ? undefined : { ...lc };
  }

  /**
   * The record of a call sent while the session was recovering whose answer was lost too,
   * as the attach that took the session over across it returned it and this client checked
   * it, or undefined (Go: Session.LostWhileRecovering). A worker that sent calls while
   * recovering (the Python client's framework adapters send reads so) can leave such a call
   * after the checkpoint it saved; the session attached from that checkpoint still recovers
   * from the call the checkpoint names (lostCall), which may have changed files, and the
   * later call's record is kept here, so neither is forgotten. The session's chain follows
   * it. Resolving the lost call does not clear it.
   */
  get lostWhileRecovering(): RunRecord | undefined {
    const r = this.#lostWhileRecovering;
    return r === undefined ? undefined : { ...r };
  }

  /**
   * Ends the recovering state: the application has read the lost call (lostCall) and
   * handled its outcome, or accepts it as unknown, and the session's calls are sent again.
   * Taking the session over, or copying its head, does not resolve it. On a session that is
   * not recovering it does nothing (Go: Session.ResolveLostCall).
   */
  resolveLostCall(): void {
    this.#recovering = undefined;
  }

  /**
   * The session's checkpoint (Go: Session.Checkpoint), for the application to save where
   * only it can write, so another process can attachSession. It waits for a call in
   * flight, so the head it states follows that call. Refused when the client has no
   * daemonName and when the session is stopped, closed or ended. A session recovering from
   * a lost call saves that state (recoveringRequestSha256), so the worker that attaches
   * from it is recovering too.
   */
  checkpoint(): Promise<SessionCheckpoint> {
    return this.#serial(async () => {
      const refuse = (why: string) => new PlimsollError("failed_precondition", `plimsoll: this session cannot be checkpointed: ${why}`, { notDispatched: "request" });
      const daemon = this.#client.daemonName;
      if (daemon === undefined) throw refuse("the client has no daemonName");
      if (this.stopped !== undefined) throw refuse(`it is stopped (${this.stopped})`);
      if (this.#closed) throw refuse("it is closed");
      if (this.#end !== undefined && this.#end.reason !== "open") throw refuse(`it ended (${this.#end.reason})`);
      return {
        version: CHECKPOINT_VERSION,
        daemon,
        session: this.fingerprint,
        generation: this.#generation,
        calls: this.#calls,
        lastRecordSha256: this.#last,
        provider: this.sandbox,
        isolation: this.isolation,
        isolationQualification: this.isolationQualification,
        softwareIdentity: this.softwareIdentity,
        openFloor: this.#floor ?? "",
        openRule: softwareRuleId(this.#rule),
        expiresUnixMs: this.expiresAtMs,
        idleTimeoutMs: this.idleTimeoutMs,
        recoveringRequestSha256: this.#recovering?.requestSha256 ?? "",
      };
    });
  }

  /** The session's end once a response reported it, else undefined. */
  get ended(): { reason: SessionEnd; detail: string } | undefined {
    return this.#end;
  }

  /** The number of calls this client has seen executed, and the last record's digest. */
  get chain(): { calls: bigint; lastRecordSha256: string } {
    return { calls: this.#calls, lastRecordSha256: this.#last };
  }

  async runJavaScript(code: string, opts: RunOptions = {}): Promise<JavaScriptResult> {
    opts = this.#withFloor(opts);
    const run = await this.#call({ javascript: { code: validCode(code), grantProfile: this.#client.jsGrant || undefined } }, opts);
    return decoded(() => finish(run.run, run.record, javascriptResult, "javascript", opts.minimumIsolation));
  }

  /** Runs a project in the session; its files persist for later calls. */
  async runProject(req: ProjectRequest, opts: RunOptions = {}): Promise<ProjectResult> {
    opts = this.#withFloor(opts);
    const run = await this.#call(projectPayload(req, this.#client.projectGrant), opts);
    return decoded(() => finish(run.run, run.record, projectResult, "project", opts.minimumIsolation));
  }

  /**
   * Runs code in the session's interpreter for req.language, which keeps what
   * earlier cells defined unless the result says a fresh one started. req.files are
   * written into the session's work directory, the interpreter's working directory,
   * before the code runs. A cell carries no grant.
   */
  async runCell(req: CellRequest, opts: RunOptions = {}): Promise<CellResult> {
    if (req.language !== "javascript" && req.language !== "python") {
      throw new PlimsollError("invalid_argument", `plimsoll: unknown cell language ${JSON.stringify(req.language)}`, { notDispatched: "request" });
    }
    opts = this.#withFloor(opts);
    const run = await this.#call({ cell: { language: req.language, code: validCode(req.code), files: validFiles(req.files ?? []) } }, opts);
    return decoded(() => finish(run.run, run.record, cellResult, "cell", opts.minimumIsolation));
  }

  /**
   * Carries out one operation on the session's files, inside its sandbox, as the guest's
   * own user (docs/session-files.md): a session call like any other, in the chain, its
   * record checked against the request sent, the operation included. Paths are bytes end to
   * end; a string path is encoded as UTF-8. A file that is not there is an answered result
   * (error "not_found"), not a thrown error. A session whose provider carries no file calls
   * refuses the call, not dispatched, reason unsupported.
   */
  async runFiles(op: FilesOperation, opts: RunOptions = {}): Promise<FilesResult> {
    const files = filesPayload(op);
    opts = this.#withFloor(opts);
    const run = await this.#call({ files }, opts);
    return decoded(() => finish(run.run, run.record, filesResult, "files", opts.minimumIsolation));
  }

  /** stat: a path's type, size and permission bits. */
  stat(path: FilesPath, opts: RunOptions & { scope?: "work" | "sandbox" } = {}): Promise<FilesResult> {
    return this.runFiles({ op: "stat", path, scope: opts.scope }, opts);
  }

  /** read: at most maxBytes (default 8 MiB) of a file, from offset. */
  readFile(path: FilesPath, opts: RunOptions & { scope?: "work" | "sandbox"; offset?: bigint | number; maxBytes?: number } = {}): Promise<FilesResult> {
    return this.runFiles({ op: "read", path, offset: opts.offset, maxBytes: opts.maxBytes, scope: opts.scope }, opts);
  }

  /** write: one file of at most 4 MiB, replaced atomically unless mode says otherwise. */
  writeFile(
    path: FilesPath,
    content: Uint8Array | string,
    opts: RunOptions & { scope?: "work" | "sandbox"; mode?: "replace" | "create_only" | "append"; makeParents?: boolean } = {},
  ): Promise<FilesResult> {
    return this.runFiles({ op: "write", path, content, mode: opts.mode, makeParents: opts.makeParents, scope: opts.scope }, opts);
  }

  /** list: one page of a folder's entries (answer.more: ask again with after set to the last entry's path). */
  list(
    path: FilesPath = ".",
    opts: RunOptions & { scope?: "work" | "sandbox"; recursive?: boolean; match?: FilesPath; after?: FilesPath; budgetBytes?: number } = {},
  ): Promise<FilesResult> {
    return this.runFiles({ op: "list", path, recursive: opts.recursive, match: opts.match, after: opts.after, budgetBytes: opts.budgetBytes, scope: opts.scope }, opts);
  }

  /** read_many: at most 16,384 files in order, one file's error not failing the call. */
  readMany(paths: FilesPath[], opts: RunOptions & { scope?: "work" | "sandbox"; maxBytesEach?: number; budgetBytes?: number } = {}): Promise<FilesResult> {
    return this.runFiles({ op: "read_many", paths, maxBytesEach: opts.maxBytesEach, budgetBytes: opts.budgetBytes, scope: opts.scope }, opts);
  }

  /** make_dir: a folder, with parents the folders above it too. */
  makeDir(path: FilesPath, opts: RunOptions & { scope?: "work" | "sandbox"; parents?: boolean } = {}): Promise<FilesResult> {
    return this.runFiles({ op: "make_dir", path, parents: opts.parents, scope: opts.scope }, opts);
  }

  /** remove: one file, or with dir one empty folder. */
  removeFile(path: FilesPath, opts: RunOptions & { scope?: "work" | "sandbox"; dir?: boolean } = {}): Promise<FilesResult> {
    return this.runFiles({ op: "remove", path, dir: opts.dir, scope: opts.scope }, opts);
  }

  /** rename: fromPath to toPath, replacing a file there only with replace. */
  rename(fromPath: FilesPath, toPath: FilesPath, opts: RunOptions & { scope?: "work" | "sandbox"; replace?: boolean } = {}): Promise<FilesResult> {
    return this.runFiles({ op: "rename", fromPath, toPath, replace: opts.replace, scope: opts.scope }, opts);
  }

  /**
   * join: one file at path made of pieces (files that create_only writes made, in order),
   * which are then removed; how a write past 4 MiB ends. sha256 is the 32 bytes of the
   * SHA-256 of the whole content: pieces that do not hold it are refused ("changed") and
   * nothing is published.
   */
  joinFiles(
    path: FilesPath,
    pieces: FilesPath[],
    sha256: Uint8Array,
    opts: RunOptions & { scope?: "work" | "sandbox"; mode?: "replace" | "create_only"; makeParents?: boolean } = {},
  ): Promise<FilesResult> {
    return this.runFiles({ op: "join", path, pieces, sha256, mode: opts.mode, makeParents: opts.makeParents, scope: opts.scope }, opts);
  }

  // The call's options with the session's floor, unless the call asks for more.
  #withFloor(opts: RunOptions): RunOptions {
    const a = this.#floor;
    // Checked first: a floor this client does not know would otherwise rank below the
    // session's and be replaced by it without a word.
    const b = validFloor(opts.minimumIsolation);
    if (!a || (b && TIERS.indexOf(b) >= TIERS.indexOf(a))) return opts;
    return { ...opts, minimumIsolation: a };
  }

  #serial<T>(f: () => Promise<T>): Promise<T> {
    const next = this.#queue.then(f, f);
    this.#queue = next.catch(() => undefined);
    return next;
  }

  #call(payload: Payload, opts: RunOptions): Promise<{ run: WireRunResponse; record: RunRecord }> {
    const rule = mergeRules(this.#rule, validateRule(opts.software));
    return this.#serial(async () => {
      if (this.#stale !== undefined) {
        throw new StaleOwnerError(`plimsoll: ${this.#stale}; this worker sends nothing more on the session`, { notDispatched: "request" });
      }
      if (this.#unknown !== undefined) {
        throw new PlimsollError(
          "failed_precondition",
          `plimsoll: an earlier call of this session ended without an answer this client could check (${this.#unknown}); it may have run, so this client sends nothing more on the session: open a new one`,
          { notDispatched: "request" },
        );
      }
      if (this.#diverged !== undefined) {
        throw new PlimsollError("failed_precondition", `plimsoll: ${this.#diverged}; this client sends nothing more on the session: open a new one`, {
          notDispatched: "request",
        });
      }
      // A session recovering from a lost call sends nothing until the application has
      // resolved it: every call is refused here, whatever it is.
      if (this.#recovering !== undefined) throw new RecoveringError(`plimsoll: ${RECOVERING_TEXT}; nothing was sent`);
      const env = this.#client.envelope(opts, rule);
      // Before the digest, which cannot encode such text either.
      refuseIllFormed({ ...env, ...payload }, "the request");
      const digest = requestDigest({ protocol: env.protocol, minimumIsolation: env.minimumIsolation ?? "", timeoutMs: env.timeoutMs ?? 0, softwareRule: rule, payload: digestPayload(payload) });
      try {
        return await this.#exchange(payload, opts, rule, env, digest);
      } catch (e) {
        if (e instanceof StaleOwnerError) this.#stale = "another worker attached the session";
        if (e instanceof HeadMismatchError) {
          // The daemon's own word that its chain holds a call this client did not send (or
          // counts one it did not see): this client's chain no longer follows the daemon's,
          // so it sends nothing more. Nothing ran, so no call is lost (lostRequestSha256).
          this.#diverged =
            `the session's head on the daemon is not this client's: the daemon's is call ${e.head.calls} ending "${e.head.lastRecordSha256}", ` +
            `this client sent call ${this.#calls} ending "${this.#last}"`;
        }
        if (e instanceof PlimsollError && e.notDispatched) throw e;
        if (e instanceof PlimsollError && e.unanswered) {
          // The call may have run, and the daemon chained its record: check it and keep
          // it in the chain, so the session goes on and the call is not hidden.
          let checked = checkUnanswered(digest, env.minimumIsolation ?? "", rule, e.unanswered, this.fingerprint, this.#calls, this.#last);
          if ("record" in checked) {
            // With no response to compare it with, the record's evidence must be what the
            // session stated at open.
            const r = checked.record;
            if (
              r.provider !== this.sandbox || r.isolation !== this.isolation || r.softwareIdentity !== this.softwareIdentity ||
              r.isolationQualification !== this.isolationQualification
            ) {
              checked = {
                problem: `the unanswered call's record names ${r.provider} at "${r.isolation}" running "${r.softwareIdentity}", the session opened as ${this.sandbox} at "${this.isolation}" running "${this.softwareIdentity}" (or the tier's qualification differs from the one stated at open)`,
              };
            }
          }
          if ("problem" in checked) {
            this.#unknown = checked.problem;
            this.#lostRequest ||= digest;
            throw new PlimsollError("data_loss", `plimsoll: ${checked.problem}`, { cause: e });
          }
          this.#calls = checked.record.sequence;
          this.#last = checked.record.sha256;
          e.record = checked.record; // the checked record, as Go's UnansweredCallError carries it
          throw e;
        }
        this.#unknown = e instanceof Error ? e.message : String(e);
        this.#lostRequest ||= digest;
        throw e;
      }
    });
  }

  async #exchange(
    payload: Payload,
    opts: RunOptions,
    rule: WireSoftwareRule | undefined,
    env: ReturnType<PlimsollClient["envelope"]>,
    digest: string,
  ): Promise<{ run: WireRunResponse; record: RunRecord }> {
    let m: WireSessionRunResponse;
    try {
      // The head this call expects to run on, filled in here, inside the queue that
      // serializes the session's calls, so it is the one the call before it left.
      const head = { generation: this.#generation.toString(), calls: this.#calls.toString(), lastRecordSha256: this.#last };
      const body: WireSessionRunRequest = { ...env, sessionId: this.#id, head, ...payload };
      m = await this.#client.call<WireSessionRunResponse>("SessionRun", body, opts.signal);
    } catch (e) {
      if (e instanceof PlimsollError && e.sessionEnded) this.#end = e.sessionEnded;
      throw e;
    }
    // A file call's answer must be of the operation the request asked (its record's rule).
    return decoded(() => this.#chained(m, rule, digest, payloadKind(payload), "files" in payload ? filesOp(payload.files) : ""));
  }

  #chained(
    m: WireSessionRunResponse,
    rule: WireSoftwareRule | undefined,
    digest: string,
    kind: SessionKind,
    op: string,
  ): { run: WireRunResponse; record: RunRecord } {
    const run = m.run;
    if (!run) throw new PlimsollError("data_loss", "plimsoll: the session call's answer carries no run");
    const end = sessionEndFromWire(m.ended);
    if (end !== "open") this.#end = { reason: end, detail: m.endDetail ?? "" };
    const checked = checkRecord(digest, kind, rule, run, op);
    if ("problem" in checked) throw new PlimsollError("data_loss", `plimsoll: ${checked.problem}`, { result: run });
    const r = checked.record;
    if (r.session !== this.fingerprint || r.sequence !== this.#calls + 1n || r.previousSha256 !== this.#last) {
      throw new PlimsollError(
        "data_loss",
        `plimsoll: the session's chain is broken: call ${r.sequence} after "${r.previousSha256}", this client's last was call ${this.#calls}, "${this.#last}"`,
        { result: run },
      );
    }
    this.#calls = r.sequence;
    this.#last = r.sha256;
    const h = m.repeatHint;
    this.#repeatHint =
      h && this.#repeatAfter > 0 && h.requestSha256 === digest && h.resultSha256 === r.resultSha256 && h.after === this.#repeatAfter &&
      typeof h.count === "number" && h.count >= h.after
        ? { count: h.count, after: h.after, requestSha256: digest, resultSha256: r.resultSha256 }
        : undefined;
    return { run, record: r };
  }

  /**
   * Ends the session (or collects one that ended by itself) and checks the
   * daemon's count of executed calls against the chain this client saw. Once the
   * daemon has answered a close with its count, every later call returns that
   * close's promise, so its summary or its error (a count that differs from this
   * client's chain included), without another request: the daemon forgets a session
   * at its first close, and a second CloseSession would be answered NotFound. A close
   * that ended any other way (lost in transit, timed out while the daemon deleted the
   * sandbox, its signal aborted, refused by the daemon) is sent again by the next call
   * (finding hunt-quality-90). A call made while a close is in
   * flight shares it, and that close's signal is the one that applies: a later close's
   * signal is not read, not even for its kind. A close waits its
   * turn behind the session's calls, and its signal is read when that turn comes.
   */
  close(signal?: AbortSignal): Promise<SessionSummary> {
    return (this.#closing ??= this.#closeOnce(signal));
  }

  #closeOnce(signal: AbortSignal | undefined): Promise<SessionSummary> {
    return this.#serial(async () => {
      if (this.#stale !== undefined) {
        this.#closing = undefined;
        throw new StaleOwnerError(`plimsoll: ${this.#stale}; this worker sends nothing more on the session`, { notDispatched: "request" });
      }
      let m: WireCloseSessionResponse;
      try {
        const body: WireCloseSessionRequest = { protocol: PROTOCOL, sessionId: this.#id, generation: this.#generation.toString() };
        m = await this.#client.call<WireCloseSessionResponse>("CloseSession", body, signal);
      } catch (e) {
        if (e instanceof StaleOwnerError) this.#stale = "another worker attached the session";
        // No count came back, so the next close is sent: this one may never have
        // reached the daemon, or timed out before the daemon had the count to give.
        this.#closing = undefined;
        throw e;
      }
      this.#closed = true;
      let sum: SessionSummary;
      try {
        sum = decoded(() => ({
          session: m.session ?? "",
          calls: closeCount(m.calls),
          lastRecordSha256: m.lastRecordSha256 ?? "",
          end: sessionEndFromWire(m.ended),
        }));
      } catch (e) {
        this.#closing = undefined; // a count this client cannot read is no count
        throw e;
      }
      this.#end ??= { reason: sum.end, detail: "" };
      if (sum.session !== this.fingerprint || sum.calls !== this.#calls || sum.lastRecordSha256 !== this.#last) {
        throw new PlimsollError(
          "data_loss",
          `plimsoll: ${sum.session !== this.fingerprint ? `the close names session "${sum.session}", this session is "${this.fingerprint}"; ` : ""}` +
            `the daemon counts ${sum.calls} calls ending "${sum.lastRecordSha256}", this client saw ${this.#calls} ending "${this.#last}"`,
          { result: sum },
        );
      }
      return sum;
    });
  }
}

// The count a close answer states, read as one whole decimal; anything else is an answer
// this client cannot read.
function closeCount(v: unknown): bigint {
  const n = wholeInt(v, UINT64);
  if (n === undefined) throw new PlimsollError("data_loss", "plimsoll: the daemon's count of calls is not one whole decimal");
  return n;
}

// Reads the answer under the call's signal itself, since a fetch implementation
// need not tie its body to the signal it was given.
async function readCapped(res: Response, signal: AbortSignal): Promise<Buffer> {
  const stated = statedLength(res.headers);
  if (!res.body) {
    if (stated !== undefined && stated !== 0) throw new Error(`the answer's body is 0 bytes, and its stated length is ${stated}`);
    return Buffer.alloc(0);
  }
  const reader = res.body.getReader();
  let onAbort = () => {};
  const aborted = new Promise<never>((_, reject) => {
    onAbort = () => reject(signal.reason);
    if (signal.aborted) onAbort();
    else signal.addEventListener("abort", onAbort, { once: true });
  });
  const chunks: Uint8Array[] = [];
  let n = 0;
  try {
    for (;;) {
      const { done, value } = await Promise.race([reader.read(), aborted]);
      if (done) break;
      n += value.length;
      if (n > MAX_RESPONSE_BYTES) {
        throw new PlimsollError("resource_exhausted", `plimsoll: the daemon's answer exceeds ${MAX_RESPONSE_BYTES} bytes`);
      }
      chunks.push(value);
    }
  } catch (e) {
    void reader.cancel().catch(() => undefined);
    throw e;
  } finally {
    signal.removeEventListener("abort", onAbort);
  }
  // Node's fetch fails the read of a body cut short; a fetch given to the client may end
  // one without an error, so a stated length is held to the bytes read here too.
  if (stated !== undefined && n !== stated) throw new Error(`the answer's body is ${n} bytes, and its stated length is ${stated}`);
  return Buffer.concat(chunks);
}

// The body length an answer states, when the bytes read can be held to it: one
// Content-Length of digits, and no content coding, since fetch decodes a coded body and
// keeps the Content-Length of the coded bytes beside it (the Fetch standard: "This makes
// the `Content-Length` header unreliable").
function statedLength(headers: Headers): number | undefined {
  const coding = headers.get("Content-Encoding");
  if (coding !== null && coding.trim().toLowerCase() !== "identity") return undefined;
  const v = headers.get("Content-Length")?.trim();
  if (v === undefined || !/^[0-9]{1,15}$/.test(v)) return undefined;
  return Number(v);
}
