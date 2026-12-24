// Errors keep the daemon's one distinction that matters for a retry: whether
// anything ran. A refusal raised before dispatch carries the NotDispatched detail
// and comes back with notDispatched set; anything else may have followed
// execution and is never a safe automatic retry (docs/run-results.md).

import type { RunRecord } from "./record.ts";
import { CAPACITY_LIMIT_NAMES, CHECKPOINT_MISMATCH_TEXT, REFUSAL_NAMES, REQUEST_ID_HEADER, SESSION_END_NAMES } from "./tables.gen.ts";
import { wireBytes, type WireError, type WireRecord } from "./wire.ts";

/** Why a request was refused before any code ran (plimsoll.v1.NotDispatchedReason). */
export type Refusal = (typeof REFUSAL_NAMES)[number];

/**
 * Which limit shed a capacity refusal (plimsoll.v1.CapacityLimit): "sessions" (the
 * daemon's session places are all taken), "caller_sessions" (this caller holds as many
 * sessions as one caller may), "owner_sessions" (the open's owner is at its cap and every
 * one of its sessions is running a call), "runs" (the daemon's runs in flight; a running
 * session holds one), "caller_runs" (this caller's runs in flight), "rate" (this caller's
 * runs per minute are spent), "paid_seconds" (today's paid seconds are spent), "queue" (a
 * short line is full; retry shortly), "provider" (the provider's own capacity), "deadline"
 * (the call's own time ran out before any of it was sent; its code is deadline_exceeded or
 * canceled), or "unknown" (a daemon that does not state it, or a limit this client has no
 * name for).
 */
export type CapacityLimit = (typeof CAPACITY_LIMIT_NAMES)[number];

/**
 * Why a session ended (plimsoll.v1.SessionEnd), "open" while it has not. "unknown" is
 * an end this client has no name for (a daemon newer than the client): the session
 * ended, for a reason it cannot name.
 */
export type SessionEnd = (typeof SESSION_END_NAMES)[number] | "unknown";

/**
 * Connect's status codes, plus the two this client raises itself:
 * "data_loss" for an answer that does not check (the run may have executed),
 * and "invalid_argument" for a request refused before it was sent.
 */
export type Code =
  | "canceled"
  | "unknown"
  | "invalid_argument"
  | "deadline_exceeded"
  | "not_found"
  | "already_exists"
  | "permission_denied"
  | "resource_exhausted"
  | "failed_precondition"
  | "aborted"
  | "out_of_range"
  | "unimplemented"
  | "internal"
  | "unavailable"
  | "data_loss"
  | "unauthenticated";

export class PlimsollError extends Error {
  readonly code: Code;
  /**
   * Set when the daemon stated that nothing ran, or the client never sent the
   * call. Undefined means execution may have occurred, whatever the code.
   */
  readonly notDispatched: Refusal | undefined;
  /**
   * On a capacity refusal (notDispatched "capacity"), the limit that shed it, so a caller
   * can tell a limit that closing one of its own sessions frees ("sessions",
   * "caller_sessions", and "runs" or "caller_runs" when a running session holds the run)
   * from one no close cures ("rate"); undefined on every other error.
   */
  readonly capacityLimit: CapacityLimit | undefined;
  /**
   * On a capacity refusal, the wait in milliseconds its refuser stated before the request
   * may be sent again (a daemon's rate states the time until the caller's next token, as a
   * google.rpc.RetryInfo detail); undefined when it states none and on every other error
   * (Go: sandbox.RetryAfterOf). The client already waits it out and sends the request
   * again on its own, within its rateLimitRetries and rateLimitMaxWaitMs, so an error that
   * carries it is one the client gave up on.
   */
  readonly retryAfterMs: number | undefined;
  /** Set when a session call was refused because its session had ended. */
  readonly sessionEnded: { reason: SessionEnd; detail: string } | undefined;
  /**
   * The result the daemon returned, on an error raised after it answered, so the
   * run may have executed: "data_loss" when the record or the isolation evidence
   * did not check, and "unknown" from CodeSandboxes when a fresh run came back
   * with no step report. This is what came back.
   */
  readonly result: unknown;
  /**
   * The record the daemon sends with a session call that may have run but ended in
   * an error (an unanswered record, as it came off the wire). The Session checks it
   * and keeps it in its chain, so the session goes on; the call's outcome is unknown.
   * On a single run's error it is kept as it came and checked by nothing.
   */
  readonly unanswered: WireRecord | undefined;
  /**
   * That record once the Session has checked it against the call and its chain (Go:
   * UnansweredCallError.Record); undefined otherwise.
   */
  record: RunRecord | undefined;
  /**
   * True when the error comes from an answer that did not carry this request's
   * Plimsoll-Request-Id back (Go: client.ErrAnswerNotBound): nothing it said about the
   * call was believed, so it has no notDispatched, sessionEnded or unanswered. On a
   * success the code is "data_loss": the call may have run.
   */
  readonly answerNotBound: boolean;

  constructor(
    code: Code,
    message: string,
    opts: {
      notDispatched?: Refusal;
      capacityLimit?: CapacityLimit;
      retryAfterMs?: number;
      sessionEnded?: { reason: SessionEnd; detail: string };
      result?: unknown;
      unanswered?: WireRecord;
      answerNotBound?: boolean;
      cause?: unknown;
    } = {},
  ) {
    super(message, opts.cause === undefined ? undefined : { cause: opts.cause });
    this.name = "PlimsollError";
    this.code = code;
    this.notDispatched = opts.notDispatched;
    this.capacityLimit = opts.notDispatched === "capacity" ? (opts.capacityLimit ?? "unknown") : undefined;
    // Only beside the capacity mark: a wait on anything else would invite sending again a
    // call that may have run.
    this.retryAfterMs =
      opts.notDispatched === "capacity" && opts.retryAfterMs !== undefined && opts.retryAfterMs > 0 ? opts.retryAfterMs : undefined;
    this.sessionEnded = opts.sessionEnded;
    this.result = opts.result;
    this.unanswered = opts.unanswered;
    this.answerNotBound = opts.answerNotBound ?? false;
  }
}

/**
 * A session call, close or attach the daemon refused because another worker attached the
 * session (or its ownership generation is spent): nothing ran, and the session goes on for
 * its new owner. After it on a call or a close, the Session sends nothing more (Go:
 * client.ErrStaleOwner).
 */
export class StaleOwnerError extends PlimsollError {
  constructor(message: string, opts: ConstructorParameters<typeof PlimsollError>[2] = {}) {
    super("failed_precondition", message, opts);
    this.name = "StaleOwnerError";
  }
}

/**
 * An attach the daemon refused because the checkpoint is not the session's head: a call ran
 * after the checkpoint was saved, its answer perhaps lost. Nothing ran, and ownership did
 * not move (Go: client.ErrCheckpointMismatch).
 */
export class CheckpointMismatchError extends PlimsollError {
  constructor(message: string, opts: ConstructorParameters<typeof PlimsollError>[2] = {}) {
    super("failed_precondition", message, opts);
    this.name = "CheckpointMismatchError";
  }
}

/**
 * A session call refused before anything was sent, because the session is recovering
 * from a call whose answer was lost: it was taken over across that call (attachSession
 * with lostRequestSha256), or attached from a checkpoint saved while recovering. Every
 * call is refused (notDispatched "request") until the application has read
 * session.lostCall and called session.resolveLostCall(). It is never a retry signal: the
 * lost call was sent once and may have run (Go: client.ErrRecovering, in the same words).
 * The lost call's record says whether the daemon answered it: a result digest when it did,
 * an unanswered code when it ended without an answer.
 */
export class RecoveringError extends PlimsollError {
  constructor(message: string) {
    super("failed_precondition", message, { notDispatched: "request" });
    this.name = "RecoveringError";
  }
}

/** A session's head: the ownership generation, the count of calls and the last record's digest. */
export type SessionHead = { generation: bigint; calls: bigint; lastRecordSha256: string };

/**
 * A session call the daemon refused, before running anything, because the head this
 * client sent (its generation, count of calls and last record) is not the session's:
 * another holder of the session ran a call between this client's, or a bug. head is the
 * daemon's, from the refusal's SessionHeadMismatch detail. This client tracks the head
 * exactly, so the session stops here and sends nothing more (Go: client.ErrHeadMismatch).
 */
export class HeadMismatchError extends PlimsollError {
  readonly head: SessionHead;
  constructor(message: string, head: SessionHead, opts: ConstructorParameters<typeof PlimsollError>[2] = {}) {
    super("failed_precondition", message, opts);
    this.name = "HeadMismatchError";
    this.head = head;
  }
}

const NOT_BOUND =
  `the answer does not carry this request's ${REQUEST_ID_HEADER} back (a daemon older than protocol 3, or an intermediary ` +
  "that answered with another request's answer or dropped the header), so what it says about the call is ignored";

/** The error for a success answer that is not bound to its request: the call may have run. */
export function unboundSuccess(method: string): PlimsollError {
  return new PlimsollError("data_loss", `plimsoll: ${method}: ${NOT_BOUND}; the call may have run`, { answerNotBound: true });
}


// Only an absent or unspecified end means open. Any other value says the session
// ended, so one this client has no name for is "unknown", never "open": read as open,
// an ended session would be reported as still holding its state and files. The
// refusal decode below keeps its mark the same way.
export function sessionEndFromWire(v: string | number | undefined): SessionEnd {
  if (v === undefined || v === 0) return "open";
  if (typeof v === "number") return SESSION_END_NAMES[v] ?? "unknown";
  const name = v.replace(/^SESSION_END_/, "").toLowerCase();
  if (name === "unspecified") return "open";
  return name !== "open" && name !== "unknown" && (SESSION_END_NAMES as readonly string[]).includes(name) ? (name as SessionEnd) : "unknown";
}

// Reads one varint at b[i]; returns [value, next index].
function varint(b: Uint8Array, i: number): [number, number] {
  let v = 0;
  let shift = 0;
  for (; i < b.length && shift < 35; shift += 7) {
    const c = b[i++]!;
    v += (c & 0x7f) * 2 ** shift;
    if ((c & 0x80) === 0) return [v, i];
  }
  throw new Error("bad varint");
}

// Decodes the two tiny detail messages by hand (field 1 an enum, field 2 a
// string), so the client needs no protobuf runtime.
// NotDispatched (reason, field 3 the capacity limit) and SessionEnded (reason, detail)
// share it: field 1 an enum, field 2 a string, field 3 an enum.
function decodeDetail(b: Uint8Array): { reason: number; detail: string; limit: number } {
  let reason = 0;
  let detail = "";
  let limit = 0;
  let i = 0;
  while (i < b.length) {
    const [tag, j] = varint(b, i);
    i = j;
    const field = Math.floor(tag / 8);
    const wire = tag & 7;
    if (wire === 0) {
      const [v, k] = varint(b, i);
      i = k;
      if (field === 1) reason = v;
      if (field === 3) limit = v;
    } else if (wire === 2) {
      const [n, k] = varint(b, i);
      if (k + n > b.length) throw new Error("bad length");
      if (field === 2) detail = Buffer.from(b.subarray(k, k + n)).toString("utf8");
      i = k + n;
    } else if (wire === 1 || wire === 5) {
      // A fixed-width field this client does not know is skipped, as Go and Python skip
      // it, so a newer daemon's extra field does not cost a refusal its mark (review B8,
      // 2026-10-23).
      i += wire === 1 ? 8 : 4;
      if (i > b.length) throw new Error("bad length");
    } else {
      throw new Error("unexpected wire type");
    }
  }
  return { reason, detail, limit };
}

// Decodes a google.rpc.RetryInfo detail (field 1, retry_delay, a google.protobuf.Duration:
// field 1 its seconds, an int64, field 2 its nanoseconds, an int32) into milliseconds, or
// undefined when it states no positive wait or a Duration out of protobuf's own range.
// Unknown fields are skipped, as Go and Python skip them.
export function decodeRetryInfo(b: Uint8Array): number | undefined {
  let delay: Uint8Array | undefined;
  let i = 0;
  while (i < b.length) {
    const [tag, j] = varint(b, i);
    const field = Math.floor(tag / 8);
    const wire = tag & 7;
    if (field === 0) throw new Error("field number 0");
    if (field === 1) {
      if (wire !== 2) throw new Error("RetryInfo.retry_delay is not length-delimited");
      const [n, k] = varint(b, j);
      if (k + n > b.length) throw new Error("bad length");
      delay = b.subarray(k, k + n);
      i = k + n;
    } else {
      i = skipField(b, j, wire);
    }
  }
  if (delay === undefined) return undefined;
  let seconds = 0n;
  let nanos = 0n;
  i = 0;
  while (i < delay.length) {
    const [tag, j] = varint(delay, i);
    const field = Math.floor(tag / 8);
    const wire = tag & 7;
    if (field === 0) throw new Error("field number 0");
    if (field === 1 || field === 2) {
      if (wire !== 0) throw new Error("a Duration field is not a varint");
      const [v, k] = bigVarint(delay, j);
      if (field === 1) seconds = BigInt.asIntN(64, v);
      else nanos = BigInt.asIntN(32, v);
      i = k;
    } else {
      i = skipField(delay, j, wire);
    }
  }
  if (seconds < -315576000000n || seconds > 315576000000n || nanos < -999999999n || nanos > 999999999n) return undefined;
  if ((seconds > 0n && nanos < 0n) || (seconds < 0n && nanos > 0n)) return undefined;
  const ms = Number(seconds) * 1000 + Number(nanos) / 1e6;
  return ms > 0 ? ms : undefined;
}

// Reads one varint at b[i] as a bigint (an int64 or uint64 field); returns [value,
// next index].
function bigVarint(b: Uint8Array, i: number): [bigint, number] {
  let v = 0n;
  for (let shift = 0n; i < b.length && shift < 70n; shift += 7n) {
    const c = b[i++]!;
    v |= BigInt(c & 0x7f) << shift;
    if ((c & 0x80) === 0) return [v, i];
  }
  throw new Error("bad varint");
}

// The index after a field of wire type wire whose value starts at b[i]: how a field this
// client does not know is skipped, as Go and Python skip it.
function skipField(b: Uint8Array, i: number, wire: number): number {
  if (wire === 0) return varint(b, i)[1];
  if (wire === 2) {
    const [n, k] = varint(b, i);
    if (k + n > b.length) throw new Error("bad detail");
    return k + n;
  }
  if (wire === 1 || wire === 5) {
    const next = i + (wire === 1 ? 8 : 4);
    if (next > b.length) throw new Error("bad detail");
    return next;
  }
  throw new Error("unexpected wire type");
}

// Decodes a SessionHeadMismatch detail (field 1, a SessionCheckpoint: generation 1, calls 2,
// last_record_sha256 3) by hand; undefined when it holds no head, which leaves the refusal
// an attach's checkpoint mismatch, as in Go (headMismatchDetail).
function decodeHeadMismatch(b: Uint8Array): SessionHead | undefined {
  let head: SessionHead | undefined;
  for (let i = 0; i < b.length; ) {
    const [tag, j] = varint(b, i);
    const wire = tag & 7;
    if (tag >>> 3 === 1 && wire === 2) {
      const [n, k] = varint(b, j);
      if (k + n > b.length) throw new Error("bad detail");
      head = decodeHead(b.subarray(k, k + n));
      i = k + n;
    } else {
      i = skipField(b, j, wire);
    }
  }
  return head;
}

function decodeHead(b: Uint8Array): SessionHead {
  const h: SessionHead = { generation: 0n, calls: 0n, lastRecordSha256: "" };
  for (let i = 0; i < b.length; ) {
    const [tag, j] = varint(b, i);
    const field = tag >>> 3;
    const wire = tag & 7;
    if ((field === 1 || field === 2) && wire === 0) {
      const [v, k] = bigVarint(b, j);
      // Go's protowire refuses a varint past 64 bits; so does this decoder.
      if (v >> 64n !== 0n) throw new Error("bad varint");
      if (field === 1) h.generation = v;
      else h.calls = v;
      i = k;
    } else if (field === 3 && wire === 2) {
      const [n, k] = varint(b, j);
      if (k + n > b.length) throw new Error("bad detail");
      h.lastRecordSha256 = new TextDecoder("utf-8", { fatal: true }).decode(b.subarray(k, k + n));
      i = k + n;
    } else {
      i = skipField(b, j, wire);
    }
  }
  return h;
}

const RECORD_STRINGS: Record<number, keyof WireRecord> = {
  2: "requestSha256", 3: "resultSha256", 4: "provider", 5: "isolation", 6: "environment", 7: "policy",
  10: "session", 12: "previousSha256", 13: "recordSha256", 14: "softwareIdentity", 15: "softwareRuleId", 16: "unanswered", 17: "instance",
  18: "isolationQualification", 20: "daemonVersion",
};

// Decodes an UnansweredCall detail (field 1, a RunRecord) by hand, into the record's
// proto3 JSON form, so the record checks exactly as one read off a JSON answer.
function decodeUnanswered(b: Uint8Array): WireRecord | undefined {
  let rec: WireRecord | undefined;
  for (let i = 0; i < b.length; ) {
    const [tag, j] = varint(b, i);
    const field = tag >>> 3;
    const wire = tag & 7;
    if (field === 1) {
      if (wire !== 2) throw new Error("UnansweredCall.record is not length-delimited");
      const [n, k] = varint(b, j);
      if (k + n > b.length) throw new Error("bad detail");
      rec = decodeRecord(b.subarray(k, k + n));
      i = k + n;
    } else if (wire === 0) {
      // A field this client does not know is skipped by its wire type, as Go and Python
      // skip it; every field used to be read as length-delimited, so a scalar a newer
      // daemon adds dropped the record and stopped the session (review, 2026-10-26).
      i = varint(b, j)[1];
    } else if (wire === 2) {
      const [n, k] = varint(b, j);
      if (k + n > b.length) throw new Error("bad detail");
      i = k + n;
    } else if (wire === 1 || wire === 5) {
      i = j + (wire === 1 ? 8 : 4);
      if (i > b.length) throw new Error("bad detail");
    } else {
      throw new Error("unexpected wire type");
    }
  }
  return rec;
}

function decodeRecord(b: Uint8Array): WireRecord {
  const m: Record<string, unknown> = {};
  for (let i = 0; i < b.length; ) {
    const [tag, j] = varint(b, i);
    const field = Math.floor(tag / 8);
    const wire = tag & 7;
    i = j;
    if (wire === 0) {
      const [v, k] = bigVarint(b, i);
      i = k;
      if (field === 1) m.version = Number(v);
      else if (field === 8) m.startedUnixMs = BigInt.asIntN(64, v).toString();
      else if (field === 9) m.endedUnixMs = BigInt.asIntN(64, v).toString();
      else if (field === 11) m.sequence = v.toString();
      else if (field === 19) m.warm = v !== 0n;
    } else if (wire === 2) {
      const [n, k] = varint(b, i);
      if (k + n > b.length) throw new Error("bad length");
      const name = RECORD_STRINGS[field];
      if (name) m[name] = new TextDecoder("utf-8", { fatal: true }).decode(b.subarray(k, k + n));
      i = k + n;
    } else if (wire === 1) {
      i += 8;
    } else if (wire === 5) {
      i += 4;
    } else {
      throw new Error("unexpected wire type");
    }
  }
  return m as WireRecord;
}

/** The error a Connect error body describes, with its plimsoll details restored. */
const CODES: ReadonlySet<string> = new Set<Code>([
  "canceled", "unknown", "invalid_argument", "deadline_exceeded", "not_found", "already_exists", "permission_denied", "resource_exhausted",
  "failed_precondition", "aborted", "out_of_range", "unimplemented", "internal", "unavailable", "data_loss", "unauthenticated",
]);

// The body is whatever the daemon sent, so each field is used only in the shape Connect
// gives it, and a code outside Connect's set is "unknown".
// An answer that is not bound to its request keeps only its code and message; a bound
// one without a NotDispatched detail is marked by the daemon's header (mark).
export function errorFromWire(httpStatus: number, body: WireError | undefined, answer: { bound: boolean; mark?: string | null }): PlimsollError {
  const wire = body !== null && typeof body === "object" && !Array.isArray(body) ? body : undefined;
  // A details list with an element that is not an object (a JSON null, a number) is not a
  // Connect error this client can read; the Go client panicked on a null (finding
  // release-88). Nothing in such an answer is believed, its header mark included: the code
  // is the HTTP status's and the call reads "may have run".
  const details: unknown[] = Array.isArray(wire?.details) ? wire.details : [];
  const unreadable = details.some((d) => d === null || typeof d !== "object" || Array.isArray(d));
  const code: Code =
    unreadable || wire?.code === undefined ? httpStatusCode(httpStatus) : CODES.has(wire.code) ? (wire.code as Code) : "unknown";
  const message = typeof wire?.message === "string" ? wire.message : `HTTP ${httpStatus}`;
  if (!answer.bound) return new PlimsollError(code, `${message} (${NOT_BOUND})`, { answerNotBound: true });
  let notDispatched: Refusal | undefined;
  let capacityLimit: CapacityLimit | undefined;
  let sessionEnded: { reason: SessionEnd; detail: string } | undefined;
  let unanswered: WireRecord | undefined;
  let head: SessionHead | undefined;
  let retryAfterMs: number | undefined;
  let retrySeen = false; // the first RetryInfo that decodes counts, as for every other detail
  for (const d of (unreadable ? [] : details) as { type?: string; value?: string }[]) {
    try {
      const bytes = wireBytes(d.value);
      if (d.type === "plimsoll.v1.NotDispatched") {
        const m = decodeDetail(bytes);
        notDispatched = REFUSAL_NAMES[m.reason] ?? "unknown";
        // The limit a capacity refusal states (finding release-115).
        capacityLimit = CAPACITY_LIMIT_NAMES[m.limit] ?? "unknown";
      } else if (d.type === "plimsoll.v1.SessionEnded") {
        // The detail itself says the session ended, so an unspecified reason is not "open".
        const m = decodeDetail(bytes);
        const reason = sessionEndFromWire(m.reason);
        sessionEnded = { reason: reason === "open" ? "unknown" : reason, detail: m.detail };
      } else if (d.type === "plimsoll.v1.UnansweredCall") {
        unanswered = decodeUnanswered(bytes);
      } else if (d.type === "plimsoll.v1.SessionHeadMismatch") {
        head = decodeHeadMismatch(bytes);
      } else if (d.type === "google.rpc.RetryInfo" && !retrySeen) {
        retryAfterMs = decodeRetryInfo(bytes);
        retrySeen = true;
      }
    } catch {
      // An undecodable detail states nothing; in particular not that nothing ran.
    }
  }
  if (notDispatched === undefined && !unreadable && answer.mark) {
    const named = REFUSAL_NAMES.find((r) => r !== "unknown" && r === answer.mark);
    if (named) notDispatched = named;
  }
  // The wait is believed only beside the capacity mark (the constructor drops it elsewhere).
  const opts = { notDispatched, capacityLimit, retryAfterMs, sessionEnded, unanswered: notDispatched ? undefined : unanswered };
  // The ownership refusals of a session's run, close or attach (protocol 6): reason
  // permission is a stale worker; reason request with the daemon's constant text is a
  // checkpoint that is not the head: an attach's, or, with the daemon's head as a
  // SessionHeadMismatch detail (protocol 8), a call's.
  if (code === "failed_precondition" && !sessionEnded && notDispatched === "permission") return new StaleOwnerError(message, opts);
  if (code === "failed_precondition" && !sessionEnded && notDispatched === "request" && message === CHECKPOINT_MISMATCH_TEXT) {
    return head ? new HeadMismatchError(message, head, opts) : new CheckpointMismatchError(message, opts);
  }
  return new PlimsollError(code, message, opts);
}

// Connect's mapping for a response without a Connect error body.
function httpStatusCode(status: number): Code {
  switch (status) {
    case 400:
      return "internal";
    case 401:
      return "unauthenticated";
    case 403:
      return "permission_denied";
    case 404:
      return "unimplemented";
    case 429:
    case 502:
    case 503:
    case 504:
      return "unavailable";
    default:
      return "unknown";
  }
}
