// The proto3 JSON forms of plimsoll.v1 messages this client sends and reads
// (proto/plimsoll/v1/sandbox.proto). Field names are protobuf's lowerCamelCase
// JSON names; bytes are base64; 64-bit integers arrive as strings; enums as their
// names; a field at its zero value is omitted, which is why everything read is
// optional.

export type WireSoftwareRule = { mode: string; identities: string[] };

export type WireJavaScriptRun = { code: string; grantProfile?: string };

export type WireProjectRun = {
  files?: { path: string; content: string }[];
  steps?: string[];
  artifacts?: string[];
  grantProfile?: string;
};

export type WireEnvelope = {
  protocol: number;
  minimumIsolation?: string;
  traceId?: string;
  timeoutMs?: number;
  softwareRule?: WireSoftwareRule;
  /** Run only, with a cell: the daemon may run it in a waiting pool member. */
  preferWarm?: boolean;
};

/** A session's call to its interpreter (sessions.md, "Interpreters"). */
export type WireCellRun = { language: string; code: string; files?: { path: string; content: string }[] };

export type WireRunRequest = WireEnvelope & { javascript?: WireJavaScriptRun; project?: WireProjectRun; cell?: WireCellRun; files?: WireFilesRun };

/**
 * A session call: the run request with the session ID and the head the call expects to run
 * on (the current ownership generation, the count of calls and the last record's digest);
 * the daemon runs it only on that head (protocol 8).
 */
export type WireSessionRunRequest = WireRunRequest & { sessionId: string; head: WireSessionCheckpoint };

export type WireRecord = {
  version?: number;
  requestSha256?: string;
  resultSha256?: string;
  provider?: string;
  isolation?: string;
  environment?: string;
  policy?: string;
  startedUnixMs?: string | number;
  endedUnixMs?: string | number;
  session?: string;
  sequence?: string | number;
  previousSha256?: string;
  unanswered?: string;
  softwareIdentity?: string;
  softwareRuleId?: string;
  instance?: string;
  isolationQualification?: string;
  warm?: boolean;
  daemonVersion?: string;
  recordSha256?: string;
};

export type WireAdvice = {
  pattern?: string;
  severity?: string;
  remedy?: string;
  method?: string;
  route?: string;
  detail?: string;
  suggestedMethod?: string;
  suggestedRoute?: string;
  extraCalls?: number;
  addedLatencyMs?: string | number;
  bytesMoved?: string | number;
};

export type WireJavaScriptResult = {
  stdout?: string;
  stderr?: string;
  exitCode?: number;
  timedOut?: boolean;
  stdoutTruncated?: boolean;
  stderrTruncated?: boolean;
  advice?: WireAdvice[];
};

export type WireStepResult = {
  command?: string;
  stdout?: string;
  stderr?: string;
  exitCode?: number;
  timedOut?: boolean;
  durationMs?: string | number;
  stdoutTruncated?: boolean;
  stderrTruncated?: boolean;
};

export type WireProjectResult = {
  steps?: WireStepResult[];
  outcome?: string | number;
  artifacts?: { path?: string; content?: string }[];
  outcomeDetail?: string;
  artifactsTruncated?: boolean;
  advice?: WireAdvice[];
};

export type WireCellResult = {
  stdout?: string;
  stderr?: string;
  exitCode?: number;
  timedOut?: boolean;
  stdoutTruncated?: boolean;
  stderrTruncated?: boolean;
  interpreterStarted?: boolean;
  interpreterEnded?: boolean;
};

/** A file call's request (FilesRun), in its JSON form: paths and contents are base64. */
export type WireFilesRun = {
  scope?: string | number;
  stat?: { path?: string };
  read?: { path?: string; offset?: string | number; maxBytes?: number };
  write?: { path?: string; content?: string; mode?: string | number; makeParents?: boolean };
  list?: { path?: string; recursive?: boolean; match?: string; after?: string; budgetBytes?: number };
  readMany?: { paths?: string[]; maxBytesEach?: number; budgetBytes?: number };
  makeDir?: { path?: string; parents?: boolean };
  remove?: { path?: string; dir?: boolean };
  rename?: { fromPath?: string; toPath?: string; replace?: boolean };
  join?: { path?: string; pieces?: string[]; mode?: string | number; makeParents?: boolean; sha256?: string };
};

/** A file call's result (FilesResult), in its JSON form. */
export type WireFilesResult = {
  outcome?: string | number;
  error?: string | number;
  errno?: string;
  stat?: { type?: string | number; size?: string | number; mode?: number };
  read?: { content?: string; sizeAtOpen?: string | number };
  write?: { written?: string | number };
  list?: { entries?: { path?: string; type?: string | number; size?: string | number }[]; more?: boolean };
  readMany?: { items?: { error?: string | number; errno?: string; content?: string; sizeAtOpen?: string | number }[]; more?: boolean };
  makeDir?: Record<string, never>;
  remove?: Record<string, never>;
  rename?: Record<string, never>;
  join?: { written?: string | number };
};

export type WireRunResponse = {
  sandbox?: string;
  isolation?: string;
  durationMs?: string | number;
  record?: WireRecord;
  softwareIdentity?: string;
  environment?: string;
  instance?: string;
  warm?: boolean;
  isolationQualification?: string;
  daemonVersion?: string;
  javascript?: WireJavaScriptResult;
  project?: WireProjectResult;
  module?: unknown;
  cell?: WireCellResult;
  files?: WireFilesResult;
};

export type WireRepeatHint = { count?: number; after?: number; requestSha256?: string; resultSha256?: string };

export type WireSessionRunResponse = { run?: WireRunResponse; ended?: string | number; endDetail?: string; repeatHint?: WireRepeatHint };

export type WirePayloadEnvironment = { identity?: string; maxTimeoutMs?: number; softwareIdentity?: string; languages?: string[] };

export type WireDescribeResponse = {
  sandbox?: string;
  isolation?: string;
  supportsProject?: boolean;
  supportsJavascriptGrants?: boolean;
  supportsProjectGrants?: boolean;
  supportsModule?: boolean;
  protocol?: number;
  javascriptEnvironment?: WirePayloadEnvironment;
  projectEnvironment?: WirePayloadEnvironment;
  moduleEnvironment?: WirePayloadEnvironment;
  resources?: { memoryMb?: number; cpus?: number; pids?: number; diskMb?: number };
  policy?: string;
  supportsSessions?: boolean;
  sessionLifetimeMs?: number;
  sessionIdleTimeoutMs?: number;
  maxSessionsPerCaller?: number;
  maxSessionsPerOwner?: number;
  sessionEnvironment?: WirePayloadEnvironment;
  sessionPool?: number;
  isolationQualification?: string;
};

export type WireOpenSessionRequest = {
  protocol: number;
  minimumIsolation?: string;
  traceId?: string;
  lifetimeMs?: number;
  idleTimeoutMs?: number;
  softwareRule?: WireSoftwareRule;
  languages?: string[];
  owner?: string;
  warmOnly?: boolean;
  /** Keep no call's answer for a takeover (protocol 8): the daemon then retains no output. */
  keepNoAnswer?: boolean;
  /** Ask for the repeat hint on the session's answers; the operator must enable it too. */
  repeatHint?: boolean;
};

export type WireOpenSessionResponse = {
  generation?: string | number;
  /** The floor and software rule the open sent, as the daemon keeps them. */
  minimumIsolation?: string;
  softwareRule?: WireSoftwareRule;
  sessionId?: string;
  session?: string;
  sandbox?: string;
  isolation?: string;
  expiresUnixMs?: string | number;
  idleTimeoutMs?: number;
  softwareIdentity?: string;
  isolationQualification?: string;
  /** The scopes the session takes file calls in (protocol 9), as enum names; informational. */
  fileScopes?: unknown[];
  /** The session's work folder, the folder a WORK path resolves from. */
  workDir?: string;
  /** The streak at which the session's answers carry the repeat hint, 0 or absent for none. */
  repeatHintAfter?: number;
};

export type WireCloseSessionRequest = { protocol: number; sessionId: string; generation: string };

/** A session's public chain head, the uint64s as decimal strings (plimsoll.v1.SessionCheckpoint). */
export type WireSessionCheckpoint = { generation?: string | number; calls?: string | number; lastRecordSha256?: string };

export type WireAttachSessionRequest = { protocol: number; session: string; checkpoint: WireSessionCheckpoint; traceId?: string; lostRequestSha256?: string };

/** lostAnswer comes only beside lostRecord: the lost call's answer, when the daemon kept it (protocol 8). */
export type WireAttachSessionResponse = {
  sessionInfo?: WireOpenSessionResponse;
  checkpoint?: WireSessionCheckpoint;
  lostRecord?: WireRecord;
  lostAnswer?: WireRunResponse;
};

export type WireCloseSessionResponse = {
  session?: string;
  calls?: string | number;
  lastRecordSha256?: string;
  ended?: string | number;
};

/** A Connect error body: https://connectrpc.com/docs/protocol#error-end-stream */
export type WireError = {
  code?: string;
  message?: string;
  details?: { type?: string; value?: string }[];
};

// At most 20 digits: a 64-bit number has no more, and the test stays one short pass.
const WHOLE_DECIMAL = /^-?(?:0|[1-9][0-9]{0,19})$/;

/**
 * Reads an integer field of the daemon's answer: a JSON number that is a safe integer, or a
 * string that is one whole decimal (an optional minus and digits with no leading zero, the
 * form every client writes), within [lo, hi]. Anything else ("5 6", "5,", "5" and a zero
 * byte, "05", " 5", "5.0", "5e0", "0x5") is not read: undefined, never a value read from its
 * leading digits or by BigInt's and Number's looser grammars. Absent is 0. Go reads integer
 * strings the same way (record.UnmarshalJSON), where protojson alone reads "5 6" as 5
 * (finding release-90).
 */
export function wholeInt(v: unknown, [lo, hi]: readonly [bigint, bigint]): bigint | undefined {
  let n: bigint | undefined;
  if (v === undefined || v === null) n = 0n;
  else if (typeof v === "number" && Number.isSafeInteger(v)) n = BigInt(v);
  else if (typeof v === "string" && WHOLE_DECIMAL.test(v)) n = BigInt(v);
  return n !== undefined && n >= lo && n <= hi ? n : undefined;
}

/** The ranges of the protobuf integer kinds, for wholeInt. */
export const UINT32: readonly [bigint, bigint] = [0n, (1n << 32n) - 1n];
export const INT32: readonly [bigint, bigint] = [-(1n << 31n), (1n << 31n) - 1n];
export const UINT64: readonly [bigint, bigint] = [0n, (1n << 64n) - 1n];
export const INT64: readonly [bigint, bigint] = [-(1n << 63n), (1n << 63n) - 1n];

/** A bytes field that is not base64 text: the answer is not the protocol's. */
export class WireShapeError extends Error {}

/**
 * Decodes a bytes field of the daemon's answer. Only a string (or an absent field) is
 * accepted: the answer is parsed JSON, and Buffer.from given an object with a
 * "length" allocates that many bytes and reads each index, so a 30-byte
 * {"length":2000000000} would cost 2 GB and a blocked event loop past the
 * response's 32 MiB cap (security scan, 2026-10-27).
 *
 * The text must be base64 throughout, standard or URL-safe, padded or not, as protobuf
 * JSON and Connect error details may carry it, and as the Python client reads it:
 * Buffer.from skips any character outside the alphabet, so "CAY!" read as "CAY", and a
 * refusal detail with a stray character marked a call nothing ran in where the Go and
 * Python clients believe nothing of the detail (finding hunt-quality-93).
 *
 * The padding is counted off the end, not stripped with a pattern: /=+$/ is tried from
 * every "=" of a run that is not at the end, so an answer holding a million "=" and one
 * letter took minutes on one synchronous call that no deadline can cut (finding
 * hunt-security-35). The alphabet test left is one anchored character class: one pass.
 */
export function wireBytes(v: unknown): Buffer {
  if (v === undefined || v === null) return Buffer.alloc(0);
  if (typeof v !== "string") throw new WireShapeError(`a bytes field holds a ${Array.isArray(v) ? "list" : typeof v}, not base64 text`);
  const core = v.slice(0, v.length - trailing(v, "="));
  // Node's base64 decoder reads both alphabets, as Python's does with its URL-safe
  // characters translated.
  if (!/^[A-Za-z0-9+/_-]*$/.test(core) || core.length % 4 === 1) throw new WireShapeError("a bytes field is not base64 text");
  return Buffer.from(core, "base64");
}

// One character class each, repeated, with the padding counted off the end: a repeated group
// of four (the form used before 2026-12-15) ran out of V8's backtracking stack, throwing
// RangeError on any field over 3,355,435 bytes (4,473,916 base64 characters).
const B64_STD = /^[A-Za-z0-9+/]*$/;
const B64_URL = /^[A-Za-z0-9_-]*$/;

/**
 * Decodes a bytes field of a message (a result's output, a file's content), by protojson's
 * rule (google.golang.org/protobuf v1.36, unmarshalBytes), which the Go and Rust clients
 * follow: the URL-safe alphabet when the text holds - or _, else the standard one, never
 * both; padded when its length is a multiple of four, else unpadded; a carriage return or
 * line feed anywhere is skipped, as Go's decoder skips them. So "Mgo==" (a pad too many),
 * "Mg=" (one short) and "+_" (both alphabets) are refused, as every client refuses them
 * (the differential hunt of 2026-12-10). A Connect error detail keeps wireBytes.
 */
export function wireFieldBytes(v: unknown): Buffer {
  if (v === undefined || v === null) return Buffer.alloc(0);
  if (typeof v !== "string") throw new WireShapeError(`a bytes field holds a ${Array.isArray(v) ? "list" : typeof v}, not base64 text`);
  const url = v.includes("-") || v.includes("_");
  const core = v.replace(/[\r\n]/g, "");
  const pads = trailing(core, "=");
  const body = core.slice(0, core.length - pads);
  // Padded (the text's length a multiple of four): whole groups of four, the last ending in at
  // most two pads. Unpadded: no pad, and no group of one character, which encodes no byte. A
  // pad anywhere but the end stays in body and fails the alphabet.
  const ok = v.length % 4 === 0 ? core.length % 4 === 0 && pads <= 2 : pads === 0 && core.length % 4 !== 1;
  if (!ok || !(url ? B64_URL : B64_STD).test(body)) throw new WireShapeError("a bytes field is not base64 text");
  return Buffer.from(body, "base64");
}

/**
 * The first key an object of a JSON text gives twice, counting a field's proto name
 * (request_sha256) as its JSON name (requestSha256), or undefined: the field's JSON name, the
 * key it was given under first and the key it is given under again (the same key, or its
 * other name). JSON.parse keeps the last
 * of two, where Go's protojson ("duplicate field"), the Python client and the Rust client
 * refuse the text: two readers could believe two values for one field, and a record sealed
 * over the second was believed here alone (the differential hunt of 2026-12-10). The text
 * must already have parsed; one pass, each key decoded once. plimsoll's messages hold no
 * map, so every object's keys are field names.
 */
export function repeatedKey(text: string): { field: string; first: string; again: string } | undefined {
  const objects: (Map<string, string> | null)[] = [];
  let expectKey = false;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 0x22) {
      let j = i + 1;
      for (;;) {
        const d = text.charCodeAt(j);
        if (d === 0x5c) j += 2;
        else if (d === 0x22 || Number.isNaN(d)) break;
        else j++;
      }
      const top = objects[objects.length - 1];
      if (expectKey && top) {
        const key = JSON.parse(text.slice(i, j + 1)) as string;
        const name = key.replace(/_([a-z])/g, (_m, ch: string) => ch.toUpperCase()).replace(/_/g, "");
        const first = top.get(name);
        if (first !== undefined) return { field: name, first, again: key };
        top.set(name, key);
        expectKey = false;
      }
      i = j;
    } else if (c === 0x7b) {
      objects.push(new Map());
      expectKey = true;
    } else if (c === 0x5b) {
      objects.push(null);
      expectKey = false;
    } else if (c === 0x7d || c === 0x5d) {
      objects.pop();
      expectKey = false;
    } else if (c === 0x2c) {
      expectKey = !!objects[objects.length - 1];
    }
  }
  return undefined;
}

/** How many times ch (one UTF-16 unit) ends s, counted from the end in one pass. */
export function trailing(s: string, ch: string): number {
  const c = ch.charCodeAt(0);
  let n = 0;
  while (n < s.length && s.charCodeAt(s.length - 1 - n) === c) n++;
  return n;
}
