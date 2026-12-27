// Checks made before anything is sent, as the Go package sandbox makes them
// (ValidateRequest, ValidateProjectRequest, ValidateCellRequest) and the Python client's
// _validate.py: a request the daemon would refuse is refused here instead, so it never
// leaves the process. Every limit and grammar is read from the generated wire tables
// (tables.gen.ts), never copied. A failure is a PlimsollError of code invalid_argument,
// marked not dispatched with reason request. The shared payload cases
// (internal/clientcases/testdata/inputs.json) hold this client to the same verdicts as the
// Go and Python ones.

import { PlimsollError } from "./errors.ts";
import {
  FLOORS,
  MAX_CODE_BYTES,
  MAX_PROJECT_ARTIFACTS,
  MAX_PROJECT_BYTES,
  MAX_PROJECT_FILES,
  MAX_PROJECT_PATH_BYTES,
  MAX_PROJECT_STEP_BYTES,
  MAX_PROJECT_STEPS,
  TRACE_ID_PATTERN,
} from "./tables.gen.ts";

const TRACE_ID = new RegExp(TRACE_ID_PATTERN);

type File = { path: string; content: string };

function invalid(message: string): PlimsollError {
  return new PlimsollError("invalid_argument", `plimsoll: invalid request: ${message}`, { notDispatched: "request" });
}

// A string's UTF-8 length, which the limits count. A lone surrogate, which has no UTF-8
// form, is refused here too, before it is counted.
function utf8Bytes(s: unknown, what: string): number {
  if (typeof s !== "string") throw invalid(`${what} must be a string`);
  if (!s.isWellFormed()) throw invalid(`${what} is not well-formed text (a lone surrogate)`);
  return Buffer.byteLength(s, "utf8");
}

/** A request's floor as the wire states it: undefined for none, else process, container, kernel or vm. An empty text,
 * which a setting with nothing after it gives, is refused: the run would have no floor with nothing saying so. */
export function floor(minimum: unknown): (typeof FLOORS)[number] | undefined {
  if (minimum === undefined) return undefined;
  if (!(FLOORS as readonly unknown[]).includes(minimum)) throw invalid("minimum isolation must be process, container, kernel, or vm");
  return minimum as (typeof FLOORS)[number];
}

/**
 * A request's trace ID: undefined for none. The daemon drops one outside
 * [A-Za-z0-9._:-]{1,64} silently, which would leave a caller believing its logs
 * correlate, so it is refused here instead.
 */
export function traceId(tid: unknown): string | undefined {
  if (tid === undefined || tid === "") return undefined;
  if (typeof tid !== "string" || !TRACE_ID.test(tid)) throw invalid("trace ID must be 1 to 64 characters of [A-Za-z0-9._:-]");
  return tid;
}

/** A snippet's or a cell's code: present, without NUL, at most MAX_CODE_BYTES. */
export function code(c: unknown): string {
  const n = utf8Bytes(c, "code");
  if (n === 0) throw invalid("code is required");
  if ((c as string).includes("\0")) throw invalid("code must be valid UTF-8 without NUL bytes");
  if (n > MAX_CODE_BYTES) throw invalid(`code exceeds ${MAX_CODE_BYTES} bytes`);
  return c as string;
}

// Go requires path.Clean(name) == name, not "." or "..", not absolute, not escaping, with
// no control character or backslash. Clean leaves a name alone exactly when no segment is
// empty, "." or "..", which is the check below.
function projectPath(kind: string, name: unknown): string {
  if (utf8Bytes(name, `${kind} path`) > MAX_PROJECT_PATH_BYTES) throw invalid(`${kind} path exceeds ${MAX_PROJECT_PATH_BYTES} bytes`);
  const s = name as string;
  const unsafe =
    s === "" ||
    s.split("/").some((seg) => seg === "" || seg === "." || seg === "..") ||
    s.includes("\\") ||
    [...s].some((ch) => {
      const c = ch.codePointAt(0)!;
      return c < 0x20 || (c >= 0x7f && c <= 0x9f);
    });
  if (unsafe) throw invalid(`unsafe ${kind} path ${JSON.stringify(s)}`);
  return s;
}

function list(v: unknown, what: string): unknown[] {
  if (!Array.isArray(v)) throw invalid(`${what} must be an array`);
  return v;
}

/** The files a project or a cell writes into the work directory, in their wire form. */
export function files(v: unknown): File[] {
  const given = list(v, "files");
  if (given.length > MAX_PROJECT_FILES) throw invalid(`too many files (max ${MAX_PROJECT_FILES})`);
  let total = 0;
  const seen = new Set<string>();
  const out: File[] = [];
  for (const f of given) {
    if (f === null || typeof f !== "object") throw invalid("files must be an array of { path, content }");
    const { path, content } = f as { path: unknown; content: unknown };
    projectPath("file", path);
    if (typeof content !== "string") throw invalid(`file ${JSON.stringify(path)} content must be a string: the protocol carries text files only`);
    const size = utf8Bytes(content, `file ${JSON.stringify(path)} content`);
    if (seen.has(path as string)) throw invalid(`duplicate file path ${JSON.stringify(path)}`);
    seen.add(path as string);
    if (size > MAX_PROJECT_BYTES - total) throw invalid(`files exceed ${MAX_PROJECT_BYTES} bytes`);
    total += size;
    out.push({ path: path as string, content });
  }
  return out;
}

/** A project's steps, files and artifacts, in their wire form. */
export function project(req: { files?: unknown; steps?: unknown; artifacts?: unknown }): { files: File[]; steps: string[]; artifacts: string[] } {
  const steps = list(req.steps, "steps");
  if (steps.length === 0) throw invalid("at least one step is required");
  if (steps.length > MAX_PROJECT_STEPS) throw invalid(`too many steps (max ${MAX_PROJECT_STEPS})`);
  steps.forEach((s, i) => {
    const n = utf8Bytes(s, `step ${i}`);
    if ((s as string).includes("\0")) throw invalid(`step ${i} must be valid UTF-8 without NUL bytes`);
    if (n > MAX_PROJECT_STEP_BYTES) throw invalid(`step ${i} exceeds ${MAX_PROJECT_STEP_BYTES} bytes`);
  });
  const fileList = files(req.files ?? []);
  const artifacts = list(req.artifacts ?? [], "artifacts");
  if (artifacts.length > MAX_PROJECT_ARTIFACTS) throw invalid(`too many artifacts (max ${MAX_PROJECT_ARTIFACTS})`);
  const seen = new Set<string>();
  for (const a of artifacts) {
    projectPath("artifact", a);
    if (seen.has(a as string)) throw invalid(`duplicate artifact path ${JSON.stringify(a)}`);
    seen.add(a as string);
  }
  return { files: fileList, steps: [...(steps as string[])], artifacts: [...(artifacts as string[])] };
}
