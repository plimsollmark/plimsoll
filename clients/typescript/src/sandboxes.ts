// The piece both add-ons share: one sandbox per conversation, behind a key the
// application supplies (a conversation id, a Mastra thread id): warm at the start
// of a turn without blocking, reuse for every executeCode call, dispose when the
// conversation goes to sleep.
//
// On a daemon that keeps sessions (Describe's supportsSessions: docker with a
// project image, openshell) a key holds one plimsoll session, and every call is a
// cell: code run in an interpreter the session keeps alive, so variables and
// loaded data survive between calls as they do in a notebook, and the files a call
// is given or writes stay in the work directory. On any other daemon, and for a
// call without a key, each call is one cell the daemon runs by itself (runCell), in a
// sandbox of its own: nothing persists. The tool's output says which, so the model is
// never told state survived when it did not. The call asks for a sandbox the daemon
// keeps ready (preferWarm, unless sessions is "never"): on a daemon with a warm pool a
// waiting one that has run nothing answers it and is deleted after; otherwise, and
// when none is waiting, the daemon runs it in a sandbox made for it, through a runner
// that prints the last expression the same way. A daemon without projects (wasm) runs
// it as a JavaScript snippet, and this instance refuses Python and files there before
// sending anything.
//
// Whether earlier state exists is something only the sandbox knows: this instance
// forgets a key when it is disposed or idles out, and a conversation that resumes
// in another process starts with a new instance. So a call says what is new rather
// than what was lost: freshInterpreter whenever its interpreter just started,
// freshSandbox whenever it is the first answered call in a newly opened sandbox,
// the conversation's first call included.
//
// Every kept sandbox holds one of the daemon's session slots, which every user of an
// app that shares one token draws on. So a key names the user it belongs to, and this
// instance holds at most maxSessionsPerOwner sandboxes per user (and maxSessions in
// all, when set): a conversation over the cap first closes the least recently used
// sandbox with no call in flight, whose next call then says freshSandbox. These caps
// count what this instance holds. Every open also names its owner (as a keyed digest),
// so a daemon with SANDBOX_MAX_SESSIONS_PER_OWNER does the same across every process
// of the app: a session it closes there refuses its next call as replaced, and the
// call runs once more in a new sandbox, saying freshSandbox.

import { createHash } from "node:crypto";

import { callerSignal, PlimsollClient, type Info, type Isolation, type Language, type ProjectResult, type Session } from "./client.ts";
import { PlimsollError, type Refusal } from "./errors.ts";
import { GRANTED_CELL, PYTHON_GRANT_PROVIDERS, SNIPPET_CELL } from "./granted.gen.ts";
import type { RunRecord } from "./record.ts";

export type SessionMode = "auto" | "always" | "never";

/** The languages a tool offers, the first being the default. */
export type ToolLanguages = readonly [Language, ...Language[]];

export const DEFAULT_LANGUAGES: ToolLanguages = ["python", "javascript"];

/**
 * Which sandbox a call uses, from the application, never from a model's tool call. A
 * conversation names its owner, the user it belongs to, whom maxSessionsPerOwner
 * counts; a string names no owner and counts only against
 * maxSessions.
 */
export type SandboxKey = string | { owner: string; conversation: string };

// One string per key: JSON keeps a pair from aliasing another pair, or a string key,
// as a separator could.
function keyId(key: SandboxKey): string {
  const parts = typeof key === "string" ? [key] : key && typeof key === "object" ? [key.owner, key.conversation] : [];
  if (parts.length === 0 || parts.some((p) => typeof p !== "string" || p === "")) {
    throw new PlimsollError("invalid_argument", "plimsoll: a sandbox key is a nonempty string, or a nonempty owner and conversation", { notDispatched: "request" });
  }
  return JSON.stringify(parts);
}

const ownerOf = (key: SandboxKey): string | undefined => (typeof key === "string" ? undefined : key.owner);

const errorText = (e: unknown): string => (e instanceof Error ? e.message : String(e));

// Refusal reasons that can mean the daemon is no longer the one the cached Describe
// described.
const DAEMON_CHANGED: ReadonlySet<Refusal> = new Set<Refusal>(["unsupported", "environment", "protocol", "isolation"]);

// Runs a stage before the code is sent to a sandbox (resolving the key, building the
// client, the Describe, opening the sandbox). Whatever fails there ran nothing, so the
// stage decides the mark, not the error's class: a transport error, a proxy's 503 or
// the client's own check of an open is as much a refusal as the daemon's. A mark already
// given is kept, with its code; an unmarked failure is marked reason environment, the
// rule the Python CodeExecutor applies to a failed Describe.
async function beforeDispatch<T>(stage: () => T | Promise<T>): Promise<T> {
  try {
    return await stage();
  } catch (e) {
    if (e instanceof PlimsollError && e.notDispatched) throw e;
    if (e instanceof PlimsollError) {
      throw new PlimsollError(e.code, e.message, { notDispatched: "environment", sessionEnded: e.sessionEnded, result: e.result, cause: e });
    }
    throw new PlimsollError("unknown", errorText(e), { notDispatched: "environment", cause: e });
  }
}

// Puts whether the code ran at the front of the error's message, once. Every stage
// before dispatch runs in beforeDispatch, so an error that is not a PlimsollError came
// from the dispatch or after it: the code may have run, and it is wrapped unmarked.
function saysWhetherItRan(e: unknown): PlimsollError {
  const err = e instanceof PlimsollError ? e : new PlimsollError("unknown", errorText(e), { cause: e });
  const lead = err.notDispatched ? `Nothing ran (${err.notDispatched}): ` : "The code may have run, and there is no checked answer for it: ";
  if (!err.message.startsWith(lead)) err.message = lead + err.message;
  return err;
}

function canceledBeforeSent(signal: AbortSignal): PlimsollError {
  return new PlimsollError("canceled", "plimsoll: the call was canceled before it was sent", { notDispatched: "request", cause: signal.reason });
}

// The promise, or a not-dispatched refusal as soon as the signal aborts: the call stops
// waiting, and whatever it waited for goes on.
function untilAborted<T>(p: Promise<T>, signal: AbortSignal | undefined): Promise<T> {
  if (!signal) return p;
  if (signal.aborted) return Promise.reject(canceledBeforeSent(signal));
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(canceledBeforeSent(signal));
    signal.addEventListener("abort", onAbort, { once: true });
    p.then(resolve, reject).finally(() => signal.removeEventListener("abort", onAbort));
  });
}

/** @internal The first 12 hex digits of the key's SHA-256: names it in a log line without its IDs. */
export function keyDigest(key: SandboxKey): string {
  return createHash("sha256").update(keyId(key), "utf8").digest("hex").slice(0, 12);
}

export type CodeSandboxesOptions = {
  /**
   * The daemon's client, or a function that builds it on first use: a
   * module-level tool can then be declared before its environment is read
   * (a host that loads modules at deploy time has no runtime secrets then).
   */
  client: PlimsollClient | (() => PlimsollClient);
  /**
   * "auto" (default) keeps a session per key when the daemon supports sessions,
   * else runs each call fresh. "always" fails when it does not; "never" always
   * runs fresh, and never in a sandbox the daemon kept ready (no preferWarm).
   */
  sessions?: SessionMode;
  /** The languages the tool offers, the first being the default. Default python, then javascript. */
  languages?: ToolLanguages;
  /**
   * The weakest tier a run accepts; checked before dispatch and on the answer. Default
   * kernel (a verified gVisor runtime), the weakest tier fit for hostile code; set
   * "container" for local development against an ordinary docker daemon.
   */
  minimumIsolation?: Exclude<Isolation, "none">;
  /** Per-call budget. */
  timeoutMs?: number;
  /** Asked of the daemon when a session opens; the daemon's own caps apply. */
  sessionLifetimeMs?: number;
  sessionIdleTimeoutMs?: number;
  /**
   * Close a key's session after this long without a call, so a conversation
   * that never reaches its dispose hook does not hold a daemon slot until the
   * session's lifetime ends. Default 10 minutes; 0 never; at most 2147483647 (about 24.8
   * days, the longest delay a timer holds).
   */
  idleCloseMs?: number;
  /**
   * Sandboxes one owner may hold in this instance. Default 3: a person rarely works in
   * more than a few conversations at once, and the conversation whose sandbox is closed
   * loses its variables and files, never an answer (its next call says freshSandbox).
   * 0 = no cap. It counts this instance only; for an app running as many processes
   * (serverless functions, several workers), set the daemon's
   * SANDBOX_MAX_SESSIONS_PER_OWNER, which counts them all.
   */
  maxSessionsPerOwner?: number;
  /**
   * Sandboxes this instance holds across owners, closed the same way: the share of
   * the daemon's SANDBOX_MAX_SESSIONS this app may take, which only the operator knows.
   * Default 0, no cap of its own. A daemon at its cap refuses the open (not dispatched,
   * reason capacity); closing an idle sandbox then is not done for you, because the
   * daemon gives the same refusal for its rate limit, which a close does not help.
   */
  maxSessions?: number;
  /** Characters of stdout and of stderr returned to the model: of a longer one its start and its end, with a line between them that says how many were left out, and a last line when the program wrote more than the 64 KiB the daemon keeps. Default 16,000; Infinity for no limit here. */
  maxOutputChars?: number;
  /**
   * Called when closing a sandbox fails. A "data_loss" error here means the
   * daemon counted calls this client has no answer for: a call that ended
   * without one (an abort, a timeout, a dropped connection, a proxy's error),
   * or, if none did, someone else holding the session ID. Default: console.warn, naming
   * the key only by a digest, since a key can hold a user's ID. The error never
   * contains the session ID. A callback that throws, or returns a promise that
   * rejects, is logged the same way; it never stops a close or the next open.
   */
  onCloseError?: (key: SandboxKey, err: unknown) => void;
  /**
   * Called with every run record this instance checked: an answered call's, and the one
   * a session call that may have run carries on its error. The tool's result gives the
   * model only the record's digest, so this is where an application keeps the receipt
   * (a store, a signer). Never called for a refusal: nothing ran. A callback that
   * throws, or returns a promise that rejects, is logged; it never changes the result.
   */
  onRecord?: (record: RunRecord, key: SandboxKey | undefined) => void | Promise<void>;
};

/**
 * The grant a tool's every call carries, chosen by the application, never by a model's
 * tool call: the name of a grant profile the operator configured on the daemon
 * (PLIMSOLL_GRANTS_FILE), and the description of its API that plimsoll-specgen wrote for
 * that profile (-emit description), which the tool shows its model.
 */
export type ToolGrant = { profile: string; apiDescription: string };

/** The most characters of an API description a tool takes: it travels in every model request (about 8,000 tokens). */
export const MAX_API_DESCRIPTION_CHARS = 32_000;

/**
 * What the daemon's Describe said a granted tool can do, read once when the tool is
 * built: the languages whose code can call the API there (JavaScript wherever a granted
 * project or snippet runs; Python too where every project step gets the broker's socket,
 * PYTHON_GRANT_PROVIDERS), and whether calls run as snippets (a daemon without projects).
 */
export type GrantPlan = ToolGrant & { provider: string; languages: Language[]; snippets: boolean };

const LANGUAGE_NAMES: Record<Language, string> = { python: "Python", javascript: "JavaScript" };

/** Said after a granted call that may have run. */
export const GRANTED_MAY_HAVE_RUN = "It may have called the API too, as many times as the run's call budget allows; it was not retried.";
/** Said after a granted call's permission refusal: the daemon's words name the profile; these say whose it is to fix. */
export const GRANT_PERMISSION_NOTE =
  "The API this tool is set up to call is not available to it, so nothing ran: the grant profile is unknown to the daemon, or this caller is not on it. " +
  "That is the operator's to fix; do not retry, and tell the user the API could not be reached.";

/** Why code in language cannot call the API on the daemon plan describes, and what to write instead. */
export function grantRefusal(plan: GrantPlan, language: Language): string {
  const others = plan.languages.map((l) => LANGUAGE_NAMES[l]);
  const instead = others.length ? ` Write the program in ${others.join(" or ")}.` : "";
  const why =
    language === "python"
      ? plan.snippets
        ? `the daemon (provider ${plan.provider}) runs JavaScript snippets only`
        : `its provider (${plan.provider}) gives a Python step no way to reach plimsoll's broker`
      : `the daemon's project image (provider ${plan.provider}) states no ${LANGUAGE_NAMES[language]} interpreter`;
  return `plimsoll: ${LANGUAGE_NAMES[language]} code cannot call the API on this sandbox: ${why}; nothing ran.${instead}`;
}

/**
 * The languages a granted tool offers: the application's, less those whose code cannot
 * call the API on the daemon plan describes, so the model is never offered a language
 * that would be refused. None of them left is the application's mistake, said at once.
 */
export function offeredForGrant(languages: ToolLanguages, plan: GrantPlan): ToolLanguages {
  const kept = languages.filter((l) => plan.languages.includes(l));
  if (kept.length === 0) {
    throw new PlimsollError(
      "invalid_argument",
      `plimsoll: this tool's code is to call the API of grant profile ${JSON.stringify(plan.profile)}, and on this daemon none of ${languages.join(", ")} can: ${grantRefusal(plan, languages[0])}`,
      { notDispatched: "request" },
    );
  }
  return kept as unknown as ToolLanguages;
}

/** Refuses a grant given to a tool factory that keeps state; the granted one is named. */
export function refuseGrant(opts: object, granted: string): void {
  if ((opts as { grant?: unknown }).grant !== undefined) {
    throw new PlimsollError("invalid_argument", `plimsoll: this tool keeps state between calls, which a granted call cannot have; build a granted tool with ${granted}`, {
      notDispatched: "request",
    });
  }
}

function grantPlanOf(grant: ToolGrant, info: Info): GrantPlan {
  const noRun = (why: string) =>
    new PlimsollError("unimplemented", `plimsoll: ${why}, so no call of this tool can carry grant profile ${JSON.stringify(grant.profile)}; nothing ran`, {
      notDispatched: "unsupported",
    });
  if (!info.supportsProject) {
    if (!info.supportsJavaScriptGrants) throw noRun(`the daemon's provider (${info.sandbox}) runs no projects and grants no snippet`);
    return { ...grant, provider: info.sandbox, languages: ["javascript"], snippets: true };
  }
  if (!info.supportsProjectGrants) throw noRun(`the daemon's provider (${info.sandbox}) cannot give a project run a grant`);
  const langs = info.environments.project.languages;
  const languages = (["javascript", "python"] as const).filter(
    (l) => langs.includes(l) && (l !== "python" || (PYTHON_GRANT_PROVIDERS as readonly string[]).includes(info.sandbox)),
  );
  if (languages.length === 0) throw noRun(`no language of the daemon's project image (provider ${info.sandbox}) can call the API from a granted run`);
  return { ...grant, provider: info.sandbox, languages: [...languages], snippets: false };
}

/** What the executeCode tool takes. */
export type ExecuteCodeInput = {
  code: string;
  language?: Language;
  files?: { path: string; content: string }[];
};

/**
 * What the executeCode tool returns to the model, its fields in this order: what plimsoll
 * states comes before the code's own output, since a framework may show the model only the
 * start of a long answer.
 */
export type ExecuteCodeOutput = {
  language: Language;
  exitCode: number;
  timedOut: boolean;
  /** Output was cut, by the daemon's cap or by maxOutputChars. */
  truncated: boolean;
  /**
   * This call's interpreter, and its sandbox, were still running when it answered, so
   * what it defined can be there for the conversation's next call in this language:
   * false without a kept interpreter, and when a deadline or the sandbox's end ended
   * them. Not a promise: the sandbox can still end before the next call (its lifetime,
   * the disk check after a call), and that call's freshInterpreter says what survived.
   */
  stateKept: boolean;
  /**
   * This call's interpreter had just started: nothing earlier calls defined in this
   * language exists (the first call, a deadline, a crash, a new sandbox).
   */
  freshInterpreter?: true;
  /**
   * This call's sandbox was still running when it answered, so its files can be there
   * for the next call: false without a kept sandbox, and when it ended. The next call's
   * freshSandbox says whether they are.
   */
  filesPersist: boolean;
  /**
   * This call ran in a newly opened sandbox: no file an earlier call wrote or was
   * given is there (the first call, a disposed or idle sandbox, one that ended).
   */
  freshSandbox?: true;
  /** The tier the code ran behind: configuration and provider evidence, not attestation. */
  isolation: string;
  /**
   * The sentence the provider states beside that tier, present only when it states one (WSL
   * runs: Microsoft's statement that WSL is not a security sandbox for running untrusted
   * code; docker under gVisor: whether that release has a known hole). The record the client checked states it too.
   */
  isolationQualification?: string;
  /** SHA-256 of the run record checked by the client before this result was returned. */
  recordSha256: string;
  stdout: string;
  stderr: string;
};

/** The qualification beside a result's tier, as a field only when the provider states one. */
function qualification(q: string): { isolationQualification?: string } {
  return q === "" ? {} : { isolationQualification: q };
}

/** What a call's answer is built from, whichever way it ran. */
type Ran = {
  exitCode: number;
  timedOut: boolean;
  stdout: string;
  stderr: string;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  isolation: string;
  isolationQualification: string;
  record: RunRecord;
};

/** What of a call can be there for the next one. */
type Kept = Pick<ExecuteCodeOutput, "stateKept" | "freshInterpreter" | "filesPersist" | "freshSandbox">;
const NOTHING_KEPT: Kept = { stateKept: false, filesPersist: false };

/** A granted project that timed out before its step could report. */
const NO_STEP = { exitCode: 124, timedOut: true, stdout: "", stderr: "", stdoutTruncated: false, stderrTruncated: false };

type Entry = {
  key: SandboxKey;
  owner: string | undefined;
  /** When a call last started or ended here, for the least-recently-used close. */
  used: number;
  session: Promise<Session>;
  opened?: Session;
  timer?: ReturnType<typeof setTimeout>;
  /** A call in this sandbox has been answered: the next one is not its first. */
  answered: boolean;
  /** Calls in flight, which the idle close waits for. */
  busy: number;
};

export class CodeSandboxes {
  readonly #opts: CodeSandboxesOptions & { grant?: ToolGrant };
  readonly #entries = new Map<string, Entry>();
  #clock = 0;
  #info: Promise<Info> | undefined;
  #client: PlimsollClient | undefined;

  /**
   * With grant, every call carries it, and so runs in a sandbox of its own, never in a
   * kept one (a session's interpreter outlives the call, and its code with it): the
   * sandboxes are never opened, and sessions "always" is refused here.
   */
  constructor(opts: CodeSandboxesOptions & { grant?: ToolGrant }) {
    if (opts.grant !== undefined) {
      const g = opts.grant;
      if (!g || typeof g.profile !== "string" || g.profile === "" || typeof g.apiDescription !== "string" || g.apiDescription.trim() === "") {
        throw new PlimsollError("invalid_argument", "plimsoll: a tool's grant is a profile name and its API's description (plimsoll-specgen -emit description), both nonempty", {
          notDispatched: "request",
        });
      }
      if (g.apiDescription.length > MAX_API_DESCRIPTION_CHARS) {
        throw new PlimsollError("invalid_argument", `plimsoll: the API's description holds ${g.apiDescription.length} characters, more than ${MAX_API_DESCRIPTION_CHARS}`, {
          notDispatched: "request",
        });
      }
      if (opts.sessions === "always") {
        throw new PlimsollError(
          "invalid_argument",
          "plimsoll: sessions \"always\" asks for kept state, which a granted call cannot have: every call of a tool with a grant runs in a sandbox of its own. Keep a second tool without the grant for kept state",
          { notDispatched: "request" },
        );
      }
    }
    // NaN (Number of an unset variable) would be read as an empty output, or as no cap at all.
    for (const name of ["maxOutputChars", "maxSessionsPerOwner", "maxSessions"] as const) {
      const max = opts[name];
      if (max !== undefined && max !== Infinity && (!Number.isSafeInteger(max) || max < 0)) {
        throw new PlimsollError("invalid_argument", `plimsoll: ${name} must be a whole number, 0 or more, or Infinity for no limit`, { notDispatched: "request" });
      }
    }
    const idle = opts.idleCloseMs;
    if (idle !== undefined && (typeof idle !== "number" || !Number.isInteger(idle) || idle < 0 || idle > 2 ** 31 - 1)) {
      // A timer reads a longer delay as 1 ms, which would close every sandbox just after its call.
      throw new PlimsollError("invalid_argument", "plimsoll: idleCloseMs must be a whole number of milliseconds, 0 (never) to 2147483647", {
        notDispatched: "request",
      });
    }
    this.#opts = opts;
  }

  /** The grant every call carries, or undefined. */
  get grant(): ToolGrant | undefined {
    return this.#opts.grant;
  }

  /**
   * What the daemon's Describe says this instance's grant can do: which languages' code
   * can call the API, and whether calls run as snippets. Throws, marked not dispatched,
   * reason unsupported, when the daemon cannot carry the grant at all.
   */
  async grantPlan(signal?: AbortSignal): Promise<GrantPlan> {
    const grant = this.#opts.grant;
    if (!grant) throw new PlimsollError("invalid_argument", "plimsoll: this tool carries no grant", { notDispatched: "request" });
    signal = callerSignal(signal, "grantPlan");
    return grantPlanOf(grant, await untilAborted(this.#describe(), signal));
  }

  get client(): PlimsollClient {
    const c = this.#opts.client;
    return (this.#client ??= typeof c === "function" ? c() : c);
  }

  /** The languages the tool offers, the first being the default. */
  get languages(): ToolLanguages {
    return this.#opts.languages ?? DEFAULT_LANGUAGES;
  }

  // Building the client is part of the Describe's stage: neither runs any code.
  #describe(): Promise<Info> {
    this.#info ??= beforeDispatch(() => this.client.describe()).catch((e: unknown) => {
      this.#info = undefined; // retry the next time instead of caching a failure
      throw e;
    });
    return this.#info;
  }

  /** Whether calls under a key share one sandbox on this daemon. */
  async persistent(): Promise<boolean> {
    const mode = this.#opts.sessions ?? "auto";
    if (mode === "never") return false;
    const info = await this.#describe();
    if (!info.supportsSessions && mode === "always") {
      throw new PlimsollError("unimplemented", `plimsoll: the daemon (${info.sandbox}) does not keep sessions`, { notDispatched: "unsupported" });
    }
    return info.supportsSessions;
  }

  /**
   * Starts creating the key's sandbox and returns at once. A failure here is
   * not lost: the next run under the key opens a session again. A warm is a guess
   * (a new chat the user may never type in), so it never closes another sandbox to
   * make room: with the key's owner, or this instance, at its cap it does nothing,
   * and the key's first call opens the sandbox, closing the least recently used idle
   * one then. On a daemon with SANDBOX_MAX_SESSIONS_PER_OWNER a warm that opens is an
   * open like any other: the daemon counts it, and at its cap closes that user's least
   * recently used session there. With a grant, whose calls keep no sandbox, it does nothing.
   */
  warm(key: SandboxKey): void {
    const id = keyId(key); // an invalid key is the caller's mistake, said at once
    if (this.#opts.grant !== undefined || this.#entries.has(id) || !this.#hasRoom(ownerOf(key))) return;
    void this.#session(key).catch(() => undefined);
  }

  // Whether one more sandbox fits under both caps without closing any.
  #hasRoom(owner: string | undefined): boolean {
    const under = (match: (e: Entry) => boolean, cap: number) => cap <= 0 || [...this.#entries.values()].filter(match).length < cap;
    return (owner === undefined || under((e) => e.owner === owner, this.#opts.maxSessionsPerOwner ?? 3)) && under(() => true, this.#opts.maxSessions ?? 0);
  }

  /**
   * Runs one call of the tool under the key, or under the key a function returns (an
   * add-on reading it from its framework's context, so a failure to find it is this
   * call's refusal). Every error it throws is a PlimsollError whose message starts with
   * whether the code ran: "Nothing ran (<reason>): " when it carries a not-dispatched
   * mark, "The code may have run, and there is no checked answer for it: " otherwise. A
   * failure before the code was sent (the key, the client, the Describe, the sandbox's
   * open) is marked, reason environment unless the daemon gave one. A framework hands
   * its model only the message (Mastra's error-text, the AI SDK's tool error), and that
   * is the one thing the model must not guess.
   */
  async run(key: SandboxKey | undefined | (() => SandboxKey | undefined), input: ExecuteCodeInput, signal?: AbortSignal): Promise<ExecuteCodeOutput> {
    try {
      // The client's own check first: this entry reads the signal before any call does.
      return await this.#run(key, input, callerSignal(signal, "run"));
    } catch (e) {
      const err = saysWhetherItRan(e);
      // A granted call that may have run may have called the API too, as often as the
      // run's call budget allows; a permission refusal of one is the operator's to fix.
      if (this.#opts.grant && !err.notDispatched && !err.message.includes(GRANTED_MAY_HAVE_RUN)) err.message += " " + GRANTED_MAY_HAVE_RUN;
      if (this.#opts.grant && err.notDispatched === "permission" && !err.message.includes(GRANT_PERMISSION_NOTE)) err.message += " " + GRANT_PERMISSION_NOTE;
      // The Describe decides the mode and the languages for every call, and a daemon
      // can change under a long-lived process (restarted with sessions on or off, or
      // another image, tier or protocol). A refusal that says so drops it, and the next
      // call reads it again; a capacity or request refusal says nothing of the daemon.
      if (err.notDispatched && DAEMON_CHANGED.has(err.notDispatched)) this.#info = undefined;
      throw err;
    }
  }

  async #run(keyOrResolver: SandboxKey | undefined | (() => SandboxKey | undefined), input: ExecuteCodeInput, signal?: AbortSignal): Promise<ExecuteCodeOutput> {
    if (this.#opts.grant) return this.#granted(keyOrResolver, input, signal);
    const { key, id, info, language, files, persistent } = await beforeDispatch(async () => {
      const key = typeof keyOrResolver === "function" ? keyOrResolver() : keyOrResolver;
      const id = key === undefined ? undefined : keyId(key);
      // A fresh run's runner and cell file live under .plimsoll/; a file of the call's
      // own there would replace them.
      const files = input.files ?? [];
      const reserved = files.find((f) => f.path === ".plimsoll" || f.path.startsWith(".plimsoll/"));
      if (reserved) {
        throw new PlimsollError("invalid_argument", `plimsoll: ${JSON.stringify(reserved.path)} is under .plimsoll/, which the sandbox's runner reserves`, {
          notDispatched: "request",
        });
      }
      const language = input.language ?? this.languages[0];
      if (!this.languages.includes(language)) {
        throw new PlimsollError("invalid_argument", `plimsoll: this tool runs ${this.languages.join(" or ")}, not ${language}`, { notDispatched: "request" });
      }
      // The Describe is shared with other calls, so an abort stops this call's wait for
      // it, not the Describe.
      const info = await untilAborted(this.#describe(), signal);
      // Without a key there is no conversation to scope a sandbox to, and sharing
      // one across conversations would hand one user's files to another.
      const persistent = key !== undefined && (await untilAborted(this.persistent(), signal));
      // The languages proved where this call will run: the session's image for a kept
      // sandbox, the project image otherwise (a daemon with neither runs JavaScript
      // snippets, which #fresh checks). Every daemon states them (protocol 4), so one that
      // states none proved none and is refused, never let try (review B9, 2026-10-23).
      const env = persistent ? info.sessionEnvironment : info.supportsProject ? info.environments.project : undefined;
      if (env && !env.languages.includes(language)) {
        throw new PlimsollError("unimplemented", `plimsoll: the sandbox image has no ${language} interpreter (it runs ${env.languages.join(", ") || "none"})`, {
          notDispatched: "unsupported",
        });
      }
      return { key, id, info, language, files, persistent };
    });
    const opts = { timeoutMs: this.#opts.timeoutMs, minimumIsolation: this.#floor, signal };
    if (key === undefined || !persistent) {
      return this.#fresh(key, info, language, input.code, files, opts);
    }
    let retried = false;
    for (;;) {
      // A call already aborted opens no sandbox.
      if (signal?.aborted) throw canceledBeforeSent(signal);
      // The call holds its entry from here, the open included, so the idle close
      // cannot let the sandbox go while the call waits for it to open.
      const entry = this.#entryFor(key);
      entry.busy++;
      entry.used = ++this.#clock;
      let session: Session | undefined;
      try {
        // The open sends no code: a failure there (the daemon unreachable, a proxy's
        // 503, the client's own check of the session it opened) ran nothing.
        session = await beforeDispatch(() => untilAborted(entry.session, signal));
        // From here the cell may have been sent: an unmarked error stays unmarked.
        const r = await session.runCell({ language, code: input.code, files }, opts);
        this.#record(r.record, key);
        // Read once the call has answered: the session runs its calls in order, so of
        // calls made at once only the first to answer finds the sandbox new.
        const first = !entry.answered;
        entry.answered = true;
        // What the call defined, and the files it wrote, can be there for the next call
        // only if its interpreter, and the sandbox, outlived it; the next call's fresh
        // flags say whether they did.
        const ended = session.ended !== undefined;
        if (ended) this.#drop(key, session); // the next call opens a new one
        return this.#output(language, r, {
          stateKept: !r.interpreterEnded && !ended,
          ...(r.interpreterStarted ? { freshInterpreter: true as const } : {}),
          filesPersist: !ended,
          ...(first ? { freshSandbox: true as const } : {}),
        });
      } catch (e) {
        if (e instanceof PlimsollError && e.record) this.#record(e.record, key);
        // Aborted while its sandbox opened: nothing was sent, and a sandbox no call has
        // used is not kept for a call that has gone (the open finishes, then closes).
        if (!session && signal?.aborted) {
          if (entry.busy === 1 && !entry.answered && this.#entries.get(id!) === entry) void this.#dispose(id!);
          throw e;
        }
        // A call refused because its session had ended ran nothing, so it is
        // safe to run once more in a new sandbox; anything else is not.
        if (!retried && session && e instanceof PlimsollError && e.sessionEnded && e.notDispatched) {
          retried = true;
          this.#drop(key, session);
          continue;
        }
        // A call that may have run without an answer this client could check leaves
        // the session unusable (the Session refuses its later calls), so the next call
        // opens a new sandbox and says so with freshSandbox. One whose record the
        // Session checked and chained (e.record) leaves it usable, and so does a refusal.
        if (session && (session.stopped !== undefined || session.ended !== undefined)) this.#drop(key, session);
        throw e;
      } finally {
        entry.busy--;
        entry.used = ++this.#clock;
        this.#touch(id!);
      }
    }
  }

  // A granted call: in a sandbox of its own, never a kept one, as the fresh cell's form
  // (GRANTED_CELL: the cell runner prints the final expression's value) in a granted
  // project, or on a daemon that runs snippets only as a granted snippet. The key only
  // names the conversation for onRecord; no sandbox is kept for it.
  async #granted(keyOrResolver: SandboxKey | undefined | (() => SandboxKey | undefined), input: ExecuteCodeInput, signal?: AbortSignal): Promise<ExecuteCodeOutput> {
    const { key, plan, language, files } = await beforeDispatch(async () => {
      const key = typeof keyOrResolver === "function" ? keyOrResolver() : keyOrResolver;
      if (key !== undefined) keyId(key);
      const files = input.files ?? [];
      const reserved = files.find((f) => f.path === ".plimsoll" || f.path.startsWith(".plimsoll/"));
      if (reserved) {
        throw new PlimsollError("invalid_argument", `plimsoll: ${JSON.stringify(reserved.path)} is under .plimsoll/, which the sandbox's runner reserves`, {
          notDispatched: "request",
        });
      }
      const language = input.language ?? this.languages[0];
      const plan = await this.grantPlan(signal);
      if (!plan.languages.includes(language)) {
        throw new PlimsollError("unimplemented", grantRefusal(plan, language), { notDispatched: "unsupported" });
      }
      if (!this.languages.includes(language)) {
        throw new PlimsollError("invalid_argument", `plimsoll: this tool runs ${this.languages.join(" or ")}, not ${language}`, { notDispatched: "request" });
      }
      if (plan.snippets && files.length > 0) {
        throw new PlimsollError("unimplemented", `plimsoll: the daemon (${plan.provider}) runs JavaScript snippets only, which take no files`, {
          notDispatched: "unsupported",
        });
      }
      return { key, plan, language, files };
    });
    const opts = { timeoutMs: this.#opts.timeoutMs, minimumIsolation: this.#floor, signal, grantProfile: plan.profile };
    if (plan.snippets) {
      const r = await this.client.runJavaScript(SNIPPET_CELL[0] + JSON.stringify(input.code) + SNIPPET_CELL[1], opts);
      this.#record(r.record, key);
      return this.#output(language, { ...r, exitCode: r.timedOut ? 124 : r.exitCode }, NOTHING_KEPT);
    }
    const cell = GRANTED_CELL[language];
    const project = { files: [...files, ...cell.files, { path: cell.codePath, content: input.code }], steps: [cell.step] };
    let r: ProjectResult;
    try {
      r = await this.client.runProject(project, opts);
    } catch (e) {
      if (e instanceof PlimsollError && e.record) this.#record(e.record, key);
      throw e;
    }
    this.#record(r.record, key);
    const step = r.steps[0];
    if (!step) {
      // As a cell run by itself reads the same ends (sandbox.RunCellFresh).
      if (r.outcome === "timed_out") return this.#output(language, { ...r, ...NO_STEP }, NOTHING_KEPT);
      if (r.outcome === "setup_failed") {
        throw new PlimsollError("invalid_argument", `plimsoll: the call's files could not be set up, so none of its code ran: ${r.detail}`, { notDispatched: "request", result: r });
      }
      throw new PlimsollError("unknown", `plimsoll: the run ended ${r.outcome} without a step's report (${r.detail}); the code may have run`, { result: r });
    }
    const timedOut = step.timedOut || r.outcome === "timed_out";
    return this.#output(language, { ...r, ...step, timedOut, exitCode: timedOut ? 124 : step.exitCode }, NOTHING_KEPT);
  }

  /** Closes the key's sandbox, if it has one. Safe to call more than once. */
  dispose(key: SandboxKey): Promise<void> {
    return this.#dispose(keyId(key));
  }

  /** Closes every sandbox this instance holds, for shutdown. */
  async disposeAll(): Promise<void> {
    await Promise.all([...this.#entries.keys()].map((id) => this.#dispose(id)));
  }

  // Forgets the entry at once, before the first await, so a cap counts it gone, and
  // resolves once the daemon has closed the session and given its slot back.
  async #dispose(id: string): Promise<void> {
    const entry = this.#entries.get(id);
    if (!entry) return;
    this.#entries.delete(id);
    if (entry.timer) clearTimeout(entry.timer);
    const session = await entry.session.catch(() => undefined);
    // An ended session is collected the same way.
    await session?.close().catch((e: unknown) => this.#closeError(entry.key, e));
  }

  get #floor(): Exclude<Isolation, "none"> {
    return this.#opts.minimumIsolation ?? "kernel";
  }

  // A sandbox of its own for one call: one cell the daemon runs by itself, in a sandbox
  // it kept ready when one is waiting (preferWarm), else in one made for it.
  async #fresh(
    key: SandboxKey | undefined,
    info: Info,
    language: Language,
    code: string,
    files: { path: string; content: string }[],
    opts: { timeoutMs?: number; minimumIsolation: Exclude<Isolation, "none">; signal?: AbortSignal },
  ): Promise<ExecuteCodeOutput> {
    if (!info.supportsProject) {
      // A snippet is all this daemon runs (wasm): JavaScript, without files.
      if (language !== "javascript") {
        throw new PlimsollError("unimplemented", `plimsoll: the daemon (${info.sandbox}) runs JavaScript snippets only, not ${language}`, {
          notDispatched: "unsupported",
        });
      }
      if (files.length > 0) {
        throw new PlimsollError("unimplemented", `plimsoll: the daemon (${info.sandbox}) runs JavaScript snippets only, which take no files`, {
          notDispatched: "unsupported",
        });
      }
    }
    const preferWarm = (this.#opts.sessions ?? "auto") !== "never";
    const r = await this.client.runCell({ language, code, files }, { ...opts, preferWarm });
    this.#record(r.record, key);
    return this.#output(language, r, NOTHING_KEPT);
  }

  #session(key: SandboxKey): Promise<Session> {
    return this.#entryFor(key).session;
  }

  // The key's entry, opening a session for it when it has none. The idle close is
  // armed once the session is open: an open slower than the idle interval is not idle.
  #entryFor(key: SandboxKey): Entry {
    const id = keyId(key);
    let entry = this.#entries.get(id);
    if (!entry) {
      const owner = ownerOf(key);
      // Room first: sandboxes over a cap are closed before this one opens, so the
      // daemon has their slots back by then.
      const freed = [
        ...(owner === undefined ? [] : this.#makeRoom((x) => x.owner === owner, this.#opts.maxSessionsPerOwner ?? 3, "this user")),
        ...this.#makeRoom(() => true, this.#opts.maxSessions ?? 0, "this app"),
      ];
      const e: Entry = { key, owner, used: ++this.#clock, session: undefined as unknown as Promise<Session>, answered: false, busy: 0 };
      // How another sandbox's close went never decides this open.
      const session = (e.session = Promise.allSettled(freed).then(() => this.#open(owner)));
      entry = e;
      this.#entries.set(id, e);
      // A failed open leaves no entry behind, so the next call tries again.
      session.then(
        (s) => {
          e.opened = s;
          if (this.#entries.get(id) === e) this.#touch(id);
        },
        () => {
          if (this.#entries.get(id) === e) this.#entries.delete(id);
        },
      );
    }
    return entry;
  }

  async #open(owner: string | undefined): Promise<Session> {
    if (!(await this.persistent())) throw new PlimsollError("unimplemented", "plimsoll: the daemon does not keep sessions", { notDispatched: "unsupported" });
    // The tool's languages are the hint: a daemon with a warm pool hands over a
    // sandbox with their interpreters running, and drops any it does not run. The
    // owner lets a daemon with SANDBOX_MAX_SESSIONS_PER_OWNER hold the user to its cap
    // across every process of the app, which this instance's own cap cannot see.
    return this.client.openSession({
      minimumIsolation: this.#floor,
      lifetimeMs: this.#opts.sessionLifetimeMs,
      idleTimeoutMs: this.#opts.sessionIdleTimeoutMs,
      languages: [...this.languages],
      owner,
    });
  }

  // Closes the least recently used idle sandboxes among those that match until fewer
  // than cap remain, and returns their closes. With every one busy, nothing can make
  // room, and the new one is refused before anything is opened.
  #makeRoom(match: (e: Entry) => boolean, cap: number, whose: string): Promise<void>[] {
    if (cap <= 0) return [];
    const freed: Promise<void>[] = [];
    let held = [...this.#entries.values()].filter(match).length;
    while (held >= cap) {
      const victim = this.#leastRecent(match);
      if (victim === undefined) {
        throw new PlimsollError("resource_exhausted", `plimsoll: ${whose} has ${held} sandboxes, the most this tool keeps, each with a call in flight`, {
          notDispatched: "capacity",
        });
      }
      freed.push(this.#dispose(victim));
      held--;
    }
    return freed;
  }

  #leastRecent(match: (e: Entry) => boolean): string | undefined {
    let best: [string, Entry] | undefined;
    for (const [id, e] of this.#entries) {
      if (e.busy === 0 && match(e) && (best === undefined || e.used < best[1].used)) best = [id, e];
    }
    return best?.[0];
  }

  // Forgets an ended session at once, so the next call under the key opens a
  // new one, and collects its end from the daemon in the background. Only the call
  // that removes the entry closes it: a session's entry leaves the map only through
  // here or #dispose, each of which closes it, so two calls sharing a session that
  // ended (a model step's parallel tool calls) send one CloseSession and report a
  // failed close once.
  #drop(key: SandboxKey, session: Session): void {
    const id = keyId(key);
    const entry = this.#entries.get(id);
    if (entry?.opened !== session) return;
    this.#entries.delete(id);
    if (entry.timer) clearTimeout(entry.timer);
    void session.close().catch((e: unknown) => this.#closeError(key, e));
  }

  // Never throws: it runs on the paths that close a sandbox, and an open that made room
  // waits for those closes, so an app's reporting must not decide whether a close
  // finishes or the next user's sandbox opens.
  #closeError(key: SandboxKey, err: unknown): void {
    // A key can hold a user's ID (an email, in some apps), so a log line names it only
    // by a digest, enough to tell one conversation's lines from another's.
    const failed = `plimsoll: closing the sandbox for key ${keyDigest(key)} failed:`;
    const callback = this.#opts.onCloseError;
    if (!callback) {
      console.warn(failed, errorText(err));
      return;
    }
    // A callback that throws, or returns a promise that rejects, is logged in its place.
    const callbackFailed = (e: unknown) => console.warn(failed, errorText(err), "; and onCloseError, reporting it, failed:", errorText(e));
    try {
      void Promise.resolve(callback(key, err)).catch(callbackFailed);
    } catch (e) {
      callbackFailed(e);
    }
  }

  // Never throws, for the same reason: a receipt store's failure must not turn a
  // result the model should see into an error.
  #record(record: RunRecord, key: SandboxKey | undefined): void {
    const callback = this.#opts.onRecord;
    if (!callback) return;
    const failed = (e: unknown) => console.warn(`plimsoll: onRecord failed for record ${record.sha256}:`, errorText(e));
    try {
      void Promise.resolve(callback(record, key)).catch(failed);
    } catch (e) {
      failed(e);
    }
  }

  #touch(id: string): void {
    const entry = this.#entries.get(id);
    const ms = this.#opts.idleCloseMs ?? 10 * 60_000;
    if (!entry || ms <= 0) return;
    if (entry.timer) clearTimeout(entry.timer);
    // A call in flight keeps its sandbox; the call's end arms the timer again.
    entry.timer = setTimeout(() => {
      if (this.#entries.get(id) === entry && entry.busy === 0) void this.#dispose(id);
    }, ms);
    entry.timer.unref?.();
  }

  // Every answer is built here, so one place decides its order: plimsoll's own facts, then
  // the code's output (ExecuteCodeOutput says why).
  #output(language: Language, r: Ran, kept: Kept): ExecuteCodeOutput {
    const max = this.#opts.maxOutputChars ?? 16_000;
    // A long stream keeps its start and its end, where a test run or a build says what
    // failed. Neither cut splits a surrogate pair: a lone surrogate is not valid Unicode,
    // and a strict provider can refuse the request that carries it back.
    const ends = (s: string) => {
      if (s.length <= max) return s;
      let head = Math.ceil(max / 2);
      let tail = s.length - Math.floor(max / 2);
      const last = s.charCodeAt(head - 1);
      if (last >= 0xd800 && last <= 0xdbff) head--;
      const first = s.charCodeAt(tail);
      if (first >= 0xdc00 && first <= 0xdfff) tail++;
      return `${s.slice(0, head)}\n[${tail - head} characters left out here]\n${s.slice(tail)}`;
    };
    // The daemon keeps a stream's first 64 KiB: past it, the end shown is not the program's.
    const cut = (s: string, more: boolean) =>
      more ? `${ends(s)}\n[the program wrote more after this, and plimsoll did not keep it]` : ends(s);
    return {
      language,
      exitCode: r.exitCode,
      timedOut: r.timedOut,
      truncated: r.stdoutTruncated || r.stderrTruncated || r.stdout.length > max || r.stderr.length > max,
      ...kept,
      isolation: r.isolation,
      ...qualification(r.isolationQualification),
      recordSha256: r.record.sha256,
      stdout: cut(r.stdout, r.stdoutTruncated),
      stderr: cut(r.stderr, r.stderrTruncated),
    };
  }
}
