// A session's JavaScript interpreter: one Node process that outlives the calls of
// a session, so what a cell defines is there for the next cell. It is started by
// the launcher in launch.sh with its stdout and stderr on two FIFOs, and runs one
// cell per connection to its control socket, in arrival order. The relay
// (relay.js) reads the FIFOs between the cell's start and end markers.
//
// Cells run as scripts in this process's global scope. Top-level let, const and
// class declarations are rewritten to var first (parsed with the acorn copy inside
// Node), so a later cell may declare a name again, as a notebook allows, and a cell
// that throws leaves no name stuck uninitialized. A let with no value is given
// undefined, since a var would keep an earlier cell's value. A cell with top-level
// await is then wrapped by Node's own REPL transform, which keeps its declarations
// global. When Node's internals are not reachable, cells run unrewritten.
//
// Everything here sits inside one function, so none of the interpreter's own names
// is a global a cell could collide with, and the globals it uses are read once, here,
// so a cell may declare their names ("let process;").
(() => {
"use strict";
const { Buffer, Error, JSON, Object, Promise, String, globalThis, process } = global;
const fs = require("node:fs");
const net = require("node:net");
const { Writable } = require("node:stream");
const util = require("node:util");
const vm = require("node:vm");

const dir = process.argv[1];

// What this interpreter prints never goes through a descriptor that a program a cell starts
// also holds. Such a program inherits descriptors 1 and 2, and whether a write on them waits
// for the reader is a setting of the opened pipe that every holder shares: a Node program
// turns waiting off, and one that is killed leaves it off. Node itself writes to a pipe
// without waiting, and what the pipe has no room for stays in a queue in the process, lost
// by a cell that returned, exited or ran to its deadline first, with nothing to say so. So
// each of the launcher's FIFOs is opened a second time, which gives a descriptor with a
// setting of its own (it waits) that no started program inherits, and process.stdout and
// process.stderr become streams that write there at once, before write returns. Both
// openings are one pipe, so a program's output and the interpreter's still arrive in the
// order they were written. Opening read-write never waits for a reader, as in launch.sh.
// A FIFO that cannot be opened again ends the interpreter here, before any cell.
function own(fd) {
  if (!fs.fstatSync(fd).isFIFO()) return fd; // a file takes each write whole as it is
  return fs.openSync("/proc/self/fd/" + fd, fs.constants.O_RDWR);
}
const ownFd = { 1: own(1), 2: own(2) };
let lost = ""; // the streams ("o", "e") a write of this cell failed on

function writeAll(fd, buf) {
  try {
    for (let off = 0; off < buf.length;) off += fs.writeSync(ownFd[fd], buf, off);
  } catch (e) {
    lost += fd === 1 ? "o" : "e";
    throw e;
  }
}

// As Node's own stream for a stdout that is a file: fd says 1 or 2 (what a program
// started with this stream is handed), a failed write reaches the write's callback, and
// neither that nor a call to destroy ends the stream.
for (const [fd, name] of [[1, "stdout"], [2, "stderr"]]) {
  const s = new Writable({
    write(chunk, _, done) {
      try { writeAll(fd, chunk); } catch (e) { return done(e); }
      done();
    },
    destroy(err, done) {
      done(err);
      this._undestroy();
    },
  });
  s.fd = fd;
  s._isStdio = true;
  s.on("error", () => {});
  Object.defineProperty(process, name, { get: () => s, enumerable: true, configurable: true });
}
let acorn = null;
let topLevelAwait = null;
try {
  acorn = require("internal/deps/acorn/acorn/dist/acorn");
  topLevelAwait = require("internal/repl/await").processTopLevelAwait;
} catch {}

// _ is the last value a cell printed, until a cell gives the name a value of its own.
let last;
Object.defineProperty(globalThis, "_", { get: () => last, configurable: true });
// A global with a getter and no setter (Node's crypto and navigator, and _) drops an
// assignment without a word, and a cell's const is one (rewrite). So each gets a setter
// that makes the name the cell's own, as Node's REPL gives the built-in modules' names.
for (const [name, d] of Object.entries(Object.getOwnPropertyDescriptors(globalThis))) {
  if (!d.configurable || !d.get || d.set) continue;
  const set = (value) => Object.defineProperty(globalThis, name, { value, writable: true, enumerable: true, configurable: true });
  Object.defineProperty(globalThis, name, { set });
}

// Errors outside a cell (a timer, a rejected promise nobody awaited) are printed,
// never fatal: the interpreter's state belongs to the session.
process.on("uncaughtException", (e) => printError(e));
process.on("unhandledRejection", (e) => printError(e));

// printError prints an error as Node prints an uncaught one, without the frames of
// this interpreter below the cell.
function printError(e) {
  let text;
  if (e instanceof Error) {
    const lines = String(e.stack || e).split("\n");
    const cut = lines.findIndex((l) => /^\s+at .*(\(node:vm:|\[eval\])/.test(l));
    text = (cut < 0 ? lines : lines.slice(0, cut)).join("\n");
  } else {
    text = "Uncaught " + util.inspect(e);
  }
  try { process.stderr.write(text + "\n"); } catch {}
}

// rewrite turns top-level let/const into var and class declarations into var
// assignments, by offsets in the source, so everything else is untouched. It writes the
// output from left to right: put copies the source up to an offset, then adds text.
function rewrite(code) {
  if (!acorn) return code;
  let ast;
  try {
    ast = acorn.parse(code, { ecmaVersion: "latest", sourceType: "script", allowAwaitOutsideFunction: true, allowHashBang: true });
  } catch {
    return code; // the engine reports the syntax error itself
  }
  let out = "";
  let from = 0;
  const put = (at, text) => {
    out += code.slice(from, at) + text;
    from = at;
  };
  for (const node of ast.body) {
    if (node.type === "VariableDeclaration" && node.kind !== "var") {
      put(node.start, "var");
      from += node.kind.length;
      for (const d of node.declarations) {
        // A declaration that ended at a line break needs its semicolon now: after a
        // value, a next line that starts with "(" or "[" would continue it.
        if (!d.init) put(d.end, d.end === node.end ? " = undefined;" : " = undefined");
      }
    } else if (node.type === "ClassDeclaration") {
      put(node.start, "var " + node.id.name + " = ");
      put(node.end, ";");
    }
  }
  return out + code.slice(from);
}

let cells = 0;

async function runCell(code) {
  cells++;
  const filename = "cell" + cells + ".js";
  const source = rewrite(code);
  let wrapped = null;
  if (topLevelAwait) {
    try { wrapped = topLevelAwait(source); } catch { wrapped = null; }
  }
  let value;
  if (wrapped) {
    const out = await vm.runInThisContext(wrapped, { filename, displayErrors: true });
    value = out === undefined ? undefined : out.value;
  } else {
    value = vm.runInThisContext(source, { filename, displayErrors: true });
    if (value instanceof Promise) value = await value;
  }
  if (value !== undefined) {
    last = value;
    process.stdout.write(util.inspect(value, { depth: 4, maxArrayLength: 100, maxStringLength: 10000 }) + "\n");
  }
}

function marker(kind, nonce) {
  return Buffer.from("\0plimsoll-cell-" + kind + "-" + nonce + "\0");
}

let queue = Promise.resolve();
const server = net.createServer((conn) => {
  let input = "";
  let taken = false; // one cell per connection: later chunks never queue it again
  conn.setEncoding("utf8");
  conn.on("data", (chunk) => {
    if (taken) return;
    input += chunk;
    const nl = input.indexOf("\n");
    if (nl < 0) return;
    taken = true;
    const req = JSON.parse(input.slice(0, nl));
    queue = queue.then(async () => {
      // An output a cell closed leaves nothing to answer on: the connection ends with no
      // reply, which the relay reads as an interpreter that ended.
      try {
        writeAll(1, marker("start", req.nonce));
        writeAll(2, marker("start", req.nonce));
      } catch {
        return conn.destroy();
      }
      lost = "";
      let status = "ok";
      try {
        await runCell(req.code);
      } catch (e) {
        status = "error";
        printError(e);
      }
      try { writeAll(1, marker("end", req.nonce)); } catch {}
      try { writeAll(2, marker("end", req.nonce)); } catch {}
      conn.end(JSON.stringify({ status, lost }) + "\n");
    });
  });
  conn.on("error", () => {});
});
server.listen(dir + "/ctl.sock", () => {
  fs.writeFileSync(dir + "/ready", String(process.pid));
});
})();
