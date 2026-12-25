"use strict";
// What a JavaScript cell is, wherever it runs: the first part of two programs. kernel.js,
// after it, is a session's interpreter and runs one cell after another; run.cjs
// (sandbox/cellrunner), after it, runs one cell by itself and ends. So a cell's names, its
// top-level await, its last value and how its errors are printed are the same in both, and
// are written here once.
//
// Cells run as scripts in this process's global scope. Top-level let, const and
// class declarations are rewritten to var first (parsed with the acorn copy inside
// Node), so a later cell may declare a name again, as a notebook allows, and a cell
// that throws leaves no name stuck uninitialized. A let with no value is given
// undefined, since a var would keep an earlier cell's value. A cell with top-level
// await is then wrapped by Node's own REPL transform, which keeps its declarations
// global. When Node's internals are not reachable, cells run unrewritten.
//
// Both programs put this inside a function, so none of their own names is a global a cell
// could collide with, and the globals they use are read once, here, so a cell may declare
// their names ("let process;").
const { Buffer, Error, JSON, Object, Promise, String, globalThis, process } = global;
const util = require("node:util");
const vm = require("node:vm");

let acorn = null;
let topLevelAwait = null;
try {
  acorn = require("internal/deps/acorn/acorn/dist/acorn");
  topLevelAwait = require("internal/repl/await").processTopLevelAwait;
} catch {}

// Node's built-in modules are there by name (fs, path), loaded when first used, as in Node's
// REPL and in node -e, which a session's interpreter runs as and which defined them already.
for (const name of require("node:module").builtinModules) {
  if (/^_|\//.test(name) || Object.hasOwn(globalThis, name)) continue;
  Object.defineProperty(globalThis, name, { get: () => require(name), configurable: true });
}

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

async function runCell(code, filename) {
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

// The lines of a stack that tell a cell nothing: at its end, below the cell's own, Node's and
// this program's ("[eval]" or run.cjs), also as Node shortens them when the error's cause has
// the same; and anywhere, the one Node adds to some stacks where it resumes an await.
const notTheCells = /\n +at process\.processTicksAndRejections .*?\)|(?:\n +(?:at .*?(?:node:|\[eval\]|\.plimsoll\/run\.cjs).*?:\d+:\d+\)?|\.{3} \d+ lines matching cause stack trace \.{3}))+(?![\d)]|\n +at )/g;

// printError prints an error a cell did not catch, as Node's REPL prints one: with its fields
// (a file error's code) and its cause, and "Uncaught" before a thrown value that is no Error.
function printError(e) {
  let text;
  try {
    text = util.inspect(e).replace(notTheCells, "");
    if (!util.types.isNativeError(e) && !(e instanceof Error)) text = "Uncaught " + text;
    else if (/^\[[^]*\]$/.test(text)) text = text.slice(1, -1); // inspect's brackets around an error with no stack
  } catch { // a getter of its own threw
    try { text = String(e); } catch { text = "Uncaught error that cannot be shown"; }
  }
  try { process.stderr.write(text + "\n"); } catch {}
}
