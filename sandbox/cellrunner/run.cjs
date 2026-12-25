
// Runs one JavaScript cell by itself and ends: the code in .plimsoll/cell.js, in the work
// directory, with the names a CommonJS file has. The cell.js this follows
// (sandbox/internal/sessionkit/interp) says what a cell is. The program ends as a script does:
// it waits for the timers the cell started, and an error outside the cell ends it with exit 1.
// A cell still waiting for a promise when nothing is left that could settle it did not finish:
// exit 13, the code Node gives a module that ends so, and a line that says it.
globalThis.require = require('node:module').createRequire(process.cwd() + '/');
globalThis.module = { exports: {} }; globalThis.exports = globalThis.module.exports;
globalThis.__dirname = '.'; globalThis.__filename = '[eval]';
let waiting = true, idle = false;
process.on('beforeExit', () => { idle = true; }); // not when the cell or an error ends the program
process.on('exit', () => {
  if (!waiting || !idle || process.exitCode !== undefined) return;
  process.exitCode = 13;
  process.stderr.write('Warning: the cell ended while waiting for a promise that nothing can settle any more\n');
});
runCell(require('node:fs').readFileSync('.plimsoll/cell.js', 'utf8'), 'cell.js')
  .catch((e) => { process.exitCode = 1; printError(e); }).then(() => { waiting = false; });
