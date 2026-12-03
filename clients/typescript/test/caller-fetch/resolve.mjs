// The resolve hook register.mjs installs: a test's import of the package's entry point
// (src/index.ts) or of the client module (src/client.ts) resolves to the file of the same name
// beside this one, which re-exports it with PlimsollClient given undici's fetch. Only imports
// from the tests are redirected: the client's own modules import each other untouched.
const tests = new URL("../", import.meta.url).href;
const here = new URL("./", import.meta.url).href;
const shims = new Map([
  [new URL("../../src/index.ts", import.meta.url).href, new URL("./index.ts", import.meta.url).href],
  [new URL("../../src/client.ts", import.meta.url).href, new URL("./client.ts", import.meta.url).href],
]);

export async function resolve(specifier, context, next) {
  const r = await next(specifier, context);
  const parent = context.parentURL ?? "";
  const shim = shims.get(r.url);
  if (shim !== undefined && parent.startsWith(tests) && !parent.startsWith(here)) return { ...r, url: shim };
  return r;
}
