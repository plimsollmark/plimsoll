// The package's entry point with client.ts's PlimsollClient beside this file in place of its
// own (register.mjs says when this is used). A local export shadows the star export.
export * from "../../src/index.ts";
export { PlimsollClient } from "./client.ts";
