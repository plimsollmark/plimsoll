// The client module with PlimsollClient given the undici package's fetch whenever the caller
// passes none (register.mjs says when this is used). A local export shadows the star export of
// the same name.
import { fetch as undiciFetch } from "undici";

import { PlimsollClient as Client, type ClientOptions } from "../../src/client.ts";

export * from "../../src/client.ts";

export class PlimsollClient extends Client {
  constructor(opts: ClientOptions) {
    super(opts.fetch === undefined ? { ...opts, fetch: undiciFetch as unknown as typeof fetch } : opts);
  }
}
