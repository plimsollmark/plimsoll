// Loaded with node --import by client_test.go when PLIMSOLL_TS_CALLER_FETCH=1: every client a
// test builds without a fetch of its own gets the undici package's fetch instead, as a caller on a
// Node whose own fetch reads a cut answer as whole is told to pass (the client's refusal). The
// suite then runs on such a Node through the escape that refusal names. Test-only; undici is a
// devDependency.
import { register } from "node:module";

register("./resolve.mjs", import.meta.url);
