import { createServer } from "node:http";
import expressApp from "../../server.ts";

// supertest's own app.listen(0) binds [::] but connects to 127.0.0.1: on macOS another process can
// hold 127.0.0.1 on the same port, and a request then lands there (random 404s).
export const app = createServer(expressApp).listen(0, "127.0.0.1").unref();
