import type { AddressInfo } from "node:net";
import net from "node:net";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { app, arm, resetMocks } from "./app.ts";

let server: ReturnType<typeof app.listen>;
let port: number;

beforeAll(async () => {
  server = app.listen(0);
  await new Promise((resolve) => server.once("listening", resolve));
  port = (server.address() as AddressInfo).port;
});
afterAll(() => server.close());

/** Declares 31MiB, sends 2KiB and never more; resolves with what came back once the server closes. */
function trickle(method: string, path: string, headers = ""): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, "127.0.0.1");
    let received = "";
    socket.on("data", (chunk) => {
      received += chunk;
    });
    socket.on("close", () => resolve(received));
    socket.on("error", reject);
    socket.setTimeout(2_000, () => {
      socket.destroy();
      reject(new Error(`socket still open; got: ${received.split("\r\n")[0]}`));
    });
    socket.write(
      `${method} ${path} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n` +
        `Content-Length: ${31 * 1024 * 1024}\r\n${headers}\r\n${"a".repeat(2048)}`,
    );
  });
}

describe("anonymous request declaring a large body it never sends", () => {
  beforeEach(resetMocks);

  it("unknown armed id: 404 and the socket is closed, body unread", async () => {
    const res = await trickle("POST", `/proxy/${crypto.randomUUID()}/api/x`);
    expect(res).toMatch(/^HTTP\/1\.1 404/);
  });

  it("armed id without a host signature: 401 and the socket is closed", async () => {
    const id = await arm();
    const res = await trickle("POST", `/proxy/${id}/api/x`);
    expect(res).toMatch(/^HTTP\/1\.1 401/);
  });

  it("armed id with a bogus host signature: 401 and the socket is closed", async () => {
    const id = await arm();
    const res = await trickle("POST", `/proxy/${id}/api/x`, "Authorization: Bearer a.b.c\r\n");
    expect(res).toMatch(/^HTTP\/1\.1 401/);
  });

  it("/arm without an arm token: 401 and the socket is closed", async () => {
    const res = await trickle("POST", "/arm");
    expect(res).toMatch(/^HTTP\/1\.1 401/);
  });
});
