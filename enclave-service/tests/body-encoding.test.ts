import { brotliCompressSync, gzipSync } from "node:zlib";
import request from "supertest";
import { beforeEach, describe, it } from "vitest";
import { app, resetMocks } from "./app.ts";

// CVE-2026-111497: compressed request bodies must never reach the zlib/brotli decoders.
describe("compressed request bodies", () => {
  beforeEach(resetMocks);

  const body = Buffer.from(JSON.stringify({ arguments: {} }));
  const cases = [
    ["br", brotliCompressSync(body)],
    ["gzip", gzipSync(body)],
  ] as const;

  for (const path of ["/encrypt", "/session/decrypt", "/session"]) {
    for (const [encoding, payload] of cases) {
      it(`POST ${path} rejects Content-Encoding: ${encoding} with 415`, async () => {
        await request(app)
          .post(path)
          .set("Content-Type", "application/json")
          .set("Content-Encoding", encoding)
          .send(payload)
          .expect(415);
      });
    }
  }
});
