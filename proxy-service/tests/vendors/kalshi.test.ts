import { constants, generateKeyPairSync, type KeyObject, verify } from "node:crypto";
import request from "supertest";
import { beforeEach, describe, expect, it } from "vitest";
import { vendors } from "../../providers/vendors/index.ts";
import { app, arm, resetMocks, storeArmed, upstream, upstreamJson } from "../app.ts";
import {
  ARM_TOKEN,
  armBody,
  hostJws,
  KALSHI_KEY_PAIR,
  KALSHI_PRIVATE_KEY_PEM,
} from "../helpers.ts";

describe("kalshi", () => {
  beforeEach(resetMocks);

  it("signs a call with RSA-PSS over timestamp + method + path (no query)", async () => {
    const path = "/trade-api/v2/isv/users/status/u1?verbose=1";
    const id = await arm(
      armBody({
        api: "kalshi",
        environment: "sandbox",
        // Literal \n as the portal stores it must work too.
        auth: { apiKeyId: "key-1", privateKeyPem: KALSHI_PRIVATE_KEY_PEM.replace(/\n/g, "\\n") },
        allow: [{ method: "GET", path: "/trade-api/v2/isv/users/status/:id" }],
      }),
    );
    const jws = await hostJws({ method: "GET", path });
    upstream().mockResolvedValueOnce(upstreamJson(200, { last_step: "kyc-approved" }));

    await request(app).get(`/proxy/${id}${path}`).set("Authorization", `Bearer ${jws}`).expect(200);

    const [url, init] = upstream().mock.calls[0] as [string, RequestInit];
    expect(url).toBe(`https://external-api.demo.kalshi.co${path}`);
    const headers = new Headers(init.headers);
    const timestamp = headers.get("kalshi-access-timestamp") ?? "";
    expect(headers.get("kalshi-access-key")).toBe("key-1");
    expect(Math.abs(Number(timestamp) - Date.now())).toBeLessThan(5_000);

    const preSign = `${timestamp}GET/trade-api/v2/isv/users/status/u1`;
    const ok = verify(
      "sha256",
      Buffer.from(preSign),
      {
        key: KALSHI_KEY_PAIR.publicKey,
        padding: constants.RSA_PKCS1_PSS_PADDING,
        saltLength: constants.RSA_PSS_SALTLEN_DIGEST,
      },
      Buffer.from(headers.get("kalshi-access-signature") ?? "", "base64"),
    );
    expect(ok).toBe(true);
  });

  const pem = (key: KeyObject) => key.export({ format: "pem", type: "pkcs8" }).toString();
  // Just over the cap: signing cost is what the cap bounds, so the key stays cheap to generate.
  const OVERSIZED_PEM = pem(generateKeyPairSync("rsa", { modulusLength: 4096 + 64 }).privateKey);
  const EC_PEM = pem(generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey);

  it.each([
    ["an RSA key over 4096 bits", OVERSIZED_PEM],
    ["a non-RSA key", EC_PEM],
  ])("refuses to arm with %s", async (_, privateKeyPem) => {
    const res = await request(app)
      .post("/arm")
      .set("Authorization", `Bearer ${ARM_TOKEN}`)
      .send(armBody({ api: "kalshi", auth: { apiKeyId: "key-1", privateKeyPem } }))
      .expect(400);

    expect(res.body.details).toEqual([expect.objectContaining({ path: "auth.privateKeyPem" })]);
    expect(storeArmed()).not.toHaveBeenCalled();
  });

  it("refuses to sign with an oversized key armed before the cap", async () => {
    await expect(
      vendors.kalshi.authorize(
        { apiKeyId: "key-1", privateKeyPem: OVERSIZED_PEM },
        { method: "GET", url: new URL("https://external-api.demo.kalshi.co/x"), body: undefined },
      ),
    ).rejects.toThrow(/size cap/);
  });
});
