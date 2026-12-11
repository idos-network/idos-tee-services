import { createHash } from "node:crypto";
import { bearerToken } from "@idos/tee-common/bearer-token.ts";
import { traced } from "@idos/tee-common/telemetry.ts";
import express, { type RequestHandler } from "express";
import { errors, importJWK, type JWTPayload, jwtVerify } from "jose";
import { HOST_JWS_CLOCK_TOLERANCE, HOST_JWS_MAX_AGE } from "../env.ts";
import { type Armed, getArmed } from "../providers/db.ts";
import { isArmedId, isSmallOrderEd25519 } from "../utils/dto.ts";
import { writeLog } from "../utils/logger-context.ts";

/** Path (with query) the host addressed on the vendor, i.e. everything after `/proxy/:id`. */
export function upstreamPath(url: string, armedId: string): string {
  return url.slice(`/proxy/${armedId}`.length);
}

/**
 * Loads the armed record (404) and verifies the host's EdDSA JWS from
 * `Authorization: Bearer` (401). The JWS binds method, path and body hash,
 * so a captured token cannot be replayed against another call.
 *
 * The body (up to 32mb) is read only after the signature checks out: anonymous callers
 * must not be able to hold a socket open by trickling a large declared Content-Length.
 */
export function hostAuthMiddleware(): RequestHandler[] {
  const verifyHeaders: RequestHandler = async (req, res, next) => {
    const armedId = String(req.params.id);
    const armed = isArmedId(armedId) ? await getArmed(armedId) : null;
    // Rejected before reading the body: close instead of draining whatever is still coming.
    const reject = (status: number, error: string) =>
      res.set("Connection", "close").status(status).json({ error });

    if (!armed) {
      writeLog("proxy_armed_not_found", { armedId });
      return reject(404, "Armed id not found");
    }

    const jws = bearerToken(req.header("authorization"));
    if (!jws) {
      writeLog("proxy_unauthorized", { armedId, error: "missing bearer" });
      return reject(401, "Missing host signature");
    }

    const path = upstreamPath(req.url, armedId);
    const result = await verifyHostJws(armed, jws, req.method, path);

    if (typeof result === "string") {
      writeLog("proxy_unauthorized", { armedId, error: result });
      return reject(401, "Invalid host signature");
    }

    res.locals.armed = armed;
    res.locals.upstreamPath = path;
    res.locals.bodySha256 = result.bodySha256;
    return next();
  };

  // Proxied bodies are forwarded byte-for-byte (and hashed for the signature), so keep them raw.
  const readBody = express.raw({ type: () => true, limit: "32mb", inflate: false });

  const verifyBody: RequestHandler = (req, res, next) => {
    const body = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
    if (res.locals.bodySha256 !== createHash("sha256").update(body).digest("base64url")) {
      writeLog("proxy_unauthorized", { armedId: res.locals.armed.id, error: "body hash mismatch" });
      return res.status(401).json({ error: "Invalid host signature" });
    }
    return next();
  };

  return [verifyHeaders, readBody, verifyBody];
}

/** Returns a reason string when the JWS is not valid for this method and path, else its payload. */
const verifyHostJws = traced(
  "host.verify",
  async (armed: Armed, jws: string, method: string, path: string): Promise<string | JWTPayload> => {
    // Arms stored before /arm rejected these would otherwise accept forged signatures.
    if (isSmallOrderEd25519(armed.hostPublicKey)) return "small-order host key";
    const key = await importJWK({ kty: "OKP", crv: "Ed25519", x: armed.hostPublicKey }, "EdDSA");

    try {
      const { payload } = await jwtVerify(jws, key, {
        algorithms: ["EdDSA"],
        maxTokenAge: HOST_JWS_MAX_AGE,
        clockTolerance: HOST_JWS_CLOCK_TOLERANCE,
        requiredClaims: ["iat", "exp", "method", "path", "bodySha256"],
      });

      if (payload.method !== method) return "method mismatch";
      if (payload.path !== path) return "path mismatch";

      return payload;
    } catch (error) {
      if (error instanceof errors.JOSEError) return error.code;
      throw error;
    }
  },
);
