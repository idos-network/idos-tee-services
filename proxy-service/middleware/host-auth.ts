import { createHash } from "node:crypto";
import { BlockList, isIPv4 } from "node:net";
import { bearerToken } from "@idos/tee-common/bearer-token.ts";
import { traced } from "@idos/tee-common/telemetry.ts";
import type { RequestHandler } from "express";
import { errors, importJWK, jwtVerify } from "jose";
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
 */
export function hostAuthMiddleware(): RequestHandler {
  return async (req, res, next) => {
    const armedId = String(req.params.id);
    const armed = isArmedId(armedId) ? await getArmed(armedId) : null;

    if (!armed) {
      writeLog("proxy_armed_not_found", { armedId });
      return res.status(404).json({ error: "Armed id not found" });
    }

    if (armed.sourceIp && !isAllowedIp(armed.sourceIp, req.ip)) {
      writeLog("proxy_forbidden", { armedId, error: "source ip", ip: req.ip });
      return res.status(403).json({ error: "Source address not allowed" });
    }

    const jws = bearerToken(req.header("authorization"));
    if (!jws) {
      writeLog("proxy_unauthorized", { armedId, error: "missing bearer" });
      return res.status(401).json({ error: "Missing host signature" });
    }

    const path = upstreamPath(req.url, armedId);
    const body = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
    const error = await verifyHostJws(armed, jws, req.method, path, body);

    if (error) {
      writeLog("proxy_unauthorized", { armedId, error });
      return res.status(401).json({ error: "Invalid host signature" });
    }

    res.locals.armed = armed;
    res.locals.upstreamPath = path;
    return next();
  };
}

/**
 * True when `ip` is the address or inside the CIDR range `allowed`. Ignores IPv6 spelling and
 * matches IPv4 against its `::ffff:` form.
 */
function isAllowedIp(allowed: string, ip: string | undefined): boolean {
  if (!ip) return false;
  const [address = "", prefix] = allowed.split("/");
  const type = isIPv4(address) ? "ipv4" : "ipv6";
  const list = new BlockList();
  if (prefix === undefined) list.addAddress(address, type);
  else list.addSubnet(address, Number(prefix), type);
  return list.check(ip, isIPv4(ip) ? "ipv4" : "ipv6");
}

/** Returns a reason string when the JWS is not valid for this exact request, null when it is. */
const verifyHostJws = traced(
  "host.verify",
  async (
    armed: Armed,
    jws: string,
    method: string,
    path: string,
    body: Buffer,
  ): Promise<string | null> => {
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
      if (payload.bodySha256 !== createHash("sha256").update(body).digest("base64url")) {
        return "body hash mismatch";
      }

      return null;
    } catch (error) {
      if (error instanceof errors.JOSEError) return error.code;
      throw error;
    }
  },
);
