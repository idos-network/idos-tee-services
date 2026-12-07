import { constants, createPrivateKey, type KeyObject, sign } from "node:crypto";
import { z } from "zod";
import { compiles } from "../../utils/compiles.ts";
import type { UpstreamCall, Vendor } from "./vendor.ts";

// RSA signing cost grows ~cubically with modulus size and runs on the event loop:
// a 40960-bit key blocks the whole process for ~40 s per request. Kalshi issues 2048-bit keys.
const MAX_RSA_BITS = 4096;

function isUsableKey(key: KeyObject): boolean {
  const bits = key.asymmetricKeyDetails?.modulusLength;
  return key.asymmetricKeyType === "rsa" && bits !== undefined && bits <= MAX_RSA_BITS;
}

const PrivateKeyPemSchema = z
  .string()
  // Portal/DB may store literal "\n" instead of real newlines.
  .transform((pem) => pem.replace(/\\n/g, "\n"))
  .refine((pem) => compiles(() => createPrivateKey(pem)), {
    message: "Not a valid PEM private key",
    abort: true,
  })
  .refine((pem) => isUsableKey(createPrivateKey(pem)), {
    message: `Must be an RSA private key of at most ${MAX_RSA_BITS} bits`,
  });

const KalshiAuthSchema = z.object({
  apiKeyId: z.string().min(1),
  privateKeyPem: PrivateKeyPemSchema,
});
type KalshiAuth = z.output<typeof KalshiAuthSchema>;

/**
 * Kalshi API-key request signing:
 * pre_sign = timestamp_ms + HTTP_METHOD + REQUEST_PATH (no host, no query)
 * signature = base64(RSA-PSS-SHA256(pre_sign, private_key, salt_length = DIGEST_LENGTH))
 */
export class Kalshi implements Vendor<typeof KalshiAuthSchema> {
  readonly auth = KalshiAuthSchema;
  readonly origins = {
    production: "https://external-api.kalshi.com",
    sandbox: "https://external-api.demo.kalshi.co",
  };

  async authorize(auth: KalshiAuth, call: UpstreamCall) {
    const timestampMs = Date.now().toString();
    const preSign = `${timestampMs}${call.method.toUpperCase()}${call.url.pathname}`;
    const key = createPrivateKey(auth.privateKeyPem);
    // Re-checked here: records armed before the size cap stay in DynamoDB with no TTL.
    if (!isUsableKey(key))
      throw new Error("Kalshi private key is not an RSA key within the size cap");
    const signature = sign("sha256", Buffer.from(preSign), {
      key,
      padding: constants.RSA_PKCS1_PSS_PADDING,
      saltLength: constants.RSA_PSS_SALTLEN_DIGEST,
    });

    return {
      "KALSHI-ACCESS-KEY": auth.apiKeyId,
      "KALSHI-ACCESS-SIGNATURE": signature.toString("base64"),
      "KALSHI-ACCESS-TIMESTAMP": timestampMs,
    };
  }
}
