import { getAttestationDocument } from "@idos/nitro-nsm/index.ts";
import { loggerMiddleware } from "@idos/tee-common/logger.ts";
import { mountOpenApi } from "@idos/tee-common/openapi.ts";
import { requestContextMiddleware } from "@idos/tee-common/request-context.ts";
import { tracingMiddleware, withSpan } from "@idos/tee-common/telemetry.ts";
import cors from "cors";
import express, { type Express, type NextFunction, type Request, type Response } from "express";
import promBundle from "express-prom-bundle";
import { rateLimit } from "express-rate-limit";
import helmet from "helmet";
import { SKIP_AUDIENCE_VERIFICATION } from "./env.ts";
import { sessionKeyMiddleware } from "./middleware/session-key.ts";
import { sessionTokenMiddleware } from "./middleware/session-token.ts";
import { validatorMiddleware } from "./middleware/validator.ts";
import { deleteSession, getSession } from "./providers/db.ts";
import { decrypt, encrypt } from "./providers/encryption.ts";
import { getEncryptionKeyPair } from "./providers/keys.ts";
import { createSession } from "./providers/session.ts";
import { SIGNING_PUBLIC_KEY_DER, SIGNING_PUBLIC_KEY_JWK } from "./providers/signing.ts";
import {
  AttestationQuerySchema,
  type CommonRequest,
  CommonRequestSchema,
  type CreateSessionRequest,
  CreateSessionRequestSchema,
  type DecryptRequest,
  DecryptRequestSchema,
  type EncryptRequest,
  EncryptRequestSchema,
  type RevokeSessionRequest,
  RevokeSessionRequestSchema,
} from "./utils/dto.ts";
import { writeLog } from "./utils/logger-context.ts";
import { splitPayload } from "./utils/payload.ts";

const app: Express = express();

app.use(requestContextMiddleware);
app.use(tracingMiddleware);

app.use(loggerMiddleware);
app.set("trust proxy", "loopback");
// default metrics: event loop lag and utilization, GC, heap
app.use(promBundle({ includeMethod: true, promClient: { collectDefaultMetrics: {} } }));
app.use(helmet());
app.use(cors());
// Only encrypt/decrypt carry payloads; every other route gets a small body so it can't be used to exhaust enclave memory.
// inflate: false keeps unauthenticated bodies away from the zlib/brotli decoders (CVE-2026-111497); no client compresses requests.
app.use(["/encrypt", "/session/decrypt"], express.json({ limit: "32mb", inflate: false }));
app.use(express.json({ limit: "16kb", inflate: false }));

// SKIP_AUDIENCE_VERIFICATION comes from config.env, which isn't in the PCRs: /attestation
// also signs it into the document's user_data so a verifier doesn't have to trust the JSON.
const audienceVerification = !SKIP_AUDIENCE_VERIFICATION;
const attestationUserData = Buffer.from(JSON.stringify({ audienceVerification }));

app.get("/", (_req, res) => {
  res.status(200).json({ message: "Enclave Service is running", audienceVerification });
});

app.get("/health", async (_req, res) => {
  res.status(200).json({ status: "ok" });
});

mountOpenApi(app);

app.get("/.well-known/jwks.json", (_req, res) => {
  res.status(200).json({ keys: [SIGNING_PUBLIC_KEY_JWK] });
});

// Every document is a synchronous NSM call signed by the hypervisor, open to anyone:
// keep one client from holding the event loop with it.
const attestationLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minute
  limit: 100, // Limit each IP to 100 requests per `window` (here, per 15 minute).
  legacyHeaders: false,
  standardHeaders: false,
  ipv6Subnet: 56,
});

// Binds the JWKS key to the EIF's PCRs: the document's `public_key` is the signing key.
app.get("/attestation", attestationLimiter, (req, res) => {
  const parsed = AttestationQuerySchema.safeParse(req.query);
  if (!parsed.success) {
    return res.status(400).json({ error: "Invalid nonce" });
  }

  // wrapped here, not at the definition: @idos/nitro-nsm stays free of OTel
  const attestation = withSpan("nsm.attestation", () =>
    getAttestationDocument({
      nonce: Buffer.from(parsed.data.nonce ?? "", "base64url"),
      publicKey: SIGNING_PUBLIC_KEY_DER,
      userData: attestationUserData,
    }),
  );
  return res
    .status(200)
    .json({ attestation: attestation.toString("base64"), audienceVerification });
});

app.post(
  "/session",
  sessionTokenMiddleware(),
  validatorMiddleware(CreateSessionRequestSchema),
  async (_req, res: Response<any, { validatedBody: CreateSessionRequest }>) => {
    const session = await createSession(res.locals.validatedBody);
    writeLog("session_created", { sessionId: session.id });
    res.status(200).json(session);
  },
);

app.post(
  "/session/revoke",
  validatorMiddleware(RevokeSessionRequestSchema),
  async (_req, res: Response<any, { validatedBody: RevokeSessionRequest }>) => {
    const { id, encryptedKey, nonce } = res.locals.validatedBody.session;

    const session = await getSession(id);
    // Same 404 for missing and unproven sessions, so revoke can't probe session ids.
    if (
      !session ||
      !getEncryptionKeyPair(
        encryptedKey,
        nonce,
        session.sessionClientPublicKey,
        session.sessionServerPrivateKey,
      )
    ) {
      return res.status(404).json({ error: "Session not found" });
    }

    await deleteSession(id);
    writeLog("session_revoked", { sessionId: id });
    return res.status(204).end();
  },
);

app.post(
  "/session/public-key",
  validatorMiddleware(CommonRequestSchema),
  sessionKeyMiddleware(),
  async (
    _req,
    res: Response<any, { validatedBody: CommonRequest; encryptionKeyPair: nacl.BoxKeyPair }>,
  ) => {
    const { validatedBody, encryptionKeyPair } = res.locals;

    writeLog("public_key_request", {
      sessionId: validatedBody.session.id,
    });

    return res.json({
      sessionId: validatedBody.session.id,
      publicKey: Buffer.from(encryptionKeyPair.publicKey).toString("base64url"),
    });
  },
);

app.post(
  "/encrypt",
  validatorMiddleware(EncryptRequestSchema),
  async (_req, res: Response<any, { validatedBody: EncryptRequest }>) => {
    const { validatedBody } = res.locals;

    writeLog("encrypt_request");

    const data = await encrypt(validatedBody.arguments.payload, validatedBody.arguments.publicKey);

    return res.json(data);
  },
);

app.post(
  "/session/decrypt",
  validatorMiddleware(DecryptRequestSchema),
  sessionKeyMiddleware(),
  async (
    _req,
    res: Response<any, { validatedBody: DecryptRequest; encryptionKeyPair: nacl.BoxKeyPair }>,
  ) => {
    const { validatedBody, encryptionKeyPair } = res.locals;

    writeLog("decrypt_request", {
      sessionId: validatedBody.session.id,
    });

    // Nonce is optional
    const [payload, nonce] = splitPayload(
      validatedBody.arguments.payload,
      validatedBody.arguments.nonce,
    );

    const data = await decrypt(
      payload,
      nonce,
      validatedBody.arguments.publicKey,
      encryptionKeyPair.secretKey,
    );

    return res.json({ data });
  },
);

app.use(
  (
    err: Error & { status?: number; expose?: boolean },
    _req: Request,
    res: Response,
    _next: NextFunction,
  ) => {
    // Log everything, but never leak internals (AWS/KMS/DynamoDB messages) to the client.
    writeLog("error", { error: err instanceof Error ? err.message : String(err) });
    // body-parser client errors (413 too large, 400 bad JSON) are marked safe to expose.
    if (err.expose && err.status) {
      return res.status(err.status).json({ error: err.message });
    }
    return res.status(500).json({ error: "Internal server error" });
  },
);

export default app;
