import { getAttestationDocument } from "@idos/nitro-nsm/index.ts";
import { loggerMiddleware } from "@idos/tee-common/logger.ts";
import { mountOpenApi } from "@idos/tee-common/openapi.ts";
import { requestContextMiddleware } from "@idos/tee-common/request-context.ts";
import { tracingMiddleware } from "@idos/tee-common/telemetry.ts";
import cors from "cors";
import express, { type Express, type NextFunction, type Request, type Response } from "express";
import promBundle from "express-prom-bundle";
import { rateLimit } from "express-rate-limit";
import helmet from "helmet";
import { armTokenMiddleware } from "./middleware/arm-token.ts";
import { hostAuthMiddleware } from "./middleware/host-auth.ts";
import { validatorMiddleware } from "./middleware/validator.ts";
import { actions, upstreamDuration } from "./providers/counters.ts";
import { type Armed, deleteArmed, storeArmed } from "./providers/db.ts";
import { forward, isAllowed, resolveUpstreamUrl } from "./providers/proxy.ts";
import { vendors } from "./providers/vendors/index.ts";
import {
  type ArmRequest,
  ArmRequestSchema,
  AttestationQuerySchema,
  isArmedId,
} from "./utils/dto.ts";
import { writeLog } from "./utils/logger-context.ts";

const app: Express = express();

app.use(requestContextMiddleware);
app.use(tracingMiddleware);

app.use(loggerMiddleware);
app.set("trust proxy", "loopback");
// default metrics: event loop lag and utilization, GC, heap
app.use(promBundle({ includeMethod: true, promClient: { collectDefaultMetrics: {} } }));
app.use(helmet());
app.use(cors());
// Proxied bodies are forwarded byte-for-byte (and hashed for the host signature), so keep them raw.
app.use("/proxy", express.raw({ type: () => true, limit: "32mb", inflate: false }));
// Only /proxy carries big payloads; everything else (arm) is small and runs before auth.
app.use(express.json({ limit: "100kb" }));

app.get("/", (_req, res) => {
  res.status(200).json({ message: "Proxy Service is running" });
});

app.get("/health", async (_req, res) => {
  res.status(200).json({ status: "ok" });
});

mountOpenApi(app);

// Every document is a synchronous NSM call signed by the hypervisor, open to anyone:
// keep one client from holding the event loop with it.
const attestationLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minute
  limit: 100, // Limit each IP to 100 requests per `window` (here, per 15 minute).
  legacyHeaders: false,
  standardHeaders: false,
  ipv6Subnet: 56,
});

// The EIF's PCRs over the caller's nonce. No public_key: the proxy has no key of its own to bind.
app.get("/attestation", attestationLimiter, (req, res) => {
  const parsed = AttestationQuerySchema.safeParse(req.query);
  if (!parsed.success) {
    return res.status(400).json({ error: "Invalid nonce" });
  }

  const attestation = getAttestationDocument({
    nonce: Buffer.from(parsed.data.nonce ?? "", "base64url"),
  });
  return res.status(200).json({ attestation: attestation.toString("base64") });
});

app.post(
  "/arm",
  armTokenMiddleware(),
  validatorMiddleware(ArmRequestSchema),
  async (_req, res: Response<any, { validatedBody: ArmRequest }>) => {
    const id = crypto.randomUUID();
    await storeArmed(id, res.locals.validatedBody);
    const { api, environment } = res.locals.validatedBody;
    writeLog("armed", { armedId: id, api, environment });
    res.status(200).json({ id });
  },
);

app.delete("/arm/:id", armTokenMiddleware(), async (req, res) => {
  const armedId = String(req.params.id);
  if (!isArmedId(armedId)) {
    return res.status(404).json({ error: "Armed id not found" });
  }

  // Idempotent: an id that is already gone (or never existed) is disarmed too.
  await deleteArmed(armedId);

  writeLog("disarmed", { armedId });
  return res.status(204).end();
});

app.all(
  "/proxy/:id/{*path}",
  hostAuthMiddleware(),
  async (req, res: Response<any, { armed: Armed; upstreamPath: string }>) => {
    const { armed, upstreamPath } = res.locals;

    const url = resolveUpstreamUrl(vendors[armed.api].origins[armed.environment], upstreamPath);
    if (!url || !isAllowed(armed.allow, req.method, url.pathname)) {
      writeLog("proxy_forbidden", { armedId: armed.id, method: req.method, path: upstreamPath });
      return res.status(403).json({ error: `${req.method} ${upstreamPath} is not allowed` });
    }

    // Counter only: the "request completed" line already carries method and url (incl. armedId).
    actions.inc({ action: "proxy_request" });

    const endTimer = upstreamDuration.startTimer({
      api: armed.api,
      vendor_environment: armed.environment,
      method: req.method,
    });
    let upstream: Awaited<ReturnType<typeof forward>>;
    try {
      upstream = await forward(armed, req, url);
      endTimer({ status: upstream.status });
    } catch (error) {
      endTimer({ status: "error" });
      writeLog("proxy_upstream_failed", {
        armedId: armed.id,
        error: error instanceof Error ? error.message : String(error),
      });
      return res.status(502).json({ error: "Upstream request failed" });
    }

    // Marks a vendor response; anything without it came from the proxy (or something in front of it).
    res.set("X-Proxy-Upstream", "true");
    res.status(upstream.status);
    if (upstream.contentType) res.type(upstream.contentType);
    return res.send(upstream.body);
  },
);

app.use((err: Error, _req: Request, res: Response, _next: NextFunction) => {
  // Log everything, but never leak internals (AWS/KMS/DynamoDB messages) to the client.
  writeLog("error", { error: err instanceof Error ? err.message : String(err) });
  return res.status(500).json({ error: "Internal server error" });
});

export default app;
